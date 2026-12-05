"""Skill 1: Sigma Rule Backtesting & Anti-Poisoning Validator.

Validates AI-generated DynamicSigmaRule candidates before hot-reload by:
1. Backtesting each candidate against clean baseline events to compute Projected FPR.
2. Checking anti-poisoning heuristics (rejecting overly broad/generic selectors).
3. Detecting duplicate or redundant rules already loaded in the engine.
4. Attempting automatic selector tightening using salient tokens from the attack
   events when projected FP > 0, or routing the rule to ``pending_human_review``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from globalban.detection.dynamic_sigma import (
    DynamicSigmaRule,
    extract_salient_command_tokens,
)

# Common Windows binaries that MUST NOT be matched alone without specific parent/cmd/target selectors
_OVERBROAD_BINARIES = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "explorer.exe",
        "svchost.exe",
        "conhost.exe",
        "rundll32.exe",
        "reg.exe",
        "taskhostw.exe",
        "robocopy.exe",
        "tar.exe",
        "net.exe",
        "net1.exe",
        "whoami.exe",
        "ipconfig.exe",
        "python.exe",
    }
)


@dataclass(frozen=True, slots=True)
class SigmaValidationReport:
    """Structured backtesting & anti-poisoning validation outcome."""

    rule_id: str
    approved_for_hot_reload: bool
    status: str  # "approved_hot_reload", "tightened_and_approved", "pending_human_review", "rejected_poisoning", "duplicate_skipped"
    baseline_events_tested: int
    projected_fp_count: int
    projected_fpr: float
    max_allowed_fpr: float
    is_duplicate: bool = False
    duplicate_of: str | None = None
    poisoning_flags: tuple[str, ...] = ()
    tightened_rule: DynamicSigmaRule | None = None
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "approved_for_hot_reload": self.approved_for_hot_reload,
            "status": self.status,
            "baseline_events_tested": self.baseline_events_tested,
            "projected_fp_count": self.projected_fp_count,
            "projected_fpr": round(self.projected_fpr, 6),
            "max_allowed_fpr": self.max_allowed_fpr,
            "is_duplicate": self.is_duplicate,
            "duplicate_of": self.duplicate_of,
            "poisoning_flags": list(self.poisoning_flags),
            "was_tightened": self.tightened_rule is not None,
            "rationale": self.rationale,
        }


def _extract_fields_and_eid(ev: Any) -> tuple[dict[str, str], int]:
    """Normalize a WindowsEvent or dict into (fields, event_id)."""
    eid = int(
        getattr(ev, "event_id", 0)
        or (ev.get("event_id") if isinstance(ev, Mapping) else 0)
        or 0
    )
    raw_fields = getattr(ev, "fields", None)
    if raw_fields is None and isinstance(ev, Mapping):
        raw_fields = ev.get("fields")
    fields: dict[str, str] = {str(k): str(v) for k, v in (raw_fields or {}).items() if v is not None}

    if isinstance(ev, Mapping):
        if ev.get("command_line") and "CommandLine" not in fields:
            fields["CommandLine"] = str(ev["command_line"])
        if ev.get("executable") and "NewProcessName" not in fields:
            fields["NewProcessName"] = str(ev["executable"])
        if ev.get("parent_executable") and "ParentProcessName" not in fields:
            fields["ParentProcessName"] = str(ev["parent_executable"])
        if ev.get("target_object") and "TargetObject" not in fields:
            fields["TargetObject"] = str(ev["target_object"])
    else:
        cmd = getattr(ev, "command_line", None)
        exe = getattr(ev, "executable", None)
        if cmd and "CommandLine" not in fields:
            fields["CommandLine"] = str(cmd)
        if exe and "NewProcessName" not in fields:
            fields["NewProcessName"] = str(exe)
    return fields, eid


def _rule_signature(rule: DynamicSigmaRule) -> tuple[Any, ...]:
    return (
        tuple(sorted(rule.event_ids)),
        tuple(sorted(x.lower() for x in rule.image_contains)),
        tuple(sorted(x.lower() for x in rule.parent_image_contains)),
        tuple(sorted(x.lower() for x in rule.command_line_contains)),
        tuple(sorted(x.lower() for x in rule.target_object_contains)),
    )


def _check_anti_poisoning(rule: DynamicSigmaRule) -> list[str]:
    """Identify overly broad or poisoning-prone Sigma rule definitions."""
    flags: list[str] = []
    has_cmd = bool(rule.command_line_contains)
    has_parent = bool(rule.parent_image_contains)
    has_target = bool(rule.target_object_contains)
    has_image = bool(rule.image_contains)

    if not (has_image or has_parent or has_cmd or has_target):
        flags.append("selector_empty_matches_entire_event_id")

    if has_image and not (has_cmd or has_parent or has_target):
        lower_imgs = {Path(img).name.lower() for img in rule.image_contains}
        if lower_imgs & _OVERBROAD_BINARIES:
            flags.append(
                f"overbroad_common_binary_without_context:{','.join(sorted(lower_imgs & _OVERBROAD_BINARIES))}"
            )

    for tok in rule.command_line_contains:
        cleaned = tok.strip()
        if len(cleaned) < 4:
            flags.append(f"short_command_token_risk:{cleaned}")
        if cleaned.lower() in {".exe", "windows", "system32", "users", "http", "true", "false"}:
            flags.append(f"generic_command_token:{cleaned}")

    return flags


def _count_baseline_matches(rule: DynamicSigmaRule, baseline_events: list[tuple[dict[str, str], int]]) -> int:
    return sum(1 for fields, eid in baseline_events if rule.matches_raw(fields, eid))


def _attempt_tighten_rule(
    rule: DynamicSigmaRule,
    attack_events: Iterable[Any],
) -> DynamicSigmaRule | None:
    """Tighten a broad candidate rule by adding parent/command/target selectors from attack events."""
    extra_parents: list[str] = list(rule.parent_image_contains)
    extra_cmds: list[str] = list(rule.command_line_contains)
    extra_targets: list[str] = list(rule.target_object_contains)

    for ev in attack_events:
        fields, _ = _extract_fields_and_eid(ev)
        parent = fields.get("ParentProcessName") or fields.get("ParentImage") or ""
        if parent:
            p_name = Path(parent).name.lower()
            if p_name and p_name not in [p.lower() for p in extra_parents]:
                extra_parents.append(p_name)

        cmd = fields.get("CommandLine") or fields.get("ScriptBlockText") or ""
        for tok in extract_salient_command_tokens(cmd):
            if tok.lower() not in [c.lower() for c in extra_cmds]:
                extra_cmds.append(tok)

        tobj = fields.get("TargetObject") or fields.get("TaskName") or fields.get("ServiceName") or ""
        if tobj and len(tobj) >= 6:
            snippet = tobj.strip()[-60:]
            if snippet.lower() not in [t.lower() for t in extra_targets]:
                extra_targets.append(snippet)

    if (
        tuple(extra_parents) == rule.parent_image_contains
        and tuple(extra_cmds) == rule.command_line_contains
        and tuple(extra_targets) == rule.target_object_contains
    ):
        return None

    return DynamicSigmaRule(
        id=rule.id,
        title=rule.title,
        mitre_technique=rule.mitre_technique,
        tactic=rule.tactic,
        level=rule.level,
        event_ids=rule.event_ids,
        image_contains=rule.image_contains,
        parent_image_contains=tuple(extra_parents[:2]),
        command_line_contains=tuple(extra_cmds[:3]),
        target_object_contains=tuple(extra_targets[:2]),
        source=rule.source,
        created_from_case=rule.created_from_case,
        description=f"{rule.description} [Auto-tightened by sigma_rule_validator]",
    )


def validate_dynamic_sigma_rule(
    rule: DynamicSigmaRule,
    *,
    baseline_events: Iterable[Any] = (),
    existing_rules: Mapping[str, DynamicSigmaRule] | Iterable[DynamicSigmaRule] = (),
    attack_events: Iterable[Any] = (),
    max_allowed_fpr: float = 0.0,
) -> SigmaValidationReport:
    """Validate an AI-generated Sigma rule against clean baseline events & anti-poisoning checks."""
    # 1. Deduplication check against existing rules
    existing_list = (
        list(existing_rules.values())
        if isinstance(existing_rules, Mapping)
        else list(existing_rules)
    )
    cand_sig = _rule_signature(rule)
    for ex in existing_list:
        if ex.id != rule.id and _rule_signature(ex) == cand_sig:
            return SigmaValidationReport(
                rule_id=rule.id,
                approved_for_hot_reload=False,
                status="duplicate_skipped",
                baseline_events_tested=0,
                projected_fp_count=0,
                projected_fpr=0.0,
                max_allowed_fpr=max_allowed_fpr,
                is_duplicate=True,
                duplicate_of=ex.id,
                rationale=f"Luật '{rule.id}' trùng chữ ký kỹ thuật với luật đã tồn tại '{ex.id}'; bỏ qua để tránh phình tập luật.",
            )

    # 2. Anti-poisoning & over-broad selector check
    poisoning_flags = _check_anti_poisoning(rule)

    # 3. Backtesting against clean baseline events
    normalized_baseline = [_extract_fields_and_eid(ev) for ev in baseline_events]
    total_base = len(normalized_baseline)
    fp_count = _count_baseline_matches(rule, normalized_baseline) if total_base > 0 else 0
    fpr = (fp_count / total_base) if total_base > 0 else 0.0

    # If overly broad OR causes FP on baseline, attempt automatic tightening using attack events
    if (poisoning_flags or fpr > max_allowed_fpr) and attack_events:
        tightened = _attempt_tighten_rule(rule, attack_events)
        if tightened is not None:
            t_flags = _check_anti_poisoning(tightened)
            t_fp = _count_baseline_matches(tightened, normalized_baseline) if total_base > 0 else 0
            t_fpr = (t_fp / total_base) if total_base > 0 else 0.0
            if not t_flags and t_fpr <= max_allowed_fpr:
                return SigmaValidationReport(
                    rule_id=rule.id,
                    approved_for_hot_reload=True,
                    status="tightened_and_approved",
                    baseline_events_tested=total_base,
                    projected_fp_count=t_fp,
                    projected_fpr=t_fpr,
                    max_allowed_fpr=max_allowed_fpr,
                    poisoning_flags=tuple(poisoning_flags),
                    tightened_rule=tightened,
                    rationale=(
                        f"Luật ban đầu quá rộng (FP={fp_count}/{total_base}); "
                        f"Skill sigma_rule_validator đã tự siết selector thành công (FP sau siết={t_fp}/{total_base}, FPR={t_fpr:.2%}) và phê duyệt nạp nóng."
                    ),
                )

    if poisoning_flags and (
        "selector_empty_matches_entire_event_id" in poisoning_flags
        or any(f.startswith("overbroad_common_binary_without_context") for f in poisoning_flags)
    ):
        return SigmaValidationReport(
            rule_id=rule.id,
            approved_for_hot_reload=False,
            status="rejected_poisoning",
            baseline_events_tested=total_base,
            projected_fp_count=fp_count,
            projected_fpr=fpr,
            max_allowed_fpr=max_allowed_fpr,
            poisoning_flags=tuple(poisoning_flags),
            rationale=(
                f"Từ chối nạp nóng để chống Rule Poisoning / bão FP: {', '.join(poisoning_flags)}. "
                f"Backtest trên {total_base} sự kiện sạch ghi nhận {fp_count} FP (FPR={fpr:.2%})."
            ),
        )

    if total_base > 0 and fpr > max_allowed_fpr:
        return SigmaValidationReport(
            rule_id=rule.id,
            approved_for_hot_reload=False,
            status="pending_human_review",
            baseline_events_tested=total_base,
            projected_fp_count=fp_count,
            projected_fpr=fpr,
            max_allowed_fpr=max_allowed_fpr,
            poisoning_flags=tuple(poisoning_flags),
            rationale=(
                f"Chuyển vào hàng đợi pending_human_review: luật gây {fp_count}/{total_base} cảnh báo giả "
                f"(Projected FPR={fpr:.2%} > ngưỡng {max_allowed_fpr:.2%}) khi chạy đối chứng trên Baseline sạch."
            ),
        )

    return SigmaValidationReport(
        rule_id=rule.id,
        approved_for_hot_reload=True,
        status="approved_hot_reload",
        baseline_events_tested=total_base,
        projected_fp_count=fp_count,
        projected_fpr=fpr,
        max_allowed_fpr=max_allowed_fpr,
        poisoning_flags=tuple(poisoning_flags),
        rationale=(
            f"Đã kiểm chứng an toàn trên {total_base} sự kiện Baseline sạch (FP={fp_count}, FPR={fpr:.2%}); "
            "không có dấu hiệu đầu độc luật (anti-poisoning pass). Phê duyệt nạp nóng."
        ),
    )


def run_sigma_rule_validator_skill(
    *,
    rule: DynamicSigmaRule | None = None,
    events: Iterable[Any] = (),
    baseline_events: Iterable[Any] = (),
    existing_rules: Mapping[str, DynamicSigmaRule] | Iterable[DynamicSigmaRule] = (),
    max_allowed_fpr: float = 0.0,
) -> dict[str, Any]:
    """Skill entry point invoked by the AI Agent during ReAct or rule self-evolution."""
    if rule is None:
        # Validate all currently loaded dynamic rules against baseline if no specific rule was supplied
        rules_to_check = (
            list(existing_rules.values())
            if isinstance(existing_rules, Mapping)
            else list(existing_rules)
        )
        reports = [
            validate_dynamic_sigma_rule(
                r,
                baseline_events=baseline_events,
                existing_rules=[other for other in rules_to_check if other.id != r.id],
                attack_events=events,
                max_allowed_fpr=max_allowed_fpr,
            ).to_dict()
            for r in rules_to_check
        ]
        flagged = [rep for rep in reports if not rep["approved_for_hot_reload"]]
        return {
            "skill": "sigma_rule_validator",
            "rules_audited": len(reports),
            "flagged_rules_count": len(flagged),
            "reports": reports[:10],
            "risk_boost": 0,
            "mitre_techniques": [],
        }

    report = validate_dynamic_sigma_rule(
        rule,
        baseline_events=baseline_events,
        existing_rules=existing_rules,
        attack_events=events,
        max_allowed_fpr=max_allowed_fpr,
    )
    return {
        "skill": "sigma_rule_validator",
        "validation": report.to_dict(),
        "approved_for_hot_reload": report.approved_for_hot_reload,
        "risk_boost": 0,
        "mitre_techniques": [rule.mitre_technique] if rule.mitre_technique else [],
    }
