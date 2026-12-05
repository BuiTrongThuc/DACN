"""Modular Cybersecurity Skill Registry & Dynamic Progressive-Disclosure Router for GlobalBan AI Agent.

Implements 7 specialized, deterministic-first cybersecurity skills designed for
100% Local AI (7B/8B + 3B models):
1. ``sigma_rule_validator`` — Backtesting & anti-poisoning validation for auto-generated Dynamic Sigma rules.
2. ``script_deobfuscator`` — Multi-layer PowerShell/CMD de-obfuscation (backticks, carets, concat, -f, [char[]], Base64/GZip/Deflate/XOR) & IOC extraction.
3. ``process_lineage_forensics`` — ProcessTree ancestry reconstruction, abnormal parent-child detection, path masquerading, typosquatting, double extensions.
4. ``network_c2_analyzer`` — C2 Beaconing periodicity (CV/jitter), DNS Tunneling/DGA Shannon entropy, and 100% offline local IOC enrichment.
5. ``ad_lateral_hunter`` — Sysmon 10 LSASS GrantedAccess/CallTrace forensics, Lateral Movement chains (4624/4648/5140/5145/7045), Kerberoasting (4769), WMI (19/20/21) & IFEO (13).
6. ``soc_feedback_learner`` — Human-in-the-Loop TTL-scoped SOC exception memory with hard non-suppressible critical security invariants.
7. ``dfir_timeline_exporter`` — Chronological DFIR Attack Timeline (Mermaid), MITRE ATT&CK Navigator v4.5 Layer JSON, and STIX 2.1 IOC Bundle export.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from globalban.agent.skills.ad_lateral_hunter import run_ad_lateral_hunter_skill
from globalban.agent.skills.dfir_timeline_exporter import (
    build_attack_timeline,
    build_mitre_navigator_layer,
    build_stix_ioc_bundle,
    render_mermaid_timeline,
    run_dfir_timeline_exporter_skill,
)
from globalban.agent.skills.network_c2_analyzer import run_network_c2_analyzer_skill
from globalban.agent.skills.process_lineage_forensics import run_process_lineage_forensics_skill
from globalban.agent.skills.script_deobfuscator import (
    DeobfuscationResult,
    deobfuscate_command,
    run_script_deobfuscator_skill,
)
from globalban.agent.skills.sigma_rule_validator import (
    SigmaValidationReport,
    run_sigma_rule_validator_skill,
    validate_dynamic_sigma_rule,
)
from globalban.agent.skills.soc_feedback_learner import (
    SOCFeedbackLearner,
    ScopedExceptionRule,
    run_soc_feedback_learner_skill,
)
from globalban.audit.logger import AuditLogger
from globalban.models.events import WindowsEvent


@dataclass(frozen=True, slots=True)
class SkillSpec:
    name: str
    title: str
    description: str
    category: str
    parameters_hint: str = "{}"


@dataclass(frozen=True, slots=True)
class SkillResult:
    skill: str
    ok: bool
    output: dict[str, Any]
    error: str | None = None


SKILL_SPECS: tuple[SkillSpec, ...] = (
    SkillSpec(
        name="sigma_rule_validator",
        title="Sigma Rule Backtesting & Anti-Poisoning Validator",
        description="Backtest auto-generated Dynamic Sigma rules against clean baseline events, prevent rule poisoning, deduplicate, and tighten over-broad selectors",
        category="detection_engineering",
        parameters_hint='{"max_allowed_fpr": 0.0}',
    ),
    SkillSpec(
        name="script_deobfuscator",
        title="Multi-Layer PowerShell & CMD De-obfuscator",
        description="Unwrap multi-layer obfuscation (backticks, CMD carets, concat, -f format, [char[]], nested Base64, GZip/Deflate, XOR) and extract IOCs & semantic intent",
        category="malware_and_script_analysis",
        parameters_hint='{"command_line": "optional_command_override"}',
    ),
    SkillSpec(
        name="process_lineage_forensics",
        title="Process Lineage & Masquerading Forensics",
        description="Reconstruct parent-child ancestry trees and detect Office/WMI->Shell chains, path masquerading (T1036.005), typosquatting (scvhost/lssas), and double extensions",
        category="endpoint_forensics",
        parameters_hint="{}",
    ),
    SkillSpec(
        name="network_c2_analyzer",
        title="Network C2 Beaconing & DNS Tunneling Analyzer",
        description="Detect periodic C2 Beaconing via interval CV/jitter (Sysmon 3/5156), DNS Tunneling/DGA via Shannon entropy (Sysmon 22), and offline local IOC matches",
        category="network_threat_hunting",
        parameters_hint='{"min_beacon_connections": 4, "max_beacon_cv": 0.25}',
    ),
    SkillSpec(
        name="ad_lateral_hunter",
        title="AD Credential Access, Lateral Movement & Persistence Hunter",
        description="Hunt Sysmon 10 LSASS GrantedAccess/CallTrace, Lateral Movement (4624/4648/5140/5145/7045), Kerberoasting (4769 RC4), WMI Subscriptions (19-21), and IFEO Hijack",
        category="active_directory_hunting",
        parameters_hint="{}",
    ),
    SkillSpec(
        name="soc_feedback_learner",
        title="Human-in-the-Loop SOC Exception Learner",
        description="Check observed events against TTL-scoped SOC-approved benign exceptions while strictly enforcing non-suppressible critical security invariants",
        category="continual_learning",
        parameters_hint="{}",
    ),
    SkillSpec(
        name="dfir_timeline_exporter",
        title="DFIR Timeline, MITRE Navigator & STIX 2.1 Exporter",
        description="Build chronological attack kill-chain timeline (Mermaid), export MITRE ATT&CK Navigator v4.5 Layer JSON and STIX 2.1 Lite IOC Bundle",
        category="dfir_reporting",
        parameters_hint='{"incident_name": "Windows-Incident", "risk_score": 85}',
    ),
)


class SkillRegistry:
    """Allowlisted registry of specialized cybersecurity skills callable by the AI Agent."""

    def __init__(self) -> None:
        self._skills: dict[str, tuple[SkillSpec, Callable[..., dict[str, Any]]]] = {}

    def register(self, spec: SkillSpec, handler: Callable[..., dict[str, Any]]) -> None:
        self._skills[spec.name] = (spec, handler)

    def specs(self) -> tuple[SkillSpec, ...]:
        return tuple(spec for spec, _ in self._skills.values())

    def has_skill(self, name: str) -> bool:
        clean = name[6:] if name.startswith("skill:") else name
        return clean in self._skills

    def invoke(self, name: str, arguments: Mapping[str, Any] | None = None) -> SkillResult:
        clean = name[6:] if name.startswith("skill:") else name
        entry = self._skills.get(clean)
        if entry is None:
            return SkillResult(clean, False, {}, f"skill is not registered: {clean}")
        _, handler = entry
        try:
            output = handler(**dict(arguments or {}))
            return SkillResult(clean, True, output)
        except (TypeError, ValueError, OSError, RuntimeError) as exc:
            return SkillResult(clean, False, {}, str(exc))


def select_relevant_skills(
    events: Iterable[Any],
    *,
    query: str = "",
    max_skills: int = 4,
) -> tuple[str, ...]:
    """Progressive-disclosure router: select only the 2-4 most relevant skills for an incident
    so the 7B/8B local LLM prompt stays concise and focused."""
    selected: list[str] = []
    q_lower = (query or "").lower()
    event_list = list(events)

    event_ids: set[int] = set()
    cmd_blob_parts: list[str] = []
    has_process_events = False

    for ev in event_list:
        if isinstance(ev, WindowsEvent):
            eid = ev.event_id
            fields = ev.fields
            cmd = ev.command_line or fields.get("CommandLine") or fields.get("ScriptBlockText") or ""
            exe = ev.executable or fields.get("NewProcessName") or fields.get("Image") or ""
        elif isinstance(ev, Mapping):
            eid = int(ev.get("event_id", 0) or 0)
            fields = ev.get("fields") or {}
            cmd = str(
                ev.get("command_line")
                or ev.get("detail")
                or (fields.get("CommandLine") if isinstance(fields, Mapping) else "")
                or (fields.get("ScriptBlockText") if isinstance(fields, Mapping) else "")
                or ""
            )
            exe = str(
                ev.get("executable")
                or (fields.get("NewProcessName") if isinstance(fields, Mapping) else "")
                or (fields.get("Image") if isinstance(fields, Mapping) else "")
                or ""
            )
        else:
            continue
        event_ids.add(eid)
        if eid in {1, 4688}:
            has_process_events = True
        if cmd:
            cmd_blob_parts.append(cmd)
        if exe:
            cmd_blob_parts.append(exe)

    cmd_blob = " ".join(cmd_blob_parts)
    cmd_lower = cmd_blob.lower()

    # Skill 2: Script De-obfuscator
    if (
        4104 in event_ids
        or any(tok in cmd_lower for tok in ("-enc", "encodedcommand", "frombase64", "gzipstream", "deflatestream", "-bxor", "[char[]]", "`", "^", "'+'", '"+"', " -f "))
        or any(kw in q_lower for kw in ("giải mã", "deobfuscate", "base64", "obfusc", "script", "powershell"))
    ):
        selected.append("script_deobfuscator")

    # Skill 3: Process Lineage & Masquerading Forensics
    if has_process_events or any(kw in q_lower for kw in ("phả hệ", "lineage", "masquerad", "giả mạo", "parent", "svchost", "process tree")):
        selected.append("process_lineage_forensics")

    # Skill 4: Network C2 Beaconing & DNS Tunneling
    if (event_ids & {3, 22, 5156}) or any(kw in q_lower for kw in ("beacon", "c2", "dns", "tunnel", "dga", "network", "mạng")):
        selected.append("network_c2_analyzer")

    # Skill 5: AD Credential Access, Lateral Movement & Advanced Persistence
    if (event_ids & {10, 13, 19, 20, 21, 4624, 4648, 4768, 4769, 5140, 5145, 7045}) or any(
        kw in q_lower for kw in ("lsass", "lateral", "kerberoast", "smb", "admin$", "psexec", "wmi", "ifeo")
    ):
        selected.append("ad_lateral_hunter")

    # Skill 1: Sigma Rule Validator
    if any(kw in q_lower for kw in ("sigma", "validate", "backtest", "poison", "luật", "rule")):
        selected.append("sigma_rule_validator")

    # Skill 6: SOC Feedback Learner
    if any(kw in q_lower for kw in ("ngoại lệ", "exception", "feedback", "miễn trừ", "suppress", "báo nhầm", "false positive")):
        selected.append("soc_feedback_learner")

    # Skill 7: DFIR Timeline & MITRE Navigator Exporter
    if any(kw in q_lower for kw in ("timeline", "dfir", "mermaid", "navigator", "stix", "xuất báo cáo", "export", "ioc")):
        selected.append("dfir_timeline_exporter")

    dedup = list(dict.fromkeys(selected))
    return tuple(dedup[:max_skills])


def render_skill_prompt_section(skill_names: Iterable[str]) -> str:
    """Render concise skill descriptions for progressive-disclosure injection into the ReAct prompt."""
    spec_map = {s.name: s for s in SKILL_SPECS}
    lines: list[str] = []
    for name in skill_names:
        spec = spec_map.get(name)
        if spec is not None:
            lines.append(f"- {spec.name}: {spec.description} | args={spec.parameters_hint}")
    return "\n".join(lines)


def build_skill_registry(
    *,
    events: Iterable[Any] = (),
    baseline_events: Iterable[Any] = (),
    existing_rules: Mapping[str, Any] | Iterable[Any] = (),
    soc_exception_path: str | Path = "globalban-soc-exceptions.jsonl",
    audit_logger: AuditLogger | None = None,
    ioc_feed_path: str | Path | None = None,
) -> SkillRegistry:
    """Build a wired SkillRegistry binding all 7 learned cybersecurity skills to the active investigation context."""
    event_list = list(events)
    base_list = list(baseline_events)
    registry = SkillRegistry()
    spec_map = {s.name: s for s in SKILL_SPECS}

    registry.register(
        spec_map["sigma_rule_validator"],
        lambda **kw: run_sigma_rule_validator_skill(
            rule=kw.get("rule"),
            events=event_list,
            baseline_events=kw.get("baseline_events", base_list),
            existing_rules=kw.get("existing_rules", existing_rules),
            max_allowed_fpr=float(kw.get("max_allowed_fpr", 0.0)),
        ),
    )
    registry.register(
        spec_map["script_deobfuscator"],
        lambda **kw: run_script_deobfuscator_skill(
            events=event_list,
            command_line=str(kw.get("command_line") or ""),
        ),
    )
    registry.register(
        spec_map["process_lineage_forensics"],
        lambda **kw: run_process_lineage_forensics_skill(events=event_list),
    )
    registry.register(
        spec_map["network_c2_analyzer"],
        lambda **kw: run_network_c2_analyzer_skill(
            events=event_list,
            ioc_feed_path=kw.get("ioc_feed_path", ioc_feed_path),
            min_beacon_connections=int(kw.get("min_beacon_connections", 4)),
            max_beacon_cv=float(kw.get("max_beacon_cv", 0.25)),
        ),
    )
    registry.register(
        spec_map["ad_lateral_hunter"],
        lambda **kw: run_ad_lateral_hunter_skill(events=event_list),
    )
    registry.register(
        spec_map["soc_feedback_learner"],
        lambda **kw: run_soc_feedback_learner_skill(
            events=event_list,
            store_path=kw.get("store_path", soc_exception_path),
            audit_logger=audit_logger,
            mitre_techniques=kw.get("mitre_techniques", ()),
            has_critical_sigma=bool(kw.get("has_critical_sigma", False)),
        ),
    )
    registry.register(
        spec_map["dfir_timeline_exporter"],
        lambda **kw: run_dfir_timeline_exporter_skill(
            events=event_list,
            incident_name=str(kw.get("incident_name") or "Windows-Incident"),
            mitre_techniques=kw.get("mitre_techniques", ()),
            risk_score=int(kw.get("risk_score", 85)),
            export_dir=kw.get("export_dir"),
        ),
    )
    return registry


__all__ = [
    "DeobfuscationResult",
    "SOCFeedbackLearner",
    "SKILL_SPECS",
    "ScopedExceptionRule",
    "SigmaValidationReport",
    "SkillRegistry",
    "SkillResult",
    "SkillSpec",
    "build_attack_timeline",
    "build_mitre_navigator_layer",
    "build_skill_registry",
    "build_stix_ioc_bundle",
    "deobfuscate_command",
    "render_mermaid_timeline",
    "render_skill_prompt_section",
    "run_ad_lateral_hunter_skill",
    "run_dfir_timeline_exporter_skill",
    "run_network_c2_analyzer_skill",
    "run_process_lineage_forensics_skill",
    "run_script_deobfuscator_skill",
    "run_sigma_rule_validator_skill",
    "run_soc_feedback_learner_skill",
    "select_relevant_skills",
    "validate_dynamic_sigma_rule",
]
