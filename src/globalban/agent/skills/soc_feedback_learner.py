"""Skill 6: Human-in-the-Loop SOC Feedback & Scoped Exception Learner.

Enables the AI Agent to genuinely learn analyst-approved operational exceptions
(e.g., an authorized IT backup script running at 02:00 on Sundays) without
corrupting the UEBA baseline or opening security blind spots:
1. Scoped to ``(host, username, parent_image, image, command_pattern)``.
2. Enforces automatic TTL expiration (default 30 days).
3. Records every exception creation, match, and revocation to the tamper-evident
   SHA-256 ``AuditLogger``.
4. Hard Security Invariant: STRICTLY refuses to create or apply suppressions for
   critical non-suppressible indicators (Event 1102 log clear, Event 4719 audit
   tamper, LSASS dump / Sysmon 10, Mimikatz, T1003.001, T1070.001, T1562.002).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from globalban.audit.logger import AuditLogger
from globalban.models.events import WindowsEvent

# Hard Security Invariants: NEVER allow SOC feedback to suppress critical evasion/credential attacks
_NON_SUPPRESSIBLE_EVENT_IDS = frozenset({1102, 4719, 10})
_NON_SUPPRESSIBLE_MITRE = frozenset({"T1003", "T1003.001", "T1070.001", "T1562.002"})
_NON_SUPPRESSIBLE_KEYWORDS = (
    "lsass",
    "comsvcs.dll",
    "minidump",
    "mimikatz",
    "sekurlsa",
    "wevtutil",
    "clear-eventlog",
    "ntds.dit",
)


@dataclass(frozen=True, slots=True)
class ScopedExceptionRule:
    exception_id: str
    host: str
    username: str
    image: str
    parent_image: str
    command_pattern: str
    reason: str
    analyst: str
    created_at: str
    expires_at: str
    revoked: bool = False

    def is_active(self, now: datetime | None = None) -> bool:
        if self.revoked:
            return False
        ref = now or datetime.now(timezone.utc)
        try:
            exp = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            return ref <= exp
        except ValueError:
            return False

    def matches_event(self, ev_dict: Mapping[str, Any]) -> bool:
        if self.host and self.host != "*" and self.host.lower() != str(ev_dict.get("host") or "").lower():
            return False
        if self.username and self.username != "*" and self.username.lower() != str(ev_dict.get("username") or "").lower():
            return False
        exe_val = str(ev_dict.get("executable") or "").lower()
        if self.image and self.image != "*" and self.image.lower() not in exe_val:
            return False
        parent_val = str(ev_dict.get("parent_executable") or "").lower()
        if self.parent_image and self.parent_image != "*" and self.parent_image.lower() not in parent_val:
            return False
        cmd_val = str(ev_dict.get("command_line") or "").lower()
        if self.command_pattern and self.command_pattern != "*" and self.command_pattern.lower() not in cmd_val:
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "exception_id": self.exception_id,
            "host": self.host,
            "username": self.username,
            "image": self.image,
            "parent_image": self.parent_image,
            "command_pattern": self.command_pattern,
            "reason": self.reason,
            "analyst": self.analyst,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "revoked": self.revoked,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ScopedExceptionRule:
        return cls(
            exception_id=str(data.get("exception_id") or ""),
            host=str(data.get("host") or "*"),
            username=str(data.get("username") or "*"),
            image=str(data.get("image") or "*"),
            parent_image=str(data.get("parent_image") or "*"),
            command_pattern=str(data.get("command_pattern") or "*"),
            reason=str(data.get("reason") or ""),
            analyst=str(data.get("analyst") or "soc-analyst"),
            created_at=str(data.get("created_at") or ""),
            expires_at=str(data.get("expires_at") or ""),
            revoked=bool(data.get("revoked", False)),
        )


def _is_non_suppressible_text(text: str) -> str | None:
    lower = (text or "").lower()
    for kw in _NON_SUPPRESSIBLE_KEYWORDS:
        if kw in lower:
            return kw
    return None


def _normalize_event_for_match(ev: Any) -> dict[str, Any]:
    if isinstance(ev, WindowsEvent):
        fields = ev.fields
        return {
            "event_id": ev.event_id,
            "host": ev.host or "",
            "username": ev.username or fields.get("SubjectUserName") or fields.get("TargetUserName") or "",
            "executable": ev.executable or fields.get("NewProcessName") or fields.get("Image") or "",
            "parent_executable": fields.get("ParentImage") or fields.get("ParentProcessName") or "",
            "command_line": ev.command_line or fields.get("CommandLine") or fields.get("ScriptBlockText") or "",
        }
    if isinstance(ev, Mapping):
        fields = ev.get("fields") or {}
        return {
            "event_id": int(ev.get("event_id", 0) or 0),
            "host": str(ev.get("host") or ""),
            "username": str(
                ev.get("username")
                or (fields.get("SubjectUserName") if isinstance(fields, Mapping) else "")
                or (fields.get("TargetUserName") if isinstance(fields, Mapping) else "")
                or ""
            ),
            "executable": str(
                ev.get("executable")
                or (fields.get("NewProcessName") if isinstance(fields, Mapping) else "")
                or (fields.get("Image") if isinstance(fields, Mapping) else "")
                or ""
            ),
            "parent_executable": str(
                ev.get("parent_executable")
                or (fields.get("ParentImage") if isinstance(fields, Mapping) else "")
                or (fields.get("ParentProcessName") if isinstance(fields, Mapping) else "")
                or ""
            ),
            "command_line": str(
                ev.get("command_line")
                or ev.get("detail")
                or (fields.get("CommandLine") if isinstance(fields, Mapping) else "")
                or (fields.get("ScriptBlockText") if isinstance(fields, Mapping) else "")
                or ""
            ),
        }
    return {"event_id": 0, "host": "", "username": "", "executable": "", "parent_executable": "", "command_line": ""}


class SOCFeedbackLearner:
    """Persistent, TTL-scoped, tamper-audited exception store for Human-in-the-Loop learning."""

    def __init__(
        self,
        store_path: str | Path = "globalban-soc-exceptions.jsonl",
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self._store_path = Path(store_path)
        self._audit_logger = audit_logger

    def _load_all(self) -> dict[str, ScopedExceptionRule]:
        rules: dict[str, ScopedExceptionRule] = {}
        if not self._store_path.exists():
            return rules
        try:
            for line in self._store_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(data, dict) and data.get("exception_id"):
                    rule = ScopedExceptionRule.from_dict(data)
                    rules[rule.exception_id] = rule
        except OSError:
            return rules
        return rules

    def _append(self, rule: ScopedExceptionRule) -> None:
        self._store_path.parent.mkdir(parents=True, exist_ok=True)
        with self._store_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rule.to_dict(), ensure_ascii=False) + "\n")

    def add_exception(
        self,
        *,
        host: str,
        username: str,
        image: str = "*",
        parent_image: str = "*",
        command_pattern: str = "*",
        reason: str,
        analyst: str = "soc-analyst",
        ttl_days: int = 30,
        mitre_technique: str = "",
    ) -> tuple[ScopedExceptionRule | None, str]:
        """Register a new TTL-scoped benign exception approved by a SOC analyst."""
        if ttl_days <= 0 or ttl_days > 180:
            return None, "TTL phải nằm trong khoảng 1 đến 180 ngày để đảm bảo an toàn."

        # Require concrete scope (cannot create global wildcard exception)
        if (not host or host == "*") and (not username or username == "*"):
            return None, "Từ chối tạo ngoại lệ toàn cục (*/*): bắt buộc chỉ định rõ Host hoặc Username."
        if (not image or image == "*") and (not command_pattern or command_pattern == "*"):
            return None, "Từ chối tạo ngoại lệ quá rộng: bắt buộc chỉ định rõ tiến trình (image) hoặc mẫu dòng lệnh (command_pattern)."

        # Enforce hard non-suppressible security invariants
        if mitre_technique.upper() in _NON_SUPPRESSIBLE_MITRE:
            return None, f"BỊ CHẶN BỞI CHÍNH SÁCH AN NINH: Không được phép miễn trừ kỹ thuật mức Critical '{mitre_technique}'."

        for field_val in (image, parent_image, command_pattern):
            blocked_kw = _is_non_suppressible_text(field_val)
            if blocked_kw:
                return None, f"BỊ CHẶN BỞI CHÍNH SÁCH AN NINH: Không được phép tạo ngoại lệ chứa chỉ báo tối nguy hiểm '{blocked_kw}'."

        now = datetime.now(timezone.utc)
        rule = ScopedExceptionRule(
            exception_id=f"EXC-{uuid.uuid4().hex[:10].upper()}",
            host=host.strip(),
            username=username.strip(),
            image=image.strip() or "*",
            parent_image=parent_image.strip() or "*",
            command_pattern=command_pattern.strip() or "*",
            reason=reason.strip(),
            analyst=analyst.strip() or "soc-analyst",
            created_at=now.isoformat(),
            expires_at=(now + timedelta(days=ttl_days)).isoformat(),
            revoked=False,
        )
        self._append(rule)
        if self._audit_logger is not None:
            self._audit_logger.record("soc_exception.created", **rule.to_dict())
        return rule, f"Đã lưu ngoại lệ có thời hạn ({ttl_days} ngày): {rule.exception_id}"

    def revoke_exception(self, exception_id: str, *, analyst: str = "soc-analyst") -> bool:
        rules = self._load_all()
        existing = rules.get(exception_id)
        if existing is None or existing.revoked:
            return False
        revoked_rule = ScopedExceptionRule(
            exception_id=existing.exception_id,
            host=existing.host,
            username=existing.username,
            image=existing.image,
            parent_image=existing.parent_image,
            command_pattern=existing.command_pattern,
            reason=f"{existing.reason} [REVOKED by {analyst}]",
            analyst=existing.analyst,
            created_at=existing.created_at,
            expires_at=existing.expires_at,
            revoked=True,
        )
        self._append(revoked_rule)
        if self._audit_logger is not None:
            self._audit_logger.record("soc_exception.revoked", exception_id=exception_id, analyst=analyst)
        return True

    def list_active_exceptions(self, now: datetime | None = None) -> list[ScopedExceptionRule]:
        return [r for r in self._load_all().values() if r.is_active(now=now)]

    def evaluate_events(
        self,
        events: Iterable[Any],
        *,
        mitre_techniques: Iterable[str] = (),
        has_critical_sigma: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Check if observed events match an active SOC-approved exception while respecting non-suppressible invariants."""
        norm_events = [_normalize_event_for_match(ev) for ev in events]
        mitre_upper = {str(m).upper() for m in mitre_techniques}

        # Hard Security Invariant: NEVER suppress critical events
        if has_critical_sigma or bool(mitre_upper & _NON_SUPPRESSIBLE_MITRE):
            return {
                "skill": "soc_feedback_learner",
                "suppressed": False,
                "blocked_by_invariant": True,
                "reason": "Sự kiện thuộc nhóm Critical bất khả miễn trừ (Log Clear / LSASS / Critical Sigma); bỏ qua mọi ngoại lệ SOC.",
                "matched_exceptions": [],
                "active_exceptions_count": len(self.list_active_exceptions(now=now)),
                "risk_boost": 0,
                "mitre_techniques": [],
            }

        for ev in norm_events:
            if ev["event_id"] in _NON_SUPPRESSIBLE_EVENT_IDS:
                return {
                    "skill": "soc_feedback_learner",
                    "suppressed": False,
                    "blocked_by_invariant": True,
                    "reason": f"EventID {ev['event_id']} thuộc danh mục bất khả miễn trừ; không áp dụng ngoại lệ SOC.",
                    "matched_exceptions": [],
                    "active_exceptions_count": len(self.list_active_exceptions(now=now)),
                    "risk_boost": 0,
                    "mitre_techniques": [],
                }
            blocked_kw = _is_non_suppressible_text(f"{ev['executable']} {ev['command_line']}")
            if blocked_kw:
                return {
                    "skill": "soc_feedback_learner",
                    "suppressed": False,
                    "blocked_by_invariant": True,
                    "reason": f"Chứa chỉ báo tối nguy hiểm '{blocked_kw}'; không áp dụng ngoại lệ SOC.",
                    "matched_exceptions": [],
                    "active_exceptions_count": len(self.list_active_exceptions(now=now)),
                    "risk_boost": 0,
                    "mitre_techniques": [],
                }

        active_rules = self.list_active_exceptions(now=now)
        matched_rules: list[dict[str, Any]] = []
        for rule in active_rules:
            if norm_events and all(rule.matches_event(ev) for ev in norm_events):
                matched_rules.append(rule.to_dict())
                if self._audit_logger is not None:
                    self._audit_logger.record(
                        "soc_exception.matched",
                        exception_id=rule.exception_id,
                        host=rule.host,
                        username=rule.username,
                    )

        return {
            "skill": "soc_feedback_learner",
            "suppressed": bool(matched_rules),
            "blocked_by_invariant": False,
            "matched_exceptions": matched_rules,
            "active_exceptions_count": len(active_rules),
            "reason": (
                f"Khớp ngoại lệ đã được SOC phê duyệt ({matched_rules[0]['exception_id']}: {matched_rules[0]['reason']})"
                if matched_rules
                else "Không khớp ngoại lệ SOC đang hiệu lực."
            ),
            "risk_boost": 0,
            "mitre_techniques": [],
        }


def run_soc_feedback_learner_skill(
    *,
    events: Iterable[Any] = (),
    store_path: str | Path = "globalban-soc-exceptions.jsonl",
    audit_logger: AuditLogger | None = None,
    mitre_techniques: Iterable[str] = (),
    has_critical_sigma: bool = False,
) -> dict[str, Any]:
    """Skill entry point for checking events against SOC-approved TTL-scoped exceptions."""
    learner = SOCFeedbackLearner(store_path=store_path, audit_logger=audit_logger)
    return learner.evaluate_events(
        events,
        mitre_techniques=mitre_techniques,
        has_critical_sigma=has_critical_sigma,
    )
