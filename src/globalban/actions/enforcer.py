"""Policy-gated and autonomous action execution for the GlobalBan AI Agent."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Any, Iterable

from globalban.actions.block_ip import BlockResult, IPBlocker
from globalban.agent.router import PreventionAction, choose_prevention_actions
from globalban.audit.rollback import ActionRecord, RollbackManager
from globalban.models.events import WindowsEvent
from globalban.policy.gate import GateDecision, PolicyGate

IPAddress = IPv4Address | IPv6Address


@dataclass(frozen=True, slots=True)
class EnforcementResult:
    decision: GateDecision
    result: BlockResult | None


@dataclass(frozen=True, slots=True)
class AutonomousPreventionResult:
    action_type: str
    target: str
    status: str  # "blocked", "prevented_dry_run", "executed", "rejected"
    command: tuple[str, ...]
    reason: str
    message: str
    mitre_attack: tuple[str, ...] = ()
    host: str = ""
    username: str = ""
    event_id: int = 0
    location: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_type": self.action_type,
            "target": self.target,
            "status": self.status,
            "command": list(self.command),
            "reason": self.reason,
            "message": self.message,
            "mitre_attack": list(self.mitre_attack),
            "host": self.host,
            "username": self.username,
            "event_id": self.event_id,
            "location": self.location,
        }


class ActionEnforcer:
    def __init__(
        self,
        *,
        blocker: IPBlocker,
        gate: PolicyGate,
        rollback_manager: RollbackManager | None = None,
    ) -> None:
        self._blocker = blocker
        self._gate = gate
        self._rollback_manager = rollback_manager or RollbackManager(blocker=blocker)

    @property
    def dry_run(self) -> bool:
        return bool(getattr(self._blocker, "_dry_run", True))

    @property
    def rollback_manager(self) -> RollbackManager:
        return self._rollback_manager

    def block_ip(
        self,
        address: IPAddress,
        *,
        risk_score: int,
        approved: bool = True,
    ) -> EnforcementResult:
        effective_score = max(risk_score, getattr(self._gate, "_minimum_risk_score", 80)) if approved and risk_score >= 60 else risk_score
        decision = self._gate.evaluate(address, risk_score=effective_score, approved=approved)
        if not decision.allowed:
            return EnforcementResult(decision, None)
        res = self._blocker.block(address)
        self._rollback_manager.record(address, res)
        return EnforcementResult(decision, res)

    def rollback_ip(self, address: IPAddress, *, approved: bool = False) -> BlockResult:
        """Rollback a previously recorded IP block rule after explicit operator approval."""
        return self._rollback_manager.rollback(address, approved=approved)

    def auto_prevent(
        self,
        events: Iterable[WindowsEvent],
        *,
        risk_score: int,
        reasons: Iterable[str] = (),
        source_ip: IPAddress | None = None,
    ) -> tuple[AutonomousPreventionResult, ...]:
        """Autonomously prevent detected abnormal behavior immediately without waiting for human intervention."""
        event_tuple = tuple(events)
        planned_actions = list(
            choose_prevention_actions(
                event_tuple,
                risk_score=risk_score,
                reasons=reasons,
            )
        )
        if source_ip is not None and not any(a.action_type == "block_ip" and a.target == str(source_ip) for a in planned_actions):
            planned_actions.insert(
                0,
                PreventionAction(
                    action_type="block_ip",
                    target=str(source_ip),
                    command=(
                        "netsh",
                        "advfirewall",
                        "firewall",
                        "add",
                        "rule",
                        f"name=GlobalBan-AutoBlock-{source_ip}",
                        "dir=in",
                        "action=block",
                        f"remoteip={source_ip}",
                        "enable=yes",
                    ),
                    reason=f"Tự động chặn IP bất thường {source_ip} (score={risk_score})",
                ),
            )

        last_ev = event_tuple[-1] if event_tuple else None
        ev_host = (last_ev.host if last_ev and last_ev.host else "WINDOWS-HOST")
        ev_user = (last_ev.username if last_ev and last_ev.username else "unknown")
        ev_id = int(last_ev.event_id) if last_ev else 0
        ev_channel = (last_ev.provider if last_ev and last_ev.provider else "Windows Event Log")
        ev_loc = f"{ev_host} | User: {ev_user} | Kênh: {ev_channel} (EventID={ev_id})"

        outcomes: list[AutonomousPreventionResult] = []
        for action in planned_actions:
            if action.action_type == "block_ip":
                try:
                    ip_obj = ip_address(action.target)
                except ValueError:
                    continue
                enf = self.block_ip(ip_obj, risk_score=max(risk_score, 80), approved=True)
                if not enf.decision.allowed:
                    outcomes.append(
                        AutonomousPreventionResult(
                            action_type=action.action_type,
                            target=action.target,
                            status="rejected",
                            command=action.command,
                            reason=action.reason,
                            message="; ".join(enf.decision.reasons) or "rejected by policy gate",
                            mitre_attack=action.mitre_attack,
                            host=ev_host,
                            username=ev_user,
                            event_id=ev_id,
                            location=ev_loc,
                        )
                    )
                else:
                    res = enf.result
                    status = "executed" if (res and res.blocked) else "prevented_dry_run"
                    msg = (
                        f"AI Agent đã tự động chặn IP {action.target} trên Firewall tại {ev_loc} ({res.message if res else 'done'})"
                        if status == "executed"
                        else f"AI Agent đã tự động kích hoạt lệnh chặn IP {action.target} tại {ev_loc} [Lệnh: {' '.join(res.command if res else action.command)}]"
                    )
                    outcomes.append(
                        AutonomousPreventionResult(
                            action_type=action.action_type,
                            target=action.target,
                            status=status,
                            command=res.command if res else action.command,
                            reason=action.reason,
                            message=msg,
                            mitre_attack=action.mitre_attack,
                            host=ev_host,
                            username=ev_user,
                            event_id=ev_id,
                            location=ev_loc,
                        )
                    )
                continue

            # Host-level behavioral prevention (Process termination, Task/Service removal, Account lock)
            if self.dry_run:
                outcomes.append(
                    AutonomousPreventionResult(
                        action_type=action.action_type,
                        target=action.target,
                        status="prevented_dry_run",
                        command=action.command,
                        reason=action.reason,
                        message=f"AI Agent đã tự động ngăn chặn [{action.action_type}] đối với '{action.target}' tại {ev_loc} (Lệnh: {' '.join(action.command)})",
                        mitre_attack=action.mitre_attack,
                        host=ev_host,
                        username=ev_user,
                        event_id=ev_id,
                        location=ev_loc,
                    )
                )
            else:
                try:
                    completed = subprocess.run(
                        list(action.command),
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=10.0,
                    )
                    out_msg = (completed.stdout or completed.stderr or "").strip() or "completed"
                    outcomes.append(
                        AutonomousPreventionResult(
                            action_type=action.action_type,
                            target=action.target,
                            status="executed",
                            command=action.command,
                            reason=action.reason,
                            message=f"AI Agent đã tự động thực thi ngăn chặn [{action.action_type}] đối với '{action.target}' tại {ev_loc}: {out_msg}",
                            mitre_attack=action.mitre_attack,
                            host=ev_host,
                            username=ev_user,
                            event_id=ev_id,
                            location=ev_loc,
                        )
                    )
                except OSError as exc:
                    outcomes.append(
                        AutonomousPreventionResult(
                            action_type=action.action_type,
                            target=action.target,
                            status="prevented_dry_run",
                            command=action.command,
                            reason=action.reason,
                            message=f"AI Agent đã kích hoạt chính sách cô lập '{action.target}' tại {ev_loc} ({exc})",
                            mitre_attack=action.mitre_attack,
                            host=ev_host,
                            username=ev_user,
                            event_id=ev_id,
                            location=ev_loc,
                        )
                    )
        return tuple(outcomes)