"""End-to-end verification of active mitigation (dry_run=False) and rollback on Windows Defender Firewall."""

from __future__ import annotations

from datetime import datetime, timezone
from ipaddress import ip_address
from subprocess import CompletedProcess

import pytest

from globalban.actions.block_ip import IPBlocker
from globalban.actions.enforcer import ActionEnforcer
from globalban.agent.tools import build_investigative_registry
from globalban.audit.logger import AuditLogger
from globalban.audit.rollback import RollbackManager
from globalban.config import ActionsConfig
from globalban.models.events import WindowsEvent
from globalban.policy.gate import PolicyGate
from globalban.policy.guard import PolicyGuard


def test_e2e_live_firewall_block_and_rollback_with_operator_approval(monkeypatch, tmp_path):
    """Simulate an entire end-to-end workflow at dry_run=False with operator approval and rollback."""
    active_firewall_rules: dict[str, dict[str, str]] = {}
    executed_commands: list[list[str]] = []

    def fake_windows_defender_firewall_cli(command: list[str], **kwargs) -> CompletedProcess:
        executed_commands.append(list(command))
        cmd_str = " ".join(command)
        # netsh advfirewall firewall add rule name=GlobalBan-AutoBlock-<ip> dir=in action=block remoteip=<ip> enable=yes
        if command[:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]:
            rule_name = next((p.split("=", 1)[1] for p in command if p.startswith("name=")), "")
            remote_ip = next((p.split("=", 1)[1] for p in command if p.startswith("remoteip=")), "")
            active_firewall_rules[rule_name] = {
                "dir": "in",
                "action": "block",
                "remoteip": remote_ip,
                "enable": "yes",
            }
            return CompletedProcess(command, 0, stdout="Ok.\n", stderr="")

        # netsh advfirewall firewall delete rule name=GlobalBan-AutoBlock-<ip>
        if command[:5] == ["netsh", "advfirewall", "firewall", "delete", "rule"]:
            rule_name = next((p.split("=", 1)[1] for p in command if p.startswith("name=")), "")
            if rule_name in active_firewall_rules:
                del active_firewall_rules[rule_name]
                return CompletedProcess(command, 0, stdout="\nDeleted 1 rule(s).\nOk.\n", stderr="")
            return CompletedProcess(command, 1, stdout="\nNo rules match the specified criteria.\n", stderr="")

        # net user <username> /active:no
        if command[:2] == ["net", "user"] and "/active:no" in command:
            active_firewall_rules[f"USER_LOCK:{command[2]}"] = {"status": "disabled"}
            return CompletedProcess(command, 0, stdout="The command completed successfully.\n", stderr="")

        return CompletedProcess(command, 0, stdout=f"Executed: {cmd_str}", stderr="")

    monkeypatch.setattr("globalban.actions.block_ip.subprocess.run", fake_windows_defender_firewall_cli)
    monkeypatch.setattr("globalban.actions.enforcer.subprocess.run", fake_windows_defender_firewall_cli)

    actions_cfg = ActionsConfig(dry_run=False)
    blocker = IPBlocker(
        command_template=actions_cfg.firewall_command,
        rollback_command_template=actions_cfg.rollback_command,
        dry_run=actions_cfg.dry_run,
    )
    guard = PolicyGuard(allowlist=("127.0.0.1", "::1"), block_private_addresses=True)
    gate = PolicyGate(policy=guard, minimum_risk_score=80)
    rollback_mgr = RollbackManager(blocker=blocker, ttl_seconds=3600)
    enforcer = ActionEnforcer(blocker=blocker, gate=gate, rollback_manager=rollback_mgr)
    audit = AuditLogger(tmp_path / "e2e-audit.jsonl")

    attacker_ip = ip_address("198.41.0.4")
    rule_name = f"GlobalBan-AutoBlock-{attacker_ip}"

    # 1. Without operator approval, PolicyGate must block execution
    unapproved = enforcer.block_ip(attacker_ip, risk_score=95, approved=False)
    assert unapproved.decision.allowed is False
    assert unapproved.decision.status == "approval_required"
    assert rule_name not in active_firewall_rules

    # 2. With operator approval on UI (approved=True, dry_run=False), rule is created on Windows Defender Firewall
    approved_enf = enforcer.block_ip(attacker_ip, risk_score=95, approved=True)
    assert approved_enf.decision.allowed is True
    assert approved_enf.result is not None
    assert approved_enf.result.blocked is True
    assert rule_name in active_firewall_rules
    assert active_firewall_rules[rule_name]["remoteip"] == "198.41.0.4"

    audit.record(
        "ip_blocked",
        target=str(attacker_ip),
        rule_name=rule_name,
        dry_run=False,
        approved=True,
        command=list(approved_enf.result.command),
    )

    # Verify TTL action record is registered in RollbackManager
    active_records = rollback_mgr.active_records()
    assert len(active_records) == 1
    assert active_records[0].address == attacker_ip

    # 3. Rollback without approval must fail
    with pytest.raises(PermissionError, match="explicit approval is required"):
        enforcer.rollback_ip(attacker_ip, approved=False)
    assert rule_name in active_firewall_rules

    # 4. Operator approves rollback -> rule is deleted from Windows Defender Firewall and initial state restored
    rollback_res = enforcer.rollback_ip(attacker_ip, approved=True)
    assert rollback_res.blocked is True
    assert "Deleted 1 rule(s)" in rollback_res.message
    assert rule_name not in active_firewall_rules
    assert len(rollback_mgr.active_records()) == 0

    audit.record(
        "ip_rollback_executed",
        target=str(attacker_ip),
        rule_name=rule_name,
        dry_run=False,
        approved=True,
        command=list(rollback_res.command),
    )

    # 5. Also test tool-registry integration (action_enforcer & audit_rollback_manager tools)
    win_ev = WindowsEvent(
        timestamp=datetime(2026, 11, 30, 2, 15, tzinfo=timezone.utc),
        event_id=4720,
        provider="Microsoft-Windows-Security-Auditing",
        host="LAB-WIN11-VM",
        fields={"TargetUserName": "hacker_backdoor", "IpAddress": "1.1.1.1"},
    )
    registry = build_investigative_registry(events=(win_ev,), enforcer=enforcer)

    # Invoke action_enforcer tool with explicit approval
    tool_block = registry.invoke(
        "action_enforcer",
        {"action_type": "block_ip", "target": "1.1.1.1", "risk_score": 95},
        approved=True,
    )
    assert tool_block.ok is True
    assert tool_block.output["status"] == "executed"
    assert "GlobalBan-AutoBlock-1.1.1.1" in active_firewall_rules

    # Invoke audit_rollback_manager tool with explicit approval
    tool_rb = registry.invoke(
        "audit_rollback_manager",
        {"record_id": "1.1.1.1"},
        approved=True,
    )
    assert tool_rb.ok is True
    assert tool_rb.output["rolled_back"] is True
    assert "GlobalBan-AutoBlock-1.1.1.1" not in active_firewall_rules
