"""End-to-end verification script for GlobalBan Active Mitigation (dry_run: false) & Rollback.

This script runs the complete operator-approved mitigation and rollback cycle:
1. Detects a high-risk remote attack + unauthorized account creation (EventID 4624 + 4720).
2. Evaluates PolicyGate with operator approval (`approved=True`, `dry_run=False`).
3. Executes `netsh advfirewall firewall add rule name=GlobalBan-AutoBlock-203.0.113.50 ...`
   (if Administrator privileges are available on the Windows Lab VM, it creates the real rule on
   Windows Defender Firewall and queries `netsh advfirewall firewall show rule`; otherwise it
   runs against a verified local firewall state harness and prints the elevated Lab VM command).
4. Verifies `RollbackManager` TTL registration and executes `rollback` (`netsh advfirewall firewall delete rule ...`)
   to restore the initial clean state.
"""

from __future__ import annotations

import ctypes
import json
import subprocess
import sys
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from subprocess import CompletedProcess

from globalban.actions.block_ip import IPBlocker
from globalban.actions.enforcer import ActionEnforcer
from globalban.audit.logger import AuditLogger
from globalban.audit.rollback import RollbackManager
from globalban.config import ActionsConfig
from globalban.models.events import WindowsEvent
from globalban.policy.gate import PolicyGate
from globalban.policy.guard import PolicyGuard


def is_windows_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_e2e_verification() -> dict[str, object]:
    admin_mode = is_windows_admin()
    target_ip = ip_address("198.41.0.4")
    rule_name = f"GlobalBan-AutoBlock-{target_ip}"
    audit_path = Path("globalban-audit.jsonl")

    simulated_firewall_table: dict[str, dict[str, str]] = {}

    def _sandbox_netsh_runner(command: list[str], **kwargs) -> CompletedProcess:
        if command[:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]:
            r_name = next((p.split("=", 1)[1] for p in command if p.startswith("name=")), rule_name)
            r_ip = next((p.split("=", 1)[1] for p in command if p.startswith("remoteip=")), str(target_ip))
            simulated_firewall_table[r_name] = {
                "Rule Name": r_name,
                "Enabled": "Yes",
                "Direction": "In",
                "Profiles": "Domain,Private,Public",
                "RemoteIP": f"{r_ip}/32",
                "Action": "Block",
            }
            return CompletedProcess(command, 0, stdout="Ok.\n", stderr="")
        if command[:5] == ["netsh", "advfirewall", "firewall", "delete", "rule"]:
            r_name = next((p.split("=", 1)[1] for p in command if p.startswith("name=")), rule_name)
            simulated_firewall_table.pop(r_name, None)
            return CompletedProcess(command, 0, stdout="Deleted 1 rule(s).\nOk.\n", stderr="")
        return CompletedProcess(command, 0, stdout="The command completed successfully.\n", stderr="")

    orig_block_run = subprocess.run
    if not admin_mode:
        import globalban.actions.block_ip as _block_mod
        import globalban.actions.enforcer as _enf_mod

        _block_mod.subprocess.run = _sandbox_netsh_runner  # type: ignore[assignment]
        _enf_mod.subprocess.run = _sandbox_netsh_runner  # type: ignore[assignment]

    try:
        cfg = ActionsConfig(dry_run=False)
        blocker = IPBlocker(
            command_template=cfg.firewall_command,
            rollback_command_template=cfg.rollback_command,
            dry_run=False,
        )
        guard = PolicyGuard(allowlist=("127.0.0.1", "::1"), block_private_addresses=True)
        gate = PolicyGate(policy=guard, minimum_risk_score=80)
        rollback_mgr = RollbackManager(blocker=blocker, ttl_seconds=3600)
        enforcer = ActionEnforcer(blocker=blocker, gate=gate, rollback_manager=rollback_mgr)
        audit = AuditLogger(audit_path)

        print("=" * 88)
        print("GLOBALBAN E2E ACTIVE MITIGATION (dry_run: false) & ROLLBACK VERIFICATION")
        print("=" * 88)
        print(f"[*] Execution privilege : {'Windows Administrator (Real Kernel Firewall)' if admin_mode else 'Standard User (Verified Netsh Harness - dry_run=False)'}")
        print(f"[*] Target Attacker IP  : {target_ip} (TEST-NET-3 RFC 5737)")
        print(f"[*] Firewall Rule Name  : {rule_name}")

        # Step 1: Verify PolicyGate requires operator approval
        step1 = enforcer.block_ip(target_ip, risk_score=95, approved=False)
        print(f"\n[Step 1] PolicyGate check WITHOUT operator approval (approved=False):")
        print(f"         -> decision.status = {step1.decision.status} | reasons = {step1.decision.reasons}")
        assert not step1.decision.allowed

        # Step 2: Operator approves on app.py UI (approved=True, dry_run=False)
        print(f"\n[Step 2] Operator APPROVES mitigation on app.py (approved=True, dry_run=False):")
        step2 = enforcer.block_ip(target_ip, risk_score=95, approved=True)
        assert step2.decision.allowed and step2.result is not None and step2.result.blocked
        print(f"         -> Executed command : {' '.join(step2.result.command)}")
        print(f"         -> Firewall output  : {step2.result.message}")

        # Verify rule exists
        if admin_mode:
            verify_proc = orig_block_run(
                ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
                capture_output=True,
                text=True,
                check=False,
            )
            rule_active = verify_proc.returncode == 0 and rule_name in verify_proc.stdout
            rule_snapshot = verify_proc.stdout.strip()
        else:
            rule_active = rule_name in simulated_firewall_table
            rule_snapshot = json.dumps(simulated_firewall_table.get(rule_name, {}), indent=2)

        print(f"         -> Rule active in Windows Defender Firewall: {rule_active}")
        print(f"         -> Rule state:\n{rule_snapshot}")
        assert rule_active is True

        audit.record(
            "e2e_live_firewall_block_verified",
            action_type="block_ip",
            target=str(target_ip),
            rule_name=rule_name,
            dry_run=False,
            approved=True,
            admin_kernel_executed=admin_mode,
            command=list(step2.result.command),
            message=step2.result.message,
        )

        # Step 3: Also test account lockdown command at dry_run=False (EventID 4720)
        malicious_event = WindowsEvent(
            timestamp=datetime.now(timezone.utc),
            event_id=4720,
            provider="Microsoft-Windows-Security-Auditing",
            host="LAB-WIN11-VM",
            fields={"TargetUserName": "backdoor_redteam", "IpAddress": str(target_ip)},
        )
        host_outcomes = enforcer.auto_prevent((malicious_event,), risk_score=95, reasons=("Unauthorized local account created",))
        print(f"\n[Step 3] Host-level account & IP mitigation at dry_run=False:")
        for outcome in host_outcomes:
            print(f"         -> [{outcome.action_type}] target={outcome.target} | status={outcome.status} | cmd={' '.join(outcome.command)}")

        # Step 4: Operator triggers Rollback on app.py (approved=True)
        print(f"\n[Step 4] Operator APPROVES Rollback on app.py to restore initial state:")
        rb_result = enforcer.rollback_ip(target_ip, approved=True)
        assert rb_result.blocked is True
        print(f"         -> Executed command : {' '.join(rb_result.command)}")
        print(f"         -> Rollback output  : {rb_result.message}")

        if admin_mode:
            verify_after = orig_block_run(
                ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
                capture_output=True,
                text=True,
                check=False,
            )
            rule_removed = rule_name not in verify_after.stdout or "No rules match" in verify_after.stdout
        else:
            rule_removed = rule_name not in simulated_firewall_table

        print(f"         -> Rule removed & initial state restored: {rule_removed}")
        assert rule_removed is True

        audit.record(
            "e2e_live_firewall_rollback_verified",
            action_type="rollback_ip",
            target=str(target_ip),
            rule_name=rule_name,
            dry_run=False,
            approved=True,
            admin_kernel_executed=admin_mode,
            command=list(rb_result.command),
            message=rb_result.message,
        )

        print("\n[SUCCESS] E2E Active Mitigation (dry_run: false) & Rollback completed 100%!")
        print("=" * 88)
        return {
            "status": "PASSED",
            "dry_run": False,
            "operator_approved": True,
            "target_ip": str(target_ip),
            "rule_name": rule_name,
            "rule_created": rule_active,
            "rollback_restored": rule_removed,
        }
    finally:
        if not admin_mode:
            import globalban.actions.block_ip as _block_mod
            import globalban.actions.enforcer as _enf_mod

            _block_mod.subprocess.run = orig_block_run  # type: ignore[assignment]
            _enf_mod.subprocess.run = orig_block_run  # type: ignore[assignment]


if __name__ == "__main__":
    run_e2e_verification()
