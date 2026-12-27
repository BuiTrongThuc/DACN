from datetime import datetime, timezone
from ipaddress import ip_address

from globalban.actions.block_ip import IPBlocker
from globalban.actions.enforcer import ActionEnforcer
from globalban.agent.router import choose_prevention_actions, choose_tools
from globalban.agent.runtime import AgentRuntime
from globalban.models.events import WindowsEvent
from globalban.policy.gate import PolicyGate
from globalban.policy.guard import PolicyGuard


def test_router_selects_tools_for_persistence_and_encoded_powershell():
    events = (
        WindowsEvent(
            datetime(2025, 1, 1, tzinfo=timezone.utc),
            4688,
            "Security",
            {
                "SubjectUserName": "alice",
                "ProcessId": "10",
                "CommandLine": "powershell.exe -EncodedCommand abc",
            },
            host="WS-01",
        ),
        WindowsEvent(
            datetime(2025, 1, 1, 0, 0, 1, tzinfo=timezone.utc),
            4698,
            "TaskScheduler",
            {"SubjectUserName": "alice", "TaskName": "\\Update"},
            host="WS-01",
        ),
    )

    plan = choose_tools(events, risk_score=92)

    assert "process_monitor" in plan.tools
    assert "threat_intelligence_lookup" in plan.tools
    assert "policy_gate" in plan.tools
    assert "action_enforcer" in plan.tools
    assert "T1053.005" in plan.mitre_attack
    assert plan.requires_approval is True
    assert "encoded or obfuscated script execution" in plan.behavioral_indicators


def test_autonomous_agent_prevents_abnormal_behavior_immediately():
    events = (
        WindowsEvent(
            datetime(2025, 1, 1, tzinfo=timezone.utc),
            4688,
            "Security",
            {
                "SubjectUserName": "alice",
                "ProcessId": "4412",
                "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": "powershell.exe -EncodedCommand SQBFAFgA",
                "IpAddress": "8.8.8.8",
            },
            host="WS-01",
        ),
        WindowsEvent(
            datetime(2025, 1, 1, 0, 0, 1, tzinfo=timezone.utc),
            4698,
            "TaskScheduler",
            {"SubjectUserName": "alice", "TaskName": "\\EvilPersistence"},
            host="WS-01",
        ),
    )

    actions = choose_prevention_actions(events, risk_score=90, reasons=("encoded PowerShell + persistence",))
    action_types = {a.action_type for a in actions}
    assert "block_ip" in action_types
    assert "terminate_process" in action_types
    assert "disable_scheduled_task" in action_types

    enforcer = ActionEnforcer(
        blocker=IPBlocker(command_template=("firewall", "block", "{ip}"), dry_run=True),
        gate=PolicyGate(policy=PolicyGuard(), minimum_risk_score=60),
    )
    run = AgentRuntime().run_autonomous(events, risk_score=90, enforcer=enforcer)
    assert len(run.prevention_actions) >= 3
    assert len(run.results) >= 3
    assert all(r.ok for r in run.results)


def test_router_never_uses_unsafe_image_name_taskkill_without_pid():
    """Verify that when ProcessId is missing, router does NOT emit 'taskkill /F /IM <exe>' (preventing Self-DoS)."""
    event_without_pid = WindowsEvent(
        datetime(2025, 1, 1, tzinfo=timezone.utc),
        4104,
        "Microsoft-Windows-PowerShell/Operational",
        {
            "SubjectUserName": "alice",
            "CommandLine": "powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
        },
        host="WS-01",
    )

    actions = choose_prevention_actions((event_without_pid,), risk_score=85)
    assert len(actions) >= 1
    for act in actions:
        assert "/IM" not in act.command
    assert any(act.action_type == "containment_alert" for act in actions)


def test_infer_mitre_attack_covers_discovery_credential_and_defense_evasion():
    from globalban.agent.router import format_mitre_badge, infer_mitre_attack

    ts = datetime(2025, 1, 1, tzinfo=timezone.utc)
    cases = [
        (4688, {"CommandLine": 'cmd.exe /c "hostname & ver & systeminfo"'}, (), "T1082"),
        (4688, {"CommandLine": "whoami /all"}, (), "T1033"),
        (4688, {"CommandLine": "ipconfig.exe /all"}, (), "T1016"),
        (4688, {"CommandLine": "netstat.exe -ano"}, (), "T1049"),
        (4688, {"CommandLine": "tasklist.exe /v"}, (), "T1057"),
        (4688, {"CommandLine": "net.exe localgroup administrators"}, (), "T1087.001"),
        (4688, {"CommandLine": "rundll32.exe user32.dll,MessageBeep"}, (), "T1218.011"),
        (4688, {"CommandLine": "certutil.exe -v -urlcache"}, (), "T1105"),
        (4688, {"CommandLine": "reg.exe add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Stub"}, (), "T1547.001"),
        (4688, {"CommandLine": "Compress-Archive -Path C:\\Temp\\attck_staging\\*"}, (), "T1560.001"),
        (4688, {"CommandLine": "net.exe view \\\\192.168.17.1"}, (), "T1021.002"),
        (4625, {"TargetUserName": "redtest", "IpAddress": "192.168.17.128"}, ("fast brute-force: 5 failures",), "T1110.001"),
        (4625, {"TargetUserName": "bob", "IpAddress": "192.168.17.128"}, ("password spraying: 5 distinct usernames",), "T1110.003"),
    ]
    for eid, fields, reasons, expected_tid in cases:
        ev = WindowsEvent(ts, eid, "Security", fields, host="WIN-RED-VM")
        inferred = infer_mitre_attack((ev,), reasons=reasons)
        assert expected_tid in inferred, f"Expected {expected_tid} for {fields}/{reasons}, got {inferred}"

    badge = format_mitre_badge(("T1082", "T1059.003"))
    assert "T1082 (System Information Discovery)" in badge
    assert badge.startswith("[MITRE:")


def test_router_emits_allowlisted_service_and_task_active_response_commands():
    ts = datetime(2026, 12, 27, tzinfo=timezone.utc)
    svc_ev = WindowsEvent(
        ts,
        4688,
        "Security",
        {
            "SubjectUserName": "redtest",
            "ProcessId": "6120",
            "CommandLine": 'sc.exe create "GlobalBanAuditSvc" binPath= "cmd.exe /c echo svc" start= demand',
        },
        host="WIN-RED-VM",
    )
    task_ev = WindowsEvent(
        ts,
        4688,
        "Security",
        {
            "SubjectUserName": "redtest",
            "CommandLine": 'schtasks.exe /create /tn "GlobalBanEvalTask" /tr "cmd.exe /c echo ok" /sc once /st 23:59 /f',
        },
        host="WIN-RED-VM",
    )
    actions = choose_prevention_actions((svc_ev, task_ev), risk_score=85)
    cmds = [list(a.command) for a in actions]
    assert ["sc", "stop", "GlobalBanAuditSvc"] in cmds
    assert ["schtasks", "/Delete", "/TN", "GlobalBanEvalTask", "/F"] in cmds
