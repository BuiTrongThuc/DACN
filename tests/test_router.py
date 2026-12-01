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