"""Unit tests for the Prevention Center evidence loader, explainer, and firewall parser."""

from __future__ import annotations

import json
from pathlib import Path

from globalban.audit.prevention_view import (
    MECHANISM_BY_TYPE,
    PREVENTION_MECHANISMS,
    format_prevention_explanation,
    load_prevention_evidence,
    parse_netsh_firewall_rules,
    summarize_prevention_evidence,
)


def test_all_six_mechanisms_defined() -> None:
    expected = {
        "block_ip",
        "terminate_process",
        "disable_scheduled_task",
        "disable_service",
        "disable_user_account",
        "containment_alert",
    }
    assert {m.action_type for m in PREVENTION_MECHANISMS} == expected
    assert set(MECHANISM_BY_TYPE.keys()) == expected


def test_load_and_summarize_prevention_evidence(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    live_file = tmp_path / "live.jsonl"

    audit_records = [
        {
            "timestamp": "2026-12-06T01:00:00+00:00",
            "event": "tool_plan_selected",
            "tools": ["anomaly_detection_engine"],
        },
        {
            "timestamp": "2026-12-06T02:00:00+00:00",
            "event": "e2e_live_firewall_block_verified",
            "action_type": "block_ip",
            "target": "198.41.0.4",
            "dry_run": False,
            "approved": True,
            "rule_name": "GlobalBan-AutoBlock-198.41.0.4",
            "command": [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=GlobalBan-AutoBlock-198.41.0.4",
                "dir=in",
                "action=block",
                "remoteip=198.41.0.4",
                "enable=yes",
            ],
            "message": "Ok.",
            "record_hash": "abcdef1234567890",
        },
        {
            "timestamp": "2026-12-06T02:05:00+00:00",
            "event": "e2e_live_firewall_rollback_verified",
            "action_type": "rollback_ip",
            "target": "198.41.0.4",
            "dry_run": False,
            "approved": True,
            "rule_name": "GlobalBan-AutoBlock-198.41.0.4",
            "command": [
                "netsh",
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                "name=GlobalBan-AutoBlock-198.41.0.4",
            ],
            "message": "Deleted 1 rule(s).",
        },
        {
            "timestamp": "2026-12-06T03:00:00+00:00",
            "event": "autonomous_prevention_executed",
            "action_type": "terminate_process",
            "target": "PID 4242 (powershell.exe)",
            "status": "prevented_dry_run",
            "host": "WIN11-LAB",
            "username": "alice",
            "event_id": 4688,
            "score": 92,
            "mitre_attack": ["T1059.001"],
            "command": ["taskkill", "/F", "/PID", "4242"],
            "reason": "Encoded PowerShell detected",
        },
    ]
    audit_file.write_text(
        "\n".join(json.dumps(r) for r in audit_records) + "\n",
        encoding="utf-8",
    )

    live_records = [
        {
            "timestamp": "2026-12-06T04:00:00+00:00",
            "event": "LIVE_ALERT",
            "score": 85,
            "host": "WIN11-LAB",
            "username": "bob",
            "event_ids": [4698],
            "mitre_attack": ["T1053.005"],
            "prevention_actions": [
                {
                    "action_type": "disable_scheduled_task",
                    "target": "\\EvilTask",
                    "status": "rejected",
                    "command": ["schtasks", "/Delete", "/TN", "\\EvilTask", "/F"],
                    "reason": "Scheduled task persistence",
                    "message": "rejected by policy gate",
                }
            ],
        }
    ]
    live_file.write_text(
        "\n".join(json.dumps(r) for r in live_records) + "\n",
        encoding="utf-8",
    )

    items = load_prevention_evidence(audit_file, live_file)
    assert len(items) == 4
    summary = summarize_prevention_evidence(items)
    assert summary["total"] == 4
    assert summary["live"] == 1
    assert summary["dry_run"] == 1
    assert summary["rollback"] == 1
    assert summary["rejected"] == 1
    assert summary["block_ip"] == 1
    assert summary["terminate_process"] == 1
    assert summary["persistence"] == 1

    # Verify 4-step explanation contains exact OS command, MITRE, and verification info
    live_block = next(i for i in items if i.action_type == "block_ip")
    explanation = format_prevention_explanation(live_block)
    assert "BƯỚC 1" in explanation
    assert "BƯỚC 2" in explanation
    assert "BƯỚC 3" in explanation
    assert "BƯỚC 4" in explanation
    assert "netsh advfirewall firewall add rule" in explanation
    assert "GlobalBan-AutoBlock-198.41.0.4" in explanation
    assert "abcdef1234567890" in explanation


def test_parse_netsh_firewall_rules() -> None:
    sample = """
Rule Name:                            Other-Windows-Rule
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Domain,Private,Public
Action:                               Allow
RemoteIP:                             Any

Rule Name:                            GlobalBan-AutoBlock-198.41.0.4
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Domain,Private,Public
RemoteIP:                             198.41.0.4/32
Action:                               Block
"""
    rules = parse_netsh_firewall_rules(sample, prefix="GlobalBan-")
    assert len(rules) == 1
    assert rules[0]["name"] == "GlobalBan-AutoBlock-198.41.0.4"
    assert rules[0]["action"] == "Block"
    assert rules[0]["remote_ip"] == "198.41.0.4/32"
