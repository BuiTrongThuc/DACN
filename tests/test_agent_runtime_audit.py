import json
from datetime import datetime, timezone

from globalban.agent.runtime import AgentRuntime
from globalban.agent.tools import ToolRegistry, ToolSpec
from globalban.audit.logger import AuditLogger
from globalban.models.events import WindowsEvent


def test_runtime_audits_plan_and_allowlisted_function_call(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    registry = ToolRegistry()
    registry.register(ToolSpec("safe_lookup", "Read-only lookup", False), lambda: "ok")
    runtime = AgentRuntime(registry, AuditLogger(audit_path))
    event = WindowsEvent(
        timestamp=datetime.now(timezone.utc),
        event_id=4688,
        provider="fixture",
        fields={"TargetUserName": "alice"},
    )

    runtime.run((event,), risk_score=10)
    results = runtime.run_function_calls(
        (
            {"name": "safe_lookup", "arguments": {}},
            {"name": "not_registered", "arguments": {}},
            {"name": "bad_call", "arguments": "not-an-object"},
        )
    )

    assert results[0].ok
    assert results[1].error == "tool is not allowlisted"
    assert results[2].error == "invalid tool call"
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert [record["event"] for record in records] == [
        "agent.plan",
        "agent.tool_call",
        "agent.tool_call",
        "agent.tool_call",
    ]


def test_audit_logger_sha256_hash_chain_and_tamper_detection(tmp_path):
    audit_path = tmp_path / "tamper_evident_audit.jsonl"
    logger = AuditLogger(audit_path)

    r1 = logger.record("monitor_started", host="WS-01")
    r2 = logger.record("anomaly_detected", host="WS-01", score=88)
    r3 = logger.record("autonomous_prevention_executed", target="PID 4412")

    assert r1["prev_hash"] == "0" * 64
    assert r2["prev_hash"] == r1["record_hash"]
    assert r3["prev_hash"] == r2["record_hash"]

    ok, count, msg = logger.verify_chain()
    assert ok is True
    assert count == 3
    assert "verified" in msg

    # Tamper with record 2 score in the file
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    tampered_rec = json.loads(lines[1])
    tampered_rec["score"] = 10
    lines[1] = json.dumps(tampered_rec, sort_keys=True)
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok_after, _, err_msg = logger.verify_chain()
    assert ok_after is False
    assert "tampered" in err_msg.lower() or "broken" in err_msg.lower()
