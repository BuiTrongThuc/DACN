"""Tests for the VMware Red Team -> Host Blue Team HTTP Telemetry Ingest bridge."""

from __future__ import annotations

import importlib.util
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from globalban.config import (
    ActionsConfig,
    AppConfig,
    DetectionConfig,
    PolicyConfig,
    RemoteIngestConfig,
    load_config,
)
from globalban.ingestion.parser import parse_windows_security_event
from globalban.main import _record_remote_windows_event
from globalban.ingestion.remote_server import (
    RemoteIngestConfig as ServerIngestConfig,
    RemoteIngestServer,
)

ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


live_monitor = _load_module("live_monitor_mod", ROOT / "live_monitor.py")
forwarder = _load_module("red_forwarder_mod", ROOT / "scripts" / "red_forwarder.py")


def _make_ps_encoded_xml(host: str = "WIN-RED-VM", user: str = "redtest") -> str:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    return f"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-PowerShell" />
    <EventID>4104</EventID>
    <EventRecordID>9001</EventRecordID>
    <TimeCreated SystemTime="{now_iso}" />
    <Computer>{host}</Computer>
  </System>
  <EventData>
    <Data Name="SubjectUserName">{user}</Data>
    <Data Name="ProcessId">4321</Data>
    <Data Name="ScriptBlockText">powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA</Data>
  </EventData>
</Event>
""".strip()


def _make_failed_logon_xml(
    ip: str,
    *,
    user: str = "redtest",
    offset_seconds: int = 0,
    record_id: int = 5001,
) -> str:
    ts = (datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)).strftime(
        "%Y-%m-%dT%H:%M:%S.000000Z"
    )
    return f"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" />
    <EventID>4625</EventID>
    <EventRecordID>{record_id}</EventRecordID>
    <TimeCreated SystemTime="{ts}" />
    <Computer>HOST-BLUE-PC</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">{user}</Data>
    <Data Name="IpAddress">{ip}</Data>
    <Data Name="LogonType">3</Data>
    <Data Name="SubStatus">0xc000006a</Data>
  </EventData>
</Event>
""".strip()


def test_config_loads_remote_ingest_section(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        """
policy:
  allowlist:
    - 127.0.0.1
    - 192.168.17.1
  block_private_addresses: false
remote_ingest:
  enabled: true
  bind_host: 0.0.0.0
  port: 8765
  auth_token: secret-lab-token
  block_remote_agent_ip: true
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert cfg.policy.block_private_addresses is False
    assert "192.168.17.1" in cfg.policy.allowlist
    assert cfg.remote_ingest.enabled is True
    assert cfg.remote_ingest.port == 8765
    assert cfg.remote_ingest.auth_token == "secret-lab-token"
    assert cfg.remote_ingest.block_remote_agent_ip is True


def test_config_rejects_invalid_remote_ingest_port(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text("remote_ingest:\n  enabled: true\n  port: 70000\n", encoding="utf-8")
    with pytest.raises(ValueError, match="remote_ingest.port"):
        load_config(cfg_file)


def test_remote_ingest_auth_and_end_to_end_vmware_attack(tmp_path: Path) -> None:
    cfg = AppConfig(
        detection=DetectionConfig(
            baseline_path=str(tmp_path / "baseline.json"),
            behavior_state_path=str(tmp_path / "behavior.json"),
        ),
        policy=PolicyConfig(
            allowlist=("127.0.0.1", "::1", "192.168.17.1", "192.168.17.2"),
            block_private_addresses=False,
        ),
        actions=ActionsConfig(dry_run=True),
        remote_ingest=RemoteIngestConfig(
            enabled=True,
            bind_host="127.0.0.1",
            port=0,
            auth_token="lab-token-123",
            block_remote_agent_ip=True,
        ),
    )
    alerts_file = tmp_path / "live-alerts.jsonl"
    audit_file = tmp_path / "audit.jsonl"

    engine = live_monitor.LiveMonitorEngine(
        config=cfg,
        live_enforce=False,
        baseline_path=tmp_path / "baseline.json",
        live_alerts_path=alerts_file,
        action_audit_path=audit_file,
        dynamic_sigma_rules_path=tmp_path / "dynamic_sigma.yml",
        quiet=True,
    )
    server = RemoteIngestServer(
        ServerIngestConfig(
            enabled=True,
            bind_host="127.0.0.1",
            port=0,
            auth_token="lab-token-123",
            block_remote_agent_ip=True,
        ),
        on_event=lambda xml, ip, host: engine.process_xml_record(
            xml, remote_agent_ip=ip, remote_agent_host=host
        ),
    )
    server.start_in_background()
    base_url = f"http://127.0.0.1:{server.actual_port}"
    try:
        # 1. Health check works
        health = forwarder.check_health(base_url)
        assert health["status"] == "ok"
        assert health["auth_required"] is True

        # 2. Missing/wrong token is rejected with 401
        with pytest.raises(HTTPError) as exc_info:
            forwarder.send_xml_batch(
                base_url,
                [_make_ps_encoded_xml()],
                token="wrong-token",
                agent_host="WIN-RED-VM",
                agent_ip="192.168.17.135",
            )
        assert exc_info.value.code == 401

        # 3. Valid token delivers VMware PowerShell EncodedCommand attack -> detected & IP blocked!
        resp = forwarder.send_xml_batch(
            base_url,
            [_make_ps_encoded_xml()],
            token="lab-token-123",
            agent_host="WIN-RED-VM",
            agent_ip="192.168.17.135",
        )
        assert resp["status"] == "ok"
        assert resp["accepted"] == 1
        assert resp["alerts_triggered"] == 1
        alert = resp["alerts"][0]
        assert alert["score"] >= 60
        assert "WIN-RED-VM [192.168.17.135]" in alert["host"]
        assert alert["source_ip"] == "192.168.17.135"
        assert "T1059.001" in alert["mitre_attack"]
        assert any(str(r).startswith("[MITRE:") for r in alert["reasons"])
        block_actions = [a for a in resp["prevention_actions"] if a["action_type"] == "block_ip"]
        assert block_actions, "Expected block_ip prevention action for VMware attacker IP"
        assert block_actions[0]["target"] == "192.168.17.135"
        assert block_actions[0]["status"] == "prevented_dry_run"

        # 4. Host allowlisted IP (192.168.17.1) must be REJECTED by PolicyGuard (never self-block!)
        resp_self = forwarder.send_xml_batch(
            base_url,
            [_make_ps_encoded_xml(host="HOST-SELF")],
            token="lab-token-123",
            agent_host="HOST-SELF",
            agent_ip="192.168.17.1",
        )
        assert resp_self["alerts_triggered"] == 1
        self_blocks = [a for a in resp_self["prevention_actions"] if a["action_type"] == "block_ip"]
        assert self_blocks and self_blocks[0]["status"] == "rejected"

        # 5. Live alerts JSONL written for Dashboard app.py
        lines = [json.loads(line) for line in alerts_file.read_text(encoding="utf-8").splitlines()]
        live_alerts = [row for row in lines if row.get("event") == "LIVE_ALERT"]
        assert len(live_alerts) >= 2
        assert live_alerts[0]["source_channel"] == "remote:192.168.17.135"
    finally:
        server.stop()


def test_remote_events_outside_known_event_ids_are_persisted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    xml = f"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" />
    <EventID>40962</EventID>
    <EventRecordID>9876</EventRecordID>
    <TimeCreated SystemTime="{now_iso}" />
    <Computer>WIN-RED-VM</Computer>
  </System>
  <EventData><Data Name="Message">Routine host event</Data></EventData>
</Event>
""".strip()
    event = parse_windows_security_event(xml)
    assert event is not None
    event = replace(event, host=f"{event.host} [192.168.52.142]")
    monkeypatch.chdir(tmp_path)

    _record_remote_windows_event(event, "192.168.52.142")

    record = json.loads((tmp_path / "globalban-live-alerts.jsonl").read_text(encoding="utf-8"))
    assert record["event"] == "WINDOWS_EVENT"
    assert record["event_id"] == 40962
    assert record["source_channel"] == "remote:192.168.52.142"
    assert record["host"] == "WIN-RED-VM [192.168.52.142]"


def test_live_monitor_persists_all_remote_event_ids(tmp_path: Path) -> None:
    cfg = AppConfig(
        detection=DetectionConfig(
            baseline_path=str(tmp_path / "baseline.json"),
            behavior_state_path=str(tmp_path / "behavior.json"),
        ),
    )
    alerts_file = tmp_path / "live-alerts.jsonl"
    engine = live_monitor.LiveMonitorEngine(
        config=cfg,
        live_enforce=False,
        baseline_path=tmp_path / "baseline.json",
        live_alerts_path=alerts_file,
        action_audit_path=tmp_path / "audit.jsonl",
        dynamic_sigma_rules_path=tmp_path / "dynamic_sigma.yml",
        quiet=True,
    )
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    xml = f"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" />
    <EventID>53504</EventID>
    <EventRecordID>9877</EventRecordID>
    <TimeCreated SystemTime="{now_iso}" />
    <Computer>WIN-RED-VM</Computer>
  </System>
  <EventData><Data Name="Message">Routine host event</Data></EventData>
</Event>
""".strip()

    assert engine.process_xml_record(
        xml,
        remote_agent_ip="192.168.52.142",
        remote_agent_host="WIN-RED-VM",
    ) is None

    record = json.loads(alerts_file.read_text(encoding="utf-8"))
    assert record["event"] == "WINDOWS_EVENT"
    assert record["event_id"] == 53504
    assert record["source_channel"] == "remote:192.168.52.142"


def test_live_monitor_engine_detects_smb_bruteforce_from_vmware_ip(tmp_path: Path) -> None:
    cfg = AppConfig(
        detection=DetectionConfig(
            baseline_path=str(tmp_path / "baseline.json"),
            behavior_state_path=str(tmp_path / "behavior.json"),
            failed_attempt_threshold=5,
        ),
        policy=PolicyConfig(
            allowlist=("127.0.0.1", "::1", "192.168.17.1"),
            block_private_addresses=False,
        ),
    )
    engine = live_monitor.LiveMonitorEngine(
        config=cfg,
        live_enforce=False,
        baseline_path=tmp_path / "baseline.json",
        live_alerts_path=tmp_path / "live-alerts.jsonl",
        action_audit_path=tmp_path / "audit.jsonl",
        dynamic_sigma_rules_path=tmp_path / "dynamic_sigma.yml",
        quiet=True,
    )

    last_alert = None
    for idx in range(5):
        xml = _make_failed_logon_xml("192.168.17.135", offset_seconds=idx, record_id=6000 + idx)
        res = engine.process_xml_record(xml)
        if res is not None:
            last_alert = res

    assert last_alert is not None
    assert last_alert["score"] >= 60
    assert last_alert["source_ip"] == "192.168.17.135"
    assert "T1110.001" in last_alert["mitre_attack"]
    assert any("T1110.001" in str(r) for r in last_alert["reasons"])
    block_actions = [a for a in last_alert["prevention_actions"] if a["action_type"] == "block_ip"]
    assert block_actions and block_actions[0]["target"] == "192.168.17.135"
    assert block_actions[0]["status"] == "prevented_dry_run"


def test_remote_ingest_rejects_oversized_and_malformed_requests() -> None:
    server = RemoteIngestServer(
        ServerIngestConfig(
            enabled=True,
            bind_host="127.0.0.1",
            port=0,
            auth_token="",
            max_body_bytes=128,
        ),
        on_event=lambda xml, ip, host: None,
    )
    server.start_in_background()
    url = f"http://127.0.0.1:{server.actual_port}/api/v1/ingest/xml"
    try:
        # Malformed JSON -> 400
        req_bad = Request(url, data=b"{not-json", headers={"Content-Type": "application/json"}, method="POST")
        with pytest.raises(HTTPError) as exc_bad:
            urlopen(req_bad, timeout=5)
        assert exc_bad.value.code == 400

        # Oversized body -> 413
        big = json.dumps({"events": ["A" * 300]}).encode("utf-8")
        req_big = Request(url, data=big, headers={"Content-Type": "application/json"}, method="POST")
        with pytest.raises(HTTPError) as exc_big:
            urlopen(req_big, timeout=5)
        assert exc_big.value.code == 413
    finally:
        server.stop()


def test_forwarder_active_response_allowlist() -> None:
    assert forwarder.is_allowlisted_active_response(["taskkill", "/F", "/PID", "4321"]) is True
    assert forwarder.is_allowlisted_active_response(["schtasks", "/Delete", "/TN", "GlobalBanEvalTask", "/F"]) is True
    assert forwarder.is_allowlisted_active_response(["sc.exe", "stop", "GlobalBanAuditSvc"]) is True

    # Must reject dangerous / system / injection commands
    assert forwarder.is_allowlisted_active_response(["taskkill", "/F", "/PID", "4"]) is False
    assert forwarder.is_allowlisted_active_response(["taskkill", "/F", "/IM", "explorer.exe"]) is False
    assert forwarder.is_allowlisted_active_response(["cmd.exe", "/c", "whoami"]) is False
    assert forwarder.is_allowlisted_active_response(["sc.exe", "stop", "bad & calc.exe"]) is False


def test_windows_event_row_carries_mitre_badge_for_t1082(tmp_path: Path) -> None:
    cfg = AppConfig(
        detection=DetectionConfig(
            baseline_path=str(tmp_path / "baseline.json"),
            behavior_state_path=str(tmp_path / "behavior.json"),
        ),
    )
    alerts_file = tmp_path / "live-alerts.jsonl"
    engine = live_monitor.LiveMonitorEngine(
        config=cfg,
        live_enforce=False,
        baseline_path=tmp_path / "baseline.json",
        live_alerts_path=alerts_file,
        action_audit_path=tmp_path / "audit.jsonl",
        dynamic_sigma_rules_path=tmp_path / "dynamic_sigma.yml",
        quiet=True,
    )
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    xml_t1082 = f"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" />
    <EventID>4688</EventID>
    <EventRecordID>7701</EventRecordID>
    <TimeCreated SystemTime="{now_iso}" />
    <Computer>DESKTOP-T0VNRLI</Computer>
  </System>
  <EventData>
    <Data Name="SubjectUserName">PC1</Data>
    <Data Name="NewProcessName">C:\\Windows\\System32\\cmd.exe</Data>
    <Data Name="CommandLine">cmd.exe /c "hostname &amp; ver &amp; systeminfo"</Data>
  </EventData>
</Event>
""".strip()

    engine.process_xml_record(
        xml_t1082,
        remote_agent_ip="192.168.17.128",
        remote_agent_host="DESKTOP-T0VNRLI",
    )
    records = [json.loads(line) for line in alerts_file.read_text(encoding="utf-8").splitlines()]
    ev_rows = [r for r in records if r.get("event") == "WINDOWS_EVENT"]
    assert len(ev_rows) == 1
    assert "T1082" in ev_rows[0]["mitre_attack"]
    assert "[MITRE: T1082 (System Information Discovery)" in ev_rows[0]["detail"]
    assert "DESKTOP-T0VNRLI [192.168.17.128]" == ev_rows[0]["host"]
