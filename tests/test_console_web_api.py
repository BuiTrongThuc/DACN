"""Tests for GlobalBanConsoleService and the FastAPI web console backend."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

from globalban.audit.logger import AuditLogger
from globalban.console.service import GlobalBanConsoleService
from globalban.web.api import create_web_app


def _make_service(tmp_path: Path) -> GlobalBanConsoleService:
    config_dir = tmp_path / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "config.yaml").write_text(
        "ai:\n"
        "  enabled: true\n"
        "  provider: ollama\n"
        "  base_url: http://localhost:11434/v1\n"
        "  model: qwen2.5:7b-instruct\n"
        "audit:\n"
        "  path: globalban-audit.jsonl\n",
        encoding="utf-8",
    )
    return GlobalBanConsoleService(root_dir=tmp_path)


def test_health_and_token_auth_enforcement(tmp_path: Path) -> None:
    service = _make_service(tmp_path)
    with (tmp_path / "config" / "config.yaml").open("a", encoding="utf-8") as cfg_f:
        cfg_f.write("policy:\n  block_private_addresses: false\n")
    try:
        app = create_web_app(service, auth_token="secret-session-token")
        client = TestClient(app)

        # Health endpoint is accessible without token
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        # Protected endpoints reject missing or wrong token
        assert client.get("/api/overview").status_code == 401
        assert client.get("/api/overview", headers={"X-GlobalBan-Token": "wrong"}).status_code == 401
        assert client.get("/").status_code == 401

        # Valid header token succeeds
        resp = client.get("/api/overview", headers={"X-GlobalBan-Token": "secret-session-token"})
        assert resp.status_code == 200
        data = resp.json()
        assert "monitor" in data
        assert "kpis" in data
        assert "pipeline" in data
        assert len(data["pipeline"]) == 6

        # Valid ?token= on GET / injects meta tag and sets HttpOnly cookie
        index_resp = client.get("/?token=secret-session-token")
        assert index_resp.status_code == 200
        assert '<meta name="gb-token" content="secret-session-token">' in index_resp.text
        assert index_resp.cookies.get("gb_token") == "secret-session-token"
    finally:
        service.shutdown()


def test_live_alerts_null_safe_location_formatting(tmp_path: Path) -> None:
    alerts_file = tmp_path / "globalban-live-alerts.jsonl"
    alerts_file.write_text(
        json.dumps(
            {
                "kind": "alert",
                "timestamp": "2026-12-25T10:00:00Z",
                "severity": "CRITICAL",
                "score": 95,
                "host": "Sader",
                "username": "",
                "event_ids": [4104],
                "reasons": ["Encoded PowerShell"],
                "prevention_actions": [
                    {
                        "action_type": "block_ip",
                        "target": "203.0.113.8",
                        "status": "prevented_dry_run",
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )

    service = _make_service(tmp_path)
    with (tmp_path / "config" / "config.yaml").open("a", encoding="utf-8") as cfg_f:
        cfg_f.write("policy:\n  block_private_addresses: false\n")
    try:
        app = create_web_app(service, auth_token="tok")
        client = TestClient(app)
        resp = client.get("/api/live/alerts", headers={"X-GlobalBan-Token": "tok"})
        assert resp.status_code == 200
        payload = resp.json()
        assert payload["kpis"]["last_location"] == "Sader"
        assert "()" not in payload["kpis"]["last_location"]
        assert payload["items"][0]["location_display"] == "Sader"
        assert payload["items"][0]["was_executed"] is False
    finally:
        service.shutdown()


def test_remote_windows_events_appear_without_counting_as_alerts(tmp_path: Path) -> None:
    alerts_file = tmp_path / "globalban-live-alerts.jsonl"
    alerts_file.write_text(
        json.dumps(
            {
                "event": "WINDOWS_EVENT",
                "source_channel": "remote:192.168.52.142",
                "timestamp": "2026-12-26T10:00:00Z",
                "event_id": 40962,
                "host": "WIN-RED-VM [192.168.52.142]",
                "username": "redtest",
                "mitre_attack": [],
                "detail": "",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    service = _make_service(tmp_path)
    with (tmp_path / "config" / "config.yaml").open("a", encoding="utf-8") as cfg_f:
        cfg_f.write("policy:\n  block_private_addresses: false\n")
    try:
        app = create_web_app(service, auth_token="tok")
        client = TestClient(app)
        resp = client.get("/api/live/alerts", headers={"X-GlobalBan-Token": "tok"})
        assert resp.status_code == 200
        payload = resp.json()

        assert payload["kpis"]["total"] == 0
        assert payload["items"][0]["kind"] == "WINDOWS_EVENT"
        assert payload["items"][0]["event_ids"] == ["40962"]
        assert payload["items"][0]["severity"] == "EVENT"
        expected_local_time = datetime.fromisoformat("2026-12-26T10:00:00+00:00").astimezone().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        assert payload["items"][0]["timestamp"] == expected_local_time
    finally:
        service.shutdown()


def test_prevention_and_audit_verify_endpoints(tmp_path: Path) -> None:
    audit_path = tmp_path / "globalban-audit.jsonl"
    logger = AuditLogger(audit_path)
    logger.record(
        "autonomous_prevention_executed",
        action_type="block_ip",
        target="198.51.100.42",
        host="WIN-HOST",
        username="admin",
        event_id=4625,
        score=92,
        status="prevented_dry_run",
        command=["netsh", "advfirewall", "firewall", "add", "rule"],
        reason="Brute force detected",
        result="Dry-run rule simulated",
        mitre_attack=["T1110"],
    )

    service = _make_service(tmp_path)
    with (tmp_path / "config" / "config.yaml").open("a", encoding="utf-8") as cfg_f:
        cfg_f.write("policy:\n  block_private_addresses: false\n")
    try:
        app = create_web_app(service, auth_token="tok")
        client = TestClient(app)

        prev_resp = client.get("/api/prevention", headers={"X-GlobalBan-Token": "tok"})
        assert prev_resp.status_code == 200
        prev_data = prev_resp.json()
        assert "mechanisms" in prev_data
        assert len(prev_data["items"]) >= 1
        assert prev_data["items"][0]["target"] == "198.51.100.42"

        verify_resp = client.post("/api/audit/verify", headers={"X-GlobalBan-Token": "tok"})
        assert verify_resp.status_code == 200
        verify_data = verify_resp.json()
        assert verify_data["ok"] is True
        assert verify_data["count"] == 1
    finally:
        service.shutdown()


def test_config_ai_rejects_cloud_endpoints(tmp_path: Path) -> None:
    service = _make_service(tmp_path)
    with (tmp_path / "config" / "config.yaml").open("a", encoding="utf-8") as cfg_f:
        cfg_f.write("policy:\n  block_private_addresses: false\n")
    try:
        app = create_web_app(service, auth_token="tok")
        client = TestClient(app)

        bad = client.post(
            "/api/config/ai",
            headers={"X-GlobalBan-Token": "tok"},
            json={
                "enabled": True,
                "model": "gpt-4o",
                "base_url": "https://api.openai.com/v1",
            },
        )
        assert bad.status_code == 400

        good = client.post(
            "/api/config/ai",
            headers={"X-GlobalBan-Token": "tok"},
            json={
                "enabled": True,
                "model": "qwen2.5:3b",
                "base_url": "http://127.0.0.1:11434/v1",
            },
        )
        assert good.status_code == 200
        assert good.json()["ai"]["model"] == "qwen2.5:3b"
    finally:
        service.shutdown()


def test_copilot_ask_hides_internal_thought_and_final_answer(tmp_path: Path) -> None:
    class StubAgent:
        history = ["u1", "a1"]

        def ask(self, question: str) -> SimpleNamespace:
            return SimpleNamespace(
                answer="• Mức độ: HIGH\n• Giải thích: PowerShell encoded command",
                react_trace=(
                    {
                        "step": 1,
                        "thought": "Secret internal reasoning that must stay hidden",
                        "action": "security_event_collector",
                        "action_input": {"event_id": 4104},
                        "observation": "Found 1 encoded script event",
                    },
                    {
                        "step": 2,
                        "thought": "Another internal thought",
                        "action": "FINAL_ANSWER",
                        "observation": "Done",
                    },
                ),
                mitre_techniques=("T1059.001",),
                follow_up_suggestions=("Kiểm tra firewall",),
                intent="investigate",
                mode="react",
                model_used="qwen2.5:7b-instruct",
                complexity="medium",
                evidence_count=1,
                specialization="soc",
            )

    service = _make_service(tmp_path)
    service._nl_agent = StubAgent()  # type: ignore[attr-defined]
    try:
        app = create_web_app(service, auth_token="tok")
        client = TestClient(app)

        resp = client.post(
            "/api/copilot/ask",
            headers={"X-GlobalBan-Token": "tok"},
            json={"question": "Phân tích sự cố PowerShell"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["ok"] is True
        assert "security_event_collector" in data["react_trace_text"]
        assert "Secret internal reasoning" not in data["react_trace_text"]
        assert "FINAL_ANSWER" not in data["react_trace_text"]
        assert len(data["react_steps"]) == 1
        assert data["react_steps"][0]["action"] == "security_event_collector"
        assert "thought" not in data["react_steps"][0]
    finally:
        service.shutdown()


def test_app_main_reexecs_repo_venv_when_web_deps_missing(monkeypatch, tmp_path: Path) -> None:
    import builtins
    import globalban.app as app_mod

    fake_venv = tmp_path / ".venv" / "Scripts" / "python.exe"
    fake_venv.parent.mkdir(parents=True, exist_ok=True)
    fake_venv.write_text("", encoding="utf-8")

    monkeypatch.delenv("GLOBALBAN_VENV_REEXEC", raising=False)
    monkeypatch.setattr(app_mod, "_repo_venv_python", lambda: fake_venv)

    real_import = builtins.__import__

    def fake_import(name: str, *args, **kwargs):
        if name in {"fastapi", "uvicorn", "webview"}:
            raise ImportError(f"missing {name}")
        return real_import(name, *args, **kwargs)

    called: dict[str, object] = {}

    def fake_call(cmd, env=None):
        called["cmd"] = cmd
        called["reexec"] = (env or {}).get("GLOBALBAN_VENV_REEXEC")
        return 0

    monkeypatch.setattr(builtins, "__import__", fake_import)
    monkeypatch.setattr(app_mod.subprocess, "call", fake_call)

    try:
        app_mod.main(["--web-only", "--port", "8770"])
    except SystemExit as exc:
        assert exc.code == 0

    assert called["cmd"] == [str(fake_venv), "-m", "globalban.app", "--web-only", "--port", "8770"]
    assert called["reexec"] == "1"


def test_live_alerts_prioritize_real_alerts_and_signals_over_powershell_chatter(tmp_path: Path) -> None:
    alerts_file = tmp_path / "globalban-live-alerts.jsonl"
    lines = [
        json.dumps(
            {
                "event": "LIVE_ALERT",
                "timestamp": "2026-12-27T06:50:00Z",
                "severity": "CRITICAL",
                "score": 95,
                "host": "BUITRONGTHUC [192.168.52.1]",
                "username": "admin",
                "event_ids": [1116],
                "reasons": ["Windows Defender detected malware"],
            }
        )
    ]
    for i in range(160):
        lines.append(
            json.dumps(
                {
                    "event": "WINDOWS_EVENT",
                    "timestamp": f"2026-12-27T06:53:{i % 60:02d}Z",
                    "event_id": 40962,
                    "host": "BUITRONGTHUC [192.168.52.1]",
                    "username": "",
                    "detail": "",
                }
            )
        )
    alerts_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    service = _make_service(tmp_path)
    with (tmp_path / "config" / "config.yaml").open("a", encoding="utf-8") as cfg_f:
        cfg_f.write("policy:\n  block_private_addresses: false\n")
    try:
        app = create_web_app(service, auth_token="tok")
        client = TestClient(app)
        resp = client.get("/api/live/alerts?limit=150", headers={"X-GlobalBan-Token": "tok"})
        assert resp.status_code == 200
        payload = resp.json()
        assert payload["kpis"]["total"] == 1
        assert payload["items"][0]["kind"] == "LIVE_ALERT"
        assert payload["items"][0]["severity"] == "CRITICAL"

        ov = client.get("/api/overview", headers={"X-GlobalBan-Token": "tok"})
        assert ov.status_code == 200
        assert ov.json()["kpis"]["alerts_total"] >= 1
    finally:
        service.shutdown()


def test_benchmark_summary_run_and_sidebar_nav(tmp_path: Path) -> None:
    service = _make_service(tmp_path)
    with (tmp_path / "config" / "config.yaml").open("a", encoding="utf-8") as cfg_f:
        cfg_f.write("policy:\n  block_private_addresses: false\n")
    try:
        app = create_web_app(service, auth_token="tok")
        client = TestClient(app)

        index_resp = client.get("/?token=tok")
        assert index_resp.status_code == 200
        assert 'data-route="benchmark"' in index_resp.text

        summary_resp = client.get("/api/benchmark", headers={"X-GlobalBan-Token": "tok"})
        assert summary_resp.status_code == 200
        summary = summary_resp.json()
        assert "methods" in summary
        assert "combined_sigma_ueba" in summary["methods"]
        assert len(summary["case_by_case"]) >= 11

        run_resp = client.post("/api/benchmark/run", headers={"X-GlobalBan-Token": "tok"})
        assert run_resp.status_code == 200
        run_data = run_resp.json()
        assert run_data["methods"]["combined_sigma_ueba"]["f1"] == 1.0
        assert (tmp_path / "evaluation-report.json").is_file()
        assert (tmp_path / "docs" / "COMPARISON_SIGMA_UEBA_COMBINED.md").is_file()
        assert (tmp_path / "rules" / "dynamic_sigma_generated.yml").is_file()

        snap = client.get("/api/overview", headers={"X-GlobalBan-Token": "tok"}).json()
        assert snap["kpis"]["benchmark_f1"] == 1.0
    finally:
        service.shutdown()


def test_handoff_context_aware_hybrid_and_stage_unblock_all(tmp_path: Path) -> None:
    handoff = tmp_path / "blue_handoff_cases.jsonl"
    cases = [
        {
            "case_id": f"baseline-day-0{idx}",
            "is_malicious": False,
            "expected_detected": False,
            "technique_id": None,
            "host": "DESKTOP-LAB",
            "username": "DESKTOP-LAB\\PC1",
            "events": [
                {
                    "timestamp": f"2026-12-2{idx}T11:18:00Z",
                    "event_id": 1,
                    "provider": "Microsoft-Windows-Sysmon",
                    "host": "DESKTOP-LAB",
                    "username": "NETWORK SERVICE",
                    "fields": {
                        "Image": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe",
                        "ParentImage": "C:\\Windows\\System32\\svchost.exe",
                        "CommandLine": "C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding",
                        "User": "NT AUTHORITY\\NETWORK SERVICE",
                    },
                },
                {
                    "timestamp": f"2026-12-2{idx}T11:18:01Z",
                    "event_id": 1,
                    "provider": "Microsoft-Windows-Sysmon",
                    "host": "DESKTOP-LAB",
                    "username": "PC1",
                    "fields": {
                        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "ParentImage": "C:\\Windows\\explorer.exe",
                        "CommandLine": "powershell.exe -NoProfile -Command Get-Service | Select-Object -First 5; Get-Process | Select-Object -First 5",
                        "User": "DESKTOP-LAB\\PC1",
                    },
                },
                {
                    "timestamp": f"2026-12-2{idx}T11:18:02Z",
                    "event_id": 1,
                    "provider": "Microsoft-Windows-Sysmon",
                    "host": "DESKTOP-LAB",
                    "username": "PC1",
                    "fields": {
                        "Image": "C:\\Program Files\\Git\\cmd\\git.exe",
                        "ParentImage": "C:\\App\\Code.exe",
                        "CommandLine": '"C:\\Program Files\\Git\\cmd\\git.exe" fetch https://github.com/example/repo.git',
                        "User": "DESKTOP-LAB\\PC1",
                    },
                },
            ],
        }
        for idx in (1, 2, 3)
    ]
    cases.append(
        {
            "case_id": "atomic-T1059-001-test-01",
            "is_malicious": True,
            "expected_detected": True,
            "technique_id": "T1059.001",
            "host": "DESKTOP-LAB",
            "username": "DESKTOP-LAB\\PC1",
            "events": [
                {
                    "timestamp": "2026-12-26T11:25:00Z",
                    "event_id": 1,
                    "provider": "Microsoft-Windows-Sysmon",
                    "host": "DESKTOP-LAB",
                    "username": "PC1",
                    "fields": {
                        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "CommandLine": "powershell.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
                        "User": "DESKTOP-LAB\\PC1",
                    },
                }
            ],
        }
    )
    handoff.write_text("\n".join(json.dumps(c) for c in cases) + "\n", encoding="utf-8")

    service = _make_service(tmp_path)
    with (tmp_path / "config" / "config.yaml").open("a", encoding="utf-8") as cfg_f:
        cfg_f.write("policy:\n  block_private_addresses: false\n")
    try:
        app = create_web_app(service, auth_token="tok")
        client = TestClient(app)

        bench = client.get("/api/benchmark", headers={"X-GlobalBan-Token": "tok"}).json()
        real = bench["real_handoff_evaluation"]
        assert real is not None
        assert real["methods"]["sigma"]["fp"] == 3
        assert real["methods"]["combined_sigma_ueba"]["fp"] == 0
        assert real["methods"]["combined_sigma_ueba"]["tp"] == 1
        assert real["real_f1"] == 1.0

        blk = client.post(
            "/api/audit/approve-block",
            headers={"X-GlobalBan-Token": "tok"},
            json={"ip": "192.168.52.134", "live": False, "ttl_seconds": 0},
        )
        assert blk.status_code == 200
        assert blk.json()["ok"] is True

        unb = client.post(
            "/api/prevention/unblock-all",
            headers={"X-GlobalBan-Token": "tok"},
            json={"live": False},
        )
        assert unb.status_code == 200
        assert "192.168.52.134" in unb.json()["unblocked_ips"]
    finally:
        service.shutdown()


def test_light_and_dark_theme_switching_and_assets(tmp_path: Path) -> None:
    service = _make_service(tmp_path)
    try:
        app = create_web_app(service, auth_token="tok")
        client = TestClient(app)

        ov = client.get("/api/overview", headers={"X-GlobalBan-Token": "tok"})
        assert ov.status_code == 200
        assert ov.json()["theme"] == "dark"

        res_light = client.post(
            "/api/config/theme",
            headers={"X-GlobalBan-Token": "tok"},
            json={"theme": "light"},
        )
        assert res_light.status_code == 200
        assert res_light.json()["theme"] == "light"

        ov_light = client.get("/api/overview", headers={"X-GlobalBan-Token": "tok"})
        assert ov_light.json()["theme"] == "light"

        res_dark = client.post(
            "/api/config/theme",
            headers={"X-GlobalBan-Token": "tok"},
            json={"theme": "dark"},
        )
        assert res_dark.status_code == 200
        assert res_dark.json()["theme"] == "dark"

        index_resp = client.get("/?token=tok")
        assert index_resp.status_code == 200
        assert 'id="cmd-theme-switch"' in index_resp.text
        assert 'data-theme-choice="light"' in index_resp.text
        assert 'data-theme-choice="dark"' in index_resp.text

        tokens_resp = client.get("/static/css/tokens.css")
        assert tokens_resp.status_code == 200
        assert ':root[data-theme="light"]' in tokens_resp.text
        assert ':root[data-theme="dark"]' in tokens_resp.text
    finally:
        service.shutdown()


def test_telemetry_refresh_reloads_live_alerts_from_disk(tmp_path: Path) -> None:
    service = _make_service(tmp_path)
    try:
        app = create_web_app(service, auth_token="tok")
        client = TestClient(app)

        before = client.get("/api/telemetry", headers={"X-GlobalBan-Token": "tok"}).json()
        assert before["risk_signals"] == 0

        (tmp_path / "globalban-live-alerts.jsonl").write_text(
            json.dumps(
                {
                    "event": "LIVE_ALERT",
                    "timestamp": "2026-12-27T14:00:00Z",
                    "severity": "CRITICAL",
                    "score": 95,
                    "host": "WIN-RED [192.168.52.134]",
                    "username": "redtest",
                    "event_ids": [11],
                    "reasons": ["EICAR static file detected"],
                }
            )
            + "\n",
            encoding="utf-8",
        )

        after = client.get("/api/telemetry", headers={"X-GlobalBan-Token": "tok"}).json()
        assert after["risk_signals"] == 1
        assert after["events_observed"] >= 1
        assert len(after["events"]) >= 1

        # Verify Overview, Live Red Team, and Telemetry stay 100% synced even if noisy WARNING stdout lines occur
        service._alert_count = 24  # simulate stale inflated counter
        ov_sync = client.get("/api/overview", headers={"X-GlobalBan-Token": "tok"}).json()
        live_sync = client.get("/api/live/alerts", headers={"X-GlobalBan-Token": "tok"}).json()
        tel_sync = client.get("/api/telemetry", headers={"X-GlobalBan-Token": "tok"}).json()
        assert ov_sync["kpis"]["alerts_total"] == live_sync["kpis"]["total"] == tel_sync["risk_signals"] == 1

        reset_resp = client.post(
            "/api/workspace/reset",
            headers={"X-GlobalBan-Token": "tok"},
            json={"clear_audit": True},
        )
        assert reset_resp.status_code == 200
        snap_after = reset_resp.json()
        assert snap_after["kpis"]["events_total"] == 0
        assert snap_after["kpis"]["alerts_total"] == 0
        assert snap_after["kpis"]["prevented_total"] == 0
        assert snap_after["recent_events"] == []

        live_after = client.get("/api/live/alerts", headers={"X-GlobalBan-Token": "tok"}).json()
        assert live_after["kpis"]["total"] == 0
        assert live_after["items"] == []

        tel_after = client.get("/api/telemetry", headers={"X-GlobalBan-Token": "tok"}).json()
        assert tel_after["events_observed"] == 0
        assert tel_after["risk_signals"] == 0
        assert tel_after["events"] == []
    finally:
        service.shutdown()


def test_telemetry_top_sources_filters_out_pids_and_process_names(tmp_path: Path) -> None:
    service = _make_service(tmp_path)
    try:
        # Simulate noisy monitor lines containing target=34 or target=powershell.exe
        service._ingest_line_locked("AUTO-PREVENTED [terminate_process] target=34 host=WIN-HOST user=main")
        service._ingest_line_locked("AUTO-PREVENTED [terminate_process] target=powershell.exe host=WIN-HOST user=main")
        service._ingest_line_locked("Suspicious Windows event id=4625 source_network=192.168.52.134 user=redtest")

        app = create_web_app(service, auth_token="tok")
        client = TestClient(app)
        tel = client.get("/api/telemetry", headers={"X-GlobalBan-Token": "tok"}).json()
        ips = [item["ip"] for item in tel["top_sources"]]
        assert "192.168.52.134" in ips
        assert "34" not in ips
        assert "powershell.exe" not in ips
    finally:
        service.shutdown()




