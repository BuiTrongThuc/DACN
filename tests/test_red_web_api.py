from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from attack_simulator.service import RedTeamConsoleService, is_allowed_console_target_ip
from redteam_web.api import create_app


@pytest.fixture()
def console_client(tmp_path: Path):
    svc = RedTeamConsoleService(output_dir=tmp_path)
    token = "test-session-token-2026"
    app = create_app(service=svc, session_token=token)
    with TestClient(app) as client:
        yield client, svc, token
    svc.shutdown()


def test_health_is_public_and_protected_routes_require_token(console_client) -> None:
    client, _svc, token = console_client

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["auth_required"] is True

    # Missing token -> 401
    for path in ("/api/overview", "/api/techniques", "/api/evaluation/summary", "/api/atomic/list"):
        assert client.get(path).status_code == 401

    # Wrong token -> 401
    assert client.get("/api/overview", headers={"X-GlobalBan-Token": "wrong"}).status_code == 401

    # Header token -> 200
    ok = client.get("/api/overview", headers={"X-GlobalBan-Token": token})
    assert ok.status_code == 200
    assert ok.json()["settings"]["target_ip"] == "192.168.17.1"

    # Root HTML sets gb_token cookie when ?token= matches
    index_resp = client.get(f"/?token={token}")
    assert index_resp.status_code == 200
    assert "GlobalBan | Red Team Attack Console" in index_resp.text
    assert 'data-route="benchmark"' not in index_resp.text
    assert "gb_token" in index_resp.cookies

    # Cookie auth works automatically on subsequent calls
    cookie_resp = client.get("/api/settings")
    assert cookie_resp.status_code == 200


def test_techniques_catalog_contains_24_techniques_and_9_tactics(console_client) -> None:
    client, _svc, token = console_client
    resp = client.get("/api/techniques", headers={"X-GlobalBan-Token": token})
    assert resp.status_code == 200
    data = resp.json()

    assert data["total"] == 24
    assert len(data["techniques"]) == 24
    assert len(data["tactics"]) == 9

    step_ids = {t["step_id"] for t in data["techniques"]}
    for expected in ("baseline", "T1059.001", "T1110.001", "T1071.001", "ContextDev"):
        assert expected in step_ids


def test_target_ip_safeguard_and_approval_gate(console_client) -> None:
    client, _svc, token = console_client
    headers = {"X-GlobalBan-Token": token}

    assert is_allowed_console_target_ip("192.168.17.1") is True
    assert is_allowed_console_target_ip("192.168.52.136") is True
    assert is_allowed_console_target_ip("127.0.0.1") is True
    assert is_allowed_console_target_ip("8.8.8.8") is False
    assert is_allowed_console_target_ip("10.0.0.1") is False

    # Reject non-lab IP on settings & single execution
    bad_settings = client.post("/api/settings", headers=headers, json={"target_ip": "8.8.8.8"})
    assert bad_settings.status_code == 400

    bad_single = client.post(
        "/api/campaign/single",
        headers=headers,
        json={"step_id": "T1110.001", "target_ip": "8.8.8.8", "approved": True},
    )
    assert bad_single.status_code == 400

    # Safe-mode rejects live execution without approval
    unapproved = client.post(
        "/api/campaign/single",
        headers=headers,
        json={"step_id": "T1059.001", "target_ip": "192.168.17.1", "approved": False},
    )
    assert unapproved.status_code == 403

    # Dry-run succeeds without executing OS command
    dry = client.post(
        "/api/campaign/single",
        headers=headers,
        json={"step_id": "T1110.001", "target_ip": "192.168.17.1", "dry_run": True},
    )
    assert dry.status_code == 200
    assert dry.json()["mode"] == "dry_run"
    assert "192.168.17.1" in dry.json()["command_preview"]


def test_evaluation_dataset_and_xml_inspector_in_tmp_path(console_client, tmp_path: Path) -> None:
    client, _svc, token = console_client
    headers = {"X-GlobalBan-Token": token}

    eval_resp = client.post(
        "/api/evaluation/run",
        headers=headers,
        json={
            "campaigns_per_scenario": 2,
            "benign_count": 30,
            "fp_noise_count": 5,
            "seed": 77,
            "evaluate_ueba": True,
            "evaluate_lolbin": True,
        },
    )
    assert eval_resp.status_code == 200
    payload = eval_resp.json()
    report = payload["report"]
    assert report["metrics"]["precision"] == 1.0
    assert report["metrics"]["recall"] == 1.0
    assert (tmp_path / "evaluation_report.json").is_file()
    assert (tmp_path / "simulated_windows_eval.jsonl").is_file()

    comp = payload["comparison"]
    assert "sigma_metrics" in comp
    assert "ueba_metrics" in comp
    assert "combined_metrics" in comp
    assert len(comp["comparison_table"]) >= 4

    # Filter dataset records for 4625 malicious events
    rec_resp = client.get(
        "/api/dataset/records?event_id=4625&only_malicious=true",
        headers=headers,
    )
    assert rec_resp.status_code == 200
    recs = rec_resp.json()["records"]
    assert len(recs) > 0
    first_idx = recs[0]["index"]

    inspect_resp = client.post(
        "/api/xml/inspect",
        headers=headers,
        json={"index": first_idx},
    )
    assert inspect_resp.status_code == 200
    insp = inspect_resp.json()
    assert insp["parsed"]["event_id"] == 4625
    assert "<Event" in insp["pretty_xml"]


def test_atomic_handoff_and_static_assets(console_client, monkeypatch: pytest.MonkeyPatch) -> None:
    client, svc, token = console_client
    headers = {"X-GlobalBan-Token": token}

    atomic_resp = client.get("/api/atomic/list", headers=headers)
    assert atomic_resp.status_code == 200
    adata = atomic_resp.json()
    assert adata["summary"]["total_cases"] >= 1
    assert len(adata["atomic_tests"]) == 22

    # export_evtx setting toggle works
    upd = client.post("/api/settings", headers=headers, json={"export_evtx": False})
    assert upd.status_code == 200
    assert upd.json()["export_evtx"] is False

    # export-handoff endpoint requires auth and invokes service method
    assert client.post("/api/atomic/export-handoff").status_code == 401
    monkeypatch.setattr(
        svc,
        "run_export_blue_handoff",
        lambda: {"returncode": 0, "passed": True, "output": "OK", "output_path": "blue_handoff_cases.jsonl", "exists": True},
    )
    exp_resp = client.post("/api/atomic/export-handoff", headers=headers)
    assert exp_resp.status_code == 200
    assert exp_resp.json()["passed"] is True
    assert "summary" in exp_resp.json()

    for asset in (
        "/static/styles.css",
        "/static/js/app.js",
        "/static/js/views/attack_command.js",
        "/static/js/views/mitre_matrix.js",
        "/static/js/views/xml_lab.js",
        "/static/js/views/atomic_handoff.js",
        "/static/js/views/bridge_settings.js",
    ):
        r = client.get(asset)
        assert r.status_code == 200


def test_push_xml_preserves_blue_team_ingest_contract(console_client) -> None:
    client, _svc, token = console_client
    captured: list[dict] = []

    class BlueMockHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/v1/health":
                raw = json.dumps({"status": "ok", "service": "globalban-remote-ingest", "port": self.server.server_address[1], "auth_required": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers["Content-Length"])
            body = json.loads(self.rfile.read(length))
            captured.append({
                "path": self.path,
                "token": self.headers.get("X-GlobalBan-Token"),
                "body": body,
            })
            raw = json.dumps({"accepted": len(body.get("events", [])), "alerts_triggered": 1}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, _fmt: str, *_args) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), BlueMockHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        headers = {"X-GlobalBan-Token": token}
        test_conn = client.post(
            "/api/forwarder/test-connection",
            headers=headers,
            json={"target_ip": "127.0.0.1", "port": port, "token": "globalban-lab-2026"},
        )
        assert test_conn.status_code == 200
        assert test_conn.json()["status"] == "connected"

        push = client.post(
            "/api/forwarder/push-xml",
            headers=headers,
            json={
                "target_ip": "127.0.0.1",
                "port": port,
                "token": "globalban-lab-2026",
                "xml_events": ["<Event><System><EventID>4625</EventID></System></Event>"],
            },
        )
        assert push.status_code == 200
        assert push.json()["response"]["accepted"] == 1
        assert len(captured) == 1
        assert captured[0]["path"] == "/api/v1/ingest/xml"
        assert captured[0]["token"] == "globalban-lab-2026"
        assert captured[0]["body"]["events"] == ["<Event><System><EventID>4625</EventID></System></Event>"]
    finally:
        server.shutdown()
        t.join(timeout=3)
        server.server_close()
