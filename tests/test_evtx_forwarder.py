import json
import ssl
from http.server import HTTPServer
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from globalban.redteam import forwarder
from globalban.ingestion import receiver
from globalban.ingestion.receiver import _client_is_allowed, init_receiver


def _event_xml(event_id: int, timestamp: str) -> str:
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><Provider Name=\"Microsoft-Windows-Security-Auditing\"/>"
        f"<EventID>{event_id}</EventID><TimeCreated SystemTime=\"{timestamp}\"/>"
        "<Computer>WS-01</Computer></System><EventData>"
        '<Data Name="TargetUserName">alice</Data></EventData></Event>'
    )


def test_validate_endpoint_requires_private_lab_api_url():
    assert forwarder.validate_endpoint(
        "http://192.168.52.136:8500/api/log"
    ) == "http://192.168.52.136:8500/api/log"
    with pytest.raises(ValueError, match="private or loopback"):
        forwarder.validate_endpoint("https://8.8.8.8:8500/api/log")
    with pytest.raises(ValueError, match="/api/log"):
        forwarder.validate_endpoint("http://192.168.52.136:8500/events")


def test_sending_requires_https_and_bearer_token():
    with pytest.raises(ValueError, match="requires an HTTPS"):
        forwarder._require_send_credentials(
            "http://192.168.52.136:8500/api/log", "token"
        )
    with pytest.raises(ValueError, match="GLOBALBAN_RECEIVER_TOKEN"):
        forwarder._require_send_credentials(
            "https://192.168.52.136:8500/api/log", None
        )


def test_normalize_live_event_marks_mode_and_preserves_receiver_xml():
    raw_xml = _event_xml(4688, "2025-01-01T10:00:00Z")

    payload = forwarder.normalize_event(
        raw_xml, telemetry_mode="live", source="redteam-harness"
    )

    assert payload["telemetry_mode"] == "live"
    assert payload["source"] == "redteam-harness"
    assert payload["event"]["event_id"] == 4688
    assert payload["xml"] == raw_xml


def test_order_event_xml_sorts_oldest_first_and_counts_invalid():
    old = _event_xml(4624, "2025-01-01T10:00:00")
    new = _event_xml(4688, "2025-01-01T10:05:00Z")

    ordered, skipped = forwarder.order_event_xml(
        [new, "<not-an-event>", old]
    )

    assert ordered == [old, new]
    assert skipped == 1


def test_forward_evtx_defaults_to_dry_run(monkeypatch, tmp_path):
    source = tmp_path / "events.evtx"
    source.touch()
    records = [_event_xml(4624, "2025-01-01T10:00:00Z")]
    monkeypatch.setattr(forwarder, "read_evtx_events", lambda *args, **kwargs: records)
    monkeypatch.setattr(
        forwarder,
        "_post_event",
        lambda *args, **kwargs: pytest.fail("dry-run must not send"),
    )

    summary = forwarder.forward_evtx(
        source, "http://192.168.52.136:8500/api/log"
    )

    assert summary.events_read == 1
    assert summary.events_sent == 0


def test_forward_evtx_sends_in_timestamp_order(monkeypatch, tmp_path):
    source = tmp_path / "events.evtx"
    source.touch()
    old = _event_xml(4624, "2025-01-01T10:00:00Z")
    new = _event_xml(4688, "2025-01-01T10:05:00Z")
    sent = []
    monkeypatch.setenv("GLOBALBAN_RECEIVER_TOKEN", "test-token")
    monkeypatch.setattr(forwarder, "read_evtx_events", lambda *args, **kwargs: [new, old])
    monkeypatch.setattr(
        forwarder,
        "_post_event",
        lambda endpoint, record, timeout, **kwargs: sent.append(record) or False,
    )

    summary = forwarder.forward_evtx(
        source, "https://192.168.52.136:8500/api/log", send=True
    )

    assert sent == [old, new]
    assert summary.events_sent == 2


def test_live_forwarder_preview_reads_recent_events_without_network(monkeypatch):
    records = [
        _event_xml(4624, "2025-01-01T10:00:00Z"),
        _event_xml(4688, "2025-01-01T10:05:00Z"),
    ]
    calls = []

    def fake_read(log_names, *, lookback_seconds):
        calls.append((tuple(log_names), lookback_seconds))
        return records

    monkeypatch.setattr(forwarder, "read_windows_events", fake_read)
    monkeypatch.setattr(
        forwarder,
        "_post_event",
        lambda *args, **kwargs: pytest.fail("preview must not send"),
    )

    summary = forwarder.forward_live_events(
        "https://192.168.52.136:8500/api/log",
        lookback_minutes=30,
        max_events=100,
    )

    assert calls == [(forwarder.LIVE_CHANNELS, 1800)]
    assert summary.events_read == 2
    assert summary.events_sent == 0


def test_live_forwarder_caps_sent_records_at_100(monkeypatch):
    records = [
        _event_xml(4688, f"2025-01-01T10:{index // 60:02}:{index % 60:02}Z")
        for index in range(102)
    ]
    sent = []
    monkeypatch.setenv("GLOBALBAN_RECEIVER_TOKEN", "test-token")
    monkeypatch.setattr(forwarder, "read_windows_events", lambda *args, **kwargs: records)
    monkeypatch.setattr(
        forwarder,
        "_post_event",
        lambda endpoint, record, timeout, **kwargs: sent.append(record) or False,
    )

    summary = forwarder.forward_live_events(
        "https://192.168.52.136:8500/api/log", send=True
    )

    assert summary.events_read == 102
    assert summary.events_sent == 100
    assert sent == records[2:]


def test_post_event_sends_normalized_json_with_bearer_token(monkeypatch):
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        @staticmethod
        def read():
            return b'{"status":"accepted","alert":true}'

    requests = []
    monkeypatch.setattr(
        forwarder,
        "urlopen",
        lambda request, timeout, context: requests.append(
            (request, timeout, context)
        )
        or Response(),
    )

    alert = forwarder._post_event(
        "https://192.168.52.136:8500/api/log",
        _event_xml(4688, "2025-01-01T10:00:00Z"),
        5,
        token="test-token",
        telemetry_mode="live",
        source="redteam-harness",
    )

    request, timeout, context = requests[0]
    payload = json.loads(request.data.decode("utf-8"))
    assert alert is True
    assert timeout == 5
    assert request.get_header("Authorization") == "Bearer test-token"
    assert request.get_header("Content-type") == "application/json; charset=utf-8"
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert payload["telemetry_mode"] == "live"
    assert payload["source"] == "redteam-harness"
    assert payload["event"]["event_id"] == 4688


def test_receiver_allows_only_loopback_and_configured_clients(tmp_path):
    init_receiver(tmp_path / "missing-baseline.json", allowed_clients=("192.168.52.200",))

    assert _client_is_allowed("127.0.0.1")
    assert _client_is_allowed("192.168.52.200")
    assert not _client_is_allowed("192.168.52.201")


def test_receiver_persists_accepted_events_for_dashboard(monkeypatch, tmp_path):
    alert_log = tmp_path / "globalban-live-alerts.jsonl"
    monkeypatch.setattr(receiver, "_ALERTS_LOG", alert_log)
    init_receiver(tmp_path / "missing-baseline.json")
    server = HTTPServer(("127.0.0.1", 0), receiver.LogIngestionHandler)
    thread = Thread(target=server.serve_forever)
    thread.start()
    request = Request(
        f"http://127.0.0.1:{server.server_port}/api/log",
        data=_event_xml(4624, "2025-01-01T10:00:00Z").encode("utf-8"),
        headers={"Content-Type": "application/xml"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=2) as response:
            payload = json.loads(response.read().decode("utf-8"))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    record = json.loads(alert_log.read_text(encoding="utf-8").splitlines()[0])
    assert payload["status"] == "accepted"
    assert record["event"] == "WINDOWS_EVENT"
    assert record["event_id"] == 4624
    assert record["host"] == "WS-01"


def test_authenticated_receiver_requires_bearer_and_live_contract(monkeypatch, tmp_path):
    alert_log = tmp_path / "globalban-live-alerts.jsonl"
    token = "t" * 40
    monkeypatch.setattr(receiver, "_ALERTS_LOG", alert_log)
    monkeypatch.setattr(receiver, "_RECEIVER_TOKEN", token)
    monkeypatch.setattr(receiver, "_TLS_ENABLED", True)
    init_receiver(tmp_path / "missing-baseline.json")
    server = HTTPServer(("127.0.0.1", 0), receiver.LogIngestionHandler)
    thread = Thread(target=server.serve_forever)
    thread.start()
    endpoint = f"http://127.0.0.1:{server.server_port}/api/log"
    raw_xml = _event_xml(4688, "2025-01-01T10:00:00Z")
    try:
        unauthenticated = Request(
            endpoint,
            data=b"",
            headers={"Content-Type": "application/xml"},
            method="POST",
        )
        with pytest.raises(HTTPError) as unauthorized:
            urlopen(unauthenticated, timeout=2)
        assert unauthorized.value.code == 401

        raw_request = Request(
            endpoint,
            data=raw_xml.encode("utf-8"),
            headers={"Authorization": f"Bearer {token}"},
            method="POST",
        )
        with pytest.raises(HTTPError) as wrong_contract:
            urlopen(raw_request, timeout=2)
        assert wrong_contract.value.code == 415

        payload = forwarder.normalize_event(
            raw_xml, telemetry_mode="live", source="redteam-harness"
        )
        authorized = Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urlopen(authorized, timeout=2) as response:
            accepted = json.loads(response.read().decode("utf-8"))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    record = json.loads(alert_log.read_text(encoding="utf-8").splitlines()[0])
    assert accepted["status"] == "accepted"
    assert record["event_id"] == 4688


def test_receiver_rejects_token_without_tls(monkeypatch):
    monkeypatch.delenv("GLOBALBAN_RECEIVER_TOKEN", raising=False)

    with pytest.raises(ValueError, match="configured together"):
        receiver.run_receiver(
            host="127.0.0.1", port=0, receiver_token="t" * 40
        )
