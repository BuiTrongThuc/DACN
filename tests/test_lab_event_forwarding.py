from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "redteam-harness"))

from globalban.ingestion.evtx import WindowsEvent, read_evtx_events, read_live_windows_events
from attack_simulator.core.xml_utils import build_windows_event_xml
from red_event_contract import (
    DEFAULT_BLUE_URL,
    SCHEMA_NAME,
    build_case_envelopes,
    build_live_envelopes,
    event_envelope,
    validate_ingest_url,
)
from red_forwarder import (
    MAX_EVENT_XML_BYTES,
    execute_allowlisted_response,
    filter_safe_xml_events,
    is_allowlisted_active_response,
    poll_local_windows_xml,
    validate_forwarder_server,
)
from globalban.ingestion.evtx import _parse_event_xml
from send_demo_events import (
    _lookback_minutes,
    main,
    send_demo_events,
)


class RequestCaptureServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        token: str,
        mismatched_ack: bool = False,
        redirect: bool = False,
    ) -> None:
        super().__init__(("127.0.0.1", 0), RequestCaptureHandler)
        self.token = token
        self.mismatched_ack = mismatched_ack
        self.redirect = redirect
        self.requests: list[dict[str, Any]] = []


class RequestCaptureHandler(BaseHTTPRequestHandler):
    server: RequestCaptureServer

    def do_POST(self) -> None:
        content_length = int(self.headers["Content-Length"])
        payload = json.loads(self.rfile.read(content_length))
        if self.headers.get("Authorization") != f"Bearer {self.server.token}":
            self.send_response(401)
            self.end_headers()
            return
        self.server.requests.append({
            "path": self.path,
            "content_type": self.headers.get("Content-Type"),
            "idempotency_key": self.headers.get("Idempotency-Key"),
            "payload": payload,
        })
        if self.server.redirect:
            self.send_response(302)
            self.send_header("Location", "https://8.8.8.8/api/log")
            self.end_headers()
            return
        body = json.dumps({
            "accepted": True,
            "event_key": "wrong-key" if self.server.mismatched_ack else payload["event_key"],
            "alerts": [{"rule_id": "MOCK-ALERT"}],
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: Any) -> None:
        _ = (_format, _args)


class RedEventForwardingTests(unittest.TestCase):
    def test_posts_versioned_event_and_requires_matching_acknowledgement(self) -> None:
        token = "t" * 32
        server = RequestCaptureServer(token)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/api/log"
            results = send_demo_events(url, token)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

        self.assertEqual(len(server.requests), 1)
        request = server.requests[0]
        payload = request["payload"]
        self.assertEqual(request["path"], "/api/log")
        self.assertEqual(request["content_type"], "application/json")
        self.assertEqual(request["idempotency_key"], payload["event_key"])
        self.assertEqual(payload["schema"], SCHEMA_NAME)
        expected_case_ref = "redcase-" + hashlib.sha256(b"soc-demo-01").hexdigest()[:16]
        self.assertEqual(payload["case_id"], expected_case_ref)
        self.assertNotIn("powershell", payload["case_id"])
        self.assertEqual(payload["telemetry_mode"], "fixture")
        self.assertEqual(payload["event"]["event_id"], 4688)
        self.assertIn("-EncodedCommand [REDACTED-DEMO-PAYLOAD]", payload["event"]["fields"]["CommandLine"])
        self.assertEqual(results[0]["event_key"], payload["event_key"])
        self.assertEqual(results[0]["alerts"][0]["rule_id"], "MOCK-ALERT")

    def test_rejects_mismatched_blue_acknowledgement(self) -> None:
        token = "t" * 32
        server = RequestCaptureServer(token, mismatched_ack=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/api/log"
            with self.assertRaisesRegex(RuntimeError, "mismatched event_key"):
                send_demo_events(url, token)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

    def test_does_not_follow_receiver_redirects(self) -> None:
        token = "t" * 32
        server = RequestCaptureServer(token, redirect=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/api/log"
            with self.assertRaisesRegex(RuntimeError, "HTTP 302"):
                send_demo_events(url, token)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()
        self.assertEqual(len(server.requests), 1)

    def test_remote_blue_endpoint_requires_https(self) -> None:
        with self.assertRaisesRegex(ValueError, "HTTPS is required"):
            send_demo_events("http://192.168.52.136:8500/api/log", "t" * 32)

    def test_default_endpoint_matches_blue_receiver_address(self) -> None:
        self.assertEqual(DEFAULT_BLUE_URL, "https://192.168.52.136:8500/api/log")

    def test_live_lookback_window_is_bounded(self) -> None:
        self.assertEqual(_lookback_minutes("15"), 15)
        for value in ("0", "1441", "fifteen"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                _lookback_minutes(value)

    def test_live_cli_defaults_to_preview_without_sending(self) -> None:
        start = datetime(2026, 12, 4, 10, tzinfo=timezone.utc)
        event = WindowsEvent(
            event_id=4688,
            timestamp=start + timedelta(seconds=5),
            host="RED-LAB",
            username="lab-user",
            fields={"NewProcessName": "notepad.exe"},
            provider="Microsoft-Windows-Security-Auditing",
        )
        envelope = event_envelope("live-cli-case", event, telemetry_mode="live")
        output = io.StringIO()

        with (
            patch.object(sys, "argv", ["send_demo_events.py", "--lookback-minutes", "15"]),
            patch("send_demo_events.build_live_envelopes", return_value=[envelope]),
            redirect_stdout(output),
        ):
            main()

        payload = json.loads(output.getvalue())
        self.assertFalse(payload["network_request"])
        self.assertEqual(payload["events"][0]["telemetry_mode"], "live")

    def test_live_cli_sends_only_with_explicit_send_flag(self) -> None:
        start = datetime(2026, 12, 4, 10, tzinfo=timezone.utc)
        event = WindowsEvent(
            event_id=4688,
            timestamp=start + timedelta(seconds=5),
            host="RED-LAB",
            username="lab-user",
            fields={"NewProcessName": "notepad.exe"},
            provider="Microsoft-Windows-Security-Auditing",
        )
        envelope = event_envelope("live-cli-case", event, telemetry_mode="live")
        acknowledgement = {
            "accepted": True,
            "event_key": envelope["event_key"],
            "alerts": [],
        }
        output = io.StringIO()

        with (
            patch.object(sys, "argv", [
                "send_demo_events.py",
                "--lookback-minutes",
                "15",
                "--send",
            ]),
            patch.dict(os.environ, {"GLOBALBAN_INGEST_TOKEN": "t" * 32}),
            patch("send_demo_events.build_live_envelopes", return_value=[envelope]),
            patch("send_demo_events._send_event", return_value=acknowledgement) as send,
            redirect_stdout(output),
        ):
            main()

        send.assert_called_once_with(
            DEFAULT_BLUE_URL,
            "t" * 32,
            envelope,
            None,
        )

    def test_live_reader_parses_bounded_windows_event_log_response(self) -> None:
        start = datetime(2026, 12, 4, 10, tzinfo=timezone.utc)
        end = start + timedelta(minutes=15)
        event_xml = build_windows_event_xml(
            provider="Microsoft-Windows-Security-Auditing",
            computer="RED-LAB",
            event_id=4688,
            timestamp=start + timedelta(seconds=5),
            data_fields={"NewProcessName": "notepad.exe", "SubjectUserName": "lab-user"},
        )
        completed = subprocess.CompletedProcess(
            args=["powershell.exe"],
            returncode=0,
            stdout=json.dumps([event_xml]),
            stderr="",
        )

        with (
            patch("globalban.ingestion.evtx.sys.platform", "win32"),
            patch("globalban.ingestion.evtx.subprocess.run", return_value=completed) as run,
        ):
            events = read_live_windows_events(start, end, ("Security",))

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_id, 4688)
        self.assertEqual(events[0].host, "RED-LAB")
        self.assertEqual(events[0].provider, "Microsoft-Windows-Security-Auditing")
        self.assertEqual(events[0].username, "lab-user")
        self.assertEqual(run.call_args.kwargs["env"]["SOC_LOG_NAMES"], "Security")

    def test_live_forwarding_sorts_events_and_marks_live_telemetry(self) -> None:
        start = datetime(2026, 12, 4, 10, tzinfo=timezone.utc)
        end = start + timedelta(minutes=15)
        later = WindowsEvent(
            event_id=4688,
            timestamp=start + timedelta(seconds=8),
            host="RED-LAB",
            username="lab-user",
            fields={"NewProcessName": "notepad.exe"},
            provider="Microsoft-Windows-Security-Auditing",
        )
        earlier = WindowsEvent(
            event_id=4624,
            timestamp=start + timedelta(seconds=3),
            host="RED-LAB",
            username="lab-user",
            fields={"LogonType": "2"},
            provider="Microsoft-Windows-Security-Auditing",
        )

        with patch(
            "red_event_contract.read_live_windows_events",
            return_value=[later, earlier],
        ):
            envelopes = build_live_envelopes(start, end)

        self.assertEqual(
            [envelope["event"]["event_id"] for envelope in envelopes],
            [4624, 4688],
        )
        self.assertTrue(all(envelope["telemetry_mode"] == "live" for envelope in envelopes))
        self.assertTrue(all(envelope["event"]["host"] == "RED-LAB" for envelope in envelopes))

    def test_live_forwarding_rejects_more_than_100_events(self) -> None:
        start = datetime(2026, 12, 4, 10, tzinfo=timezone.utc)
        end = start + timedelta(minutes=15)
        events = [
            WindowsEvent(
                event_id=4688,
                timestamp=start + timedelta(seconds=index),
                host="RED-LAB",
                username="lab-user",
                fields={"RecordNumber": str(index)},
                provider="Microsoft-Windows-Security-Auditing",
            )
            for index in range(101)
        ]

        with patch("red_event_contract.read_live_windows_events", return_value=events):
            with self.assertRaisesRegex(ValueError, "more than 100 events"):
                build_live_envelopes(start, end)

    def test_live_forwarding_does_not_fall_back_when_window_is_empty(self) -> None:
        start = datetime(2026, 12, 4, 10, tzinfo=timezone.utc)
        end = start + timedelta(minutes=15)
        with patch("red_event_contract.read_live_windows_events", return_value=[]):
            with self.assertRaisesRegex(ValueError, "No Windows events"):
                build_live_envelopes(start, end)

    def test_case_forwarding_filters_evtx_by_recorded_time_without_label_filtering(self) -> None:
        start = datetime(2026, 12, 4, 10, tzinfo=timezone.utc)
        end = start + timedelta(minutes=1)
        event_in_window = WindowsEvent(
            event_id=4688,
            timestamp=start + timedelta(seconds=5),
            host="RED-LAB",
            username="test-user",
            fields={"CommandLine": "powershell.exe -EncodedCommand [REDACTED]"},
            provider="Microsoft-Windows-Security-Auditing",
        )
        unexpected_event_id = WindowsEvent(
            event_id=4625,
            timestamp=start + timedelta(seconds=6),
            host="RED-LAB",
            username="test-user",
            fields={},
            provider="Microsoft-Windows-Security-Auditing",
        )
        out_of_window = WindowsEvent(
            event_id=4688,
            timestamp=end + timedelta(seconds=1),
            host="RED-LAB",
            username="test-user",
            fields={},
            provider="Microsoft-Windows-Security-Auditing",
        )

        with tempfile.TemporaryDirectory() as temporary_directory:
            artifacts = Path(temporary_directory)
            metadata = artifacts / "metadata"
            case_directory = artifacts / "atomic" / "case-1"
            metadata.mkdir()
            case_directory.mkdir(parents=True)
            (case_directory / "Security.evtx").write_bytes(b"test-fixture")
            (metadata / "red_ground_truth.json").write_text(
                json.dumps([{
                    "case_id": "case-1",
                    "start_timestamp_utc": start.isoformat(),
                    "end_timestamp_utc": end.isoformat(),
                    "log_path": "atomic/case-1",
                }]),
                encoding="utf-8",
            )
            with patch(
                "red_event_contract.read_evtx_events",
                return_value=[unexpected_event_id, event_in_window, out_of_window],
            ):
                envelopes = build_case_envelopes("case-1", artifacts)

        self.assertEqual(len(envelopes), 2)
        forwarded_events = [envelope["event"] for envelope in envelopes]
        self.assertEqual(
            [event["timestamp"] for event in forwarded_events],
            [
                event_in_window.timestamp.isoformat(timespec="microseconds").replace("+00:00", "Z"),
                unexpected_event_id.timestamp.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            ],
        )
        self.assertEqual(
            {event["event_id"] for event in forwarded_events},
            {4625, 4688},
        )
        self.assertTrue(all(event["host"] == "RED-LAB" for event in forwarded_events))
        self.assertTrue(all(
            event["provider"] == "Microsoft-Windows-Security-Auditing"
            for event in forwarded_events
        ))
        self.assertTrue(all(envelope["telemetry_mode"] == "evtx" for envelope in envelopes))
        expected_case_ref = "redcase-" + hashlib.sha256(b"case-1").hexdigest()[:16]
        self.assertTrue(all(envelope["case_id"] == expected_case_ref for envelope in envelopes))

    def test_ingest_and_forwarder_urls_accept_lab_subnets_and_block_external_ips(self) -> None:
        validate_ingest_url("https://192.168.52.136:8500/api/log")
        validate_ingest_url("https://192.168.17.1:8500/api/log")
        with self.assertRaises(ValueError):
            validate_ingest_url("https://8.8.8.8:8500/api/log")
        with self.assertRaises(ValueError):
            validate_ingest_url("https://10.0.0.5:8500/api/log")

        self.assertEqual(validate_forwarder_server("http://192.168.17.1:8765/"), "http://192.168.17.1:8765")
        self.assertEqual(validate_forwarder_server("http://192.168.52.136:8765"), "http://192.168.52.136:8765")
        self.assertEqual(validate_forwarder_server("http://127.0.0.1:8765"), "http://127.0.0.1:8765")
        for bad_url in ("http://8.8.8.8:8765", "http://10.10.1.5:8765", "ftp://192.168.17.1:8765"):
            with self.subTest(bad_url=bad_url), self.assertRaises(ValueError):
                validate_forwarder_server(bad_url)

    def test_forwarder_poll_survives_powershell_timeout(self) -> None:
        timeout_exc = subprocess.TimeoutExpired(cmd=["powershell.exe"], timeout=20.0)
        with patch("red_forwarder.subprocess.run", side_effect=timeout_exc):
            records = poll_local_windows_xml(["Security"], lookback_seconds=10, timeout_seconds=20.0)
        self.assertEqual(records, [])

    def test_active_response_blocks_protected_services_and_processes(self) -> None:
        # Critical services must never be stoppable
        for svc in ("WinDefend", "EventLog", "mpssvc", "RpcSs", "BFE"):
            self.assertFalse(is_allowlisted_active_response(["sc", "stop", svc]))
        self.assertTrue(is_allowlisted_active_response(["sc", "stop", "GlobalBanAuditSvc"]))

        # Microsoft system scheduled tasks must be blocked
        self.assertFalse(
            is_allowlisted_active_response(["schtasks", "/Delete", "/TN", "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag", "/F"])
        )
        self.assertTrue(
            is_allowlisted_active_response(["schtasks", "/Delete", "/TN", "GlobalBanEvalTask", "/F"])
        )

        # System PIDs and own PID must be blocked
        self.assertFalse(is_allowlisted_active_response(["taskkill", "/F", "/PID", "4"]))
        self.assertFalse(is_allowlisted_active_response(["taskkill", "/F", "/PID", str(os.getpid())]))

        # Critical OS process image resolved at runtime must be blocked
        with patch("red_forwarder._resolve_pid_image_name", return_value="lsass.exe"):
            msg = execute_allowlisted_response(
                {"action_type": "kill_process", "command": ["taskkill", "/F", "/PID", "99999"]},
                enable_exec=True,
            )
        self.assertIn("Blocked (protected Windows process 'lsass.exe'", msg)

    def test_read_evtx_events_enforces_utc_window_in_python(self) -> None:
        start = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)
        end = datetime(2026, 12, 4, 10, 5, tzinfo=timezone.utc)
        inside_xml = build_windows_event_xml(
            provider="Microsoft-Windows-Security-Auditing",
            computer="RED-LAB",
            event_id=4688,
            timestamp=start + timedelta(minutes=2),
            data_fields={"NewProcessName": "powershell.exe", "SubjectUserName": "lab-user"},
        )
        outside_xml = build_windows_event_xml(
            provider="Microsoft-Windows-Security-Auditing",
            computer="RED-LAB",
            event_id=4688,
            timestamp=start + timedelta(hours=7),
            data_fields={"NewProcessName": "notepad.exe", "SubjectUserName": "lab-user"},
        )
        completed = subprocess.CompletedProcess(
            args=["powershell.exe"],
            returncode=0,
            stdout=json.dumps([inside_xml, outside_xml]),
            stderr="",
        )
        with tempfile.TemporaryDirectory() as tmp:
            evtx_file = Path(tmp) / "Security.evtx"
            evtx_file.write_bytes(b"ElfFile\x00")
            with (
                patch("globalban.ingestion.evtx.sys.platform", "win32"),
                patch("globalban.ingestion.evtx.subprocess.run", return_value=completed),
            ):
                events = read_evtx_events(evtx_file, start, end)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].fields["NewProcessName"], "powershell.exe")

    def test_xml_safety_guard_matches_blue_parser_limits(self) -> None:
        valid_xml = "<Event><System><Provider Name='Security'/><EventID>5145</EventID><TimeCreated SystemTime='2026-12-27T10:00:00Z'/><Computer>RED</Computer></System><EventData><Data Name='ShareName'>\\\\*\\IPC$</Data><Data Name='RelativeTargetName'>svcctl</Data></EventData></Event>"
        xxe_xml = "<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///C:/Windows/win.ini'>]>" + valid_xml
        oversized_xml = "<Event>" + ("A" * (MAX_EVENT_XML_BYTES + 10)) + "</Event>"

        safe, skipped = filter_safe_xml_events([valid_xml, xxe_xml, oversized_xml, ""])
        self.assertEqual(safe, [valid_xml])
        self.assertEqual(skipped, 3)

        parsed = _parse_event_xml(valid_xml)
        self.assertEqual(parsed.event_id, 5145)
        self.assertEqual(parsed.fields["ShareName"], "\\\\*\\IPC$")
        self.assertEqual(parsed.fields["RelativeTargetName"], "svcctl")

        with self.assertRaisesRegex(ValueError, "DOCTYPE or ENTITY"):
            _parse_event_xml(xxe_xml)
        with self.assertRaisesRegex(ValueError, "exceeds"):
            _parse_event_xml(oversized_xml)


if __name__ == "__main__":
    unittest.main()
