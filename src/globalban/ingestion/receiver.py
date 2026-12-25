"""HTTP Log Ingestion Receiver for remote Windows VMs and Red Team log forwarding.

Lắng nghe trên cổng 8500 (mặc định) cho phép các máy trong mạng LAN
(như máy ảo Windows Red Team 192.168.52.136) gửi log trực tiếp qua IP.
"""

from __future__ import annotations

import json
import logging
import argparse
import hmac
import os
import ssl
from http.server import HTTPServer, BaseHTTPRequestHandler
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from typing import Any, Iterable
from datetime import datetime, timezone

from globalban.ingestion.parser import parse_windows_security_event
from globalban.detection.sequence import SequenceCorrelator, RiskCandidate
from globalban.detection.baseline import BehaviorBaseline
from globalban.models.events import WindowsEvent

logger = logging.getLogger(__name__)

TOKEN_ENVIRONMENT_VARIABLE = "GLOBALBAN_RECEIVER_TOKEN"

# Shared runtime state for the receiver
_EVENT_COUNTER = 0
_ALERT_COUNTER = 0
_CORRELATOR: SequenceCorrelator | None = None
_BASELINE: BehaviorBaseline | None = None
_RECEIVER_TOKEN: str | None = None
_TLS_ENABLED = False
_ALERTS_LOG = Path("globalban-live-alerts.jsonl")
_ALLOWED_CLIENTS: frozenset[IPv4Address | IPv6Address] = frozenset(
    {ip_address("127.0.0.1"), ip_address("::1")}
)


def init_receiver(
    baseline_path: Path | str = "globalban-baseline.json",
    allowed_clients: Iterable[str] = (),
) -> None:
    global _CORRELATOR, _BASELINE, _ALLOWED_CLIENTS
    b_path = Path(baseline_path)
    if b_path.exists():
        _BASELINE = BehaviorBaseline(path=str(b_path))
    else:
        _BASELINE = BehaviorBaseline(warmup_events=20)
    _CORRELATOR = SequenceCorrelator(window_seconds=300, baseline=_BASELINE)
    _ALLOWED_CLIENTS = frozenset(
        {ip_address("127.0.0.1"), ip_address("::1")}
        | {ip_address(client) for client in allowed_clients}
    )


def _client_is_allowed(client: str) -> bool:
    try:
        return ip_address(client) in _ALLOWED_CLIENTS
    except ValueError:
        return False


class LogIngestionHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        # Giảm thiểu log stdout rườm rà
        return

    def _send_json(self, status: int, payload: dict[str, str]) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()
        self.wfile.write(json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def do_GET(self) -> None:
        if not _client_is_allowed(self.client_address[0]):
            self.send_response(403)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(b'{"error": "Client IP is not allowlisted"}')
            return
        if self.path in {"/api/status", "/"}:
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            data = {
                "status": "online",
                "service": "GlobalBan Network Log Ingestion Receiver",
                "total_events_received": _EVENT_COUNTER,
                "total_alerts_detected": _ALERT_COUNTER,
                "baseline_loaded": _BASELINE is not None and _BASELINE._total > 0,
            }
            self.wfile.write(json.dumps(data, ensure_ascii=False).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        global _EVENT_COUNTER, _ALERT_COUNTER
        client_ip = self.client_address[0]
        if not _client_is_allowed(client_ip):
            self.send_response(403)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(b'{"error": "Client IP is not allowlisted"}')
            return

        if self.path in {"/api/log", "/api/upload_evtx"} and _RECEIVER_TOKEN is not None:
            supplied = self.headers.get("Authorization", "").encode("utf-8")
            expected = f"Bearer {_RECEIVER_TOKEN}".encode("utf-8")
            if not hmac.compare_digest(supplied, expected):
                self.send_response(401)
                self.send_header("WWW-Authenticate", "Bearer")
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(b'{"error": "Bearer token is required"}')
                return

        if self.path == "/api/log":
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length <= 0 or content_length > 10 * 1024 * 1024:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"error": "Invalid payload size"}')
                return

            body = self.rfile.read(content_length).decode("utf-8", errors="replace")

            # Xử lý chuỗi XML hoặc JSON
            ev = None
            raw_xml = ""
            if body.strip().startswith("{"):
                try:
                    jdata = json.loads(body)
                except json.JSONDecodeError:
                    jdata = None
                if _TLS_ENABLED and (
                    not isinstance(jdata, dict)
                    or jdata.get("schema_version") != "1.0"
                    or jdata.get("telemetry_mode") not in {"live", "historical"}
                    or not isinstance(jdata.get("source"), str)
                    or not jdata.get("source")
                    or not isinstance(jdata.get("event"), dict)
                    or not isinstance(jdata.get("xml"), str)
                    or not jdata.get("xml")
                ):
                    self._send_json(
                        422,
                        {
                            "error": (
                                "Expected schema_version 1.0 JSON with "
                                "telemetry_mode, source, event, and xml"
                            )
                        },
                    )
                    return
                if isinstance(jdata, dict):
                    raw_xml = jdata.get("xml") or jdata.get("raw") or ""
            else:
                if _TLS_ENABLED:
                    self._send_json(
                        415,
                        {"error": "HTTPS receiver requires normalized JSON"},
                    )
                    return
                raw_xml = body
            if raw_xml:
                ev = parse_windows_security_event(raw_xml)

            if ev is None:
                self.send_response(422)
                self.end_headers()
                self.wfile.write(b'{"error": "Could not parse Windows Event XML"}')
                return

            _EVENT_COUNTER += 1

            # Nếu trong event chưa có IpAddress, tự động gán client IP từ socket kết nối
            if not ev.fields.get("IpAddress"):
                fields = dict(ev.fields)
                fields["IpAddress"] = client_ip
                ev = WindowsEvent(
                    timestamp=ev.timestamp,
                    event_id=ev.event_id,
                    provider=ev.provider,
                    fields=fields,
                    host=ev.host or client_ip,
                    raw=ev.raw,
                )

            # Đưa vào correlator
            candidate = None
            if _CORRELATOR is not None:
                candidate = _CORRELATOR.add(ev)

            alert_detected = False
            try:
                self._record_received_event(ev, client_ip)
                if candidate is not None and candidate.score >= 60:
                    _ALERT_COUNTER += 1
                    alert_detected = True
                    self._record_live_alert(candidate)
            except OSError:
                logger.exception("Could not persist received Windows event")
                self.send_response(500)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(b'{"error": "Could not persist event"}')
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            resp = {
                "status": "accepted",
                "event_id": ev.event_id,
                "host": ev.host,
                "source_ip": str(ev.source_ip or client_ip),
                "alert": alert_detected,
                "score": candidate.score if candidate else 0,
            }
            self.wfile.write(json.dumps(resp).encode("utf-8"))

        elif self.path == "/api/upload_evtx":
            # Nhận tệp EVTX upload
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length <= 0 or content_length > 100 * 1024 * 1024:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"error": "File size exceeds limit (100MB)"}')
                return

            upload_dir = Path("data/incoming")
            upload_dir.mkdir(parents=True, exist_ok=True)
            filename = f"upload_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{client_ip.replace(':', '_')}.evtx"
            save_path = upload_dir / filename
            save_path.write_bytes(self.rfile.read(content_length))

            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {
                        "status": "saved",
                        "path": str(save_path),
                        "message": "EVTX file saved successfully. Ready for AI inspection.",
                    }
                ).encode("utf-8")
            )
        else:
            self.send_response(404)
            self.end_headers()

    @staticmethod
    def _record_received_event(event: WindowsEvent, client_ip: str) -> None:
        rec = {
            "timestamp": event.timestamp.isoformat(),
            "event": "WINDOWS_EVENT",
            "event_id": event.event_id,
            "event_record_id": event.fields.get("EventRecordID", ""),
            "host": event.host or client_ip,
            "username": event.username or "unknown",
            "detail": f"Received from {client_ip} ({event.provider})",
        }
        with _ALERTS_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    @staticmethod
    def _record_live_alert(candidate: RiskCandidate) -> None:
        rec = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "LIVE_ALERT",
            "score": candidate.score,
            "host": candidate.host,
            "username": candidate.username,
            "source_ip": str(candidate.source_ip) if candidate.source_ip else None,
            "event_ids": list(candidate.event_ids),
            "reasons": list(candidate.reasons),
            "severity": "CRITICAL" if candidate.score >= 90 else "HIGH",
        }
        with _ALERTS_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def run_receiver(
    host: str = "0.0.0.0",
    port: int = 8500,
    baseline_path: Path | str = "globalban-baseline.json",
    allowed_clients: Iterable[str] = (),
    tls_certfile: Path | str | None = None,
    tls_keyfile: Path | str | None = None,
    receiver_token: str | None = None,
) -> None:
    global _RECEIVER_TOKEN, _TLS_ENABLED
    clients = tuple(allowed_clients)
    for client in clients:
        ip_address(client)

    token_value = (
        receiver_token
        if receiver_token is not None
        else os.environ.get(TOKEN_ENVIRONMENT_VARIABLE)
    )
    token = token_value.strip() if token_value and token_value.strip() else None
    has_cert = tls_certfile is not None
    has_key = tls_keyfile is not None
    if has_cert != has_key:
        raise ValueError("Both --tls-certfile and --tls-keyfile are required")
    if (has_cert or has_key) != bool(token):
        raise ValueError(
            "HTTPS and Bearer authentication must be configured together: "
            "provide a TLS certificate/key and set "
            f"{TOKEN_ENVIRONMENT_VARIABLE}"
        )
    if token is not None and len(token) < 32:
        raise ValueError(f"{TOKEN_ENVIRONMENT_VARIABLE} must be at least 32 characters")

    tls_context = None
    if tls_certfile is not None and tls_keyfile is not None:
        tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
        tls_context.load_cert_chain(
            certfile=str(tls_certfile), keyfile=str(tls_keyfile)
        )

    _RECEIVER_TOKEN = token
    _TLS_ENABLED = tls_context is not None
    init_receiver(baseline_path, clients)
    server = HTTPServer((host, port), LogIngestionHandler)
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    scheme = "https" if tls_context is not None else "http"
    try:
        print(f"[*] GlobalBan receiver listening at {scheme}://{host}:{port}")
        print(f"[*] POST {scheme}://<IP>:{port}/api/log")
        if tls_context is None:
            print("[!] HTTP mode has no transport encryption or Bearer authentication")
        print(f"[*] Allowed clients: {', '.join(clients) if clients else 'localhost only'}")
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Receiver stopping.")
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Receive Windows Event XML from allowlisted lab hosts.")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8500)
    parser.add_argument("--baseline", default="globalban-baseline.json")
    parser.add_argument("--tls-certfile", type=Path)
    parser.add_argument("--tls-keyfile", type=Path)
    parser.add_argument(
        "--allow-client",
        action="append",
        default=[],
        metavar="IP",
        help="allow a specific Red/lab sender IP; repeat for multiple clients",
    )
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    try:
        for client in args.allow_client:
            ip_address(client)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        run_receiver(
            host=args.host,
            port=args.port,
            baseline_path=args.baseline,
            allowed_clients=args.allow_client,
            tls_certfile=args.tls_certfile,
            tls_keyfile=args.tls_keyfile,
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
