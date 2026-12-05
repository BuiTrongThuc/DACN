"""HTTP Telemetry Ingest Server for receiving real-time Windows Event XML from remote VMs.

Designed for the GlobalBan 1-Host (main) + 1-VMware (redteam-toolkit) topology.
Uses only Python standard library (ThreadingHTTPServer) so no extra dependencies
are required.
"""

from __future__ import annotations

import hmac
import json
import logging
import socket
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB per batch
MAX_EVENTS_PER_BATCH = 200

EventProcessor = Callable[[str, str, str], dict[str, Any] | None]


@dataclass(frozen=True, slots=True)
class RemoteIngestConfig:
    enabled: bool = False
    bind_host: str = "0.0.0.0"
    port: int = 8765
    auth_token: str = ""
    block_remote_agent_ip: bool = True
    max_body_bytes: int = MAX_BODY_BYTES
    max_events_per_batch: int = MAX_EVENTS_PER_BATCH


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def detect_host_ipv4_addresses() -> list[str]:
    """Return local non-loopback IPv4 addresses, prioritizing VMware/LAN subnets."""
    candidates: list[str] = []
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = str(info[4][0])
            if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                if ip not in candidates:
                    candidates.append(ip)
    except OSError:
        pass
    # Prioritize common VMware NAT/Host-Only subnets (192.168.x.1)
    candidates.sort(key=lambda ip: (0 if ip.startswith("192.168.") and ip.endswith(".1") else 1, ip))
    return candidates


class RemoteIngestServer:
    """Thread-safe HTTP server receiving Windows Event XML batches from VMware agents."""

    def __init__(
        self,
        config: RemoteIngestConfig,
        *,
        on_event: EventProcessor,
    ) -> None:
        if not 0 <= config.port <= 65535:
            raise ValueError("remote_ingest.port must be between 0 and 65535")
        self._config = config
        self._on_event = on_event
        self._lock = threading.Lock()
        self._received_events = 0
        self._alerts_triggered = 0
        self._connected_agents: dict[str, dict[str, Any]] = {}
        self._server: _ReusableThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def config(self) -> RemoteIngestConfig:
        return self._config

    @property
    def actual_port(self) -> int:
        if self._server is not None:
            return int(self._server.server_address[1])
        return self._config.port

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "status": "ok",
                "service": "globalban-remote-ingest",
                "bind_host": self._config.bind_host,
                "port": self.actual_port,
                "auth_required": bool(self._config.auth_token),
                "received_events": self._received_events,
                "alerts_triggered": self._alerts_triggered,
                "connected_agents": {k: dict(v) for k, v in self._connected_agents.items()},
            }

    def _record_agent_activity(self, agent_ip: str, agent_host: str, accepted: int, alerts: int) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._received_events += accepted
            self._alerts_triggered += alerts
            entry = self._connected_agents.get(agent_ip)
            if entry is None:
                entry = {
                    "agent_ip": agent_ip,
                    "agent_host": agent_host or agent_ip,
                    "first_seen": now_iso,
                    "last_seen": now_iso,
                    "events_received": 0,
                    "alerts_triggered": 0,
                }
                self._connected_agents[agent_ip] = entry
            entry["agent_host"] = agent_host or entry["agent_host"]
            entry["last_seen"] = now_iso
            entry["events_received"] += accepted
            entry["alerts_triggered"] += alerts

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        parent = self

        class RemoteIngestHandler(BaseHTTPRequestHandler):
            server_version = "GlobalBanRemoteIngest/1.0"

            def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _is_authorized(self) -> bool:
                expected = parent._config.auth_token
                if not expected:
                    return True
                provided = (self.headers.get("X-GlobalBan-Token") or "").strip()
                if not provided:
                    auth_header = (self.headers.get("Authorization") or "").strip()
                    if auth_header.lower().startswith("bearer "):
                        provided = auth_header[7:].strip()
                if not provided:
                    return False
                return hmac.compare_digest(provided, expected)

            def do_GET(self) -> None:
                path = self.path.split("?")[0].rstrip("/")
                if path in {"/api/v1/health", "/health"}:
                    self._send_json(200, parent.stats())
                    return
                self._send_json(404, {"status": "error", "error": "endpoint not found"})

            def do_POST(self) -> None:
                path = self.path.split("?")[0].rstrip("/")
                if path not in {"/api/v1/ingest/xml", "/api/v1/ingest"}:
                    self._send_json(404, {"status": "error", "error": "endpoint not found"})
                    return

                if not self._is_authorized():
                    self._send_json(401, {"status": "error", "error": "unauthorized: invalid X-GlobalBan-Token"})
                    return

                try:
                    content_length = int(self.headers.get("Content-Length", "-1"))
                except ValueError:
                    self._send_json(400, {"status": "error", "error": "invalid Content-Length"})
                    return

                if content_length < 0:
                    self._send_json(400, {"status": "error", "error": "missing Content-Length"})
                    return
                if content_length > parent._config.max_body_bytes:
                    self._send_json(413, {"status": "error", "error": "request body exceeds max_body_bytes"})
                    return

                raw_body = self.rfile.read(content_length)
                try:
                    data = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"status": "error", "error": "request body must be valid UTF-8 JSON"})
                    return

                if not isinstance(data, dict):
                    self._send_json(400, {"status": "error", "error": "request body must be a JSON object"})
                    return

                events_raw: list[str] = []
                if isinstance(data.get("events"), list):
                    events_raw = [item for item in data["events"] if isinstance(item, str) and item.strip()]
                elif isinstance(data.get("xml"), str) and data["xml"].strip():
                    events_raw = [data["xml"]]
                else:
                    self._send_json(
                        400,
                        {"status": "error", "error": "payload must contain non-empty 'events' list or 'xml' string"},
                    )
                    return

                if len(events_raw) > parent._config.max_events_per_batch:
                    self._send_json(
                        400,
                        {
                            "status": "error",
                            "error": f"too many events in single batch (max {parent._config.max_events_per_batch})",
                        },
                    )
                    return

                peer_ip = str(self.client_address[0]) if self.client_address else ""
                claimed_ip = str(data.get("agent_ip") or "").strip()
                # Trust TCP peer IP for non-loopback connections to prevent IP spoofing;
                # allow claimed agent_ip when testing via loopback.
                if peer_ip in {"127.0.0.1", "::1"} and claimed_ip:
                    effective_agent_ip = claimed_ip
                else:
                    effective_agent_ip = peer_ip or claimed_ip

                agent_host = str(data.get("agent_host") or "").strip()[:128] or effective_agent_ip

                alerts: list[dict[str, Any]] = []
                prevention_actions: list[dict[str, Any]] = []
                accepted = 0

                for xml_record in events_raw:
                    accepted += 1
                    try:
                        alert = parent._on_event(xml_record, effective_agent_ip, agent_host)
                    except Exception as exc:  # pragma: no cover - defensive runtime guard
                        logger.warning("Remote ingest event handler error: %s", exc)
                        continue
                    if isinstance(alert, dict):
                        alerts.append(alert)
                        for act in alert.get("prevention_actions") or []:
                            if isinstance(act, dict):
                                prevention_actions.append(act)

                parent._record_agent_activity(effective_agent_ip, agent_host, accepted, len(alerts))

                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "agent_ip": effective_agent_ip,
                        "agent_host": agent_host,
                        "accepted": accepted,
                        "alerts_triggered": len(alerts),
                        "alerts": alerts,
                        "prevention_actions": prevention_actions,
                    },
                )

            def log_message(self, format: str, *args: object) -> None:
                logger.debug("RemoteIngest %s - " + format, self.address_string(), *args)

        return RemoteIngestHandler

    def start_in_background(self) -> None:
        if self._server is not None:
            return
        handler_cls = self._build_handler()
        self._server = _ReusableThreadingHTTPServer(
            (self._config.bind_host, self._config.port),
            handler_cls,
        )
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="GlobalBan-RemoteIngest",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "GlobalBan Remote Ingest Server listening on %s:%d",
            self._config.bind_host,
            self.actual_port,
        )

    def stop(self) -> None:
        if self._server is None:
            return
        try:
            self._server.shutdown()
            self._server.server_close()
        finally:
            self._server = None
            if self._thread is not None:
                self._thread.join(timeout=3.0)
                self._thread = None
