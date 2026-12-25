"""Forward existing Windows EVTX records to an allowlisted GlobalBan lab receiver."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
from dataclasses import dataclass
from datetime import timezone
from ipaddress import ip_address
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from globalban.ingestion.evtx import read_evtx_events
from globalban.ingestion.parser import parse_windows_security_event
from globalban.ingestion.windows_source import read_windows_events

MAX_FORWARD_EVENTS = 100
LIVE_CHANNELS = ("Security", "Microsoft-Windows-PowerShell/Operational")
TOKEN_ENVIRONMENT_VARIABLE = "GLOBALBAN_RECEIVER_TOKEN"

@dataclass(frozen=True, slots=True)
class ForwardSummary:
    events_read: int
    events_skipped: int
    events_sent: int
    alerts: int


def validate_endpoint(endpoint: str) -> str:
    parsed = urlsplit(endpoint)
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != "/api/log"
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Endpoint must be a plain http(s) URL ending in /api/log")
    try:
        address = ip_address(parsed.hostname)
    except ValueError as exc:
        if parsed.hostname.lower() != "localhost":
            raise ValueError("Use a private IP address or localhost for the lab receiver") from exc
    else:
        if not (address.is_private or address.is_loopback):
            raise ValueError("Endpoint IP must be private or loopback for lab forwarding")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("Endpoint port is invalid") from exc
    return endpoint


def _require_send_credentials(endpoint: str, token: str | None) -> str:
    if urlsplit(endpoint).scheme.lower() != "https":
        raise ValueError("Sending telemetry requires an HTTPS endpoint")
    if token is None or not token.strip():
        raise ValueError(
            f"Set {TOKEN_ENVIRONMENT_VARIABLE} before sending telemetry"
        )
    return token.strip()


def order_event_xml(records: list[str]) -> tuple[list[str], int]:
    parsed_records: list[tuple[float, int, str]] = []
    skipped = 0
    for index, raw in enumerate(records):
        event = parse_windows_security_event(raw)
        if event is None:
            skipped += 1
            continue
        timestamp = event.timestamp
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        else:
            timestamp = timestamp.astimezone(timezone.utc)
        parsed_records.append((timestamp.timestamp(), index, raw))
    parsed_records.sort(key=lambda item: (item[0], item[1]))
    return [record for _, _, record in parsed_records], skipped


def normalize_event(
    raw_xml: str, *, telemetry_mode: str, source: str
) -> dict[str, object]:
    event = parse_windows_security_event(raw_xml)
    if event is None:
        raise ValueError("Cannot normalize invalid Windows Event XML")
    timestamp = event.timestamp
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    else:
        timestamp = timestamp.astimezone(timezone.utc)
    return {
        "schema_version": "1.0",
        "telemetry_mode": telemetry_mode,
        "source": source,
        "event": {
            "provider": event.provider,
            "event_id": event.event_id,
            "timestamp": timestamp.isoformat().replace("+00:00", "Z"),
            "host": event.host,
            "event_record_id": event.fields.get("EventRecordID", ""),
        },
        "xml": raw_xml,
    }


def _post_event(
    endpoint: str,
    raw_xml: str,
    timeout_seconds: float,
    *,
    token: str | None,
    telemetry_mode: str,
    source: str,
    ca_cert: Path | str | None = None,
) -> bool:
    authorization = _require_send_credentials(endpoint, token)
    payload = normalize_event(
        raw_xml, telemetry_mode=telemetry_mode, source=source
    )
    request = Request(
        endpoint,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {authorization}",
            "Content-Type": "application/json; charset=utf-8",
        },
        method="POST",
    )
    try:
        context = ssl.create_default_context(
            cafile=str(ca_cert) if ca_cert is not None else None
        )
        with urlopen(request, timeout=timeout_seconds, context=context) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Receiver returned HTTP {exc.code}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"Could not reach the receiver: {exc.reason}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("Receiver returned an invalid JSON response") from exc
    if not isinstance(payload, dict) or payload.get("status") != "accepted":
        raise RuntimeError(f"Receiver rejected the event: {payload!r}")
    return payload.get("alert") is True


def forward_evtx(
    path: Path,
    endpoint: str,
    *,
    send: bool = False,
    max_events: int | None = None,
    timeout_seconds: float = 5.0,
    ca_cert: Path | str | None = None,
) -> ForwardSummary:
    if max_events is not None and max_events <= 0:
        raise ValueError("max_events must be greater than zero")
    if max_events is not None and max_events > MAX_FORWARD_EVENTS:
        raise ValueError(f"max_events cannot exceed {MAX_FORWARD_EVENTS}")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be greater than zero")
    target = validate_endpoint(endpoint)
    raw_records = read_evtx_events(path, max_events=max_events)
    ordered_records, skipped = order_event_xml(raw_records)
    if not ordered_records:
        raise ValueError(f"No valid Windows Event XML records found in {path}")
    if not send:
        return ForwardSummary(len(raw_records), skipped, 0, 0)

    token = _require_send_credentials(
        target, os.environ.get(TOKEN_ENVIRONMENT_VARIABLE)
    )
    sent = 0
    alerts = 0
    for raw_xml in ordered_records:
        try:
            if _post_event(
                target,
                raw_xml,
                timeout_seconds,
                token=token,
                telemetry_mode="historical",
                source="evtx-forwarder",
                ca_cert=ca_cert,
            ):
                alerts += 1
        except RuntimeError as exc:
            raise RuntimeError(f"Forwarding stopped after {sent} of {len(ordered_records)} events: {exc}") from exc
        sent += 1
    return ForwardSummary(len(raw_records), skipped, sent, alerts)


def forward_live_events(
    endpoint: str,
    *,
    lookback_minutes: int = 15,
    max_events: int = MAX_FORWARD_EVENTS,
    send: bool = False,
    timeout_seconds: float = 5.0,
    ca_cert: Path | str | None = None,
) -> ForwardSummary:
    if not 1 <= lookback_minutes <= 1440:
        raise ValueError("lookback_minutes must be between 1 and 1440")
    if not 1 <= max_events <= MAX_FORWARD_EVENTS:
        raise ValueError(f"max_events must be between 1 and {MAX_FORWARD_EVENTS}")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be greater than zero")
    target = validate_endpoint(endpoint)
    raw_records = read_windows_events(
        LIVE_CHANNELS, lookback_seconds=lookback_minutes * 60
    )
    ordered_records, skipped = order_event_xml(raw_records)
    selected_records = ordered_records[-max_events:]
    if not send:
        return ForwardSummary(len(raw_records), skipped, 0, 0)
    if not selected_records:
        return ForwardSummary(len(raw_records), skipped, 0, 0)

    token = _require_send_credentials(
        target, os.environ.get(TOKEN_ENVIRONMENT_VARIABLE)
    )
    sent = 0
    alerts = 0
    for raw_xml in selected_records:
        try:
            if _post_event(
                target,
                raw_xml,
                timeout_seconds,
                token=token,
                telemetry_mode="live",
                source="redteam-harness",
                ca_cert=ca_cert,
            ):
                alerts += 1
        except RuntimeError as exc:
            raise RuntimeError(
                f"Forwarding stopped after {sent} of "
                f"{len(selected_records)} events: {exc}"
            ) from exc
        sent += 1
    return ForwardSummary(len(raw_records), skipped, sent, alerts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Preview or securely forward Windows Event Log telemetry to Blue."
    )
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--input", type=Path, help="path to an existing .evtx file")
    source_group.add_argument(
        "--live",
        action="store_true",
        help="read recent Security and PowerShell Operational events",
    )
    parser.add_argument("--endpoint", required=True, help="private receiver URL ending in /api/log")
    parser.add_argument(
        "--lookback-minutes",
        type=int,
        default=15,
        help="live event lookback from 1 to 1440 minutes (default: 15)",
    )
    parser.add_argument(
        "--max-events",
        type=int,
        default=MAX_FORWARD_EVENTS,
        help=f"maximum records to preview or send (1-{MAX_FORWARD_EVENTS})",
    )
    parser.add_argument("--timeout", type=float, default=5.0, help="per-event HTTP timeout in seconds")
    parser.add_argument(
        "--ca-cert",
        type=Path,
        help="trusted CA certificate file for a private Blue receiver CA",
    )
    parser.add_argument(
        "--send",
        action="store_true",
        help=(
            "send records; requires HTTPS and "
            f"{TOKEN_ENVIRONMENT_VARIABLE}. Without this flag, no network request is made."
        ),
    )
    args = parser.parse_args(argv)
    try:
        if args.live:
            summary = forward_live_events(
                args.endpoint,
                lookback_minutes=args.lookback_minutes,
                max_events=args.max_events,
                send=args.send,
                timeout_seconds=args.timeout,
                ca_cert=args.ca_cert,
            )
        else:
            if args.lookback_minutes != 15:
                parser.error("--lookback-minutes is only valid with --live")
            summary = forward_evtx(
                args.input,
                args.endpoint,
                send=args.send,
                max_events=args.max_events,
                timeout_seconds=args.timeout,
                ca_cert=args.ca_cert,
            )
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    mode = "sent" if args.send else "preview; no network request made"
    print(
        f"Telemetry forwarding {mode}: read={summary.events_read}, "
        f"skipped={summary.events_skipped}, sent={summary.events_sent}, "
        f"alerts={summary.alerts}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
