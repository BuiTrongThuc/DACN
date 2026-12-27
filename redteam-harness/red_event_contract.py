"""Versioned JSON contract for forwarding Red Team Windows event telemetry."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from attack_simulator.core.xml_utils import ParsedWinEvent
from globalban.ingestion.evtx import (
    DEFAULT_LIVE_EVENT_LOGS,
    WindowsEvent,
    read_evtx_events,
    read_live_windows_events,
)
from soc_demo import build_demo_events

SCHEMA_NAME = "globalban.windows-event.v1"
DEFAULT_BLUE_URL = "https://192.168.52.136:8500/api/log"
LAB_NETWORK = ipaddress.ip_network(
    os.getenv("GLOBALBAN_LAB_SUBNET", "192.168.0.0/16"),
    strict=False,
)
ARTIFACT_ROOT = Path(__file__).resolve().parent / "artifacts"
MAX_CASE_EVENTS = 100
MAX_LIVE_EVENTS = 100


def _opaque_case_id(case_id: str) -> str:
    digest = hashlib.sha256(case_id.encode("utf-8")).hexdigest()
    return f"redcase-{digest[:16]}"


def is_allowed_blue_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address in LAB_NETWORK


def validate_ingest_url(url: str) -> None:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("ingest URL has an invalid port") from exc
    host = parsed.hostname
    if (
        host is None
        or not is_allowed_blue_host(host)
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path != "/api/log"
    ):
        raise ValueError("ingest URL must target the lab host and exact /api/log route")
    if parsed.scheme == "https":
        if host not in {"127.0.0.1", "::1", "localhost"} and port != 8500:
            raise ValueError("Blue ingest must use TCP port 8500")
    elif parsed.scheme == "http" and host in {"127.0.0.1", "::1", "localhost"}:
        if port is None:
            raise ValueError("loopback test URL must include its port")
    else:
        raise ValueError("HTTPS is required for non-loopback Blue connections")


def event_envelope(
    case_id: str,
    event: ParsedWinEvent | WindowsEvent,
    telemetry_mode: str,
) -> dict[str, Any]:
    if event.timestamp.utcoffset() is None:
        raise ValueError("event timestamp must include a timezone")
    if isinstance(event, WindowsEvent):
        computer = event.host
        fields = dict(event.fields)
        username = event.username
    else:
        computer = event.computer
        fields = event.data
        username = event.username
    timestamp = (
        event.timestamp.astimezone(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )
    event_record = {
        "provider": event.provider,
        "event_id": event.event_id,
        "timestamp": timestamp,
        "host": computer,
        "username": username,
        "fields": fields,
    }
    identity = {
        "schema": SCHEMA_NAME,
        "case_id": _opaque_case_id(case_id),
        "telemetry_mode": telemetry_mode,
        "event": event_record,
    }
    event_key = hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        .encode("utf-8")
    ).hexdigest()
    return {
        **identity,
        "event_key": event_key,
        "source": "redteam-harness",
    }


def build_demo_envelopes() -> list[dict[str, Any]]:
    case_id = "soc-demo-01"
    return [
        event_envelope(case_id, event, telemetry_mode="fixture")
        for event in build_demo_events()
    ]


def build_live_envelopes(
    start: datetime,
    end: datetime,
    log_names: tuple[str, ...] = DEFAULT_LIVE_EVENT_LOGS,
) -> list[dict[str, Any]]:
    if start.utcoffset() is None or end.utcoffset() is None or end < start:
        raise ValueError("live forwarding requires a valid timezone-aware time window")

    events = [
        event
        for event in read_live_windows_events(start, end, log_names)
        if start <= event.timestamp <= end
    ]
    if not events:
        raise ValueError("No Windows events were found in the requested live time window.")
    if len(events) > MAX_LIVE_EVENTS:
        raise ValueError(
            f"Live time window contains more than {MAX_LIVE_EVENTS} events; "
            "narrow the lookback window before forwarding."
        )

    events.sort(key=lambda event: event.timestamp)
    case_id = f"live-{start.astimezone(timezone.utc).isoformat()}"
    envelopes: list[dict[str, Any]] = []
    seen_event_keys: set[str] = set()
    for event in events:
        envelope = event_envelope(case_id, event, telemetry_mode="live")
        if envelope["event_key"] not in seen_event_keys:
            seen_event_keys.add(envelope["event_key"])
            envelopes.append(envelope)
    return envelopes


def build_case_envelopes(
    case_id: str,
    artifacts_root: Path | None = None,
) -> list[dict[str, Any]]:
    root = (artifacts_root or ARTIFACT_ROOT).resolve()
    ground_truth_path = root / "metadata" / "red_ground_truth.json"
    cases_jsonl_path = root / "metadata" / "cases.jsonl"
    if not ground_truth_path.is_file() and not cases_jsonl_path.is_file():
        raise FileNotFoundError(f"Red ground-truth file does not exist: {ground_truth_path}")

    cases: list[Any] = []
    if ground_truth_path.is_file():
        try:
            loaded = json.loads(ground_truth_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid ground-truth JSON: {ground_truth_path}") from exc
        if not isinstance(loaded, list):
            raise ValueError("Red ground-truth must contain a JSON list of cases")
        cases.extend(loaded)

    case = next(
        (item for item in cases if isinstance(item, dict) and item.get("case_id") == case_id),
        None,
    )
    if case is None and cases_jsonl_path.is_file():
        for line in cases_jsonl_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict) and row.get("case_id") == case_id:
                case = row
                break
    if case is None:
        raise KeyError(f"Case ID was not found in ground-truth: {case_id}")

    start_raw = case.get("start_timestamp_utc") or case.get("start_utc")
    end_raw = case.get("end_timestamp_utc") or case.get("end_utc")
    relative_log_path = case.get("log_path")
    if not all(isinstance(value, str) for value in (start_raw, end_raw, relative_log_path)):
        raise ValueError(f"Case {case_id!r} is missing timestamps or log_path")
    try:
        start = datetime.fromisoformat(start_raw.replace("Z", "+00:00"))
        end = datetime.fromisoformat(end_raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Case {case_id!r} has invalid UTC timestamps") from exc
    if start.utcoffset() is None or end.utcoffset() is None or end < start:
        raise ValueError(f"Case {case_id!r} has an invalid time window")

    case_dir = (root / relative_log_path).resolve()
    try:
        case_dir.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"Case {case_id!r} log_path escapes the artifacts directory") from exc
    if not case_dir.is_dir():
        raise FileNotFoundError(f"Case event directory does not exist: {case_dir}")
    evtx_files = sorted(case_dir.glob("*.evtx"))
    if not evtx_files:
        raise FileNotFoundError(f"No EVTX files found for case: {case_dir}")

    events: list[WindowsEvent] = []
    for evtx_file in evtx_files:
        events.extend(
            event
            for event in read_evtx_events(evtx_file, start, end)
            if start <= event.timestamp <= end
        )
        if len(events) > MAX_CASE_EVENTS:
            raise ValueError(
                f"Case {case_id!r} contains more than {MAX_CASE_EVENTS} matching events; "
                "narrow the case time window before forwarding."
            )
    if not events:
        raise ValueError(f"No EVTX records were found inside case {case_id!r}'s recorded time window.")
    events.sort(key=lambda event: event.timestamp)
    envelopes: list[dict[str, Any]] = []
    seen_event_keys: set[str] = set()
    for event in events:
        envelope = event_envelope(case_id, event, telemetry_mode="evtx")
        if envelope["event_key"] not in seen_event_keys:
            seen_event_keys.add(envelope["event_key"])
            envelopes.append(envelope)
    return envelopes
