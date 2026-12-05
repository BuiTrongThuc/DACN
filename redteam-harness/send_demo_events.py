"""Forward Windows event telemetry to the secured Blue Team receiver."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import (
    HTTPSHandler,
    HTTPRedirectHandler,
    Request,
    build_opener,
)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from red_event_contract import (
    DEFAULT_BLUE_URL,
    build_case_envelopes,
    build_demo_envelopes,
    build_live_envelopes,
    validate_ingest_url,
)


class NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(
        self,
        request: Request,
        response: Any,
        code: int,
        message: str,
        headers: Any,
        new_url: str,
    ) -> None:
        _ = (request, response, code, message, headers, new_url)
        return None


def _send_event(
    url: str,
    token: str,
    envelope: dict[str, Any],
    ca_cert: Path | None,
) -> dict[str, Any]:
    validate_ingest_url(url)
    if len(token) < 32:
        raise ValueError("GLOBALBAN_INGEST_TOKEN must contain at least 32 characters")

    encoded_body = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
    request = Request(
        url,
        data=encoded_body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Idempotency-Key": envelope["event_key"],
        },
        method="POST",
    )
    context = None
    if ca_cert is not None:
        if not ca_cert.is_file():
            raise FileNotFoundError(f"CA certificate does not exist: {ca_cert}")
        context = ssl.create_default_context(cafile=str(ca_cert))
    handlers: list[Any] = [NoRedirectHandler()]
    if context is not None:
        handlers.append(HTTPSHandler(context=context))
    opener = build_opener(*handlers)
    try:
        with opener.open(request, timeout=30) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Blue receiver returned HTTP {exc.code}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"Cannot reach Blue receiver: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError("Blue receiver returned a non-JSON response") from exc
    if not isinstance(result, dict):
        raise RuntimeError("Blue receiver returned an invalid response")
    if result.get("accepted") is not True:
        raise RuntimeError(f"Blue receiver did not confirm event acceptance: {result}")
    if result.get("event_key") != envelope["event_key"]:
        raise RuntimeError("Blue receiver acknowledgement has a mismatched event_key")
    if not isinstance(result.get("alerts"), list):
        raise RuntimeError("Blue receiver response is missing its alerts list")
    return result


def send_demo_events(
    url: str,
    token: str,
    ca_cert: Path | None = None,
) -> list[dict[str, Any]]:
    return [
        _send_event(url, token, envelope, ca_cert)
        for envelope in build_demo_envelopes()
    ]


def _lookback_minutes(value: str) -> int:
    try:
        minutes = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("lookback must be an integer number of minutes") from exc
    if not 1 <= minutes <= 1440:
        raise argparse.ArgumentTypeError("lookback must be between 1 and 1440 minutes")
    return minutes


def _selected_envelopes(args: argparse.Namespace) -> list[dict[str, Any]]:
    if args.case_id:
        return build_case_envelopes(args.case_id)
    if args.lookback_minutes:
        end = datetime.now(timezone.utc)
        start = end - timedelta(minutes=args.lookback_minutes)
        return build_live_envelopes(start, end)
    return build_demo_envelopes()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--url",
        default=os.environ.get("GLOBALBAN_INGEST_URL", DEFAULT_BLUE_URL),
        help="HTTPS endpoint for the Blue Team event receiver",
    )
    parser.add_argument(
        "--ca-cert",
        type=Path,
        help="trusted CA certificate for a Blue receiver using a private lab CA",
    )
    source_group = parser.add_mutually_exclusive_group()
    source_group.add_argument(
        "--case-id",
        help="forward matching EVTX records for an existing Red campaign case",
    )
    source_group.add_argument(
        "--lookback-minutes",
        type=_lookback_minutes,
        help="read recent local Windows events in this time window (1-1440 minutes)",
    )
    transfer_group = parser.add_mutually_exclusive_group()
    transfer_group.add_argument(
        "--dry-run",
        action="store_true",
        help="print the versioned event envelope without making a network request (default)",
    )
    transfer_group.add_argument(
        "--send",
        action="store_true",
        help="send events to the configured HTTPS Blue receiver",
    )
    args = parser.parse_args()
    try:
        validate_ingest_url(args.url)
    except ValueError as exc:
        parser.error(str(exc))

    if args.dry_run or not args.send:
        envelopes = _selected_envelopes(args)
        print(json.dumps({
            "destination": args.url,
            "network_request": False,
            "events": envelopes,
        }, indent=2, ensure_ascii=False))
        return
    token = os.environ.get("GLOBALBAN_INGEST_TOKEN", "")
    if not token:
        parser.error("set GLOBALBAN_INGEST_TOKEN in this terminal before sending")
    if len(token) < 32:
        parser.error("GLOBALBAN_INGEST_TOKEN must contain at least 32 characters")

    envelopes = _selected_envelopes(args)
    result = [
        _send_event(args.url, token, envelope, args.ca_cert)
        for envelope in envelopes
    ]
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
