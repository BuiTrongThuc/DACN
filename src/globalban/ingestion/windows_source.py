"""Windows Event Log source using built-in PowerShell and no extra package."""

import base64
import hashlib
import logging
import subprocess
import time
from collections import deque
from collections.abc import Iterator, Sequence

logger = logging.getLogger(__name__)


def _powershell_script(log_names: Sequence[str], lookback_seconds: int) -> str:
    quoted_names = ",".join("'" + name.replace("'", "''") + "'" for name in log_names)
    return f"""
# GLOBALBAN_INTERNAL_POLL
$start = (Get-Date).AddSeconds(-{lookback_seconds})
$logs = @({quoted_names})
$events = foreach ($log in $logs) {{
    try {{
        Get-WinEvent -FilterHashtable @{{ LogName = $log; StartTime = $start }} -MaxEvents 200 -ErrorAction Stop |
            ForEach-Object {{ # GLOBALBAN_INTERNAL_POLL
                $xml = $_.ToXml()
                if ($xml -notmatch 'GLOBALBAN_INTERNAL_POLL' -and $xml -notmatch 'GLOBALBAN_FORWARDER_POLL' -and $xml -notmatch 'GlobalBan channel unavailable:' -and $xml -notmatch 'GetBytes\\(\\$_\\.ToXml\\(\\)\\)') {{
                    [PSCustomObject]@{{ TimeCreated = $_.TimeCreated; Xml = $xml }}
                }}
            }}
    }} catch {{
        $msg = $_.Exception.Message
        if ($msg -notmatch 'No events were found') {{
            [Console]::Error.WriteLine("GlobalBan channel unavailable: $log - $msg")
        }}
    }}
}}
$events |
    Sort-Object TimeCreated |
    ForEach-Object {{ # GLOBALBAN_INTERNAL_POLL
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.Xml))
    }}
exit 0
"""


_WARNED_UNAVAILABLE_CHANNELS: set[str] = set()
_OPTIONAL_CHANNELS = (
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
)


def read_windows_events(
    log_names: Sequence[str], *, lookback_seconds: int = 30, timeout_seconds: float = 20.0
) -> list[str]:
    """Return new XML records from configured Windows channels."""
    if lookback_seconds <= 0:
        raise ValueError("lookback_seconds must be greater than zero")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be greater than zero")
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _powershell_script(log_names, lookback_seconds),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Windows Event Log query timed out") from exc
    except OSError as exc:
        raise RuntimeError("powershell.exe is required for Windows Event Log ingestion") from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip()
        logger.warning(
            "PowerShell Event Log query returned exit code %d: %s",
            result.returncode,
            detail or "channel unavailable; continuing with available channels",
        )
    for error_line in result.stderr.splitlines():
        cleaned_err = error_line.strip()
        if not cleaned_err:
            continue
        if cleaned_err.startswith("GlobalBan channel unavailable:"):
            if cleaned_err in _WARNED_UNAVAILABLE_CHANNELS:
                continue
            _WARNED_UNAVAILABLE_CHANNELS.add(cleaned_err)
            if any(opt in cleaned_err for opt in _OPTIONAL_CHANNELS):
                logger.info(
                    "Optional Windows Event channel not installed on this host (continuing with active channels): %s",
                    cleaned_err.removeprefix("GlobalBan channel unavailable:").strip(),
                )
                continue
        logger.warning(cleaned_err)
    records: list[str] = []
    for line in result.stdout.splitlines():
        try:
            records.append(base64.b64decode(line.strip()).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
    return records


def follow_windows_events(
    log_names: Sequence[str], *, poll_interval_seconds: float, lookback_seconds: int = 30
) -> Iterator[str]:
    """Poll Windows Event Log and yield each XML record once per process."""
    if lookback_seconds <= 0:
        raise ValueError("lookback_seconds must be greater than zero")
    seen: set[str] = set()
    seen_order: deque[str] = deque()
    warned_no_events = False
    while True:
        try:
            records = read_windows_events(log_names, lookback_seconds=lookback_seconds)
        except RuntimeError as exc:
            logger.warning("Windows Event Log poll failed (will retry): %s", exc)
            time.sleep(poll_interval_seconds)
            continue
        if not records and not warned_no_events:
            logger.warning(
                "No Windows events received in the last %d seconds; "
                "verify that the attack creates events on this machine",
                lookback_seconds,
            )
            warned_no_events = True
        elif records:
            warned_no_events = False
        logger.debug("Windows Event Log poll completed: %d new record(s)", len(records))
        for record in records:
            fingerprint = hashlib.sha256(record.encode("utf-8")).hexdigest()
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            seen_order.append(fingerprint)
            while len(seen_order) > 10_000:
                seen.remove(seen_order.popleft())
            yield record
        time.sleep(poll_interval_seconds)