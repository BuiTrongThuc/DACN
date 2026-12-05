"""Read exported EVTX files through the built-in Windows Event Log API."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

DEFAULT_LIVE_EVENT_LOGS = (
    "Security",
    "Microsoft-Windows-PowerShell/Operational",
)
MAX_LIVE_RECORDS_PER_LOG = 101


@dataclass(frozen=True)
class WindowsEvent:
    event_id: int
    timestamp: datetime
    host: str
    username: str
    fields: dict[str, str]
    provider: str = "unknown"


def _parse_event_xml(payload: str) -> WindowsEvent:
    root = ET.fromstring(payload)
    system = next(
        (element for element in root if element.tag.rsplit("}", 1)[-1] == "System"),
        None,
    )
    if system is None:
        raise ValueError("EVTX record has no System element")

    event_id = 0
    timestamp: datetime | None = None
    host = ""
    provider = "unknown"
    for element in system:
        tag = element.tag.rsplit("}", 1)[-1]
        if tag == "Provider":
            provider = element.attrib.get("Name", provider)
        elif tag == "EventID":
            event_id = int(element.text or "0")
        elif tag == "TimeCreated":
            raw_timestamp = element.attrib.get("SystemTime")
            if raw_timestamp:
                timestamp = datetime.fromisoformat(raw_timestamp.replace("Z", "+00:00"))
        elif tag == "Computer":
            host = (element.text or "").strip()
    if event_id <= 0 or timestamp is None:
        raise ValueError("EVTX record is missing a valid event ID or timestamp")

    fields: dict[str, str] = {}
    for container in root:
        if container.tag.rsplit("}", 1)[-1] != "EventData":
            continue
        for element in container:
            if element.tag.rsplit("}", 1)[-1] == "Data":
                name = element.attrib.get("Name")
                if name:
                    fields[name] = element.text or ""

    raw_username = (
        fields.get("TargetUserName")
        or fields.get("SubjectUserName")
        or fields.get("User")
        or ""
    )
    username = raw_username.rsplit("\\", 1)[-1].strip()
    return WindowsEvent(event_id, timestamp, host, username, fields, provider)


def read_evtx_events(
    path: str | Path,
    start: datetime | None = None,
    end: datetime | None = None,
) -> list[WindowsEvent]:
    """Read records in the requested time range; errors are surfaced to the caller."""
    evtx_path = Path(path).resolve()
    if not evtx_path.is_file():
        raise FileNotFoundError(f"EVTX file does not exist: {evtx_path}")
    if sys.platform != "win32":
        raise RuntimeError("EVTX reading requires Windows PowerShell and Windows Event Log")

    script = r"""
$filter = @{ Path = $env:SOC_EVTX_PATH }
if ($env:SOC_START -ne '') { $filter.StartTime = [datetime]::Parse($env:SOC_START).ToUniversalTime() }
if ($env:SOC_END -ne '') { $filter.EndTime = [datetime]::Parse($env:SOC_END).ToUniversalTime() }
try {
  $records = @(Get-WinEvent -FilterHashtable $filter -Oldest -MaxEvents 100000 -ErrorAction Stop |
    ForEach-Object { $_.ToXml() })
  ConvertTo-Json -InputObject $records -Compress
} catch {
  if ($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*') { '[]' }
  else { throw }
}
"""
    env = os.environ.copy()
    env["SOC_EVTX_PATH"] = str(evtx_path)
    env["SOC_START"] = start.isoformat() if start else ""
    env["SOC_END"] = end.isoformat() if end else ""
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(
            f"Get-WinEvent could not read {evtx_path.name}: {result.stderr.strip()}"
        )

    records: Any = json.loads(result.stdout or "[]")
    if isinstance(records, str):
        records = [records]
    if not isinstance(records, list):
        raise ValueError(f"Unexpected EVTX reader response for {evtx_path.name}")
    return [_parse_event_xml(record) for record in records]


def read_live_windows_events(
    start: datetime,
    end: datetime,
    log_names: tuple[str, ...] = DEFAULT_LIVE_EVENT_LOGS,
) -> list[WindowsEvent]:
    """Read a bounded time window from selected local Windows Event Log channels."""
    if start.utcoffset() is None or end.utcoffset() is None or end < start:
        raise ValueError("live event query requires a valid timezone-aware time window")
    if not log_names or any(not name.strip() for name in log_names):
        raise ValueError("at least one non-empty Windows Event Log channel is required")
    if sys.platform != "win32":
        raise RuntimeError("Live event reading requires Windows Event Log")

    script = r"""
$ErrorActionPreference = 'Stop'
$start = [DateTimeOffset]::Parse($env:SOC_START).LocalDateTime
$end = [DateTimeOffset]::Parse($env:SOC_END).LocalDateTime
$logNames = @($env:SOC_LOG_NAMES -split '[\r\n]+' | Where-Object {
  -not [string]::IsNullOrWhiteSpace($_)
})
$records = [System.Collections.Generic.List[string]]::new()
foreach ($logName in $logNames) {
  try {
    $batch = @(Get-WinEvent -FilterHashtable @{
      LogName = $logName
      StartTime = $start
      EndTime = $end
    } -MaxEvents ([int]$env:SOC_MAX_RECORDS_PER_LOG) -ErrorAction Stop)
    foreach ($record in $batch) { $records.Add($record.ToXml()) }
  } catch {
    if ($_.FullyQualifiedErrorId -notlike '*NoMatchingEventsFound*') { throw }
  }
}
ConvertTo-Json -InputObject $records.ToArray() -Compress
"""
    env = os.environ.copy()
    env["SOC_START"] = start.isoformat()
    env["SOC_END"] = end.isoformat()
    env["SOC_LOG_NAMES"] = "\n".join(log_names)
    env["SOC_MAX_RECORDS_PER_LOG"] = str(MAX_LIVE_RECORDS_PER_LOG)
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(
            "Get-WinEvent could not read live Windows channels: "
            f"{result.stderr.strip()}"
        )

    try:
        records: Any = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise ValueError("Live Windows Event Log reader returned invalid JSON") from exc
    if isinstance(records, str):
        records = [records]
    if not isinstance(records, list) or not all(isinstance(record, str) for record in records):
        raise ValueError("Live Windows Event Log reader returned an unexpected response")
    if len(records) > MAX_LIVE_RECORDS_PER_LOG * len(log_names):
        raise ValueError("Live Windows Event Log reader exceeded its bounded result size")
    return [_parse_event_xml(record) for record in records]
