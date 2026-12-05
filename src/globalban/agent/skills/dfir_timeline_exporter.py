"""Skill 7: DFIR Attack Timeline, MITRE ATT&CK Navigator Layer & STIX 2.1 Bundle Exporter.

Converts correlated incident events and detection verdicts into analyst-ready
forensic artifacts for SOC reporting and defense presentations:
1. Chronological DFIR Attack Timeline (JSON + valid Mermaid ``flowchart LR`` diagram).
2. MITRE ATT&CK Navigator Layer v4.5 JSON (importable directly into ATT&CK Navigator).
3. STIX 2.1 Lite IOC Bundle JSON (``indicator`` + ``attack-pattern`` objects).
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from globalban.models.events import WindowsEvent

_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

_EVENT_STAGE_MAP: dict[int, tuple[str, str]] = {
    4624: ("Initial Access / Logon", "T1078"),
    4625: ("Credential Access (Failed Logon)", "T1110"),
    4648: ("Lateral Movement (Explicit Creds)", "T1078"),
    4688: ("Execution (Process Creation)", "T1059"),
    1: ("Execution (Sysmon Process)", "T1059"),
    4104: ("Execution (PowerShell ScriptBlock)", "T1059.001"),
    3: ("Command & Control (Network Connect)", "T1071"),
    22: ("Command & Control (DNS Query)", "T1071.004"),
    10: ("Credential Access (LSASS ProcessAccess)", "T1003.001"),
    13: ("Persistence (Registry Modification)", "T1547.001"),
    19: ("Persistence (WMI Filter)", "T1546.003"),
    20: ("Persistence (WMI Consumer)", "T1546.003"),
    21: ("Persistence (WMI Binding)", "T1546.003"),
    4698: ("Persistence (Scheduled Task)", "T1053.005"),
    7045: ("Persistence / Execution (Service)", "T1543.003"),
    1102: ("Defense Evasion (Security Log Cleared)", "T1070.001"),
    4719: ("Defense Evasion (Audit Policy Change)", "T1562.002"),
    4720: ("Persistence (Account Created)", "T1136"),
    4769: ("Credential Access (Kerberos TGS)", "T1558.003"),
    5140: ("Lateral Movement (SMB Share Access)", "T1021.002"),
    5145: ("Lateral Movement (SMB Share Object)", "T1021.002"),
}


def _sanitize_mermaid_label(text: str) -> str:
    cleaned = re.sub(r'["\n\r<>]', " ", text or "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:72]


def _normalize_dfir_event(ev: Any) -> dict[str, Any]:
    if isinstance(ev, WindowsEvent):
        fields = ev.fields
        return {
            "timestamp": ev.timestamp.isoformat(),
            "event_id": ev.event_id,
            "event_record_id": ev.event_record_id or fields.get("EventRecordID") or "",
            "host": ev.host or "",
            "username": ev.username or fields.get("SubjectUserName") or fields.get("TargetUserName") or "",
            "process_id": ev.process_id or fields.get("ProcessId") or "",
            "executable": ev.executable or fields.get("NewProcessName") or fields.get("Image") or "",
            "command_line": ev.command_line or fields.get("CommandLine") or fields.get("ScriptBlockText") or "",
            "ip_address": str(ev.source_ip) if ev.source_ip else (fields.get("IpAddress") or fields.get("DestinationIp") or ""),
            "target_object": fields.get("TargetObject") or fields.get("TaskName") or fields.get("ServiceName") or fields.get("QueryName") or "",
            "logon_id": fields.get("SubjectLogonId") or fields.get("TargetLogonId") or "",
        }
    if isinstance(ev, Mapping):
        fields = ev.get("fields") or {}
        fmap = fields if isinstance(fields, Mapping) else {}
        return {
            "timestamp": str(ev.get("timestamp") or ""),
            "event_id": int(ev.get("event_id", 0) or 0),
            "event_record_id": str(ev.get("event_record_id") or fmap.get("EventRecordID") or ""),
            "host": str(ev.get("host") or ""),
            "username": str(ev.get("username") or fmap.get("SubjectUserName") or fmap.get("TargetUserName") or ""),
            "process_id": str(ev.get("process_id") or fmap.get("ProcessId") or ""),
            "executable": str(ev.get("executable") or fmap.get("NewProcessName") or fmap.get("Image") or ""),
            "command_line": str(ev.get("command_line") or ev.get("detail") or fmap.get("CommandLine") or fmap.get("ScriptBlockText") or ""),
            "ip_address": str(ev.get("ip_address") or fmap.get("IpAddress") or fmap.get("DestinationIp") or ""),
            "target_object": str(ev.get("target_object") or fmap.get("TargetObject") or fmap.get("TaskName") or fmap.get("ServiceName") or fmap.get("QueryName") or ""),
            "logon_id": str(ev.get("logon_id") or fmap.get("SubjectLogonId") or fmap.get("TargetLogonId") or ""),
        }
    return {
        "timestamp": "",
        "event_id": 0,
        "event_record_id": "",
        "host": "",
        "username": "",
        "process_id": "",
        "executable": "",
        "command_line": "",
        "ip_address": "",
        "target_object": "",
        "logon_id": "",
    }


def build_attack_timeline(events: Iterable[Any]) -> list[dict[str, Any]]:
    """Order correlated events chronologically and annotate kill-chain stages."""
    norm = [_normalize_dfir_event(ev) for ev in events]
    norm.sort(key=lambda x: x["timestamp"])
    timeline: list[dict[str, Any]] = []
    for idx, item in enumerate(norm, 1):
        eid = item["event_id"]
        stage, default_mitre = _EVENT_STAGE_MAP.get(eid, ("Windows Telemetry", "T1059"))
        exe_name = item["executable"].replace("/", "\\").rsplit("\\", 1)[-1] if item["executable"] else ""
        artifact = exe_name or item["target_object"] or item["ip_address"] or f"EventID {eid}"
        timeline.append(
            {
                "step": idx,
                "timestamp": item["timestamp"],
                "event_id": eid,
                "event_record_id": item["event_record_id"],
                "stage": stage,
                "mitre_technique": default_mitre,
                "host": item["host"],
                "username": item["username"],
                "logon_id": item["logon_id"],
                "artifact": artifact[:120],
                "command_line": item["command_line"][:220],
                "ip_address": item["ip_address"],
            }
        )
    return timeline


def render_mermaid_timeline(timeline: list[dict[str, Any]]) -> str:
    """Render a valid Mermaid flowchart LR diagram representing the attack kill-chain."""
    if not timeline:
        return 'flowchart LR\n    N1["No incident events recorded"]'
    lines = ["flowchart LR"]
    for idx, entry in enumerate(timeline[:12], 1):
        ts_short = entry["timestamp"][11:19] if len(entry["timestamp"]) >= 19 else entry["timestamp"]
        label = _sanitize_mermaid_label(
            f"{ts_short} | EID {entry['event_id']} | {entry['stage']} | {entry['artifact']}"
        )
        lines.append(f'    S{idx}["{label}"]')
        if idx > 1:
            lines.append(f"    S{idx - 1} --> S{idx}")
    return "\n".join(lines)


def build_mitre_navigator_layer(
    *,
    incident_name: str,
    techniques: Iterable[str],
    risk_score: int = 85,
    timeline: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate a MITRE ATT&CK Navigator v4.5 compatible Enterprise layer JSON."""
    unique_techs = list(dict.fromkeys(str(t).upper().strip() for t in techniques if str(t).strip().upper().startswith("T1")))
    if not unique_techs and timeline:
        unique_techs = list(dict.fromkeys(t["mitre_technique"] for t in timeline if t.get("mitre_technique")))

    technique_entries = [
        {
            "techniqueID": tid,
            "score": risk_score,
            "color": "#ff4d4f" if risk_score >= 85 else "#faad14",
            "comment": f"Detected by GlobalBan AI Agent ({incident_name}, score={risk_score}/100)",
            "enabled": True,
        }
        for tid in unique_techs
    ]
    return {
        "name": f"GlobalBan DFIR — {incident_name}",
        "versions": {"attack": "15", "navigator": "5.0.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Auto-generated MITRE ATT&CK layer from GlobalBan ReAct AI Agent ({datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')})",
        "gradient": {
            "colors": ["#ffe766", "#ff6666"],
            "minValue": 0,
            "maxValue": 100,
        },
        "techniques": technique_entries,
    }


def build_stix_ioc_bundle(
    *,
    incident_name: str,
    timeline: list[dict[str, Any]],
    techniques: Iterable[str] = (),
) -> dict[str, Any]:
    """Generate a compact STIX 2.1 IOC Bundle JSON for sharing with SIEM/EDR/Firewall."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects: list[dict[str, Any]] = []
    seen_indicators: set[str] = set()

    ips: list[str] = []
    urls: list[str] = []
    processes: list[str] = []

    for entry in timeline:
        ip = entry.get("ip_address") or ""
        if ip and ip not in {"-", "127.0.0.1", "::1"} and ip not in ips:
            ips.append(ip)
        cmd = entry.get("command_line") or ""
        for u in _URL_RE.findall(cmd):
            if u not in urls:
                urls.append(u)
        for found_ip in _IPV4_RE.findall(cmd):
            if found_ip not in {"127.0.0.1", "0.0.0.0"} and found_ip not in ips:
                ips.append(found_ip)
        art = entry.get("artifact") or ""
        if art.lower().endswith(".exe") and art not in processes:
            processes.append(art)

    for ip in ips:
        key = f"ipv4:{ip}"
        if key in seen_indicators:
            continue
        seen_indicators.add(key)
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, f'globalban-ip-{ip}')}",
                "created": now_iso,
                "modified": now_iso,
                "name": f"Suspicious IP {ip} ({incident_name})",
                "pattern_type": "stix",
                "pattern": f"[ipv4-addr:value = '{ip}']",
                "valid_from": now_iso,
            }
        )

    for url in urls:
        key = f"url:{url}"
        if key in seen_indicators:
            continue
        seen_indicators.add(key)
        escaped = url.replace("'", "\\'")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, url)}",
                "created": now_iso,
                "modified": now_iso,
                "name": f"Suspicious URL ({incident_name})",
                "pattern_type": "stix",
                "pattern": f"[url:value = '{escaped}']",
                "valid_from": now_iso,
            }
        )

    for proc in processes:
        key = f"proc:{proc.lower()}"
        if key in seen_indicators:
            continue
        seen_indicators.add(key)
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, f'globalban-proc-{proc.lower()}')}",
                "created": now_iso,
                "modified": now_iso,
                "name": f"Observed Process {proc}",
                "pattern_type": "stix",
                "pattern": f"[process:name = '{proc}']",
                "valid_from": now_iso,
            }
        )

    for tid in dict.fromkeys(str(t).upper().strip() for t in techniques if str(t).strip().upper().startswith("T1")):
        objects.append(
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_DNS, f'mitre-{tid}')}",
                "created": now_iso,
                "modified": now_iso,
                "name": f"MITRE ATT&CK {tid}",
                "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
            }
        )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


def run_dfir_timeline_exporter_skill(
    *,
    events: Iterable[Any] = (),
    incident_name: str = "Windows-Incident",
    mitre_techniques: Iterable[str] = (),
    risk_score: int = 85,
    export_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Build DFIR Timeline, Mermaid diagram, MITRE Navigator Layer, and STIX 2.1 Bundle."""
    timeline = build_attack_timeline(events)
    mermaid = render_mermaid_timeline(timeline)
    merged_techs = list(
        dict.fromkeys(
            [str(t).upper() for t in mitre_techniques if str(t).strip()]
            + [entry["mitre_technique"] for entry in timeline if entry.get("mitre_technique")]
        )
    )
    navigator_layer = build_mitre_navigator_layer(
        incident_name=incident_name,
        techniques=merged_techs,
        risk_score=risk_score,
        timeline=timeline,
    )
    stix_bundle = build_stix_ioc_bundle(
        incident_name=incident_name,
        timeline=timeline,
        techniques=merged_techs,
    )

    exported_files: dict[str, str] = {}
    if export_dir is not None:
        out_dir = Path(export_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^a-z0-9_-]+", "-", incident_name.lower()).strip("-") or "incident"
        nav_path = out_dir / f"{slug}-mitre-navigator-layer.json"
        stix_path = out_dir / f"{slug}-stix21-iocs.json"
        md_path = out_dir / f"{slug}-dfir-timeline.md"

        nav_path.write_text(json.dumps(navigator_layer, ensure_ascii=False, indent=2), encoding="utf-8")
        stix_path.write_text(json.dumps(stix_bundle, ensure_ascii=False, indent=2), encoding="utf-8")
        md_path.write_text(
            f"# DFIR Attack Timeline — {incident_name}\n\n```mermaid\n{mermaid}\n```\n",
            encoding="utf-8",
        )
        exported_files = {
            "mitre_navigator_layer": str(nav_path),
            "stix_ioc_bundle": str(stix_path),
            "mermaid_timeline_markdown": str(md_path),
        }

    return {
        "skill": "dfir_timeline_exporter",
        "incident_name": incident_name,
        "timeline_steps_count": len(timeline),
        "timeline": timeline[:15],
        "mermaid_diagram": mermaid,
        "mitre_navigator_layer": navigator_layer,
        "stix_bundle": stix_bundle,
        "exported_files": exported_files,
        "mitre_techniques": merged_techs,
        "risk_boost": 0,
    }
