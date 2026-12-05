"""Skill 4: Network C2 Beaconing, DNS Tunneling & Offline IOC Analyzer.

Analyzes Windows network & DNS telemetry (Sysmon Event 3, Security 5156,
Sysmon Event 22) completely offline:
1. C2 Beaconing detection (T1071): Groups outbound connections by
   ``(Host, Process, DestIP, DestPort)`` and measures inter-arrival interval
   periodicity via Coefficient of Variation (``CV = std / mean``).
2. DNS Tunneling & DGA detection (T1071.004 / T1568.002): Applies Shannon
   Entropy and subdomain length / burst heuristics on Sysmon Event 22 queries.
3. Offline Local IOC Enrichment: Checks IPs, domains, and known C2 ports
   against a built-in offline catalog (plus optional local JSON feed file).
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from collections.abc import Iterable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from globalban.detector.ueba_scorer import calculate_shannon_entropy
from globalban.models.events import WindowsEvent

# Well-known default C2 / reverse-shell listener ports
_SUSPICIOUS_C2_PORTS = frozenset({4444, 4445, 5555, 6666, 8443, 8888, 9001, 1337, 31337, 50050})

# Benign browsers/updaters excluded from weak beaconing noise unless hitting suspicious ports/IOCs
_BENIGN_PERIODIC_PROCESSES = frozenset(
    {
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "onedrive.exe",
        "teams.exe",
        "wuauclt.exe",
        "tiworker.exe",
        "svchost.exe",
    }
)

# Built-in offline local Threat Intelligence catalog (100% offline, extensible via JSON)
_OFFLINE_IOC_CATALOG: dict[str, Any] = {
    "malicious_domains": {
        "evil-c2.example",
        "update-cdn-payload.top",
        "beacon.redteam.local",
        "exfil.attacker.xyz",
    },
    "suspicious_tlds": {".xyz", ".top", ".tk", ".pw", ".cc", ".onion", ".ru", ".su"},
    "malicious_ips": {
        "198.51.100.7",
        "198.51.100.45",
        "203.0.113.99",
    },
}


def _parse_ts(raw_ts: Any) -> float | None:
    if isinstance(raw_ts, datetime):
        return raw_ts.timestamp()
    if isinstance(raw_ts, str) and raw_ts.strip():
        try:
            return datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _basename(path_str: str) -> str:
    if not path_str:
        return ""
    return path_str.replace("/", "\\").rsplit("\\", 1)[-1].lower().strip()


def _load_offline_ioc_catalog(ioc_feed_path: str | Path | None = None) -> dict[str, set[str]]:
    domains = set(_OFFLINE_IOC_CATALOG["malicious_domains"])
    tlds = set(_OFFLINE_IOC_CATALOG["suspicious_tlds"])
    ips = set(_OFFLINE_IOC_CATALOG["malicious_ips"])

    if ioc_feed_path:
        p = Path(ioc_feed_path)
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    domains.update(str(d).lower() for d in data.get("malicious_domains", []))
                    ips.update(str(i) for i in data.get("malicious_ips", []))
                    tlds.update(str(t).lower() for t in data.get("suspicious_tlds", []))
            except (OSError, json.JSONDecodeError):
                pass
    return {"malicious_domains": domains, "suspicious_tlds": tlds, "malicious_ips": ips}


def _extract_network_and_dns(events: Iterable[Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    net_records: list[dict[str, Any]] = []
    dns_records: list[dict[str, Any]] = []

    for ev in events:
        if isinstance(ev, WindowsEvent):
            eid = ev.event_id
            fields = ev.fields
            host = ev.host or ""
            ts = _parse_ts(ev.timestamp)
            exe = ev.executable or fields.get("Image") or fields.get("Application") or ""
            dest_ip = fields.get("DestinationIp") or fields.get("DestAddress") or (str(ev.source_ip) if ev.source_ip else "")
            dest_port = fields.get("DestinationPort") or fields.get("DestPort") or ""
            query_name = fields.get("QueryName") or ""
        elif isinstance(ev, Mapping):
            eid = int(ev.get("event_id", 0) or 0)
            fields = ev.get("fields") or {}
            host = str(ev.get("host") or "")
            ts = _parse_ts(ev.get("timestamp"))
            exe = str(
                ev.get("executable")
                or (fields.get("Image") if isinstance(fields, Mapping) else "")
                or (fields.get("Application") if isinstance(fields, Mapping) else "")
                or ""
            )
            dest_ip = str(
                (fields.get("DestinationIp") if isinstance(fields, Mapping) else "")
                or (fields.get("DestAddress") if isinstance(fields, Mapping) else "")
                or ev.get("ip_address")
                or ""
            )
            dest_port = str(
                (fields.get("DestinationPort") if isinstance(fields, Mapping) else "")
                or (fields.get("DestPort") if isinstance(fields, Mapping) else "")
                or ""
            )
            query_name = str(
                (fields.get("QueryName") if isinstance(fields, Mapping) else "")
                or ev.get("query_name")
                or ""
            )
        else:
            continue

        if eid in {3, 5156} and dest_ip and dest_ip not in {"127.0.0.1", "::1", "-"}:
            port_int = int(dest_port) if str(dest_port).isdigit() else 0
            net_records.append(
                {
                    "host": host,
                    "process": _basename(exe) or "unknown",
                    "dest_ip": dest_ip,
                    "dest_port": port_int,
                    "ts": ts,
                }
            )
        elif eid == 22 and query_name:
            dns_records.append(
                {
                    "host": host,
                    "process": _basename(exe) or "unknown",
                    "query_name": query_name.strip().rstrip(".").lower(),
                    "ts": ts,
                }
            )

    return net_records, dns_records


def run_network_c2_analyzer_skill(
    *,
    events: Iterable[Any] = (),
    ioc_feed_path: str | Path | None = None,
    min_beacon_connections: int = 4,
    max_beacon_cv: float = 0.25,
) -> dict[str, Any]:
    """Detect C2 Beaconing periodicity, DNS Tunneling/DGA entropy, and Offline IOC matches."""
    catalog = _load_offline_ioc_catalog(ioc_feed_path)
    net_records, dns_records = _extract_network_and_dns(events)

    beaconing_alerts: list[dict[str, Any]] = []
    dns_alerts: list[dict[str, Any]] = []
    ioc_matches: list[dict[str, Any]] = []
    mitre: list[str] = []

    # ── 1. C2 Beaconing Analysis (Sysmon 3 / Security 5156) ──
    grouped: dict[tuple[str, str, str, int], list[float]] = defaultdict(list)
    seen_ioc_keys: set[tuple[str, str]] = set()

    for rec in net_records:
        key = (rec["host"], rec["process"], rec["dest_ip"], rec["dest_port"])
        if rec["ts"] is not None:
            grouped[key].append(rec["ts"])

        # Offline IP / C2 Port check
        if rec["dest_ip"] in catalog["malicious_ips"] and ("ip", rec["dest_ip"]) not in seen_ioc_keys:
            seen_ioc_keys.add(("ip", rec["dest_ip"]))
            ioc_matches.append(
                {
                    "type": "offline_malicious_ip",
                    "indicator": rec["dest_ip"],
                    "process": rec["process"],
                    "port": rec["dest_port"],
                    "mitre_technique": "T1071.001",
                }
            )
            mitre.append("T1071.001")

        if rec["dest_port"] in _SUSPICIOUS_C2_PORTS and ("port", f"{rec['dest_ip']}:{rec['dest_port']}") not in seen_ioc_keys:
            seen_ioc_keys.add(("port", f"{rec['dest_ip']}:{rec['dest_port']}"))
            ioc_matches.append(
                {
                    "type": "suspicious_c2_port",
                    "indicator": f"{rec['dest_ip']}:{rec['dest_port']}",
                    "process": rec["process"],
                    "mitre_technique": "T1571",
                }
            )
            mitre.append("T1571")

    for (host, proc, dest_ip, dest_port), timestamps in grouped.items():
        if len(timestamps) < min_beacon_connections:
            continue
        timestamps.sort()
        deltas = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps)) if timestamps[i] > timestamps[i - 1]]
        if len(deltas) < min_beacon_connections - 1:
            continue
        mean_dt = sum(deltas) / len(deltas)
        if mean_dt < 3.0:
            continue
        variance = sum((d - mean_dt) ** 2 for d in deltas) / len(deltas)
        std_dt = math.sqrt(variance)
        cv = std_dt / mean_dt if mean_dt > 0 else 1.0

        is_benign_proc = proc in _BENIGN_PERIODIC_PROCESSES and dest_port not in _SUSPICIOUS_C2_PORTS
        if cv <= max_beacon_cv and not is_benign_proc:
            beaconing_alerts.append(
                {
                    "host": host,
                    "process": proc,
                    "destination": f"{dest_ip}:{dest_port}",
                    "connection_count": len(timestamps),
                    "mean_interval_seconds": round(mean_dt, 2),
                    "jitter_cv": round(cv, 4),
                    "mitre_technique": "T1071.001",
                    "detail": (
                        f"Phát hiện nhịp C2 Beaconing định kỳ từ '{proc}' -> {dest_ip}:{dest_port} "
                        f"({len(timestamps)} lần, chu kỳ TB {mean_dt:.1f}s, jitter CV={cv:.2f})"
                    ),
                }
            )
            mitre.append("T1071.001")

    # ── 2. DNS Tunneling & DGA Analysis (Sysmon 22) ──
    base_domain_subdomains: dict[str, set[str]] = defaultdict(set)
    for rec in dns_records:
        qname = rec["query_name"]
        parts = [p for p in qname.split(".") if p]
        if len(parts) < 2:
            continue
        base_domain = ".".join(parts[-2:])
        subdomain = ".".join(parts[:-2]) if len(parts) > 2 else ""
        if subdomain:
            base_domain_subdomains[base_domain].add(subdomain)

        # Offline malicious domain / suspicious TLD check
        if qname in catalog["malicious_domains"] or base_domain in catalog["malicious_domains"]:
            if ("domain", qname) not in seen_ioc_keys:
                seen_ioc_keys.add(("domain", qname))
                ioc_matches.append(
                    {
                        "type": "offline_malicious_domain",
                        "indicator": qname,
                        "process": rec["process"],
                        "mitre_technique": "T1071.004",
                    }
                )
                mitre.append("T1071.004")

        # Subdomain entropy & length check (DNS Tunneling)
        if subdomain:
            sub_entropy = calculate_shannon_entropy(subdomain.replace(".", ""))
            if (len(subdomain) >= 24 and sub_entropy >= 3.5) or len(qname) >= 65:
                dns_alerts.append(
                    {
                        "type": "dns_tunneling_high_entropy_subdomain",
                        "host": rec["host"],
                        "process": rec["process"],
                        "query_name": qname[:120],
                        "subdomain_length": len(subdomain),
                        "shannon_entropy": sub_entropy,
                        "mitre_technique": "T1071.004",
                        "detail": (
                            f"Nghi ngờ DNS Tunneling/Exfiltration: truy vấn '{qname[:60]}' "
                            f"(subdomain dài {len(subdomain)} ký tự, Shannon Entropy={sub_entropy:.2f})"
                        ),
                    }
                )
                mitre.append("T1071.004")
        else:
            # Second-level domain DGA check
            sld = parts[0]
            sld_entropy = calculate_shannon_entropy(sld)
            has_sus_tld = any(qname.endswith(tld) for tld in catalog["suspicious_tlds"])
            if len(sld) >= 14 and sld_entropy >= 3.7 and has_sus_tld:
                dns_alerts.append(
                    {
                        "type": "suspected_dga_domain",
                        "host": rec["host"],
                        "process": rec["process"],
                        "query_name": qname,
                        "shannon_entropy": sld_entropy,
                        "mitre_technique": "T1568.002",
                        "detail": f"Tên miền nghi sinh tự động (DGA): '{qname}' (Entropy={sld_entropy:.2f})",
                    }
                )
                mitre.append("T1568.002")

    # Burst of many unique subdomains to same base domain -> DNS Tunneling confirmation
    for base_dom, subs in base_domain_subdomains.items():
        if len(subs) >= 5:
            dns_alerts.append(
                {
                    "type": "dns_tunneling_unique_subdomain_burst",
                    "base_domain": base_dom,
                    "unique_subdomains_count": len(subs),
                    "mitre_technique": "T1071.004",
                    "detail": f"Phát hiện {len(subs)} subdomain duy nhất liên tiếp tới '{base_dom}' (dấu hiệu truyền dữ liệu qua DNS)",
                }
            )
            mitre.append("T1071.004")

    risk_boost = 0
    if beaconing_alerts:
        risk_boost = max(risk_boost, 35)
    if dns_alerts:
        risk_boost = max(risk_boost, 30)
    if ioc_matches:
        risk_boost = max(risk_boost, 30)

    return {
        "skill": "network_c2_analyzer",
        "network_events_analyzed": len(net_records),
        "dns_events_analyzed": len(dns_records),
        "beaconing_alerts": beaconing_alerts[:8],
        "dns_tunneling_alerts": dns_alerts[:8],
        "offline_ioc_matches": ioc_matches[:10],
        "mitre_techniques": list(dict.fromkeys(mitre)),
        "risk_boost": risk_boost,
    }
