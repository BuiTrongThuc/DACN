"""Giám sát Windows Event Log REALTIME (Local + Remote VMware Red Team Ingest).

Vòng lặp song song:
  1. Đọc trực tiếp các kênh Windows Event Log trên máy thật (bắt tấn công mạng
     như SMB Brute Force 4625, Password Spraying, Lateral Movement, Port Scan...).
  2. Chạy HTTP Telemetry Ingest Server (cổng mặc định 8765) để nhận realtime
     Windows Event XML từ máy ảo VMware (nhánh redteam-toolkit) gửi sang qua mạng.
  3. Phân tích đồng thời bằng WindowsBehaviorDetector + UEBA SequenceCorrelator
     + DynamicSigmaEngine (Self-Evolving + Skill 1 Validator) -> tự động ngăn chặn
     (ActionEnforcer + Windows Firewall) và ghi vào globalban-live-alerts.jsonl
     + globalban-audit.jsonl để giao diện app.py hiển thị tức thì.

Cách chạy:
    .venv\\Scripts\\python.exe live_monitor.py
    .venv\\Scripts\\python.exe live_monitor.py --live

Dừng bằng Ctrl+C.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from typing import Any

# UTF-8 console
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

from globalban.actions.block_ip import IPBlocker
from globalban.actions.enforcer import ActionEnforcer, AutonomousPreventionResult
from globalban.agent.router import format_mitre_badge, infer_mitre_attack
from globalban.agent.skills import SKILL_SPECS
from globalban.audit.logger import AuditLogger
from globalban.config import AppConfig, load_config
from globalban.detection.baseline import BehaviorBaseline
from globalban.detection.behavior import WindowsBehaviorDetector
from globalban.detection.dynamic_sigma import DynamicSigmaEngine
from globalban.detection.file_watcher import FileDeliveryWatcher, FileScanFinding
from globalban.detection.sequence import RiskCandidate, SequenceCorrelator
from globalban.ingestion.parser import parse_windows_security_event
from globalban.ingestion.remote_server import (
    RemoteIngestConfig as ServerIngestConfig,
    RemoteIngestServer,
    detect_host_ipv4_addresses,
)
from globalban.ingestion.windows_source import follow_windows_events
from globalban.models.events import WindowsEvent
from globalban.policy.gate import PolicyGate
from globalban.policy.guard import PolicyGuard

# ── Cấu hình mặc định ─────────────────────────────────────────────────────
DEFAULT_CONFIG_PATH = Path("config/config.yaml")
BASELINE_PATH   = Path("globalban-baseline.json")
AUDIT_PATH      = Path("globalban-live-alerts.jsonl")
ACTION_AUDIT    = Path("globalban-audit.jsonl")
POLL_INTERVAL   = 5          # giây giữa 2 lần poll local
LOOKBACK_SEC    = 15         # Windows event lookback window
ALERT_THRESHOLD = 60         # Score >= này thì in cảnh báo & tự động ngăn chặn
CRITICAL_SCORE  = 90         # Score >= này thì in cảnh báo đỏ nháy
LIVE_ENFORCE    = os.getenv("GLOBALBAN_LIVE_ENFORCE", "0").strip().lower() in {"1", "true", "yes"}

# Kênh Windows Event Log cần giám sát
LOG_CHANNELS = [
    "Security",
    "Microsoft-Windows-PowerShell/Operational",
    "System",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
]

_INTERNAL_POLL_MARKERS = (
    "GLOBALBAN_INTERNAL_POLL",
    "GLOBALBAN_FORWARDER_POLL",
    "GlobalBan channel unavailable:",
    "Get-Date).AddSeconds(-",
    "GetBytes($_.ToXml())",
    "ToBase64String([Text.Encoding]::UTF8.GetBytes",
)


# ANSI màu cho console
class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    GREEN   = "\033[92m"
    MAGENTA = "\033[95m"
    DIM     = "\033[2m"
    BLINK   = "\033[5m"


def _now() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _banner() -> None:
    print(f"\n{C.CYAN}{C.BOLD}")
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║    GLOBALBAN — REALTIME RED TEAM DETECTOR (LOCAL + VMWARE)   ║")
    print("║   Giám sát Windows Event Log & Thu nhận Telemetry từ xa      ║")
    print("╚══════════════════════════════════════════════════════════════╝")
    print(C.RESET)


def _safe_ip(value: str | None) -> IPv4Address | IPv6Address | None:
    if not value:
        return None
    try:
        return ip_address(value.strip())
    except ValueError:
        return None


def _is_internal_poll_noise(ev: WindowsEvent) -> bool:
    if ev.event_id == 5156:
        dest = (ev.fields.get("DestAddress") or ev.fields.get("DestinationIp") or "").strip()
        if dest in {"127.0.0.1", "::1"}:
            return True
    cmd_check = ev.command_line or ""
    return any(marker in cmd_check for marker in _INTERNAL_POLL_MARKERS)


class LiveMonitorEngine:
    """Thread-safe detection and autonomous prevention engine for local + remote events."""

    def __init__(
        self,
        *,
        config: AppConfig | None = None,
        live_enforce: bool = False,
        baseline_path: Path = BASELINE_PATH,
        live_alerts_path: Path = AUDIT_PATH,
        action_audit_path: Path = ACTION_AUDIT,
        dynamic_sigma_rules_path: Path | None = None,
        alert_threshold: int = ALERT_THRESHOLD,
        critical_score: int = CRITICAL_SCORE,
        block_remote_agent_ip: bool | None = None,
        auto_unblock_ttl_seconds: int = 0,
        quiet: bool = False,
    ) -> None:
        self.config = config or AppConfig()
        self.live_enforce = live_enforce
        self.live_alerts_path = live_alerts_path
        self.action_audit_path = action_audit_path
        self.alert_threshold = alert_threshold
        self.critical_score = critical_score
        self.auto_unblock_ttl_seconds = max(0, int(auto_unblock_ttl_seconds or 0))
        self.block_remote_agent_ip = (
            self.config.remote_ingest.block_remote_agent_ip
            if block_remote_agent_ip is None
            else block_remote_agent_ip
        )
        self.quiet = quiet
        self._lock = threading.Lock()

        if baseline_path.exists():
            self.baseline = BehaviorBaseline(path=str(baseline_path))
        else:
            self.baseline = BehaviorBaseline(warmup_events=self.config.detection.baseline_warmup_events)

        self.correlator = SequenceCorrelator(
            window_seconds=self.config.detection.window_seconds,
            baseline=self.baseline,
        )
        self.behavior_detector = WindowsBehaviorDetector(
            state_path=self.config.detection.behavior_state_path,
            fast_threshold=self.config.detection.failed_attempt_threshold,
        )
        self.dynamic_sigma = (
            DynamicSigmaEngine(rules_path=dynamic_sigma_rules_path)
            if dynamic_sigma_rules_path is not None
            else DynamicSigmaEngine()
        )
        self.recent_benign_events: list[WindowsEvent] = []

        self.policy_guard = PolicyGuard(
            allowlist=self.config.policy.allowlist,
            block_private_addresses=self.config.policy.block_private_addresses,
        )
        self.blocker = IPBlocker(
            command_template=self.config.actions.firewall_command,
            rollback_command_template=self.config.actions.rollback_command,
            dry_run=not self.live_enforce,
        )
        self.enforcer = ActionEnforcer(
            blocker=self.blocker,
            gate=PolicyGate(policy=self.policy_guard, minimum_risk_score=self.alert_threshold),
        )
        self.action_logger = AuditLogger(self.action_audit_path)

        self.total_events = 0
        self.remote_events = 0
        self.total_alerts = 0
        self.host_counter: Counter[str] = Counter()
        self.start_time = time.time()

    def _print_alert(
        self,
        candidate: RiskCandidate,
        preventions: tuple[AutonomousPreventionResult, ...] = (),
        *,
        source_tag: str = "LOCAL",
        mitre_attack: tuple[str, ...] = (),
    ) -> None:
        if self.quiet:
            return
        is_critical = candidate.score >= self.critical_score
        color = C.RED if is_critical else C.YELLOW
        label = f"{C.BLINK}🚨 CRITICAL" if is_critical else "⚠️  WARNING"

        print(f"\n{color}{C.BOLD}{'─'*66}{C.RESET}")
        print(f"{color}{C.BOLD} {label} [{source_tag}]  Score={candidate.score}/100{C.RESET}")
        print(f"{color}{'─'*66}{C.RESET}")
        print(f"  {C.BOLD}Host    :{C.RESET} {candidate.host or '—'}")
        print(f"  {C.BOLD}User    :{C.RESET} {candidate.username or '—'}")
        if candidate.source_ip is not None:
            print(f"  {C.BOLD}SourceIP:{C.RESET} {candidate.source_ip}")
        print(f"  {C.BOLD}Time    :{C.RESET} {_now()}")
        print(f"  {C.BOLD}Events  :{C.RESET} {candidate.event_ids}")
        mitre_badge = format_mitre_badge(mitre_attack)
        if mitre_badge:
            print(f"  {C.BOLD}MITRE   :{C.RESET} {C.MAGENTA}{mitre_badge}{C.RESET}")
        for reason in candidate.reasons:
            print(f"  {C.BOLD}→{C.RESET} {reason}")
        if preventions:
            print(f"  {C.GREEN}{C.BOLD}🛡️ AI AGENT TỰ ĐỘNG NGĂN CHẶN ({len(preventions)} hành động):{C.RESET}")
            for p in preventions:
                status_badge = "LIVE" if p.status == "executed" else p.status.upper()
                print(f"     {C.GREEN}✓ [{p.action_type.upper()} | {status_badge}]{C.RESET} {p.target} → {p.message}")
        print(f"{color}{'─'*66}{C.RESET}\n")

    def _write_audit(
        self,
        candidate: RiskCandidate,
        preventions: tuple[AutonomousPreventionResult, ...] = (),
        *,
        source_channel: str = "local",
        mitre_attack: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        prevention_list = [p.to_dict() for p in preventions]
        prevention_summary = [
            f"[ĐÃ TỰ ĐỘNG NGĂN CHẶN: {p.action_type}] {p.target}" for p in preventions
        ]
        mitre_badge = format_mitre_badge(mitre_attack)
        reasons_with_prevention = (
            ([mitre_badge] if mitre_badge else [])
            + list(candidate.reasons)
            + prevention_summary
        )
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "LIVE_ALERT",
            "source_channel": source_channel,
            "score": candidate.score,
            "host": candidate.host,
            "username": candidate.username,
            "source_ip": str(candidate.source_ip) if candidate.source_ip else "",
            "event_ids": list(candidate.event_ids),
            "mitre_attack": list(mitre_attack),
            "reasons": reasons_with_prevention,
            "severity": "CRITICAL" if candidate.score >= self.critical_score else "HIGH",
            "auto_prevented": bool(preventions),
            "prevention_actions": prevention_list,
        }
        with self.live_alerts_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        if preventions:
            for p in preventions:
                self.action_logger.record(
                    "autonomous_prevention_executed",
                    score=candidate.score,
                    source_channel=source_channel,
                    **p.to_dict(),
                )
        return record

    def _write_audit_event(
        self,
        event_id: int,
        host: str,
        user: str,
        detail: str,
        *,
        event_record_id: str | None = None,
        event_time: str | None = None,
        source_channel: str = "local",
        mitre_attack: tuple[str, ...] = (),
    ) -> None:
        mitre_badge = format_mitre_badge(mitre_attack)
        formatted_detail = (
            f"{mitre_badge} | {detail}" if (mitre_badge and detail) else (mitre_badge or detail)
        )
        record = {
            "timestamp": event_time or datetime.now(timezone.utc).isoformat(),
            "event": "WINDOWS_EVENT",
            "source_channel": source_channel,
            "event_id": event_id,
            "event_record_id": event_record_id or "",
            "host": host,
            "username": user,
            "mitre_attack": list(mitre_attack),
            "detail": formatted_detail[:1500],
        }
        with self.live_alerts_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def process_xml_record(
        self,
        xml_record: str,
        *,
        remote_agent_ip: str | None = None,
        remote_agent_host: str | None = None,
    ) -> dict[str, Any] | None:
        """Parse, correlate, score, and auto-prevent on one Windows Event XML record."""
        ev = parse_windows_security_event(xml_record)
        if ev is None or _is_internal_poll_noise(ev):
            return None

        is_remote = bool(remote_agent_ip)
        source_channel = f"remote:{remote_agent_ip}" if is_remote else "local"
        source_tag = f"VMWARE {remote_agent_ip}" if is_remote else "LOCAL"

        base_host = ev.host or remote_agent_host or ("VMWARE-RED" if is_remote else "WINDOWS-HOST")
        display_host = (
            f"{base_host} [{remote_agent_ip}]"
            if is_remote and remote_agent_ip and remote_agent_ip not in base_host
            else base_host
        )
        remote_ip_obj = _safe_ip(remote_agent_ip) if is_remote else None

        if is_remote and display_host != ev.host:
            ev = WindowsEvent(
                timestamp=ev.timestamp,
                event_id=ev.event_id,
                provider=ev.provider,
                fields=ev.fields,
                host=display_host,
                raw=ev.raw,
            )

        with self._lock:
            self.total_events += 1
            if is_remote:
                self.remote_events += 1
            if display_host:
                self.host_counter[display_host] += 1

            interesting_ids = {4688, 4104, 4625, 4624, 4720, 4732, 4728, 4698, 4699, 7045, 1102, 5140, 5145, 5156, 1116, 1117, 1, 3, 11, 12, 13, 23}
            if is_remote or ev.event_id in interesting_ids:
                dest_ip = ev.fields.get("DestAddress") or ev.fields.get("DestinationIp") or ""
                dest_port = ev.fields.get("DestPort") or ev.fields.get("DestinationPort") or ""
                net_detail = f"{dest_ip}:{dest_port}" if dest_ip and dest_port else dest_ip
                detail = (
                    ev.command_line
                    or ev.executable
                    or ev.fields.get("TargetFilename")
                    or ev.fields.get("ShareName")
                    or net_detail
                    or (f"source_ip={ev.source_ip}" if ev.source_ip else "")
                )
                ev_mitre = infer_mitre_attack((ev,))
                ev_badge = format_mitre_badge(ev_mitre)
                self._write_audit_event(
                    ev.event_id,
                    display_host,
                    ev.username or "",
                    detail,
                    event_record_id=ev.event_record_id,
                    event_time=ev.timestamp.isoformat(),
                    source_channel=source_channel,
                    mitre_attack=ev_mitre,
                )
                if ev.event_id in interesting_ids and not self.quiet:
                    tag_color = C.MAGENTA if is_remote else C.CYAN
                    mitre_str = f" {C.MAGENTA}{ev_badge}{C.RESET}" if ev_badge else ""
                    print(
                        f"{C.DIM}[{_now()}]{C.RESET} "
                        f"{tag_color}[{source_tag}]{C.RESET} "
                        f"{C.CYAN}EID={ev.event_id:5d}{C.RESET} "
                        f"host={display_host[:28]:28s} "
                        f"user={(ev.username or '?')[:14]:14s}"
                        f"{mitre_str} "
                        f"{C.DIM}{detail[:52]}{C.RESET}"
                    )

            # 1. Authentication behavior detector (SMB Brute Force / Password Spraying 4625/4624)
            behavior_candidate = self.behavior_detector.add(ev)

            # 2. Sequence correlator + UEBA baseline
            seq_candidate = self.correlator.add(ev)

            candidate: RiskCandidate | None = None
            if behavior_candidate is not None and seq_candidate is not None:
                merged_reasons = tuple(dict.fromkeys((*behavior_candidate.reasons, *seq_candidate.reasons)))
                merged_ids = tuple(sorted(set(behavior_candidate.event_ids) | set(seq_candidate.event_ids)))
                candidate = RiskCandidate(
                    timestamp=ev.timestamp,
                    host=display_host,
                    username=ev.username or behavior_candidate.username or seq_candidate.username,
                    source_ip=behavior_candidate.source_ip or seq_candidate.source_ip or ev.source_ip,
                    score=min(max(behavior_candidate.score, seq_candidate.score), 100),
                    reasons=merged_reasons,
                    event_ids=merged_ids,
                )
            elif behavior_candidate is not None:
                candidate = RiskCandidate(
                    timestamp=behavior_candidate.timestamp,
                    host=display_host,
                    username=behavior_candidate.username or ev.username,
                    source_ip=behavior_candidate.source_ip or ev.source_ip,
                    score=behavior_candidate.score,
                    reasons=behavior_candidate.reasons,
                    event_ids=behavior_candidate.event_ids,
                )
            elif seq_candidate is not None:
                candidate = seq_candidate

            # 3. Self-Evolving Dynamic Sigma
            dyn_eval = self.dynamic_sigma.evaluate_events(
                [ev], ueba_score=candidate.score if candidate else 0
            )
            if dyn_eval["detected"] and candidate is None:
                matched_dyn_ids = ", ".join(dyn_eval["matched_rule_ids"])
                candidate = RiskCandidate(
                    timestamp=ev.timestamp,
                    host=display_host,
                    username=ev.username,
                    source_ip=ev.source_ip,
                    score=85,
                    reasons=(f"matched self-evolving Dynamic Sigma rule ({matched_dyn_ids})",),
                    event_ids=(ev.event_id,),
                )
            elif (
                candidate is not None
                and candidate.score >= self.alert_threshold
                and not dyn_eval["detected"]
                and ev.event_id not in {4624, 4625}
            ):
                new_dyn_rule = self.dynamic_sigma.auto_generate_rule_from_anomaly(
                    case_id=f"live-eid-{ev.event_id}-{int(time.time())}",
                    technique_id="T1059",
                    technique_name=f"Live Anomaly on {display_host}",
                    events=[ev],
                    ueba_reasons=candidate.reasons,
                    baseline_events=self.recent_benign_events[-200:],
                    persist=True,
                )
                if new_dyn_rule is not None and not self.quiet:
                    print(
                        f"  {C.CYAN}[SELF-EVOLVING SIGMA]{C.RESET} "
                        f"Đã kiểm chứng (Skill 1) & nạp nóng luật mới: {new_dyn_rule.id}"
                    )
            elif candidate is None:
                self.recent_benign_events.append(ev)
                if len(self.recent_benign_events) > 300:
                    del self.recent_benign_events[:-300]

            alert_record: dict[str, Any] | None = None
            if candidate is not None and candidate.score >= self.alert_threshold:
                effective_ip = candidate.source_ip or ev.source_ip
                if effective_ip is None and is_remote and self.block_remote_agent_ip:
                    effective_ip = remote_ip_obj

                if effective_ip != candidate.source_ip or candidate.host != display_host:
                    candidate = RiskCandidate(
                        timestamp=candidate.timestamp,
                        host=display_host,
                        username=candidate.username,
                        source_ip=effective_ip,
                        score=candidate.score,
                        reasons=candidate.reasons,
                        event_ids=candidate.event_ids,
                    )

                self.total_alerts += 1
                mitre_ids = infer_mitre_attack((ev,), reasons=candidate.reasons)
                preventions = self.enforcer.auto_prevent(
                    (ev,),
                    risk_score=candidate.score,
                    reasons=candidate.reasons,
                    source_ip=effective_ip,
                )
                self._print_alert(
                    candidate,
                    preventions,
                    source_tag=source_tag,
                    mitre_attack=mitre_ids,
                )
                alert_record = self._write_audit(
                    candidate,
                    preventions,
                    source_channel=source_channel,
                    mitre_attack=mitre_ids,
                )
                if (
                    self.auto_unblock_ttl_seconds > 0
                    and effective_ip is not None
                    and any(
                        p.action_type == "block_ip" and p.status in {"executed", "prevented_dry_run"}
                        for p in preventions
                    )
                ):
                    ttl_s = self.auto_unblock_ttl_seconds
                    ip_to_unblock = effective_ip

                    def _ttl_rollback() -> None:
                        try:
                            rb = self.enforcer.rollback_ip(ip_to_unblock, approved=True)
                            self.action_logger.record(
                                "ip_rollback_executed",
                                action_type="rollback_ip",
                                target=str(ip_to_unblock),
                                host=display_host,
                                username="TTL-Auto-Unblock",
                                location=f"Windows Defender Firewall | Auto-TTL {ttl_s}s",
                                approved=True,
                                dry_run=not self.live_enforce,
                                command=list(rb.command),
                                message=rb.message,
                            )
                            if not self.quiet:
                                print(
                                    f"\n[{C.GREEN}TTL UNBLOCK{C.RESET}] "
                                    f"Đã tự động gỡ chặn IP {ip_to_unblock} sau {ttl_s}s ({rb.message})"
                                )
                        except Exception:
                            pass

                    t_unblock = threading.Timer(float(ttl_s), _ttl_rollback)
                    t_unblock.daemon = True
                    t_unblock.start()

            if not self.quiet and self.total_events % 100 == 0:
                elapsed = int(time.time() - self.start_time)
                print(
                    f"\n{C.DIM}[STATS] "
                    f"Events={self.total_events} (Remote={self.remote_events}) | "
                    f"Alerts={self.total_alerts} | "
                    f"Hosts={dict(self.host_counter.most_common(3))} | "
                    f"Uptime={elapsed}s{C.RESET}\n"
                )

            return alert_record

    def process_file_finding(self, finding: FileScanFinding) -> dict[str, Any] | None:
        """Feed a static file delivery finding (YARA / SHA-256 / MOTW) into the live alert pipeline."""
        ev = finding.to_windows_event()
        display_host = (
            f"{ev.host} [{finding.source_ip}]"
            if finding.source_ip and finding.source_ip not in ev.host
            else ev.host
        )
        if display_host != ev.host:
            ev = WindowsEvent(
                timestamp=ev.timestamp,
                event_id=ev.event_id,
                provider=ev.provider,
                fields=ev.fields,
                host=display_host,
                raw=ev.raw,
            )

        with self._lock:
            self.total_events += 1
            if display_host:
                self.host_counter[display_host] += 1

            ev_mitre = infer_mitre_attack((ev,), reasons=finding.reasons)
            detail = f"{finding.threat_name} | {finding.path} (SHA256={finding.sha256[:16]})"
            self._write_audit_event(
                ev.event_id,
                display_host,
                ev.username or "",
                detail,
                event_record_id=finding.sha256[:12],
                event_time=ev.timestamp.isoformat(),
                source_channel="file_watcher",
                mitre_attack=ev_mitre,
            )

            candidate = self.correlator.add(ev)
            if candidate is None and finding.score >= self.alert_threshold:
                candidate = RiskCandidate(
                    timestamp=ev.timestamp,
                    host=display_host,
                    username=ev.username or "",
                    source_ip=_safe_ip(finding.source_ip),
                    score=finding.score,
                    reasons=finding.reasons,
                    event_ids=(ev.event_id,),
                )
            if candidate is None or candidate.score < self.alert_threshold:
                return None

            effective_ip = candidate.source_ip or _safe_ip(finding.source_ip)
            self.total_alerts += 1
            mitre_ids = infer_mitre_attack((ev,), reasons=candidate.reasons)
            preventions = self.enforcer.auto_prevent(
                (ev,),
                risk_score=candidate.score,
                reasons=candidate.reasons,
                source_ip=effective_ip,
            )
            self._print_alert(
                candidate,
                preventions,
                source_tag="FILE WATCHER",
                mitre_attack=mitre_ids,
            )
            return self._write_audit(
                candidate,
                preventions,
                source_channel="file_watcher",
                mitre_attack=mitre_ids,
            )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="GlobalBan Realtime Monitor (Local Windows Event Log + Remote VMware Ingest)"
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Đường dẫn file cấu hình YAML (mặc định: config/config.yaml)",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Bật thực thi chặn Firewall thật (dry_run=false, cần quyền Administrator)",
    )
    parser.add_argument(
        "--remote-bind",
        default=None,
        help="Địa chỉ bind cho HTTP Telemetry Ingest Server (VD: 0.0.0.0 hoặc 192.168.17.1)",
    )
    parser.add_argument(
        "--remote-port",
        type=int,
        default=None,
        help="Cổng lắng nghe HTTP Telemetry từ VMware (VD: 8765)",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="Token xác thực X-GlobalBan-Token cho VMware forwarder",
    )
    parser.add_argument(
        "--no-remote",
        action="store_true",
        help="Tắt HTTP Telemetry Ingest Server, chỉ giám sát máy cục bộ",
    )
    parser.add_argument(
        "--remote-only",
        action="store_true",
        help="Chỉ nhận log từ VMware qua HTTP (không poll Event Log cục bộ)",
    )
    parser.add_argument(
        "--unblock-ttl",
        type=int,
        default=int(os.getenv("GLOBALBAN_AUTO_UNBLOCK_SECONDS", "0") or 0),
        help="Tự động gỡ chặn Firewall sau N giây (VD: 180 khi Demo sân khấu; mặc định 0 = giữ nguyên)",
    )
    parser.add_argument(
        "--no-file-watcher",
        action="store_true",
        help="Tắt File Delivery Watcher (quét file tĩnh YARA/SHA-256/MOTW trong Downloads/Desktop/Temp/Public/Startup)",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    _banner()

    cfg_path = Path(args.config)
    if cfg_path.exists():
        cfg = load_config(cfg_path)
        print(f"[{C.GREEN}OK{C.RESET}] Nạp cấu hình từ: {cfg_path.resolve()}")
    else:
        cfg = AppConfig()
        print(f"[{C.YELLOW}WARN{C.RESET}] Không tìm thấy {cfg_path}; dùng cấu hình mặc định.")

    live_enforce = bool(args.live or LIVE_ENFORCE or (not cfg.actions.dry_run))
    baseline_path = Path(cfg.detection.baseline_path) if cfg.detection.baseline_path else BASELINE_PATH
    action_audit_path = Path(cfg.audit.path) if cfg.audit.path else ACTION_AUDIT

    engine = LiveMonitorEngine(
        config=cfg,
        live_enforce=live_enforce,
        baseline_path=baseline_path,
        live_alerts_path=AUDIT_PATH,
        action_audit_path=action_audit_path,
        alert_threshold=ALERT_THRESHOLD,
        critical_score=CRITICAL_SCORE,
        auto_unblock_ttl_seconds=args.unblock_ttl,
    )

    if baseline_path.exists():
        print(f"[{C.GREEN}OK{C.RESET}] Nạp Baseline từ: {baseline_path}")
        print(f"      → {engine.baseline._total} sự kiện đã học | Frozen={engine.baseline.frozen}")
    else:
        print(f"[{C.YELLOW}WARN{C.RESET}] Chưa có baseline. Chạy train_baseline.py trước!")
        print("      → Khởi động với warmup baseline rỗng")

    print(
        f"[{C.GREEN}OK{C.RESET}] Nạp Sigma Động Tự Tiến Hóa: "
        f"{len(engine.dynamic_sigma.dynamic_rules)} luật từ {engine.dynamic_sigma.rules_path}"
    )
    print(f"[{C.GREEN}OK{C.RESET}] Nạp {len(SKILL_SPECS)} Kỹ năng AI Agent: {', '.join(s.name for s in SKILL_SPECS)}")

    mode_str = (
        f"{C.RED}{C.BOLD}LIVE ENFORCE (CHẶN FIREWALL THẬT){C.RESET}"
        if live_enforce
        else f"{C.YELLOW}DRY-RUN (AN TOÀN — MÔ PHỎNG LỆNH CHẶN){C.RESET}"
    )
    priv_str = (
        f"{C.GREEN}CHO PHÉP CHẶN IP LAB PRIVATE (VMware){C.RESET}"
        if not cfg.policy.block_private_addresses
        else f"{C.YELLOW}TỪ CHỐI CHẶN IP PRIVATE (block_private_addresses=true){C.RESET}"
    )
    print(f"[{C.CYAN}MODE{C.RESET}] Chế độ ngăn chặn : {mode_str}")
    print(f"[{C.CYAN}MODE{C.RESET}] Chính sách IP Lab: {priv_str}")
    print(f"[{C.CYAN}MODE{C.RESET}] Allowlist bảo vệ : {', '.join(cfg.policy.allowlist)}")

    # Khởi động HTTP Telemetry Ingest Server cho VMware Red Team
    remote_server: RemoteIngestServer | None = None
    remote_enabled = (not args.no_remote) and (
        cfg.remote_ingest.enabled or args.remote_port is not None or args.remote_only
    )
    if remote_enabled:
        bind_host = args.remote_bind or cfg.remote_ingest.bind_host
        remote_port = args.remote_port or cfg.remote_ingest.port
        auth_token = (
            args.token
            if args.token is not None
            else (cfg.remote_ingest.auth_token or os.getenv("GLOBALBAN_INGEST_TOKEN", ""))
        )
        remote_server = RemoteIngestServer(
            ServerIngestConfig(
                enabled=True,
                bind_host=bind_host,
                port=remote_port,
                auth_token=auth_token,
                block_remote_agent_ip=cfg.remote_ingest.block_remote_agent_ip,
            ),
            on_event=lambda xml, ip, host: engine.process_xml_record(
                xml,
                remote_agent_ip=ip,
                remote_agent_host=host,
            ),
        )
        try:
            remote_server.start_in_background()
            detected_ips = detect_host_ipv4_addresses()
            primary_ip = detected_ips[0] if detected_ips else "127.0.0.1"
            print(
                f"\n[{C.MAGENTA}VMWARE BRIDGE{C.RESET}] "
                f"{C.BOLD}HTTP Telemetry Ingest Server ĐANG LẮNG NGHE tại {bind_host}:{remote_server.actual_port}{C.RESET}"
            )
            if detected_ips:
                print(f"      • Các IP máy thật phát hiện được: {', '.join(detected_ips)}")
            token_flag = f" --token {auth_token}" if auth_token else ""
            print(f"      • Lệnh chạy trên máy ảo VMware (Red Team):")
            print(
                f"        {C.CYAN}python red_forwarder.py "
                f"--server http://{primary_ip}:{remote_server.actual_port}{token_flag}{C.RESET}"
            )
        except OSError as exc:
            remote_server = None
            print(
                f"\n[{C.YELLOW}WARN{C.RESET}] Cổng Remote Ingest {bind_host}:{remote_port} đang được tiến trình khác sử dụng ({exc}); "
                "tiếp tục giám sát Event Log cục bộ."
            )

    # Khởi động File Delivery Watcher (quét file tĩnh YARA + SHA-256 + MOTW cho giai đoạn Delivery)
    file_watcher: FileDeliveryWatcher | None = None
    if (not args.no_file_watcher) and cfg.file_watcher.enabled:
        file_watcher = FileDeliveryWatcher(
            watch_dirs=cfg.file_watcher.watch_dirs or None,
            ioc_file=cfg.file_watcher.ioc_file,
            inline_sha256_iocs=cfg.file_watcher.sha256_iocs,
            poll_interval_seconds=cfg.file_watcher.poll_interval_seconds,
            on_finding=engine.process_file_finding,
        )
        file_watcher.start_in_background()
        print(
            f"[{C.GREEN}FILE WATCHER{C.RESET}] Đang quét tĩnh (YARA + SHA-256 + MOTW) trên "
            f"{len(file_watcher.watch_dirs)} thư mục nhạy cảm ({file_watcher.ioc_count} SHA-256 IOCs)"
        )

    available_channels = list(cfg.ingestion.log_names or LOG_CHANNELS)
    if not args.remote_only:
        print(f"\n[{C.CYAN}INFO{C.RESET}] Đang theo dõi {len(available_channels)} kênh Event Log cục bộ:")
        for ch in available_channels:
            print(f"      • {ch}")
    else:
        print(f"\n[{C.CYAN}INFO{C.RESET}] Chế độ --remote-only: chỉ nhận log từ máy ảo VMware qua HTTP.")

    print(f"\n[{C.CYAN}INFO{C.RESET}] Poll interval: {POLL_INTERVAL}s | Alert threshold: score ≥ {ALERT_THRESHOLD}")
    print(f"[{C.CYAN}INFO{C.RESET}] Cảnh báo ghi vào: {AUDIT_PATH.resolve()}")
    print(f"\n{C.DIM}Nhấn Ctrl+C để dừng...{C.RESET}\n")
    print(f"{'─'*66}")

    with AUDIT_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "MONITOR_STARTED",
            "baseline_total": engine.baseline._total,
            "channels": [] if args.remote_only else available_channels,
            "remote_ingest_enabled": remote_enabled,
            "remote_ingest_port": remote_server.actual_port if remote_server else None,
            "live_enforce": live_enforce,
            "poll_interval": POLL_INTERVAL,
            "alert_threshold": ALERT_THRESHOLD,
        }, ensure_ascii=False) + "\n")

    try:
        if args.remote_only:
            while True:
                time.sleep(1.0)
        else:
            event_stream = follow_windows_events(
                available_channels,
                poll_interval_seconds=POLL_INTERVAL,
                lookback_seconds=LOOKBACK_SEC,
            )
            for xml_record in event_stream:
                engine.process_xml_record(xml_record)
    except KeyboardInterrupt:
        elapsed = int(time.time() - engine.start_time)
        print(f"\n\n{C.CYAN}[DỪNG] Đã nhận Ctrl+C.{C.RESET}")
        print(f"  Tổng sự kiện đã xử lý : {engine.total_events} (Remote VMware: {engine.remote_events})")
        print(f"  Tổng cảnh báo phát ra  : {engine.total_alerts}")
        print(f"  Thời gian giám sát     : {elapsed}s")
        print(f"  File cảnh báo          : {AUDIT_PATH.resolve()}")
        with AUDIT_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": "MONITOR_STOPPED",
                "total_events": engine.total_events,
                "remote_events": engine.remote_events,
                "total_alerts": engine.total_alerts,
                "uptime_seconds": elapsed,
            }, ensure_ascii=False) + "\n")
    finally:
        if file_watcher is not None:
            file_watcher.stop()
        if remote_server is not None:
            remote_server.stop()


if __name__ == "__main__":
    if sys.platform == "win32":
        os.system("")
    main()
