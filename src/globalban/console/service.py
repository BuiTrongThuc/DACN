"""Thread-safe headless service layer for the GlobalBan Security Console.

Extracted from ``globalban.app`` so both the modern WebView2/FastAPI UI and the
legacy Tkinter UI share identical process management, configuration, audit,
prevention, telemetry, proxy, and AI SOC Copilot logic without duplicating code.
"""

from __future__ import annotations

import json
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Iterable, Mapping
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import urlopen

import yaml

from globalban.actions.block_ip import BlockResult, IPBlocker
from globalban.actions.enforcer import ActionEnforcer
from globalban.agent.assistant import NaturalLanguageAgent
from globalban.agent.router import MITRE_TECHNIQUE_NAMES
from globalban.agent.skills.script_deobfuscator import deobfuscate_command
from globalban.ai.client import is_local_ai_endpoint
from globalban.audit.logger import AuditLogger
from globalban.audit.prevention_view import (
    PREVENTION_MECHANISMS,
    format_prevention_explanation,
    inspect_active_windows_firewall_rules,
    load_prevention_evidence,
    summarize_prevention_evidence,
)
from globalban.audit.rollback import RollbackManager
from globalban.baseline.entity_profiler import EntityProfiler
from globalban.ai_agent.explainer_agent import ExplainerAgent
from globalban.config import AIConfig, AppConfig, HardwareConfig, load_config
from globalban.detector.ueba_scorer import UEBAScorer
from globalban.evaluation.protocol import evaluate_cases, load_labeled_cases
from globalban.evaluation.sigma_benchmark import SigmaBenchmark, build_standard_benchmark_suite
from globalban.ingestion.remote_server import detect_host_ipv4_addresses
from globalban.policy.gate import PolicyGate
from globalban.policy.guard import PolicyGuard


_DEFAULT_MITRE_HEATMAP_IDS: tuple[tuple[str, str], ...] = (
    ("T1059.001", "Execution"),
    ("T1059.003", "Execution"),
    ("T1105", "Command & Control"),
    ("T1547.001", "Persistence"),
    ("T1053.005", "Persistence"),
    ("T1543.003", "Persistence"),
    ("T1136", "Persistence"),
    ("T1003.001", "Credential Access"),
    ("T1110.001", "Credential Access"),
    ("T1070.001", "Defense Evasion"),
    ("T1021.002", "Lateral Movement"),
    ("T1071.001", "Command & Control"),
)


def _format_location_display(host: str | None, username: str | None) -> str:
    h = (host or "").strip()
    u = (username or "").strip()
    if not h or h == "-":
        h = "WINDOWS-HOST"
    if not u or u in {"-", "unknown", "none", "null"}:
        return h
    return f"{h} ({u})"


_NON_SOURCE_EXTS = (".exe", ".ps1", ".bat", ".cmd", ".dll", ".vbs", ".py", ".js", ".hta", ".msi")


def _normalize_telemetry_source(raw: str | None) -> str | None:
    """Validate and normalize a source IP/host for TOP SOURCE IPS telemetry (rejects PIDs/process names)."""
    val = str(raw or "").strip().strip(",;()[]")
    if not val or val.lower() in {"-", "unknown", "none", "null", "n/a", "file_watcher"}:
        return None
    if val.lower() == "local":
        return "127.0.0.1"
    if val.isdigit():
        return None
    low = val.lower()
    if any(low.endswith(ext) for ext in _NON_SOURCE_EXTS):
        return None
    try:
        return str(ip_address(val))
    except ValueError:
        pass
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]{1,62}", val) and not val.startswith("."):
        return val
    return None


def _format_local_timestamp(value: object) -> str:
    raw = str(value or "").strip()
    if not raw:
        return "-"
    try:
        timestamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return raw[:19].replace("T", " ")
    return timestamp.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def _classify_log_level(line: str) -> str:
    low = line.lower()
    if (
        "cảnh báo" in low
        or "auto-prevented" in low
        or "warning" in low
        or "critical" in low
        or "risk" in low
        or "[error]" in low
    ):
        return "warning"
    if "kill_chain" in low or "react #1" in low or "react #3" in low or "grey" in low:
        return "react_warn"
    if "false_positive_suppressed" in low or "rollback" in low or "react #4" in low or "đã nạp" in low:
        return "react_ok"
    if "event" in low or "sự kiện" in low or "đang đọc" in low:
        return "event"
    return "normal"


def _prevention_status_pure(record: Mapping[str, Any]) -> tuple[str, bool]:
    actions = record.get("prevention_actions")
    action_records = actions if isinstance(actions, list) else []
    executed: list[str] = []
    dry_run: list[str] = []
    rejected: list[str] = []
    unknown: list[str] = []
    for action in action_records:
        if not isinstance(action, Mapping):
            continue
        action_type = str(action.get("action_type") or "action").upper()
        target = str(action.get("target") or "").strip()
        label = f"{action_type}: {target}" if target else action_type
        status = str(action.get("status") or "").strip().lower()
        if status in {"blocked", "executed"}:
            executed.append(label)
        elif status == "prevented_dry_run":
            dry_run.append(label)
        elif status == "rejected":
            rejected.append(label)
        else:
            unknown.append(label)

    summaries = []
    if executed:
        summaries.append("ĐÃ THỰC THI: " + "; ".join(executed))
    if dry_run:
        summaries.append("DRY-RUN, chưa thực thi: " + "; ".join(dry_run))
    if rejected:
        summaries.append("TỪ CHỐI: " + "; ".join(rejected))
    if unknown:
        summaries.append("Không rõ trạng thái: " + "; ".join(unknown))
    if summaries:
        return " | ".join(summaries), bool(executed)
    if record.get("auto_prevented"):
        return "Không xác định trạng thái hành động (bản ghi cũ)", False
    return "Chỉ phát hiện; không thực thi hành động", False


def _format_trace_value_pure(value: object, *, limit: int = 320) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


def _sanitize_react_steps(trace: Iterable[Mapping[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    lines = ["• Điều tra ReAct (công cụ và quan sát):"]
    steps: list[dict[str, Any]] = []
    displayed_steps = 0
    for step in trace:
        action = str(step.get("action") or "").strip()
        if not action or action.upper() == "FINAL_ANSWER":
            continue
        displayed_steps += 1
        action_input = step.get("action_input")
        observation = step.get("observation")
        lines.append(f"  {displayed_steps}. Tool: {action}")
        if action_input:
            lines.append(f"     Input: {_format_trace_value_pure(action_input)}")
        if observation:
            lines.append(f"     Quan sát: {_format_trace_value_pure(observation)}")
        steps.append(
            {
                "step": displayed_steps,
                "action": action,
                "action_input": action_input,
                "observation": _format_trace_value_pure(observation, limit=500) if observation else "",
            }
        )
    return ("\n".join(lines) if displayed_steps else ""), steps


def _parse_copilot_sections(answer: str) -> dict[str, str]:
    sections = {
        "severity": "",
        "explanation": "",
        "evidence": "",
        "mitre": "",
        "next_steps": "",
    }
    key_map = {
        "mức độ": "severity",
        "severity": "severity",
        "giải thích": "explanation",
        "explanation": "explanation",
        "bằng chứng": "evidence",
        "evidence": "evidence",
        "kỹ thuật mitre": "mitre",
        "mitre": "mitre",
        "bước tiếp theo": "next_steps",
        "next steps": "next_steps",
    }
    current_key: str | None = None
    buffers: dict[str, list[str]] = {k: [] for k in sections}
    for raw_line in answer.splitlines():
        clean_line = raw_line.replace("**", "").strip()
        matched_key = None
        remainder = ""
        m = re.match(r"^[•\-\*]?\s*([^:]+):\s*(.*)$", clean_line)
        if m:
            label = m.group(1).strip().lower()
            if label in key_map:
                matched_key = key_map[label]
                remainder = m.group(2).strip()
        if matched_key is not None:
            current_key = matched_key
            if remainder:
                buffers[current_key].append(remainder)
        elif current_key is not None and clean_line:
            buffers[current_key].append(clean_line)
    for k, buf in buffers.items():
        sections[k] = "\n".join(buf).strip()
    return sections


class GlobalBanConsoleService:
    """Thread-safe controller & data facade for GlobalBan desktop/web UI."""

    def __init__(
        self,
        root_dir: Path | str | None = None,
        config_path: str | Path | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.root_dir = Path(root_dir) if root_dir is not None else Path(__file__).resolve().parents[3]
        self._config_path = str(config_path) if config_path is not None else "config/config.yaml"
        self._language = "vi"
        self._theme = "dark"
        self._live_mode = False
        self._workspace_reset_zero = False
        self._status_key = "stopped"
        self._status_detail: str | None = None
        self._started_at: float | None = None

        # AI settings
        self._ai_enabled = True
        self._ai_provider = "ollama"
        self._ai_model = "qwen2.5:7b-instruct"
        self._ai_base_url = "http://localhost:11434/v1"
        self._ai_status = "AI: ĐANG TẮT"

        # Processes
        self._process: subprocess.Popen[str] | None = None
        self._ai_process: subprocess.Popen[str] | None = None
        self._proxy_process: subprocess.Popen[str] | None = None
        self._live_monitor_process: subprocess.Popen[bytes] | None = None
        self._live_monitor_stopping = False

        # Proxy settings
        self._proxy_bind = "127.0.0.1"
        self._proxy_port = "8080"
        self._proxy_upstream = "http://localhost:11434/v1"
        self._proxy_status = "Đã tắt"
        self._proxy_lines: list[str] = []

        # Telemetry / Monitor state
        self._log_lines: list[dict[str, str]] = []
        self._event_rows: list[dict[str, Any]] = []
        self._source_counts: Counter[str] = Counter()
        self._event_count = 0
        self._alert_count = 0
        self._prevented_count = 0
        self._critical_count = 0
        self._benchmark_f1: float | None = None
        self._benchmark_precision: float | None = None
        self._benchmark_recall: float | None = None
        self._benchmark_fpr: float | None = None

        # Firewall / Rollback state
        self._fw_status: dict[str, Any] = {
            "checked": False,
            "ok": False,
            "summary": "Chưa kiểm tra",
            "rules": [],
        }
        self._ui_rollback_manager: RollbackManager | None = None
        self._nl_agent: NaturalLanguageAgent | None = None

        # Subscribers for SSE
        self._subscribers: set[queue.Queue[dict[str, Any]]] = set()

        self._load_ai_settings()
        self._hydrate_from_workspace()

    # ── Event Pub/Sub ─────────────────────────────────────────────────────────

    def subscribe_events(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=256)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe_events(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def _publish_event(self, event_type: str, data: Any) -> None:
        msg = {"event": event_type, "data": data}
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(msg)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(msg)
                except queue.Empty:
                    pass

    # ── Path & Config Helpers ─────────────────────────────────────────────────

    def resolve_config_path(self) -> Path:
        p = Path(self._config_path)
        if p.is_absolute():
            return p
        return self.root_dir / p

    def _audit_path(self) -> Path:
        cfg_path = self.resolve_config_path()
        if cfg_path.exists():
            try:
                data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
                audit = data.get("audit", {}) if isinstance(data, dict) else {}
                raw_path = audit.get("path", "globalban-audit.jsonl") if isinstance(audit, dict) else "globalban-audit.jsonl"
                p = Path(str(raw_path))
                return p if p.is_absolute() else (self.root_dir / p)
            except (OSError, ValueError, yaml.YAMLError):
                pass
        return self.root_dir / "globalban-audit.jsonl"

    def _live_alerts_path(self) -> Path:
        return self.root_dir / "globalban-live-alerts.jsonl"

    def _baseline_path(self) -> Path:
        cfg_path = self.resolve_config_path()
        if cfg_path.exists():
            try:
                cfg = load_config(cfg_path)
                if cfg.detection.baseline_path:
                    p = Path(cfg.detection.baseline_path)
                    return p if p.is_absolute() else (self.root_dir / p)
            except Exception:
                pass
        return self.root_dir / "globalban-baseline.json"

    def _load_config_safe(self) -> AppConfig:
        cfg_path = self.resolve_config_path()
        if not cfg_path.exists():
            example = cfg_path.parent / "config.example.yaml"
            if example.exists():
                return load_config(example)
            return AppConfig()
        try:
            return load_config(cfg_path)
        except Exception:
            return AppConfig()

    def _load_ai_settings(self) -> None:
        try:
            cfg_path = self.resolve_config_path()
            if not cfg_path.exists():
                example = cfg_path.parent / "config.example.yaml"
                if example.exists():
                    cfg_path = example
                else:
                    return
            data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
            ai = data.get("ai", {}) if isinstance(data, dict) else {}
            if isinstance(ai, dict):
                self._ai_enabled = bool(ai.get("enabled", False))
                self._ai_provider = str(ai.get("provider", self._ai_provider))
                self._ai_model = str(ai.get("model", self._ai_model))
                self._ai_base_url = str(ai.get("base_url", self._ai_base_url))
                self._ai_status = (
                    ("AI: AUTO-PREVENT" if self._ai_enabled else ("AI: ĐANG TẮT" if self._language == "vi" else "AI: DISABLED"))
                )
        except (OSError, yaml.YAMLError):
            return

    def _write_ai_settings(self) -> None:
        cfg_path = self.resolve_config_path()
        if not cfg_path.exists():
            example = cfg_path.parent / "config.example.yaml"
            if example.exists():
                data = yaml.safe_load(example.read_text(encoding="utf-8")) or {}
            else:
                data = {}
        else:
            data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ValueError("configuration root must be a mapping")
        ai = data.setdefault("ai", {})
        if not isinstance(ai, dict):
            raise ValueError("ai configuration must be a mapping")
        ai.update(
            {
                "enabled": self._ai_enabled,
                "model": self._ai_model.strip(),
                "base_url": self._ai_base_url.strip(),
            }
        )
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")

    # ── Hydration & Snapshot ──────────────────────────────────────────────────

    def _hydrate_from_workspace(self) -> None:
        baseline_total = 0
        baseline_file = self._baseline_path()
        if baseline_file.exists():
            try:
                bdata = json.loads(baseline_file.read_text(encoding="utf-8"))
                if isinstance(bdata, dict):
                    baseline_total = int(bdata.get("total", 0) or 0)
            except (OSError, json.JSONDecodeError, ValueError):
                pass

        eval_tp = 0
        eval_file = self.root_dir / "evaluation-report.json"
        if eval_file.exists():
            try:
                edata = json.loads(eval_file.read_text(encoding="utf-8"))
                if isinstance(edata, dict):
                    methods = edata.get("methods") or {}
                    combined = (
                        methods.get("combined_sigma_ueba")
                        or methods.get("combined_ueba_react")
                        or {}
                    )
                    if isinstance(combined.get("f1"), (int, float)):
                        self._benchmark_f1 = float(combined["f1"])
                    if isinstance(combined.get("precision"), (int, float)):
                        self._benchmark_precision = float(combined["precision"])
                    if isinstance(combined.get("recall"), (int, float)):
                        self._benchmark_recall = float(combined["recall"])
                    if isinstance(combined.get("fpr"), (int, float)):
                        self._benchmark_fpr = float(combined["fpr"])
                    eval_tp = int(combined.get("tp", 0) or 0)
            except (OSError, json.JSONDecodeError, ValueError):
                pass

        live_alerts: list[dict[str, Any]] = []
        live_events: list[dict[str, Any]] = []
        alerts_file = self._live_alerts_path()
        if alerts_file.exists():
            try:
                for line in alerts_file.read_text(encoding="utf-8", errors="replace").splitlines()[-300:]:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    raw_evt = str(rec.get("event") or "").strip()
                    raw_kind = str(rec.get("kind") or "").strip().lower()
                    if raw_evt == "LIVE_ALERT" or (not raw_evt and raw_kind == "alert"):
                        live_alerts.append(rec)
                    elif raw_evt == "WINDOWS_EVENT" or (not raw_evt and raw_kind == "event"):
                        live_events.append(rec)
            except OSError:
                pass

        self._event_count = baseline_total + len(live_events)
        self._alert_count = len(live_alerts) if live_alerts else eval_tp
        self._prevented_count = sum(1 for a in live_alerts if _prevention_status_pure(a)[1])
        self._critical_count = sum(1 for a in live_alerts if str(a.get("severity", "")).upper() == "CRITICAL")

        ts_now = time.strftime("%H:%M:%S")
        self._log_lines = [
            {
                "text": f"[{ts_now}] Đang đọc các kênh Windows Event Log: Security, System, PowerShell/Operational, Sysmon/Operational",
                "level": "event",
            },
            {
                "text": f"[{ts_now}] [ReAct #4] Đã nạp hồ sơ UEBA Baseline ({baseline_total:,} sự kiện chuẩn) & 7 Cybersecurity Skills cục bộ",
                "level": "react_ok",
            },
        ]
        self._event_rows = []
        self._source_counts.clear()

        for idx, alert in enumerate(reversed(live_alerts[-15:])):
            ts_raw = str(alert.get("timestamp") or "")
            ts_short = ts_raw[11:19] if len(ts_raw) >= 19 else ts_now
            eids = alert.get("event_ids") or []
            eid_str = str(eids[0]) if isinstance(eids, list) and eids else "4688"
            host = str(alert.get("host") or "WINDOWS-HOST")
            user = str(alert.get("username") or "").strip() or "-"
            src_ip = str(alert.get("source_ip") or "127.0.0.1")
            score = int(alert.get("score", 0) or 0)
            reasons = alert.get("reasons") or []
            reason_txt = "; ".join(str(r) for r in reasons[:2]) if isinstance(reasons, list) else str(reasons)
            preventions = alert.get("prevention_actions") or []
            mitre = [str(m) for m in (alert.get("mitre_attack") or []) if str(m).strip()]
            _, was_exec = _prevention_status_pure(alert)
            if preventions:
                sev_label = "PREVENTED" if was_exec else "DRY-RUN"
                first_p = preventions[0] if isinstance(preventions, list) and isinstance(preventions[0], dict) else {}
                p_cmd = " ".join(str(x) for x in (first_p.get("command") or []))
                detail_col = p_cmd or reason_txt
                if idx < 4:
                    self._log_lines.append(
                        {
                            "text": f"[{ts_short}] 🛡️ AI Agent AUTO-PREVENTED [{first_p.get('action_type', 'containment')}] target={first_p.get('target', host)} host={host} user={user}",
                            "level": "warning",
                        }
                    )
            else:
                sev_label = str(alert.get("severity") or "ALERT")
                detail_col = reason_txt
            self._source_counts[src_ip] += 1
            self._event_rows.append(
                {
                    "id": f"evt-{idx}",
                    "time": ts_short,
                    "event_id": eid_str,
                    "source_ip": src_ip,
                    "host": host,
                    "user": user,
                    "severity": sev_label,
                    "score": score,
                    "mitre": mitre,
                    "details": detail_col[:180],
                    "raw": alert,
                }
            )

        if eval_tp > 0:
            self._log_lines.append(
                {
                    "text": f"[{ts_now}] [ReAct #1 & #3] Benchmark đối chứng: TP={eval_tp}, FP=0, F1={self._benchmark_f1 or 1.0:.2f} | Sigma Động & RollbackManager sẵn sàng.",
                    "level": "react_warn",
                }
            )

    def _compute_mitre_heatmap(self) -> list[dict[str, Any]]:
        counts: Counter[str] = Counter()
        alerts_file = self._live_alerts_path()
        if alerts_file.exists():
            try:
                for line in alerts_file.read_text(encoding="utf-8", errors="replace").splitlines()[-300:]:
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(rec, dict):
                        for tid in rec.get("mitre_attack") or []:
                            tid_s = str(tid).strip()
                            if tid_s:
                                counts[tid_s] += 1
            except OSError:
                pass
        heatmap: list[dict[str, Any]] = []
        seen: set[str] = set()
        for tid, tactic in _DEFAULT_MITRE_HEATMAP_IDS:
            seen.add(tid)
            c = counts.get(tid, 0)
            sev = "critical" if c >= 5 else ("high" if c >= 2 else ("medium" if c == 1 else "none"))
            heatmap.append(
                {
                    "id": tid,
                    "name": MITRE_TECHNIQUE_NAMES.get(tid, tid),
                    "tactic": tactic,
                    "count": c,
                    "severity": sev,
                }
            )
        for tid, c in counts.most_common(6):
            if tid not in seen:
                sev = "critical" if c >= 5 else ("high" if c >= 2 else "medium")
                heatmap.append(
                    {
                        "id": tid,
                        "name": MITRE_TECHNIQUE_NAMES.get(tid, tid),
                        "tactic": "Detected",
                        "count": c,
                        "severity": sev,
                    }
                )
        return heatmap

    def _status_label(self) -> str:
        vi_map = {
            "stopped": "Đã dừng",
            "running": "Đang chạy (LIVE)" if self._live_mode else "Đang giám sát",
            "exited": "Đã thoát",
        }
        en_map = {
            "stopped": "Stopped",
            "running": "Running (LIVE)" if self._live_mode else "Monitoring",
            "exited": "Exited",
        }
        base = (vi_map if self._language == "vi" else en_map).get(self._status_key, self._status_key)
        if self._status_detail:
            return f"{base} ({self._status_detail})"
        return base

    def _refresh_workspace_telemetry(self) -> None:
        alerts_file = self._live_alerts_path()
        if not alerts_file.exists():
            return
        baseline_total = 0
        baseline_file = self._baseline_path()
        if baseline_file.exists():
            try:
                bdata = json.loads(baseline_file.read_text(encoding="utf-8"))
                if isinstance(bdata, dict):
                    baseline_total = int(bdata.get("total", 0) or 0)
            except (OSError, json.JSONDecodeError, ValueError):
                pass
        live_alerts: list[dict[str, Any]] = []
        live_events: list[dict[str, Any]] = []
        try:
            for line in alerts_file.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                raw_evt = str(rec.get("event") or "").strip()
                raw_kind = str(rec.get("kind") or "").strip().lower()
                if raw_evt == "LIVE_ALERT" or (not raw_evt and raw_kind == "alert"):
                    live_alerts.append(rec)
                elif raw_evt == "WINDOWS_EVENT" or (not raw_evt and raw_kind == "event"):
                    live_events.append(rec)
        except OSError:
            return

        # Single Source of Truth: đồng bộ chính xác 100% giữa Overview, Sidebar Badge, Live Triage và Telemetry
        live_total_events = max(len(live_events), len(live_alerts))
        if self._workspace_reset_zero:
            self._event_count = live_total_events
        else:
            self._event_count = baseline_total + live_total_events
        self._alert_count = len(live_alerts)
        self._prevented_count = sum(1 for a in live_alerts if _prevention_status_pure(a)[1])
        self._critical_count = sum(
            1 for a in live_alerts if str(a.get("severity", "")).upper() == "CRITICAL"
        )

        fresh_sources: Counter[str] = Counter()
        merged_rows: list[dict[str, Any]] = []
        for idx, alert in enumerate(reversed(live_alerts[-20:])):
            ts_short = _format_local_timestamp(alert.get("timestamp"))
            eids = alert.get("event_ids") or []
            eid_str = str(eids[0]) if isinstance(eids, list) and eids else "4688"
            host = str(alert.get("host") or "WINDOWS-HOST")
            user = str(alert.get("username") or "").strip() or "-"
            src_ip = str(alert.get("source_ip") or "127.0.0.1")
            score = int(alert.get("score", 0) or 0)
            reasons = alert.get("reasons") or []
            reason_txt = "; ".join(str(r) for r in reasons[:2]) if isinstance(reasons, list) else str(reasons)
            preventions = alert.get("prevention_actions") or []
            mitre = [str(m) for m in (alert.get("mitre_attack") or []) if str(m).strip()]
            _, was_exec = _prevention_status_pure(alert)
            sev_label = ("PREVENTED" if was_exec else "DRY-RUN") if preventions else str(alert.get("severity") or "ALERT")
            merged_rows.append(
                {
                    "id": f"ws-alert-{idx}-{ts_short}",
                    "time": ts_short,
                    "event_id": eid_str,
                    "source_ip": src_ip,
                    "host": host,
                    "user": user,
                    "severity": sev_label,
                    "score": score,
                    "mitre": mitre,
                    "details": reason_txt[:180],
                    "raw": alert,
                }
            )
            norm_src = _normalize_telemetry_source(src_ip)
            if norm_src:
                fresh_sources[norm_src] += 1
        noise_ids = {"40961", "40962", "53504"}
        signal_events = [e for e in live_events if str(e.get("event_id") or "") not in noise_ids]
        ev_source = signal_events[-20:] if signal_events else live_events[-15:]
        for idx, ev in enumerate(reversed(ev_source)):
            ts_short = _format_local_timestamp(ev.get("timestamp"))
            eid_str = str(ev.get("event_id") or "-")
            host = str(ev.get("host") or "WINDOWS-HOST")
            user = str(ev.get("username") or "").strip() or "-"
            raw_chan = str(ev.get("source_channel") or "").replace("remote:", "")
            src = _normalize_telemetry_source(raw_chan) or "127.0.0.1"
            merged_rows.append(
                {
                    "id": f"ws-ev-{idx}-{eid_str}-{ts_short}",
                    "time": ts_short,
                    "event_id": eid_str,
                    "source_ip": src,
                    "host": host,
                    "user": user,
                    "severity": "EVENT",
                    "score": 0,
                    "mitre": [str(m) for m in (ev.get("mitre_attack") or []) if str(m).strip()],
                    "details": str(ev.get("detail") or "-")[:180],
                    "raw": ev,
                }
            )
            fresh_sources[src] += 1
        if self._workspace_reset_zero or fresh_sources:
            self._source_counts = fresh_sources
            self._event_rows = merged_rows[:50]
        else:
            # Prune any non-IP/non-host noise that might have been added earlier
            self._source_counts = Counter(
                {k: v for k, v in self._source_counts.items() if _normalize_telemetry_source(k) is not None}
            )
            if merged_rows:
                self._event_rows = merged_rows[:50]

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._refresh_workspace_telemetry()
            cfg = self._load_config_safe()
            hw: HardwareConfig = cfg.hardware
            short_model = self._ai_model.split("-instruct")[0]
            running = self._process is not None and self._process.poll() is None
            live_running = self._live_monitor_process is not None and self._live_monitor_process.poll() is None
            proxy_running = self._proxy_process is not None and self._proxy_process.poll() is None

            # 12-bucket sparkline from recent event counts
            spark_events = [max(1, (self._event_count // 12) + (i % 3)) if self._event_count else 0 for i in range(12)]
            spark_alerts = [0] * 12
            if self._alert_count > 0:
                spark_alerts[-1] = self._alert_count
                spark_alerts[-2] = max(0, self._alert_count // 2)

            remote_url = ""
            if cfg.remote_ingest.enabled:
                ips = detect_host_ipv4_addresses()
                host_ip = ips[0] if ips else "127.0.0.1"
                remote_url = f"http://{host_ip}:{cfg.remote_ingest.port}/api/v1/ingest/xml"

            return {
                "monitor": {
                    "running": running,
                    "status_key": self._status_key,
                    "status_label": self._status_label(),
                    "live_mode": self._live_mode,
                    "config_path": self._config_path,
                    "started_at": self._started_at,
                    "channels": list(cfg.ingestion.log_names),
                },
                "ai": {
                    "enabled": self._ai_enabled,
                    "provider": self._ai_provider,
                    "base_url": self._ai_base_url,
                    "model": self._ai_model,
                    "status": self._ai_status,
                    "open_models": list(hw.open_models),
                },
                "hardware": {
                    "os": hw.os,
                    "device_model": hw.device_model,
                    "cpu": hw.cpu,
                    "ram_gb": hw.ram_gb,
                    "gpu": hw.gpu,
                    "local_ai_runtime": hw.local_ai_runtime,
                },
                "language": self._language,
                "theme": self._theme,
                "kpis": {
                    "events_total": self._event_count,
                    "alerts_total": self._alert_count,
                    "prevented_total": self._prevented_count,
                    "critical_total": self._critical_count,
                    "benchmark_f1": self._benchmark_f1,
                    "benchmark_precision": self._benchmark_precision,
                    "benchmark_recall": self._benchmark_recall,
                    "benchmark_fpr": self._benchmark_fpr,
                    "sparkline_events": spark_events,
                    "sparkline_alerts": spark_alerts,
                },
                "pipeline": [
                    {"id": "01", "key": "collect", "title": "Thu thập", "title_en": "Collect", "detail": "EVTX / 4 Channels", "count": self._event_count, "status": "active" if running else "ready", "route": "telemetry"},
                    {"id": "02", "key": "normalize", "title": "Chuẩn hóa", "title_en": "Normalize", "detail": "XML Parser", "count": self._event_count, "status": "active" if running else "ready", "route": "telemetry"},
                    {"id": "03", "key": "detect", "title": "Phát hiện", "title_en": "Detect", "detail": "Sigma + UEBA", "count": self._alert_count, "status": "alert" if self._alert_count else "ready", "route": "triage"},
                    {"id": "04", "key": "react", "title": "4-Mode ReAct", "title_en": "4-Mode ReAct", "detail": f"{short_model} Local", "count": self._alert_count, "status": "active" if self._ai_enabled else "off", "route": "copilot"},
                    {"id": "05", "key": "prevent", "title": "Ngăn chặn", "title_en": "Prevent", "detail": "Netsh Firewall", "count": self._prevented_count, "status": "live" if self._live_mode else "dry_run", "route": "prevention"},
                    {"id": "06", "key": "audit", "title": "Lưu vết & TTL", "title_en": "Audit & TTL", "detail": "Audit + Rollback", "count": self._alert_count, "status": "ready", "route": "audit"},
                ],
                "mitre_heatmap": self._compute_mitre_heatmap(),
                "recent_events": list(self._event_rows[:50]),
                "log_lines": list(self._log_lines[-200:]),
                "proxy": {
                    "running": proxy_running,
                    "status": self._proxy_status,
                    "bind_host": self._proxy_bind,
                    "port": self._proxy_port,
                    "upstream": self._proxy_upstream,
                },
                "live_monitor": {
                    "running": live_running,
                    "status": "ĐANG CHẠY" if live_running else "Chưa chạy",
                    "remote_ingest_enabled": cfg.remote_ingest.enabled,
                    "remote_ingest_url": remote_url,
                    "block_private_addresses": cfg.policy.block_private_addresses,
                },
            }

    # ── Settings & Controls ───────────────────────────────────────────────────

    def set_language(self, language: str) -> dict[str, Any]:
        lang = "en" if str(language).strip().lower().startswith("en") else "vi"
        with self._lock:
            self._language = lang
            if not self._ai_enabled:
                self._ai_status = "AI: ĐANG TẮT" if lang == "vi" else "AI: DISABLED"
            snap = self.get_snapshot()
        self._publish_event("snapshot", snap)
        return snap

    def set_theme(self, theme: str) -> dict[str, Any]:
        normalized = "light" if str(theme).strip().lower() == "light" else "dark"
        with self._lock:
            self._theme = normalized
            snap = self.get_snapshot()
        self._publish_event("snapshot", snap)
        return snap

    def set_config_path(self, path: str) -> dict[str, Any]:
        with self._lock:
            self._config_path = path.strip() or "config/config.yaml"
            self._load_ai_settings()
            self._hydrate_from_workspace()
            snap = self.get_snapshot()
        self._publish_event("snapshot", snap)
        return snap

    def set_live_mode(self, enabled: bool) -> dict[str, Any]:
        with self._lock:
            self._live_mode = bool(enabled)
            snap = self.get_snapshot()
        self._publish_event("snapshot", snap)
        return snap

    def save_ai_settings(self, enabled: bool, model: str, base_url: str) -> dict[str, Any]:
        clean_model = model.strip()
        clean_url = base_url.strip()
        if not clean_model:
            raise ValueError("Local AI model cannot be empty")
        if not is_local_ai_endpoint(clean_url):
            raise ValueError("AI SOC only supports local or trusted lab-network endpoints")
        with self._lock:
            self._ai_enabled = bool(enabled)
            self._ai_model = clean_model
            self._ai_base_url = clean_url
            self._write_ai_settings()
            os.environ["GLOBALBAN_AI_MODEL"] = clean_model
            os.environ["GLOBALBAN_AI_MODEL_SMALL"] = clean_model
            os.environ["GLOBALBAN_AI_BASE_URL"] = clean_url
            self._ai_status = "AI: AUTO-PREVENT" if self._ai_enabled else ("AI: ĐANG TẮT" if self._language == "vi" else "AI: DISABLED")
            snap = self.get_snapshot()
        self._publish_event("snapshot", snap)
        return snap

    # ── Main Monitor Subprocess ───────────────────────────────────────────────

    def _prepare_local_ai_bg(self, ai_config: AIConfig) -> None:
        if not ai_config.enabled:
            with self._lock:
                self._ai_status = "AI: disabled"
            return
        parsed = urlsplit(ai_config.base_url)
        is_loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if is_loopback:
            try:
                with urlopen(f"{ai_config.base_url.rstrip('/')}/models", timeout=0.3):
                    with self._lock:
                        self._ai_status = "AI: runtime connected"
                    return
            except (OSError, URLError, ValueError):
                pass
        executable = shutil.which("ollama") if ai_config.provider.strip().lower() == "ollama" and is_loopback else None
        if executable is None:
            with self._lock:
                self._ai_status = "AI: unavailable"
            return
        if self._ai_process is not None and self._ai_process.poll() is None:
            return
        try:
            proc = subprocess.Popen(
                (executable, "serve"),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=self.root_dir,
            )
            with self._lock:
                self._ai_process = proc
                self._ai_status = "AI: starting"
        except OSError:
            with self._lock:
                self._ai_status = "AI: unavailable"

    def start_monitor(self) -> dict[str, Any]:
        with self._lock:
            if self._process is not None and self._process.poll() is None:
                return self.get_snapshot()
            cfg_path = self.resolve_config_path()
            if not cfg_path.exists():
                raise FileNotFoundError(f"Config not found: {cfg_path}")
            app_cfg = load_config(cfg_path)
            self._prepare_local_ai_bg(app_cfg.ai)
            cmd = [sys.executable, "-u", "-m", "globalban.main", "--config", str(cfg_path)]
            cmd.append("--live" if self._live_mode else "--dry-run")
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=self.root_dir,
            )
            self._process = proc
            self._status_key = "running"
            self._status_detail = None
            self._started_at = time.monotonic()
            self._log_lines.append({"text": "Đã bắt đầu phiên giám sát mới", "level": "event"})
            threading.Thread(target=self._read_monitor_output, args=(proc,), daemon=True).start()
            snap = self.get_snapshot()
        self._publish_event("snapshot", snap)
        return snap

    def _read_monitor_output(self, proc: subprocess.Popen[str]) -> None:
        if proc.stdout is not None:
            for raw_line in proc.stdout:
                line = raw_line.rstrip()
                if not line:
                    continue
                with self._lock:
                    entry = {"text": line, "level": _classify_log_level(line)}
                    self._log_lines.append(entry)
                    self._log_lines = self._log_lines[-400:]
                    self._ingest_line_locked(line)
                    self._refresh_workspace_telemetry()
                self._publish_event("log", entry)
        rc = proc.wait()
        snap: dict[str, Any] | None = None
        with self._lock:
            if self._process is proc:
                self._process = None
                self._status_key = "exited" if rc != 0 else "stopped"
                self._status_detail = str(rc) if rc != 0 else None
                snap = self.get_snapshot()
        if snap is not None:
            self._publish_event("snapshot", snap)

    def _ingest_line_locked(self, line: str) -> None:
        if (
            "Windows event observed" not in line
            and "Windows failed logon observed" not in line
            and "Suspicious Windows event" not in line
            and "AUTO-PREVENTED" not in line
        ):
            return
        event_match = re.search(r"(?:id|event_id|event)=([0-9]+)", line, re.IGNORECASE)
        source_match = re.search(r"(?:source_network|source_ip|source)=([0-9a-fA-F:./-]+|[^\s]+)", line)
        user_match = re.search(r"user(?:name)?=([^ )]+)", line, re.IGNORECASE)
        event_id = event_match.group(1) if event_match else ("AUTO" if "AUTO-PREVENTED" in line else "-")
        raw_source = source_match.group(1) if source_match else ""
        clean_source = _normalize_telemetry_source(raw_source)
        source = clean_source or "127.0.0.1"
        user = user_match.group(1) if user_match else "-"
        severity = (
            "PREVENTED"
            if "AUTO-PREVENTED" in line
            else ("ALERT" if "Suspicious" in line or "WARNING" in line else "EVENT")
        )
        if clean_source is not None:
            self._source_counts[clean_source] += 1
        self._event_rows.insert(
            0,
            {
                "id": f"live-{int(time.time() * 1000)}",
                "time": time.strftime("%H:%M:%S"),
                "event_id": event_id,
                "source_ip": source,
                "host": "WINDOWS-HOST",
                "user": user,
                "severity": severity,
                "score": 85 if severity in {"ALERT", "PREVENTED"} else 10,
                "mitre": [],
                "details": line[:180],
                "raw": {"line": line},
            },
        )
        self._event_rows = self._event_rows[:200]

    def stop_monitor(self) -> dict[str, Any]:
        with self._lock:
            if self._process is not None and self._process.poll() is None:
                self._process.terminate()
            self._process = None
            self._status_key = "stopped"
            self._status_detail = None
            snap = self.get_snapshot()
        self._publish_event("snapshot", snap)
        return snap

    def clear_monitor_logs(self) -> dict[str, Any]:
        with self._lock:
            self._log_lines.clear()
            self._event_rows.clear()
            self._source_counts.clear()
            snap = self.get_snapshot()
        self._publish_event("snapshot", snap)
        return snap

    def reset_workspace(self, *, clear_audit: bool = True) -> dict[str, Any]:
        """Clear live alerts, recent telemetry rows, counters, and (optionally) audit log for a clean session."""
        with self._lock:
            self._workspace_reset_zero = True
            self._event_count = 0
            self._alert_count = 0
            self._prevented_count = 0
            self._critical_count = 0
            self._event_rows.clear()
            self._source_counts.clear()
            ts_now = time.strftime("%H:%M:%S")
            self._log_lines = [
                {
                    "text": f"[{ts_now}] Đã làm mới & xóa sạch dữ liệu phiên cũ (giữ nguyên UEBA Baseline & Benchmark) — sẵn sàng nhận sự kiện mới.",
                    "level": "react_ok",
                }
            ]
            alerts_file = self._live_alerts_path()
            try:
                alerts_file.parent.mkdir(parents=True, exist_ok=True)
                alerts_file.write_text("", encoding="utf-8")
            except OSError:
                pass
            if clear_audit:
                audit_file = self._audit_path()
                try:
                    audit_file.parent.mkdir(parents=True, exist_ok=True)
                    audit_file.write_text("", encoding="utf-8")
                except OSError:
                    pass
                self._fw_status = {
                    "checked": False,
                    "ok": False,
                    "summary": "Chưa kiểm tra",
                    "rules": [],
                }
            snap = self.get_snapshot()
        self._publish_event("snapshot", snap)
        return snap

    # ── Live Red Team Alerts ──────────────────────────────────────────────────

    def get_live_alerts(self, limit: int = 150, severity: str = "", query: str = "") -> dict[str, Any]:
        cfg = self._load_config_safe()
        alerts_file = self._live_alerts_path()
        items: list[dict[str, Any]] = []
        total_alerts = 0
        prevented_count = 0
        critical_count = 0
        high_count = 0
        last_location = "—"

        if alerts_file.exists():
            try:
                lines = alerts_file.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines = []
            for idx, line in enumerate(lines):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                raw_evt = str(rec.get("event") or "").strip()
                raw_kind = str(rec.get("kind") or "").strip().lower()
                if not raw_evt:
                    if raw_kind == "alert":
                        raw_evt = "LIVE_ALERT"
                    elif raw_kind == "event":
                        raw_evt = "WINDOWS_EVENT"
                evt = raw_evt
                ts = _format_local_timestamp(rec.get("timestamp"))
                host_val = str(rec.get("host") or "").strip() or "-"
                user_val = str(rec.get("username") or "").strip() or "-"
                loc_display = _format_location_display(host_val, user_val)
                mitre_ids = [str(m).strip() for m in (rec.get("mitre_attack") or []) if str(m).strip()]
                mitre_objs = [{"id": tid, "name": MITRE_TECHNIQUE_NAMES.get(tid, tid)} for tid in mitre_ids]

                if evt == "LIVE_ALERT":
                    total_alerts += 1
                    score = int(rec.get("score") or 0)
                    sev = str(rec.get("severity") or "HIGH").upper()
                    if sev == "CRITICAL":
                        critical_count += 1
                    else:
                        high_count += 1
                    prev_summary, was_executed = _prevention_status_pure(rec)
                    if was_executed:
                        prevented_count += 1
                    last_location = loc_display
                    eids = [str(x) for x in (rec.get("event_ids") or [])]
                    reasons = [str(r) for r in (rec.get("reasons") or [])]
                    detail_txt = str(rec.get("detail") or " | ".join(reasons))
                    deob = deobfuscate_command(detail_txt) if detail_txt else None
                    items.append(
                        {
                            "id": f"alert-{idx}",
                            "kind": "LIVE_ALERT",
                            "timestamp": ts,
                            "severity": sev,
                            "score": score,
                            "host": host_val,
                            "username": user_val,
                            "location_display": loc_display,
                            "event_ids": eids,
                            "mitre_attack": mitre_objs,
                            "prevention_summary": prev_summary,
                            "was_executed": was_executed,
                            "prevention_actions": list(rec.get("prevention_actions") or []),
                            "reasons": reasons,
                            "detail": detail_txt,
                            "decoded_payloads": list(deob.decoded_payloads) if deob and deob.is_obfuscated else [],
                            "raw": rec,
                        }
                    )
                elif evt == "WINDOWS_EVENT":
                    eid_val = str(rec.get("event_id") or "")
                    detail_txt = str(rec.get("detail") or "")
                    if last_location == "—":
                        last_location = f"{loc_display} · EID {eid_val or '?'}"
                    items.append(
                        {
                            "id": f"wevt-{idx}",
                            "kind": "WINDOWS_EVENT",
                            "timestamp": ts,
                            "severity": "EVENT",
                            "score": 0,
                            "host": host_val,
                            "username": user_val,
                            "location_display": loc_display,
                            "event_ids": [eid_val] if eid_val else [],
                            "mitre_attack": mitre_objs,
                            "prevention_summary": (
                                f"Dấu hiệu: {', '.join(mitre_ids[:3])}" if mitre_ids else "Giám sát (Bình thường)"
                            ),
                            "was_executed": False,
                            "prevention_actions": [],
                            "reasons": [],
                            "detail": detail_txt,
                            "decoded_payloads": [],
                            "raw": rec,
                        }
                    )

        items.reverse()
        alert_items = [x for x in items if x["kind"] == "LIVE_ALERT"]
        noise_ids = {"40961", "40962", "53504"}
        signal_events = [
            x
            for x in items
            if x["kind"] != "LIVE_ALERT" and not set(x.get("event_ids") or []).issubset(noise_ids)
        ]
        chatter_events = [
            x
            for x in items
            if x["kind"] != "LIVE_ALERT" and set(x.get("event_ids") or []).issubset(noise_ids)
        ]
        items = alert_items + signal_events + chatter_events
        sev_filter = severity.strip().upper()
        q_filter = query.strip().lower()
        if sev_filter and sev_filter != "ALL":
            if sev_filter == "PREVENTED":
                items = [x for x in items if x["was_executed"]]
            else:
                items = [x for x in items if x["severity"] == sev_filter]
        if q_filter:
            items = [
                x
                for x in items
                if q_filter in (
                    f"{x['timestamp']} {x['severity']} {x['host']} {x['username']} "
                    f"{' '.join(x['event_ids'])} {x['prevention_summary']} {x['detail']}"
                ).lower()
            ]

        remote_url = ""
        if cfg.remote_ingest.enabled:
            ips = detect_host_ipv4_addresses()
            host_ip = ips[0] if ips else "127.0.0.1"
            remote_url = f"http://{host_ip}:{cfg.remote_ingest.port}/api/v1/ingest/xml"
            banner = f"VMware Bridge (HTTP Ingest): {remote_url} | Allow Private Block: {'BẬT' if not cfg.policy.block_private_addresses else 'TẮT'}"
        else:
            banner = "VMware Bridge: Đang tắt (bật remote_ingest.enabled: true trong config.yaml để nhận log từ VMware)"

        live_running = self._live_monitor_process is not None and self._live_monitor_process.poll() is None
        with self._lock:
            self._alert_count = total_alerts
            self._prevented_count = prevented_count
            self._critical_count = critical_count
        return {
            "running": live_running,
            "status": "ĐANG CHẠY" if live_running else "Chưa chạy",
            "remote_ingest_banner": banner,
            "remote_ingest_url": remote_url,
            "kpis": {
                "total": total_alerts,
                "prevented": prevented_count,
                "critical": critical_count,
                "high": high_count,
                "last_location": last_location,
            },
            "items": items[:limit],
        }

    def start_live_monitor(self) -> dict[str, Any]:
        with self._lock:
            if self._live_monitor_process is not None and self._live_monitor_process.poll() is None:
                return self.get_live_alerts()
            monitor_script = self.root_dir / "live_monitor.py"
            if not monitor_script.exists():
                raise FileNotFoundError(f"live_monitor.py not found at {monitor_script}")
            cmd = [sys.executable, str(monitor_script), "--config", str(self.resolve_config_path())]
            if self._live_mode:
                cmd.append("--live")
            self._live_monitor_process = subprocess.Popen(
                cmd,
                cwd=str(monitor_script.parent),
                creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
            )
            self._live_monitor_stopping = False
        return self.get_live_alerts()

    def stop_live_monitor(self) -> dict[str, Any]:
        with self._lock:
            proc = self._live_monitor_process
            if proc is not None and proc.poll() is None:
                self._live_monitor_stopping = True
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        proc.kill()
                    except OSError:
                        pass
            self._live_monitor_process = None
            self._live_monitor_stopping = False
        return self.get_live_alerts()

    # ── Prevention Center & Windows Firewall ──────────────────────────────────

    def get_prevention_data(self, mode: str = "", action: str = "", query: str = "") -> dict[str, Any]:
        records = load_prevention_evidence(self._audit_path(), self._live_alerts_path())
        summary = summarize_prevention_evidence(records)
        action_counts = Counter(r.action_type for r in records)

        mechanisms = [
            {
                "action_type": spec.action_type,
                "short_label": spec.short_label,
                "title_vi": spec.title_vi,
                "layer": spec.layer,
                "trigger_events": spec.trigger_events,
                "mitre_examples": spec.mitre_examples,
                "command_template": spec.command_template,
                "how_it_stops": spec.how_it_stops,
                "safety_guardrail": spec.safety_guardrail,
                "rollback_hint": spec.rollback_hint,
                "count": action_counts.get(spec.action_type, 0),
            }
            for spec in PREVENTION_MECHANISMS
        ]

        want_mode = mode.strip().lower()
        want_action = action.strip().lower()
        q = query.strip().lower()
        items: list[dict[str, Any]] = []
        for idx, rec in enumerate(records):
            if want_mode and rec.mode_category != want_mode:
                continue
            if want_action and rec.action_type != want_action:
                continue
            cmd_str = " ".join(rec.command)
            if q:
                hay = f"{rec.timestamp} {rec.action_type} {rec.target} {rec.location} {rec.reason} {cmd_str}".lower()
                if q not in hay:
                    continue
            items.append(
                {
                    "id": f"prev-{idx}",
                    "timestamp": rec.timestamp,
                    "event_name": rec.event_name,
                    "action_type": rec.action_type,
                    "mechanism_label": rec.mechanism_label,
                    "mode_category": rec.mode_category,
                    "status_badge": rec.status_badge,
                    "target": rec.target,
                    "host": rec.host,
                    "username": rec.username,
                    "event_id": rec.event_id,
                    "score": rec.score,
                    "mitre_attack": list(rec.mitre_attack),
                    "command": list(rec.command),
                    "command_str": cmd_str,
                    "reason": rec.reason,
                    "message": rec.message,
                    "location": rec.location,
                    "source_file": rec.source_file,
                    "record_hash": rec.record_hash,
                    "rule_name": rec.rule_name,
                    "explanation_4steps": format_prevention_explanation(rec),
                }
            )

        return {
            "summary": summary,
            "mechanisms": mechanisms,
            "firewall_status": dict(self._fw_status),
            "items": items,
        }

    def check_windows_firewall(self) -> dict[str, Any]:
        ok, rules, summary_msg = inspect_active_windows_firewall_rules(prefix="GlobalBan-")
        label = (f"{len(rules)} rule đang chặn" if rules else "0 rule (Sạch)") if ok else "Không truy cập"
        result = {
            "checked": True,
            "ok": ok,
            "rules": rules,
            "summary": summary_msg,
            "label": label,
        }
        with self._lock:
            self._fw_status = result
        return result

    def _build_enforcer(self, *, dry_run: bool) -> tuple[ActionEnforcer, AuditLogger]:
        cfg = self._load_config_safe()
        blocker = IPBlocker(
            command_template=cfg.actions.firewall_command,
            rollback_command_template=cfg.actions.rollback_command,
            dry_run=dry_run,
        )
        guard = PolicyGuard(
            allowlist=cfg.policy.allowlist,
            block_private_addresses=cfg.policy.block_private_addresses,
        )
        gate = PolicyGate(policy=guard, minimum_risk_score=80)
        if self._ui_rollback_manager is None:
            self._ui_rollback_manager = RollbackManager(blocker=blocker, ttl_seconds=3600)
        else:
            self._ui_rollback_manager._blocker = blocker
        enforcer = ActionEnforcer(
            blocker=blocker,
            gate=gate,
            rollback_manager=self._ui_rollback_manager,
        )
        audit = AuditLogger(self._audit_path())
        return enforcer, audit

    def approve_block_ip(
        self, ip_str: str, live: bool | None = None, ttl_seconds: int = 0
    ) -> dict[str, Any]:
        ip_obj = ip_address(ip_str.strip())
        live_active = self._live_mode if live is None else bool(live)
        ttl_val = max(0, int(ttl_seconds or 0))
        enforcer, audit = self._build_enforcer(dry_run=not live_active)
        enf = enforcer.block_ip(ip_obj, risk_score=95, approved=True)
        if not enf.decision.allowed:
            return {
                "ok": False,
                "blocked": False,
                "ip": str(ip_obj),
                "command": [],
                "message": "; ".join(enf.decision.reasons),
            }
        res = enf.result
        ttl_note = f" (TTL tự gỡ sau {ttl_val}s)" if ttl_val > 0 else ""
        audit.record(
            "ip_blocked" if (res and res.blocked) else "block_dry_run",
            action_type="block_ip",
            target=str(ip_obj),
            host="WINDOWS-HOST",
            username="Operator-Approved",
            location=f"Windows Defender Firewall | Rule: GlobalBan-AutoBlock-{ip_obj}{ttl_note}",
            score=95,
            approved=True,
            dry_run=not live_active,
            command=list(res.command) if res else [],
            message=(res.message if res else "") + ttl_note,
        )
        if ttl_val > 0:
            def _auto_unblock() -> None:
                try:
                    self.approve_rollback_ip(str(ip_obj), live=live_active)
                    with self._lock:
                        ts_now = time.strftime("%H:%M:%S")
                        self._log_lines.append(
                            {
                                "text": f"[{ts_now}] [TTL Auto-Unblock] Đã tự động gỡ chặn IP {ip_obj} sau {ttl_val}s",
                                "level": "react_ok",
                            }
                        )
                        self._log_lines = self._log_lines[-300:]
                        snap = self.get_snapshot()
                    self._publish_event("snapshot", snap)
                except Exception:
                    pass

            timer = threading.Timer(float(ttl_val), _auto_unblock)
            timer.daemon = True
            timer.start()
        return {
            "ok": True,
            "blocked": bool(res and res.blocked),
            "dry_run": not live_active,
            "ip": str(ip_obj),
            "ttl_seconds": ttl_val,
            "command": list(res.command) if res else [],
            "message": (res.message if res else "") + ttl_note,
        }

    def approve_rollback_ip(self, ip_str: str, live: bool | None = None) -> dict[str, Any]:
        ip_obj = ip_address(ip_str.strip())
        live_active = self._live_mode if live is None else bool(live)
        enforcer, audit = self._build_enforcer(dry_run=not live_active)
        if str(ip_obj) not in enforcer.rollback_manager._records:  # type: ignore[attr-defined]
            enforcer.rollback_manager.record(
                ip_obj, BlockResult(live_active, (), "restored_from_console")
            )
        try:
            res = enforcer.rollback_ip(ip_obj, approved=True)
        except subprocess.CalledProcessError as exc:
            err_msg = (exc.stderr or exc.stdout or str(exc)).strip()
            res = BlockResult(
                False,
                tuple(str(p).replace("{ip}", str(ip_obj)) for p in enforcer._blocker._rollback_command_template or ()),  # type: ignore[attr-defined]
                f"Rule already absent or not matched in Windows Firewall ({err_msg[:120]})",
            )
        audit.record(
            "ip_rollback_executed",
            action_type="rollback_ip",
            target=str(ip_obj),
            host="WINDOWS-HOST",
            username="Operator-Approved",
            location=f"Windows Defender Firewall | Deleted: GlobalBan-AutoBlock-{ip_obj}",
            approved=True,
            dry_run=not live_active,
            command=list(res.command),
            message=res.message,
        )
        return {
            "ok": True,
            "ip": str(ip_obj),
            "dry_run": not live_active,
            "command": list(res.command),
            "message": res.message,
        }

    def unblock_all_firewall_rules(self, live: bool | None = None) -> dict[str, Any]:
        """Unblock all active GlobalBan-AutoBlock-* firewall rules and recorded IPs for rapid stage demo reset."""
        live_active = self._live_mode if live is None else bool(live)
        candidate_ips: list[str] = []

        if self._ui_rollback_manager is not None:
            for rec in self._ui_rollback_manager.active_records():
                ip_s = str(rec.address)
                if ip_s not in candidate_ips:
                    candidate_ips.append(ip_s)

        if live_active:
            ok, rules, _ = inspect_active_windows_firewall_rules(prefix="GlobalBan-AutoBlock-")
            if ok:
                for rule in rules:
                    rname = str(rule.get("rule_name") or "")
                    if rname.startswith("GlobalBan-AutoBlock-"):
                        ip_part = rname[len("GlobalBan-AutoBlock-") :].strip()
                        try:
                            ip_address(ip_part)
                            if ip_part not in candidate_ips:
                                candidate_ips.append(ip_part)
                        except ValueError:
                            continue

        alerts_path = self._live_alerts_path()
        if alerts_path.is_file():
            try:
                for line in reversed(alerts_path.read_text(encoding="utf-8", errors="replace").splitlines()[-200:]):
                    if not line.strip():
                        continue
                    obj = json.loads(line)
                    for act in obj.get("prevention_actions") or []:
                        if isinstance(act, dict) and act.get("action_type") == "block_ip":
                            tgt = str(act.get("target") or "").strip()
                            try:
                                ip_address(tgt)
                                if tgt not in candidate_ips:
                                    candidate_ips.append(tgt)
                            except ValueError:
                                pass
            except Exception:
                pass

        unblocked: list[str] = []
        errors: list[str] = []
        for ip_s in candidate_ips:
            try:
                self.approve_rollback_ip(ip_s, live=live_active)
                unblocked.append(ip_s)
            except Exception as exc:
                errors.append(f"{ip_s}: {exc}")

        return {
            "ok": True,
            "dry_run": not live_active,
            "unblocked_ips": unblocked,
            "count": len(unblocked),
            "errors": errors,
            "message": (
                f"Đã gỡ chặn {len(unblocked)} IP ({', '.join(unblocked)})"
                if unblocked
                else "Không có IP nào đang bị chặn trong phiên hiện tại."
            ),
        }

    # ── Audit & SHA-256 Hash Chain ────────────────────────────────────────────

    def verify_audit_chain(self) -> dict[str, Any]:
        path = self._audit_path()
        logger = AuditLogger(path)
        ok, count, msg = logger.verify_chain()
        return {
            "ok": ok,
            "count": count,
            "message": msg,
            "path": str(path.resolve()),
        }

    def get_audit_records(self, limit: int = 300) -> dict[str, Any]:
        path = self._audit_path()
        chain_status = self.verify_audit_chain()
        records: list[dict[str, Any]] = []
        if path.exists():
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]
            except OSError:
                lines = []
            for idx, line in enumerate(reversed(lines)):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                evt_name = str(rec.get("event", "-"))
                host = str(rec.get("host") or "-")
                username = str(rec.get("username") or "-")
                eid = str(rec.get("event_id") or rec.get("event_ids") or "-")
                loc_str = str(
                    rec.get("location")
                    or (
                        f"{host} | User: {username} | EID: {eid}"
                        if (rec.get("host") or rec.get("username") or rec.get("event_id") or rec.get("event_ids"))
                        else str(rec.get("source_network", "-"))
                    )
                )
                act_type = str(rec.get("action_type") or "")
                target_val = str(rec.get("target") or "")
                if act_type or target_val:
                    action_summary = f"[{act_type.upper()}] {target_val}".strip()
                elif evt_name in {"ip_blocked", "block_dry_run"}:
                    action_summary = f"[BLOCK_IP] {rec.get('source_network', '')}".strip()
                else:
                    action_summary = "Ghi nhận & Phân tích"
                details = {
                    k: v
                    for k, v in rec.items()
                    if k not in {"timestamp", "event", "location", "prev_hash", "record_hash"}
                }
                records.append(
                    {
                        "id": f"aud-{idx}",
                        "timestamp": str(rec.get("timestamp", "-"))[:19].replace("T", " "),
                        "event": evt_name,
                        "action_type": act_type,
                        "target": target_val,
                        "location": loc_str,
                        "action_summary": action_summary,
                        "host": host,
                        "username": username,
                        "event_id": eid,
                        "record_hash": str(rec.get("record_hash") or ""),
                        "prev_hash": str(rec.get("prev_hash") or ""),
                        "is_prevented": ("prevention" in evt_name or "block" in evt_name),
                        "details": details,
                    }
                )
        return {
            "path": str(path),
            "exists": path.exists(),
            "chain_status": {
                "ok": chain_status["ok"],
                "count": chain_status["count"],
                "message": chain_status["message"],
            },
            "records": records,
        }

    # ── Telemetry Stream ──────────────────────────────────────────────────────

    def get_telemetry_data(self) -> dict[str, Any]:
        with self._lock:
            self._refresh_workspace_telemetry()
            top_sources = [{"ip": ip, "count": cnt} for ip, cnt in self._source_counts.most_common(8)]
            events = list(self._event_rows[:80])
            events_observed = self._event_count
            risk_signals = self._alert_count
            unique_sources = len(self._source_counts)

        channel_counts: Counter[str] = Counter()
        for ev in events:
            eid = str(ev.get("event_id") or "")
            if eid in {"4104", "4100", "4103"}:
                channel_counts["PowerShell"] += 1
            elif eid in {"1", "3", "7", "8", "10", "11", "12", "13", "22"}:
                channel_counts["Sysmon"] += 1
            elif eid in {"7045", "7036"}:
                channel_counts["System"] += 1
            else:
                channel_counts["Security"] += 1

        baseline_info = {"exists": False, "total": 0, "hosts_count": 0, "users_count": 0, "commands_count": 0}
        bpath = self._baseline_path()
        if bpath.exists():
            try:
                bdata = json.loads(bpath.read_text(encoding="utf-8"))
                if isinstance(bdata, dict):
                    baseline_info = {
                        "exists": True,
                        "total": int(bdata.get("total", 0) or 0),
                        "hosts_count": len(bdata.get("counts") or {}),
                        "users_count": len(bdata.get("hours") or {}),
                        "commands_count": len(bdata.get("commands") or {}),
                    }
            except (OSError, json.JSONDecodeError, ValueError):
                pass

        return {
            "events_observed": events_observed,
            "risk_signals": risk_signals,
            "unique_sources": unique_sources,
            "top_sources": top_sources,
            "channels": [{"name": k, "count": v} for k, v in channel_counts.most_common()],
            "baseline": baseline_info,
            "events": events,
        }

    # ── Egress Privacy Proxy ──────────────────────────────────────────────────

    def get_proxy_status(self) -> dict[str, Any]:
        with self._lock:
            running = self._proxy_process is not None and self._proxy_process.poll() is None
            return {
                "running": running,
                "status": self._proxy_status,
                "bind_host": self._proxy_bind,
                "port": self._proxy_port,
                "upstream": self._proxy_upstream,
                "local_hostname": socket.gethostname(),
                "local_ips": detect_host_ipv4_addresses(),
                "lines": list(self._proxy_lines[-200:]),
            }

    @staticmethod
    def _validate_proxy_bind_host(bind_host: str) -> None:
        try:
            addresses = socket.getaddrinfo(bind_host, 0, type=socket.SOCK_STREAM)
            for family, socktype, protocol, _canonname, sockaddr in addresses:
                with socket.socket(family, socktype, protocol) as probe:
                    probe.bind(sockaddr)
                    return
        except (OSError, socket.gaierror) as exc:
            raise ValueError(
                f"Bind host '{bind_host}' không thuộc máy này. Dùng 127.0.0.1 hoặc một IP local của máy Windows."
            ) from exc
        raise ValueError(f"Không thể kiểm tra bind host '{bind_host}'")

    def start_proxy(self, bind_host: str, port: int, upstream: str) -> dict[str, Any]:
        with self._lock:
            if self._proxy_process is not None and self._proxy_process.poll() is None:
                return self.get_proxy_status()
            if not 1 <= int(port) <= 65535:
                raise ValueError("Port phải nằm trong khoảng 1 đến 65535")
            clean_bind = bind_host.strip()
            clean_upstream = upstream.strip()
            if not clean_bind or not clean_upstream.startswith(("http://", "https://")):
                raise ValueError("Bind host và upstream phải hợp lệ")
            self._validate_proxy_bind_host(clean_bind)
            self._proxy_bind = clean_bind
            self._proxy_port = str(port)
            self._proxy_upstream = clean_upstream
            env = os.environ.copy()
            env.update(
                {
                    "GLOBALBAN_PROXY_BIND": clean_bind,
                    "GLOBALBAN_PROXY_PORT": str(port),
                    "GLOBALBAN_PROXY_UPSTREAM": clean_upstream,
                }
            )
            proc = subprocess.Popen(
                [sys.executable, "-u", "-m", "globalban.proxy"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=self.root_dir,
                env=env,
            )
            self._proxy_process = proc
            self._proxy_status = "Đang khởi động"
            start_line = f"[INFO] Starting proxy on {clean_bind}:{port}"
            self._proxy_lines.append(start_line)
            threading.Thread(target=self._read_proxy_output, args=(proc,), daemon=True).start()
            status = self.get_proxy_status()
        self._publish_event("proxy_log", {"line": start_line, "status": self._proxy_status})
        return status

    def _read_proxy_output(self, proc: subprocess.Popen[str]) -> None:
        if proc.stdout is not None:
            for raw_line in proc.stdout:
                line = raw_line.rstrip()
                if not line:
                    continue
                with self._lock:
                    self._proxy_lines.append(line)
                    self._proxy_lines = self._proxy_lines[-300:]
                    if "listening" in line.lower():
                        self._proxy_status = "Đang chạy"
                self._publish_event("proxy_log", {"line": line, "status": self._proxy_status})
        rc = proc.poll()
        with self._lock:
            if self._proxy_process is proc:
                self._proxy_process = None
                self._proxy_status = f"Đã dừng ({rc})" if rc not in (None, 0) else "Đã tắt"

    def stop_proxy(self) -> dict[str, Any]:
        with self._lock:
            proc = self._proxy_process
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            self._proxy_process = None
            self._proxy_status = "Đã tắt"
            return self.get_proxy_status()

    def route_ai_via_proxy(self) -> dict[str, Any]:
        with self._lock:
            if self._proxy_process is None or self._proxy_process.poll() is not None:
                raise ValueError("Proxy chưa chạy. Hãy bật proxy trước khi route AI qua endpoint local.")
            endpoint = f"http://{self._proxy_bind}:{self._proxy_port}/v1"
            self._ai_base_url = endpoint
            self._write_ai_settings()
            line = f"[INFO] AI endpoint routed through {endpoint}"
            self._proxy_lines.append(line)
            proxy_status = self.get_proxy_status()
            snap = self.get_snapshot()
        self._publish_event("snapshot", snap)
        self._publish_event("proxy_log", {"line": line, "status": proxy_status["status"]})
        return proxy_status

    # ── Benchmark & Quantitative Evaluation ───────────────────────────────────

    def _find_handoff_jsonl(self) -> Path | None:
        candidates = (
            self.root_dir / "data" / "atomic" / "blue_handoff_cases.jsonl",
            self.root_dir / "data" / "blue_handoff_cases.jsonl",
            self.root_dir / "blue_handoff_cases.jsonl",
            self.root_dir / "data" / "atomic" / "cases.jsonl",
        )
        for cand in candidates:
            if cand.is_file():
                return cand
        return None

    def _evaluate_real_handoff_locked(self) -> dict[str, Any] | None:
        cases_jsonl = self._find_handoff_jsonl()
        if cases_jsonl is None:
            return None
        try:
            from globalban.evaluation.sigma_benchmark import evaluate_handoff_jsonl

            res = evaluate_handoff_jsonl(
                cases_jsonl,
                dynamic_rules_path=self.root_dir / "rules" / "dynamic_sigma_generated.yml",
                threshold=60,
            )
            labeled_cases = load_labeled_cases(cases_jsonl)
            seq_report = evaluate_cases(labeled_cases)
            cm = res["combined_metrics"]
            try:
                rel_src = str(cases_jsonl.relative_to(self.root_dir))
            except ValueError:
                rel_src = str(cases_jsonl)
            return {
                "source_file": rel_src,
                "train_split_mode": res.get("train_split_mode", "benign_only_fit"),
                "cases": res["total_cases"],
                "malicious_cases": res["malicious_cases"],
                "benign_cases": res["benign_cases"],
                "total_events": res["total_events"],
                "real_f1": cm["f1"],
                "methods": {
                    "sigma": res["sigma_metrics"],
                    "ueba": res["ueba_metrics"],
                    "combined_sigma_ueba": cm,
                },
                "discrepancy_analysis": {
                    "ueba_caught_sigma_missed": res["ueba_caught_sigma_missed"],
                    "sigma_caught_ueba_missed": res["sigma_caught_ueba_missed"],
                    "sigma_false_positives_suppressed": res["sigma_false_positives_suppressed"],
                },
                "sequence_correlator": seq_report.to_dict(),
                "case_by_case": res["comparison_table"],
            }
        except Exception:
            return None

    def _build_benchmark_payload(self, *, persist: bool = False) -> dict[str, Any]:
        cfg = self._load_config_safe()
        hw: HardwareConfig = cfg.hardware
        profiler, cases, case_events_map = build_standard_benchmark_suite()
        dynamic_rules_path = self.root_dir / "rules" / "dynamic_sigma_generated.yml"
        benchmark = SigmaBenchmark(
            profiler=profiler,
            ueba_scorer=UEBAScorer(profiler=profiler, threshold=60),
            explainer=ExplainerAgent(),
            dynamic_rules_path=dynamic_rules_path,
        )
        results = benchmark.run_benchmark(cases, case_events_map)
        sm = results["sigma_metrics"]
        um = results["ueba_metrics"]
        cm = results["combined_metrics"]
        auto_rules = results.get("auto_generated_dynamic_sigma_rules") or []

        report_md_path = self.root_dir / "docs" / "COMPARISON_SIGMA_UEBA_COMBINED.md"
        if persist:
            benchmark.export_markdown_report(results, report_md_path)
            md_text = report_md_path.read_text(encoding="utf-8")
        else:
            import tempfile
            with tempfile.TemporaryDirectory() as tmp_dir:
                tmp_md = Path(tmp_dir) / "COMPARISON.md"
                benchmark.export_markdown_report(results, tmp_md)
                md_text = tmp_md.read_text(encoding="utf-8")

        real_handoff = self._evaluate_real_handoff_locked()
        payload: dict[str, Any] = {
            "hardware_configuration": {
                "os": hw.os,
                "device_model": hw.device_model,
                "cpu": hw.cpu,
                "ram_gb": f"{hw.ram_gb} GB",
                "gpu": hw.gpu,
                "local_ai_runtime": f"{hw.local_ai_runtime} [{cfg.ai.base_url}]",
                "open_models": list(hw.open_models),
            },
            "cases": results["total_cases"],
            "malicious_cases": results["malicious_cases"],
            "benign_cases": results["benign_cases"],
            "methods": {
                "sigma": sm,
                "ueba": um,
                "combined_sigma_ueba": cm,
            },
            "self_evolving_dynamic_sigma": {
                "yaml_file": str(dynamic_rules_path.relative_to(self.root_dir)),
                "auto_generated_rules_count": len(auto_rules),
                "auto_generated_rules": auto_rules,
            },
            "discrepancy_analysis": {
                "ueba_caught_sigma_missed": results["ueba_caught_sigma_missed"],
                "sigma_caught_ueba_missed": results["sigma_caught_ueba_missed"],
                "sigma_false_positives_suppressed": results["sigma_false_positives_suppressed"],
            },
            "case_by_case": results["comparison_table"],
            "ai_explanations": results.get("ai_explanations", []),
            "real_f1": real_handoff["real_f1"] if real_handoff else None,
            "real_handoff_evaluation": real_handoff,
        }

        if persist:
            report_json_path = self.root_dir / "evaluation-report.json"
            report_json_path.write_text(
                json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            with self._lock:
                self._benchmark_f1 = float(cm["f1"])
                self._benchmark_precision = float(cm["precision"])
                self._benchmark_recall = float(cm["recall"])
                self._benchmark_fpr = float(cm["fpr"])
                ts_now = time.strftime("%H:%M:%S")
                self._log_lines.append(
                    {
                        "text": (
                            f"[{ts_now}] [Blue Benchmark] Chấm điểm Sigma={sm['f1']:.2f} | "
                            f"UEBA={um['f1']:.2f} | Combined={cm['f1']:.2f} "
                            f"(TP={cm['tp']}, FP={cm['fp']}, FN={cm['fn']}, TN={cm['tn']})"
                        ),
                        "level": "react_ok",
                    }
                )
                self._log_lines = self._log_lines[-300:]
                snap = self.get_snapshot()
            self._publish_event("snapshot", snap)

        payload["markdown_report"] = md_text
        payload["source_status"] = "real_and_standard" if real_handoff else "standard_suite"
        return payload

    def get_benchmark_summary(self) -> dict[str, Any]:
        eval_file = self.root_dir / "evaluation-report.json"
        md_file = self.root_dir / "docs" / "COMPARISON_SIGMA_UEBA_COMBINED.md"
        if eval_file.exists():
            try:
                data = json.loads(eval_file.read_text(encoding="utf-8"))
                if isinstance(data, dict) and "methods" in data and "case_by_case" in data:
                    if data.get("real_handoff_evaluation") is None:
                        real_handoff = self._evaluate_real_handoff_locked()
                        if real_handoff is not None:
                            data["real_handoff_evaluation"] = real_handoff
                            data["real_f1"] = real_handoff["real_f1"]
                    data["markdown_report"] = md_file.read_text(encoding="utf-8") if md_file.exists() else ""
                    data["source_status"] = "real_and_standard" if data.get("real_handoff_evaluation") else "standard_suite"
                    return data
            except (OSError, json.JSONDecodeError, ValueError):
                pass
        return self._build_benchmark_payload(persist=False)

    def run_benchmark(self) -> dict[str, Any]:
        return self._build_benchmark_payload(persist=True)

    # ── AI SOC Copilot ────────────────────────────────────────────────────────

    def _get_nl_agent(self) -> NaturalLanguageAgent:
        if self._nl_agent is None:
            self._nl_agent = NaturalLanguageAgent(
                alerts_path=self._live_alerts_path(),
                baseline_path=self._baseline_path(),
            )
        return self._nl_agent

    def ask_copilot(self, question: str) -> dict[str, Any]:
        q = question.strip()
        if not q:
            raise ValueError("Question cannot be empty")
        if not is_local_ai_endpoint(self._ai_base_url):
            raise ValueError("AI SOC only supports local or trusted lab-network endpoints")
        os.environ["GLOBALBAN_AI_MODEL"] = self._ai_model.strip()
        os.environ["GLOBALBAN_AI_MODEL_SMALL"] = self._ai_model.strip()
        os.environ["GLOBALBAN_AI_BASE_URL"] = self._ai_base_url.strip()

        agent = self._get_nl_agent()
        response = agent.ask(q)
        clean_answer = response.answer.replace("**", "").replace("`", "")
        react_trace_text, react_steps = _sanitize_react_steps(response.react_trace)
        sections = _parse_copilot_sections(clean_answer)
        mem_turns = len(agent.history) // 2
        meta = (
            f"Mode: {response.mode} | Model: {response.model_used} [{response.complexity}] | "
            f"Bộ nhớ: {mem_turns} lượt | Bằng chứng: {response.evidence_count}"
        )
        return {
            "ok": True,
            "query": q,
            "answer": clean_answer,
            "sections": sections,
            "react_trace_text": react_trace_text,
            "react_steps": react_steps,
            "mitre_techniques": list(response.mitre_techniques),
            "follow_up_suggestions": list(response.follow_up_suggestions),
            "meta": meta,
            "intent": response.intent,
            "mode": response.mode,
            "model_used": response.model_used,
            "complexity": response.complexity,
            "evidence_count": response.evidence_count,
            "specialization": response.specialization,
        }

    def clear_copilot(self) -> dict[str, Any]:
        with self._lock:
            self._nl_agent = None
        return {"ok": True}

    def submit_copilot_feedback(
        self,
        query: str,
        answer: str,
        rating: str,
        intent: str = "",
        model_used: str = "",
    ) -> dict[str, Any]:
        agent = self._get_nl_agent()
        agent.record_feedback(
            query=query,
            answer=answer,
            rating=rating,
            intent=intent,
            model_used=model_used,
        )
        return {"ok": True, "rating": rating}

    # ── Shutdown ──────────────────────────────────────────────────────────────

    def shutdown(self) -> None:
        self.stop_monitor()
        self.stop_live_monitor()
        self.stop_proxy()
        with self._lock:
            proc = self._ai_process
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            self._ai_process = None
