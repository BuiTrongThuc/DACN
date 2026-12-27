# -*- coding: utf-8 -*-
"""
attack_simulator.service
========================
Shared headless, thread-safe service layer (RLock) powering:
  - Enterprise Red Team Web Console (FastAPI + Edge WebView2)
  - Legacy Tkinter Studio (--legacy-tk)
  - Legacy PySide6 Studio (--legacy-qt)

Wraps existing logic in attack_simulator/core/*, attack_simulator/generator/*,
redteam-harness/run_campaign.py, redteam-harness/red_forwarder.py,
bridge_evaluate.py, validate_handoff.py, and scripts/*.ps1 without replacing them.
"""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import ipaddress
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time
import traceback
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from attack_simulator.core.evaluator import (
    DetailedEvaluationReport,
    format_report_text,
    resolve_default_globalban_root,
    run_unified_evaluation,
)
from attack_simulator.core.models import SCENARIO_CATALOG, SimulatedRecord
from attack_simulator.core.xml_utils import parse_xml_event_string
from attack_simulator.generator import WindowsAttackLogGenerator, export_dataset_files
from config import (
    DEFAULT_BENIGN_COUNT,
    DEFAULT_CAMPAIGNS_PER_SCENARIO,
    DEFAULT_FP_NOISE_COUNT,
    DEFAULT_OUTPUT_DIR,
    DEFAULT_SEED,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
HARNESS_DIR = PROJECT_ROOT / "redteam-harness"
SRC_DIR = PROJECT_ROOT / "src"
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
TOOLS_DIR = PROJECT_ROOT / "tools"

# Ensure src/ is importable for SigmaBenchmark / EntityProfiler / EVTX tools
if SRC_DIR.is_dir() and str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

DEFAULT_BLUE_IP = "192.168.17.1"
DEFAULT_INGEST_PORT = 8765
DEFAULT_HTTPS_PORT = 8500
DEFAULT_INGEST_TOKEN = os.getenv("GLOBALBAN_INGEST_TOKEN", "globalban-lab-2026")
_CONSOLE_ALLOWED_NET = ipaddress.ip_network("192.168.0.0/16")


def is_allowed_console_target_ip(value: str) -> bool:
    """Validate Blue Team lab IP for Console & Forwarder (192.168.0.0/16 or 127.0.0.1)."""
    try:
        target = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return False
    return target == ipaddress.ip_address("127.0.0.1") or target in _CONSOLE_ALLOWED_NET


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _local_hms() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest().upper()


@dataclass(frozen=True, slots=True)
class TechniqueSpec:
    step_id: str
    case_id: str
    tactic: str
    tactic_label: str
    technique_id: str
    name: str
    description: str
    expected_events: tuple[int, ...]
    command_preview: str
    fn_name: str
    requires_target_ip: bool = False
    is_malicious: bool = True

    def to_dict(self, status: str = "waiting", last_output: str = "", last_run_utc: str | None = None) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "case_id": self.case_id,
            "tactic": self.tactic,
            "tactic_label": self.tactic_label,
            "technique_id": self.technique_id,
            "name": self.name,
            "description": self.description,
            "expected_events": list(self.expected_events),
            "command_preview": self.command_preview,
            "fn_name": self.fn_name,
            "requires_target_ip": self.requires_target_ip,
            "is_malicious": self.is_malicious,
            "status": status,
            "last_output": last_output,
            "last_run_utc": last_run_utc,
        }


TECHNIQUE_CATALOG: tuple[TechniqueSpec, ...] = (
    TechniqueSpec(
        step_id="baseline",
        case_id="baseline-01",
        tactic="initial-access",
        tactic_label="Baseline / Initial",
        technique_id="BASELINE",
        name="Normal User Workstation Routine",
        description="Tác vụ người dùng văn phòng hợp lệ (whoami, Get-Date, mở và đóng notepad.exe) để làm mốc kiểm chứng False Positive.",
        expected_events=(4688,),
        command_preview="whoami; Get-Date; Start-Process notepad.exe (clean exit)",
        fn_name="case_baseline_normal",
        is_malicious=False,
    ),
    TechniqueSpec(
        step_id="T1082",
        case_id="atomic-T1082",
        tactic="discovery",
        tactic_label="Discovery",
        technique_id="T1082",
        name="System Information Discovery",
        description="Chạy dồn dập hostname, ver và systeminfo trong < 2 giây để trinh sát cấu hình hệ điều hành.",
        expected_events=(4688,),
        command_preview='cmd.exe /c "hostname & ver & systeminfo"',
        fn_name="case_t1082_system_info_discovery",
    ),
    TechniqueSpec(
        step_id="T1033",
        case_id="atomic-T1033",
        tactic="discovery",
        tactic_label="Discovery",
        technique_id="T1033",
        name="System Owner/User Discovery",
        description="Thực thi whoami /all, net user và kiểm tra nhóm Administrators bằng tiến trình PowerShell ẩn.",
        expected_events=(4688,),
        command_preview="powershell.exe -WindowStyle Hidden -Command whoami /all; net user; net localgroup administrators",
        fn_name="case_t1033_user_discovery",
    ),
    TechniqueSpec(
        step_id="T1016",
        case_id="atomic-T1016",
        tactic="discovery",
        tactic_label="Discovery",
        technique_id="T1016",
        name="Network Configuration Discovery",
        description="Thu thập địa chỉ IP, subnet, gateway và bảng định tuyến qua ipconfig /all và route print.",
        expected_events=(4688,),
        command_preview="ipconfig.exe /all; route.exe print",
        fn_name="case_t1016_network_config_discovery",
    ),
    TechniqueSpec(
        step_id="T1049",
        case_id="atomic-T1049",
        tactic="discovery",
        tactic_label="Discovery",
        technique_id="T1049",
        name="Network Connections Discovery",
        description="Liệt kê các kết nối TCP/UDP đang mở và bảng ARP lân cận bằng netstat -ano & arp -a.",
        expected_events=(4688,),
        command_preview="netstat.exe -ano; arp.exe -a",
        fn_name="case_t1049_network_connections_discovery",
    ),
    TechniqueSpec(
        step_id="T1057",
        case_id="atomic-T1057",
        tactic="discovery",
        tactic_label="Discovery",
        technique_id="T1057",
        name="Process Discovery (Tasklist)",
        description="Thu thập danh sách tiến trình và dịch vụ đang hoạt động qua tasklist /v và Get-Process.",
        expected_events=(4688,),
        command_preview="tasklist.exe /v; Get-Process | Select-Object -First 10",
        fn_name="case_t1057_process_discovery",
    ),
    TechniqueSpec(
        step_id="T1083",
        case_id="atomic-T1083",
        tactic="discovery",
        tactic_label="Discovery",
        technique_id="T1083",
        name="File and Directory Discovery",
        description="Quét thư mục người dùng và tìm kiếm các tệp cấu hình / văn bản nhạy cảm (*.txt).",
        expected_events=(4688,),
        command_preview="cmd.exe /c dir /b C:\\Users; Get-ChildItem -Filter *.txt",
        fn_name="case_t1083_file_directory_discovery",
    ),
    TechniqueSpec(
        step_id="T1087.001",
        case_id="atomic-T1087-001",
        tactic="discovery",
        tactic_label="Discovery",
        technique_id="T1087.001",
        name="Local Account & Admin Group Recon",
        description="Liệt kê tài khoản cục bộ, nhóm Administrators và Remote Desktop Users.",
        expected_events=(4688,),
        command_preview="net.exe user; net.exe localgroup administrators; net.exe localgroup 'Remote Desktop Users'",
        fn_name="case_t1087_001_local_account_discovery",
    ),
    TechniqueSpec(
        step_id="T1046",
        case_id="atomic-T1046",
        tactic="discovery",
        tactic_label="Discovery",
        technique_id="T1046",
        name="Network Service Port Scan",
        description="Quét các cổng dịch vụ (22, 80, 443, 445, 3389, 5985, 8765) bằng PowerShell Net.Sockets.TcpClient nhắm tới máy Blue Team.",
        expected_events=(4688, 4104, 3, 5156),
        command_preview="powershell.exe System.Net.Sockets.TcpClient -> [22, 80, 443, 445, 3389, 5985, 8765] @ {target_ip}",
        fn_name="case_t1046_network_service_scan",
        requires_target_ip=True,
    ),
    TechniqueSpec(
        step_id="T1059.001",
        case_id="atomic-T1059-001",
        tactic="execution",
        tactic_label="Execution",
        technique_id="T1059.001",
        name="Encoded PowerShell (Base64)",
        description="Thực thi payload PowerShell được mã hóa Base64 (-EncodedCommand) để kích hoạt Event 4688 & 4104.",
        expected_events=(4688, 4104),
        command_preview='powershell.exe -NoProfile -EncodedCommand <UTF16LE-Base64("GlobalBan-Atomic-T1059.001")>',
        fn_name="case_t1059_001_encoded_powershell",
    ),
    TechniqueSpec(
        step_id="T1059.003",
        case_id="atomic-T1059-003",
        tactic="execution",
        tactic_label="Execution",
        technique_id="T1059.003",
        name="Windows Command Shell Chaining",
        description="Chạy chuỗi lệnh cmd.exe nối tiếp nhiều chỉ thị trinh sát trong một tiến trình.",
        expected_events=(4688,),
        command_preview='cmd.exe /c "echo GlobalBan-CmdScripting & set USERNAME & cd & ver"',
        fn_name="case_t1059_003_cmd_scripting",
    ),
    TechniqueSpec(
        step_id="T1053.005",
        case_id="atomic-T1053-005",
        tactic="persistence",
        tactic_label="Persistence",
        technique_id="T1053.005",
        name="Scheduled Task Creation",
        description="Đăng ký tác vụ định kỳ GlobalBanEvalTask bằng schtasks.exe và tự động dọn dẹp.",
        expected_events=(4688, 4698, 4699),
        command_preview='schtasks.exe /create /tn "GlobalBanEvalTask" ... && schtasks.exe /delete /f',
        fn_name="case_t1053_005_scheduled_task",
    ),
    TechniqueSpec(
        step_id="T1547.001",
        case_id="atomic-T1547-001",
        tactic="persistence",
        tactic_label="Persistence",
        technique_id="T1547.001",
        name="Registry Run Keys AutoStart",
        description="Ghi khóa khởi động vào HKCU\\...\\CurrentVersion\\Run rồi xóa sạch dấu vết.",
        expected_events=(4688, 12, 13),
        command_preview='reg.exe add HKCU\\...\\Run /v GlobalBanStub ... && reg.exe delete /f',
        fn_name="case_t1547_001_registry_run_keys",
    ),
    TechniqueSpec(
        step_id="T1543.003",
        case_id="atomic-T1543-003",
        tactic="persistence",
        tactic_label="Persistence",
        technique_id="T1543.003",
        name="Windows Service Creation",
        description="Đăng ký dịch vụ giả lập GlobalBanAuditSvc qua sc.exe create và xóa ngay sau kiểm thử.",
        expected_events=(7045, 4697, 4688),
        command_preview='sc.exe create "GlobalBanAuditSvc" binPath= "cmd.exe /c echo svc" && sc.exe delete',
        fn_name="case_t1543_003_windows_service",
    ),
    TechniqueSpec(
        step_id="T1218.011",
        case_id="atomic-T1218-011",
        tactic="defense-evasion",
        tactic_label="Defense Evasion",
        technique_id="T1218.011",
        name="Rundll32 LOLBin Proxy Execution",
        description="Thực thi Living-off-the-Land thông qua rundll32.exe gọi hàm DLL hệ thống.",
        expected_events=(4688,),
        command_preview="rundll32.exe user32.dll,MessageBeep",
        fn_name="case_t1218_011_rundll32_proxy",
    ),
    TechniqueSpec(
        step_id="T1105",
        case_id="atomic-T1105",
        tactic="defense-evasion",
        tactic_label="Defense Evasion",
        technique_id="T1105",
        name="Ingress Tool Transfer (Certutil)",
        description="Sử dụng LOLBin certutil.exe -urlcache mô phỏng hành vi truy vấn/tải tệp công cụ từ ngoài.",
        expected_events=(4688,),
        command_preview="certutil.exe -v -urlcache | Select-Object -First 10",
        fn_name="case_t1105_ingress_tool_transfer",
    ),
    TechniqueSpec(
        step_id="T1070.004",
        case_id="atomic-T1070-004",
        tactic="defense-evasion",
        tactic_label="Defense Evasion",
        technique_id="T1070.004",
        name="Indicator Removal (File Deletion)",
        description="Tạo tệp chứng cứ tạm %TEMP%\\attck_evidence.tmp rồi xóa nhanh để mô phỏng xóa dấu vết.",
        expected_events=(4688, 11, 23),
        command_preview="cmd.exe /c del /f /q %TEMP%\\attck_evidence.tmp",
        fn_name="case_t1070_004_file_deletion",
    ),
    TechniqueSpec(
        step_id="T1070.001",
        case_id="atomic-T1070-001",
        tactic="defense-evasion",
        tactic_label="Defense Evasion",
        technique_id="T1070.001",
        name="Event Log Tamper Reconnaissance",
        description="Truy vấn nhật ký Security bằng wevtutil.exe qe nhằm kiểm tra khả năng đọc/can thiệp log.",
        expected_events=(4688, 1102),
        command_preview="wevtutil.exe qe Security /c:1 /rd:true",
        fn_name="case_t1070_001_event_log_tamper_recon",
    ),
    TechniqueSpec(
        step_id="T1110.001",
        case_id="atomic-T1110-001",
        tactic="credential-access",
        tactic_label="Credential Access",
        technique_id="T1110.001",
        name="SMB Password Brute Force",
        description="Thử đăng nhập sai 5 lần liên tiếp vào \\\\{target_ip}\\IPC$ tạo chuỗi sự kiện 4625.",
        expected_events=(4625,),
        command_preview="net.exe use \\\\{target_ip}\\IPC$ WrongPass_0..4! /user:redtest",
        fn_name="case_t1110_001_bruteforce",
        requires_target_ip=True,
    ),
    TechniqueSpec(
        step_id="T1110.003",
        case_id="atomic-T1110-003",
        tactic="credential-access",
        tactic_label="Credential Access",
        technique_id="T1110.003",
        name="SMB Password Spraying (5 Users)",
        description="Dò một mật khẩu phổ biến (Summer@2026!) trên 5 tài khoản khác nhau qua SMB IPC$.",
        expected_events=(4625,),
        command_preview="net.exe use \\\\{target_ip}\\IPC$ Summer@2026! /user:[Admin,Guest,alice,bob,redtest]",
        fn_name="case_t1110_003_password_spray",
        requires_target_ip=True,
    ),
    TechniqueSpec(
        step_id="T1021.002",
        case_id="atomic-T1021-002",
        tactic="lateral-movement",
        tactic_label="Lateral Movement",
        technique_id="T1021.002",
        name="SMB Admin Shares Recon",
        description="Dò chia sẻ mạng và phiên IPC$/ADMIN$ trên máy Blue Team qua net view & net use.",
        expected_events=(4624, 4625, 5140, 5145),
        command_preview="net.exe view \\\\{target_ip} & net.exe use \\\\{target_ip}\\IPC$ & \\\\{target_ip}\\ADMIN$",
        fn_name="case_t1021_002_smb_lateral_recon",
        requires_target_ip=True,
    ),
    TechniqueSpec(
        step_id="T1560.001",
        case_id="atomic-T1560-001",
        tactic="collection",
        tactic_label="Collection",
        technique_id="T1560.001",
        name="Archive Staging via Compress-Archive",
        description="Gom tệp dữ liệu mẫu vào C:\\Temp\\attck_staging và nén thành tệp ZIP chuẩn bị exfiltration.",
        expected_events=(4688, 11),
        command_preview="Compress-Archive -Path C:\\Temp\\attck_staging\\* -DestinationPath data_exfil_sample.zip",
        fn_name="case_t1560_001_archive_staging",
    ),
    TechniqueSpec(
        step_id="T1071.001",
        case_id="atomic-T1071-001",
        tactic="command-and-control",
        tactic_label="Command & Control",
        technique_id="T1071.001",
        name="C2 Periodic HTTP/TCP Beaconing",
        description="Gửi 5 nhịp heartbeat HTTP/TCP định kỳ mỗi 2 giây tới máy Blue Team.",
        expected_events=(5156, 3),
        command_preview="HTTP GET http://{target_ip}:8000/run_campaign.py (5 rounds, 2s) / TCP:445 fallback",
        fn_name="case_t1071_001_c2_beaconing",
        requires_target_ip=True,
    ),
    TechniqueSpec(
        step_id="ContextDev",
        case_id="atomic-context-deviation",
        tactic="defense-evasion",
        tactic_label="Defense Evasion",
        technique_id="T1059-LivingOffTheLand",
        name="Off-Hours Context Deviation (UEBA)",
        description="Chạy lệnh quản trị hợp lệ (Get-Process, ipconfig, arp) để kiểm chứng UEBA bắt lệch chuẩn ngữ cảnh khi Sigma bỏ sót.",
        expected_events=(4688,),
        command_preview="powershell.exe -NoProfile -Command Get-Process; ipconfig /all; arp -a",
        fn_name="case_context_deviation_off_hours",
    ),
)

TECHNIQUE_BY_ID: dict[str, TechniqueSpec] = {t.step_id: t for t in TECHNIQUE_CATALOG}


class RedTeamConsoleService:
    """Thread-safe headless service unifying Red Team Attack Studio, Live Campaign, Forwarder, and Handoff."""

    def __init__(
        self,
        *,
        output_dir: Path | None = None,
        globalban_root: Path | None = None,
        harness_dir: Path | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.project_root = PROJECT_ROOT
        self.harness_dir = (harness_dir or HARNESS_DIR).resolve()
        self.output_dir = (output_dir or DEFAULT_OUTPUT_DIR).resolve()
        self.globalban_root = globalban_root or resolve_default_globalban_root()

        # Settings
        self.target_ip: str = DEFAULT_BLUE_IP
        self.ingest_port: int = DEFAULT_INGEST_PORT
        self.https_port: int = DEFAULT_HTTPS_PORT
        self.ingest_token: str = DEFAULT_INGEST_TOKEN
        self.active_response: bool = False
        self.export_evtx: bool = True
        self.cooldown: float = 2.0
        self.approved: bool = False
        self.language: str = "vi"

        # Runtime state
        self._technique_status: dict[str, str] = {t.step_id: "waiting" for t in TECHNIQUE_CATALOG}
        self._technique_output: dict[str, str] = {}
        self._technique_last_run: dict[str, str] = {}
        self._techniques_executed_count: int = 0
        self._events_forwarded_count: int = 0
        self._blue_alerts_count: int = 0
        self._firewall_blocked: bool = False
        self._bridge_status: str = "unknown"  # unknown | connected | offline | auth_error | blocked
        self._bridge_latency_ms: float | None = None
        self._bridge_message: str = "Chưa kiểm tra kết nối tới Blue Team"
        self._bridge_last_checked: str | None = None
        self._kpi_history: deque[dict[str, Any]] = deque(maxlen=24)

        # Logs & SSE subscribers
        self._logs: deque[dict[str, Any]] = deque(maxlen=1500)
        self._subscribers: set[queue.Queue[dict[str, Any]]] = set()

        # Execution workers
        self._executor = ThreadPoolExecutor(max_workers=3, thread_name_prefix="red-console")
        self._campaign_running: bool = False
        self._campaign_stop_event = threading.Event()
        self._campaign_progress: dict[str, Any] = {"current": 0, "total": 0, "current_step": None}

        # Subprocesses
        self._forwarder_proc: subprocess.Popen[str] | None = None
        self._forwarder_running: bool = False
        self._forwarder_started_utc: str | None = None
        self._atomic_proc: subprocess.Popen[str] | None = None
        self._atomic_running: bool = False

        # Dataset & Evaluation cache
        self.last_records: list[SimulatedRecord] = []
        self.last_report: DetailedEvaluationReport | None = None
        self.last_xml_path: Path | None = None
        self.last_jsonl_path: Path | None = None
        self._cached_comparison: dict[str, Any] | None = None

        # Lazy loaded harness modules
        self._rc_mod: Any | None = None
        self._rf_mod: Any | None = None

        self._append_log("SYSTEM", "GlobalBan Red Team Attack Console Service initialized.")
        self._load_existing_artifacts_summary()

    # ------------------------------------------------------------------
    # SSE Pub/Sub & Logging
    # ------------------------------------------------------------------
    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=256)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def _emit(self, event_type: str, data: dict[str, Any]) -> None:
        payload = {"type": event_type, "ts": _utc_now(), "data": data}
        with self._lock:
            dead: list[queue.Queue[dict[str, Any]]] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subscribers.discard(q)

    def _append_log(self, source: str, message: str, level: str = "info") -> None:
        entry = {
            "id": int(time.time() * 1000),
            "time": _local_hms(),
            "utc": _utc_now(),
            "source": source,
            "level": level,
            "message": message,
        }
        with self._lock:
            self._logs.append(entry)
        self._emit("log", entry)

    def get_logs(self, limit: int = 300) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._logs)
            return items[-max(1, limit):]

    def clear_logs(self) -> None:
        with self._lock:
            self._logs.clear()
        self._emit("logs_cleared", {})

    def _snapshot_kpi(self) -> None:
        with self._lock:
            recall = round(self.last_report.recall * 100, 1) if self.last_report else 0.0
            self._kpi_history.append({
                "ts": _local_hms(),
                "executed": self._techniques_executed_count,
                "forwarded": self._events_forwarded_count,
                "alerts": self._blue_alerts_count,
                "recall": recall,
                "latency_ms": self._bridge_latency_ms or 0.0,
            })

    # ------------------------------------------------------------------
    # Dynamic Module Loaders (preserving original scripts)
    # ------------------------------------------------------------------
    def _load_harness_module(self, name: str, filename: str) -> Any:
        mod_path = self.harness_dir / filename
        if not mod_path.is_file():
            raise FileNotFoundError(f"Harness module not found: {mod_path}")
        if str(self.harness_dir) not in sys.path:
            sys.path.insert(0, str(self.harness_dir))
        spec = importlib.util.spec_from_file_location(name, str(mod_path))
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load module {name} from {mod_path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def get_run_campaign_module(self) -> Any:
        with self._lock:
            if self._rc_mod is None:
                self._rc_mod = self._load_harness_module("run_campaign", "run_campaign.py")
            return self._rc_mod

    def get_red_forwarder_module(self) -> Any:
        with self._lock:
            if self._rf_mod is None:
                self._rf_mod = self._load_harness_module("red_forwarder", "red_forwarder.py")
            return self._rf_mod

    # ------------------------------------------------------------------
    # Settings & Overview
    # ------------------------------------------------------------------
    def get_settings(self) -> dict[str, Any]:
        with self._lock:
            return {
                "target_ip": self.target_ip,
                "ingest_port": self.ingest_port,
                "https_port": self.https_port,
                "ingest_token": self.ingest_token,
                "active_response": self.active_response,
                "export_evtx": self.export_evtx,
                "cooldown": self.cooldown,
                "approved": self.approved,
                "language": self.language,
                "server_url": f"http://{self.target_ip}:{self.ingest_port}",
                "https_url": f"https://{self.target_ip}:{self.https_port}/api/log",
                "output_dir": str(self.output_dir),
                "harness_dir": str(self.harness_dir),
                "globalban_root": str(self.globalban_root) if self.globalban_root else None,
            }

    def update_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if "target_ip" in updates and updates["target_ip"] is not None:
                ip = str(updates["target_ip"]).strip()
                if not is_allowed_console_target_ip(ip):
                    raise ValueError(
                        f"Safe-guard: Target IP '{ip}' không hợp lệ. Chỉ cho phép dải lab 192.168.* hoặc 127.0.0.1."
                    )
                self.target_ip = ip
            if "ingest_port" in updates and updates["ingest_port"] is not None:
                port = int(updates["ingest_port"])
                if not (1 <= port <= 65535):
                    raise ValueError("Ingest port phải nằm trong khoảng 1..65535")
                self.ingest_port = port
            if "https_port" in updates and updates["https_port"] is not None:
                port = int(updates["https_port"])
                if not (1 <= port <= 65535):
                    raise ValueError("HTTPS port phải nằm trong khoảng 1..65535")
                self.https_port = port
            if "ingest_token" in updates and updates["ingest_token"] is not None:
                self.ingest_token = str(updates["ingest_token"]).strip()
            if "active_response" in updates and updates["active_response"] is not None:
                self.active_response = bool(updates["active_response"])
            if "export_evtx" in updates and updates["export_evtx"] is not None:
                self.export_evtx = bool(updates["export_evtx"])
            if "cooldown" in updates and updates["cooldown"] is not None:
                self.cooldown = max(0.5, min(60.0, float(updates["cooldown"])))
            if "approved" in updates and updates["approved"] is not None:
                self.approved = bool(updates["approved"])
            if "language" in updates and updates["language"] in ("vi", "en"):
                self.language = str(updates["language"])
            cfg = self.get_settings()
        self._emit("settings_updated", cfg)
        return cfg

    def get_overview(self) -> dict[str, Any]:
        with self._lock:
            report_dict = self.last_report.to_dict() if self.last_report else None
            recall_pct = round(self.last_report.recall * 100, 2) if self.last_report else None
            done_count = sum(1 for s in self._technique_status.values() if s == "done")
            fail_count = sum(1 for s in self._technique_status.values() if s == "failed")
            run_count = sum(1 for s in self._technique_status.values() if s == "running")
            return {
                "settings": self.get_settings(),
                "kpis": {
                    "techniques_executed": self._techniques_executed_count,
                    "techniques_done": done_count,
                    "techniques_failed": fail_count,
                    "techniques_running": run_count,
                    "techniques_total": len(TECHNIQUE_CATALOG),
                    "events_forwarded": self._events_forwarded_count,
                    "blue_alerts": self._blue_alerts_count,
                    "blue_recall_pct": recall_pct,
                    "bridge_latency_ms": self._bridge_latency_ms,
                    "firewall_blocked": self._firewall_blocked,
                },
                "kpi_history": list(self._kpi_history),
                "bridge": {
                    "status": self._bridge_status,
                    "latency_ms": self._bridge_latency_ms,
                    "message": self._bridge_message,
                    "last_checked": self._bridge_last_checked,
                    "target_ip": self.target_ip,
                    "ingest_port": self.ingest_port,
                    "https_port": self.https_port,
                    "firewall_blocked": self._firewall_blocked,
                },
                "forwarder": {
                    "running": self._forwarder_running,
                    "started_utc": self._forwarder_started_utc,
                    "active_response": self.active_response,
                    "server_url": f"http://{self.target_ip}:{self.ingest_port}",
                },
                "campaign": {
                    "running": self._campaign_running,
                    "approved": self.approved,
                    "progress": dict(self._campaign_progress),
                },
                "evaluation_summary": report_dict,
                "recent_logs": self.get_logs(160),
            }

    # ------------------------------------------------------------------
    # Techniques & Live Campaign Runner
    # ------------------------------------------------------------------
    def list_techniques(self) -> dict[str, Any]:
        with self._lock:
            items = [
                spec.to_dict(
                    status=self._technique_status.get(spec.step_id, "waiting"),
                    last_output=self._technique_output.get(spec.step_id, ""),
                    last_run_utc=self._technique_last_run.get(spec.step_id),
                )
                for spec in TECHNIQUE_CATALOG
            ]
            tactics_order: list[str] = []
            for spec in TECHNIQUE_CATALOG:
                if spec.tactic not in tactics_order:
                    tactics_order.append(spec.tactic)
            return {
                "total": len(items),
                "tactics": tactics_order,
                "techniques": items,
                "campaign_running": self._campaign_running,
                "approved": self.approved,
                "target_ip": self.target_ip,
            }

    def reset_technique_statuses(self) -> dict[str, Any]:
        with self._lock:
            for spec in TECHNIQUE_CATALOG:
                self._technique_status[spec.step_id] = "waiting"
                self._technique_output.pop(spec.step_id, None)
        self._append_log("CAMPAIGN", "Đã đặt lại trạng thái toàn bộ 24 kỹ thuật về Waiting.")
        self._emit("techniques_reset", {})
        return self.list_techniques()

    def _execute_technique_sync(self, spec: TechniqueSpec, target_ip: str) -> tuple[bool, str]:
        rc = self.get_run_campaign_module()
        fn = getattr(rc, spec.fn_name)
        kwargs: dict[str, Any] = {"target_ip": target_ip} if spec.requires_target_ip else {}
        with self._lock:
            self._technique_status[spec.step_id] = "running"
        self._emit("technique_status", {"step_id": spec.step_id, "status": "running"})
        self._append_log("ATTACK", f"[►] Thực thi {spec.step_id} ({spec.name}) -> Target {target_ip}")
        start_utc = _utc_now()
        try:
            result = str(fn(**kwargs))
            end_utc = _utc_now()
            if self.export_evtx and hasattr(rc, "record_executed_case"):
                try:
                    time.sleep(1.0)
                    end_utc = _utc_now()
                    kind = "baseline" if not spec.is_malicious else "atomic"
                    rec = rc.record_executed_case(
                        step_id=spec.step_id,
                        kind=kind,
                        case_id=spec.case_id,
                        tactic=spec.tactic,
                        technique_id=None if spec.technique_id == "BASELINE" else spec.technique_id,
                        technique_name=spec.name,
                        executed_command=result,
                        start_utc=start_utc,
                        end_utc=end_utc,
                        expected_events=list(spec.expected_events),
                        is_malicious=spec.is_malicious,
                        target_ip=target_ip,
                        artifacts_root=self.harness_dir / "artifacts",
                    )
                    exported = rec.get("exported_channels") or []
                    if exported:
                        self._append_log("HANDOFF", f"[+] Đã xuất EVTX & SHA-256 cho {spec.case_id}: {exported}", level="success")
                    else:
                        self._append_log("HANDOFF", f"[!] Đã ghi metadata {spec.case_id} (chưa xuất được EVTX — cần quyền Administrator).", level="warn")
                except Exception as export_exc:
                    self._append_log("HANDOFF", f"[!] Lỗi ghi nhận handoff cho {spec.case_id}: {export_exc}", level="warn")
            with self._lock:
                self._technique_status[spec.step_id] = "done"
                self._technique_output[spec.step_id] = result
                self._technique_last_run[spec.step_id] = end_utc
                self._techniques_executed_count += 1
            self._snapshot_kpi()
            self._append_log("ATTACK", f"[✓] {spec.step_id}: {result}", level="success")
            self._emit(
                "technique_status",
                {
                    "step_id": spec.step_id,
                    "status": "done",
                    "output": result,
                    "last_run_utc": self._technique_last_run[spec.step_id],
                },
            )
            return True, result
        except Exception as exc:
            err = f"{exc}\n{traceback.format_exc()}"
            with self._lock:
                self._technique_status[spec.step_id] = "failed"
                self._technique_output[spec.step_id] = str(exc)
                self._technique_last_run[spec.step_id] = _utc_now()
            self._append_log("ATTACK", f"[!] {spec.step_id} lỗi: {exc}", level="error")
            self._emit("technique_status", {"step_id": spec.step_id, "status": "failed", "output": str(exc)})
            return False, err

    def run_single_technique(
        self,
        step_id: str,
        *,
        target_ip: str | None = None,
        approved: bool | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        spec = TECHNIQUE_BY_ID.get(step_id)
        if spec is None:
            raise KeyError(f"Unknown technique step_id: {step_id}")

        ip = (target_ip or self.target_ip).strip()
        if not is_allowed_console_target_ip(ip):
            raise ValueError(
                f"Safe-guard: Target IP '{ip}' không hợp lệ. Chỉ cho phép dải 192.168.* hoặc 127.0.0.1."
            )

        is_approved = self.approved if approved is None else bool(approved)
        if dry_run:
            preview = spec.command_preview.format(target_ip=ip)
            self._append_log("DRY-RUN", f"[SIM] Preview {spec.step_id}: {preview}", level="warn")
            return {
                "accepted": True,
                "mode": "dry_run",
                "step_id": spec.step_id,
                "target_ip": ip,
                "command_preview": preview,
            }

        if not is_approved:
            raise PermissionError("Chưa bật xác nhận phê duyệt (--approved) để chạy kỹ thuật thực tế.")

        with self._lock:
            if self._campaign_running:
                raise RuntimeError("Chiến dịch toàn diện đang chạy; hãy dừng chiến dịch trước khi chạy đơn lẻ.")

        def _worker() -> None:
            self._execute_technique_sync(spec, ip)

        self._executor.submit(_worker)
        return {
            "accepted": True,
            "mode": "live",
            "step_id": spec.step_id,
            "target_ip": ip,
        }

    def start_campaign(
        self,
        *,
        target_ip: str | None = None,
        cooldown: float | None = None,
        approved: bool | None = None,
        step_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        ip = (target_ip or self.target_ip).strip()
        if not is_allowed_console_target_ip(ip):
            raise ValueError(
                f"Safe-guard: Target IP '{ip}' không hợp lệ. Chỉ cho phép dải 192.168.* hoặc 127.0.0.1."
            )
        is_approved = self.approved if approved is None else bool(approved)
        if not is_approved:
            raise PermissionError("Phải bật công tắc 'Đã phê duyệt (--approved)' trước khi phát động chiến dịch.")

        cd = self.cooldown if cooldown is None else max(0.5, min(60.0, float(cooldown)))
        specs = [TECHNIQUE_BY_ID[s] for s in step_ids if s in TECHNIQUE_BY_ID] if step_ids else list(TECHNIQUE_CATALOG)
        if not specs:
            raise ValueError("Danh sách kỹ thuật thực thi rỗng.")

        with self._lock:
            if self._campaign_running:
                raise RuntimeError("Chiến dịch Red Team đang chạy.")
            self._campaign_running = True
            self._campaign_stop_event.clear()
            self._campaign_progress = {"current": 0, "total": len(specs), "current_step": None}
            self.target_ip = ip
            self.cooldown = cd

        self._emit("campaign_status", {"running": True, "progress": dict(self._campaign_progress)})
        self._append_log("CAMPAIGN", f"🚀 BẮT ĐẦU CHIẾN DỊCH RED TEAM ({len(specs)} kỹ thuật) -> {ip}")

        def _run_all() -> None:
            completed = 0
            try:
                for idx, spec in enumerate(specs, start=1):
                    if self._campaign_stop_event.is_set():
                        self._append_log("CAMPAIGN", f"⛔ Chiến dịch đã dừng bởi người dùng tại bước {idx}/{len(specs)}.", level="warn")
                        break
                    with self._lock:
                        self._campaign_progress = {"current": idx, "total": len(specs), "current_step": spec.step_id}
                    self._emit("campaign_status", {"running": True, "progress": dict(self._campaign_progress)})
                    self._execute_technique_sync(spec, ip)
                    completed += 1
                    ticks = int(max(0.5, cd) * 10)
                    for _ in range(ticks):
                        if self._campaign_stop_event.is_set():
                            break
                        time.sleep(0.1)
            finally:
                with self._lock:
                    self._campaign_running = False
                    self._campaign_progress = {"current": completed, "total": len(specs), "current_step": None}
                self._emit("campaign_status", {"running": False, "progress": dict(self._campaign_progress)})
                self._append_log("CAMPAIGN", f"🏁 Kết thúc chiến dịch ({completed}/{len(specs)} kỹ thuật).")

        self._executor.submit(_run_all)
        return {"started": True, "total": len(specs), "target_ip": ip, "cooldown": cd}

    def stop_campaign(self) -> dict[str, Any]:
        with self._lock:
            was_running = self._campaign_running
            self._campaign_stop_event.set()
        if was_running:
            self._append_log("CAMPAIGN", "⛔ Đã gửi tín hiệu DỪNG KHẨN CẤP chiến dịch!", level="warn")
        return {"stopping": was_running}

    # ------------------------------------------------------------------
    # Blue Team Connection Monitor & Forwarder Control
    # ------------------------------------------------------------------
    def test_blue_connection(
        self,
        *,
        target_ip: str | None = None,
        port: int | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        ip = (target_ip or self.target_ip).strip()
        if not is_allowed_console_target_ip(ip):
            raise ValueError(f"Safe-guard: Target IP '{ip}' không hợp lệ.")
        ingest_port = int(port or self.ingest_port)
        tok = self.ingest_token if token is None else str(token)

        t0 = time.perf_counter()
        tcp_ok = False
        health_payload: dict[str, Any] | None = None
        status = "offline"
        message = ""

        try:
            with socket.create_connection((ip, ingest_port), timeout=2.0):
                tcp_ok = True
        except OSError as exc:
            message = f"Không kết nối được TCP {ip}:{ingest_port} ({exc})"

        if tcp_ok:
            try:
                req = Request(f"http://{ip}:{ingest_port}/api/v1/health", method="GET")
                if tok:
                    req.add_header("X-GlobalBan-Token", tok)
                with urlopen(req, timeout=2.5) as resp:
                    health_payload = json.loads(resp.read().decode("utf-8"))
                status = "connected"
                message = f"Đã kết nối Blue Team ({health_payload.get('service', 'globalban')}) trên cổng {ingest_port}"
            except HTTPError as exc:
                if exc.code in (401, 403):
                    status = "auth_error"
                    message = f"Blue Team từ chối xác thực (HTTP {exc.code}) — kiểm tra Token"
                else:
                    status = "connected"
                    message = f"Blue Team phản hồi HTTP {exc.code}"
            except (URLError, OSError, ValueError) as exc:
                status = "offline"
                message = f"Cổng {ingest_port} mở nhưng HTTP Health lỗi: {exc}"
        elif self._blue_alerts_count > 0:
            status = "blocked"
            message = f"Blue Team Firewall có thể đã chặn IP máy Red ({ip}:{ingest_port} timeout/refused sau {self._blue_alerts_count} cảnh báo)"

        # Also probe HTTPS 8500 & SMB 445 latency quickly
        ports_status: dict[str, bool] = {}
        for p_name, p_num in (("http_8765", ingest_port), ("https_8500", self.https_port), ("smb_445", 445)):
            if p_num == ingest_port and tcp_ok:
                ports_status[p_name] = True
                continue
            try:
                with socket.create_connection((ip, p_num), timeout=0.6):
                    ports_status[p_name] = True
            except OSError:
                ports_status[p_name] = False

        latency_ms = round((time.perf_counter() - t0) * 1000, 1)

        with self._lock:
            self._bridge_status = status
            self._bridge_latency_ms = latency_ms
            self._bridge_message = message
            self._bridge_last_checked = _utc_now()
            self._firewall_blocked = status == "blocked"
        self._snapshot_kpi()

        result = {
            "status": status,
            "target_ip": ip,
            "port": ingest_port,
            "latency_ms": latency_ms,
            "message": message,
            "ports": ports_status,
            "health": health_payload,
            "checked_utc": self._bridge_last_checked,
        }
        self._append_log("BRIDGE", f"[{status.upper()}] {message} ({latency_ms} ms)", level="success" if status == "connected" else "warn")
        self._emit("bridge_status", result)
        return result

    def start_forwarder(
        self,
        *,
        target_ip: str | None = None,
        port: int | None = None,
        token: str | None = None,
        active_response: bool | None = None,
        interval: float = 2.5,
        lookback: int = 12,
        evtx_path: str | None = None,
    ) -> dict[str, Any]:
        ip = (target_ip or self.target_ip).strip()
        if not is_allowed_console_target_ip(ip):
            raise ValueError(f"Safe-guard: Target IP '{ip}' không hợp lệ.")
        ingest_port = int(port or self.ingest_port)
        tok = self.ingest_token if token is None else str(token)
        ar = self.active_response if active_response is None else bool(active_response)

        script = self.harness_dir / "red_forwarder.py"
        if not script.is_file():
            raise FileNotFoundError(f"Không tìm thấy {script}")

        with self._lock:
            if self._forwarder_running and self._forwarder_proc and self._forwarder_proc.poll() is None:
                return {"running": True, "already_running": True, "server": f"http://{ip}:{ingest_port}"}
            self.target_ip = ip
            self.ingest_port = ingest_port
            self.ingest_token = tok
            self.active_response = ar

            server_url = f"http://{ip}:{ingest_port}"
            cmd = [
                sys.executable,
                "-u",
                str(script),
                "--server",
                server_url,
                "--token",
                tok,
                "--interval",
                str(interval),
                "--lookback",
                str(lookback),
            ]
            if ar:
                cmd.append("--active-response")
            if evtx_path:
                cmd.extend(["--evtx", evtx_path])

            env = os.environ.copy()
            env["PYTHONIOENCODING"] = "utf-8"
            proc = subprocess.Popen(
                cmd,
                cwd=str(self.harness_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
            )
            self._forwarder_proc = proc
            self._forwarder_running = True
            self._forwarder_started_utc = _utc_now()

        self._append_log("FORWARDER", f"🚀 Đã bật red_forwarder.py -> {server_url} (active_response={ar})")
        self._emit("forwarder_status", {"running": True, "server_url": server_url, "active_response": ar})

        def _reader() -> None:
            try:
                assert proc.stdout is not None
                for raw in proc.stdout:
                    line = raw.rstrip()
                    if not line:
                        continue
                    self._parse_forwarder_line(line)
                    self._append_log("FORWARDER", line)
            finally:
                rc = proc.wait()
                with self._lock:
                    self._forwarder_running = False
                    self._forwarder_proc = None
                self._append_log("FORWARDER", f"⏹ red_forwarder.py đã dừng (exit={rc}).", level="warn")
                self._emit("forwarder_status", {"running": False, "exit_code": rc})

        threading.Thread(target=_reader, daemon=True, name="red-forwarder-reader").start()
        return {"running": True, "server_url": server_url, "active_response": ar}

    def _parse_forwarder_line(self, line: str) -> None:
        with self._lock:
            if "Đã gửi" in line and "events" in line:
                # Extract delta or total
                for part in line.split():
                    if part.startswith("(Tổng="):
                        try:
                            self._events_forwarded_count = int(part.split("=")[1].rstrip("|"))
                        except ValueError:
                            pass
            if "BLUE TEAM PHÁT HIỆN TẤN CÔNG" in line:
                self._blue_alerts_count += 1
            if "ĐÃ BỊ CHẶN TRÊN FIREWALL" in line:
                self._firewall_blocked = True
                self._bridge_status = "blocked"
                self._bridge_message = "IP máy Red vừa bị Blue Team Firewall cô lập!"
                self._emit("bridge_status", {
                    "status": "blocked",
                    "firewall_blocked": True,
                    "message": self._bridge_message,
                })

    def stop_forwarder(self) -> dict[str, Any]:
        with self._lock:
            proc = self._forwarder_proc
            self._forwarder_running = False
            self._forwarder_proc = None
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
            self._append_log("FORWARDER", "⏹ Đã dừng tiến trình red_forwarder.py.", level="warn")
        self._emit("forwarder_status", {"running": False})
        return {"running": False}

    def push_xml_to_blue(
        self,
        xml_events: list[str],
        *,
        target_ip: str | None = None,
        port: int | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        ip = (target_ip or self.target_ip).strip()
        if not is_allowed_console_target_ip(ip):
            raise ValueError(f"Safe-guard: Target IP '{ip}' không hợp lệ.")
        if not xml_events:
            raise ValueError("Danh sách XML cần đẩy không được rỗng.")

        ingest_port = int(port or self.ingest_port)
        tok = self.ingest_token if token is None else str(token)
        server_url = f"http://{ip}:{ingest_port}"

        rf = self.get_red_forwarder_module()
        resp = rf.send_xml_batch(server_url, xml_events, token=tok)
        accepted = int(resp.get("accepted", len(xml_events)))
        triggered = int(resp.get("alerts_triggered", 0))
        with self._lock:
            self._events_forwarded_count += accepted
            self._blue_alerts_count += triggered
            self._bridge_status = "connected"
            self._firewall_blocked = False
        self._snapshot_kpi()
        self._append_log(
            "FORWARDER",
            f"→ Đẩy thủ công {accepted} XML event tới {server_url} | Blue Alerts={triggered}",
            level="success" if triggered == 0 else "warn",
        )
        return {"server_url": server_url, "response": resp}

    # ------------------------------------------------------------------
    # Simulation, Dataset & Unified Evaluation + Sigma vs UEBA Benchmark
    # ------------------------------------------------------------------
    def _load_existing_artifacts_summary(self) -> None:
        eval_json = self.output_dir / "evaluation_report.json"
        jsonl_path = self.output_dir / "simulated_windows_eval.jsonl"
        xml_path = self.output_dir / "simulated_windows_events.xml"
        if jsonl_path.is_file():
            self.last_jsonl_path = jsonl_path
        if xml_path.is_file():
            self.last_xml_path = xml_path
        if eval_json.is_file():
            try:
                data = json.loads(eval_json.read_text(encoding="utf-8"))
                cm = data.get("confusion_matrix", {})
                metrics = data.get("metrics", {})
                self.last_report = DetailedEvaluationReport(
                    jsonl_path=jsonl_path,
                    xml_path=xml_path if xml_path.is_file() else None,
                    engine_mode=data.get("engine_mode", "Cached Evaluation Report"),
                    total_events=int(data.get("total_events", 0)),
                    malicious_events=int(data.get("malicious_events", 0)),
                    benign_events=int(data.get("benign_events", 0)),
                    true_positive=int(cm.get("TP", 0)),
                    false_positive=int(cm.get("FP", 0)),
                    false_negative=int(cm.get("FN", 0)),
                    true_negative=int(cm.get("TN", 0)),
                    precision=float(metrics.get("precision", 0.0)),
                    recall=float(metrics.get("recall", 0.0)),
                    f1=float(metrics.get("f1_score", 0.0)),
                    false_positive_rate=float(metrics.get("false_positive_rate", 0.0)),
                    rule_match_accuracy=float(metrics.get("rule_match_accuracy", 0.0)),
                    mitre_technique_counts=dict(data.get("mitre_technique_counts", {})),
                    mitre_signal_recall_by_technique=dict(data.get("mitre_signal_recall_by_technique", {})),
                    triggered_rule_counts=dict(data.get("triggered_rule_counts", {})),
                    expected_signal_events=int(data.get("expected_signal_events", 0)),
                    precursor_attack_events=int(data.get("precursor_attack_events", 0)),
                    ueba_evaluation=data.get("ueba_evaluation"),
                    lolbin_evaluation=data.get("lolbin_evaluation"),
                )
            except Exception:
                pass

    def _load_records_from_disk_if_empty(self) -> None:
        if self.last_records:
            return
        jsonl_path = self.output_dir / "simulated_windows_eval.jsonl"
        if not jsonl_path.is_file():
            return
        loaded: list[SimulatedRecord] = []
        for idx, line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                ev = parse_xml_event_string(row["xml"])
                ts = ev.timestamp if ev else datetime.now(timezone.utc)
                loaded.append(
                    SimulatedRecord(
                        timestamp=ts,
                        xml=row["xml"],
                        dataset_source=row.get("dataset_source", "simulated"),
                        mitre_technique_id=row.get("mitre_technique_id"),
                        mitre_technique_name=row.get("mitre_technique_name"),
                        mitre_tactic=row.get("mitre_tactic"),
                        is_malicious=bool(row.get("is_malicious")),
                        expected_signal=bool(row.get("expected_signal")),
                        expected_rule_ids=list(row.get("expected_rule_ids") or []),
                        scenario=row.get("scenario", ""),
                        scenario_key=row.get("scenario", ""),
                        event_id=str(row.get("event_id") or f"sim-{idx:04d}"),
                    )
                )
            except Exception:
                continue
        if loaded:
            self.last_records = loaded

    def generate_and_evaluate(
        self,
        *,
        scenarios: list[str] | None = None,
        campaigns_per_scenario: int = DEFAULT_CAMPAIGNS_PER_SCENARIO,
        benign_count: int = DEFAULT_BENIGN_COUNT,
        fp_noise_count: int = DEFAULT_FP_NOISE_COUNT,
        seed: int = DEFAULT_SEED,
        evaluate_ueba: bool = True,
        evaluate_lolbin: bool = True,
        output_dir: Path | None = None,
    ) -> dict[str, Any]:
        selected = scenarios if scenarios is not None else [s.key for s in SCENARIO_CATALOG]
        out_dir = (output_dir or self.output_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

        gen = WindowsAttackLogGenerator(seed=int(seed))
        records = gen.generate_dataset(
            selected_scenarios=selected,
            campaigns_per_scenario=max(1, int(campaigns_per_scenario)) if selected else 0,
            benign_count=max(0, int(benign_count)),
            fp_noise_count=max(0, int(fp_noise_count)),
        )
        jsonl_path = out_dir / "simulated_windows_eval.jsonl"
        xml_path = out_dir / "simulated_windows_events.xml"
        export_dataset_files(records, jsonl_path, xml_path)

        report = run_unified_evaluation(
            jsonl_path=jsonl_path,
            xml_path=xml_path,
            globalban_root=self.globalban_root,
            evaluate_ueba=evaluate_ueba,
            evaluate_lolbin=evaluate_lolbin,
            output_dir=out_dir,
        )
        (out_dir / "evaluation_report.json").write_text(
            json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8"
        )

        with self._lock:
            self.last_records = records
            self.last_jsonl_path = jsonl_path
            self.last_xml_path = xml_path
            self.last_report = report
            self._cached_comparison = None

        self._snapshot_kpi()
        self._append_log(
            "EVALUATION",
            f"✓ Đã sinh {report.total_events} sự kiện & chấm điểm: Precision={report.precision*100:.1f}%, Recall={report.recall*100:.1f}%, F1={report.f1*100:.1f}%",
            level="success",
        )
        payload = self.get_evaluation_summary()
        self._emit("evaluation_done", payload)
        return payload

    def _compute_three_way_benchmark(self) -> dict[str, Any]:
        """Compute live Sigma vs UEBA vs Combined (OR) comparison using SigmaBenchmark on realistic cases."""
        from globalban.ai_agent.explainer_agent import ExplainerAgent
        from globalban.baseline.entity_profiler import EntityProfiler
        from globalban.detector.ueba_scorer import UEBAScorer
        from globalban.evaluation.sigma_benchmark import SigmaBenchmark

        # Check if real aligned comparison_sigma_vs_ueba.json has full results
        for candidate in (
            self.project_root / "comparison_sigma_vs_ueba.json",
            self.harness_dir / "comparison_sigma_vs_ueba.json",
        ):
            if candidate.is_file():
                try:
                    raw = json.loads(candidate.read_text(encoding="utf-8"))
                    if "sigma_metrics" in raw and "ueba_metrics" in raw and "combined_metrics" in raw:
                        raw["source"] = str(candidate.name)
                        raw["source_status"] = "aligned_evtx"
                        return raw
                except Exception:
                    pass

        # Otherwise run SigmaBenchmark on representative Purple Team multi-tactic benchmark cases
        # derived from the UEBA 7-day baseline + Atomic Red Team scenarios (real Sigma rules vs real UEBAScorer)
        profiler = EntityProfiler()
        base_ts = datetime(2026, 12, 1, 9, 30, tzinfo=timezone.utc)
        baseline_events = [
            {"event_id": 4688, "timestamp": base_ts, "host": "PC-01", "username": "nguyen.an",
             "fields": {"NewProcessName": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE", "ParentImage": "explorer.exe", "CommandLine": "WINWORD.EXE report.docx"}},
            {"event_id": 4688, "timestamp": base_ts.replace(hour=14), "host": "PC-01", "username": "nguyen.an",
             "fields": {"NewProcessName": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "ParentImage": "explorer.exe", "CommandLine": "chrome.exe"}},
            {"event_id": 4688, "timestamp": base_ts.replace(hour=10), "host": "PC-02", "username": "user_dev",
             "fields": {"NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "Code.exe", "CommandLine": "Get-Process"}},
            {"event_id": 4688, "timestamp": base_ts.replace(hour=11), "host": "SRV-FILE01", "username": "admin.it",
             "fields": {"NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "explorer.exe", "CommandLine": "Get-Service"}},
        ]
        profiler.fit(baseline_events)

        cases = [
            {"case_id": "baseline-office-01", "technique_id": "BASELINE", "tactic": "initial-access", "technique_name": "Normal Office Word Activity", "is_malicious": False, "host": "PC-01", "username": "nguyen.an"},
            {"case_id": "benign-dev-getprocess", "technique_id": "BASELINE-DEV", "tactic": "discovery", "technique_name": "Developer Get-Process Healthcheck", "is_malicious": False, "host": "PC-02", "username": "user_dev"},
            {"case_id": "atomic-T1059-001", "technique_id": "T1059.001", "tactic": "execution", "technique_name": "Encoded PowerShell Base64", "is_malicious": True, "host": "PC-02", "username": "user_dev"},
            {"case_id": "atomic-T1053-005", "technique_id": "T1053.005", "tactic": "persistence", "technique_name": "Scheduled Task Persistence", "is_malicious": True, "host": "PC-01", "username": "nguyen.an"},
            {"case_id": "atomic-T1110-001", "technique_id": "T1110.001", "tactic": "credential-access", "technique_name": "SMB Brute Force (4625)", "is_malicious": True, "host": "SRV-FILE01", "username": "admin.it"},
            {"case_id": "atomic-T1070-001", "technique_id": "T1070.001", "tactic": "defense-evasion", "technique_name": "Security Audit Log Cleared (1102)", "is_malicious": True, "host": "SRV-FILE01", "username": "admin.it"},
            {"case_id": "atomic-T1071-001", "technique_id": "T1071.001", "tactic": "command-and-control", "technique_name": "C2 Periodic HTTP Beaconing", "is_malicious": True, "host": "PC-01", "username": "nguyen.an"},
            {"case_id": "atomic-context-deviation", "technique_id": "T1059-LOL", "tactic": "defense-evasion", "technique_name": "Off-Hours Living-off-the-Land Context Deviation", "is_malicious": True, "host": "PC-01", "username": "nguyen.an"},
        ]
        ev_map = {
            "baseline-office-01": [
                {"event_id": 4688, "timestamp": datetime(2026, 12, 2, 10, 15, tzinfo=timezone.utc), "host": "PC-01", "username": "nguyen.an",
                 "fields": {"NewProcessName": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE", "ParentImage": "explorer.exe", "CommandLine": "WINWORD.EXE notes.docx"}},
            ],
            "benign-dev-getprocess": [
                {"event_id": 4688, "timestamp": datetime(2026, 12, 2, 10, 30, tzinfo=timezone.utc), "host": "PC-02", "username": "user_dev",
                 "fields": {"NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "Code.exe", "CommandLine": "Get-Process"}},
            ],
            "atomic-T1059-001": [
                {"event_id": 4688, "timestamp": datetime(2026, 12, 2, 10, 45, tzinfo=timezone.utc), "host": "PC-02", "username": "user_dev",
                 "fields": {"NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "Code.exe", "CommandLine": "powershell.exe -NoProfile -EncodedCommand UwB0AGEAcgB0AA=="}},
            ],
            "atomic-T1053-005": [
                {"event_id": 4688, "timestamp": datetime(2026, 12, 2, 2, 10, tzinfo=timezone.utc), "host": "PC-01", "username": "nguyen.an",
                 "fields": {"NewProcessName": "C:\\Windows\\System32\\schtasks.exe", "ParentImage": "cmd.exe", "CommandLine": "schtasks.exe /create /tn Updater /tr calc.exe"}},
            ],
            "atomic-T1110-001": [
                {"event_id": 4625, "timestamp": datetime(2026, 12, 2, 3, 20, tzinfo=timezone.utc), "host": "SRV-FILE01", "username": "admin.it",
                 "fields": {"IpAddress": "192.168.17.134", "TargetUserName": "admin.it"}},
            ],
            "atomic-T1070-001": [
                {"event_id": 1102, "timestamp": datetime(2026, 12, 2, 3, 25, tzinfo=timezone.utc), "host": "SRV-FILE01", "username": "admin.it",
                 "fields": {"SubjectUserName": "admin.it"}},
            ],
            "atomic-T1071-001": [
                {"event_id": 5156, "timestamp": datetime(2026, 12, 2, 2, 40, tzinfo=timezone.utc), "host": "PC-01", "username": "nguyen.an",
                 "fields": {"DestinationAddress": "45.33.32.156", "DestinationPort": "8000"}},
            ],
            "atomic-context-deviation": [
                {"event_id": 4688, "timestamp": datetime(2026, 12, 2, 2, 50, tzinfo=timezone.utc), "host": "PC-01", "username": "nguyen.an",
                 "fields": {"NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "ParentImage": "wmiprvse.exe", "CommandLine": "Get-ChildItem C:\\Users"}},
            ],
        }
        bench = SigmaBenchmark(profiler=profiler, ueba_scorer=UEBAScorer(profiler=profiler, threshold=60), explainer=ExplainerAgent())
        res = bench.run_benchmark(cases, ev_map)

        # Attach tactic info to comparison_table rows
        tactic_map = {c["case_id"]: c["tactic"] for c in cases}
        for row in res.get("comparison_table", []):
            row["tactic"] = tactic_map.get(row["case_id"], "unknown")

        res["source"] = "Live SigmaBenchmark Engine (14 Sigma Rules vs UEBA Profiler)"
        res["source_status"] = "synthetic_calibrated"
        comp_file = self.project_root / "comparison_sigma_vs_ueba.json"
        if comp_file.is_file():
            try:
                raw_file = json.loads(comp_file.read_text(encoding="utf-8"))
                res["evtx_file_status"] = raw_file.get("status")
                res["evtx_file_reason"] = raw_file.get("reason")
            except Exception:
                pass
        return res

    def get_evaluation_summary(self) -> dict[str, Any]:
        with self._lock:
            if self.last_report is None:
                # Auto-generate once if no report exists yet so benchmark screen is immediately rich
                pass
            if self._cached_comparison is None:
                try:
                    self._cached_comparison = self._compute_three_way_benchmark()
                except Exception as exc:
                    self._cached_comparison = {"error": str(exc), "comparison_table": []}

            report_dict = self.last_report.to_dict() if self.last_report else None
            report_text = format_report_text(self.last_report) if self.last_report else ""
            sample_detections = list(self.last_report.sample_detections) if self.last_report else []
            return {
                "report": report_dict,
                "report_text": report_text,
                "sample_detections": sample_detections,
                "comparison": self._cached_comparison,
                "scenarios": [
                    {
                        "key": s.key,
                        "code": s.code,
                        "title": s.title,
                        "short_name": s.short_name,
                        "mitre_ids": list(s.mitre_ids),
                        "accent_color": s.accent_color,
                    }
                    for s in SCENARIO_CATALOG
                ],
            }

    def run_bridge_evaluate(self) -> dict[str, Any]:
        script = self.harness_dir / "bridge_evaluate.py"
        if not script.is_file():
            script = self.project_root / "bridge_evaluate.py"
        env = os.environ.copy()
        pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{pp}" if pp else str(SRC_DIR)
        env["PYTHONIOENCODING"] = "utf-8"

        self._append_log("BENCHMARK", f"[►] Chạy {script.name} đối chiếu EVTX thực tế...")
        res = subprocess.run(
            [sys.executable, str(script)],
            cwd=str(self.project_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=60.0,
        )
        out = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        for line in out.splitlines()[:80]:
            self._append_log("BENCHMARK", line, level="info" if res.returncode == 0 else "warn")

        with self._lock:
            self._cached_comparison = None
        summary = self.get_evaluation_summary()
        summary["bridge_returncode"] = res.returncode
        summary["bridge_output"] = out
        return summary

    # ------------------------------------------------------------------
    # XML & Payload Lab
    # ------------------------------------------------------------------
    def list_xml_records(
        self,
        *,
        event_id: str | None = None,
        only_malicious: bool = False,
        search: str = "",
        limit: int = 250,
    ) -> dict[str, Any]:
        with self._lock:
            self._load_records_from_disk_if_empty()
            records = list(self.last_records)

        if not records:
            # Generate lightweight initial records on first inspect
            self.generate_and_evaluate(campaigns_per_scenario=2, benign_count=40, fp_noise_count=5)
            with self._lock:
                records = list(self.last_records)

        q = (search or "").strip().lower()
        eid_filter = (event_id or "").strip()
        filtered: list[dict[str, Any]] = []
        eid_counts: Counter[str] = Counter()

        for idx, rec in enumerate(records):
            parsed = parse_xml_event_string(rec.xml)
            eid_str = str(parsed.event_id) if parsed and parsed.event_id else ""
            if eid_str:
                eid_counts[eid_str] += 1

            if only_malicious and not rec.is_malicious:
                continue
            if eid_filter and eid_filter != "ALL" and eid_str != eid_filter:
                continue
            if q:
                blob = f"{eid_str} {rec.event_id} {rec.scenario} {rec.mitre_technique_id or ''} {rec.xml}".lower()
                if q not in blob:
                    continue

            if len(filtered) < limit:
                filtered.append({
                    "index": idx,
                    "record_id": rec.event_id,
                    "event_id": eid_str or "?",
                    "timestamp": rec.timestamp.isoformat(),
                    "is_malicious": rec.is_malicious,
                    "expected_signal": rec.expected_signal,
                    "mitre_technique_id": rec.mitre_technique_id or "—",
                    "mitre_tactic": rec.mitre_tactic or "—",
                    "scenario": rec.scenario,
                    "expected_rule_ids": rec.expected_rule_ids,
                })

        return {
            "total_records": len(records),
            "shown": len(filtered),
            "event_id_counts": dict(eid_counts),
            "records": filtered,
            "xml_path": str(self.last_xml_path) if self.last_xml_path else None,
            "jsonl_path": str(self.last_jsonl_path) if self.last_jsonl_path else None,
        }

    def inspect_xml_record(self, *, index: int | None = None, raw_xml: str | None = None) -> dict[str, Any]:
        xml_str = raw_xml
        meta: dict[str, Any] = {}
        with self._lock:
            self._load_records_from_disk_if_empty()
            if xml_str is None and index is not None:
                if not (0 <= index < len(self.last_records)):
                    raise IndexError(f"Record index {index} out of range")
                rec = self.last_records[index]
                xml_str = rec.xml
                meta = rec.to_jsonl_dict()
                meta["timestamp"] = rec.timestamp.isoformat()

        if not xml_str:
            raise ValueError("Cần cung cấp index hoặc raw_xml để soi XML.")

        pretty_xml = xml_str.replace("><", ">\n  <")
        parsed = parse_xml_event_string(xml_str)
        parsed_fields = {}
        if parsed:
            parsed_fields = {
                "event_id": parsed.event_id,
                "provider": parsed.provider,
                "computer": parsed.computer,
                "username": parsed.username,
                "source_ip": parsed.source_ip,
                "timestamp": parsed.timestamp.isoformat(),
                "fields": dict(parsed.data),
            }
        return {
            "xml": xml_str,
            "pretty_xml": pretty_xml,
            "parsed": parsed_fields,
            "metadata": meta,
        }

    # ------------------------------------------------------------------
    # Atomic & Handoff Verification
    # ------------------------------------------------------------------
    def list_atomic_and_handoff(self) -> dict[str, Any]:
        artifacts_dir = self.harness_dir / "artifacts"
        meta_dir = artifacts_dir / "metadata"
        gt_file = meta_dir / "red_ground_truth.json"
        cases_file = meta_dir / "cases.jsonl"

        cases_by_id: dict[str, dict[str, Any]] = {}
        if cases_file.is_file():
            for line in cases_file.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    try:
                        c = json.loads(line)
                        cases_by_id[c["case_id"]] = c
                    except Exception:
                        pass
        if gt_file.is_file():
            try:
                for c in json.loads(gt_file.read_text(encoding="utf-8")):
                    cases_by_id.setdefault(c["case_id"], {}).update(c)
            except Exception:
                pass

        handoff_rows: list[dict[str, Any]] = []
        pass_count = 0
        missing_count = 0
        tampered_count = 0

        for cid, case in cases_by_id.items():
            hash_csv = artifacts_dir / "hashes" / f"{cid}.csv"
            tech_id = case.get("technique_id") or "BASELINE"
            start_ts = case.get("start_timestamp_utc") or case.get("start_utc") or ""
            end_ts = case.get("end_timestamp_utc") or case.get("end_utc") or ""
            kind_val = case.get("kind") or ("baseline" if "baseline" in cid else "atomic")

            status = "PASS"
            files_checked = 0
            detail = "SHA-256 verified"

            if not hash_csv.is_file():
                status = "MISSING"
                detail = f"Thiếu file hashes/{cid}.csv"
                missing_count += 1
            else:
                with hash_csv.open("r", encoding="utf-8") as hf:
                    for row in csv.DictReader(hf):
                        evtx_path = Path(row.get("Path", ""))
                        if not evtx_path.is_file():
                            alt = artifacts_dir / kind_val / cid / evtx_path.name
                            if not alt.is_file():
                                alt = artifacts_dir / ("baseline" if "baseline" in cid else "atomic") / cid / evtx_path.name
                            evtx_path = alt
                        if not evtx_path.is_file():
                            status = "MISSING"
                            detail = f"Thiếu EVTX trên máy (có hash manifest): {Path(row.get('Path', '')).name}"
                        else:
                            files_checked += 1
                            actual = _sha256_file(evtx_path)
                            if actual != row.get("Hash", ""):
                                status = "TAMPERED"
                                detail = f"Hash mismatch: {evtx_path.name}"
                                break
                if status == "PASS" and files_checked == 0:
                    status = "MISSING"
                    detail = "Hash CSV rỗng"
                if status == "PASS":
                    pass_count += 1
                elif status == "MISSING":
                    missing_count += 1
                else:
                    tampered_count += 1

            handoff_rows.append({
                "case_id": cid,
                "technique_id": tech_id,
                "tactic": case.get("tactic") or kind_val,
                "expected_detected": bool(case.get("expected_detected", False)),
                "hash_csv": f"hashes/{cid}.csv",
                "hash_csv_exists": hash_csv.is_file(),
                "files_checked": files_checked,
                "status": status,
                "detail": detail,
                "time_window": f"{start_ts} -> {end_ts}".strip(" ->"),
            })

        # Approved Atomic tests list from TECHNIQUE_CATALOG (excluding baseline/ContextDev)
        atomic_tests = [
            {
                "case_id": t.case_id,
                "technique_id": t.technique_id,
                "tactic": t.tactic,
                "name": t.name,
                "expected_events": list(t.expected_events),
                "ps_command": f".\\scripts\\run_approved_atomic.ps1 -CaseId {t.case_id} -TechniqueId {t.technique_id} -TestNumbers 1 -Approved",
            }
            for t in TECHNIQUE_CATALOG
            if t.step_id not in ("baseline", "ContextDev")
        ]

        scripts_status = {
            name: (SCRIPTS_DIR / name).is_file()
            for name in (
                "preflight.ps1",
                "run_approved_atomic.ps1",
                "collect_windows_logs.ps1",
                "run_sigma_on_evtx.ps1",
                "validate_handoff.ps1",
            )
        }
        scripts_status["validate_handoff.py"] = (self.harness_dir / "validate_handoff.py").is_file()
        scripts_status["forward_logs_to_blueteam.ps1"] = (TOOLS_DIR / "forward_logs_to_blueteam.ps1").is_file()

        return {
            "artifacts_dir": str(artifacts_dir),
            "gt_exists": gt_file.is_file(),
            "cases_exists": cases_file.is_file(),
            "summary": {
                "total_cases": len(handoff_rows),
                "pass": pass_count,
                "missing": missing_count,
                "tampered": tampered_count,
            },
            "handoff_cases": handoff_rows,
            "atomic_tests": atomic_tests,
            "scripts": scripts_status,
            "atomic_running": self._atomic_running,
        }

    def run_preflight(self) -> dict[str, Any]:
        script = SCRIPTS_DIR / "preflight.ps1"
        if not script.is_file():
            raise FileNotFoundError(f"Không tìm thấy {script}")
        self._append_log("ATOMIC", "[►] Chạy scripts/preflight.ps1 kiểm tra 4 kênh log Windows...")
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
            cwd=str(self.project_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30.0,
        )
        out = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        for line in out.splitlines():
            self._append_log("ATOMIC", line)
        return {"returncode": res.returncode, "output": out}

    def run_validate_handoff(self) -> dict[str, Any]:
        script = self.harness_dir / "validate_handoff.py"
        if not script.is_file():
            raise FileNotFoundError(f"Không tìm thấy {script}")
        self._append_log("HANDOFF", "[►] Chạy validate_handoff.py kiểm tra toàn vẹn SHA-256...")
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        res = subprocess.run(
            [sys.executable, str(script)],
            cwd=str(self.harness_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=30.0,
        )
        out = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        for line in out.splitlines():
            self._append_log("HANDOFF", line)
        return {"returncode": res.returncode, "passed": res.returncode == 0, "output": out}

    def run_export_blue_handoff(self) -> dict[str, Any]:
        script = self.harness_dir / "export_blue_handoff.py"
        if not script.is_file():
            raise FileNotFoundError(f"Không tìm thấy {script}")
        out_jsonl = self.harness_dir / "artifacts" / "metadata" / "blue_handoff_cases.jsonl"
        self._append_log("HANDOFF", "[►] Chạy export_blue_handoff.py đóng gói blue_handoff_cases.jsonl...")
        env = os.environ.copy()
        pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{pp}" if pp else str(SRC_DIR)
        env["PYTHONIOENCODING"] = "utf-8"
        res = subprocess.run(
            [sys.executable, str(script), "--output", str(out_jsonl)],
            cwd=str(self.harness_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=60.0,
        )
        out = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        for line in out.splitlines():
            self._append_log("HANDOFF", line, level="success" if res.returncode == 0 else "warn")
        return {
            "returncode": res.returncode,
            "passed": res.returncode == 0,
            "output": out,
            "output_path": str(out_jsonl),
            "exists": out_jsonl.is_file(),
        }

    def run_atomic_test(
        self,
        *,
        case_id: str,
        technique_id: str,
        test_numbers: list[int] | None = None,
        approved: bool = False,
    ) -> dict[str, Any]:
        if not approved:
            raise PermissionError("Phải xác nhận phê duyệt (-Approved) trước khi chạy Invoke-Atomic.")
        script = SCRIPTS_DIR / "run_approved_atomic.ps1"
        if not script.is_file():
            raise FileNotFoundError(f"Không tìm thấy {script}")
        nums = ",".join(str(int(n)) for n in (test_numbers or [1]))
        artifacts_root = self.harness_dir / "artifacts"
        metadata_path = artifacts_root / "metadata" / "cases.jsonl"
        cmd = [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
            "-CaseId",
            case_id,
            "-TechniqueId",
            technique_id,
            "-TestNumbers",
            nums,
            "-OutputRoot",
            str(artifacts_root),
            "-MetadataPath",
            str(metadata_path),
            "-Approved",
        ]
        self._append_log("ATOMIC", f"[►] Chạy Atomic Test: {technique_id} ({case_id})")
        with self._lock:
            self._atomic_running = True

        def _worker() -> None:
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(self.project_root),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                with self._lock:
                    self._atomic_proc = proc
                assert proc.stdout is not None
                for line in proc.stdout:
                    self._append_log("ATOMIC", line.rstrip())
                rc = proc.wait()
                self._append_log("ATOMIC", f"✓ Atomic test {case_id} hoàn tất (rc={rc}).", level="success" if rc == 0 else "warn")
                self._emit("atomic_done", {"case_id": case_id, "returncode": rc})
            finally:
                with self._lock:
                    self._atomic_running = False
                    self._atomic_proc = None

        self._executor.submit(_worker)
        return {"started": True, "case_id": case_id, "technique_id": technique_id}

    # ------------------------------------------------------------------
    # Clean Shutdown
    # ------------------------------------------------------------------
    def shutdown(self) -> None:
        self.stop_campaign()
        self.stop_forwarder()
        with self._lock:
            proc = self._atomic_proc
            self._atomic_proc = None
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
        self._executor.shutdown(wait=False, cancel_futures=True)
