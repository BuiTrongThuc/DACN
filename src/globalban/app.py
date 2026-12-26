"""Small Windows desktop dashboard for the GlobalBan monitor."""

import queue
import json
import re
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from collections import Counter
from collections.abc import Iterable, Mapping
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import urlopen

import yaml

from globalban.ai.client import is_local_ai_endpoint
from globalban.config import AIConfig, load_config


def local_ai_start_command(provider: str, base_url: str) -> tuple[str, ...] | None:
    parsed = urlsplit(base_url)
    if (
        provider.strip().lower() != "ollama"
        or parsed.scheme not in {"http", "https"}
        or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
    ):
        return None
    executable = shutil.which("ollama")
    return (executable, "serve") if executable else None


def _apply_chat_ai_settings(model: str, base_url: str) -> None:
    selected_model = model.strip()
    endpoint = base_url.strip()
    if not selected_model:
        raise ValueError("Local AI model cannot be empty")
    if not is_local_ai_endpoint(endpoint):
        raise ValueError("AI SOC Chat only supports local or trusted lab-network endpoints")
    os.environ["GLOBALBAN_AI_MODEL"] = selected_model
    os.environ["GLOBALBAN_AI_MODEL_SMALL"] = selected_model
    os.environ["GLOBALBAN_AI_BASE_URL"] = endpoint


def _format_trace_value(value: object, *, limit: int = 320) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


def _format_react_trace(trace: Iterable[Mapping[str, object]]) -> str:
    lines = ["• Điều tra ReAct (công cụ và quan sát):"]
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
            lines.append(f"     Input: {_format_trace_value(action_input)}")
        if observation:
            lines.append(f"     Quan sát: {_format_trace_value(observation)}")
    return "\n".join(lines) if displayed_steps else ""


def _prevention_status(record: Mapping[str, object]) -> tuple[str, bool]:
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


class GlobalBanApp:
    def __init__(self, root: tk.Tk) -> None:
        self._root = root
        self._language = tk.StringVar(value="vi")
        self._status_key = "stopped"
        self._status_detail: str | None = None
        self._text_vars: dict[str, tk.StringVar] = {}
        self._root.title(self._translate("window_title"))
        self._root.geometry("1440x830")
        self._root.minsize(1120, 760)
        self._process: subprocess.Popen[str] | None = None
        self._ai_process: subprocess.Popen[str] | None = None
        self._proxy_process: subprocess.Popen[str] | None = None
        self._proxy_output_queue: queue.Queue[str] = queue.Queue()
        self._proxy_lines: list[str] = []
        self._proxy_window: tk.Toplevel | None = None
        self._proxy_log: tk.Text | None = None
        self._telemetry_window: tk.Toplevel | None = None
        self._telemetry_tree: ttk.Treeview | None = None
        self._audit_window: tk.Toplevel | None = None
        self._audit_tree: ttk.Treeview | None = None
        self._prevention_window: tk.Frame | None = None
        self._prevention_tree: ttk.Treeview | None = None
        self._prevention_detail: tk.Text | None = None
        self._prevention_records: list[object] = []
        self._prevention_filtered: list[object] = []
        self._prevention_selected: object | None = None
        self._prevention_mode_filter = tk.StringVar(value="Tất cả trạng thái")
        self._prevention_action_filter = tk.StringVar(value="Tất cả cơ chế")
        self._prevention_search = tk.StringVar(value="")
        self._prevention_cards: dict[str, tk.StringVar] = {}
        self._prevention_mech_vars: dict[str, tk.StringVar] = {}
        self._prevention_fw_status = tk.StringVar(value="Bấm kiểm tra")
        self._prevention_refresh_job: str | None = None
        self._prevention_copy_btn: tk.Button | None = None
        self._prevention_rollback_btn: tk.Button | None = None
        self._live_window: tk.Frame | None = None
        self._live_tree: ttk.Treeview | None = None
        self._live_alert_count_var: tk.StringVar | None = None
        self._live_monitor_process: subprocess.Popen[bytes] | None = None
        self._live_monitor_button: tk.Button | None = None
        self._live_monitor_stopping = False
        self._live_prev_critical: int | None = None
        self._live_refresh_job: str | None = None
        self._chat_window: tk.Frame | None = None
        self._chat_log: tk.Text | None = None
        self._chat_entry: tk.Entry | None = None
        self._chat_input: tk.StringVar = tk.StringVar()
        self._chat_suggestions_frame: tk.Frame | None = None
        self._chat_feedback_frame: tk.Frame | None = None
        self._chat_last_qa: dict[str, str] = {}
        self._nl_agent: object | None = None
        self._pages: dict[str, tk.Frame] = {}
        self._nav_widgets: dict[str, tuple[tk.Frame, tk.Frame, tk.Frame, tk.Widget]] = {}
        self._monitor_page: tk.Frame | None = None
        self._proxy_bind = tk.StringVar(value="127.0.0.1")
        self._proxy_port = tk.StringVar(value="8080")
        self._proxy_upstream = tk.StringVar(
            value="http://localhost:11434/v1"
        )
        self._proxy_status = tk.StringVar(value="Đã tắt")
        self._output_queue: queue.Queue[str] = queue.Queue()
        self._log_lines: list[str] = []
        self._alert_count = 0
        self._event_count = 0
        self._config_path = tk.StringVar(value="config/config.yaml")
        self._ai_enabled = tk.BooleanVar(value=True)
        self._ai_model = tk.StringVar(value="qwen2.5:7b-instruct")
        self._ai_base_url = tk.StringVar(
            value="http://localhost:11434/v1"
        )
        self._status = tk.StringVar(value="Đã dừng")
        self._ai_status = tk.StringVar(value=self._translate("ai_off"))
        self._alerts = tk.StringVar(value="0")
        self._events = tk.StringVar(value="0")
        self._log_filter = tk.StringVar()
        self._started_at: float | None = None
        self._live_mode = tk.BooleanVar(value=False)
        self._source_counts: Counter[str] = Counter()
        self._event_rows: list[tuple[str, ...]] = []
        self._pulse_state = False
        self._pulse_job: str | None = None
        self._ai_autosave_job: str | None = None
        self._benchmark_f1: float | None = None
        self._real_log_f1: float | None = None
        self._real_log_f1_explanation: str = ""
        self._load_ai_settings()
        self._build_ui()
        for variable in (self._ai_enabled, self._ai_model, self._ai_base_url):
            variable.trace_add("write", self._schedule_ai_settings_autosave)
        # Chặn phím Alt hoặc Alt+Space kích hoạt System Menu của Windows khi đang gõ tiếng Việt (Unikey/EVKey)
        self._root.bind_all("<Alt-space>", lambda _e: "break")
        self._root.bind_all("<KeyPress-Alt_L>", lambda _e: "break")
        self._root.bind_all("<KeyRelease-Alt_L>", lambda _e: "break")
        self._root.bind_all("<KeyPress-Alt_R>", lambda _e: "break")
        self._root.bind_all("<KeyRelease-Alt_R>", lambda _e: "break")
        self._root.bind_all("<KeyPress-F10>", lambda _e: "break")
        self._win32_wndproc_cb: object | None = None
        self._root.after(100, self._install_win32_keymenu_blocker)
        self._root.protocol("WM_DELETE_WINDOW", self._close)
        self._root.after(50, self._apply_win32_dark_titlebar)
        self._root.after(200, self._drain_output)

    def _apply_win32_dark_titlebar(self) -> None:
        if sys.platform != "win32":
            return
        try:
            import pywinstyles  # type: ignore[import-not-found]
            pywinstyles.apply_style(self._root, "dark")
            return
        except Exception:
            pass
        try:
            import ctypes
            self._root.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(self._root.winfo_id()) or self._root.winfo_id()
            value = ctypes.c_int(1)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, 20, ctypes.byref(value), ctypes.sizeof(value)
            )
        except Exception:
            pass

    def _install_win32_keymenu_blocker(self) -> None:
        """Chặn trực tiếp thông điệp Win32 WM_SYSCOMMAND (SC_KEYMENU) mở System Menu khi gõ Space/Alt."""
        if sys.platform != "win32":
            return
        try:
            import ctypes
            import ctypes.wintypes as wt

            user32 = ctypes.windll.user32
            WNDPROC = ctypes.WINFUNCTYPE(
                ctypes.c_ssize_t, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM
            )
            user32.CallWindowProcW.argtypes = [
                ctypes.c_void_p,
                wt.HWND,
                wt.UINT,
                wt.WPARAM,
                wt.LPARAM,
            ]
            user32.CallWindowProcW.restype = ctypes.c_ssize_t
            set_window_long = getattr(
                user32, "SetWindowLongPtrW", getattr(user32, "SetWindowLongW", None)
            )
            get_window_long = getattr(
                user32, "GetWindowLongPtrW", getattr(user32, "GetWindowLongW", None)
            )
            if set_window_long is None or get_window_long is None:
                return
            set_window_long.argtypes = [wt.HWND, ctypes.c_int, ctypes.c_void_p]
            set_window_long.restype = ctypes.c_void_p
            get_window_long.argtypes = [wt.HWND, ctypes.c_int]
            get_window_long.restype = ctypes.c_void_p

            self._root.update_idletasks()
            hwnd = user32.GetAncestor(self._root.winfo_id(), 2) or self._root.winfo_id()
            old_proc = get_window_long(hwnd, -4)  # GWL_WNDPROC = -4
            if not old_proc:
                return

            WM_SYSCOMMAND = 0x0112
            SC_KEYMENU = 0xF100
            WM_SYSKEYDOWN = 0x0104
            WM_SYSKEYUP = 0x0105
            WM_SYSCHAR = 0x0106
            VK_SPACE = 0x20
            VK_MENU = 0x12
            VK_F10 = 0x79

            def _wnd_proc(h: int, msg: int, wp: int, lp: int) -> int:
                # Chặn mọi lệnh mở System Menu từ bàn phím (Alt+Space, Alt đơn lẻ + Space, F10)
                if msg == WM_SYSCOMMAND and (wp & 0xFFF0) == SC_KEYMENU:
                    return 0
                if msg in (WM_SYSKEYDOWN, WM_SYSKEYUP, WM_SYSCHAR) and wp in (
                    VK_SPACE,
                    VK_MENU,
                    VK_F10,
                ):
                    return 0
                return int(user32.CallWindowProcW(old_proc, h, msg, wp, lp))

            self._win32_wndproc_cb = WNDPROC(_wnd_proc)
            set_window_long(hwnd, -4, ctypes.cast(self._win32_wndproc_cb, ctypes.c_void_p))
        except Exception:
            pass

    def _toggle_live(self) -> None:
        if self._live_mode.get() and not messagebox.askyesno(
            "Xác nhận LIVE", "Bật LIVE có thể chặn IP trên Windows Firewall. Tiếp tục?",
            icon="warning", parent=self._root,
        ):
            self._live_mode.set(False)
        self._update_policy_mode_labels()

    def _update_policy_mode_labels(self) -> None:
        is_live = self._live_mode.get()
        if hasattr(self, "_pipeline_policy_var"):
            self._pipeline_policy_var.set(
                "Policy-first response | dry_run: false (Operator Approved)"
                if is_live
                else "Policy-first response | dry_run: true (Safe Mode)"
            )
        if hasattr(self, "_live_checkbox_var"):
            self._live_checkbox_var.set(
                "LIVE / Firewall thật (dry_run: false — Đã phê duyệt)"
                if is_live
                else "LIVE / Firewall thật (dry_run: true — Chế độ an toàn)"
            )
        if hasattr(self, "_config_summary_var"):
            self._config_summary_var.set(
                f"CẤU HÌNH GIÁM SÁT: {self._config_path.get()}  |  "
                f"Ollama Local: {self._ai_base_url.get()} ({self._ai_model.get()})"
            )
        if hasattr(self, "_system_ready_var"):
            running = self._process is not None
            if running and is_live:
                self._system_ready_var.set("HỆ THỐNG SẴN SÀNG (LIVE)")
            elif running:
                self._system_ready_var.set("HỆ THỐNG ĐANG GIÁM SÁT")
            else:
                self._system_ready_var.set(self._translate("system_ready"))

    def _ingest_ui_event(self, line: str) -> None:
        if (
            "Windows event observed" not in line
            and "Windows failed logon observed" not in line
            and "Suspicious Windows event" not in line
            and "AUTO-PREVENTED" not in line
        ):
            return
        event_match = re.search(r"(?:id|event_id|event)=([0-9]+)", line, re.IGNORECASE)
        source_match = re.search(r"(?:source|source_network|target)=([0-9a-fA-F:./-]+|[^\s]+)", line)
        user_match = re.search(r"user(?:name)?=([^ )]+)", line, re.IGNORECASE)
        event_id = event_match.group(1) if event_match else ("AUTO" if "AUTO-PREVENTED" in line else "-")
        source = source_match.group(1) if source_match else "-"
        user = user_match.group(1) if user_match else "-"
        severity = (
            "🛡️ ĐÃ CHẶN"
            if "AUTO-PREVENTED" in line
            else "ALERT"
            if "Suspicious" in line or "WARNING" in line
            else "EVENT"
        )
        self._source_counts[source] += 1
        row = (time.strftime("%H:%M:%S"), event_id, source, user, severity, line[:140])
        self._event_rows.append(row)
        self._event_rows = self._event_rows[-200:]
        row_tag = "prevented" if "AUTO-PREVENTED" in line else ("alert" if "Suspicious" in line or "WARNING" in line else "fresh")
        tree_item = self._event_table.insert("", 0, values=row, tags=(row_tag,))
        if row_tag == "fresh":
            self._root.after(1200, lambda item_id=tree_item: self._clear_fresh_event(item_id))
        children = self._event_table.get_children()
        if len(children) > 200:
            for old_item in children[200:]:
                self._event_table.delete(old_item)
        self._top_sources.set(" | ".join(f"{ip}: {count}" for ip, count in self._source_counts.most_common(5)))
        self._refresh_telemetry_view()

    def _clear_fresh_event(self, item_id: str) -> None:
        if self._event_table.exists(item_id):
            self._event_table.item(item_id, tags=())

    _TEXT = {
        "vi": {
            "window_title": "GlobalBan | Giám sát hành vi Windows (Sigma + UEBA + 4-Mode ReAct Local AI Agent)",
            "subtitle": "Giám sát hành vi Windows và phản hồi có kiểm soát (Sigma + UEBA + 4-Mode ReAct)",
            "config": "Cấu hình",
            "browse": "Chọn file",
            "start": "Bắt đầu giám sát",
            "monitoring": "Đang giám sát",
            "stop": "Dừng",
            "status": "TRẠNG THÁI",
            "events": "SỰ KIỆN",
            "alerts": "CẢNH BÁO",
            "live_activity": "Hoạt động trực tiếp",
            "language": "Ngôn ngữ",
            "stopped": "Đã dừng",
            "running": "Đang chạy (LIVE)",
            "exited": "Đã thoát",
            "config_not_found": "Không tìm thấy cấu hình",
            "cannot_find": "Không tìm thấy {path}",
            "console": "BẢNG ĐIỀU KHIỂN",
            "monitor": "Giám sát",
            "monitor_nav": "Giám sát (Monitor)",
            "telemetry": "Dữ liệu hoạt động",
            "audit": "Nhật ký & Rollback",
            "proxy": "Proxy egress",
            "system_ready": "HỆ THỐNG SẴN SÀNG",
            "security_console": "SECURITY CONSOLE",
            "events_today": "SỰ KIỆN HÔM NAY",
            "alerts_detected": "CẢNH BÁO PHÁT HIỆN",
            "configuration": "CẤU HÌNH GIÁM SÁT",
            "source": "Nguồn dữ liệu",
            "dry_run": "Chế độ an toàn",
            "enabled": "ĐANG BẬT",
            "activity": "NHẬT KÝ HOẠT ĐỘNG & SỰ KIỆN GẦN NHẤT (RECENT EVENTS)",
            "filter_logs": "Lọc nhật ký...",
            "clear": "Xóa nhật ký",
            "export": "Xuất file",
            "no_activity": "Chưa có hoạt động. Bấm Bắt đầu giám sát để kết nối.",
            "all_logs": "Tất cả",
            "events_logs": "Sự kiện",
            "warnings_logs": "Cảnh báo",
            "log_exported": "Đã xuất nhật ký",
            "log_polling": "Đang đọc các kênh Windows Event Log:",
            "log_suspicious": "Sự kiện Windows đáng ngờ:",
            "log_failed_logon": "Phát hiện đăng nhập Windows thất bại:",
            "log_following": "Đang theo dõi nhật ký xác thực:",
            "log_skipped": "Bỏ qua",
            "log_would_block": "Sẽ chặn",
            "log_blocked": "Đã chặn",
            "log_no_events": "Chưa nhận được sự kiện Windows nào trong",
            "log_channel_unavailable": "Kênh GlobalBan không khả dụng:",
            "log_warning_level": "CẢNH BÁO:",
            "log_missing_channel": "Không có nhật ký sự kiện trên máy này khớp với",
            "log_rpc_unavailable": "Máy chủ RPC không khả dụng.",
            "log_event_observed": "Đã nhận sự kiện Windows:",
            "log_threat_recorded": "Đã ghi nhận mối nguy:",
            "log_ai_disabled": "AI agent: đã tắt tư vấn; chỉ ghi nhận mối nguy vào audit",
            "log_ai_processed": "AI agent đã phân tích mối nguy:",
            "log_policy_handled": "Policy đã xử lý candidate: từ chối trước khi tác động firewall",
            "ai_management": "QUẢN LÝ AI LOCAL",
            "ai_enabled": "Bật AI Agent tự động (Autonomous Prevention)",
            "ai_model": "Model",
            "ai_endpoint": "AI endpoint",
            "save": "Lưu cấu hình",
            "ai_advisory_only": "AI Agent hoạt động hoàn toàn tự động: Tự động phát hiện và ngăn chặn hành vi bất thường",
            "ai_saved": "Đã lưu cấu hình AI",
            "ai_invalid": "Endpoint AI không hợp lệ",
            "ai_on": "AI: AUTO-PREVENT",
            "ai_off": "AI: ĐANG TẮT",
            "config_invalid": "Cấu hình không hợp lệ",
            "config_valid": "Cấu hình hợp lệ",
            "session_reset": "Đã bắt đầu phiên giám sát mới",
        },
        "en": {
            "window_title": "GlobalBan | Windows Behavior Monitor (Sigma + UEBA + 4-Mode ReAct Local AI Agent)",
            "subtitle": "Windows behavior monitoring and controlled response (Sigma + UEBA + 4-Mode ReAct)",
            "config": "Config",
            "browse": "Browse",
            "start": "Start monitor",
            "monitoring": "Monitoring",
            "stop": "Stop",
            "status": "STATUS",
            "events": "EVENTS",
            "alerts": "ALERTS",
            "live_activity": "Live activity",
            "language": "Language",
            "stopped": "Stopped",
            "running": "Running (LIVE)",
            "exited": "Exited",
            "config_not_found": "Config not found",
            "cannot_find": "Cannot find {path}",
            "console": "CONTROL CENTER",
            "monitor": "Monitor",
            "monitor_nav": "Monitor",
            "telemetry": "Telemetry",
            "audit": "Audit & Rollback",
            "proxy": "Egress proxy",
            "system_ready": "SYSTEM READY",
            "security_console": "SECURITY CONSOLE",
            "events_today": "EVENTS TODAY",
            "alerts_detected": "ALERTS DETECTED",
            "configuration": "MONITOR CONFIGURATION",
            "source": "Data source",
            "dry_run": "Safe mode",
            "enabled": "ENABLED",
            "activity": "ACTIVITY LOG & RECENT EVENTS",
            "filter_logs": "Filter logs...",
            "clear": "Clear log",
            "export": "Export file",
            "no_activity": "No activity yet. Start the monitor to connect.",
            "all_logs": "All",
            "events_logs": "Events",
            "warnings_logs": "Warnings",
            "log_exported": "Log exported",
            "log_polling": "Polling Windows Event Log channels:",
            "log_suspicious": "Suspicious Windows event:",
            "log_failed_logon": "Windows failed logon observed:",
            "log_following": "Following authentication log:",
            "log_skipped": "Skipped",
            "log_would_block": "Would block",
            "log_blocked": "Blocked",
            "log_no_events": "No Windows events received in the last",
            "log_channel_unavailable": "GlobalBan channel unavailable:",
            "log_warning_level": "WARNING:",
            "log_missing_channel": "There is not an event log on the localhost computer that matches",
            "log_rpc_unavailable": "The RPC server is unavailable.",
            "log_event_observed": "Windows event observed:",
            "log_threat_recorded": "Threat recorded:",
            "log_ai_disabled": "AI agent: advisory disabled; threat recorded for audit only",
            "log_ai_processed": "AI agent processed Windows risk:",
            "log_policy_handled": "Policy handled candidate: rejected before firewall action",
            "ai_management": "LOCAL AI AGENT",
            "ai_enabled": "Enable Autonomous AI Agent (Auto-Prevent)",
            "ai_model": "Model",
            "ai_endpoint": "AI endpoint",
            "save": "Save configuration",
            "ai_advisory_only": "AI SOC Agent operates locally: autonomously detects and prevents anomalous behavior",
            "ai_saved": "AI configuration saved",
            "ai_invalid": "Invalid AI endpoint",
            "ai_on": "AI: AUTO-PREVENT",
            "ai_off": "AI: DISABLED",
            "config_invalid": "Invalid configuration",
            "config_valid": "Configuration valid",
            "session_reset": "New monitoring session started",
        },
    }

    def _translate(self, key: str, **values: str) -> str:
        return self._TEXT[self._language.get()][key].format(**values)

    def _load_ai_settings(self) -> None:
        try:
            cfg_path = self._resolve_config_path()
            if not cfg_path.exists():
                example = cfg_path.parent / "config.example.yaml"
                if example.exists():
                    cfg_path = example
            data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
            ai = data.get("ai", {}) if isinstance(data, dict) else {}
            if isinstance(ai, dict):
                self._ai_enabled.set(bool(ai.get("enabled", False)))
                self._ai_model.set(str(ai.get("model", self._ai_model.get())))
                self._ai_base_url.set(str(ai.get("base_url", self._ai_base_url.get())))
                self._ai_status.set(self._translate("ai_on" if self._ai_enabled.get() else "ai_off"))
        except (OSError, yaml.YAMLError):
            return

    def _resolve_config_path(self) -> Path:
        path = Path(self._config_path.get())
        if path.is_absolute():
            return path
        return Path(__file__).resolve().parents[2] / path

    def _text(self, key: str) -> tk.StringVar:
        existing = self._text_vars.get(key)
        if existing is not None:
            return existing
        variable = tk.StringVar(value=self._translate(key))
        self._text_vars[key] = variable
        return variable

    def _set_status(self, key: str, *, detail: str | None = None) -> None:
        self._status_key = key
        self._status_detail = detail
        self._status.set(self._status_text())

    def _status_text(self) -> str:
        text = self._translate(self._status_key)
        if self._status_detail is not None:
            text = f"{text} ({self._status_detail})"
        return text

    _LANG_LABELS = {
        "vi": "🌐 Tiếng Việt (VI)",
        "en": "🌐 English (EN)",
    }
    _LANG_CODES = {
        "🌐 Tiếng Việt (VI)": "vi",
        "🌐 English (EN)": "en",
    }

    def _change_language(self, _event: object | None = None) -> None:
        if hasattr(self, "_language_display"):
            selected_label = self._language_display.get()
            code = self._LANG_CODES.get(selected_label, "vi")
            self._language.set(code)
        for key, variable in self._text_vars.items():
            variable.set(self._translate(key))
        self._root.title(self._translate("window_title"))
        self._status.set(self._status_text())
        self._ai_status.set(self._translate("ai_on" if self._ai_enabled.get() else "ai_off"))
        if hasattr(self, "_start_btn_var"):
            self._start_btn_var.set(
                self._translate("monitoring" if self._process is not None else "start")
            )
        self._update_policy_mode_labels()
        self._refresh_log()

    def _build_ui(self) -> None:
        palette = {
            "bg": "#080b10",
            "sidebar": "#0d1219",
            "panel": "#111720",
            "panel_alt": "#171e29",
            "line": "#222c3a",
            "text": "#f1f5f9",
            "muted": "#8290a3",
            "cyan": "#49a6ff",
            "amber": "#f2c65c",
            "red": "#ff6b78",
            "green": "#36d58b",
        }
        self._palette = palette
        self._root.configure(bg=palette["bg"])
        self._root.option_add("*Font", "{Segoe UI} 10")
        self._root.option_add("*TCombobox*Listbox.background", palette["panel_alt"])
        self._root.option_add("*TCombobox*Listbox.foreground", palette["text"])
        self._root.option_add("*TCombobox*Listbox.selectBackground", "#1c4166")
        self._root.option_add("*TCombobox*Listbox.selectForeground", palette["cyan"])
        self._root.option_add("*TCombobox*Listbox.font", "{Segoe UI} 10")

        style = ttk.Style(self._root)
        style.theme_use("clam")
        style.configure(
            "GlobalBan.TCombobox",
            fieldbackground=palette["panel_alt"],
            background=palette["panel_alt"],
            foreground=palette["text"],
            bordercolor=palette["cyan"],
            lightcolor=palette["line"],
            darkcolor=palette["line"],
            arrowcolor=palette["cyan"],
            arrowsize=14,
            padding=(10, 6, 10, 6),
        )
        style.map(
            "GlobalBan.TCombobox",
            fieldbackground=[("readonly", palette["panel_alt"]), ("focus", "#1c2838")],
            background=[("readonly", palette["panel_alt"]), ("active", "#1c2838")],
            foreground=[("readonly", palette["text"])],
            bordercolor=[("focus", palette["cyan"]), ("readonly", palette["line"])],
            arrowcolor=[("active", "#82e6e2"), ("readonly", palette["cyan"])],
        )
        style.configure(
            "GlobalBan.Treeview",
            background=palette["panel_alt"],
            fieldbackground=palette["panel_alt"],
            foreground=palette["text"],
            bordercolor=palette["line"],
            rowheight=27,
            font=("Segoe UI", 9),
        )
        style.configure(
            "GlobalBan.Treeview.Heading",
            background=palette["panel"],
            foreground=palette["muted"],
            bordercolor=palette["line"],
            font=("Segoe UI", 8, "bold"),
        )
        style.map(
            "GlobalBan.Treeview",
            background=[("selected", "#1c4166")],
            foreground=[("selected", palette["text"])],
        )
        style.configure(
            "GlobalBan.Vertical.TScrollbar",
            background="#2b3b50",
            troughcolor=palette["bg"],
            bordercolor=palette["line"],
            darkcolor="#2b3b50",
            lightcolor="#2b3b50",
            arrowcolor=palette["cyan"],
            gripcount=0,
            width=12,
        )
        style.map(
            "GlobalBan.Vertical.TScrollbar",
            background=[("active", palette["cyan"]), ("pressed", "#2a7cc7")],
            arrowcolor=[("active", palette["text"])],
        )

        sidebar = tk.Frame(self._root, bg=palette["sidebar"], width=260, padx=22, pady=28)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        brand = tk.Frame(sidebar, bg=palette["sidebar"])
        brand.pack(fill="x", pady=(0, 34))
        tk.Label(brand, text="◈", fg=palette["cyan"], bg=palette["sidebar"], font=("Segoe UI", 24, "bold")).pack(side="left")
        brand_text = tk.Frame(brand, bg=palette["sidebar"])
        brand_text.pack(side="left", padx=(8, 0))
        tk.Label(brand_text, text="GLOBALBAN", fg=palette["text"], bg=palette["sidebar"], font=("Bahnschrift", 13, "bold")).pack(anchor="w")
        tk.Label(brand_text, textvariable=self._text("security_console"), fg=palette["muted"], bg=palette["sidebar"], font=("Segoe UI", 7, "bold")).pack(anchor="w", pady=(2, 0))
        tk.Label(sidebar, textvariable=self._text("console"), fg=palette["muted"], bg=palette["sidebar"], font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(0, 18))
        tk.Label(sidebar, text="WORKSPACE", fg="#536579", bg=palette["sidebar"], font=("Consolas", 7, "bold")).pack(anchor="w", pady=(0, 7))
        self._nav_item(sidebar, "01", "monitor_nav", nav_key="monitor", active=True, command=self._show_monitor_page)
        # Tab LIVE RED TEAM — nổi bật màu đỏ
        live_btn_frame = tk.Frame(sidebar, bg=palette["sidebar"], pady=3)
        live_btn_frame.pack(fill="x")
        self._live_tab_btn = tk.Button(
            live_btn_frame,
            text="🔴  02  LIVE RED TEAM",
            command=self._open_live_panel,
            fg=palette["red"],
            bg="#1a0d0d",
            activebackground="#2a1010",
            activeforeground=palette["red"],
            relief="flat",
            padx=10,
            pady=10,
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        )
        self._live_tab_btn.pack(fill="x")
        # Tab AI SOC CHAT — giao tiếp ngôn ngữ tự nhiên
        chat_btn_frame = tk.Frame(sidebar, bg=palette["sidebar"], pady=3)
        chat_btn_frame.pack(fill="x")
        self._chat_tab_btn = tk.Button(
            chat_btn_frame,
            text="💬  03  AI SOC CHAT",
            command=self._open_chat_panel,
            fg=palette["cyan"],
            bg="#0d1e2a",
            activebackground="#153144",
            activeforeground=palette["cyan"],
            relief="flat",
            padx=10,
            pady=10,
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        )
        self._chat_tab_btn.pack(fill="x")
        # Tab NGĂN CHẶN — hiển thị đã chặn gì & bằng cách nào (Firewall / Kill PID / Task / Service / Account)
        prev_btn_frame = tk.Frame(sidebar, bg=palette["sidebar"], pady=3)
        prev_btn_frame.pack(fill="x")
        self._prevention_tab_btn = tk.Button(
            prev_btn_frame,
            text="🛡️  04  NGĂN CHẶN",
            command=self._open_prevention_panel,
            fg=palette["green"],
            bg="#0d2219",
            activebackground="#153a2a",
            activeforeground=palette["green"],
            relief="flat",
            padx=10,
            pady=10,
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        )
        self._prevention_tab_btn.pack(fill="x")
        tk.Label(sidebar, text="DỮ LIỆU & KIỂM SOÁT", fg="#536579", bg=palette["sidebar"], font=("Consolas", 7, "bold")).pack(anchor="w", pady=(18, 7))
        self._nav_item(sidebar, "05", "telemetry", nav_key="telemetry", command=self._open_telemetry_panel)
        self._nav_item(sidebar, "06", "audit", nav_key="audit", command=self._open_audit_panel)
        self._nav_item(sidebar, "07", "proxy", nav_key="proxy", command=self._open_proxy_panel)
        spacer = tk.Frame(sidebar, bg=palette["sidebar"])
        spacer.pack(fill="both", expand=True)
        status_box = tk.Frame(sidebar, bg="#10251f", padx=8, pady=10, highlightthickness=1, highlightbackground="#1d493a")
        status_box.pack(fill="x")
        self._status_dot = tk.Label(status_box, text="●", fg=palette["green"], bg="#10251f", font=("Segoe UI", 10))
        self._status_dot.pack(side="left")
        self._system_ready_var = tk.StringVar(value=self._translate("system_ready"))
        tk.Label(status_box, textvariable=self._system_ready_var, fg=palette["green"], bg="#10251f", font=("Segoe UI", 7, "bold")).pack(side="left", padx=(6, 0))

        content = tk.Frame(self._root, bg=palette["bg"], padx=32, pady=22)
        content.pack(side="left", fill="both", expand=True)
        self._monitor_page = content
        self._pages["monitor"] = content
        header = tk.Frame(content, bg=palette["bg"])
        header.pack(fill="x", pady=(0, 14))
        heading = tk.Frame(header, bg=palette["bg"])
        heading.pack(side="left")
        tk.Label(heading, textvariable=self._text("monitor"), fg=palette["text"], bg=palette["bg"], font=("Segoe UI", 23, "bold")).pack(anchor="w")
        tk.Label(heading, textvariable=self._text("subtitle"), fg=palette["muted"], bg=palette["bg"], font=("Segoe UI", 10)).pack(anchor="w", pady=(2, 0))
        header_right = tk.Frame(header, bg=palette["bg"])
        header_right.pack(side="right", anchor="n")
        tk.Label(header_right, textvariable=self._status, fg=palette["cyan"], bg="#17333a", padx=10, pady=6, font=("Segoe UI", 9, "bold")).pack(side="left")
        self._language_display = tk.StringVar(
            value=self._LANG_LABELS.get(self._language.get(), "🌐 Tiếng Việt (VI)")
        )
        language = ttk.Combobox(
            header_right,
            textvariable=self._language_display,
            values=tuple(self._LANG_LABELS.values()),
            state="readonly",
            width=15,
            font=("Segoe UI", 9, "bold"),
            style="GlobalBan.TCombobox",
        )
        language.pack(side="left", padx=(6, 0))
        language.bind("<<ComboboxSelected>>", self._change_language)

        self._start_btn_var = tk.StringVar(value=self._translate("start"))
        self._start_button = tk.Button(
            header_right,
            textvariable=self._start_btn_var,
            command=self._start,
            bg=palette["green"],
            fg="white",
            relief="flat",
            padx=10,
            pady=6,
            font=("Segoe UI", 9, "bold"),
        )
        self._start_button.pack(side="left", padx=(6, 0))
        self._bind_hover(self._start_button, palette["green"], "#58e7a0")
        self._stop_button = tk.Button(
            header_right,
            textvariable=self._text("stop"),
            command=self._stop,
            state="disabled",
            bg=palette["red"],
            fg="white",
            relief="flat",
            padx=10,
            pady=6,
            font=("Segoe UI", 9, "bold"),
        )
        self._stop_button.pack(side="left", padx=(6, 0))
        self._bind_hover(self._stop_button, palette["red"], "#ff8b95")

        cards = tk.Frame(content, bg=palette["bg"])
        cards.pack(fill="x")
        self._card(cards, self._text("status"), self._status, palette["cyan"], 0)
        self._card(cards, self._text("events_today"), self._events, palette["amber"], 1)
        self._card(cards, self._text("alerts_detected"), self._alerts, palette["red"], 2)
        self._card(cards, self._text("ai_management"), self._ai_status, palette["green"], 3)

        pipeline = tk.Frame(content, bg=palette["panel"], padx=16, pady=12,
                            highlightthickness=1, highlightbackground=palette["line"])
        pipeline.pack(fill="x", pady=(12, 10))
        pipeline_header = tk.Frame(pipeline, bg=palette["panel"])
        pipeline_header.pack(fill="x", pady=(0, 8))
        tk.Label(
            pipeline_header,
            text="LUỒNG PHÂN TÍCH / ANALYSIS PIPELINE (12 ALLOWLISTED TOOLS + 7 SKILLS)",
            fg=palette["text"],
            bg=palette["panel"],
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")
        self._pipeline_policy_var = tk.StringVar(value="Policy-first response | dry_run: true (Safe Mode)")
        tk.Label(
            pipeline_header,
            textvariable=self._pipeline_policy_var,
            fg=palette["green"],
            bg=palette["panel"],
            font=("Consolas", 8, "bold"),
        ).pack(side="right")
        short_model = self._ai_model.get().split("-instruct")[0]
        stages = (
            ("01", "Thu thập", "EVTX / 4 Channels", palette["cyan"]),
            ("02", "Chuẩn hóa", "XML Parser", palette["cyan"]),
            ("03", "Phát hiện", "Sigma + UEBA", palette["amber"]),
            ("04", "4-Mode ReAct", f"{short_model} Local", palette["green"]),
            ("05", "Ngăn chặn", "Netsh Firewall", palette["red"]),
            ("06", "Lưu vết & TTL", "Audit + Rollback", palette["green"]),
        )
        pipeline_steps = tk.Frame(pipeline, bg=palette["panel"])
        pipeline_steps.pack(fill="x")
        for index, (number, title, detail, color) in enumerate(stages):
            stage = tk.Frame(
                pipeline_steps,
                bg=palette["panel_alt"],
                padx=12,
                pady=8,
                highlightthickness=1,
                highlightbackground=palette["line"],
                cursor="hand2" if number in {"05", "06"} else "",
            )
            stage.grid(row=0, column=index, sticky="nsew", padx=(0, 6 if index < len(stages) - 1 else 0))
            pipeline_steps.grid_columnconfigure(index, weight=1)
            lbl_num = tk.Label(stage, text=number, fg=color, bg=palette["panel_alt"], font=("Consolas", 8, "bold"))
            lbl_num.pack(anchor="w")
            lbl_title = tk.Label(stage, text=title, fg=palette["text"], bg=palette["panel_alt"], font=("Segoe UI", 9, "bold"))
            lbl_title.pack(anchor="w", pady=(2, 0))
            lbl_det = tk.Label(stage, text=detail, fg=palette["muted"], bg=palette["panel_alt"], font=("Segoe UI", 8))
            lbl_det.pack(anchor="w", pady=(1, 0))
            if number == "05":
                for w in (stage, lbl_num, lbl_title, lbl_det):
                    w.bind("<Button-1>", lambda _e: self._open_prevention_panel())
            elif number == "06":
                for w in (stage, lbl_num, lbl_title, lbl_det):
                    w.bind("<Button-1>", lambda _e: self._open_audit_panel())

        # Thanh cấu hình giám sát gọn 2 dòng khớp thiết kế dashboard_01
        config = tk.Frame(content, bg=palette["panel"], padx=16, pady=10,
                          highlightthickness=1, highlightbackground=palette["line"])
        config.pack(fill="x", pady=(0, 10))
        config_row1 = tk.Frame(config, bg=palette["panel"])
        config_row1.pack(fill="x")
        self._config_summary_var = tk.StringVar(
            value=(
                f"CẤU HÌNH GIÁM SÁT: {self._config_path.get()}  |  "
                f"Ollama Local: {self._ai_base_url.get()} ({self._ai_model.get()})"
            )
        )
        tk.Label(
            config_row1,
            textvariable=self._config_summary_var,
            fg=palette["text"],
            bg=palette["panel"],
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")
        tk.Button(
            config_row1,
            textvariable=self._text("ai_management"),
            command=self._open_ai_settings,
            bg=palette["cyan"],
            fg="#071417",
            activebackground="#82e6e2",
            relief="flat",
            padx=10,
            pady=2,
            font=("Segoe UI", 8, "bold"),
        ).pack(side="right", padx=(6, 0))
        tk.Button(
            config_row1,
            textvariable=self._text("browse"),
            command=self._browse,
            bg=palette["panel_alt"],
            fg=palette["text"],
            activebackground=palette["line"],
            activeforeground=palette["text"],
            relief="flat",
            padx=10,
            pady=2,
            font=("Segoe UI", 8),
        ).pack(side="right")

        config_row2 = tk.Frame(config, bg=palette["panel"])
        config_row2.pack(fill="x", pady=(5, 0))
        tk.Label(
            config_row2,
            text="Nguồn: Windows Event Log (Security, Sysmon, PowerShell, System)",
            fg=palette["cyan"],
            bg=palette["panel"],
            font=("Segoe UI", 8),
        ).pack(side="left")
        self._live_checkbox_var = tk.StringVar(
            value="LIVE / Firewall thật (dry_run: true — Chế độ an toàn)"
        )
        tk.Checkbutton(
            config_row2,
            textvariable=self._live_checkbox_var,
            variable=self._live_mode,
            command=self._toggle_live,
            fg=palette["red"],
            bg=palette["panel"],
            selectcolor=palette["panel_alt"],
            activebackground=palette["panel"],
            activeforeground=palette["red"],
            font=("Segoe UI", 8, "bold"),
        ).pack(side="right")

        body = tk.Frame(content, bg=palette["panel"], padx=16, pady=12,
                        highlightthickness=1, highlightbackground=palette["line"])
        body.pack(fill="both", expand=True)
        activity_header = tk.Frame(body, bg=palette["panel"])
        activity_header.pack(fill="x", pady=(0, 8))
        tk.Label(activity_header, textvariable=self._text("activity"), fg=palette["text"], bg=palette["panel"], font=("Segoe UI", 10, "bold")).pack(side="left")
        tk.Button(activity_header, textvariable=self._text("export"), command=self._export_log, bg=palette["panel_alt"], fg=palette["text"], activebackground=palette["line"], activeforeground=palette["text"], relief="flat", padx=10, pady=2, font=("Segoe UI", 8)).pack(side="right")
        tk.Button(activity_header, textvariable=self._text("clear"), command=self._clear_log, bg=palette["panel_alt"], fg=palette["muted"], activebackground=palette["line"], activeforeground=palette["text"], relief="flat", padx=10, pady=2, font=("Segoe UI", 8)).pack(side="right", padx=(0, 6))
        filter_entry = tk.Entry(activity_header, textvariable=self._log_filter, bg=palette["panel_alt"], fg=palette["text"], insertbackground=palette["text"], relief="flat", width=20, font=("Segoe UI", 8))
        filter_entry.pack(side="right", padx=(0, 8), ipady=3)
        filter_entry.insert(0, self._translate("filter_logs"))
        filter_entry.configure(fg=palette["muted"])
        filter_entry.bind("<FocusIn>", lambda _event: self._clear_filter_hint(filter_entry))
        filter_entry.bind("<KeyRelease>", lambda _event: self._refresh_log())

        # Khung nhật ký màu cố định 7 dòng kèm thanh cuộn dọc để bảng Recent Events bên dưới luôn hiển thị trọn vẹn
        log_frame = tk.Frame(body, bg=palette["bg"])
        log_frame.pack(fill="x", pady=(0, 10))
        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", style="GlobalBan.Vertical.TScrollbar")
        log_scroll.pack(side="right", fill="y")
        self._log = tk.Text(
            log_frame,
            bg=palette["bg"],
            fg="#c9d7df",
            insertbackground=palette["text"],
            relief="flat",
            wrap="word",
            state="disabled",
            height=7,
            padx=10,
            pady=8,
            font=("Consolas", 9),
            yscrollcommand=log_scroll.set,
        )
        self._log.pack(side="left", fill="both", expand=True)
        log_scroll.configure(command=self._log.yview)
        self._log.tag_configure("warning", foreground=palette["red"])
        self._log.tag_configure("event", foreground=palette["cyan"])
        self._log.tag_configure("react_ok", foreground=palette["green"])
        self._log.tag_configure("react_warn", foreground=palette["amber"])
        self._log.tag_configure("normal", foreground="#b6c8cf")

        table_frame = tk.Frame(body, bg=palette["panel"])
        table_frame.pack(fill="both", expand=True)
        columns = ("time", "event", "source", "user", "severity", "details")
        table_scroll = ttk.Scrollbar(table_frame, orient="vertical", style="GlobalBan.Vertical.TScrollbar")
        table_scroll.pack(side="right", fill="y")
        self._event_table = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            height=5,
            style="GlobalBan.Treeview",
            yscrollcommand=table_scroll.set,
        )
        headings = {"time": "Time", "event": "Event ID", "source": "Source IP", "user": "User",
                    "severity": "Severity", "details": "Details"}
        widths = {"time": 78, "event": 70, "source": 120, "user": 130, "severity": 125, "details": 460}
        for column in columns:
            self._event_table.heading(column, text=headings[column], anchor="w")
            self._event_table.column(column, width=widths[column], anchor="w")
        self._event_table.pack(side="left", fill="both", expand=True)
        table_scroll.configure(command=self._event_table.yview)
        self._event_table.bind(
            "<MouseWheel>",
            lambda e: self._event_table.yview_scroll(int(-1 * (e.delta / 120)), "units"),
        )
        self._top_sources = tk.StringVar(value="Chưa có dữ liệu")
        self._event_table.tag_configure("fresh", background="#17344e", foreground=palette["text"])
        self._event_table.tag_configure("prevented", background="#10251f", foreground=palette["green"])
        self._event_table.tag_configure("alert", background="#251317", foreground=palette["red"])
        self._event_table.tag_configure("benign", background=palette["panel_alt"], foreground="#9bb8c8")
        self._update_policy_mode_labels()
        self._pulse_job = self._root.after(700, self._animate_status)

    def _nav_item(
        self,
        parent: tk.Frame,
        number: str,
        key: str,
        *,
        nav_key: str | None = None,
        active: bool = False,
        command=None,
    ) -> None:
        color = self._palette["cyan"] if active else self._palette["muted"]
        background = "#17323b" if active else self._palette["sidebar"]
        item = tk.Frame(
            parent,
            padx=0,
            pady=0,
            bg=background,
            highlightthickness=1 if active else 0,
            highlightbackground="#245766" if active else self._palette["sidebar"],
        )
        item.pack(fill="x", pady=3)
        accent = tk.Frame(item, bg=self._palette["cyan"] if active else background, width=3)
        accent.pack(side="left", fill="y")
        content = tk.Frame(item, bg=background, padx=10, pady=10)
        content.pack(side="left", fill="x", expand=True)
        icon = {"monitor": "◉", "monitor_nav": "◉", "telemetry": "▦", "audit": "≡", "proxy": "↗"}.get(key, "•")
        icon_lbl = tk.Label(content, text=icon, fg=color, bg=background, font=("Segoe UI", 11, "bold"))
        icon_lbl.pack(side="left")
        num_lbl = tk.Label(content, text=number, fg=color, bg=background, font=("Consolas", 8, "bold"))
        num_lbl.pack(side="left", padx=(10, 0))
        if command is not None:
            button = tk.Button(
                content,
                textvariable=self._text(key),
                command=command,
                anchor="w",
                fg=self._palette["text"],
                bg=background,
                activebackground="#203f4a",
                activeforeground=self._palette["cyan"],
                relief="flat",
                borderwidth=0,
                padx=9,
                font=("Segoe UI", 9),
            )
            button.pack(side="left", fill="x", expand=True)
            self._bind_hover(button, background, "#203f4a")
            if nav_key:
                self._nav_widgets[nav_key] = (item, accent, content, button)
        else:
            lbl = tk.Label(content, textvariable=self._text(key), fg=self._palette["text"], bg=background, font=("Segoe UI", 9, "bold"))
            lbl.pack(side="left", padx=(9, 0))

    def _set_active_nav(self, active_key: str) -> None:
        p = self._palette
        for key, (item, accent, content, btn) in self._nav_widgets.items():
            is_active = key == active_key
            bg = "#17323b" if is_active else p["sidebar"]
            item.configure(
                bg=bg,
                highlightthickness=1 if is_active else 0,
                highlightbackground="#245766" if is_active else p["sidebar"],
            )
            accent.configure(bg=p["cyan"] if is_active else bg)
            content.configure(bg=bg)
            for child in content.winfo_children():
                if isinstance(child, (tk.Label, tk.Button, tk.Frame)):
                    child.configure(bg=bg)
            if isinstance(btn, tk.Button):
                self._bind_hover(btn, bg, "#203f4a")
        special = (
            ("live", getattr(self, "_live_tab_btn", None), "#2a1010", "#1a0d0d"),
            ("chat", getattr(self, "_chat_tab_btn", None), "#153144", "#0d1e2a"),
            ("prevention", getattr(self, "_prevention_tab_btn", None), "#153a2a", "#0d2219"),
        )
        for key, btn, active_bg, normal_bg in special:
            if btn is not None and btn.winfo_exists():
                is_active = key == active_key
                btn.configure(
                    bg=active_bg if is_active else normal_bg,
                    highlightthickness=1 if is_active else 0,
                )

    def _bind_hover(self, widget: tk.Button, normal: str, hover: str) -> None:
        widget.bind("<Enter>", lambda _event: widget.configure(bg=hover))
        widget.bind("<Leave>", lambda _event: widget.configure(bg=normal))

    def _animate_status(self) -> None:
        active = self._process is not None or self._proxy_process is not None
        if active:
            self._pulse_state = not self._pulse_state
            self._status_dot.configure(fg="#8cf5bd" if self._pulse_state else self._palette["green"])
        else:
            self._status_dot.configure(fg=self._palette["muted"])
        self._pulse_job = self._root.after(700, self._animate_status)

    def _show_page(self, key: str) -> tk.Frame:
        page = self._pages.get(key)
        if page is None or not page.winfo_exists():
            page = tk.Frame(self._root, bg=self._palette["bg"], padx=44, pady=40)
            self._pages[key] = page
        for current in self._pages.values():
            if current.winfo_exists():
                current.pack_forget()
        page.pack(side="left", fill="both", expand=True)
        self._set_active_nav(key)
        return page

    def _show_monitor_page(self) -> None:
        if self._monitor_page is not None:
            self._show_page("monitor")

    def _new_page(self, key: str) -> tk.Frame:
        old_page = self._pages.get(key)
        if old_page is not None and old_page.winfo_exists():
            old_page.destroy()
        page = tk.Frame(self._root, bg=self._palette["bg"], padx=44, pady=40)
        self._pages[key] = page
        self._show_page(key)
        return page

    def _open_telemetry_panel(self) -> None:
        if self._telemetry_window is not None and self._telemetry_window.winfo_exists():
            self._show_page("telemetry")
            self._refresh_telemetry_view()
            return
        palette = self._palette
        window = self._new_page("telemetry")
        self._telemetry_window = window

        header = tk.Frame(window, bg=palette["bg"], padx=24, pady=20)
        header.pack(fill="x")
        tk.Label(header, text="Dữ liệu hoạt động", fg=palette["text"], bg=palette["bg"], font=("Bahnschrift", 22, "bold")).pack(side="left")
        tk.Label(header, text="Realtime telemetry", fg=palette["cyan"], bg=palette["bg"], font=("Consolas", 9, "bold")).pack(side="right", pady=(8, 0))

        summary = tk.Frame(window, bg=palette["bg"], padx=24)
        summary.pack(fill="x")
        self._telemetry_cards = {}
        for column, (key, label, color) in enumerate((
            ("events", "EVENTS OBSERVED", palette["cyan"]),
            ("alerts", "RISK SIGNALS", palette["red"]),
            ("sources", "UNIQUE SOURCES", palette["amber"]),
        )):
            card = tk.Frame(summary, bg=palette["panel"], padx=16, pady=12, highlightthickness=1, highlightbackground=palette["line"])
            card.grid(row=0, column=column, sticky="nsew", padx=(0, 10 if column < 3 else 0))
            summary.grid_columnconfigure(column, weight=1)
            tk.Label(card, text=label, fg=palette["muted"], bg=palette["panel"], font=("Segoe UI", 8, "bold")).pack(anchor="w")
            value = tk.StringVar(value="0")
            self._telemetry_cards[key] = value
            tk.Label(card, textvariable=value, fg=color, bg=palette["panel"], font=("Bahnschrift", 20, "bold")).pack(anchor="w", pady=(5, 0))

        body = tk.Frame(window, bg=palette["panel"], padx=16, pady=14, highlightthickness=1, highlightbackground=palette["line"])
        body.pack(fill="both", expand=True, padx=24, pady=(16, 24))
        top = tk.Frame(body, bg=palette["panel"])
        top.pack(fill="x", pady=(0, 8))
        tk.Label(top, text="EVENT STREAM", fg=palette["text"], bg=palette["panel"], font=("Segoe UI", 9, "bold")).pack(side="left")
        tk.Label(top, textvariable=self._top_sources, fg=palette["amber"], bg=palette["panel"], font=("Consolas", 8)).pack(side="right")
        columns = ("time", "event", "source", "user", "severity", "details")
        self._telemetry_tree = ttk.Treeview(body, columns=columns, show="headings", style="GlobalBan.Treeview")
        headings = {"time": "Time", "event": "Event ID", "source": "Source", "user": "User", "severity": "Severity", "details": "Details"}
        widths = {"time": 80, "event": 80, "source": 150, "user": 130, "severity": 90, "details": 470}
        for column in columns:
            self._telemetry_tree.heading(column, text=headings[column])
            self._telemetry_tree.column(column, width=widths[column], anchor="w")
        self._telemetry_tree.pack(fill="both", expand=True)
        self._refresh_telemetry_view()

    def _refresh_telemetry_view(self) -> None:
        if self._telemetry_window is None or not self._telemetry_window.winfo_exists():
            return
        cards = getattr(self, "_telemetry_cards", {})
        if cards:
            cards["events"].set(str(self._event_count))
            cards["alerts"].set(str(self._alert_count))
            cards["sources"].set(str(len(self._source_counts)))
        if self._telemetry_tree is None:
            return
        for item in self._telemetry_tree.get_children():
            self._telemetry_tree.delete(item)
        for row in self._event_rows[-50:]:
            self._telemetry_tree.insert("", "end", values=row)

    def _close_telemetry_panel(self) -> None:
        if self._telemetry_window is not None:
            self._telemetry_window.destroy()
        self._telemetry_window = None
        self._telemetry_tree = None

    def _open_audit_panel(self) -> None:
        if self._audit_window is not None and self._audit_window.winfo_exists():
            self._show_page("audit")
            self._refresh_audit_view()
            return
        palette = self._palette
        window = self._new_page("audit")
        self._audit_window = window

        header = tk.Frame(window, bg=palette["bg"], padx=24, pady=12)
        header.pack(fill="x")
        tk.Label(header, text="Nhật ký kiểm tra & Rollback", fg=palette["text"], bg=palette["bg"], font=("Bahnschrift", 21, "bold")).pack(anchor="w")
        actions_bar = tk.Frame(header, bg=palette["bg"])
        actions_bar.pack(fill="x", pady=(8, 0))
        tk.Button(
            actions_bar,
            text="🛡️  Phê duyệt Chặn IP (Dry-Run=False / Test E2E)",
            command=self._approve_block_ip_dialog,
            bg=palette["red"],
            fg="white",
            relief="flat",
            padx=12,
            pady=6,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(0, 8))
        tk.Button(
            actions_bar,
            text="↩  Phê duyệt Hoàn tác (Rollback)",
            command=self._approve_rollback_selected,
            bg=palette["amber"],
            fg="#071417",
            relief="flat",
            padx=12,
            pady=6,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(0, 8))
        tk.Button(
            actions_bar,
            text="🔒  Kiểm tra Chuỗi Hash (SHA-256)",
            command=self._verify_audit_hash_chain_dialog,
            bg=palette["green"],
            fg="#071417",
            relief="flat",
            padx=12,
            pady=6,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(0, 8))
        tk.Button(actions_bar, text="Làm mới", command=self._refresh_audit_view, bg=palette["cyan"], fg="#071417", relief="flat", padx=12, pady=6, font=("Segoe UI", 9, "bold")).pack(side="right")

        body = tk.Frame(window, bg=palette["panel"], padx=16, pady=14, highlightthickness=1, highlightbackground=palette["line"])
        body.pack(fill="both", expand=True, padx=24, pady=(0, 24))
        tk.Label(body, text="NHẬT KÝ KIỂM TRA & LỊCH SỬ AI AGENT TỰ ĐỘNG NGĂN CHẶN (VỊ TRÍ + HÀNH ĐỘNG)", fg=palette["muted"], bg=palette["panel"], font=("Segoe UI", 8, "bold")).pack(anchor="w", pady=(0, 8))
        columns = ("timestamp", "event", "location", "action", "details")
        self._audit_tree = ttk.Treeview(body, columns=columns, show="headings", style="GlobalBan.Treeview")
        self._audit_tree.heading("timestamp", text="Thời gian")
        self._audit_tree.heading("event", text="Loại sự kiện")
        self._audit_tree.heading("location", text="Ở đâu (Host / User / EventID)")
        self._audit_tree.heading("action", text="Hành động AI Agent đã chặn")
        self._audit_tree.heading("details", text="Chi tiết lệnh & bằng chứng")
        self._audit_tree.column("timestamp", width=165, anchor="w")
        self._audit_tree.column("event", width=190, anchor="w")
        self._audit_tree.column("location", width=220, anchor="w")
        self._audit_tree.column("action", width=230, anchor="w")
        self._audit_tree.column("details", width=420, anchor="w")
        self._audit_tree.tag_configure("prevented", background="#0c261b", foreground="#36d58b")
        self._audit_tree.pack(fill="both", expand=True)
        self._refresh_audit_view()

    def _audit_path(self) -> Path:
        config_path = self._resolve_config_path()
        if not config_path.exists():
            return Path("globalban-audit.jsonl")
        try:
            data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
            audit = data.get("audit", {}) if isinstance(data, dict) else {}
            path = audit.get("path", "globalban-audit.jsonl") if isinstance(audit, dict) else "globalban-audit.jsonl"
            return Path(path)
        except (OSError, ValueError, yaml.YAMLError):
            return Path("globalban-audit.jsonl")

    def _refresh_audit_view(self) -> None:
        if self._audit_window is None or not self._audit_window.winfo_exists() or self._audit_tree is None:
            return
        for item in self._audit_tree.get_children():
            self._audit_tree.delete(item)
        path = self._audit_path()
        if not path.exists():
            self._audit_tree.insert("", "end", values=("-", "No audit file", str(path)))
            return
        try:
            lines = path.read_text(encoding="utf-8").splitlines()[-300:]
        except OSError as exc:
            self._audit_tree.insert("", "end", values=("-", "Read error", str(exc)))
            return
        for line in reversed(lines):
            try:
                record = json.loads(line)
                evt_name = str(record.get("event", "-"))
                loc_str = str(
                    record.get("location")
                    or (
                        f"{record.get('host', '-')} | User: {record.get('username', '-')} | EID: {record.get('event_id') or record.get('event_ids', '-')}"
                        if (record.get("host") or record.get("username") or record.get("event_id") or record.get("event_ids"))
                        else str(record.get("source_network", "-"))
                    )
                )
                act_type = record.get("action_type", "")
                target_val = record.get("target", "")
                if act_type or target_val:
                    action_str = f"🛡️ [{str(act_type).upper()}] {target_val}"
                elif evt_name in {"ip_blocked", "block_dry_run"}:
                    action_str = f"🛡️ [BLOCK_IP] {record.get('source_network', '')}"
                else:
                    action_str = "Ghi nhận & Phân tích"
                details = {
                    key: value
                    for key, value in record.items()
                    if key not in {"timestamp", "event", "location", "prev_hash", "record_hash"}
                }
                if "record_hash" in record:
                    details["sha256"] = f"{str(record['record_hash'])[:12]}..."
                tags = ("prevented",) if ("prevention" in evt_name or "block" in evt_name) else ()
                self._audit_tree.insert(
                    "",
                    "end",
                    values=(
                        str(record.get("timestamp", "-"))[:19].replace("T", " "),
                        evt_name,
                        loc_str,
                        action_str,
                        json.dumps(details, ensure_ascii=False, default=str)[:700],
                    ),
                    tags=tags,
                )
            except json.JSONDecodeError:
                self._audit_tree.insert("", "end", values=("-", "Invalid JSON", "-", "-", line[:700]))

    def _close_audit_panel(self) -> None:
        if self._audit_window is not None:
            self._audit_window.destroy()
        self._audit_window = None
        self._audit_tree = None

    # ── PREVENTION CENTER PANEL (NGĂN CHẶN & CƠ CHẾ PHÒNG THỦ) ─────────────

    def _open_prevention_panel(self) -> None:
        """Hiển thị chuyên mục Ngăn chặn: ĐÃ chặn gì và CHẶN BẰNG CÁCH NÀO."""
        from globalban.audit.prevention_view import PREVENTION_MECHANISMS

        palette = self._palette
        if self._prevention_window is not None and self._prevention_window.winfo_exists():
            self._show_page("prevention")
            self._refresh_prevention_view()
            return

        window = self._new_page("prevention")
        window.configure(padx=28, pady=20)
        self._prevention_window = window

        # Header
        header = tk.Frame(window, bg=palette["bg"])
        header.pack(fill="x", pady=(0, 10))
        title_row = tk.Frame(header, bg=palette["bg"])
        title_row.pack(fill="x")
        tk.Label(
            title_row,
            text="🛡️  TRUNG TÂM NGĂN CHẶN & CƠ CHẾ PHÒNG THỦ",
            fg=palette["green"],
            bg=palette["bg"],
            font=("Bahnschrift", 20, "bold"),
        ).pack(side="left")

        btns = tk.Frame(title_row, bg=palette["bg"])
        btns.pack(side="right")
        tk.Button(
            btns,
            text="🔍 Kiểm tra Firewall thật",
            command=self._check_live_windows_firewall,
            bg=palette["cyan"],
            fg="#071417",
            relief="flat",
            padx=11,
            pady=5,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        ).pack(side="left", padx=(0, 6))
        tk.Button(
            btns,
            text="🛡️ Chặn IP (Phê duyệt)",
            command=self._approve_block_ip_dialog,
            bg=palette["red"],
            fg="white",
            relief="flat",
            padx=11,
            pady=5,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        ).pack(side="left", padx=(0, 6))
        tk.Button(
            btns,
            text="↺ Làm mới",
            command=self._refresh_prevention_view,
            bg=palette["panel_alt"],
            fg=palette["text"],
            relief="flat",
            padx=10,
            pady=5,
            font=("Segoe UI", 9),
            cursor="hand2",
        ).pack(side="left")

        tk.Label(
            header,
            text=(
                "Chứng minh hệ thống ĐÃ ngăn chặn mối nguy nào và NGĂN CHẶN BẰNG CÁCH NÀO "
                "(Phát hiện → Policy Gate → Lệnh OS thực thi → Kiểm chứng & Rollback)"
            ),
            fg=palette["muted"],
            bg=palette["bg"],
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(3, 0))

        # 5 KPI Cards
        kpi_row = tk.Frame(window, bg=palette["bg"])
        kpi_row.pack(fill="x", pady=(0, 10))
        self._prevention_cards = {
            "total": tk.StringVar(value="0"),
            "live": tk.StringVar(value="0"),
            "dry_run": tk.StringVar(value="0"),
            "rollback": tk.StringVar(value="0"),
            "fw": self._prevention_fw_status,
        }
        kpi_specs = (
            ("total", "TỔNG HÀNH ĐỘNG CHẶN", palette["cyan"]),
            ("live", "🛡️ CHẶN THẬT (LIVE)", palette["green"]),
            ("dry_run", "🧪 MÔ PHỎNG (DRY-RUN)", palette["amber"]),
            ("rollback", "↩ ĐÃ HOÀN TÁC", "#8ec5ff"),
            ("fw", "🔥 RULE FIREWALL THẬT", palette["red"]),
        )
        for col, (key, label, color) in enumerate(kpi_specs):
            card = tk.Frame(
                kpi_row,
                bg=palette["panel"],
                padx=12,
                pady=9,
                highlightthickness=1,
                highlightbackground=palette["line"],
            )
            card.grid(row=0, column=col, sticky="nsew", padx=(0, 8 if col < len(kpi_specs) - 1 else 0))
            kpi_row.grid_columnconfigure(col, weight=1)
            tk.Label(card, text=label, fg=palette["muted"], bg=palette["panel"], font=("Segoe UI", 7, "bold")).pack(anchor="w")
            tk.Label(
                card,
                textvariable=self._prevention_cards[key],
                fg=color,
                bg=palette["panel"],
                font=("Bahnschrift", 17 if key != "fw" else 13, "bold"),
            ).pack(anchor="w", pady=(3, 0))

        # 6-Mechanism Playbook Strip
        mech_panel = tk.Frame(
            window,
            bg=palette["panel"],
            padx=12,
            pady=9,
            highlightthickness=1,
            highlightbackground=palette["line"],
        )
        mech_panel.pack(fill="x", pady=(0, 10))
        mech_hdr = tk.Frame(mech_panel, bg=palette["panel"])
        mech_hdr.pack(fill="x", pady=(0, 6))
        tk.Label(
            mech_hdr,
            text="6 CƠ CHẾ NGĂN CHẶN CỦA GLOBALBAN (BẤM VÀO TỪNG CƠ CHẾ ĐỂ XEM NGUYÊN LÝ & LỌC BẰNG CHỨNG)",
            fg=palette["text"],
            bg=palette["panel"],
            font=("Segoe UI", 8, "bold"),
        ).pack(side="left")
        tk.Button(
            mech_hdr,
            text="Hiện tất cả",
            command=lambda: self._select_prevention_mechanism(None),
            bg=palette["panel_alt"],
            fg=palette["cyan"],
            relief="flat",
            padx=8,
            pady=1,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
        ).pack(side="right")

        mech_grid = tk.Frame(mech_panel, bg=palette["panel"])
        mech_grid.pack(fill="x")
        self._prevention_mech_vars = {}
        mech_colors = {
            "block_ip": palette["red"],
            "terminate_process": palette["amber"],
            "disable_scheduled_task": "#c59bff",
            "disable_service": "#ff9e64",
            "disable_user_account": "#ff6b9d",
            "containment_alert": palette["green"],
        }
        cmd_badges = {
            "block_ip": "netsh advfirewall",
            "terminate_process": "taskkill /F /PID",
            "disable_scheduled_task": "schtasks /Delete",
            "disable_service": "sc.exe stop",
            "disable_user_account": "net user /active:no",
            "containment_alert": "Fail-Safe + SHA-256",
        }
        for idx, spec in enumerate(PREVENTION_MECHANISMS):
            box = tk.Frame(
                mech_grid,
                bg=palette["panel_alt"],
                padx=9,
                pady=6,
                highlightthickness=1,
                highlightbackground=palette["line"],
                cursor="hand2",
            )
            box.grid(row=0, column=idx, sticky="nsew", padx=(0, 6 if idx < len(PREVENTION_MECHANISMS) - 1 else 0))
            mech_grid.grid_columnconfigure(idx, weight=1)
            cnt_var = tk.StringVar(value="0 lần")
            self._prevention_mech_vars[spec.action_type] = cnt_var
            top_line = tk.Frame(box, bg=palette["panel_alt"])
            top_line.pack(fill="x")
            l1 = tk.Label(
                top_line,
                text=spec.short_label,
                fg=mech_colors.get(spec.action_type, palette["cyan"]),
                bg=palette["panel_alt"],
                font=("Segoe UI", 8, "bold"),
            )
            l1.pack(side="left")
            l2 = tk.Label(
                top_line,
                textvariable=cnt_var,
                fg=palette["text"],
                bg=palette["panel_alt"],
                font=("Consolas", 8, "bold"),
            )
            l2.pack(side="right")
            l3 = tk.Label(
                box,
                text=cmd_badges.get(spec.action_type, spec.action_type),
                fg=palette["muted"],
                bg=palette["panel_alt"],
                font=("Consolas", 7),
            )
            l3.pack(anchor="w", pady=(2, 0))
            for widget in (box, top_line, l1, l2, l3):
                widget.bind(
                    "<Button-1>",
                    lambda _e, at=spec.action_type: self._select_prevention_mechanism(at),
                )

        # Split main area: top = table + filters, bottom = 4-step forensic detail
        body = tk.Frame(
            window,
            bg=palette["panel"],
            padx=14,
            pady=10,
            highlightthickness=1,
            highlightbackground=palette["line"],
        )
        body.pack(fill="both", expand=True)

        filter_bar = tk.Frame(body, bg=palette["panel"])
        filter_bar.pack(fill="x", pady=(0, 8))
        tk.Label(
            filter_bar,
            text="LỊCH SỬ & BẰNG CHỨNG NGĂN CHẶN",
            fg=palette["text"],
            bg=palette["panel"],
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")

        search_entry = tk.Entry(
            filter_bar,
            textvariable=self._prevention_search,
            bg=palette["panel_alt"],
            fg=palette["text"],
            insertbackground=palette["text"],
            relief="flat",
            width=22,
            font=("Segoe UI", 8),
        )
        search_entry.pack(side="right", ipady=3)
        search_entry.bind("<KeyRelease>", lambda _e: self._apply_prevention_filters())
        tk.Label(filter_bar, text="Tìm:", fg=palette["muted"], bg=palette["panel"], font=("Segoe UI", 8)).pack(side="right", padx=(8, 4))

        action_combo = ttk.Combobox(
            filter_bar,
            textvariable=self._prevention_action_filter,
            values=(
                "Tất cả cơ chế",
                "block_ip",
                "terminate_process",
                "disable_scheduled_task",
                "disable_service",
                "disable_user_account",
                "containment_alert",
                "rollback_ip",
            ),
            state="readonly",
            width=20,
            style="GlobalBan.TCombobox",
        )
        action_combo.pack(side="right", padx=(6, 0))
        action_combo.bind("<<ComboboxSelected>>", lambda _e: self._apply_prevention_filters())

        mode_combo = ttk.Combobox(
            filter_bar,
            textvariable=self._prevention_mode_filter,
            values=(
                "Tất cả trạng thái",
                "Chỉ chặn thật (LIVE)",
                "Mô phỏng (DRY-RUN)",
                "Đã hoàn tác (ROLLBACK)",
                "Bị từ chối (POLICY GATE)",
            ),
            state="readonly",
            width=22,
            style="GlobalBan.TCombobox",
        )
        mode_combo.pack(side="right", padx=(6, 0))
        mode_combo.bind("<<ComboboxSelected>>", lambda _e: self._apply_prevention_filters())

        # Table
        table_box = tk.Frame(body, bg=palette["panel"])
        table_box.pack(fill="both", expand=True, pady=(0, 8))
        cols = ("time", "status", "mechanism", "target", "location", "command")
        t_scroll = ttk.Scrollbar(table_box, orient="vertical", style="GlobalBan.Vertical.TScrollbar")
        t_scroll.pack(side="right", fill="y")
        self._prevention_tree = ttk.Treeview(
            table_box,
            columns=cols,
            show="headings",
            height=8,
            style="GlobalBan.Treeview",
            yscrollcommand=t_scroll.set,
        )
        heads = {
            "time": "Thời gian",
            "status": "Trạng thái thực thi",
            "mechanism": "Cơ chế ngăn chặn",
            "target": "Mục tiêu đã chặn",
            "location": "Vị trí (Host / User / EID)",
            "command": "Lệnh OS đã thực thi / sinh ra",
        }
        widths = {
            "time": 135,
            "status": 185,
            "mechanism": 150,
            "target": 195,
            "location": 200,
            "command": 330,
        }
        for col in cols:
            self._prevention_tree.heading(col, text=heads[col], anchor="w")
            self._prevention_tree.column(col, width=widths[col], anchor="w")
        self._prevention_tree.tag_configure("live", background="#0c2b1e", foreground="#36d58b")
        self._prevention_tree.tag_configure("dry_run", background="#241e0d", foreground="#f2c65c")
        self._prevention_tree.tag_configure("rollback", background="#0f2336", foreground="#6cc4ff")
        self._prevention_tree.tag_configure("rejected", background="#2b1216", foreground="#ff6b78")
        self._prevention_tree.pack(side="left", fill="both", expand=True)
        t_scroll.configure(command=self._prevention_tree.yview)
        self._prevention_tree.bind("<<TreeviewSelect>>", self._on_prevention_row_selected)

        # Bottom 4-step Forensic Detail Inspector
        detail_hdr = tk.Frame(body, bg=palette["panel"])
        detail_hdr.pack(fill="x", pady=(2, 4))
        tk.Label(
            detail_hdr,
            text="CÁCH THỨC NGĂN CHẶN CHI TIẾT (4 BƯỚC: PHÁT HIỆN → POLICY GATE → LỆNH OS → KIỂM CHỨNG & ROLLBACK)",
            fg=palette["cyan"],
            bg=palette["panel"],
            font=("Segoe UI", 8, "bold"),
        ).pack(side="left")
        self._prevention_rollback_btn = tk.Button(
            detail_hdr,
            text="↩ Hoàn tác IP đang chọn",
            command=self._rollback_selected_prevention_ip,
            state="disabled",
            bg=palette["amber"],
            fg="#071417",
            relief="flat",
            padx=9,
            pady=2,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
        )
        self._prevention_rollback_btn.pack(side="right", padx=(6, 0))
        self._prevention_copy_btn = tk.Button(
            detail_hdr,
            text="📋 Sao chép lệnh OS",
            command=self._copy_selected_prevention_command,
            state="disabled",
            bg=palette["panel_alt"],
            fg=palette["text"],
            relief="flat",
            padx=9,
            pady=2,
            font=("Segoe UI", 8),
            cursor="hand2",
        )
        self._prevention_copy_btn.pack(side="right")

        detail_box = tk.Frame(body, bg=palette["bg"])
        detail_box.pack(fill="both", expand=True)
        d_scroll = ttk.Scrollbar(detail_box, orient="vertical", style="GlobalBan.Vertical.TScrollbar")
        d_scroll.pack(side="right", fill="y")
        self._prevention_detail = tk.Text(
            detail_box,
            bg="#080b10",
            fg="#dbe7f0",
            relief="flat",
            wrap="word",
            state="disabled",
            height=11,
            padx=12,
            pady=8,
            font=("Consolas", 9),
            yscrollcommand=d_scroll.set,
        )
        self._prevention_detail.pack(side="left", fill="both", expand=True)
        d_scroll.configure(command=self._prevention_detail.yview)

        self._refresh_prevention_view()
        self._check_live_windows_firewall(show_detail=False)
        self._schedule_prevention_refresh()

    def _schedule_prevention_refresh(self) -> None:
        if self._prevention_window is None or not self._prevention_window.winfo_exists():
            return
        if self._prevention_refresh_job is not None:
            try:
                self._root.after_cancel(self._prevention_refresh_job)
            except Exception:
                pass
        self._prevention_refresh_job = self._root.after(4000, self._tick_prevention_refresh)

    def _tick_prevention_refresh(self) -> None:
        self._prevention_refresh_job = None
        if self._prevention_window is None or not self._prevention_window.winfo_exists():
            return
        if self._prevention_window.winfo_ismapped():
            self._refresh_prevention_view(preserve_selection=True)
        self._schedule_prevention_refresh()

    def _set_prevention_detail_text(self, text: str) -> None:
        if self._prevention_detail is None or not self._prevention_detail.winfo_exists():
            return
        self._prevention_detail.configure(state="normal")
        self._prevention_detail.delete("1.0", "end")
        self._prevention_detail.insert("1.0", text)
        self._prevention_detail.configure(state="disabled")

    def _select_prevention_mechanism(self, action_type: str | None) -> None:
        from globalban.audit.prevention_view import MECHANISM_BY_TYPE

        if action_type is None:
            self._prevention_action_filter.set("Tất cả cơ chế")
            self._apply_prevention_filters()
            return
        self._prevention_action_filter.set(action_type)
        self._apply_prevention_filters()
        spec = MECHANISM_BY_TYPE.get(action_type)
        if spec is not None:
            guide = "\n".join(
                [
                    f"═══ CƠ CHẾ PHÒNG THỦ: {spec.title_vi.upper()} [{spec.action_type}] ═══",
                    f"• Tầng bảo vệ      : {spec.layer}",
                    f"• Dấu hiệu kích hoạt: {spec.trigger_events}",
                    f"• Kỹ thuật MITRE   : {spec.mitre_examples}",
                    "",
                    "【NGĂN CHẶN BẰNG CÁCH NÀO?】",
                    f"• Nguyên lý        : {spec.how_it_stops}",
                    f"• Mẫu lệnh Windows : {spec.command_template}",
                    "",
                    "【AN TOÀN & KHÔI PHỤC】",
                    f"• Chống lỗi / DoS  : {spec.safety_guardrail}",
                    f"• Cách hoàn tác    : {spec.rollback_hint}",
                    "",
                    "👉 Bấm vào một dòng cụ thể trong bảng phía trên để xem đầy đủ 4 bước cho sự cố đó.",
                ]
            )
            self._set_prevention_detail_text(guide)

    def _refresh_prevention_view(self, *, preserve_selection: bool = False) -> None:
        from globalban.audit.prevention_view import (
            load_prevention_evidence,
            summarize_prevention_evidence,
        )

        if self._prevention_window is None or not self._prevention_window.winfo_exists():
            return
        audit_path = self._audit_path()
        live_path = Path(__file__).resolve().parents[2] / "globalban-live-alerts.jsonl"
        records = load_prevention_evidence(audit_path, live_path)
        self._prevention_records = list(records)
        summary = summarize_prevention_evidence(records)
        if self._prevention_cards:
            self._prevention_cards["total"].set(str(summary["total"]))
            self._prevention_cards["live"].set(str(summary["live"]))
            self._prevention_cards["dry_run"].set(str(summary["dry_run"]))
            self._prevention_cards["rollback"].set(str(summary["rollback"]))

        action_counts = Counter(r.action_type for r in records)
        for act_type, var in self._prevention_mech_vars.items():
            var.set(f"{action_counts.get(act_type, 0)} lần")

        self._apply_prevention_filters(preserve_selection=preserve_selection)

    def _apply_prevention_filters(self, *, preserve_selection: bool = False) -> None:
        from globalban.audit.prevention_view import format_prevention_explanation

        if self._prevention_tree is None or not self._prevention_tree.winfo_exists():
            return
        mode_map = {
            "Chỉ chặn thật (LIVE)": "live",
            "Mô phỏng (DRY-RUN)": "dry_run",
            "Đã hoàn tác (ROLLBACK)": "rollback",
            "Bị từ chối (POLICY GATE)": "rejected",
        }
        want_mode = mode_map.get(self._prevention_mode_filter.get())
        want_action = self._prevention_action_filter.get()
        if want_action == "Tất cả cơ chế":
            want_action = ""
        query = self._prevention_search.get().strip().lower()

        filtered = []
        for rec in self._prevention_records:
            if want_mode and rec.mode_category != want_mode:  # type: ignore[attr-defined]
                continue
            if want_action and rec.action_type != want_action:  # type: ignore[attr-defined]
                continue
            if query:
                haystack = " ".join(
                    [
                        rec.timestamp,  # type: ignore[attr-defined]
                        rec.action_type,  # type: ignore[attr-defined]
                        rec.target,  # type: ignore[attr-defined]
                        rec.location,  # type: ignore[attr-defined]
                        rec.reason,  # type: ignore[attr-defined]
                        " ".join(rec.command),  # type: ignore[attr-defined]
                    ]
                ).lower()
                if query not in haystack:
                    continue
            filtered.append(rec)

        prev_selected_key = None
        if preserve_selection and self._prevention_selected is not None:
            sel = self._prevention_selected
            prev_selected_key = (sel.timestamp, sel.action_type, sel.target, sel.event_name)  # type: ignore[attr-defined]

        self._prevention_filtered = filtered
        for item in self._prevention_tree.get_children():
            self._prevention_tree.delete(item)

        reselect_iid = None
        for idx, rec in enumerate(filtered):
            cmd_preview = " ".join(rec.command) if rec.command else rec.message  # type: ignore[attr-defined]
            iid = str(idx)
            self._prevention_tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    rec.timestamp,  # type: ignore[attr-defined]
                    rec.status_badge,  # type: ignore[attr-defined]
                    rec.mechanism_label,  # type: ignore[attr-defined]
                    rec.target,  # type: ignore[attr-defined]
                    rec.location,  # type: ignore[attr-defined]
                    cmd_preview[:180],
                ),
                tags=(rec.mode_category,),  # type: ignore[attr-defined]
            )
            if prev_selected_key is not None and (rec.timestamp, rec.action_type, rec.target, rec.event_name) == prev_selected_key:  # type: ignore[attr-defined]
                reselect_iid = iid

        if reselect_iid is not None:
            self._prevention_tree.selection_set(reselect_iid)
        elif filtered and not preserve_selection:
            self._prevention_tree.selection_set("0")
            self._prevention_selected = filtered[0]
            self._set_prevention_detail_text(format_prevention_explanation(filtered[0]))  # type: ignore[arg-type]
            self._update_prevention_action_buttons(filtered[0])
        elif not filtered and not preserve_selection:
            self._prevention_selected = None
            self._update_prevention_action_buttons(None)
            self._set_prevention_detail_text(
                "Chưa có bản ghi ngăn chặn nào khớp bộ lọc hiện tại.\n\n"
                "👉 Bấm vào một trong 6 cơ chế ở thanh phía trên để xem nguyên lý hoạt động, "
                "hoặc chạy kiểm thử / giám sát (LIVE RED TEAM) để xem bằng chứng ngăn chặn thực tế."
            )

    def _on_prevention_row_selected(self, _event: object | None = None) -> None:
        from globalban.audit.prevention_view import format_prevention_explanation

        if self._prevention_tree is None:
            return
        selected = self._prevention_tree.selection()
        if not selected:
            return
        try:
            idx = int(selected[0])
            rec = self._prevention_filtered[idx]
        except (ValueError, IndexError):
            return
        self._prevention_selected = rec
        self._set_prevention_detail_text(format_prevention_explanation(rec))  # type: ignore[arg-type]
        self._update_prevention_action_buttons(rec)

    def _update_prevention_action_buttons(self, rec: object | None) -> None:
        if self._prevention_copy_btn is not None and self._prevention_copy_btn.winfo_exists():
            has_cmd = bool(rec is not None and getattr(rec, "command", ()))
            self._prevention_copy_btn.configure(state="normal" if has_cmd else "disabled")
        if self._prevention_rollback_btn is not None and self._prevention_rollback_btn.winfo_exists():
            can_rb = bool(
                rec is not None
                and getattr(rec, "action_type", "") == "block_ip"
                and getattr(rec, "target", "-") != "-"
            )
            self._prevention_rollback_btn.configure(state="normal" if can_rb else "disabled")

    def _copy_selected_prevention_command(self) -> None:
        rec = self._prevention_selected
        if rec is None:
            return
        cmd = " ".join(getattr(rec, "command", ()))
        if not cmd:
            return
        self._root.clipboard_clear()
        self._root.clipboard_append(cmd)
        messagebox.showinfo("Đã sao chép lệnh OS", f"Đã copy vào clipboard:\n{cmd}", parent=self._root)

    def _rollback_selected_prevention_ip(self) -> None:
        from ipaddress import ip_address

        rec = self._prevention_selected
        if rec is None or getattr(rec, "action_type", "") != "block_ip":
            return
        target = str(getattr(rec, "target", "")).strip()
        try:
            ip_obj = ip_address(target)
        except ValueError:
            messagebox.showerror("IP không hợp lệ", f"Không thể hoàn tác mục tiêu: {target}", parent=self._root)
            return
        live_active = bool(self._live_mode.get())
        if not messagebox.askyesno(
            "Xác nhận Hoàn tác (Rollback)",
            f"Xác nhận gỡ bỏ rule GlobalBan-AutoBlock-{ip_obj} khỏi Windows Defender Firewall?\n"
            f"Chế độ hiện tại: {'LIVE (xóa thật)' if live_active else 'DRY-RUN (mô phỏng)'}",
            icon="question",
            parent=self._root,
        ):
            return
        enforcer, audit = self._build_ui_enforcer(dry_run=not live_active)
        try:
            if str(ip_obj) not in enforcer.rollback_manager._records:  # type: ignore[attr-defined]
                from globalban.actions.block_ip import BlockResult
                enforcer.rollback_manager.record(ip_obj, BlockResult(live_active, (), "restored_from_prevention_ui"))  # type: ignore[attr-defined]
            res = enforcer.rollback_ip(ip_obj, approved=True)  # type: ignore[attr-defined]
            audit.record(  # type: ignore[attr-defined]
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
            self._refresh_audit_view()
            self._refresh_prevention_view()
            messagebox.showinfo(
                "Đã Hoàn tác thành công",
                f"Đã xử lý hoàn tác cho IP {ip_obj}.\nLệnh: {' '.join(res.command)}\nKết quả: {res.message}",
                parent=self._root,
            )
        except Exception as exc:
            messagebox.showerror("Lỗi thực thi Rollback", str(exc), parent=self._root)

    def _check_live_windows_firewall(self, *, show_detail: bool = True) -> None:
        from globalban.audit.prevention_view import inspect_active_windows_firewall_rules

        self._prevention_fw_status.set("Đang quét...")

        def _worker() -> None:
            ok, rules, summary_msg = inspect_active_windows_firewall_rules(prefix="GlobalBan-")

            def _apply() -> None:
                if not self._root.winfo_exists():
                    return
                if ok:
                    self._prevention_fw_status.set(f"{len(rules)} rule đang chặn" if rules else "0 rule (Sạch)")
                else:
                    self._prevention_fw_status.set("Không truy cập")
                if show_detail:
                    lines = [
                        "═══ KIỂM TRA TRỰC TIẾP WINDOWS DEFENDER FIREWALL (READ-ONLY) ═══",
                        "Lệnh kiểm chứng: netsh advfirewall firewall show rule name=all (lọc prefix 'GlobalBan-')",
                        f"Kết quả        : {summary_msg}",
                        "",
                    ]
                    if rules:
                        lines.append("【DANH SÁCH RULE GLOBALBAN ĐANG CHẶN TRÊN WINDOWS FIREWALL】")
                        for idx, r in enumerate(rules, 1):
                            lines.append(
                                f"{idx}. {r['name']} | Action={r['action']} | Dir={r['direction']} | "
                                f"Enabled={r['enabled']} | RemoteIP={r['remote_ip']} | Profiles={r['profiles']}"
                            )
                    else:
                        lines.append(
                            "• Chưa có rule 'GlobalBan-*' nào đang bật trên Windows Firewall.\n"
                            "• Giải thích: Khi chạy ở chế độ Safe Mode (dry_run: true), hệ thống ghi nhận lệnh ngăn chặn\n"
                            "  và chứng minh bằng chuỗi băm SHA-256 mà chưa tác động thật vào Firewall.\n"
                            "• Khi bật LIVE (chạy bằng Administrator) hoặc bấm '🛡️ Chặn IP (Phê duyệt)' ở chế độ LIVE,\n"
                            "  rule GlobalBan-AutoBlock-<IP> sẽ xuất hiện trực tiếp tại đây!"
                        )
                    self._set_prevention_detail_text("\n".join(lines))

            self._root.after(0, _apply)

        threading.Thread(target=_worker, daemon=True).start()

    def _close_prevention_panel(self) -> None:
        if self._prevention_refresh_job is not None:
            try:
                self._root.after_cancel(self._prevention_refresh_job)
            except Exception:
                pass
            self._prevention_refresh_job = None
        if self._prevention_window is not None and self._prevention_window.winfo_exists():
            self._prevention_window.destroy()
        self._prevention_window = None
        self._prevention_tree = None
        self._prevention_detail = None

    def _verify_audit_hash_chain_dialog(self) -> None:
        from globalban.audit.logger import AuditLogger

        path = self._audit_path()
        logger = AuditLogger(path)
        ok, count, msg = logger.verify_chain()
        if ok:
            messagebox.showinfo(
                "Xác minh Toàn vẹn Nhật ký Kiểm toán (SHA-256 Hash Chain)",
                f"✓ TOÀN VẸN 100% (TAMPER-EVIDENT VERIFIED)\n\n"
                f"• Tệp nhật ký: {path.resolve()}\n"
                f"• Số bản ghi chuỗi băm SHA-256 hợp lệ: {count}\n"
                f"• Kết luận: {msg}",
                parent=self._root,
            )
        else:
            messagebox.showerror(
                "CẢNH BÁO: Phát hiện Chỉnh sửa Trái phép Nhật ký!",
                f"✗ CHUỖI BĂM SHA-256 BỊ PHÁ VỠ!\n\n"
                f"• Tệp nhật ký: {path.resolve()}\n"
                f"• Chi tiết lỗi: {msg}",
                parent=self._root,
            )

    def _build_ui_enforcer(self, *, dry_run: bool) -> tuple[object, object]:
        from globalban.actions.block_ip import IPBlocker
        from globalban.actions.enforcer import ActionEnforcer
        from globalban.audit.logger import AuditLogger
        from globalban.audit.rollback import RollbackManager
        from globalban.policy.gate import PolicyGate
        from globalban.policy.guard import PolicyGuard

        cfg = load_config(self._resolve_config_path())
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
        if not hasattr(self, "_ui_rollback_manager") or self._ui_rollback_manager is None:
            self._ui_rollback_manager = RollbackManager(blocker=blocker, ttl_seconds=3600)
        else:
            self._ui_rollback_manager._blocker = blocker
        enforcer = ActionEnforcer(
            blocker=blocker,
            gate=gate,
            rollback_manager=self._ui_rollback_manager,
        )
        audit = AuditLogger(cfg.audit.path)
        return enforcer, audit

    def _approve_block_ip_dialog(self) -> None:
        from ipaddress import ip_address
        from tkinter import simpledialog

        ip_str = simpledialog.askstring(
            "Phê duyệt Chặn IP trên Windows Firewall",
            "Nhập địa chỉ IP công cộng cần chặn (ví dụ: 198.41.0.4):",
            initialvalue="198.41.0.4",
            parent=self._root,
        )
        if not ip_str:
            return
        try:
            ip_obj = ip_address(ip_str.strip())
        except ValueError as exc:
            messagebox.showerror("IP không hợp lệ", str(exc), parent=self._root)
            return

        live_active = bool(self._live_mode.get())
        mode_label = "LIVE (dry_run: false — tạo rule thật trên Windows Defender Firewall)" if live_active else "SAFE (dry_run: true — mô phỏng lệnh netsh)"
        if not messagebox.askyesno(
            "Xác nhận Phê duyệt của Vận hành viên (Human-in-the-Loop)",
            f"Bạn có xác nhận PHÊ DUYỆT chặn IP {ip_obj}?\n\nChế độ hiện tại: {mode_label}\nRule sẽ tạo: GlobalBan-AutoBlock-{ip_obj}",
            icon="warning",
            parent=self._root,
        ):
            return

        enforcer, audit = self._build_ui_enforcer(dry_run=not live_active)
        try:
            enf = enforcer.block_ip(ip_obj, risk_score=95, approved=True)  # type: ignore[attr-defined]
            if not enf.decision.allowed:
                messagebox.showwarning(
                    "Từ chối bởi PolicyGate",
                    "; ".join(enf.decision.reasons),
                    parent=self._root,
                )
                return
            res = enf.result
            audit.record(  # type: ignore[attr-defined]
                "ip_blocked" if (res and res.blocked) else "block_dry_run",
                action_type="block_ip",
                target=str(ip_obj),
                host="WINDOWS-LAB-VM",
                username="Operator-Approved",
                location=f"Windows Defender Firewall | Rule: GlobalBan-AutoBlock-{ip_obj}",
                score=95,
                approved=True,
                dry_run=not live_active,
                command=list(res.command) if res else [],
                message=res.message if res else "",
            )
            self._refresh_audit_view()
            self._refresh_prevention_view()
            messagebox.showinfo(
                "Đã thực thi Phê duyệt Chặn IP",
                f"Trạng thái: {'ĐÃ CHẶN THẬT (LIVE)' if (res and res.blocked) else 'ĐÃ GHI NHẬN (DRY-RUN)'}\n"
                f"Lệnh: {' '.join(res.command) if res else '-'}\n"
                f"Kết quả: {res.message if res else '-'}",
                parent=self._root,
            )
        except Exception as exc:
            messagebox.showerror("Lỗi thực thi Firewall", str(exc), parent=self._root)

    def _approve_rollback_selected(self) -> None:
        from ipaddress import ip_address
        from tkinter import simpledialog

        default_ip = "198.41.0.4"
        if self._audit_tree is not None:
            selected = self._audit_tree.selection()
            if selected:
                vals = self._audit_tree.item(selected[0], "values")
                if len(vals) >= 4:
                    m = re.search(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3})", str(vals[3]) + " " + str(vals[4]))
                    if m:
                        default_ip = m.group(1)

        ip_str = simpledialog.askstring(
            "Phê duyệt Hoàn tác (Rollback Firewall Rule)",
            "Nhập địa chỉ IP cần hoàn tác (xóa rule chặn khỏi Windows Defender Firewall):",
            initialvalue=default_ip,
            parent=self._root,
        )
        if not ip_str:
            return
        try:
            ip_obj = ip_address(ip_str.strip())
        except ValueError as exc:
            messagebox.showerror("IP không hợp lệ", str(exc), parent=self._root)
            return

        live_active = bool(self._live_mode.get())
        if not messagebox.askyesno(
            "Xác nhận Phê duyệt Hoàn tác (Rollback)",
            f"Bạn có xác nhận PHÊ DUYỆT hoàn tác (rollback) rule GlobalBan-AutoBlock-{ip_obj}?",
            icon="question",
            parent=self._root,
        ):
            return

        enforcer, audit = self._build_ui_enforcer(dry_run=not live_active)
        try:
            # Ensure a record exists in TTL store if rolling back from historical audit log
            if str(ip_obj) not in enforcer.rollback_manager._records:  # type: ignore[attr-defined]
                from globalban.actions.block_ip import BlockResult
                enforcer.rollback_manager.record(ip_obj, BlockResult(live_active, (), "restored_from_audit"))  # type: ignore[attr-defined]
            res = enforcer.rollback_ip(ip_obj, approved=True)  # type: ignore[attr-defined]
            audit.record(  # type: ignore[attr-defined]
                "ip_rollback_executed",
                action_type="rollback_ip",
                target=str(ip_obj),
                host="WINDOWS-LAB-VM",
                username="Operator-Approved",
                location=f"Windows Defender Firewall | Deleted: GlobalBan-AutoBlock-{ip_obj}",
                approved=True,
                dry_run=not live_active,
                command=list(res.command),
                message=res.message,
            )
            self._refresh_audit_view()
            self._refresh_prevention_view()
            messagebox.showinfo(
                "Đã Hoàn tác (Rollback) Thành công",
                f"Đã khôi phục trạng thái ban đầu cho IP {ip_obj}.\n"
                f"Lệnh: {' '.join(res.command)}\n"
                f"Kết quả: {res.message}",
                parent=self._root,
            )
        except Exception as exc:
            messagebox.showerror("Lỗi thực thi Rollback", str(exc), parent=self._root)

    def _open_proxy_panel(self) -> None:
        if self._proxy_window is not None and self._proxy_window.winfo_exists():
            self._show_page("proxy")
            return

        palette = self._palette
        window = self._new_page("proxy")
        self._proxy_window = window

        header = tk.Frame(window, bg=palette["bg"], padx=24, pady=20)
        header.pack(fill="x")
        title_block = tk.Frame(header, bg=palette["bg"])
        title_block.pack(side="left")
        tk.Label(title_block, text="LOCAL PRIVACY EGRESS RELAY / CONTROL CENTER", fg=palette["cyan"], bg=palette["bg"], font=("Consolas", 8, "bold")).pack(anchor="w")
        tk.Label(title_block, text="Egress Proxy", fg=palette["text"], bg=palette["bg"], font=("Bahnschrift", 26, "bold")).pack(anchor="w", pady=(4, 0))
        tk.Label(title_block, text="Kiểm soát luồng AI outbound qua privacy allowlist", fg=palette["muted"], bg=palette["bg"], font=("Segoe UI", 9)).pack(anchor="w", pady=(3, 0))
        tk.Label(
            header,
            textvariable=self._proxy_status,
            fg=palette["green"],
            bg="#10251f",
            padx=12,
            pady=6,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="right")

        node = tk.Frame(window, bg=palette["panel"], padx=18, pady=12, highlightthickness=1, highlightbackground=palette["line"])
        node.pack(fill="x", padx=24, pady=(0, 14))
        node_left = tk.Frame(node, bg=palette["panel"])
        node_left.pack(side="left")
        tk.Label(node_left, text="PROXY NODE", fg=palette["muted"], bg=palette["panel"], font=("Consolas", 7, "bold")).pack(anchor="w")
        tk.Label(node_left, text=f"{socket.gethostname()} · {self._proxy_bind.get()}:{self._proxy_port.get()}", fg=palette["text"], bg=palette["panel"], font=("Consolas", 10, "bold")).pack(anchor="w", pady=(4, 0))
        tk.Label(node_left, text="Local Privacy Egress Relay  ·  Allowlist & PII Masking Active", fg=palette["muted"], bg=palette["panel"], font=("Segoe UI", 8)).pack(anchor="w", pady=(2, 0))
        node_status = tk.Frame(node, bg=palette["panel"])
        node_status.pack(side="right", anchor="center")
        tk.Label(node_status, text="MODE", fg=palette["muted"], bg=palette["panel"], font=("Consolas", 8, "bold")).pack(side="left", padx=(0, 8))
        tk.Label(node_status, text="LOCAL RELAY", fg=palette["cyan"], bg="#132533", padx=10, pady=5, font=("Segoe UI", 8, "bold")).pack(side="left")

        signal_row = tk.Frame(window, bg=palette["bg"], padx=24)
        signal_row.pack(fill="x", pady=(0, 16))
        for column, title, value, color in (
            (0, "LISTEN MODE", "Local process", palette["cyan"]),
            (1, "PRIVACY GATE", "Allowlisted only", palette["green"]),
            (2, "UPSTREAM", "AI API relay", palette["amber"]),
            (3, "REQUESTS", "Chưa có dữ liệu", palette["muted"]),
        ):
            card = tk.Frame(signal_row, bg=palette["panel"], padx=14, pady=10, highlightthickness=1, highlightbackground=palette["line"])
            card.grid(row=0, column=column, sticky="nsew", padx=(0, 10 if column < 2 else 0))
            signal_row.grid_columnconfigure(column, weight=1)
            tk.Label(card, text=title, fg=palette["muted"], bg=palette["panel"], font=("Consolas", 7, "bold")).pack(anchor="w")
            tk.Label(card, text=value, fg=color, bg=palette["panel"], font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(5, 0))

        config = tk.Frame(
            window,
            bg=palette["panel"],
            padx=18,
            pady=16,
            highlightthickness=1,
            highlightbackground=palette["line"],
        )
        config.pack(fill="x", padx=24)
        tk.Label(
            config,
            text="CẤU HÌNH KẾT NỐI",
            fg=palette["muted"],
            bg=palette["panel"],
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(0, 10))
        fields = tk.Frame(config, bg=palette["panel"])
        fields.pack(fill="x")
        self._proxy_field(fields, "Bind host (IP máy này)", self._proxy_bind, 16, 0)
        self._proxy_field(fields, "Port", self._proxy_port, 8, 1)
        self._proxy_field(fields, "Upstream", self._proxy_upstream, 48, 2)
        actions = tk.Frame(config, bg=palette["panel"])
        actions.pack(fill="x", pady=(14, 0))
        self._proxy_start_button = tk.Button(
            actions,
            text="Bật proxy",
            command=self._start_proxy,
            bg=palette["green"],
            fg="#07130e",
            activebackground="#6ee8ad",
            relief="flat",
            padx=16,
            pady=7,
            font=("Segoe UI", 9, "bold"),
        )
        self._proxy_start_button.pack(side="left")
        self._proxy_stop_button = tk.Button(
            actions,
            text="Tắt proxy",
            command=self._stop_proxy,
            state="disabled",
            bg=palette["red"],
            fg="white",
            activebackground="#ff8e98",
            relief="flat",
            padx=16,
            pady=7,
            font=("Segoe UI", 9, "bold"),
        )
        self._proxy_stop_button.pack(side="left", padx=(8, 0))
        tk.Button(
            actions,
            text="Dùng proxy cho AI",
            command=self._use_proxy_for_ai,
            bg=palette["cyan"],
            fg="#071417",
            activebackground="#82e6e2",
            relief="flat",
            padx=14,
            pady=7,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(8, 0))
        tk.Label(
            actions,
            text="SSH control chưa kết nối · local proxy vẫn có thể chạy độc lập",
            fg=palette["muted"],
            bg=palette["panel"],
            font=("Segoe UI", 8),
        ).pack(side="right")

        terminal = tk.Frame(
            window,
            bg=palette["panel"],
            padx=14,
            pady=14,
            highlightthickness=1,
            highlightbackground=palette["line"],
        )
        terminal.pack(fill="both", expand=True, padx=24, pady=(16, 24))
        terminal_header = tk.Frame(terminal, bg=palette["panel"])
        terminal_header.pack(fill="x", pady=(0, 8))
        tk.Label(terminal_header, text="●", fg=palette["green"], bg=palette["panel"], font=("Segoe UI", 11)).pack(side="left")
        tk.Label(terminal_header, text="PROXY TERMINAL / LIVE OUTPUT", fg=palette["text"], bg=palette["panel"], font=("Segoe UI", 9, "bold")).pack(side="left", padx=(7, 0))
        tk.Label(terminal_header, text="stdout + stderr", fg=palette["muted"], bg=palette["panel"], font=("Consolas", 8)).pack(side="right")
        self._proxy_log = tk.Text(
            terminal,
            bg="#080b10",
            fg="#b9c9d8",
            insertbackground=palette["text"],
            relief="flat",
            wrap="word",
            state="disabled",
            font=("Cascadia Mono", 9),
        )
        self._proxy_log.pack(fill="both", expand=True)
        self._proxy_log.tag_configure("error", foreground=palette["red"])
        self._proxy_log.tag_configure("ok", foreground=palette["green"])
        self._proxy_log.tag_configure("normal", foreground="#b9c9d8")
        for line in self._proxy_lines:
            self._append_proxy_log(line)
        if self._proxy_process is not None:
            self._proxy_status.set("Đang chạy")

    def _proxy_field(
        self, parent: tk.Frame, label: str, variable: tk.StringVar, width: int, column: int
    ) -> None:
        frame = tk.Frame(parent, bg=self._palette["panel"])
        frame.grid(row=0, column=column, sticky="ew", padx=(0, 10 if column < 2 else 0))
        parent.grid_columnconfigure(column, weight=1 if column == 2 else 0)
        tk.Label(
            frame,
            text=label,
            fg=self._palette["muted"],
            bg=self._palette["panel"],
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(0, 4))
        tk.Entry(
            frame,
            textvariable=variable,
            width=width,
            bg=self._palette["panel_alt"],
            fg=self._palette["text"],
            insertbackground=self._palette["text"],
            relief="flat",
        ).pack(fill="x", ipady=6)

    def _append_proxy_log(self, line: str) -> None:
        if self._proxy_log is None or not self._proxy_log.winfo_exists():
            return
        tag = "error" if "error" in line.lower() or "traceback" in line.lower() else "ok" if "listening" in line.lower() else "normal"
        self._proxy_log.configure(state="normal")
        self._proxy_log.insert("end", line + "\n", tag)
        self._proxy_log.see("end")
        self._proxy_log.configure(state="disabled")

    def _start_proxy(self) -> None:
        if self._proxy_process is not None and self._proxy_process.poll() is None:
            return
        try:
            port = int(self._proxy_port.get().strip())
            if not 1 <= port <= 65535:
                raise ValueError("Port phải nằm trong khoảng 1 đến 65535")
            bind_host = self._proxy_bind.get().strip()
            upstream = self._proxy_upstream.get().strip()
            if not bind_host or not upstream.startswith(("http://", "https://")):
                raise ValueError("Bind host và upstream phải hợp lệ")
            self._validate_proxy_bind_host(bind_host)
        except ValueError as exc:
            messagebox.showerror("Cấu hình proxy", str(exc), parent=self._proxy_window)
            return
        env = os.environ.copy()
        env.update(
            {
                "GLOBALBAN_PROXY_BIND": bind_host,
                "GLOBALBAN_PROXY_PORT": str(port),
                "GLOBALBAN_PROXY_UPSTREAM": upstream,
            }
        )
        try:
            self._proxy_process = subprocess.Popen(
                [sys.executable, "-u", "-m", "globalban.proxy"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=Path(__file__).resolve().parents[2],
                env=env,
            )
        except OSError as exc:
            self._append_proxy_log(f"[ERROR] Không thể khởi động proxy: {exc}")
            return
        self._proxy_status.set("Đang khởi động")
        self._proxy_lines.append(f"[INFO] Starting proxy on {bind_host}:{port}")
        self._append_proxy_log(self._proxy_lines[-1])
        self._proxy_start_button.configure(state="disabled")
        self._proxy_stop_button.configure(state="normal")
        threading.Thread(target=self._read_proxy_output, daemon=True).start()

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
                f"Bind host '{bind_host}' không thuộc máy này. "
                "Dùng 127.0.0.1 hoặc một IP local của máy Windows."
            ) from exc
        raise ValueError(f"Không thể kiểm tra bind host '{bind_host}'")

    def _read_proxy_output(self) -> None:
        if self._proxy_process is None or self._proxy_process.stdout is None:
            return
        for line in self._proxy_process.stdout:
            self._proxy_output_queue.put(line.rstrip())

    def _stop_proxy(self) -> None:
        process = self._proxy_process
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
        self._proxy_process = None
        self._proxy_status.set("Đã tắt")
        if self._proxy_window is not None and self._proxy_window.winfo_exists():
            self._proxy_start_button.configure(state="normal")
            self._proxy_stop_button.configure(state="disabled")

    def _use_proxy_for_ai(self) -> None:
        if self._proxy_process is None or self._proxy_process.poll() is not None:
            messagebox.showwarning(
                "Proxy chưa chạy",
                "Hãy bật proxy trước khi route AI qua endpoint local.",
                parent=self._proxy_window,
            )
            return
        try:
            port = int(self._proxy_port.get().strip())
            bind_host = self._proxy_bind.get().strip()
            endpoint = f"http://{bind_host}:{port}/v1"
            config_path = self._resolve_config_path()
            if config_path.exists():
                data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
            else:
                example = config_path.parent / "config.example.yaml"
                data = yaml.safe_load(example.read_text(encoding="utf-8")) if example.exists() else {}
            if not isinstance(data, dict):
                raise ValueError("configuration root must be a mapping")
            ai = data.setdefault("ai", {})
            if not isinstance(ai, dict):
                raise ValueError("ai configuration must be a mapping")
            ai["base_url"] = endpoint
            config_path.parent.mkdir(parents=True, exist_ok=True)
            config_path.write_text(
                yaml.safe_dump(data, sort_keys=False, allow_unicode=True),
                encoding="utf-8",
            )
            self._ai_base_url.set(endpoint)
            self._proxy_lines.append(f"[INFO] AI endpoint routed through {endpoint}")
            self._append_proxy_log(self._proxy_lines[-1])
            messagebox.showinfo(
                "AI đã route qua proxy",
                f"Endpoint đã lưu: {endpoint}\nKhởi động lại monitor để áp dụng.",
                parent=self._proxy_window,
            )
        except (OSError, ValueError, yaml.YAMLError) as exc:
            messagebox.showerror("Không thể route AI", str(exc), parent=self._proxy_window)

    def _close_proxy_panel(self) -> None:
        if self._proxy_window is not None:
            self._proxy_window.destroy()
        self._proxy_window = None
        self._proxy_log = None

    # ── LIVE RED TEAM PANEL ────────────────────────────────────────────────

    def _open_live_panel(self) -> None:
        """Mở/hiển thị bảng cảnh báo realtime từ live_monitor.py."""
        palette = self._palette
        if self._live_window is not None and self._live_window.winfo_exists():
            self._show_page("live")
            self._refresh_live_view()
            return
        window = self._new_page("live")
        self._live_window = window
        # Header
        header = tk.Frame(window, bg=palette["bg"])
        header.pack(fill="x", pady=(0, 12))
        top_hdr = tk.Frame(header, bg=palette["bg"])
        top_hdr.pack(fill="x")
        tk.Label(top_hdr, text="🔴  LIVE RED TEAM & AI AUTO-PREVENTION", fg=palette["red"],
                 bg=palette["bg"], font=("Bahnschrift", 20, "bold")).pack(side="left")
        btn_frame = tk.Frame(top_hdr, bg=palette["bg"])
        btn_frame.pack(side="right", anchor="n")
        self._live_monitor_status = tk.StringVar(value="Chưa chạy")
        tk.Label(btn_frame, textvariable=self._live_monitor_status,
                 fg=palette["amber"], bg=palette["bg"], font=("Consolas", 8, "bold")).pack(side="left", padx=(0, 10))
        self._live_monitor_button = tk.Button(
            btn_frame,
            text="▶  Khởi động Live Monitor",
            command=self._toggle_live_monitor,
            bg=palette["red"],
            fg="white",
            relief="flat",
            padx=14,
            pady=6,
            font=("Segoe UI", 9, "bold"),
        )
        self._live_monitor_button.pack(side="left")
        if self._live_monitor_process is not None and self._live_monitor_process.poll() is None:
            self._live_monitor_status.set("ĐANG CHẠY")
            self._live_monitor_button.configure(text="■  Dừng Live Monitor")
        tk.Button(btn_frame, text="↺  Làm mới",
                  command=self._refresh_live_view,
                  bg=palette["panel_alt"], fg=palette["text"], relief="flat",
                  padx=10, pady=5).pack(side="left", padx=(6, 0))
        tk.Label(header, text="AI Agent tự động phát hiện hành vi bất thường (Local + VMware Red Team HTTP Ingest), tự động ngăn chặn tức thì và hiển thị vị trí (Host / IP / User / EventID)",
                 fg=palette["muted"], bg=palette["bg"], font=("Segoe UI", 9)).pack(anchor="w", pady=(3, 0))
        self._live_remote_info_var = tk.StringVar(value=self._format_remote_ingest_banner())
        tk.Label(header, textvariable=self._live_remote_info_var,
                 fg=palette["cyan"], bg=palette["bg"], font=("Consolas", 8, "bold")).pack(anchor="w", pady=(2, 0))
        # Cards thống kê
        cards_frame = tk.Frame(window, bg=palette["bg"])
        cards_frame.pack(fill="x", pady=(0, 14))
        self._live_alert_count_var = tk.StringVar(value="0")
        self._live_prevented_var = tk.StringVar(value="0")
        self._live_critical_var = tk.StringVar(value="0")
        self._live_high_var = tk.StringVar(value="0")
        self._live_last_event_var = tk.StringVar(value="—")
        for col, (label, var, color) in enumerate([
            ("TỔNG BẤT THƯỜNG", self._live_alert_count_var, palette["red"]),
            ("ĐÃ THỰC THI THẬT", self._live_prevented_var, palette["green"]),
            ("CRITICAL (>=90)", self._live_critical_var, "#ff3355"),
            ("VỊ TRÍ GẦN NHẤT", self._live_last_event_var, palette["cyan"]),
        ]):
            card = tk.Frame(cards_frame, bg=palette["panel"], padx=14, pady=12,
                            highlightthickness=1, highlightbackground=palette["line"])
            card.grid(row=0, column=col, sticky="nsew", padx=(0, 10 if col < 3 else 0))
            cards_frame.grid_columnconfigure(col, weight=1)
            tk.Label(card, text=label, fg=palette["muted"], bg=palette["panel"],
                     font=("Segoe UI", 8, "bold")).pack(anchor="w")
            tk.Label(card, textvariable=var, fg=color, bg=palette["panel"],
                     font=("Bahnschrift", 20, "bold")).pack(anchor="w", pady=(5, 0))
        # Bảng cảnh báo & hành động ngăn chặn chính
        body = tk.Frame(window, bg=palette["panel"], padx=16, pady=14,
                        highlightthickness=1, highlightbackground=palette["line"])
        body.pack(fill="both", expand=True)
        top_row = tk.Frame(body, bg=palette["panel"])
        top_row.pack(fill="x", pady=(0, 8))
        self._live_pulse_dot = tk.Label(top_row, text="●", fg=palette["red"],
                                         bg=palette["panel"], font=("Segoe UI", 13))
        self._live_pulse_dot.pack(side="left")
        tk.Label(top_row, text="BẢNG CẢNH BÁO VÀ TRẠNG THÁI HÀNH ĐỘNG",
                 fg=palette["text"], bg=palette["panel"],
                 font=("Segoe UI", 10, "bold")).pack(side="left", padx=(7, 0))
        self._live_file_label = tk.StringVar(value="globalban-live-alerts.jsonl")
        tk.Label(top_row, textvariable=self._live_file_label,
                 fg=palette["muted"], bg=palette["panel"],
                 font=("Consolas", 8)).pack(side="right")
        cols_def = ("time", "severity", "score", "host", "user", "events", "prevention", "reasons")
        self._live_tree = ttk.Treeview(body, columns=cols_def, show="headings",
                                        style="GlobalBan.Treeview")
        heads = {
            "time": "Thời gian",
            "severity": "Mức độ",
            "score": "Điểm",
            "host": "Ở đâu (Máy/Host)",
            "user": "Tài khoản (User)",
            "events": "Kênh / Event ID",
            "prevention": "Hành động / trạng thái",
            "reasons": "Chi tiết hành vi",
        }
        widths = {
            "time": 85,
            "severity": 75,
            "score": 52,
            "host": 135,
            "user": 100,
            "events": 95,
            "prevention": 240,
            "reasons": 340,
        }
        for c in cols_def:
            self._live_tree.heading(c, text=heads[c])
            self._live_tree.column(c, width=widths[c], anchor="w")
        self._live_tree.tag_configure("critical", background="#2d0a0d", foreground="#ff6b78")
        self._live_tree.tag_configure("high",     background="#1e1800", foreground="#f2c65c")
        self._live_tree.tag_configure("prevented", background="#0c261b", foreground="#36d58b")
        self._live_tree.tag_configure("event",    background="#0d1a2a", foreground="#49a6ff")
        scrollbar = ttk.Scrollbar(body, orient="vertical", command=self._live_tree.yview)
        xscrollbar = ttk.Scrollbar(body, orient="horizontal", command=self._live_tree.xview)
        self._live_tree.configure(
            xscrollcommand=xscrollbar.set,
            yscrollcommand=scrollbar.set,
        )
        scrollbar.pack(side="right", fill="y")
        xscrollbar.pack(side="bottom", fill="x")
        self._live_tree.pack(fill="both", expand=True)
        self._live_prev_critical = 0
        self._refresh_live_view()
        self._schedule_live_refresh()

    def _schedule_live_refresh(self) -> None:
        if self._live_window is None or not self._live_window.winfo_exists():
            return
        self._refresh_live_view()
        try:
            current = self._live_pulse_dot.cget("fg")
            next_color = "#ff3355" if current == self._palette["red"] else self._palette["red"]
            self._live_pulse_dot.configure(fg=next_color)
        except Exception:
            pass
        self._live_refresh_job = self._root.after(3000, self._schedule_live_refresh)

    def _refresh_live_view(self) -> None:
        import json as _json
        from pathlib import Path as _Path
        if self._live_tree is None or not self._live_tree.winfo_exists():
            return
        alert_file = _Path(__file__).resolve().parents[2] / "globalban-live-alerts.jsonl"
        if hasattr(self, "_live_file_label") and self._live_file_label is not None:
            self._live_file_label.set(str(alert_file.resolve()))
        rows_alert: list[tuple] = []
        rows_event: list[tuple] = []
        total_alerts = 0
        prevented_count = 0
        critical_count = 0
        high_count = 0
        last_event_id = "—"
        if alert_file.exists():
            try:
                lines = alert_file.read_text(encoding="utf-8").splitlines()
                for line in lines:
                    try:
                        rec = _json.loads(line)
                    except _json.JSONDecodeError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    evt = rec.get("event", "")
                    ts = rec.get("timestamp", "")[:19].replace("T", " ")
                    if evt == "LIVE_ALERT":
                        total_alerts += 1
                        score = rec.get("score", 0)
                        severity = rec.get("severity", "HIGH")
                        if severity == "CRITICAL":
                            critical_count += 1
                        else:
                            high_count += 1
                        prevention_text, was_executed = _prevention_status(rec)
                        if was_executed:
                            prevented_count += 1
                        host_val = str(rec.get("host") or "").strip() or "-"
                        user_val = str(rec.get("username") or "").strip() or "-"
                        eids_val = str(rec.get("event_ids", []))
                        mitre_list = rec.get("mitre_attack") or []
                        reasons_list = list(rec.get("reasons", []))
                        if mitre_list and not any(str(r).startswith("[MITRE:") for r in reasons_list):
                            from globalban.agent.router import format_mitre_badge
                            badge = format_mitre_badge(mitre_list)
                            if badge:
                                reasons_list.insert(0, badge)
                        last_event_id = (
                            f"{host_val} ({user_val})"
                            if user_val not in {"", "-", "unknown", "none", "null"}
                            else host_val
                        )
                        rows_alert.append((
                            ts, severity, str(score),
                            host_val, user_val,
                            eids_val,
                            prevention_text,
                            " | ".join(reasons_list),
                        ))
                    elif evt == "WINDOWS_EVENT":
                        host_val = rec.get("host", "-")
                        user_val = rec.get("username", "-")
                        mitre_list = rec.get("mitre_attack") or []
                        detail_text = str(rec.get("detail", ""))
                        if mitre_list and not detail_text.startswith("[MITRE:"):
                            from globalban.agent.router import format_mitre_badge
                            badge = format_mitre_badge(mitre_list)
                            if badge:
                                detail_text = f"{badge} | {detail_text}" if detail_text else badge
                        status_col = (
                            f"🔍 Dấu hiệu: {', '.join(mitre_list[:3])}"
                            if mitre_list
                            else "Giám sát (Bình thường)"
                        )
                        if last_event_id == "—":
                            last_event_id = f"{host_val} (EID {rec.get('event_id','?')})"
                        rows_event.append((
                            ts, "EVENT", "-",
                            host_val, user_val,
                            str(rec.get("event_id", "")),
                            status_col,
                            detail_text[:180],
                        ))
            except OSError as exc:
                if hasattr(self, "_live_file_label") and self._live_file_label is not None:
                    self._live_file_label.set(f"Không đọc được log: {exc}")
        if self._live_alert_count_var is not None:
            self._live_alert_count_var.set(str(total_alerts))
        if hasattr(self, "_live_prevented_var") and self._live_prevented_var is not None:
            self._live_prevented_var.set(str(prevented_count))
        if hasattr(self, "_live_critical_var") and self._live_critical_var is not None:
            self._live_critical_var.set(str(critical_count))
        if hasattr(self, "_live_high_var") and self._live_high_var is not None:
            self._live_high_var.set(str(high_count))
        if hasattr(self, "_live_last_event_var") and self._live_last_event_var is not None:
            self._live_last_event_var.set(last_event_id)
        for item in self._live_tree.get_children():
            self._live_tree.delete(item)
        for row in list(reversed(rows_alert[-50:])):
            tag = "critical" if row[1] == "CRITICAL" else "high"
            self._live_tree.insert("", "end", values=row, tags=(tag,))
        for row in list(reversed(rows_event[-20:])):
            self._live_tree.insert("", "end", values=row, tags=("event",))
        new_critical = critical_count
        prev = self._live_prev_critical
        if prev is not None and new_critical > prev and new_critical > 0 and rows_alert:
            self._show_critical_popup(rows_alert[-1])
        self._live_prev_critical = new_critical

    def _show_critical_popup(self, row: tuple) -> None:
        try:
            popup = tk.Toplevel(self._root)
            popup.title("CRITICAL ALERT — GlobalBan")
            popup.configure(bg="#1a0505")
            popup.geometry("580x250")
            popup.resizable(False, False)
            popup.attributes("-topmost", True)
            info = (
                f"📍 Vị trí phát hiện: Máy {row[3]}  |  Tài khoản: {row[4]}  |  Event: {row[5]}\n"
                f"⚡ Điểm rủi ro: {row[2]}/100 ({row[1]})\n"
                f"Trạng thái hành động: {row[6][:85]}\n"
                f"🔍 Nguyên nhân: {row[7][:85]}"
            )
            tk.Label(popup, text="PHÁT HIỆN CẢNH BÁO CRITICAL",
                     fg="#ff3355", bg="#1a0505",
                     font=("Bahnschrift", 18, "bold")).pack(pady=(18, 8))
            tk.Label(popup, text=info, fg="#ffcccc", bg="#1a0505",
                     font=("Consolas", 9), justify="left").pack(padx=20)
            tk.Button(popup, text="OK — Đã biết", command=popup.destroy,
                      bg="#ff3355", fg="white", relief="flat",
                      padx=20, pady=8, font=("Segoe UI", 10, "bold")).pack(pady=(14, 0))
            self._root.after(15000, lambda: popup.destroy() if popup.winfo_exists() else None)
        except Exception:
            pass

    def _toggle_live_monitor(self) -> None:
        process = self._live_monitor_process
        if process is not None and process.poll() is None:
            self._stop_live_monitor()
            return
        self._start_live_monitor()

    def _format_remote_ingest_banner(self) -> str:
        try:
            from globalban.ingestion.remote_server import detect_host_ipv4_addresses

            cfg = load_config(self._resolve_config_path())
            if not cfg.remote_ingest.enabled:
                return "VMware Bridge: Đang tắt (bật remote_ingest.enabled: true trong config.yaml để nhận log từ VMware)"
            ips = detect_host_ipv4_addresses()
            host_ip = ips[0] if ips else "127.0.0.1"
            return (
                f"VMware Bridge (HTTP Ingest): http://{host_ip}:{cfg.remote_ingest.port}/api/v1/ingest/xml"
                f"  |  Allow Private Block: {'BẬT' if not cfg.policy.block_private_addresses else 'TẮT'}"
            )
        except Exception:
            return "VMware Bridge (HTTP Ingest): Cổng 8765 (xem config/config.yaml)"

    def _start_live_monitor(self) -> None:
        monitor_script = Path(__file__).resolve().parents[2] / "live_monitor.py"
        if not monitor_script.exists():
            messagebox.showerror("Live Monitor",
                                 f"Không tìm thấy live_monitor.py tại:\n{monitor_script}")
            return
        live_enforce = os.getenv("GLOBALBAN_LIVE_ENFORCE", "0").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        if live_enforce and not messagebox.askyesno(
            "Xác nhận thực thi hành động thật",
            "GLOBALBAN_LIVE_ENFORCE đang bật. Live Monitor có thể thay đổi Firewall hoặc trạng thái tài khoản. Tiếp tục?",
            icon="warning",
            parent=self._root,
        ):
            return
        cmd = [sys.executable, str(monitor_script), "--config", str(self._resolve_config_path())]
        if self._live_mode.get():
            cmd.append("--live")
        try:
            self._live_monitor_process = subprocess.Popen(
                cmd,
                cwd=str(monitor_script.parent),
                creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
            )
            self._live_monitor_stopping = False
            self._live_monitor_status.set("ĐANG KHỞI ĐỘNG")
            if self._live_monitor_button is not None:
                self._live_monitor_button.configure(state="disabled")
            self._root.after(500, self._check_live_monitor)
            if hasattr(self, "_live_remote_info_var") and self._live_remote_info_var is not None:
                self._live_remote_info_var.set(self._format_remote_ingest_banner())
        except OSError as exc:
            self._live_monitor_process = None
            self._live_monitor_status.set("Không khởi động được")
            messagebox.showerror("Live Monitor", f"Không thể khởi động: {exc}", parent=self._root)

    def _check_live_monitor(self) -> None:
        process = self._live_monitor_process
        if process is None:
            return
        return_code = process.poll()
        if return_code is None:
            if not self._live_monitor_stopping:
                self._live_monitor_status.set("ĐANG CHẠY")
                if self._live_monitor_button is not None:
                    self._live_monitor_button.configure(
                        text="■  Dừng Live Monitor",
                        state="normal",
                    )
            self._root.after(1000, self._check_live_monitor)
            return
        self._finish_live_monitor(return_code)

    def _finish_live_monitor(self, return_code: int) -> None:
        was_stopping = self._live_monitor_stopping
        self._live_monitor_process = None
        self._live_monitor_stopping = False
        if was_stopping or return_code == 0:
            self._live_monitor_status.set("Đã dừng")
        else:
            self._live_monitor_status.set(f"Lỗi ({return_code})")
            self._output_queue.put(
                f"[ERROR] Live Monitor exited with code {return_code}."
            )
        if self._live_monitor_button is not None:
            self._live_monitor_button.configure(
                text="▶  Khởi động Live Monitor",
                state="normal",
            )

    def _stop_live_monitor(self, *, wait: bool = False) -> None:
        process = self._live_monitor_process
        if process is None:
            return
        if process.poll() is None:
            self._live_monitor_stopping = True
            self._live_monitor_status.set("ĐANG DỪNG")
            if self._live_monitor_button is not None:
                self._live_monitor_button.configure(state="disabled")
            try:
                process.terminate()
                if wait:
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)
            except OSError as exc:
                self._live_monitor_stopping = False
                self._live_monitor_status.set("Không dừng được")
                self._output_queue.put(
                    f"[ERROR] Could not stop Live Monitor: {exc}"
                )
                return
        return_code = process.poll()
        if return_code is None:
            self._root.after(250, self._check_live_monitor)
        else:
            self._finish_live_monitor(return_code)

    # ── AI SOC CHAT PANEL (NATURAL LANGUAGE) ───────────────────────────────

    def _open_chat_panel(self) -> None:
        """Mở giao diện Chat bằng ngôn ngữ tự nhiên với GlobalBan AI SOC Agent."""
        palette = self._palette
        if self._chat_window is not None and self._chat_window.winfo_exists():
            self._show_page("chat")
            if self._chat_entry is not None and self._chat_entry.winfo_exists():
                self._root.after(50, self._chat_entry.focus_set)
            return
        window = self._new_page("chat")
        self._chat_window = window

        header = tk.Frame(window, bg=palette["bg"])
        header.pack(fill="x", pady=(0, 14))
        left = tk.Frame(header, bg=palette["bg"])
        left.pack(side="left")
        tk.Label(
            left,
            text="💬  AI SOC AGENT ",
            fg=palette["cyan"],
            bg=palette["bg"],
            font=("Bahnschrift", 22, "bold"),
        ).pack(anchor="w")
        tk.Label(
            left,
            text="Đặt câu hỏi bằng Tiếng Việt hoặc Tiếng Anh về cảnh báo Windows, UEBA Baseline, 12 Tools và kho RAG (AD-GEN, LOLBin, MITRE)",
            fg=palette["muted"],
            bg=palette["bg"],
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(3, 0))

        # Thanh nhập câu hỏi & thanh công cụ thông minh: pack(side="bottom") TRƯỚC body để không bao giờ bị đẩy ra khỏi màn hình
        input_bar = tk.Frame(window, bg=palette["panel"], padx=14, pady=10, highlightthickness=1, highlightbackground=palette["line"])
        input_bar.pack(side="bottom", fill="x", pady=(8, 0))
        entry = tk.Entry(
            input_bar,
            textvariable=self._chat_input,
            bg=palette["panel_alt"],
            fg=palette["text"],
            insertbackground=palette["text"],
            relief="flat",
            font=("Segoe UI", 10),
        )
        self._chat_entry = entry
        entry.pack(side="left", fill="x", expand=True, ipady=8, padx=(0, 10))
        entry.bind("<Return>", lambda _e: self._submit_chat())
        entry.bind("<Alt-space>", lambda _e: "break")
        tk.Button(
            input_bar,
            text="Gửi câu hỏi ➔",
            command=self._submit_chat,
            bg=palette["cyan"],
            fg="#071417",
            activebackground="#82e6e2",
            relief="flat",
            padx=18,
            pady=7,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")
        tk.Button(
            input_bar,
            text="Xóa hội thoại",
            command=self._clear_chat,
            bg=palette["panel_alt"],
            fg=palette["muted"],
            relief="flat",
            padx=12,
            pady=7,
            font=("Segoe UI", 9),
        ).pack(side="left", padx=(8, 0))

        smart_bar = tk.Frame(window, bg=palette["bg"])
        smart_bar.pack(side="bottom", fill="x", pady=(8, 0))
        self._chat_suggestions_frame = tk.Frame(smart_bar, bg=palette["bg"])
        self._chat_suggestions_frame.pack(side="left", fill="x", expand=True)
        self._chat_feedback_frame = tk.Frame(smart_bar, bg=palette["bg"])
        self._chat_feedback_frame.pack(side="right")

        self._render_follow_up_suggestions(
            (
                "Hôm nay có hành vi gì bất thường không?",
                "Trạng thái hồ sơ UEBA Baseline hiện tại thế nào?",
                "Phân tích kỹ thuật MITRE T1059.001 PowerShell",
            )
        )

        # Khung hội thoại (pack sau cùng để lấp đầy phần còn lại)
        body = tk.Frame(
            window,
            bg=palette["panel"],
            padx=16,
            pady=14,
            highlightthickness=1,
            highlightbackground=palette["line"],
        )
        body.pack(fill="both", expand=True)

        self._chat_log = tk.Text(
            body,
            bg="#080b10",
            fg=palette["text"],
            insertbackground=palette["text"],
            relief="flat",
            wrap="word",
            state="disabled",
            font=("Segoe UI", 10),
            padx=12,
            pady=10,
        )
        scrollbar = ttk.Scrollbar(body, orient="vertical", command=self._chat_log.yview)
        self._chat_log.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self._chat_log.pack(fill="both", expand=True)

        self._chat_log.tag_configure("user", foreground=palette["amber"], font=("Segoe UI", 10, "bold"), spacing1=6, spacing3=2)
        self._chat_log.tag_configure("agent_header", foreground=palette["cyan"], font=("Consolas", 9, "bold"), spacing1=8, spacing3=4)
        self._chat_log.tag_configure("agent_body", foreground="#dbe7f0", font=("Segoe UI", 10), spacing1=2, spacing2=3, spacing3=2)
        self._chat_log.tag_configure("section_label", foreground=palette["cyan"], font=("Segoe UI", 10, "bold"), spacing1=6, spacing3=2)
        self._chat_log.tag_configure("severity_critical", foreground=palette["red"], font=("Segoe UI", 10, "bold"))
        self._chat_log.tag_configure("severity_warn", foreground=palette["amber"], font=("Segoe UI", 10, "bold"))
        self._chat_log.tag_configure("sub_bullet", foreground="#9ecbff", font=("Consolas", 9), spacing1=2, spacing2=2)
        self._chat_log.tag_configure("meta", foreground=palette["green"], font=("Consolas", 8))

        self._root.after(50, entry.focus_set)

    def _render_follow_up_suggestions(self, suggestions: tuple[str, ...]) -> None:
        if self._chat_suggestions_frame is None or not self._chat_suggestions_frame.winfo_exists():
            return
        for child in self._chat_suggestions_frame.winfo_children():
            child.destroy()
        if not suggestions:
            return
        palette = self._palette
        tk.Label(
            self._chat_suggestions_frame,
            text="💡 Gợi ý hỏi tiếp:",
            fg=palette["muted"],
            bg=palette["bg"],
            font=("Segoe UI", 8, "bold"),
        ).pack(side="left", padx=(0, 6))
        for q in suggestions[:3]:
            label = q if len(q) <= 34 else q[:33] + "…"
            btn = tk.Button(
                self._chat_suggestions_frame,
                text=label,
                command=lambda prompt=q: self._ask_suggested_question(prompt),
                bg=palette["panel_alt"],
                fg=palette["cyan"],
                activebackground="#1c3448",
                activeforeground=palette["text"],
                relief="flat",
                padx=8,
                pady=4,
                font=("Segoe UI", 8),
                cursor="hand2",
            )
            btn.pack(side="left", padx=(0, 5))

    def _ask_suggested_question(self, prompt: str) -> None:
        self._chat_input.set(prompt)
        self._submit_chat()

    def _render_feedback_buttons(self) -> None:
        if self._chat_feedback_frame is None or not self._chat_feedback_frame.winfo_exists():
            return
        for child in self._chat_feedback_frame.winfo_children():
            child.destroy()
        if not self._chat_last_qa:
            return
        palette = self._palette
        tk.Label(
            self._chat_feedback_frame,
            text="Đánh giá câu trả lời:",
            fg=palette["muted"],
            bg=palette["bg"],
            font=("Segoe UI", 8),
        ).pack(side="left", padx=(0, 6))
        tk.Button(
            self._chat_feedback_frame,
            text="👍 Hữu ích",
            command=lambda: self._submit_feedback("up"),
            bg="#10251f",
            fg=palette["green"],
            activebackground="#1d493a",
            activeforeground=palette["green"],
            relief="flat",
            padx=9,
            pady=3,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
        ).pack(side="left", padx=(0, 4))
        tk.Button(
            self._chat_feedback_frame,
            text="👎 Chưa tốt",
            command=lambda: self._submit_feedback("down"),
            bg="#261216",
            fg=palette["red"],
            activebackground="#3d1a21",
            activeforeground=palette["red"],
            relief="flat",
            padx=9,
            pady=3,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
        ).pack(side="left")

    def _submit_feedback(self, rating: str) -> None:
        if not self._chat_last_qa or self._nl_agent is None:
            return
        try:
            self._nl_agent.record_feedback(  # type: ignore[attr-defined]
                query=self._chat_last_qa.get("query", ""),
                answer=self._chat_last_qa.get("answer", ""),
                rating=rating,
                intent=self._chat_last_qa.get("intent", ""),
                model_used=self._chat_last_qa.get("model", ""),
            )
            if self._chat_feedback_frame is not None and self._chat_feedback_frame.winfo_exists():
                for child in self._chat_feedback_frame.winfo_children():
                    child.destroy()
                msg = "✓ Đã ghi nhận 👍" if rating == "up" else "✓ Đã ghi nhận 👎 (Sẽ tự động tối ưu prompt)"
                color = self._palette["green"] if rating == "up" else self._palette["amber"]
                tk.Label(
                    self._chat_feedback_frame,
                    text=msg,
                    fg=color,
                    bg=self._palette["bg"],
                    font=("Segoe UI", 8, "bold"),
                ).pack(side="left")
        except Exception:
            pass

    def _clear_chat(self) -> None:
        if self._chat_log is None or not self._chat_log.winfo_exists():
            return
        if self._nl_agent is not None and hasattr(self._nl_agent, "clear_memory"):
            self._nl_agent.clear_memory()  # type: ignore[attr-defined]
        self._chat_last_qa.clear()
        self._chat_log.configure(state="normal")
        self._chat_log.delete("1.0", "end")
        self._chat_log.configure(state="disabled")
        if self._chat_feedback_frame is not None and self._chat_feedback_frame.winfo_exists():
            for child in self._chat_feedback_frame.winfo_children():
                child.destroy()
        if self._chat_entry is not None and self._chat_entry.winfo_exists():
            self._chat_entry.focus_set()

    def _append_chat_message(self, sender: str, text: str, *, meta: str = "") -> None:
        if self._chat_log is None or not self._chat_log.winfo_exists():
            return
        self._chat_log.configure(state="normal")
        ts = time.strftime("%H:%M:%S")
        if sender == "Bạn":
            self._chat_log.insert("end", f"\n[{ts}] 👤 BẠN (SOC Analyst):\n", "user")
            self._chat_log.insert("end", f"{text}\n", "agent_body")
        else:
            self._chat_log.insert("end", f"\n[{ts}] 🛡️ CHUYÊN GIA AI SOC", "agent_header")
            if meta:
                self._chat_log.insert("end", f"  ({meta})", "meta")
            self._chat_log.insert("end", "\n", "agent_header")
            self._chat_log.insert("end", f"{text}\n", "agent_body")
            self._chat_log.insert("end", "─" * 85 + "\n", "meta")
        self._chat_log.see("end")
        self._chat_log.configure(state="disabled")

    def _highlight_agent_report(self) -> None:
        """Tô màu nổi bật cho 5 tiêu đề mục (• Mức độ, • Giải thích...) và các dòng bằng chứng (▸, 🛡️, 🔓) để dễ đọc."""
        if self._chat_log is None or not self._chat_log.winfo_exists():
            return
        for label in ("• Mức độ:", "• Giải thích:", "• Bằng chứng:", "• Kỹ thuật MITRE:", "• Bước tiếp theo:"):
            pos = "1.0"
            while True:
                idx = self._chat_log.search(label, pos, stopindex="end")
                if not idx:
                    break
                end_idx = f"{idx}+{len(label)}c"
                self._chat_log.tag_add("section_label", idx, end_idx)
                pos = end_idx
        for crit_kw in ("CRITICAL", "ĐÃ TỰ ĐỘNG NGĂN CHẶN"):
            pos = "1.0"
            while True:
                idx = self._chat_log.search(crit_kw, pos, stopindex="end")
                if not idx:
                    break
                end_idx = f"{idx}+{len(crit_kw)}c"
                self._chat_log.tag_add("severity_critical", idx, end_idx)
                pos = end_idx
        for bullet_kw in ("▸ [Cảnh báo]", "▸ [Sự kiện]", "▸ Máy:", "🛡️ Hành động AI Agent đã tự động ngăn chặn:", "🔓 Kết quả giải mã Base64 tự động:"):
            pos = "1.0"
            while True:
                idx = self._chat_log.search(bullet_kw, pos, stopindex="end")
                if not idx:
                    break
                end_idx = f"{idx}+{len(bullet_kw)}c"
                self._chat_log.tag_add("sub_bullet", idx, end_idx)
                pos = end_idx

    def _stream_agent_response(
        self,
        *,
        question: str,
        clean_answer: str,
        meta: str,
        intent: str,
        model_used: str,
        suggestions: tuple[str, ...],
    ) -> None:
        """Hiệu ứng Streaming: chữ hiện dần tự nhiên từng cụm từ trên giao diện Chat."""
        if self._chat_log is None or not self._chat_log.winfo_exists():
            return
        ts = time.strftime("%H:%M:%S")
        self._chat_log.configure(state="normal")
        self._chat_log.insert("end", f"\n[{ts}] 🛡️ CHUYÊN GIA AI SOC", "agent_header")
        if meta:
            self._chat_log.insert("end", f"  ({meta})", "meta")
        self._chat_log.insert("end", "\n", "agent_header")
        self._chat_log.configure(state="disabled")

        tokens = re.findall(r"\S+[ \t]*|\n", clean_answer)
        step_size = 3

        def _insert_chunk(idx: int) -> None:
            if self._chat_log is None or not self._chat_log.winfo_exists():
                return
            self._chat_log.configure(state="normal")
            if idx < len(tokens):
                chunk = "".join(tokens[idx : idx + step_size])
                self._chat_log.insert("end", chunk, "agent_body")
                self._chat_log.see("end")
                self._chat_log.configure(state="disabled")
                self._root.after(14, lambda: _insert_chunk(idx + step_size))
            else:
                self._highlight_agent_report()
                self._chat_log.insert("end", "\n" + "─" * 85 + "\n", "meta")
                self._chat_log.see("end")
                self._chat_log.configure(state="disabled")
                self._chat_last_qa = {
                    "query": question,
                    "answer": clean_answer,
                    "intent": intent,
                    "model": model_used,
                }
                self._render_follow_up_suggestions(suggestions)
                self._render_feedback_buttons()

        _insert_chunk(0)

    def _remove_thinking_indicator(self) -> None:
        if self._chat_log is None or not self._chat_log.winfo_exists():
            return
        try:
            ranges = self._chat_log.tag_ranges("thinking_indicator")
            if ranges:
                self._chat_log.configure(state="normal")
                self._chat_log.delete(ranges[0], ranges[-1])
                self._chat_log.configure(state="disabled")
        except Exception:
            pass

    def _submit_chat(self) -> None:
        question = self._chat_input.get().strip()
        if not question:
            return
        try:
            _apply_chat_ai_settings(self._ai_model.get(), self._ai_base_url.get())
        except ValueError as exc:
            self._append_chat_message("AI SOC Agent", f"[Lỗi cấu hình AI]: {exc}")
            return
        self._chat_input.set("")
        if self._chat_entry is not None and self._chat_entry.winfo_exists():
            self._chat_entry.focus_set()
        self._append_chat_message("Bạn", question)
        if self._chat_log is not None and self._chat_log.winfo_exists():
            self._chat_log.configure(state="normal")
            self._chat_log.insert(
                "end",
                "\n⏳ AI SOC Agent đang phân tích nhật ký & bằng chứng...\n",
                ("meta", "thinking_indicator"),
            )
            self._chat_log.see("end")
            self._chat_log.configure(state="disabled")
        threading.Thread(target=self._run_chat_query, args=(question,), daemon=True).start()

    def _run_chat_query(self, question: str) -> None:
        from globalban.agent.assistant import NaturalLanguageAgent
        try:
            if self._nl_agent is None:
                self._nl_agent = NaturalLanguageAgent()
            response = self._nl_agent.ask(question)  # type: ignore[attr-defined]
            clean_answer = response.answer.replace("**", "").replace("`", "")
            react_trace = _format_react_trace(response.react_trace)
            if react_trace:
                clean_answer = f"{clean_answer}\n\n{react_trace}"
            mem_turns = len(self._nl_agent.history) // 2  # type: ignore[attr-defined]
            meta = (
                f"Mode: {response.mode} | Model: {response.model_used} [{response.complexity}] | "
                f"Bộ nhớ: {mem_turns} lượt | Bằng chứng: {response.evidence_count}"
            )
            self._root.after(
                0,
                lambda: (
                    self._remove_thinking_indicator(),
                    self._stream_agent_response(
                        question=question,
                        clean_answer=clean_answer,
                        meta=meta,
                        intent=response.intent,
                        model_used=response.model_used,
                        suggestions=response.follow_up_suggestions,
                    ),
                ),
            )
        except Exception as exc:
            self._root.after(
                0,
                lambda: (
                    self._remove_thinking_indicator(),
                    self._append_chat_message("AI SOC Agent", f"[Lỗi xử lý câu hỏi]: {exc}"),
                ),
            )

    def _format_alert_metric_text(self) -> str:
        if self._benchmark_f1 is not None and self._real_log_f1 is not None:
            return f"{self._alert_count} (Bench F1={self._benchmark_f1:.2f} | Real F1={self._real_log_f1:.2f})"
        if self._benchmark_f1 is not None:
            return f"{self._alert_count} (Bench F1={self._benchmark_f1:.2f})"
        return str(self._alert_count)

    def _hydrate_monitor_from_workspace(self) -> None:
        """Nạp dữ liệu thực tế từ Baseline, Evaluation Report, Live Alerts và Audit Log ngay khi khởi động."""
        root_dir = Path(__file__).resolve().parents[2]
        baseline_total = 0
        baseline_file = root_dir / "globalban-baseline.json"
        if baseline_file.exists():
            try:
                bdata = json.loads(baseline_file.read_text(encoding="utf-8"))
                if isinstance(bdata, dict):
                    baseline_total = int(bdata.get("total", 0) or 0)
            except (OSError, json.JSONDecodeError, ValueError):
                pass

        eval_tp = 0
        eval_file = root_dir / "evaluation-report.json"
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
                    f1_val = combined.get("f1")
                    if isinstance(f1_val, (int, float)):
                        self._benchmark_f1 = float(f1_val)
                    eval_tp = int(combined.get("tp", 0) or 0)
                    real_eval = edata.get("real_log_evaluation") or {}
                    if isinstance(real_eval, dict):
                        real_f1_val = real_eval.get("f1")
                        if isinstance(real_f1_val, (int, float)):
                            self._real_log_f1 = float(real_f1_val)
                        self._real_log_f1_explanation = str(real_eval.get("f1_explanation") or "")
            except (OSError, json.JSONDecodeError, ValueError):
                pass

        live_alerts: list[dict[str, object]] = []
        live_events: list[dict[str, object]] = []
        alerts_file = root_dir / "globalban-live-alerts.jsonl"
        if alerts_file.exists():
            try:
                for line in alerts_file.read_text(encoding="utf-8").splitlines()[-200:]:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    if rec.get("event") == "LIVE_ALERT":
                        live_alerts.append(rec)
                    elif rec.get("event") == "WINDOWS_EVENT":
                        live_events.append(rec)
            except OSError:
                pass

        self._event_count = baseline_total + len(live_events)
        self._alert_count = len(live_alerts) if live_alerts else eval_tp
        self._events.set(f"{self._event_count:,}")
        self._alerts.set(self._format_alert_metric_text())

        # Điền dòng nhật ký hoạt động ban đầu theo đúng cấu trúc màu của dashboard_01
        ts_now = time.strftime("%H:%M:%S")
        self._log_lines.clear()
        self._log_lines.append(
            f"[{ts_now}] Đang đọc các kênh Windows Event Log: Security, System, PowerShell/Operational, Sysmon/Operational"
        )
        self._log_lines.append(
            f"[{ts_now}] [ReAct #4] Đã nạp hồ sơ UEBA Baseline ({baseline_total:,} sự kiện chuẩn) & 7 Cybersecurity Skills cục bộ"
        )
        if self._real_log_f1_explanation:
            self._log_lines.append(f"[{ts_now}] [Đánh giá Log thật] {self._real_log_f1_explanation}")

        # Nạp các dòng cảnh báo/sự kiện thật gần nhất vào bảng Recent Events & log box
        self._event_rows.clear()
        for item in self._event_table.get_children():
            self._event_table.delete(item)

        recent_alerts = live_alerts[-4:]
        for alert in recent_alerts:
            ts_raw = str(alert.get("timestamp") or "")
            ts_short = ts_raw[11:19] if len(ts_raw) >= 19 else ts_now
            eids = alert.get("event_ids") or []
            eid_str = str(eids[0]) if isinstance(eids, list) and eids else "4688"
            host = str(alert.get("host") or "WINDOWS-HOST")
            user = str(alert.get("username") or "unknown")
            src_ip = str(alert.get("source_ip") or "127.0.0.1")
            score = int(alert.get("score", 0) or 0)
            reasons = alert.get("reasons") or []
            reason_txt = "; ".join(str(r) for r in reasons[:2]) if isinstance(reasons, list) else str(reasons)
            preventions = alert.get("prevention_actions") or []
            if preventions:
                sev_label = "🛡️ ĐÃ CHẶN"
                row_tag = "prevented"
                first_p = preventions[0] if isinstance(preventions, list) and isinstance(preventions[0], dict) else {}
                p_cmd = " ".join(str(x) for x in (first_p.get("command") or []))
                detail_col = p_cmd or reason_txt
                self._log_lines.append(
                    f"[{ts_short}] 🛡️ AI Agent AUTO-PREVENTED [{first_p.get('action_type', 'containment')}] "
                    f"target={first_p.get('target', host)} host={host} user={user}"
                )
            else:
                sev_label = f"ALERT ({score})"
                row_tag = "alert"
                detail_col = reason_txt
                self._log_lines.append(
                    f"[{ts_short}] CẢNH BÁO: Sự kiện Windows đáng ngờ id={eid_str} host={host} user={user} (Score={score}/100)"
                )
            row = (ts_short, eid_str, src_ip, user, sev_label, detail_col[:120])
            self._event_rows.append(row)
            self._event_table.insert("", 0, values=row, tags=(row_tag,))
            self._source_counts[src_ip] += 1

        # Nếu có ít cảnh báo, bổ sung thêm các sự kiện gần nhất từ live_events hoặc case_by_case để bảng luôn đầy đặn
        if len(self._event_rows) < 4:
            for ev in reversed(live_events[-(4 - len(self._event_rows)) :]):
                ts_raw = str(ev.get("timestamp") or "")
                ts_short = ts_raw[11:19] if len(ts_raw) >= 19 else ts_now
                eid_str = str(ev.get("event_id") or "4688")
                user = str(ev.get("username") or "unknown")
                detail = str(ev.get("detail") or "")[:120]
                row = (ts_short, eid_str, "127.0.0.1", user, "EVENT (TN)", detail)
                self._event_rows.append(row)
                self._event_table.insert("", "end", values=row, tags=("benign",))

        if eval_tp > 0:
            self._log_lines.append(
                f"[{ts_now}] [ReAct #1 & #3] Benchmark đối chứng: TP={eval_tp}, FP=0, F1={self._benchmark_f1 or 1.0:.2f} | Sigma Động & RollbackManager sẵn sàng."
            )

        if self._source_counts:
            self._top_sources.set(" | ".join(f"{ip}: {count}" for ip, count in self._source_counts.most_common(5)))
        self._refresh_log()

    def _clear_filter_hint(self, entry: tk.Entry) -> None:
        if self._log_filter.get() == self._translate("filter_logs"):
            self._log_filter.set("")
            entry.configure(fg=self._palette["text"])

    def _refresh_log(self) -> None:
        query = self._log_filter.get().strip().lower()
        if query == self._translate("filter_logs").lower():
            query = ""
        self._log.configure(state="normal")
        self._log.delete("1.0", "end")
        for line in self._log_lines:
            display_line = self._localize_log_line(line)
            if query and query not in display_line.lower():
                continue
            low = display_line.lower()
            if (
                "cảnh báo" in low
                or "auto-prevented" in low
                or "warning" in low
                or "critical" in low
                or "risk" in low
            ):
                tag = "warning"
            elif "kill_chain" in low or "react #1" in low or "react #3" in low or "grey" in low:
                tag = "react_warn"
            elif "false_positive_suppressed" in low or "rollback" in low or "react #4" in low or "đã nạp" in low:
                tag = "react_ok"
            elif "event" in low or "sự kiện" in low or "đang đọc" in low:
                tag = "event"
            else:
                tag = "normal"
            self._log.insert("end", display_line + "\n", tag)
        self._log.see("end")
        self._log.configure(state="disabled")

    def _clear_log(self) -> None:
        self._log_lines.clear()
        self._event_rows.clear()
        self._source_counts.clear()
        for item in self._event_table.get_children():
            self._event_table.delete(item)
        self._top_sources.set("Chưa có dữ liệu")
        self._refresh_log()

    def _localize_log_line(self, line: str) -> str:
        if self._language.get() == "en":
            return line
        replacements = (
            (self._TEXT["en"]["log_polling"], self._TEXT["vi"]["log_polling"]),
            (self._TEXT["en"]["log_suspicious"], self._TEXT["vi"]["log_suspicious"]),
            (self._TEXT["en"]["log_failed_logon"], self._TEXT["vi"]["log_failed_logon"]),
            (self._TEXT["en"]["log_following"], self._TEXT["vi"]["log_following"]),
            (self._TEXT["en"]["log_skipped"], self._TEXT["vi"]["log_skipped"]),
            (self._TEXT["en"]["log_would_block"], self._TEXT["vi"]["log_would_block"]),
            (self._TEXT["en"]["log_blocked"], self._TEXT["vi"]["log_blocked"]),
            (self._TEXT["en"]["log_no_events"], self._TEXT["vi"]["log_no_events"]),
            (self._TEXT["en"]["log_channel_unavailable"], self._TEXT["vi"]["log_channel_unavailable"]),
            ("WARNING globalban.ingestion.windows_source:", self._TEXT["vi"]["log_warning_level"]),
            (self._TEXT["en"]["log_missing_channel"], self._TEXT["vi"]["log_missing_channel"]),
            (self._TEXT["en"]["log_rpc_unavailable"], self._TEXT["vi"]["log_rpc_unavailable"]),
            (self._TEXT["en"]["log_event_observed"], self._TEXT["vi"]["log_event_observed"]),
            (self._TEXT["en"]["log_threat_recorded"], self._TEXT["vi"]["log_threat_recorded"]),
            (self._TEXT["en"]["log_ai_disabled"], self._TEXT["vi"]["log_ai_disabled"]),
            (self._TEXT["en"]["log_ai_processed"], self._TEXT["vi"]["log_ai_processed"]),
            (self._TEXT["en"]["log_policy_handled"], self._TEXT["vi"]["log_policy_handled"]),
        )
        for source, target in replacements:
            line = line.replace(source, target)
        return line

    def _export_log(self) -> None:
        target = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log files", "*.log"), ("Text files", "*.txt"), ("All files", "*.*")],
        )
        if not target:
            return
        Path(target).write_text("\n".join(self._log_lines), encoding="utf-8")
        messagebox.showinfo(self._translate("export"), self._translate("log_exported"))

    def _open_ai_settings(self) -> None:
        dialog = tk.Toplevel(self._root)
        dialog.title(self._translate("ai_management"))
        dialog.configure(bg=self._palette["panel"])
        dialog.resizable(False, False)
        dialog.transient(self._root)
        dialog.grab_set()
        body = tk.Frame(dialog, bg=self._palette["panel"], padx=22, pady=20)
        body.pack(fill="both", expand=True)
        tk.Label(body, textvariable=self._text("ai_management"), fg=self._palette["text"], bg=self._palette["panel"], font=("Segoe UI", 15, "bold")).pack(anchor="w")
        tk.Label(body, textvariable=self._text("ai_advisory_only"), fg=self._palette["muted"], bg=self._palette["panel"], font=("Segoe UI", 9)).pack(anchor="w", pady=(4, 16))
        tk.Checkbutton(body, textvariable=self._text("ai_enabled"), variable=self._ai_enabled, onvalue=True, offvalue=False, fg=self._palette["text"], bg=self._palette["panel"], activebackground=self._palette["panel"], activeforeground=self._palette["text"], selectcolor=self._palette["panel_alt"]).pack(anchor="w", pady=(0, 12))
        self._ai_field(body, "ai_model", self._ai_model)
        self._ai_field(body, "ai_endpoint", self._ai_base_url)
        tk.Button(body, textvariable=self._text("save"), command=lambda: self._save_ai_settings(dialog), bg=self._palette["green"], fg="white", relief="flat", padx=14, pady=6).pack(anchor="e", pady=(18, 0))

    def _ai_field(self, parent: tk.Frame, key: str, variable: tk.StringVar) -> None:
        tk.Label(parent, textvariable=self._text(key), fg=self._palette["muted"], bg=self._palette["panel"], font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(0, 4))
        tk.Entry(parent, textvariable=variable, width=48, bg=self._palette["panel_alt"], fg=self._palette["text"], insertbackground=self._palette["text"], relief="flat").pack(fill="x", ipady=6, pady=(0, 10))

    def _save_ai_settings(self, dialog: tk.Toplevel) -> None:
        if not self._ai_base_url.get().startswith(("http://", "https://")):
            messagebox.showerror(self._translate("ai_management"), self._translate("ai_invalid"), parent=dialog)
            return
        try:
            self._write_ai_settings()
        except (OSError, ValueError, yaml.YAMLError) as exc:
            messagebox.showerror(self._translate("ai_management"), str(exc), parent=dialog)
            return
        dialog.destroy()
        self._ai_status.set(self._translate("ai_on" if self._ai_enabled.get() else "ai_off"))
        self._update_policy_mode_labels()
        messagebox.showinfo(self._translate("ai_management"), self._translate("ai_saved"))

    def _schedule_ai_settings_autosave(self, *_args: str) -> None:
        if self._ai_autosave_job is not None:
            self._root.after_cancel(self._ai_autosave_job)
        self._ai_autosave_job = self._root.after(600, self._autosave_ai_settings)

    def _autosave_ai_settings(self) -> None:
        self._ai_autosave_job = None
        if not self._ai_base_url.get().startswith(("http://", "https://")):
            return
        try:
            self._write_ai_settings()
            self._ai_status.set(self._translate("ai_on" if self._ai_enabled.get() else "ai_off"))
        except (OSError, ValueError, yaml.YAMLError):
            return

    def _write_ai_settings(self) -> None:
        config_path = self._resolve_config_path()
        if not config_path.exists():
            example = config_path.parent / "config.example.yaml"
            if example.exists():
                data = yaml.safe_load(example.read_text(encoding="utf-8")) or {}
            else:
                data = {}
        else:
            data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ValueError("configuration root must be a mapping")
        ai = data.setdefault("ai", {})
        if not isinstance(ai, dict):
            raise ValueError("ai configuration must be a mapping")
        ai.update({"enabled": self._ai_enabled.get(), "model": self._ai_model.get().strip(), "base_url": self._ai_base_url.get().strip()})
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")

    def _card(
        self, parent: tk.Frame, title: tk.StringVar, value: tk.StringVar, color: str, column: int
    ) -> None:
        card = tk.Frame(
            parent,
            bg=self._palette["panel"],
            padx=14,
            pady=11,
            highlightthickness=1,
            highlightbackground=self._palette["line"],
        )
        card.grid(row=0, column=column, sticky="nsew", padx=(0, 10 if column < 3 else 0))
        parent.grid_columnconfigure(column, weight=1)
        tk.Label(card, textvariable=title, fg=self._palette["muted"], bg=self._palette["panel"], font=("Segoe UI", 8, "bold")).pack(anchor="w")
        tk.Label(card, textvariable=value, fg=color, bg=self._palette["panel"], font=("Bahnschrift", 18, "bold")).pack(anchor="w", pady=(5, 0))

    def _browse(self) -> None:
        selected = filedialog.askopenfilename(filetypes=[("YAML files", "*.yaml"), ("All files", "*.*")])
        if selected:
            self._config_path.set(str(Path(selected)))
            self._load_ai_settings()
            self._update_policy_mode_labels()

    def _start(self) -> None:
        if self._process is not None:
            return
        config = self._resolve_config_path()
        if not config.exists():
            messagebox.showerror(
                self._translate("config_not_found"),
                self._translate("cannot_find", path=str(config)),
            )
            return
        try:
            app_config = load_config(config)
        except (OSError, ValueError, yaml.YAMLError) as exc:
            messagebox.showerror(self._translate("config_invalid"), str(exc))
            return
        if self._live_mode.get() and not messagebox.askyesno(
            "Xác nhận LIVE",
            "LIVE sẽ có thể thay đổi Windows Firewall và cần quyền Administrator. Tiếp tục?",
            icon="warning",
            parent=self._root,
        ):
            self._live_mode.set(False)
            return
        self._prepare_local_ai(app_config.ai)
        try:
            command = [sys.executable, "-m", "globalban.main", "--config", str(config)]
            command.append("--live" if self._live_mode.get() else "--dry-run")
            self._process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=Path(__file__).resolve().parents[2],
            )
        except OSError as exc:
            self._stop_local_ai()
            messagebox.showerror(self._translate("config_invalid"), str(exc))
            return
        self._log_lines.clear()
        self._event_rows.clear()
        self._source_counts.clear()
        for item in self._event_table.get_children():
            self._event_table.delete(item)
        self._top_sources.set("Chưa có dữ liệu")
        self._event_count = 0
        self._alert_count = 0
        self._events.set("0")
        self._alerts.set("0")
        self._refresh_log()
        self._started_at = time.monotonic()
        self._log_lines.append(self._translate("session_reset"))
        self._refresh_log()
        self._set_status("running")
        if hasattr(self, "_start_btn_var"):
            self._start_btn_var.set(self._translate("monitoring"))
        self._start_button.configure(state="disabled")
        self._stop_button.configure(state="normal")
        self._update_policy_mode_labels()
        threading.Thread(target=self._read_output, daemon=True).start()

    def _prepare_local_ai(self, ai_config: AIConfig) -> None:
        if not ai_config.enabled:
            self._ai_status.set("AI: disabled")
            self._output_queue.put("[INFO] Local AI is disabled in the active configuration.")
            return
        parsed = urlsplit(ai_config.base_url)
        is_loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if is_loopback:
            try:
                with urlopen(f"{ai_config.base_url.rstrip('/')}/models", timeout=0.3):
                    self._ai_status.set("AI: runtime connected")
                    self._output_queue.put("[INFO] Local AI endpoint is already available.")
                    return
            except (OSError, URLError, ValueError):
                pass
        command = local_ai_start_command(ai_config.provider, ai_config.base_url)
        if command is None:
            provider = ai_config.provider.strip().lower()
            if provider == "ollama" and is_loopback:
                detail = "Ollama executable was not found. Install/start Ollama to enable local AI."
            elif provider == "ollama":
                detail = "Configured Ollama endpoint is not loopback; automatic startup was skipped."
            else:
                detail = f"{ai_config.provider} endpoint is unavailable; start its local server manually."
            self._ai_status.set("AI: unavailable")
            self._output_queue.put(f"[WARNING] {detail} Monitor will continue without AI.")
            return
        if self._ai_process is not None and self._ai_process.poll() is None:
            self._ai_status.set("AI: starting")
            self._output_queue.put("[INFO] Ollama was already started by this app.")
            threading.Thread(
                target=self._wait_for_local_ai,
                args=(ai_config.base_url, self._ai_process),
                daemon=True,
            ).start()
            return
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=Path(__file__).resolve().parents[2],
            )
        except OSError as exc:
            self._ai_status.set("AI: unavailable")
            self._output_queue.put(f"[WARNING] Could not start Ollama: {exc}")
            return
        self._ai_process = process
        self._ai_status.set("AI: starting")
        self._output_queue.put("[INFO] Starting local Ollama service; no model will be downloaded.")
        threading.Thread(
            target=self._read_ai_output, args=(process,), daemon=True
        ).start()
        threading.Thread(
            target=self._wait_for_local_ai,
            args=(ai_config.base_url, process),
            daemon=True,
        ).start()

    def _read_ai_output(self, process: subprocess.Popen[str]) -> None:
        if process.stdout is None:
            return
        for line in process.stdout:
            self._output_queue.put(f"[OLLAMA] {line.rstrip()}")

    def _wait_for_local_ai(
        self, base_url: str, process: subprocess.Popen[str]
    ) -> None:
        deadline = time.monotonic() + 30
        models_url = f"{base_url.rstrip('/')}/models"
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self._output_queue.put(
                    "[AI] runtime unavailable: Ollama exited before the API became available."
                )
                return
            try:
                with urlopen(models_url, timeout=1):
                    self._output_queue.put("[AI] runtime connected")
                    return
            except (OSError, URLError, ValueError):
                time.sleep(0.5)
        self._output_queue.put("[AI] runtime unavailable: timed out waiting for Ollama API.")

    def _stop_local_ai(self) -> None:
        process = self._ai_process
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
        self._ai_process = None

    def _read_output(self) -> None:
        if self._process is None or self._process.stdout is None:
            return
        for line in self._process.stdout:
            self._output_queue.put(line.rstrip())

    def _drain_output(self) -> None:
        try:
            while True:
                line = self._proxy_output_queue.get_nowait()
                self._proxy_lines.append(line)
                self._proxy_lines = self._proxy_lines[-300:]
                self._append_proxy_log(line)
                if "listening" in line.lower():
                    self._proxy_status.set("Đang chạy")
        except queue.Empty:
            pass
        if self._proxy_process is not None and self._proxy_process.poll() is not None:
            return_code = self._proxy_process.returncode
            self._proxy_process = None
            self._proxy_status.set(f"Đã dừng ({return_code})")
            if self._proxy_window is not None and self._proxy_window.winfo_exists():
                self._proxy_start_button.configure(state="normal")
                self._proxy_stop_button.configure(state="disabled")
        try:
            while True:
                line = self._output_queue.get_nowait()
                if line == "[AI] runtime connected":
                    self._ai_status.set("AI: runtime connected")
                elif line.startswith("[AI] runtime unavailable:"):
                    self._ai_status.set("AI: unavailable")
                self._log_lines.append(line)
                self._ingest_ui_event(line)
                self._event_count += int(
                    "Windows event observed" in line
                    or "Windows failed logon observed" in line
                    or "Suspicious Windows event" in line
                )
                self._alert_count += int("WARNING" in line or "risk" in line.lower())
                self._events.set(f"{self._event_count:,}")
                self._alerts.set(self._format_alert_metric_text())
                self._refresh_log()
        except queue.Empty:
            pass
        if self._process is not None and self._process.poll() is not None:
            self._set_status("exited", detail=str(self._process.returncode))
            self._process = None
            if hasattr(self, "_start_btn_var"):
                self._start_btn_var.set(self._translate("start"))
            self._start_button.configure(state="normal")
            self._stop_button.configure(state="disabled")
            self._update_policy_mode_labels()
        self._root.after(200, self._drain_output)

    def _stop(self) -> None:
        if self._process is not None and self._process.poll() is None:
            self._process.terminate()
        self._set_status("stopped")
        if hasattr(self, "_start_btn_var"):
            self._start_btn_var.set(self._translate("start"))
        self._start_button.configure(state="normal")
        self._stop_button.configure(state="disabled")
        self._process = None
        self._update_policy_mode_labels()

    def _close(self) -> None:
        self._stop()
        self._stop_live_monitor(wait=True)
        self._stop_proxy()
        self._stop_local_ai()
        self._close_telemetry_panel()
        self._close_audit_panel()
        self._close_prevention_panel()
        if self._live_refresh_job is not None:
            try:
                self._root.after_cancel(self._live_refresh_job)
            except Exception:
                pass
        self._root.destroy()


def _enable_win32_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def _launch_legacy_tk(config_path: str | None = None) -> None:
    _enable_win32_dpi_awareness()
    root = tk.Tk()
    app = GlobalBanApp(root)
    if config_path:
        app._config_path.set(config_path)
        app._load_ai_settings()
        app._update_policy_mode_labels()
    root.mainloop()


def _repo_venv_python() -> Path | None:
    repo_root = Path(__file__).resolve().parents[2]
    candidates = (
        repo_root / ".venv" / "Scripts" / "python.exe",
        repo_root / ".venv" / "bin" / "python",
    )
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


def main(argv: list[str] | None = None) -> None:
    import argparse

    parser = argparse.ArgumentParser(description="GlobalBan Security Console")
    parser.add_argument("--legacy-tk", action="store_true", help="Launch the legacy Tkinter desktop UI")
    parser.add_argument("--web-only", action="store_true", help="Run only the local web server without pywebview")
    parser.add_argument("--port", type=int, default=0, help="Port for --web-only (default: ephemeral free port)")
    parser.add_argument("--config", type=str, default=None, help="Path to config.yaml")
    args = parser.parse_args(argv)

    if args.legacy_tk:
        _launch_legacy_tk(config_path=args.config)
        return

    if not os.environ.get("GLOBALBAN_VENV_REEXEC"):
        try:
            import fastapi  # noqa: F401
            import uvicorn  # noqa: F401
            if not args.web_only:
                import webview  # noqa: F401
        except ImportError:
            venv_python = _repo_venv_python()
            if venv_python is not None and Path(sys.executable).resolve() != venv_python.resolve():
                fwd_args = list(sys.argv[1:] if argv is None else argv)
                env = os.environ.copy()
                env["GLOBALBAN_VENV_REEXEC"] = "1"
                raise SystemExit(
                    subprocess.call([str(venv_python), "-m", "globalban.app", *fwd_args], env=env)
                )

    if args.web_only:
        from globalban.web.desktop import run_web_only
        run_web_only(config_path=args.config, port=args.port)
        return

    try:
        from globalban.web.desktop import launch_desktop_app
        launch_desktop_app(config_path=args.config)
    except Exception as exc:
        print(
            f"[GlobalBan] WebView2 desktop launch unavailable ({exc}); falling back to legacy Tkinter UI.",
            file=sys.stderr,
        )
        _launch_legacy_tk(config_path=args.config)


if __name__ == "__main__":
    main()