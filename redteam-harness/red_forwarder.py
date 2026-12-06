#!/usr/bin/env python3
"""GlobalBan VMware Red Team Log Forwarder (Standalone — Zero External Dependencies).

Copy file này sang máy ảo VMware chạy nhánh `redteam-toolkit` và chạy song song với
`redteam_gui.py` hoặc `run_campaign.py`. Script sẽ tự động đọc Windows Event Log
(Security, PowerShell, System, Sysmon, Defender) theo thời gian thực và đẩy XML
sang máy thật chạy nhánh `main` (HTTP Telemetry Ingest Server).

Cách chạy trên VMware:
    python red_forwarder.py --server http://192.168.17.1:8765 --token globalban-lab-2026

Gửi hàng loạt từ thư mục EVTX đã xuất (C:\\redteam-harness\\artifacts):
    python red_forwarder.py --server http://192.168.17.1:8765 --token globalban-lab-2026 --evtx C:\\redteam-harness\\artifacts\\atomic

Bật Active Response (cho phép thực thi lệnh cô lập host-level allowlisted do Blue Team trả về):
    python red_forwarder.py --server http://192.168.17.1:8765 --token globalban-lab-2026 --active-response
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
from collections import deque
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

DEFAULT_CHANNELS = (
    "Security",
    "Microsoft-Windows-PowerShell/Operational",
    "System",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
)

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_\\.\- ]{1,128}$")


class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    GREEN   = "\033[92m"
    MAGENTA = "\033[95m"
    DIM     = "\033[2m"


def _now() -> str:
    return datetime.now().strftime("%H:%M:%S")


def detect_local_ip_for(server_url: str) -> str:
    """Determine which local IPv4 address reaches the Blue Team server."""
    host = server_url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect((host, 80))
        ip = sock.getsockname()[0]
        sock.close()
        return str(ip)
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"


def check_health(server_url: str, *, timeout: float = 5.0) -> dict[str, Any]:
    """Check connectivity to the Blue Team GlobalBan Remote Ingest Server."""
    url = f"{server_url.rstrip('/')}/api/v1/health"
    req = Request(url, method="GET")
    with urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def send_xml_batch(
    server_url: str,
    xml_events: Sequence[str],
    *,
    token: str = "",
    agent_host: str | None = None,
    agent_ip: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Send a batch of Windows Event XML strings to the Blue Team Ingest API."""
    url = f"{server_url.rstrip('/')}/api/v1/ingest/xml"
    payload = {
        "agent_host": agent_host or socket.gethostname(),
        "agent_ip": agent_ip or detect_local_ip_for(server_url),
        "events": list(xml_events),
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "GlobalBan-VMware-Forwarder/1.0",
    }
    if token:
        headers["X-GlobalBan-Token"] = token
    req = Request(url, data=body, headers=headers, method="POST")
    with urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _poll_script(channels: Sequence[str], lookback_seconds: int) -> str:
    quoted = ",".join("'" + ch.replace("'", "''") + "'" for ch in channels)
    return f"""
# GLOBALBAN_FORWARDER_POLL
$start = (Get-Date).AddSeconds(-{lookback_seconds})
$logs = @({quoted})
$events = foreach ($log in $logs) {{
    try {{
        Get-WinEvent -FilterHashtable @{{ LogName = $log; StartTime = $start }} -MaxEvents 200 -ErrorAction Stop |
            ForEach-Object {{ # GLOBALBAN_FORWARDER_POLL
                $xml = $_.ToXml()
                if ($xml -notmatch 'GLOBALBAN_FORWARDER_POLL' -and $xml -notmatch 'GLOBALBAN_INTERNAL_POLL' -and $xml -notmatch 'GetBytes\\(\\$_\\.ToXml\\(\\)\\)') {{
                    [PSCustomObject]@{{ TimeCreated = $_.TimeCreated; Xml = $xml }}
                }}
            }}
    }} catch {{
        # Channel unavailable or no matching events in window; skip silently
    }}
}}
$events |
    Sort-Object TimeCreated |
    ForEach-Object {{ # GLOBALBAN_FORWARDER_POLL
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.Xml))
    }}
exit 0
"""


def poll_local_windows_xml(
    channels: Sequence[str], *, lookback_seconds: int = 10, timeout_seconds: float = 20.0
) -> list[str]:
    """Read recent Windows Event XML records from local VMware Event Logs."""
    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            _poll_script(channels, lookback_seconds),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_seconds,
    )
    records: list[str] = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(base64.b64decode(line).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
    return records


def read_evtx_xml(evtx_path: Path, *, max_events: int = 1000) -> list[str]:
    """Extract XML records from an exported .evtx file on Windows."""
    escaped = str(evtx_path.resolve()).replace("'", "''")
    ps = f"""
# GLOBALBAN_FORWARDER_POLL
Get-WinEvent -Path '{escaped}' -MaxEvents {max_events} -ErrorAction SilentlyContinue |
    Sort-Object TimeCreated |
    ForEach-Object {{
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_.ToXml()))
    }}
"""
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
        capture_output=True,
        text=True,
        check=False,
        timeout=60.0,
    )
    records: list[str] = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(base64.b64decode(line).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
    return records


def is_allowlisted_active_response(command: Sequence[str]) -> bool:
    """Strictly validate host-level containment commands returned by Blue Team."""
    parts = [str(p) for p in command]
    if len(parts) == 4 and parts[0].lower() == "taskkill" and parts[1] == "/F" and parts[2] == "/PID":
        return parts[3].isdigit() and int(parts[3]) > 4
    if len(parts) == 5 and parts[0].lower() == "schtasks" and parts[1] == "/Delete" and parts[2] == "/TN" and parts[4] == "/F":
        return bool(_SAFE_NAME_RE.match(parts[3]))
    if len(parts) == 3 and parts[0].lower() in {"sc", "sc.exe"} and parts[1].lower() == "stop":
        return bool(_SAFE_NAME_RE.match(parts[2]))
    return False


def execute_allowlisted_response(action: dict[str, Any], *, enable_exec: bool) -> str:
    """Optionally execute an allowlisted host-level prevention action locally on VMware."""
    action_type = str(action.get("action_type", ""))
    command = action.get("command") or []
    if action_type == "block_ip":
        return "Network block enforced on Blue Team Firewall"
    if not isinstance(command, list) or not is_allowlisted_active_response(command):
        return "Skipped (not in local Active Response allowlist)"
    if not enable_exec:
        return f"Dry-run (add --active-response to run locally): {' '.join(command)}"
    try:
        completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=10.0)
        msg = (completed.stdout or completed.stderr or "done").strip()
        return f"Executed locally (rc={completed.returncode}): {msg[:120]}"
    except OSError as exc:
        return f"Local execution failed: {exc}"


def _print_response_alerts(resp: dict[str, Any], *, active_response: bool) -> bool:
    alerts = resp.get("alerts") or []
    if not alerts:
        return False
    for alert in alerts:
        score = alert.get("score", 0)
        sev = alert.get("severity", "HIGH")
        eids = alert.get("event_ids", [])
        reasons = alert.get("reasons", [])
        actions = alert.get("prevention_actions") or []
        print(f"\n{C.RED}{C.BOLD}{'='*64}{C.RESET}")
        print(f"{C.RED}{C.BOLD} 🚨 BLUE TEAM PHÁT HIỆN TẤN CÔNG!  Score={score}/100 ({sev}){C.RESET}")
        print(f"{C.RED}{'='*64}{C.RESET}")
        print(f"  Events : {eids}")
        for r in reasons[:4]:
            print(f"  → {r}")
        for act in actions:
            atype = str(act.get("action_type", "")).upper()
            target = act.get("target", "")
            status = act.get("status", "")
            local_res = execute_allowlisted_response(act, enable_exec=active_response)
            print(f"  {C.GREEN}🛡️ [{atype} | {status}]{C.RESET} {target}")
            print(f"     {C.DIM}{local_res}{C.RESET}")
        print(f"{C.RED}{'='*64}{C.RESET}\n")
    return True


def _run_evtx_replay(args: argparse.Namespace, local_ip: str) -> None:
    target = Path(args.evtx)
    evtx_files = [target] if target.is_file() else sorted(target.rglob("*.evtx"))
    if not evtx_files:
        print(f"[{C.RED}ERR{C.RESET}] Không tìm thấy file .evtx nào tại: {target}")
        sys.exit(1)

    print(f"[{C.CYAN}REPLAY{C.RESET}] Tìm thấy {len(evtx_files)} file .evtx. Đang đẩy sang {args.server}...")
    total_sent = 0
    total_alerts = 0
    for fpath in evtx_files:
        records = read_evtx_xml(fpath)
        if not records:
            continue
        print(f"  • {fpath.name}: {len(records)} sự kiện...")
        for i in range(0, len(records), args.batch_size):
            batch = records[i : i + args.batch_size]
            resp = send_xml_batch(
                args.server,
                batch,
                token=args.token,
                agent_host=args.host or socket.gethostname(),
                agent_ip=local_ip,
            )
            total_sent += int(resp.get("accepted", 0))
            total_alerts += int(resp.get("alerts_triggered", 0))
            _print_response_alerts(resp, active_response=args.active_response)
    print(f"\n[{C.GREEN}DONE{C.RESET}] Đã gửi {total_sent} sự kiện | Blue Team phát hiện {total_alerts} cảnh báo.")


def main() -> None:
    if sys.platform == "win32":
        os.system("")

    parser = argparse.ArgumentParser(
        description="GlobalBan VMware Red Team Log Forwarder -> Blue Team HTTP Ingest"
    )
    parser.add_argument(
        "--server",
        default="http://192.168.17.1:8765",
        help="URL máy thật chạy GlobalBan main (mặc định: http://192.168.17.1:8765)",
    )
    parser.add_argument(
        "--token",
        default=os.getenv("GLOBALBAN_INGEST_TOKEN", "globalban-lab-2026"),
        help="Token xác thực X-GlobalBan-Token khớp với config/config.yaml bên máy main",
    )
    parser.add_argument(
        "--host",
        default=socket.gethostname(),
        help="Tên máy VMware gửi kèm trong telemetry",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=2.5,
        help="Chu kỳ đọc Event Log trên VMware (giây, mặc định: 2.5)",
    )
    parser.add_argument(
        "--lookback",
        type=int,
        default=12,
        help="Cửa sổ đọc ngược Event Log mỗi lần poll (giây, mặc định: 12)",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=50,
        help="Số sự kiện tối đa mỗi gói HTTP POST (mặc định: 50)",
    )
    parser.add_argument(
        "--evtx",
        default=None,
        help="Chế độ đẩy file/thư mục .evtx có sẵn (VD: C:\\redteam-harness\\artifacts\\atomic)",
    )
    parser.add_argument(
        "--active-response",
        action="store_true",
        help="Cho phép thực thi lệnh cô lập allowlisted (taskkill PID / xóa Task / dừng Service) do Blue Team trả về",
    )
    args = parser.parse_args()

    local_ip = detect_local_ip_for(args.server)
    print(f"\n{C.MAGENTA}{C.BOLD}╔══════════════════════════════════════════════════════════════╗{C.RESET}")
    print(f"{C.MAGENTA}{C.BOLD}║      GLOBALBAN — VMWARE RED TEAM LOG FORWARDER AGENT         ║{C.RESET}")
    print(f"{C.MAGENTA}{C.BOLD}╚══════════════════════════════════════════════════════════════╝{C.RESET}")
    print(f"  VMware Host    : {C.BOLD}{args.host}{C.RESET} (IP: {C.CYAN}{local_ip}{C.RESET})")
    print(f"  Blue Team Main : {C.CYAN}{args.server}{C.RESET}")
    print(f"  Active Response: {'BẬT (Host Containment)' if args.active_response else 'TẮT (Chỉ gửi log & nhận cảnh báo)'}")

    # 1. Kiểm tra kết nối tới máy thật
    try:
        health = check_health(args.server)
        print(
            f"[{C.GREEN}OK{C.RESET}] Đã kết nối máy Blue Team ({health.get('service', 'globalban')}) "
            f"| Port={health.get('port')} | Auth={health.get('auth_required')}"
        )
    except Exception as exc:
        print(f"[{C.RED}LỖI KẾT NỐI{C.RESET}] Không gọi được {args.server}/api/v1/health: {exc}")
        print("  Gợi ý kiểm tra nhanh:")
        print("   1. Trên máy thật (main), đã chạy live_monitor.py chưa?")
        print("   2. Trên máy thật, đã mở Firewall cổng TCP 8765 bằng scripts\\setup_host_vmware_bridge.ps1 chưa?")
        print("   3. Kiểm tra `ipconfig` trên máy thật xem IP VMnet8 có đúng là IP bạn vừa truyền vào --server không.")
        sys.exit(1)

    if args.evtx:
        _run_evtx_replay(args, local_ip)
        return

    print(f"\n[{C.CYAN}STREAM{C.RESET}] Đang đẩy realtime {len(DEFAULT_CHANNELS)} kênh Event Log từ VMware sang Blue Team...")
    print(f"{C.DIM}Hãy mở redteam_gui.py hoặc run_campaign.py để bắt đầu tấn công. Nhấn Ctrl+C để dừng.{C.RESET}\n")

    seen: set[str] = set()
    seen_order: deque[str] = deque()
    total_sent = 0
    total_alerts = 0
    ever_alerted = False
    consecutive_errors = 0

    try:
        while True:
            records = poll_local_windows_xml(DEFAULT_CHANNELS, lookback_seconds=args.lookback)
            new_records: list[str] = []
            for rec in records:
                fp = hashlib.sha256(rec.encode("utf-8")).hexdigest()
                if fp in seen:
                    continue
                seen.add(fp)
                seen_order.append(fp)
                while len(seen_order) > 10_000:
                    seen.remove(seen_order.popleft())
                new_records.append(rec)

            for i in range(0, len(new_records), args.batch_size):
                batch = new_records[i : i + args.batch_size]
                try:
                    resp = send_xml_batch(
                        args.server,
                        batch,
                        token=args.token,
                        agent_host=args.host,
                        agent_ip=local_ip,
                    )
                    consecutive_errors = 0
                    accepted = int(resp.get("accepted", 0))
                    triggered = int(resp.get("alerts_triggered", 0))
                    total_sent += accepted
                    total_alerts += triggered
                    print(
                        f"{C.DIM}[{_now()}]{C.RESET} "
                        f"{C.CYAN}→ Đã gửi {accepted:2d} events{C.RESET} "
                        f"(Tổng={total_sent} | Cảnh báo={total_alerts})"
                    )
                    if _print_response_alerts(resp, active_response=args.active_response):
                        ever_alerted = True
                except HTTPError as exc:
                    print(f"[{C.RED}HTTP {exc.code}{C.RESET}] Blue Team từ chối gói log: {exc.reason} (kiểm tra --token)")
                    consecutive_errors += 1
                except (URLError, TimeoutError, ConnectionError, OSError) as exc:
                    consecutive_errors += 1
                    if ever_alerted:
                        print(
                            f"\n{C.GREEN}{C.BOLD}🛡️ [ĐÃ BỊ CHẶN TRÊN FIREWALL!] "
                            f"Kết nối từ VMware ({local_ip}) tới Blue Team ({args.server}) vừa bị cắt đứt!{C.RESET}"
                        )
                        print(f"   {C.DIM}Chi tiết: {exc}{C.RESET}")
                        print(
                            f"   {C.YELLOW}→ Máy ảo Red Team đã bị cô lập mạng thành công! "
                            f"Bấm 'Rollback' trên Dashboard máy thật để mở kết nối lại.{C.RESET}\n"
                        )
                    else:
                        print(f"[{C.YELLOW}WARN{C.RESET}] Mất kết nối tới {args.server} ({exc}); thử lại sau...")
                    if consecutive_errors >= 3:
                        time.sleep(min(args.interval * 2, 10.0))
                    break

            time.sleep(args.interval)
    except KeyboardInterrupt:
        print(f"\n[{C.CYAN}DỪNG{C.RESET}] Đã gửi tổng cộng {total_sent} events | Nhận {total_alerts} cảnh báo từ Blue Team.")


if __name__ == "__main__":
    main()
