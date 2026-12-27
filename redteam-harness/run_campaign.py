"""
run_campaign.py
===============
GlobalBan Red Team Harness - MITRE ATT&CK Adversary Emulation & Real OS Telemetry Exporter.
Chạy 24 kịch bản mô phỏng hành vi tấn công và bình thường chuẩn MITRE ATT&CK trên Windows,
bao quát 9/10 ATT&CK Tactics (Reconnaissance, Discovery, Execution, Persistence, Privilege Escalation,
Defense Evasion, Credential Access, Lateral Movement, Collection, Command and Control).
Tự động trích xuất log EVTX thật (lọc theo cửa sổ thời gian XPath), tính mã băm SHA-256 chống chỉnh sửa
và cập nhật tăng dần (incremental) vào Ground-Truth / cases.jsonl.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

ROOT_DIR = Path(__file__).resolve().parent / "artifacts"
DEFAULT_BLUE_IP = os.getenv("GLOBALBAN_BLUE_IP", "192.168.17.1")
LAB_TARGET_NETWORK = ipaddress.ip_network(
    os.getenv("GLOBALBAN_LAB_SUBNET", "192.168.0.0/16"),
    strict=False,
)
CHANNELS = {
    "Security": "Security.evtx",
    "Microsoft-Windows-PowerShell/Operational": "PowerShell.evtx",
    "Microsoft-Windows-Sysmon/Operational": "Sysmon.evtx",
    "Microsoft-Windows-Windows Defender/Operational": "Defender.evtx",
}


def is_allowed_target_ip(
    value: str,
    allowed_network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None,
) -> bool:
    """Validate that Target IP belongs to the isolated Lab subnet (default 192.168.0.0/16) or 127.0.0.1."""
    try:
        target = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return False
    network = allowed_network or LAB_TARGET_NETWORK
    return target == ipaddress.ip_address("127.0.0.1") or target in network


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _build_xpath_time_query(start_utc: str | None, end_utc: str | None) -> str | None:
    if not start_utc or not end_utc:
        return None
    q_start = (_parse_utc(start_utc) - timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    q_end = (_parse_utc(end_utc) + timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.999Z")
    return f"/q:*[System[TimeCreated[@SystemTime>='{q_start}' and @SystemTime<='{q_end}']]]"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def export_evtx_and_hash_detailed(
    kind: str,
    case_id: str,
    *,
    start_utc: str | None = None,
    end_utc: str | None = None,
    artifacts_root: Path | None = None,
) -> tuple[list[str], list[str]]:
    """Xuất file .evtx thật (lọc theo cửa sổ thời gian XPath) và ghi mã băm SHA-256 ra CSV.

    Không bao giờ tạo file .evtx giả toàn byte 0x00 nếu thiếu quyền Admin hay kênh không tồn tại.
    """
    base_root = (artifacts_root or ROOT_DIR).resolve()
    dest_dir = base_root / kind / case_id
    dest_dir.mkdir(parents=True, exist_ok=True)
    hash_dir = base_root / "hashes"
    hash_dir.mkdir(parents=True, exist_ok=True)

    xpath_arg = _build_xpath_time_query(start_utc, end_utc)
    exported: list[str] = []
    failed: list[str] = []
    hash_rows: list[dict[str, str]] = []

    for channel, filename in CHANNELS.items():
        out_file = dest_dir / filename
        if out_file.exists():
            try:
                out_file.unlink()
            except OSError:
                pass
        cmd = ["wevtutil.exe", "epl", channel, str(out_file)]
        if xpath_arg:
            cmd.append(xpath_arg)
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=30.0, check=False)
        except (OSError, subprocess.TimeoutExpired):
            res = None

        if res is not None and res.returncode == 0 and out_file.is_file() and out_file.stat().st_size > 0:
            digest = sha256_file(out_file)
            exported.append(filename)
            hash_rows.append({"Algorithm": "SHA256", "Hash": digest, "Path": str(out_file)})
        else:
            if out_file.exists():
                try:
                    out_file.unlink()
                except OSError:
                    pass
            failed.append(channel)

    hash_csv = hash_dir / f"{case_id}.csv"
    if hash_rows:
        with hash_csv.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["Algorithm", "Hash", "Path"])
            writer.writeheader()
            writer.writerows(hash_rows)
    elif hash_csv.exists():
        try:
            hash_csv.unlink()
        except OSError:
            pass

    manifest = {
        "case_id": case_id,
        "kind": kind,
        "host": socket.gethostname(),
        "username": os.getenv("USERNAME", "lab-user"),
        "start_utc": start_utc,
        "end_utc": end_utc,
        "exported_channels": exported,
        "failed_channels": failed,
        "hash_csv": f"hashes/{case_id}.csv" if hash_rows else None,
    }
    (dest_dir / "collection-manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return exported, failed


def export_evtx_and_hash(
    kind: str,
    case_id: str,
    *,
    start_utc: str | None = None,
    end_utc: str | None = None,
    artifacts_root: Path | None = None,
) -> list[str]:
    """Wrapper tương thích ngược trả về danh sách tên tệp EVTX thật đã xuất."""
    exported, _failed = export_evtx_and_hash_detailed(
        kind,
        case_id,
        start_utc=start_utc,
        end_utc=end_utc,
        artifacts_root=artifacts_root,
    )
    return exported


def upsert_case_metadata(
    record: dict[str, Any],
    *,
    artifacts_root: Path | None = None,
) -> None:
    """Cập nhật tăng dần (upsert theo case_id) vào cả red_ground_truth.json và cases.jsonl."""
    base_root = (artifacts_root or ROOT_DIR).resolve()
    meta_dir = base_root / "metadata"
    meta_dir.mkdir(parents=True, exist_ok=True)
    gt_file = meta_dir / "red_ground_truth.json"
    cases_file = meta_dir / "cases.jsonl"
    cid = str(record["case_id"])

    gt_records: list[dict[str, Any]] = []
    if gt_file.is_file():
        try:
            loaded = json.loads(gt_file.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                gt_records = [item for item in loaded if isinstance(item, dict)]
        except Exception:
            gt_records = []

    replaced = False
    for i, existing in enumerate(gt_records):
        if existing.get("case_id") == cid:
            gt_records[i] = record
            replaced = True
            break
    if not replaced:
        gt_records.append(record)
    gt_file.write_text(json.dumps(gt_records, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    case_rows: list[dict[str, Any]] = []
    if cases_file.is_file():
        for line in cases_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    case_rows.append(parsed)
            except Exception:
                continue

    replaced_jsonl = False
    for i, existing in enumerate(case_rows):
        if existing.get("case_id") == cid:
            case_rows[i] = record
            replaced_jsonl = True
            break
    if not replaced_jsonl:
        case_rows.append(record)
    cases_file.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in case_rows) + "\n",
        encoding="utf-8",
    )


def record_executed_case(
    *,
    step_id: int | str,
    kind: str,
    case_id: str,
    tactic: str,
    technique_id: str | None,
    technique_name: str,
    executed_command: str,
    start_utc: str,
    end_utc: str,
    expected_events: list[int],
    is_malicious: bool,
    target_ip: str,
    artifacts_root: Path | None = None,
) -> dict[str, Any]:
    """Xuất EVTX thật + SHA-256 và ghi ngay bản ghi case vào metadata (dùng cho cả CLI và Web Console)."""
    exported_files, failed_channels = export_evtx_and_hash_detailed(
        kind,
        case_id,
        start_utc=start_utc,
        end_utc=end_utc,
        artifacts_root=artifacts_root,
    )
    record: dict[str, Any] = {
        "step_id": step_id,
        "case_id": case_id,
        "kind": kind,
        "tactic": tactic,
        "technique_id": technique_id,
        "technique_name": technique_name,
        "test_name": technique_name,
        "executed_command": executed_command,
        "start_timestamp_utc": start_utc,
        "end_timestamp_utc": end_utc,
        "start_utc": start_utc,
        "end_utc": end_utc,
        "expected_windows_event_ids": list(expected_events),
        "is_malicious": bool(is_malicious),
        "expected_detected": bool(is_malicious),
        "host": socket.gethostname(),
        "username": os.getenv("USERNAME", "lab-user"),
        "target_ip": target_ip,
        "log_path": f"{kind}/{case_id}",
        "artifact_path": f"artifacts/{kind}/{case_id}",
        "exported_channels": exported_files,
        "failed_channels": failed_channels,
    }
    upsert_case_metadata(record, artifacts_root=artifacts_root)
    return record


def run_ps(
    script: str,
    *,
    timeout: float = 25.0,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, str]:
    """Thực thi một đoạn script PowerShell với UTF-8 chuẩn và giới hạn timeout an toàn."""
    utf8_prefix = (
        "$OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
        "[Console]::OutputEncoding = $OutputEncoding;\n"
    )
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    try:
        res = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                utf8_prefix + script,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=timeout,
            check=False,
        )
        output = (res.stdout or "").strip()
        return res.returncode, output
    except subprocess.TimeoutExpired:
        return 124, f"[TIMEOUT after {timeout}s]"


def _run_cmd(args: list[str], *, timeout: float = 8.0) -> int:
    """Thực thi tiến trình Windows trực tiếp (không qua shell=True) với timeout chống treo."""
    try:
        res = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return res.returncode
    except subprocess.TimeoutExpired:
        return 124
    except OSError:
        return 1


# ==============================================================================
# 24 KỊCH BẢN KIỂM THỬ THỰC TẾ GẮN NHÃN CHUẨN MITRE ATT&CK (9 TACTICS)
# ==============================================================================

# ── 1. BASELINE & NORMAL WORKSTATION ROUTINE ──────────────────────────────────
def case_baseline_normal() -> str:
    """Baseline: Tác vụ người dùng văn phòng bình thường (whoami, xem ngày giờ, mở notepad chuẩn)."""
    cmd = """
        whoami | Out-Null
        Get-Date | Out-Null
        $p = Start-Process notepad.exe -PassThru -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    """
    run_ps(cmd, timeout=15.0)
    return "whoami; Get-Date; notepad.exe (launched and cleanly closed)"


# ── 2. DISCOVERY (KHẢO SÁT HỆ THỐNG & MẠNG NỘI BỘ) ──────────────────────────
def case_t1082_system_info_discovery() -> str:
    """T1082: System Information Discovery - Chạy dồn dập systeminfo, hostname, ver trong < 2 giây."""
    cmd = """
        $t0 = [System.Diagnostics.Stopwatch]::StartNew()
        & cmd.exe /c "hostname & ver & systeminfo" | Out-Null
        $t0.Stop()
    """
    run_ps(cmd, timeout=25.0)
    return "cmd.exe /c 'hostname & ver & systeminfo' (burst executed in < 2s)"


def case_t1033_user_discovery() -> str:
    """T1033: System Owner/User Discovery - whoami /all, net user từ tiến trình ẩn bất thường."""
    cmd = """
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = "powershell.exe"
        $psi.Arguments = "-NoProfile -NonInteractive -Command whoami /all; net user; net localgroup administrators"
        $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($proc -and -not $proc.WaitForExit(8000)) {
            try { $proc.Kill() } catch {}
        }
    """
    run_ps(cmd, timeout=15.0)
    return "whoami /all; net user; net localgroup administrators (spawned hidden process)"


def case_t1016_network_config_discovery() -> str:
    """T1016: System Network Configuration Discovery - ipconfig /all và route print."""
    cmd = "& ipconfig.exe /all | Out-Null; & route.exe print | Select-Object -First 20 | Out-Null"
    run_ps(cmd, timeout=15.0)
    return "ipconfig.exe /all; route.exe print (Network Configuration Discovery)"


def case_t1049_network_connections_discovery() -> str:
    """T1049: System Network Connections Discovery - netstat -ano và bảng arp -a."""
    cmd = "& netstat.exe -ano | Select-Object -First 20 | Out-Null; & arp.exe -a | Out-Null"
    run_ps(cmd, timeout=15.0)
    return "netstat.exe -ano; arp.exe -a (Network Connections & ARP Cache Discovery)"


def case_t1057_process_discovery() -> str:
    """T1057: Process Discovery - Thu thập danh sách tiến trình đang chạy (tasklist /v)."""
    cmd = "& tasklist.exe /v | Select-Object -First 25 | Out-Null; Get-Process | Select-Object -First 10 | Out-Null"
    run_ps(cmd, timeout=20.0)
    return "tasklist.exe /v; Get-Process (Process Discovery & Task Enumeration)"


def case_t1083_file_directory_discovery() -> str:
    """T1083: File and Directory Discovery - Quét tìm kiếm các file cấu hình và tài liệu nhạy cảm."""
    cmd = """
        & cmd.exe /c "dir /b C:\\Users 2>nul & dir /b /s `"$env:TEMP\\*.txt`" 2>nul" | Out-Null
        Get-ChildItem -Path $env:USERPROFILE -Filter *.txt -ErrorAction SilentlyContinue | Select-Object -First 5 | Out-Null
    """
    run_ps(cmd, timeout=15.0)
    return "dir /s /b %TEMP%\\*.txt; Get-ChildItem -Filter *.txt (Sensitive File & Directory Recon)"


def case_t1087_001_local_account_discovery() -> str:
    """T1087.001: Local Account Discovery - Liệt kê tài khoản người dùng và nhóm quản trị viên."""
    cmd = "net.exe user | Out-Null; net.exe localgroup administrators | Out-Null; net.exe localgroup 'Remote Desktop Users' | Out-Null"
    run_ps(cmd, timeout=15.0)
    return "net.exe user; net.exe localgroup administrators; net.exe localgroup 'Remote Desktop Users'"


def case_t1046_network_service_scan(target_ip: str) -> str:
    """T1046: Network Service Discovery - Quét cổng bằng PowerShell Net.Sockets.TcpClient tới máy Blue Team."""
    scanned_ports = [22, 80, 443, 445, 3389, 5985, 8765]
    ps_ports = ",".join(str(p) for p in scanned_ports)
    cmd = f"""
        $target = $env:GB_TARGET_IP
        $open = @()
        foreach ($p in @({ps_ports})) {{
            $client = New-Object System.Net.Sockets.TcpClient
            try {{
                $ar = $client.BeginConnect($target, $p, $null, $null)
                if ($ar.AsyncWaitHandle.WaitOne(350, $false) -and $client.Connected) {{
                    $client.EndConnect($ar)
                    $open += $p
                }}
            }} catch {{}} finally {{
                $client.Close()
            }}
        }}
        Write-Output ($open -join ',')
    """
    rc, out = run_ps(cmd, timeout=15.0, extra_env={"GB_TARGET_IP": target_ip})
    open_str = out if rc == 0 and out else "none"
    return f"PowerShell Net.Sockets.TcpClient scan on {target_ip} (Ports: {scanned_ports}) -> Open: [{open_str}]"


# ── 3. EXECUTION (THỰC THI LỆNH & MÃ ĐỘC) ─────────────────────────────────────
def case_t1059_001_encoded_powershell() -> str:
    """T1059.001: PowerShell Obfuscation - Thực thi lệnh Base64 (-EncodedCommand)."""
    payload = 'Write-Output "GlobalBan-Atomic-T1059.001-Verification-Payload"'
    b64 = base64.b64encode(payload.encode("utf-16le")).decode("ascii")
    run_ps(f"powershell.exe -NoProfile -NonInteractive -EncodedCommand {b64}", timeout=15.0)
    return f"powershell.exe -NoProfile -EncodedCommand {b64[:30]}..."


def case_t1059_003_cmd_scripting() -> str:
    """T1059.003: Windows Command Shell - Chạy chuỗi lệnh batch/cmd nối chuỗi bất thường."""
    _run_cmd(["cmd.exe", "/c", "echo GlobalBan-CmdScripting & set USERNAME & cd & ver"], timeout=10.0)
    return 'cmd.exe /c "echo GlobalBan-CmdScripting & set USERNAME & cd & ver"'


# ── 4. PERSISTENCE & PRIVILEGE ESCALATION (CẮM CHỐT & LEO THANG ĐẶC QUYỀN) ──
def case_t1053_005_scheduled_task() -> str:
    """T1053.005: Scheduled Task - Đăng ký tác vụ định kỳ bằng schtasks rồi tự động xóa dọn dẹp."""
    cmd = """
        try {
            schtasks.exe /create /tn "GlobalBanEvalTask" /tr "cmd.exe /c echo GlobalBanVerification" /sc once /st 23:59 /f | Out-Null
            Start-Sleep -Seconds 1
        } finally {
            schtasks.exe /delete /tn "GlobalBanEvalTask" /f 2>$null | Out-Null
        }
    """
    run_ps(cmd, timeout=15.0)
    return 'schtasks /create /tn "GlobalBanEvalTask" ... & schtasks /delete /tn "GlobalBanEvalTask" /f'


def case_t1547_001_registry_run_keys() -> str:
    """T1547.001: Registry Run Keys - Đăng ký khóa khởi động tự động trong Registry Run và xóa ngay."""
    cmd = """
        try {
            reg.exe add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v "GlobalBanStub" /t REG_SZ /d "cmd.exe /c echo stub" /f | Out-Null
            Start-Sleep -Seconds 1
        } finally {
            reg.exe delete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v "GlobalBanStub" /f 2>$null | Out-Null
        }
    """
    run_ps(cmd, timeout=15.0)
    return "reg add HKCU\\...\\Run /v GlobalBanStub ... & reg delete ... /f (Cleaned up)"


def case_t1543_003_windows_service() -> str:
    """T1543.003: Windows Service Creation - Đăng ký dịch vụ hệ thống bằng sc.exe và dọn dẹp."""
    cmd = """
        try {
            sc.exe create "GlobalBanAuditSvc" binPath= "C:\\Windows\\System32\\cmd.exe /c echo svc" start= demand | Out-Null
            Start-Sleep -Seconds 1
        } finally {
            sc.exe delete "GlobalBanAuditSvc" 2>$null | Out-Null
        }
    """
    run_ps(cmd, timeout=15.0)
    return 'sc.exe create "GlobalBanAuditSvc" ... & sc.exe delete "GlobalBanAuditSvc" (Cleaned up)'


# ── 5. DEFENSE EVASION (NÉ TRÁNH & XÓA DẤU VẾT) ─────────────────────────────
def case_t1218_011_rundll32_proxy() -> str:
    """T1218.011: Rundll32 Proxy Execution - Thực thi Living-off-the-Land bằng rundll32.exe."""
    _run_cmd(["rundll32.exe", "user32.dll,MessageBeep"], timeout=8.0)
    return "rundll32.exe user32.dll,MessageBeep (LOLBin execution proxy)"


def case_t1105_ingress_tool_transfer() -> str:
    """T1105: Ingress Tool Transfer - Mô phỏng công cụ tải tệp certutil / bitsadmin."""
    cmd = "certutil.exe -v -urlcache | Select-Object -First 10 | Out-Null"
    run_ps(cmd, timeout=15.0)
    return "certutil.exe -v -urlcache (LOLBin Ingress Tool Transfer Query)"


def case_t1070_004_file_deletion() -> str:
    """T1070.004: File Deletion - Tạo file rác và xóa dấu vết bằng lệnh del (hỗ trợ đường dẫn có khoảng trắng)."""
    cmd = """
        $tmp = Join-Path $env:TEMP "attck_evidence.tmp"
        "MALICIOUS_STUB_DATA" | Out-File -LiteralPath $tmp -Encoding ascii
        Start-Sleep -Seconds 1
        & cmd.exe /c "del /f /q `"$tmp`""
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    """
    run_ps(cmd, timeout=15.0)
    return 'cmd.exe /c del /f /q "%TEMP%\\attck_evidence.tmp" (Indicator File Deletion)'


def case_t1070_001_event_log_tamper_recon() -> str:
    """T1070.001: Clear Windows Event Logs - Kiểm tra truy vấn can thiệp log sự kiện (wevtutil qe)."""
    cmd = "wevtutil.exe qe Security /c:1 /rd:true 2>$null | Out-Null"
    run_ps(cmd, timeout=15.0)
    return "wevtutil.exe qe Security /c:1 /rd:true (Event Log Tamper Reconnaissance)"


# ── 6. CREDENTIAL ACCESS (TRUY QUÉT THÔNG TIN XÁC THỰC) ─────────────────────
def case_t1110_001_bruteforce(target_ip: str) -> str:
    """T1110.001: Password Guessing / Brute Force - Thử đăng nhập sai liên tiếp qua SMB -> sinh Event 4625."""
    for i in range(5):
        _run_cmd(
            ["net.exe", "use", f"\\\\{target_ip}\\IPC$", f"WrongPass_{i}!", "/user:redtest"],
            timeout=5.0,
        )
        time.sleep(0.6)
    return f"net use \\\\{target_ip}\\IPC$ WrongPass_*! /user:redtest (5 logon failures -> Event 4625)"


def case_t1110_003_password_spray(target_ip: str) -> str:
    """T1110.003: Password Spraying - Thử 1 mật khẩu chung trên 5 tài khoản khác nhau qua SMB."""
    users = ["Administrator", "Guest", "alice", "bob", "redtest"]
    for u in users:
        _run_cmd(
            ["net.exe", "use", f"\\\\{target_ip}\\IPC$", "Summer@2026!", f"/user:{u}"],
            timeout=5.0,
        )
        time.sleep(0.8)
    return f"Password spray: 5 users ({', '.join(users)}) on \\\\{target_ip}\\IPC$ with common password"


# ── 7. LATERAL MOVEMENT (DI CHUYỂN NGANG) ───────────────────────────────────
def case_t1021_002_smb_lateral_recon(target_ip: str) -> str:
    """T1021.002: Remote Services SMB Shares Recon - Dò quét chia sẻ file và dịch vụ từ xa qua SMB."""
    _run_cmd(["net.exe", "view", f"\\\\{target_ip}"], timeout=5.0)
    _run_cmd(["net.exe", "use", f"\\\\{target_ip}\\IPC$", "P@ssw0rd2026!", "/user:redtest"], timeout=5.0)
    _run_cmd(["net.exe", "use", f"\\\\{target_ip}\\ADMIN$", "P@ssw0rd2026!", "/user:redtest"], timeout=5.0)
    _run_cmd(["net.exe", "use", f"\\\\{target_ip}\\IPC$", "/delete", "/y"], timeout=4.0)
    return f"net view \\\\{target_ip} & SMB IPC$/ADMIN$ share probe (Lateral Movement Recon)"


# ── 8. COLLECTION & EXFILTRATION (THU THẬP & NÉN DỮ LIỆU) ───────────────────
def case_t1560_001_archive_staging(target_ip: str = DEFAULT_BLUE_IP) -> str:
    """T1560.001: Archive via Utility - Gom file vào %TEMP%\\attck_staging và nén ZIP rồi dọn sạch."""
    base_temp = Path(os.environ.get("TEMP") or r"C:\Temp")
    staging_dir = base_temp / "attck_staging"
    staging_dir.mkdir(parents=True, exist_ok=True)
    try:
        (staging_dir / "confidential_accounts.txt").write_text("user=admin;token=SECRET999", encoding="utf-8")
        (staging_dir / "internal_network_map.log").write_text(f"{target_ip} Target Blue Host", encoding="utf-8")

        cmd = """
            $staging = $env:GB_STAGING_DIR
            $zipOut = Join-Path $staging "data_exfil_sample.zip"
            if (Test-Path -LiteralPath $zipOut) { Remove-Item -LiteralPath $zipOut -Force }
            $files = Get-ChildItem -LiteralPath $staging -Include *.txt, *.log -File
            if ($files) {
                Compress-Archive -Path $files.FullName -DestinationPath $zipOut -Force
            }
            Start-Sleep -Seconds 1
        """
        run_ps(cmd, timeout=20.0, extra_env={"GB_STAGING_DIR": str(staging_dir)})
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)

    return "Compress-Archive -Path %TEMP%\\attck_staging\\* -DestinationPath data_exfil_sample.zip (cleaned up)"


# ── 9. COMMAND AND CONTROL (KẾT NỐI ĐIỀU KHIỂN & BEACONING) ─────────────────
def case_t1071_001_c2_beaconing(target_ip: str) -> str:
    """T1071.001: Application Layer Protocol - Tạo kết nối HTTP/TCP định kỳ nhẹ về máy mục tiêu."""
    for _ in range(5):
        try:
            req = Request(
                f"http://{target_ip}:8765/api/v1/health",
                headers={"User-Agent": "GlobalBan-Beacon/1.0"},
            )
            with urlopen(req, timeout=1.5) as resp:
                _ = resp.read(64)
        except Exception:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.settimeout(1.2)
                s.connect((target_ip, 445))
            except OSError:
                pass
            finally:
                s.close()
        time.sleep(1.5)
    return f"Periodic heartbeat beaconing (5 rounds, 1.5s interval) to {target_ip}"


# ── 10. CONTEXT DEVIATION (LỆCH CHUẨN THÓI QUEN NGƯỜI DÙNG) ─────────────────
def case_context_deviation_off_hours() -> str:
    """Context Deviation: Lệnh quản trị hệ thống hợp lệ chạy ngoài khung giờ làm việc của user_vanphong."""
    cmd = """
        & powershell.exe -NoProfile -NonInteractive -Command "Get-Process | Select-Object -First 5 | Out-Null; ipconfig /all | Out-Null; arp -a | Out-Null"
    """
    run_ps(cmd, timeout=15.0)
    return "powershell.exe recon (Context Deviation - Living-off-the-Land outside office hours)"


# ==============================================================================
# HÀM ĐIỀU PHỐI CHÍNH (CAMPAIGN ORCHESTRATOR)
# ==============================================================================

def main() -> None:
    parser = argparse.ArgumentParser(description="GlobalBan MITRE ATT&CK Real Telemetry Red Team Harness (24 Scenarios)")
    parser.add_argument(
        "--target-ip",
        default=DEFAULT_BLUE_IP,
        help=f"IP máy mục tiêu Blue Team trong lab 192.168.* hoặc 127.0.0.1 (mặc định: {DEFAULT_BLUE_IP})",
    )
    parser.add_argument("--approved", action="store_true", required=True, help="Xác nhận phê duyệt chạy trong Lab")
    parser.add_argument("--cooldown", type=float, default=3.0, help="Thời gian giãn cách giữa các ca kiểm thử (giây)")
    args = parser.parse_args()

    if not is_allowed_target_ip(args.target_ip):
        raise SystemExit(
            f"[ABORT] Safe-guard: Target IP '{args.target_ip}' không nằm trong dải lab {LAB_TARGET_NETWORK} hoặc 127.0.0.1!"
        )

    host = socket.gethostname()
    meta_dir = ROOT_DIR / "metadata"
    meta_dir.mkdir(parents=True, exist_ok=True)
    ground_truth_file = meta_dir / "red_ground_truth.json"
    cases_file = meta_dir / "cases.jsonl"

    scenarios = [
        # (kind, case_id, tactic, tech_id, tech_name, expected_events, is_malicious, fn)
        ("baseline", "baseline-01", "initial-access", "BASELINE", "Normal User Workstation Routine", [4688], False, case_baseline_normal),
        ("atomic", "atomic-T1082", "discovery", "T1082", "System Information Discovery (Burst Queries)", [4688], True, case_t1082_system_info_discovery),
        ("atomic", "atomic-T1033", "discovery", "T1033", "System Owner/User Discovery (Hidden Process)", [4688], True, case_t1033_user_discovery),
        ("atomic", "atomic-T1016", "discovery", "T1016", "System Network Configuration Discovery", [4688], True, case_t1016_network_config_discovery),
        ("atomic", "atomic-T1049", "discovery", "T1049", "System Network Connections Discovery", [4688], True, case_t1049_network_connections_discovery),
        ("atomic", "atomic-T1057", "discovery", "T1057", "Process Discovery via Tasklist & WMI", [4688], True, case_t1057_process_discovery),
        ("atomic", "atomic-T1083", "discovery", "T1083", "File and Directory Discovery (Recon Crawl)", [4688], True, case_t1083_file_directory_discovery),
        ("atomic", "atomic-T1087-001", "discovery", "T1087.001", "Account Discovery: Local Account & Admin Groups", [4688], True, case_t1087_001_local_account_discovery),
        ("atomic", "atomic-T1046", "discovery", "T1046", "Network Service Scanning (Target Port Probes)", [3, 5156], True, lambda: case_t1046_network_service_scan(args.target_ip)),
        ("atomic", "atomic-T1059-001", "execution", "T1059.001", "PowerShell Base64 Obfuscated Execution", [4688, 4104], True, case_t1059_001_encoded_powershell),
        ("atomic", "atomic-T1059-003", "execution", "T1059.003", "Windows Command Shell Batch Chaining", [4688], True, case_t1059_003_cmd_scripting),
        ("atomic", "atomic-T1053-005", "persistence", "T1053.005", "Scheduled Task Creation & Immediate Cleanup", [4688, 4698, 4699], True, case_t1053_005_scheduled_task),
        ("atomic", "atomic-T1547-001", "persistence", "T1547.001", "Registry Run Keys Persistence & Cleanup", [4688, 12, 13], True, case_t1547_001_registry_run_keys),
        ("atomic", "atomic-T1543-003", "persistence", "T1543.003", "Windows Service Creation & Cleanup", [7045, 4697, 4688], True, case_t1543_003_windows_service),
        ("atomic", "atomic-T1218-011", "defense-evasion", "T1218.011", "Rundll32 Living-off-the-Land Proxy", [4688], True, case_t1218_011_rundll32_proxy),
        ("atomic", "atomic-T1105", "defense-evasion", "T1105", "Ingress Tool Transfer via LOLBin Certutil", [4688], True, case_t1105_ingress_tool_transfer),
        ("atomic", "atomic-T1070-004", "defense-evasion", "T1070.004", "Indicator Removal: File Deletion Activity", [4688, 11, 23], True, case_t1070_004_file_deletion),
        ("atomic", "atomic-T1070-001", "defense-evasion", "T1070.001", "Event Log Tampering Reconnaissance", [4688, 1102], True, case_t1070_001_event_log_tamper_recon),
        ("atomic", "atomic-T1110-001", "credential-access", "T1110.001", "SMB Fast Password Guessing / Brute-Force", [4625], True, lambda: case_t1110_001_bruteforce(args.target_ip)),
        ("atomic", "atomic-T1110-003", "credential-access", "T1110.003", "SMB Password Spraying Multi-Account", [4625], True, lambda: case_t1110_003_password_spray(args.target_ip)),
        ("atomic", "atomic-T1021-002", "lateral-movement", "T1021.002", "Remote Services: SMB Admin Shares Recon", [4624, 4625, 5140], True, lambda: case_t1021_002_smb_lateral_recon(args.target_ip)),
        ("atomic", "atomic-T1560-001", "collection", "T1560.001", "Archive Collected Data via Compress-Archive", [4688, 11], True, lambda: case_t1560_001_archive_staging(args.target_ip)),
        ("atomic", "atomic-T1071-001", "command-and-control", "T1071.001", "Application Layer Protocol Periodic Beaconing", [5156, 3], True, lambda: case_t1071_001_c2_beaconing(args.target_ip)),
        ("atomic", "atomic-context-deviation", "defense-evasion", "T1059-LivingOffTheLand", "Living-off-the-Land Context Deviation (Off-Hours Recon)", [4688], True, case_context_deviation_off_hours),
    ]

    print("=" * 80)
    print(" GLOBALBAN RED TEAM HARNESS - MITRE ATT&CK ADVERSARY EMULATION (24 TECHNIQUES)")
    print(f" Source Host : {host} | Target Host: {args.target_ip}")
    print(f" Output Root : {ROOT_DIR}")
    print("=" * 80)

    completed_count = 0
    try:
        for idx, (kind, case_id, tactic, tech_id, tech_name, exp_events, is_malicious, fn) in enumerate(scenarios, start=1):
            print(f"\n[{idx:02d}/{len(scenarios):02d}] Đang thực thi: {case_id} | [{tactic.upper()}] {tech_id or 'BASELINE'} - {tech_name}")
            start_utc = utc_now()
            executed_cmd = fn()
            time.sleep(1.5)  # Đợi Windows Event Log flush buffer xuống các kênh EVTX
            end_utc = utc_now()

            record = record_executed_case(
                step_id=idx,
                kind=kind,
                case_id=case_id,
                tactic=tactic,
                technique_id=tech_id,
                technique_name=tech_name,
                executed_command=executed_cmd,
                start_utc=start_utc,
                end_utc=end_utc,
                expected_events=exp_events,
                is_malicious=is_malicious,
                target_ip=args.target_ip,
                artifacts_root=ROOT_DIR,
            )
            completed_count += 1

            print(f"    [+] Khung giờ UTC  : {start_utc} -> {end_utc}")
            print(f"    [+] Log xuất được  : {record['exported_channels']}")
            if record["failed_channels"]:
                print(f"    [!] Kênh chưa xuất : {record['failed_channels']} (cần Run as Administrator / cài Sysmon)")
            if record["exported_channels"]:
                print(f"    [+] Băm SHA-256    : hashes/{case_id}.csv (xác thực toàn vẹn)")

            if idx < len(scenarios):
                time.sleep(max(0.5, args.cooldown))
    except KeyboardInterrupt:
        print(f"\n[!] Đã dừng chiến dịch theo yêu cầu người dùng sau {completed_count}/{len(scenarios)} kịch bản (metadata đã được lưu an toàn).")

    print("\n" + "=" * 80)
    print(f"[✓] KẾT THÚC CHIẾN DỊCH KIỂM THỬ ({completed_count}/{len(scenarios)} KỊCH BẢN)!")
    print(f"[✓] File Ground-Truth JSON : {ground_truth_file.resolve()}")
    print(f"[✓] File Metadata JSONL    : {cases_file.resolve()}")
    print("=" * 80)


if __name__ == "__main__":
    main()
