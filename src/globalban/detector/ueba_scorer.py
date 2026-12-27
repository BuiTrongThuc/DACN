"""
globalban.detector.ueba_scorer
==============================
Anomaly Scoring Engine (Bộ tính điểm lệch chuẩn hành vi UEBA).

Tính điểm lệch chuẩn hành vi (Behavioral Deviation Score: 0–100) cho từng sự kiện và chuỗi sự kiện
trong cửa sổ thời gian (5 phút) dựa trên độ hiếm (Rarity / Surprise Score) so với hồ sơ thói quen
của đúng cặp (Host, User) đó.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

from globalban.baseline.entity_profiler import (
    SYSTEM_SERVICE_ACCOUNTS,
    EntityProfile,
    EntityProfiler,
    extract_context_user_and_command,
)


def calculate_shannon_entropy(text: str) -> float:
    """Tính độ hỗn loạn thông tin Shannon Entropy H(X) = -sum(p_i * log2(p_i)) (bits/char) cho dòng lệnh."""
    cleaned = (text or "").strip()
    if not cleaned:
        return 0.0
    length = len(cleaned)
    counts = Counter(cleaned)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return round(entropy, 4)


RECON_COMMANDS = {
    "whoami", "systeminfo", "hostname", "net", "net1", "ipconfig",
    "arp", "netstat", "query", "tasklist", "route", "nltest",
}

OBFUSCATION_INDICATORS = [
    "-encodedcommand", "-enc ", "-e ", "frombase64string",
    "invoke-expression", "iex(", "iex ", "downloadstring", "iwr ", "-executionpolicy bypass", "-ep bypass",
]

HIGH_SIGNAL_SECURITY_EVENT_IDS = {1102, 4719, 4698, 4702, 4697, 7045, 4720, 4728, 4732, 1116, 1117, 10, 12, 13}
LOLBIN_HTTP_DOWNLOADERS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "certutil.exe", "bitsadmin.exe",
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "cscript.exe", "wscript.exe", "curl.exe",
}


@dataclass
class UEBAAnomalyResult:
    """Kết quả chấm điểm lệch chuẩn hành vi cho một chuỗi sự kiện của (Host, User)."""
    score: int  # 0 to 100
    is_anomaly: bool  # True nếu score >= threshold (mặc định 60)
    host: str
    username: str
    event_count: int
    deviation_factors: list[str] = field(default_factory=list)
    primary_technique: str | None = None
    window_start: datetime | None = None
    window_end: datetime | None = None
    trigger_commands: list[str] = field(default_factory=list)
    mitre_tactic: str = "defense-evasion"

    def summary(self) -> str:
        status = "ANOMALY DETECTED" if self.is_anomaly else "NORMAL"
        return f"[{status}] Score={self.score}/100 on ({self.host}, {self.username}) | Tech={self.primary_technique or 'None'} | Reasons={'; '.join(self.deviation_factors[:2])}"


class UEBAScorer:
    """Bộ chấm điểm hành vi lệch chuẩn theo ngữ cảnh (Contextual UEBA Scorer)."""

    def __init__(self, profiler: EntityProfiler, threshold: int = 60, window_seconds: int = 300) -> None:
        self.profiler = profiler
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)

    def score_event_chain(self, events: list[Any], host: str = "", username: str = "") -> UEBAAnomalyResult:
        """Chấm điểm lệch chuẩn cho một chuỗi sự kiện xảy ra trong một cửa sổ thời gian."""
        if not events:
            return UEBAAnomalyResult(0, False, host, username, 0)

        # Lấy thông tin host/user đại diện
        sample_ev = events[0]
        h = host or getattr(sample_ev, "host", "") or (sample_ev.get("host") if isinstance(sample_ev, dict) else "")
        u = username or getattr(sample_ev, "username", "") or (sample_ev.get("username") if isinstance(sample_ev, dict) else "")
        fields_sample = getattr(sample_ev, "fields", {}) or (sample_ev.get("fields", {}) if isinstance(sample_ev, dict) else {})
        if not u:
            ctx_u, _ = extract_context_user_and_command(fields_sample)
            u = (
                fields_sample.get("TargetUserName")
                or fields_sample.get("SubjectUserName")
                or fields_sample.get("User")
                or ctx_u
                or "unknown"
            )
        if "\\" in u:
            u = u.split("\\")[-1]

        profile = self.profiler.get_profile(h, u)

        score = 0
        deviation_factors: list[str] = []
        trigger_cmds: list[str] = []
        primary_technique: str | None = None
        tactic = "unknown"

        # Trích xuất timestamps
        timestamps: list[datetime] = []
        for ev in events:
            t = getattr(ev, "timestamp", None) or (ev.get("timestamp") if isinstance(ev, dict) else None)
            if isinstance(t, str):
                try:
                    t = datetime.fromisoformat(t.replace("Z", "+00:00"))
                except ValueError:
                    t = datetime.now()
            if isinstance(t, datetime):
                timestamps.append(t)
        timestamps.sort()
        w_start = timestamps[0] if timestamps else datetime.now()
        w_end = timestamps[-1] if timestamps else datetime.now()

        # -------------------------------------------------------------
        # Yếu tố 1: Khung giờ hoạt động bất thường (Time Anomaly: +20 đến +30đ)
        # -------------------------------------------------------------
        off_hours_events = 0
        for t in timestamps:
            if profile and profile.is_off_hours(t.hour):
                off_hours_events += 1
            elif not profile and (t.hour < 6 or t.hour > 20):
                off_hours_events += 1

        if off_hours_events > 0:
            time_penalty = 25
            score += time_penalty
            sample_hour = timestamps[0].strftime("%H:%M")
            if profile:
                normal_start, normal_end = profile.working_hours_range
                deviation_factors.append(
                    f"Hoạt động trái khung giờ lịch sử ({sample_hour} ngoài giờ chuẩn {normal_start:02d}:00–{normal_end:02d}:00 của user {u})"
                )
            else:
                deviation_factors.append(f"Hoạt động vào ban đêm / ngoài giờ ({sample_hour})")

        # -------------------------------------------------------------
        # Yếu tố 2: Tiến trình lạ và Chuỗi Parent -> Child (+15 đến +25đ)
        # -------------------------------------------------------------
        rare_procs: set[str] = set()
        rare_chains: set[str] = set()
        unique_admin_cmds: set[str] = set()
        failed_logon_count = 0
        max_unfamiliar_entropy = 0.0
        u_is_non_system = u.lower().strip() not in SYSTEM_SERVICE_ACCOUNTS

        for ev in events:
            eid = int(getattr(ev, "event_id", 0) or (ev.get("event_id", 0) if isinstance(ev, dict) else 0) or 0)
            f = getattr(ev, "fields", {}) or (ev.get("fields", {}) if isinstance(ev, dict) else {})
            ctx_user, ctx_cmd = extract_context_user_and_command(f)
            ev_user_raw = (
                getattr(ev, "username", "")
                or (ev.get("username") if isinstance(ev, dict) else "")
                or f.get("TargetUserName")
                or f.get("SubjectUserName")
                or f.get("User")
                or ctx_user
                or ""
            ).lower().strip()
            if "\\" in ev_user_raw:
                ev_user_raw = ev_user_raw.split("\\")[-1]

            parent = f.get("ParentImage") or f.get("ParentProcessName") or ""
            child = f.get("NewProcessName") or f.get("Image") or f.get("ProcessName") or ""
            cmd = (
                getattr(ev, "command_line", None)
                or f.get("CommandLine")
                or f.get("ScriptBlockText")
                or ctx_cmd
                or ""
            )
            cmd_lower = cmd.lower()

            # Bỏ qua lệnh thu thập telemetry Get-WinEvent của chính forwarder/monitor
            if "get-winevent" in cmd_lower and ("filterhashtable" in cmd_lower or "toxml" in cmd_lower):
                if not any(ind in cmd_lower for ind in OBFUSCATION_INDICATORS):
                    continue

            if eid == 4625:
                failed_logon_count += 1
                continue

            if eid in {1102, 4719}:
                score += 25
                primary_technique = "T1070.001" if eid == 1102 else "T1562.002"
                tactic = "defense-evasion"
                deviation_factors.append(f"Sự kiện đơn lẻ can thiệp nhật ký kiểm toán (EventID {eid})")

            if eid in {7045, 4697, 4698}:
                score += 35
                primary_technique = "T1053.005" if eid == 4698 else "T1543.003"
                tactic = "persistence"
                deviation_factors.append(f"Sự kiện tạo tác vụ/dịch vụ bám trụ hệ thống (EventID {eid})")

            has_explicit_attack_tok = any(
                tok in cmd_lower
                for tok in (
                    *OBFUSCATION_INDICATORS,
                    "schtasks",
                    "sc create",
                    "sc.exe create",
                    "currentversion\\run",
                    "-urlcache",
                    "certutil",
                    "bitsadmin",
                    "comsvcs.dll",
                    "minidump",
                    "lsass",
                    "wevtutil cl",
                    "clear-eventlog",
                )
            )

            # Không quy chụp tiến trình nền của OS (SYSTEM/NETWORK SERVICE như svchost -> wmiprvse) cho user thường
            if (
                u_is_non_system
                and ev_user_raw in {"system", "local service", "network service"}
                and eid not in HIGH_SIGNAL_SECURITY_EVENT_IDS
                and not has_explicit_attack_tok
            ):
                continue

            child_name = Path(child).name.lower() if child else ""
            if not child_name and cmd_lower:
                first_tok = cmd.strip().strip("\"'").split()[0] if cmd.strip() else ""
                if first_tok.lower().endswith(".exe"):
                    child_name = Path(first_tok).name.lower()

            if child_name and child_name != "conhost.exe":
                if profile and profile.is_rare_executable(child_name):
                    rare_procs.add(child_name)
                elif not profile and child_name.replace(".exe", "") in RECON_COMMANDS:
                    rare_procs.add(child_name)

            if (
                parent
                and child
                and child_name != "conhost.exe"
                and profile
                and profile.is_rare_chain(parent, child)
            ):
                rare_chains.add(f"{Path(parent).name.lower()} -> {child_name}")

            # ---------------------------------------------------------
            # Yếu tố 3: Dòng lệnh đặc trưng kỹ thuật tấn công (+15 đến +35đ)
            # ---------------------------------------------------------
            if cmd:
                trigger_cmds.append(cmd)

                # Obfuscation / Encoded PowerShell (T1059.001)
                if any(ind in cmd_lower for ind in OBFUSCATION_INDICATORS):
                    score += 35
                    primary_technique = "T1059.001"
                    tactic = "execution"
                    deviation_factors.append("Phát hiện lệnh PowerShell làm rối/mã hóa Base64 (-EncodedCommand / IEX)")

                # Scheduled Task Persistence (T1053.005)
                elif "schtasks" in cmd_lower and ("/create" in cmd_lower or "/run" in cmd_lower):
                    score += 30
                    primary_technique = "T1053.005"
                    tactic = "persistence"
                    deviation_factors.append("Tạo tác vụ chạy ngầm Scheduled Task (schtasks /create)")

                # Service Creation Persistence (T1543.003)
                elif "sc create" in cmd_lower or "sc.exe create" in cmd_lower or "new-service" in cmd_lower:
                    score += 35
                    primary_technique = "T1543.003"
                    tactic = "persistence"
                    deviation_factors.append("Tạo dịch vụ hệ thống mới (sc create / New-Service)")

                # Archive Exfiltration Staging (T1560.001 / T1074.001)
                elif any(st_tok in cmd_lower for st_tok in ("compress-archive", ".zip", "robocopy", "tar.exe", "tar -c", "xcopy")):
                    score += 25
                    primary_technique = "T1560.001"
                    tactic = "collection"
                    deviation_factors.append("Gom và nén dữ liệu vào thư mục tạm (Data Staging / Collection)")

                # Registry Run Key Persistence (T1547.001)
                elif "currentversion\\run" in cmd_lower or ("reg.exe" in cmd_lower and " add " in cmd_lower):
                    score += 30
                    primary_technique = "T1547.001"
                    tactic = "persistence"
                    deviation_factors.append("Cài đặt khóa khởi động cùng Windows (Registry Run Key Persistence)")

                # LSASS / Credential Dumping (T1003.001) - sự kiện chữ ký đơn lẻ để High/Critical Sigma + ReAct #4 phân xử
                elif any(cd_tok in cmd_lower for cd_tok in ("comsvcs.dll", "minidump", "lsass", "mimikatz", "sekurlsa")):
                    score += 20
                    primary_technique = "T1003.001"
                    tactic = "credential-access"
                    deviation_factors.append("Dấu hiệu truy cập bộ nhớ tiến trình nhạy cảm (cần đối chiếu chữ ký Critical)")

                # Reconnaissance: System Discovery (T1082)
                elif any(re_cmd in cmd_lower for re_cmd in ["systeminfo", "hostname", " ver"]):
                    unique_admin_cmds.add(" ".join(cmd_lower.replace('"', "").replace("'", "").split())[:220])
                    if not primary_technique:
                        primary_technique = "T1082"
                        tactic = "discovery"

                # Reconnaissance: User Discovery (T1033 & T1087.001)
                elif "whoami" in cmd_lower or "net user" in cmd_lower or "net.exe user" in cmd_lower or "localgroup" in cmd_lower or "query user" in cmd_lower:
                    unique_admin_cmds.add(" ".join(cmd_lower.replace('"', "").replace("'", "").split())[:220])
                    if not primary_technique:
                        primary_technique = "T1033" if "whoami" in cmd_lower else "T1087.001"
                        tactic = "discovery"

                # Reconnaissance: Network / Process Discovery (T1016, T1049, T1057)
                elif any(nd_tok in cmd_lower for nd_tok in ("ipconfig", "arp -a", "arp.exe -a", "netstat", "tasklist", "get-process")):
                    unique_admin_cmds.add(" ".join(cmd_lower.replace('"', "").replace("'", "").split())[:220])
                    if not primary_technique:
                        primary_technique = "T1057" if ("tasklist" in cmd_lower or "get-process" in cmd_lower) else "T1016"
                        tactic = "discovery"

                # LOLBin External Download / Payload Ingress (T1105) - tránh bắt nhầm git.exe https://...
                elif any(
                    lol_tok in cmd_lower
                    for lol_tok in ("-urlcache", "bitsadmin", "certutil", "downloadstring", "downloadfile", "invoke-webrequest", "iwr ", "wget ")
                ) or (
                    ("http://" in cmd_lower or "https://" in cmd_lower)
                    and child_name in LOLBIN_HTTP_DOWNLOADERS
                ):
                    score += 30
                    if not primary_technique:
                        primary_technique = "T1105"
                        tactic = "command-and-control"
                    deviation_factors.append("Tải tệp từ bên ngoài qua công cụ hệ thống LOLBin (certutil / urlcache)")

                # Shannon Entropy: chỉ tính trên lệnh chưa nằm trong mẫu quen thuộc của Baseline (tối đa 1 lần / cửa sổ)
                is_familiar_benign_cmd = (
                    profile is not None
                    and not has_explicit_attack_tok
                    and profile.is_familiar_command(cmd, child_name)
                )
                if len(cmd) >= 36 and child_name != "conhost.exe" and not is_familiar_benign_cmd:
                    cmd_entropy = calculate_shannon_entropy(cmd)
                    if cmd_entropy > max_unfamiliar_entropy:
                        max_unfamiliar_entropy = cmd_entropy

        if max_unfamiliar_entropy >= 4.35:
            entropy_bonus = 20 if max_unfamiliar_entropy >= 4.7 else 15
            score += entropy_bonus
            deviation_factors.append(
                f"Độ ngẫu nhiên dòng lệnh cao bất thường (Shannon Entropy H={max_unfamiliar_entropy:.2f} bits/char ≥ 4.35)"
            )

        if failed_logon_count >= 5:
            score += 75
            primary_technique = "T1110.001"
            tactic = "credential-access"
            deviation_factors.append(f"Đăng nhập thất bại dồn dập ({failed_logon_count} sự kiện EventID 4625)")

        # Cộng điểm nếu tiến trình lạ đối với user văn phòng
        if rare_procs:
            if profile and profile.role == "vanphong":
                score += 25
                deviation_factors.append(f"Tiến trình mới chưa từng có trong lịch sử user văn phòng: {', '.join(list(rare_procs)[:3])}")
            elif profile and (profile.role == "dev" or profile.is_technical_baseline):
                # Đối với thực thể kỹ thuật đã có lịch sử công cụ quản trị/lập trình thì chỉ phạt nhẹ
                score += 10
                deviation_factors.append(f"Tiến trình mới với hồ sơ kỹ thuật: {', '.join(list(rare_procs)[:3])}")
            else:
                score += 15
                deviation_factors.append(f"Tiến trình lạ: {', '.join(list(rare_procs)[:3])}")

        admin_cmd_count = len(unique_admin_cmds)

        # Cộng điểm nếu có chuỗi Parent -> Child lạ (nhưng bỏ qua nếu lệnh nằm trong mẫu quen thuộc của hồ sơ kỹ thuật)
        if rare_chains and not (profile and profile.is_technical_baseline and score == 0 and admin_cmd_count <= 2):
            score += 15
            deviation_factors.append(f"Chuỗi tiến trình bất thường: {', '.join(list(rare_chains)[:2])}")

        # -------------------------------------------------------------
        # Yếu tố 4: Dồn dập lệnh trinh sát (Burst Recon: +15 đến +25đ)
        # (Khử nhiễu khi hồ sơ kỹ thuật chạy <= 2 lệnh kiểm tra định kỳ quen thuộc trong giờ làm)
        # -------------------------------------------------------------
        is_routine_tech_check = (
            profile is not None
            and profile.is_technical_baseline
            and off_hours_events == 0
            and not rare_procs
            and admin_cmd_count <= 2
            and score == 0
        )
        if admin_cmd_count >= 2 and not is_routine_tech_check:
            burst_penalty = min(25, admin_cmd_count * 10)
            score += burst_penalty
            deviation_factors.append(f"Thực thi dồn dập {admin_cmd_count} lệnh trinh sát hệ thống trong thời gian ngắn")

        # Giới hạn điểm từ 0 đến 100
        score = min(100, max(0, score))
        is_anomaly = score >= self.threshold

        return UEBAAnomalyResult(
            score=score,
            is_anomaly=is_anomaly,
            host=h,
            username=u,
            event_count=len(events),
            deviation_factors=deviation_factors,
            primary_technique=primary_technique,
            window_start=w_start,
            window_end=w_end,
            trigger_commands=trigger_cmds[:5],
            mitre_tactic=tactic,
        )
