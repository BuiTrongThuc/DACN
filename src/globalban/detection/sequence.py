"""Explainable correlation of Windows events into behavior candidates."""

import math
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv6Address

from globalban.detection.baseline import BehaviorBaseline
from globalban.models.events import WindowsEvent

IPAddress = IPv4Address | IPv6Address


def calculate_shannon_entropy(text: str) -> float:
    """Compute Shannon Entropy H(X) = -sum(p_i * log2(p_i)) in bits per character."""
    cleaned = (text or "").strip()
    if not cleaned:
        return 0.0
    length = len(cleaned)
    counts = Counter(cleaned)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


# EventID mang dòng lệnh: Sysmon 1, Security 4688, PowerShell 4104 (ScriptBlock),
# 4103 (Module/Pipeline), 4100 (Error) và 800 (Windows PowerShell pipeline).
_COMMAND_EVENT_IDS = frozenset({1, 4688, 4104, 4103, 4100, 800})

_ATTACK_INDICATORS = (
    "-enc", "encodedcommand", "downloadstring", "invoke-expression", "iex(", "iex (",
    "invoke-webrequest", "certutil", "bitsadmin", "rundll32", "regsvr32", "mshta",
)

# Công cụ trinh sát (so khớp sau khi bỏ ".exe" để "net.exe user" == "net user").
_DISCOVERY_TOOLS = (
    "whoami", "net user", "net localgroup", "net group", "net share", "net view",
    "systeminfo", "ipconfig /all", "route print", "netstat", "arp -a", "tasklist",
    "nltest", "query user", "quser", "get-process", "get-netipconfiguration",
)


def _is_telemetry_collector(event: WindowsEvent) -> bool:
    """True for GlobalBan's own Get-WinEvent polling (red_forwarder / live_monitor).

    Every poll spawns ``powershell.exe -Command Get-WinEvent -FilterHashtable ...``
    which PowerShell itself logs (4100/4103/4104). Those must never score as attacks,
    unless the same command also carries a real attack indicator.
    """
    if event.event_id not in _COMMAND_EVENT_IDS:
        return False
    text = (event.command_line or "").lower()
    if "get-winevent" not in text or not ("filterhashtable" in text or "toxml" in text):
        return False
    return not any(token in text for token in _ATTACK_INDICATORS)


def _discovery_tools_in(text: str) -> set[str]:
    normalized = text.lower().replace(".exe", "")
    return {tool for tool in _DISCOVERY_TOOLS if tool in normalized}


def _score_attack_techniques(
    events: "deque[WindowsEvent]", current: WindowsEvent, behavior_text: str
) -> tuple[int, list[str]]:
    """Extra ATT&CK-oriented scoring for command-bearing events (Red Team campaign coverage)."""
    if current.event_id not in _COMMAND_EVENT_IDS or not behavior_text:
        return 0, []
    score = 0
    reasons: list[str] = []
    normalized = behavior_text.replace(".exe", "")

    # T1082/T1033/T1016/T1049/T1057/T1087: trinh sát dồn dập (nhiều công cụ trong 1 lệnh
    # hoặc trong cửa sổ tương quan của cùng host/user).
    current_tools = _discovery_tools_in(behavior_text)
    if current_tools:
        window_tools: set[str] = set()
        for past in events:
            if past.event_id in _COMMAND_EVENT_IDS and past.command_line:
                window_tools |= _discovery_tools_in(past.command_line)
        window_tools |= current_tools
        if len(current_tools) >= 3 or len(window_tools) >= 4:
            score += 60
            reasons.append(
                "burst system/account discovery (" + ", ".join(sorted(window_tools)) + ")"
            )
        elif len(current_tools) == 2:
            score += 30
            reasons.append("multiple discovery tools in one command")

    # T1059.001: né Execution Policy / cửa sổ ẩn.
    if any(t in behavior_text for t in ("-executionpolicy bypass", "-ep bypass", "-exec bypass")):
        score += 20
        reasons.append("PowerShell execution policy bypass")
    if any(t in behavior_text for t in ("-windowstyle hidden", "-w hidden")):
        score += 30
        reasons.append("hidden PowerShell window")

    # T1547.001 / T1543.003: Registry Run key, tạo dịch vụ.
    if "currentversion\\run" in behavior_text:
        score += 60
        reasons.append("registry Run key persistence command")
    if any(t in normalized for t in ("sc create", "new-service")):
        score += 60
        reasons.append("service creation command (persistence)")

    # T1136 / T1098: tạo tài khoản hoặc thêm vào nhóm quản trị.
    if "/add" in normalized and any(t in normalized for t in ("net user", "net localgroup")):
        score += 60
        reasons.append("account creation or privileged group change")

    # T1562.001 / T1490: vô hiệu hóa Defender, xóa shadow copy.
    if any(
        t in behavior_text
        for t in (
            "disablerealtimemonitoring", "add-mppreference", "set-mppreference",
            "vssadmin delete shadows", "shadowcopy delete", "bcdedit /set",
        )
    ):
        score += 70
        reasons.append("defense evasion / recovery inhibition command")

    # T1003: công cụ đánh cắp thông tin xác thực.
    if any(t in behavior_text for t in ("mimikatz", "sekurlsa", "procdump", "comsvcs.dll")):
        score += 80
        reasons.append("credential dumping tool indicator")

    # T1560.001: nén dữ liệu vào thư mục staging.
    if any(t in normalized for t in ("compress-archive", "tar -c", "7z a", "rar a")):
        score += 35
        reasons.append("data archived for staging/exfiltration")

    # T1070.004: xóa dấu vết bằng del/Remove-Item cưỡng bức hoặc Sysmon EID 23.
    if "del /f /q" in behavior_text or ("remove-item" in behavior_text and "-force" in behavior_text):
        score += 25
        reasons.append("forced file deletion (indicator removal)")

    # T1059.003: nối chuỗi lệnh bất thường qua cmd.exe /c.
    if ("cmd /c" in normalized or "cmd.exe /c" in normalized) and " & " in normalized:
        score += 35
        reasons.append("chained cmd.exe command execution (T1059.003)")

    # T1021.002: dò quét chia sẻ SMB từ xa (net view \\, \ipc$, \admin$).
    if "net view \\\\" in normalized or any(sh in behavior_text for sh in ("\\ipc$", "\\admin$", "\\c$")):
        score += 60
        reasons.append("SMB share reconnaissance indicator (T1021.002)")

    # T1046: quét cổng mạng (Test-NetConnection / TcpClient).
    if any(ps in behavior_text for ps in ("test-netconnection", "net.sockets.tcpclient")):
        score += 45
        reasons.append("network port scanning indicator (T1046)")

    return score, reasons


@dataclass(frozen=True, slots=True)
class RiskCandidate:
    timestamp: datetime
    host: str
    username: str
    source_ip: IPAddress | None
    score: int
    reasons: tuple[str, ...]
    event_ids: tuple[int, ...]


class SequenceCorrelator:
    def __init__(
        self,
        *,
        window_seconds: int,
        baseline: BehaviorBaseline | None = None,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than zero")
        self._window = timedelta(seconds=window_seconds)
        self._baseline = baseline
        self._events: dict[tuple[str, str], deque[WindowsEvent]] = {}
        self._fingerprints: set[tuple[str, int, str, datetime]] = set()
        self._latest_timestamp: datetime | None = None
        self._recent_alerts: dict[tuple[str, str, str], datetime] = {}

    def add(self, event: WindowsEvent) -> RiskCandidate | None:
        fingerprint = (event.provider, event.event_id, event.process_id or "", event.timestamp)
        if fingerprint in self._fingerprints:
            return None
        self._fingerprints.add(fingerprint)
        if self._latest_timestamp is None or event.timestamp > self._latest_timestamp:
            self._latest_timestamp = event.timestamp
        global_cutoff = self._latest_timestamp - self._window
        self._fingerprints = {
            item for item in self._fingerprints if item[3] >= global_cutoff
        }
        for bucket_key, bucket in list(self._events.items()):
            while bucket and bucket[0].timestamp < global_cutoff:
                bucket.popleft()
            if not bucket:
                del self._events[bucket_key]
        if _is_telemetry_collector(event):
            # Lệnh Get-WinEvent do chính red_forwarder/live_monitor sinh ra → không phải tấn công.
            return None
        key = (event.host or "<unknown-host>", event.username or "<unknown>")
        events = self._events.setdefault(key, deque())
        cutoff = global_cutoff
        while events and events[0].timestamp < cutoff:
            events.popleft()
        events.append(event)

        score, reasons = self._score(events, event)
        if self._baseline:
            baseline_score, baseline_reason = self._baseline.observe(event)
            score += baseline_score
            if baseline_reason:
                reasons.append(baseline_reason)
        if score < 60:
            return None

        # Chống lặp cảnh báo: cùng host/user/dòng lệnh trong cửa sổ thời gian chỉ báo 1 lần
        # (PowerShell 4103 sinh nhiều record cho một lệnh duy nhất).
        command_key = (event.command_line or "").strip().lower()[:300]
        if command_key:
            alert_key = (key[0], key[1], command_key)
            self._recent_alerts = {
                k: ts for k, ts in self._recent_alerts.items() if ts >= global_cutoff
            }
            if alert_key in self._recent_alerts:
                return None
            self._recent_alerts[alert_key] = event.timestamp

        # Truy nguyên địa chỉ IP nguồn từ sự kiện hiện tại hoặc chuỗi sự kiện trước đó (ví dụ Logon 4624/4625)
        source_ip = event.source_ip
        if source_ip is None:
            for past_event in reversed(events):
                if past_event.source_ip is not None:
                    source_ip = past_event.source_ip
                    break

        host_name = event.host or event.provider
        if not host_name or host_name == "unknown":
            for past_event in reversed(events):
                if past_event.host:
                    host_name = past_event.host
                    break

        return RiskCandidate(
            timestamp=event.timestamp,
            host=host_name or "unknown-host",
            username=event.username or "",
            source_ip=source_ip,
            score=min(score, 100),
            reasons=tuple(dict.fromkeys(reasons)),
            event_ids=tuple(sorted({item.event_id for item in events})),
        )

    @staticmethod
    def _score(events: deque[WindowsEvent], current: WindowsEvent) -> tuple[int, list[str]]:
        event_ids = {event.event_id for event in events}
        score = 0
        reasons: list[str] = []
        behavior_text = " ".join(
            value
            for value in (
                current.command_line,
                current.executable,
                current.fields.get("TaskName"),
                current.fields.get("ServiceName"),
                current.fields.get("TargetFilename"),
                current.fields.get("TargetObject"),
                current.fields.get("Path"),
                current.fields.get("Threat Name"),
                current.fields.get("DestinationIp"),
                current.fields.get("DestAddress"),
                current.fields.get("DestinationPort"),
                current.fields.get("DestPort"),
                current.fields.get("Application"),
                current.fields.get("ShareName"),
                current.fields.get("RelativeTargetName"),
            )
            if value
        ).lower()
        if current.provider == "GlobalBan-FileWatcher":
            try:
                static_score = int(current.fields.get("StaticScore") or 0)
            except ValueError:
                static_score = 0
            if static_score > 0:
                score = max(score, static_score)
                static_reasons = (current.fields.get("StaticReasons") or "").strip()
                if static_reasons:
                    for part in static_reasons.split("; "):
                        if part.strip():
                            reasons.append(part.strip())
                else:
                    reasons.append(
                        f"static malware delivery detected: {current.fields.get('Threat Name') or current.fields.get('TargetFilename') or 'file'}"
                    )
                # Preserve calibrated FileDeliveryWatcher score without double-counting EventID 11 / staging path bonuses.
                return min(score, 100), reasons
        if current.event_id in {1102, 4719}:
            score += 80
            reasons.append(f"high-impact audit event {current.event_id}")
        if current.event_id in {1116, 1117, 7045, 4697, 4698, 4702}:
            score += 65
            reasons.append(f"persistence or malware event {current.event_id}")
        if current.event_id in {5140, 5145}:
            share_name = (current.fields.get("ShareName") or "").lower()
            if any(s in share_name for s in ("\\ipc$", "\\admin$", "\\c$")):
                score += 60
                reasons.append(f"remote SMB administrative share access ({share_name})")
        if {4624, 4688}.issubset(event_ids):
            score += 35
            reasons.append("login followed by process creation")
        if {4688, 4698}.issubset(event_ids) or {4688, 7045}.issubset(event_ids):
            score += 35
            reasons.append("process creation followed by persistence change")
        if {4672, 4688}.issubset(event_ids):
            score += 25
            reasons.append("special privilege followed by process creation")
        if current.event_id in _COMMAND_EVENT_IDS and current.command_line:
            suspicious_tokens = {
                "-enc", "encodedcommand", "downloadstring", "invoke-expression",
                "rundll32", "regsvr32", "mshta", "certutil", "bitsadmin",
            }
            if any(token in current.command_line.lower() for token in suspicious_tokens):
                score += 50
                reasons.append("suspicious script or process command indicator")
        if current.event_id == 11:
            target_file = (current.fields.get("TargetFilename") or "").lower()
            staging_dirs = ("\\downloads\\", "\\users\\public\\", "\\temp\\", "\\appdata\\", "\\startup\\")
            risky_exts = (".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".hta", ".scr", ".msi", ".lnk")
            if any(d in target_file for d in staging_dirs) and target_file.endswith(risky_exts):
                score += 40
                reasons.append("executable or script file dropped in sensitive staging directory")
        if current.event_id in {12, 13}:
            target_obj = (current.fields.get("TargetObject") or "").lower()
            if any(k in target_obj for k in ("currentversion\\run", "runonce", "image file execution options", "winlogon")):
                score += 60
                reasons.append("registry persistence key modification")
        if current.event_id in {3, 5156}:
            dest_ip = (current.fields.get("DestinationIp") or current.fields.get("DestAddress") or "").strip()
            dest_port = (current.fields.get("DestinationPort") or current.fields.get("DestPort") or "").strip()
            image_val = (current.executable or current.fields.get("Application") or "").lower()
            suspicious_ports = {"4444", "5555", "1337", "8443", "5985", "5986"}
            lolbin_net = ("powershell", "cmd.exe", "certutil", "rundll32", "mshta", "regsvr32", "bitsadmin")
            if dest_ip not in {"127.0.0.1", "::1"}:
                if dest_port in suspicious_ports:
                    score += 60
                    reasons.append(f"suspicious outbound/C2 port connection ({dest_port})")
                elif any(tok in image_val for tok in lolbin_net):
                    score += 45
                    reasons.append("script or LOLBin network connection")
                scanned_ports = {
                    (ev_item.fields.get("DestinationPort") or ev_item.fields.get("DestPort") or "").strip()
                    for ev_item in events
                    if ev_item.event_id in {3, 5156}
                    and (ev_item.fields.get("DestinationIp") or ev_item.fields.get("DestAddress") or "").strip()
                    not in {"127.0.0.1", "::1"}
                }
                scanned_ports.discard("")
                if len(scanned_ports) >= 4:
                    score += 60
                    reasons.append(f"network port scan across {len(scanned_ports)} destination ports (T1046)")
        if any(token in behavior_text for token in ("-enc", "encodedcommand", "invoke-expression")):
            score += 50
            reasons.append("encoded or obfuscated execution behavior")
        if any(token in behavior_text for token in ("downloadstring", "invoke-webrequest", "curl", "bitsadmin")):
            score += 35
            reasons.append("download behavior in command or executable metadata")
        if any(token in behavior_text for token in ("\\temp\\", "\\appdata\\", "\\public\\", "\\downloads\\")):
            score += 25
            reasons.append("execution from a user-writable or staging path")
        if any(token in behavior_text for token in ("schtasks", "scheduled task", "service")):
            score += 60
            reasons.append("persistence behavior in event metadata")
        if any(token in behavior_text for token in ("lsass", "sam", "ntds.dit", "credential", "password")):
            score += 60
            reasons.append("credential-access behavior in event metadata")
        if any(token in behavior_text for token in ("wevtutil", "clear-eventlog", "auditpol")):
            score += 80
            reasons.append("audit or log manipulation behavior")
        extra_score, extra_reasons = _score_attack_techniques(events, current, behavior_text)
        score += extra_score
        reasons.extend(extra_reasons)
        if current.command_line and len(current.command_line.strip()) >= 36:
            entropy = calculate_shannon_entropy(current.command_line)
            if entropy >= 4.45:
                score += 20
                reasons.append(f"high command-line Shannon entropy ({entropy:.2f} bits/char)")
        return score, reasons