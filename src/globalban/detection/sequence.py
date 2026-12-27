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
            )
            if value
        ).lower()
        if current.event_id in {1102, 4719}:
            score += 80
            reasons.append(f"high-impact audit event {current.event_id}")
        if current.event_id in {1116, 1117, 7045, 4698, 4702}:
            score += 65
            reasons.append(f"persistence or malware event {current.event_id}")
        if {4624, 4688}.issubset(event_ids):
            score += 35
            reasons.append("login followed by process creation")
        if {4688, 4698}.issubset(event_ids) or {4688, 7045}.issubset(event_ids):
            score += 35
            reasons.append("process creation followed by persistence change")
        if {4672, 4688}.issubset(event_ids):
            score += 25
            reasons.append("special privilege followed by process creation")
        if current.event_id in {4104, 1, 4688} and current.command_line:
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
            dest_port = (current.fields.get("DestinationPort") or current.fields.get("DestPort") or "").strip()
            image_val = (current.executable or current.fields.get("Application") or "").lower()
            suspicious_ports = {"4444", "5555", "1337", "8443", "5985", "5986"}
            lolbin_net = ("powershell", "cmd.exe", "certutil", "rundll32", "mshta", "regsvr32", "bitsadmin")
            if dest_port in suspicious_ports:
                score += 60
                reasons.append(f"suspicious outbound/C2 port connection ({dest_port})")
            elif any(tok in image_val for tok in lolbin_net):
                score += 45
                reasons.append("script or LOLBin network connection")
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
        if current.command_line and len(current.command_line.strip()) >= 36:
            entropy = calculate_shannon_entropy(current.command_line)
            if entropy >= 4.45:
                score += 20
                reasons.append(f"high command-line Shannon entropy ({entropy:.2f} bits/char)")
        return score, reasons