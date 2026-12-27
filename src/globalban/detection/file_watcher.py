"""Static File Delivery Watcher with SHA-256 Threat Intel, YARA-style rules, and MOTW analysis.

Closes the Delivery-stage visibility gap when a malicious file is copied, downloaded,
or transferred from a VMware Red Team machine into Downloads/Desktop/Temp/Public/Startup
without being executed yet (and even when Sysmon is not installed).
Zero external dependencies (Python standard library only).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import socket
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from globalban.models.events import WindowsEvent

logger = logging.getLogger(__name__)

# Standard EICAR anti-malware test file hashes (exact, LF, CRLF variants)
BUILTIN_SHA256_IOCS: dict[str, str] = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File (Standard)",
    "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267": "EICAR-Test-File (CRLF)",
}

_EICAR_BYTES = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

_IGNORED_TEMP_EXTS = {
    ".crdownload", ".part", ".partial", ".tmp", ".download", ".lock", ".lck",
    ".log", ".jsonl", ".evtx", ".sqlite", ".sqlite-journal", ".db-wal", ".db-shm",
}

_RISKY_EXEC_EXTS = {
    ".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".msp", ".cpl",
}

_RISKY_SCRIPT_EXTS = {
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".lnk", ".reg", ".sct",
}

_DECOY_FIRST_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".jpg", ".jpeg", ".png", ".gif", ".mp4", ".mp3", ".zip", ".rar",
}


@dataclass(frozen=True, slots=True)
class StaticYaraRule:
    rule_id: str
    title: str
    mitre_technique: str
    score: int
    pattern: re.Pattern[bytes]


STATIC_YARA_RULES: tuple[StaticYaraRule, ...] = (
    StaticYaraRule(
        rule_id="YARA_EICAR_TEST_SIGNATURE",
        title="EICAR Standard Anti-Malware Test Signature",
        mitre_technique="T1204.002",
        score=100,
        pattern=re.compile(re.escape(_EICAR_BYTES)),
    ),
    StaticYaraRule(
        rule_id="YARA_POWERSHELL_OBFUSCATED_STAGER",
        title="Obfuscated PowerShell / Download Cradle Payload",
        mitre_technique="T1059.001",
        score=85,
        pattern=re.compile(
            rb"(?i)(?:-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|"
            rb"frombase64string\s*\(|"
            rb"invoke-expression|"
            rb"\biex\s*\(|"
            rb"net\.webclient.{0,120}(?:downloadstring|downloadfile)|"
            rb"invoke-webrequest.{0,160}(?:start-process|iex|invoke-expression))"
        ),
    ),
    StaticYaraRule(
        rule_id="YARA_CREDENTIAL_DUMPER_STRINGS",
        title="Credential Dumping / LSASS Access Tool Indicators",
        mitre_technique="T1003.001",
        score=95,
        pattern=re.compile(
            rb"(?i)(?:sekurlsa::logonpasswords|lsadump::sam|\bmimikatz\b|"
            rb"comsvcs\.dll.{0,40}minidump|procdump.{0,40}lsass)"
        ),
    ),
    StaticYaraRule(
        rule_id="YARA_RANSOMWARE_RECOVERY_INHIBIT",
        title="Shadow Copy Deletion / Defender Tampering Payload",
        mitre_technique="T1490",
        score=90,
        pattern=re.compile(
            rb"(?i)(?:vssadmin(?:\.exe)?\s+delete\s+shadows|"
            rb"wbadmin\s+delete\s+catalog|"
            rb"bcdedit\s+/set.{0,60}recoveryenabled\s+no|"
            rb"set-mppreference.{0,80}disablerealtimemonitoring)"
        ),
    ),
    StaticYaraRule(
        rule_id="YARA_PERSISTENCE_DROPPER",
        title="Persistence Dropper (Run Key / Scheduled Task / Service)",
        mitre_technique="T1547.001",
        score=80,
        pattern=re.compile(
            rb"(?i)(?:currentversion\\run.{0,120}(?:reg(?:\.exe)?\s+add|set-itemproperty)|"
            rb"reg(?:\.exe)?\s+add.{0,120}currentversion\\run|"
            rb"schtasks(?:\.exe)?\s+/create\b|"
            rb"\bsc(?:\.exe)?\s+create\s+.{0,80}binpath=)"
        ),
    ),
    StaticYaraRule(
        rule_id="YARA_LOLBIN_DOWNLOAD_STAGER",
        title="LOLBin Ingress Tool Transfer Script (certutil / bitsadmin / mshta)",
        mitre_technique="T1105",
        score=80,
        pattern=re.compile(
            rb"(?i)(?:certutil(?:\.exe)?\s+.{0,80}-urlcache|"
            rb"bitsadmin(?:\.exe)?\s+/transfer|"
            rb"mshta(?:\.exe)?\s+https?://|"
            rb"regsvr32(?:\.exe)?\s+.{0,40}/i:https?://)"
        ),
    ),
    StaticYaraRule(
        rule_id="YARA_REVERSE_SHELL_PAYLOAD",
        title="Reverse Shell / C2 Socket Payload",
        mitre_technique="T1071.001",
        score=90,
        pattern=re.compile(
            rb"(?i)(?:system\.net\.sockets\.tcpclient.{0,160}getstream|"
            rb"nc(?:\.exe)?\s+-[a-z]*e\s+(?:cmd|powershell|/bin/sh)|"
            rb"/dev/tcp/[0-9]{1,3}(?:\.[0-9]{1,3}){3}/[0-9]{1,5})"
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class FileScanFinding:
    path: str
    sha256: str
    size_bytes: int
    score: int
    threat_name: str
    matched_rules: tuple[str, ...]
    mitre_techniques: tuple[str, ...]
    reasons: tuple[str, ...]
    zone_id: str = ""
    host_url: str = ""
    source_ip: str = ""
    timestamp: datetime = datetime.now(timezone.utc)

    def to_windows_event(self, *, host: str = "", username: str = "") -> WindowsEvent:
        """Convert static file finding into a Sysmon EventID 11-compatible WindowsEvent."""
        resolved_host = host or socket.gethostname() or "WINDOWS-HOST"
        resolved_user = username or os.getenv("USERNAME", "unknown")
        fields: dict[str, str] = {
            "TargetFilename": self.path,
            "Hashes": f"SHA256={self.sha256}",
            "Threat Name": self.threat_name,
            "MatchedRules": ", ".join(self.matched_rules),
            "MitreTechniques": ", ".join(self.mitre_techniques),
            "StaticScore": str(self.score),
            "StaticReasons": "; ".join(self.reasons),
            "SubjectUserName": resolved_user,
            "Path": self.path,
        }
        if self.zone_id:
            fields["ZoneId"] = self.zone_id
        if self.host_url:
            fields["HostUrl"] = self.host_url
        if self.source_ip:
            fields["SourceIp"] = self.source_ip
            fields["IpAddress"] = self.source_ip
        return WindowsEvent(
            timestamp=self.timestamp,
            event_id=11,
            provider="GlobalBan-FileWatcher",
            fields=fields,
            host=resolved_host,
            raw=f"FileDeliveryWatcher: {self.threat_name} | {self.path} | SHA256={self.sha256}",
        )


def default_watch_dirs() -> tuple[Path, ...]:
    """Return default high-value Windows drop/staging directories that exist on this host."""
    candidates: list[Path] = []
    home = Path.home()
    candidates.extend([home / "Downloads", home / "Desktop"])

    public_dir = Path(os.getenv("PUBLIC", r"C:\Users\Public"))
    candidates.extend([public_dir, public_dir / "Downloads"])

    temp_env = os.getenv("TEMP") or os.getenv("TMP")
    if temp_env:
        candidates.append(Path(temp_env))

    appdata = os.getenv("APPDATA")
    if appdata:
        candidates.append(
            Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        )

    existing: list[Path] = []
    seen: set[str] = set()
    for p in candidates:
        try:
            resolved = p.resolve()
            key = str(resolved).lower()
            if key not in seen and resolved.is_dir():
                seen.add(key)
                existing.append(resolved)
        except OSError:
            continue
    return tuple(existing)


def load_sha256_iocs(
    ioc_file: Path | str | None = None,
    inline_iocs: Iterable[str] = (),
) -> dict[str, str]:
    """Load SHA-256 malware IOCs from built-ins, optional JSON file, and config entries."""
    iocs = dict(BUILTIN_SHA256_IOCS)
    if ioc_file:
        p = Path(ioc_file)
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8-sig"))
                if isinstance(data, dict):
                    items = data.get("sha256", data)
                    if isinstance(items, dict):
                        for h, label in items.items():
                            clean = str(h).strip().lower()
                            if len(clean) == 64:
                                iocs[clean] = str(label or "ThreatIntel-SHA256")
                    elif isinstance(items, list):
                        for h in items:
                            clean = str(h).strip().lower()
                            if len(clean) == 64:
                                iocs[clean] = "ThreatIntel-SHA256"
                elif isinstance(data, list):
                    for h in data:
                        clean = str(h).strip().lower()
                        if len(clean) == 64:
                            iocs[clean] = "ThreatIntel-SHA256"
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                logger.warning("Could not load malware IOC file %s: %s", p, exc)

    for entry in inline_iocs:
        raw = str(entry).strip()
        if not raw:
            continue
        if ":" in raw:
            h, label = raw.split(":", 1)
        else:
            h, label = raw, "Config-SHA256-IOC"
        clean = h.strip().lower()
        if len(clean) == 64:
            iocs[clean] = label.strip() or "Config-SHA256-IOC"
    return iocs


def read_zone_identifier(path: Path) -> tuple[str, str, str]:
    """Read Windows NTFS Mark-of-the-Web (Zone.Identifier ADS) returning (zone_id, host_url, source_ip)."""
    zone_id = ""
    host_url = ""
    source_ip = ""
    ads_path = f"{path}:Zone.Identifier"
    try:
        content = Path(ads_path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return "", "", ""

    for line in content.splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            continue
        k = key.strip().lower()
        v = value.strip()
        if k == "zoneid" and v:
            zone_id = v
        elif k in {"hosturl", "referrerurl"} and v and not host_url:
            host_url = v[:300]

    if host_url:
        try:
            hostname = urlsplit(host_url).hostname or ""
            if hostname:
                source_ip = str(ip_address(hostname))
        except ValueError:
            source_ip = ""
    return zone_id, host_url, source_ip


def _has_double_extension(filename: str) -> bool:
    parts = [p.lower() for p in Path(filename).suffixes]
    if len(parts) < 2:
        return False
    final_ext = parts[-1]
    prev_ext = parts[-2]
    return (final_ext in _RISKY_EXEC_EXTS or final_ext in _RISKY_SCRIPT_EXTS) and prev_ext in _DECOY_FIRST_EXTS


def scan_bytes(
    path: Path | str,
    sample_bytes: bytes,
    *,
    sha256_hex: str = "",
    size_bytes: int | None = None,
    zone_id: str = "",
    host_url: str = "",
    source_ip: str = "",
    sha256_iocs: dict[str, str] | None = None,
    alert_threshold: int = 60,
) -> FileScanFinding | None:
    """Statically scan file metadata and bytes via SHA-256 IOC, YARA-style rules, double-extension, and MOTW."""
    p = Path(path)
    name_lower = p.name.lower()
    ext = p.suffix.lower()
    if ext in _IGNORED_TEMP_EXTS or name_lower.startswith("globalban-"):
        return None

    ioc_map = sha256_iocs if sha256_iocs is not None else BUILTIN_SHA256_IOCS
    resolved_size = len(sample_bytes) if size_bytes is None else size_bytes
    digest = sha256_hex.lower() if sha256_hex else (
        hashlib.sha256(sample_bytes).hexdigest().lower() if sample_bytes else ""
    )

    score = 0
    matched_rules: list[str] = []
    mitre_list: list[str] = []
    reasons: list[str] = []
    threat_name = ""

    # 1. Exact SHA-256 Threat Intel IOC Match
    if digest and digest in ioc_map:
        ioc_label = ioc_map[digest]
        score = max(score, 100)
        threat_name = ioc_label
        matched_rules.append("SHA256_THREAT_INTEL_MATCH")
        mitre_list.append("T1105")
        mitre_list.append("T1204.002")
        reasons.append(f"Khớp chữ ký SHA-256 mã độc ({ioc_label}): {digest[:16]}...")

    # 2. YARA-style static content rules
    if sample_bytes:
        for rule in STATIC_YARA_RULES:
            if rule.pattern.search(sample_bytes):
                score = max(score, rule.score)
                if not threat_name:
                    threat_name = rule.title
                matched_rules.append(rule.rule_id)
                mitre_list.append(rule.mitre_technique)
                reasons.append(f"Khớp luật tĩnh {rule.rule_id}: {rule.title}")

    # 3. Double-extension masquerading (e.g. report.pdf.exe, invoice.docx.ps1)
    if _has_double_extension(p.name):
        score = max(score, 85)
        if not threat_name:
            threat_name = "Masqueraded Double-Extension Payload"
        matched_rules.append("HEUR_DOUBLE_EXTENSION_MASQUERADE")
        mitre_list.append("T1036.007")
        reasons.append(f"Phát hiện file giả mạo phần mở rộng kép: {p.name}")

    # 4. Mark-of-the-Web (MOTW) + PE/Script Delivery into sensitive staging folder
    path_lower = str(p).lower()
    is_pe_binary = sample_bytes.startswith(b"MZ")
    is_risky_type = ext in _RISKY_EXEC_EXTS or ext in _RISKY_SCRIPT_EXTS or is_pe_binary
    in_startup = "\\start menu\\programs\\startup\\" in path_lower
    # Only flag extension-only drops in user-facing drop dirs (Downloads/Desktop/Public).
    # High-churn system temp dirs (%TEMP% / AppData) require a real malicious indicator
    # (SHA-256 IOC, YARA rule match, double-extension, or MOTW ZoneId >= 3) to avoid FPs.
    in_user_drop_dir = any(
        d in path_lower
        for d in ("\\downloads\\", "\\users\\public\\", "\\desktop\\")
    )

    if is_risky_type and in_startup:
        score = max(score, 90)
        if not threat_name:
            threat_name = "Startup Folder Payload Drop"
        matched_rules.append("HEUR_STARTUP_FOLDER_DROP")
        mitre_list.append("T1547.001")
        reasons.append(f"File thực thi/script rơi vào thư mục khởi động Startup: {p.name}")
    elif is_risky_type and zone_id in {"3", "4"}:
        score = max(score, 75)
        if not threat_name:
            threat_name = "Network-Delivered Executable/Script (MOTW)"
        matched_rules.append("HEUR_MOTW_NETWORK_PAYLOAD")
        mitre_list.append("T1105")
        origin_info = f" từ {host_url}" if host_url else f" (ZoneId={zone_id})"
        reasons.append(f"File thực thi/script vừa tải qua mạng{origin_info}: {p.name}")
    elif is_risky_type and in_user_drop_dir and (ext in _RISKY_EXEC_EXTS or ext in {".ps1", ".hta", ".vbs", ".scr", ".bat", ".cmd"}):
        score = max(score, 65)
        if not threat_name:
            threat_name = "Suspicious Payload Dropped in Staging Directory"
        matched_rules.append("HEUR_STAGING_PAYLOAD_DROP")
        mitre_list.append("T1105")
        reasons.append(f"Phát hiện file thực thi/script mới rơi vào thư mục nhạy cảm: {p}")

    if score < alert_threshold:
        return None

    return FileScanFinding(
        path=str(p),
        sha256=digest,
        size_bytes=resolved_size,
        score=min(100, score),
        threat_name=threat_name or "Suspicious File Delivery",
        matched_rules=tuple(dict.fromkeys(matched_rules)),
        mitre_techniques=tuple(dict.fromkeys(mitre_list)),
        reasons=tuple(dict.fromkeys(reasons)),
        zone_id=zone_id,
        host_url=host_url,
        source_ip=source_ip,
        timestamp=datetime.now(timezone.utc),
    )


def scan_file(
    path: Path | str,
    *,
    sha256_iocs: dict[str, str] | None = None,
    max_file_size_bytes: int = 15 * 1024 * 1024,
    alert_threshold: int = 60,
) -> FileScanFinding | None:
    """Statically scan one dropped file via SHA-256 IOC, YARA-style rules, double-extension, and MOTW."""
    p = Path(path)
    try:
        if not p.is_file():
            return None
        stat = p.stat()
    except OSError:
        return None

    name_lower = p.name.lower()
    ext = p.suffix.lower()
    if ext in _IGNORED_TEMP_EXTS or name_lower.startswith("globalban-"):
        return None

    size_bytes = stat.st_size
    sha256_hex = ""
    sample_bytes = b""

    if size_bytes > 0 and size_bytes <= max_file_size_bytes:
        try:
            hasher = hashlib.sha256()
            chunks: list[bytes] = []
            read_total = 0
            with p.open("rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    if read_total < 512 * 1024:
                        chunks.append(chunk)
                        read_total += len(chunk)
            sha256_hex = hasher.hexdigest().lower()
            sample_bytes = b"".join(chunks)
        except OSError:
            return None

    zone_id, host_url, source_ip = read_zone_identifier(p)
    return scan_bytes(
        p,
        sample_bytes,
        sha256_hex=sha256_hex,
        size_bytes=size_bytes,
        zone_id=zone_id,
        host_url=host_url,
        source_ip=source_ip,
        sha256_iocs=sha256_iocs,
        alert_threshold=alert_threshold,
    )


class FileDeliveryWatcher:
    """Background polling watcher monitoring drop folders for newly delivered static malware."""

    def __init__(
        self,
        *,
        watch_dirs: Iterable[Path | str] | None = None,
        ioc_file: Path | str | None = None,
        inline_sha256_iocs: Iterable[str] = (),
        poll_interval_seconds: float = 2.0,
        max_file_size_bytes: int = 15 * 1024 * 1024,
        on_finding: Callable[[FileScanFinding], Any] | None = None,
    ) -> None:
        if watch_dirs is not None:
            resolved_dirs: list[Path] = []
            for raw_dir in watch_dirs:
                expanded = Path(os.path.expandvars(os.path.expanduser(str(raw_dir))))
                if expanded.is_dir():
                    resolved_dirs.append(expanded.resolve())
            self._watch_dirs = tuple(dict.fromkeys(resolved_dirs))
        else:
            self._watch_dirs = default_watch_dirs()

        self._sha256_iocs = load_sha256_iocs(ioc_file=ioc_file, inline_iocs=inline_sha256_iocs)
        self._poll_interval = max(0.3, float(poll_interval_seconds))
        self._max_file_size_bytes = max_file_size_bytes
        self._on_finding = on_finding
        self._known: dict[str, tuple[int, int]] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._seeded = False

    @property
    def watch_dirs(self) -> tuple[Path, ...]:
        return self._watch_dirs

    @property
    def ioc_count(self) -> int:
        return len(self._sha256_iocs)

    def _iter_candidates(self) -> list[Path]:
        files: list[Path] = []
        for directory in self._watch_dirs:
            try:
                for entry in os.scandir(directory):
                    if entry.is_file(follow_symlinks=False):
                        files.append(Path(entry.path))
            except OSError:
                continue
        return files

    def seed_existing(self) -> int:
        """Record existing files on startup so only newly arriving/modified files trigger alerts."""
        count = 0
        with self._lock:
            for p in self._iter_candidates():
                try:
                    st = p.stat()
                    self._known[str(p).lower()] = (st.st_mtime_ns, st.st_size)
                    count += 1
                except OSError:
                    continue
            self._seeded = True
        return count

    def scan_once(self) -> list[FileScanFinding]:
        """Scan watched directories once for newly created or modified files."""
        if not self._seeded:
            self.seed_existing()
            return []

        findings: list[FileScanFinding] = []
        for p in self._iter_candidates():
            try:
                st = p.stat()
            except OSError:
                continue
            key = str(p).lower()
            sig = (st.st_mtime_ns, st.st_size)
            with self._lock:
                if self._known.get(key) == sig:
                    continue
                self._known[key] = sig

            finding = scan_file(
                p,
                sha256_iocs=self._sha256_iocs,
                max_file_size_bytes=self._max_file_size_bytes,
            )
            if finding is not None:
                findings.append(finding)
                if self._on_finding is not None:
                    try:
                        self._on_finding(finding)
                    except Exception as exc:
                        logger.warning("FileDeliveryWatcher callback error for %s: %s", p, exc)
        return findings

    def start_in_background(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.seed_existing()

        def _loop() -> None:
            while not self._stop_event.is_set():
                try:
                    self.scan_once()
                except Exception as exc:
                    logger.debug("FileDeliveryWatcher loop error: %s", exc)
                self._stop_event.wait(self._poll_interval)

        self._thread = threading.Thread(
            target=_loop,
            name="GlobalBan-FileDeliveryWatcher",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "GlobalBan FileDeliveryWatcher started on %d directories (%d SHA-256 IOCs, %d YARA rules)",
            len(self._watch_dirs),
            len(self._sha256_iocs),
            len(STATIC_YARA_RULES),
        )

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
