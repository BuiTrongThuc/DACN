"""Skill 3: Process Lineage & Masquerading Forensics.

Reconstructs full parent-child ancestry using ``ProcessTree`` and detects:
1. Abnormal Parent-Child process pairs (Office Macro -> Shell, WMI/Services -> Shell,
   svchost.exe not spawned by services.exe, lsass.exe not spawned by wininit.exe, etc.).
2. Process Masquerading (T1036.005): System binaries running from non-canonical paths.
3. Typosquatting / Lookalike system process names via Levenshtein edit distance 1-2
   (e.g. ``scvhost.exe``, ``lssas.exe``, ``svch0st.exe``).
4. Double-Extension Masquerading (T1036.007): e.g. ``invoice.pdf.exe``.
5. Execution directly from user-writable staging directories (``Users\\Public``, ``Temp``).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from globalban.detection.process_monitor import ProcessTree, observe_process
from globalban.models.events import WindowsEvent

# System binaries that MUST reside in canonical Windows directories
_CANONICAL_SYSTEM_PATHS: dict[str, tuple[str, ...]] = {
    "svchost.exe": ("\\windows\\system32\\", "\\windows\\syswow64\\"),
    "lsass.exe": ("\\windows\\system32\\",),
    "services.exe": ("\\windows\\system32\\",),
    "csrss.exe": ("\\windows\\system32\\",),
    "smss.exe": ("\\windows\\system32\\",),
    "wininit.exe": ("\\windows\\system32\\",),
    "winlogon.exe": ("\\windows\\system32\\",),
    "explorer.exe": ("\\windows\\",),
    "taskhostw.exe": ("\\windows\\system32\\",),
    "conhost.exe": ("\\windows\\system32\\",),
    "spoolsv.exe": ("\\windows\\system32\\",),
    "dllhost.exe": ("\\windows\\system32\\", "\\windows\\syswow64\\"),
}

# Strict expected parents for critical Windows core processes
_EXPECTED_SYSTEM_PARENTS: dict[str, set[str]] = {
    "svchost.exe": {"services.exe"},
    "lsass.exe": {"wininit.exe"},
    "services.exe": {"wininit.exe"},
    "taskhostw.exe": {"svchost.exe"},
}

# High-risk abnormal Parent -> Child execution chains
_SUSPICIOUS_PARENT_CHILD: tuple[tuple[set[str], set[str], str, str], ...] = (
    (
        {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "acrobat.exe", "acrord32.exe"},
        {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe", "rundll32.exe", "regsvr32.exe"},
        "office_or_pdf_spawning_shell_or_lolbin",
        "T1566.001",
    ),
    (
        {"wmiprvse.exe", "wmic.exe"},
        {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "certutil.exe", "rundll32.exe", "robocopy.exe", "tar.exe"},
        "wmi_spawning_command_or_lolbin",
        "T1047",
    ),
    (
        {"spoolsv.exe", "w3wp.exe", "httpd.exe", "nginx.exe", "sqlservr.exe", "tomcat.exe"},
        {"powershell.exe", "pwsh.exe", "cmd.exe", "whoami.exe", "net.exe", "certutil.exe"},
        "server_daemon_spawning_shell_webshell_or_exploit",
        "T1505.003",
    ),
    (
        {"mshta.exe", "regsvr32.exe", "rundll32.exe"},
        {"powershell.exe", "pwsh.exe", "cmd.exe", "certutil.exe", "bitsadmin.exe"},
        "proxy_lolbin_spawning_shell",
        "T1218",
    ),
)

_DOUBLE_EXTENSION_RE = re.compile(
    r"\.(?:pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|png|zip)\.(?:exe|scr|bat|cmd|vbs|js|ps1|com|pif)$",
    re.IGNORECASE,
)

_STAGING_DIRS = ("\\users\\public\\", "\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\programdata\\")


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, 1):
        curr = [i]
        for j, ch_b in enumerate(b, 1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _basename(path_str: str) -> str:
    if not path_str:
        return ""
    return path_str.replace("/", "\\").rsplit("\\", 1)[-1].lower().strip()


def _detect_typosquatting(exe_name: str) -> str | None:
    """Return canonical Windows binary name if exe_name is a close typosquatting lookalike."""
    if not exe_name or not exe_name.endswith(".exe"):
        return None
    if exe_name in _CANONICAL_SYSTEM_PATHS:
        return None
    stem = exe_name[:-4]
    if len(stem) < 4:
        return None
    for canonical in _CANONICAL_SYSTEM_PATHS:
        c_stem = canonical[:-4]
        dist = _levenshtein(stem, c_stem)
        if 1 <= dist <= 2 and abs(len(stem) - len(c_stem)) <= 1:
            return canonical
    return None


def run_process_lineage_forensics_skill(
    *,
    events: Iterable[Any] = (),
) -> dict[str, Any]:
    """Reconstruct process ancestry trees and detect lineage anomalies & masquerading."""
    event_list = list(events)
    tree = ProcessTree()
    win_observations = []

    for ev in event_list:
        if isinstance(ev, WindowsEvent):
            obs = observe_process(ev)
            if obs is not None:
                tree.add(obs)
                win_observations.append(obs)

    lineage_chains: list[str] = []
    for obs in win_observations:
        ancestors = tree.ancestry(obs)
        if ancestors:
            chain_names = [_basename(a.executable or f"PID:{a.process_id}") for a in reversed(ancestors)]
            chain_names.append(_basename(obs.executable or f"PID:{obs.process_id}"))
            chain_str = " -> ".join(chain_names)
            if chain_str not in lineage_chains:
                lineage_chains.append(chain_str)

    # Also build PID lookup map for normalized dict events
    pid_to_exe: dict[tuple[str, str], str] = {}
    records: list[dict[str, str]] = []
    for ev in event_list:
        if isinstance(ev, WindowsEvent):
            if ev.event_id not in {1, 4688}:
                continue
            fields = ev.fields
            host = ev.host or ""
            pid = str(ev.process_id or fields.get("ProcessId") or "")
            ppid = str(ev.parent_process_id or fields.get("ParentProcessId") or "")
            exe = str(ev.executable or fields.get("NewProcessName") or fields.get("Image") or "")
            parent = str(fields.get("ParentImage") or fields.get("ParentProcessName") or "")
        elif isinstance(ev, Mapping):
            eid = int(ev.get("event_id", 0) or 0)
            if eid not in {1, 4688}:
                continue
            fields = ev.get("fields") or {}
            host = str(ev.get("host") or "")
            pid = str(ev.get("process_id") or (fields.get("ProcessId") if isinstance(fields, Mapping) else "") or "")
            ppid = str(
                ev.get("parent_process_id")
                or (fields.get("ParentProcessId") if isinstance(fields, Mapping) else "")
                or ""
            )
            exe = str(
                ev.get("executable")
                or (fields.get("NewProcessName") if isinstance(fields, Mapping) else "")
                or (fields.get("Image") if isinstance(fields, Mapping) else "")
                or ""
            )
            parent = str(
                ev.get("parent_executable")
                or (fields.get("ParentImage") if isinstance(fields, Mapping) else "")
                or (fields.get("ParentProcessName") if isinstance(fields, Mapping) else "")
                or ""
            )
        else:
            continue

        if pid and exe:
            pid_to_exe[(host, pid)] = exe
        records.append({"host": host, "pid": pid, "ppid": ppid, "exe": exe, "parent": parent})

    # Reconstruct chains from dict events as well
    for rec in records:
        if not rec["parent"] and rec["ppid"]:
            rec["parent"] = pid_to_exe.get((rec["host"], rec["ppid"]), "")
        if rec["parent"] and rec["exe"]:
            chain = f"{_basename(rec['parent'])} -> {_basename(rec['exe'])}"
            if chain not in lineage_chains:
                lineage_chains.append(chain)

    anomalies: list[dict[str, Any]] = []
    mitre: list[str] = []

    for rec in records:
        exe_full = rec["exe"].replace("/", "\\")
        exe_lower = exe_full.lower()
        exe_name = _basename(exe_full)
        parent_name = _basename(rec["parent"])

        if not exe_name:
            continue

        # 1. Path Masquerading (T1036.005): System binary outside canonical Windows directory
        if exe_name in _CANONICAL_SYSTEM_PATHS and "\\" in exe_lower:
            allowed_dirs = _CANONICAL_SYSTEM_PATHS[exe_name]
            if not any(d in exe_lower for d in allowed_dirs):
                anomalies.append(
                    {
                        "type": "system_binary_path_masquerading",
                        "severity": "critical",
                        "mitre_technique": "T1036.005",
                        "executable": exe_full,
                        "expected_paths": list(allowed_dirs),
                        "detail": f"Tiến trình hệ thống '{exe_name}' chạy từ đường dẫn bất hợp pháp '{exe_full}'",
                    }
                )
                mitre.append("T1036.005")

        # 2. Strict System Parent Violation (e.g. svchost.exe not spawned by services.exe)
        if exe_name in _EXPECTED_SYSTEM_PARENTS and parent_name:
            expected_parents = _EXPECTED_SYSTEM_PARENTS[exe_name]
            if parent_name not in expected_parents:
                anomalies.append(
                    {
                        "type": "abnormal_system_process_parent",
                        "severity": "high",
                        "mitre_technique": "T1036.004",
                        "parent": parent_name,
                        "child": exe_name,
                        "expected_parents": sorted(expected_parents),
                        "detail": f"Tiến trình lõi '{exe_name}' bị sinh bởi tiến trình cha bất thường '{parent_name}' (chuẩn phải là {', '.join(sorted(expected_parents))})",
                    }
                )
                mitre.append("T1036.004")

        # 3. Suspicious Parent-Child Attack Chains (Office/WMI/WebServer -> Shell/LOLBin)
        if parent_name:
            for parents_set, children_set, label, tech in _SUSPICIOUS_PARENT_CHILD:
                if parent_name in parents_set and exe_name in children_set:
                    anomalies.append(
                        {
                            "type": label,
                            "severity": "high",
                            "mitre_technique": tech,
                            "parent": parent_name,
                            "child": exe_name,
                            "detail": f"Chuỗi tiến trình cha-con nguy hiểm: '{parent_name} -> {exe_name}'",
                        }
                    )
                    mitre.append(tech)

        # 4. Typosquatting / Name Spoofing (e.g. scvhost.exe, lssas.exe)
        spoofed_target = _detect_typosquatting(exe_name)
        if spoofed_target:
            anomalies.append(
                {
                    "type": "process_name_typosquatting",
                    "severity": "critical",
                    "mitre_technique": "T1036.005",
                    "executable": exe_full,
                    "mimics": spoofed_target,
                    "detail": f"Phát hiện giả mạo tên tiến trình hệ thống: '{exe_name}' bắt chước '{spoofed_target}'",
                }
            )
            mitre.append("T1036.005")

        # 5. Double-Extension Masquerading (invoice.pdf.exe)
        if _DOUBLE_EXTENSION_RE.search(exe_name):
            anomalies.append(
                {
                    "type": "double_extension_masquerading",
                    "severity": "high",
                    "mitre_technique": "T1036.007",
                    "executable": exe_full,
                    "detail": f"Tệp thực thi giả mạo phần mở rộng kép: '{exe_name}'",
                }
            )
            mitre.append("T1036.007")

        # 6. Direct execution from user-writable staging directories
        if any(sdir in exe_lower for sdir in _STAGING_DIRS):
            anomalies.append(
                {
                    "type": "execution_from_staging_directory",
                    "severity": "medium",
                    "mitre_technique": "T1204.002",
                    "executable": exe_full,
                    "detail": f"Thực thi trực tiếp binary từ thư mục tạm/công cộng: '{exe_full}'",
                }
            )
            mitre.append("T1204.002")

    has_critical = any(a["severity"] == "critical" for a in anomalies)
    has_high = any(a["severity"] == "high" for a in anomalies)
    risk_boost = 35 if has_critical else (25 if has_high else (12 if anomalies else 0))

    return {
        "skill": "process_lineage_forensics",
        "processes_inspected": len(records),
        "lineage_chains": lineage_chains[:10],
        "anomalies_count": len(anomalies),
        "anomalies": anomalies[:10],
        "mitre_techniques": list(dict.fromkeys(mitre)),
        "risk_boost": risk_boost,
    }
