"""Deterministic tool and autonomous prevention selection for the AI agent.

The router chooses investigation and prevention tools from observed evidence,
and builds concrete autonomous prevention actions when abnormal behavior is detected.
"""

import re
from dataclasses import dataclass
from typing import Iterable

from globalban.models.events import WindowsEvent


@dataclass(frozen=True, slots=True)
class ToolPlan:
    attack_hypotheses: tuple[str, ...]
    tools: tuple[str, ...]
    mitre_attack: tuple[str, ...]
    requires_approval: bool
    reasons: tuple[str, ...]
    behavioral_indicators: tuple[str, ...]
    skills: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PreventionAction:
    """Concrete defensive action selected autonomously by the AI Agent."""

    action_type: str  # "block_ip", "terminate_process", "disable_scheduled_task", "disable_service", "disable_user_account", "containment_alert"
    target: str
    command: tuple[str, ...]
    reason: str
    mitre_attack: tuple[str, ...] = ()


_PROTECTED_PROCESS_NAMES = frozenset(
    {
        "system",
        "Idle",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "winlogon.exe",
        "explorer.exe",
        "dwm.exe",
        "spoolsv.exe",
        "python.exe",
        "pythonw.exe",
    }
)

_PROTECTED_USERS = frozenset(
    {
        "system",
        "local service",
        "network service",
        "administrator",
        "defaultaccount",
        "wdagutilityaccount",
        "guest",
        "main",
        "admin",
        "unknown",
        "-",
    }
)

MITRE_TECHNIQUE_NAMES: dict[str, str] = {
    "T1082": "System Information Discovery",
    "T1033": "System Owner/User Discovery",
    "T1016": "System Network Config Discovery",
    "T1049": "System Network Connections",
    "T1057": "Process Discovery",
    "T1083": "File & Directory Discovery",
    "T1087.001": "Local Account Discovery",
    "T1046": "Network Service Scanning",
    "T1059.001": "PowerShell Execution",
    "T1059.003": "Windows Command Shell",
    "T1053.005": "Scheduled Task Persistence",
    "T1547.001": "Registry Run Keys Persistence",
    "T1543.003": "Windows Service Creation",
    "T1218.011": "Rundll32 Proxy Execution",
    "T1105": "Ingress Tool Transfer",
    "T1036.007": "Masquerading: Double File Extension",
    "T1204.002": "User Execution: Malicious File",
    "T1490": "Inhibit System Recovery",
    "T1070.004": "Indicator Removal: File Deletion",
    "T1070.001": "Clear Windows Event Logs",
    "T1562.002": "Disable Windows Event Logging",
    "T1110.001": "Password Guessing / Brute Force",
    "T1110.003": "Password Spraying",
    "T1003.001": "LSASS Memory Credential Access",
    "T1558.003": "Kerberoasting",
    "T1558.004": "AS-REP Roasting",
    "T1021.002": "SMB / Windows Admin Shares",
    "T1560.001": "Archive Collected Data",
    "T1071.001": "Web Protocol C2 Beaconing",
    "T1071.004": "DNS Tunneling / C2",
    "T1136": "Create Account",
    "T1098": "Account Manipulation",
    "T1546.003": "WMI Event Subscription",
}


def infer_mitre_attack(
    events: Iterable[WindowsEvent],
    *,
    reasons: Iterable[str] = (),
) -> tuple[str, ...]:
    """Infer MITRE ATT&CK technique IDs purely from observed telemetry & detector reasons."""
    observed = tuple(events)
    event_ids = {event.event_id for event in observed}
    reason_text = " ".join(str(r) for r in reasons if r).lower()
    text_parts: list[str] = []
    for event in observed:
        for val in (
            event.command_line,
            event.executable,
            event.fields.get("TaskName"),
            event.fields.get("ServiceName"),
            event.fields.get("TargetFilename"),
            event.fields.get("TargetObject"),
            event.fields.get("ParentCommandLine"),
        ):
            if val:
                text_parts.append(val.lower())
    full_text = " ".join(text_parts)

    techniques: list[str] = []
    for event in observed:
        raw_mitre = (event.fields.get("MitreTechniques") or "").strip()
        if raw_mitre:
            for item in raw_mitre.split(","):
                tid = item.strip()
                if tid:
                    techniques.append(tid)

    # ── Discovery ──────────────────────────────────────────────────────────
    if "systeminfo" in full_text or ("hostname" in full_text and "ver" in full_text):
        techniques.append("T1082")
    if "whoami" in full_text:
        techniques.append("T1033")
    if any(tok in full_text for tok in ("ipconfig", "route print", "route.exe print")):
        techniques.append("T1016")
    if any(tok in full_text for tok in ("netstat", "arp -a", "arp.exe -a")):
        techniques.append("T1049")
    if any(tok in full_text for tok in ("tasklist", "get-process")):
        techniques.append("T1057")
    if any(tok in full_text for tok in ("dir /s", "dir /b", "get-childitem")):
        techniques.append("T1083")
    if any(tok in full_text for tok in ("net user", "net.exe user", "net localgroup", "net.exe localgroup")):
        techniques.append("T1087.001")

    # ── Execution ──────────────────────────────────────────────────────────
    if event_ids & {4104} or any(
        tok in full_text for tok in ("-enc", "encodedcommand", "invoke-expression", "downloadstring")
    ):
        techniques.append("T1059.001")
    if ("cmd.exe /c" in full_text or "cmd /c" in full_text) and any(
        tok in full_text for tok in (" & ", "& ", "set username", "ver")
    ):
        techniques.append("T1059.003")

    # ── Persistence ────────────────────────────────────────────────────────
    if event_ids & {4698, 4702} or "schtasks" in full_text:
        techniques.append("T1053.005")
    if (
        event_ids & {12, 13}
        or "currentversion\\run" in full_text
        or (("reg add" in full_text or "reg.exe add" in full_text) and "\\run" in full_text)
    ):
        techniques.append("T1547.001")
    if event_ids & {7045, 4697} or any(tok in full_text for tok in ("sc create", "sc.exe create")):
        techniques.append("T1543.003")
    if event_ids & {19, 20, 21}:
        techniques.append("T1546.003")

    # ── Defense Evasion ────────────────────────────────────────────────────
    if "rundll32" in full_text:
        techniques.append("T1218.011")
    if any(tok in full_text for tok in ("certutil", "bitsadmin", "invoke-webrequest", "downloadstring", "curl")):
        techniques.append("T1105")
    if event_ids & {23} or any(tok in full_text for tok in ("del /f", "remove-item")):
        techniques.append("T1070.004")
    if 1102 in event_ids or any(tok in full_text for tok in ("wevtutil", "clear-eventlog")):
        techniques.append("T1070.001")
    if 4719 in event_ids or "auditpol" in full_text:
        techniques.append("T1562.002")

    # ── Credential Access ──────────────────────────────────────────────────
    if "password spraying" in reason_text:
        techniques.append("T1110.003")
    if (
        "brute-force" in reason_text
        or "slow-and-low" in reason_text
        or "user enumeration" in reason_text
        or (4625 in event_ids and "T1110.003" not in techniques)
    ):
        techniques.append("T1110.001")
    if 10 in event_ids or any(tok in full_text for tok in ("lsass", "minidump", "comsvcs.dll")):
        techniques.append("T1003.001")
    if 4769 in event_ids:
        techniques.append("T1558.003")
    if 4768 in event_ids:
        techniques.append("T1558.004")
    if 4720 in event_ids:
        techniques.append("T1136")
    if event_ids & {4728, 4732}:
        techniques.append("T1098")

    # ── Lateral Movement ───────────────────────────────────────────────────
    if event_ids & {5140, 5145} or any(
        tok in full_text for tok in ("net view \\\\", "net.exe view \\\\", "\\ipc$", "\\admin$", "\\c$")
    ):
        techniques.append("T1021.002")

    # ── Collection ─────────────────────────────────────────────────────────
    if any(tok in full_text for tok in ("compress-archive", "data_exfil", "attck_staging")):
        techniques.append("T1560.001")

    # ── Network / Command & Control ────────────────────────────────────────
    if 22 in event_ids:
        techniques.append("T1071.004")
    if "beacon" in reason_text or "beacon" in full_text or "periodic" in reason_text:
        techniques.append("T1071.001")
    elif event_ids & {3, 5156, 5157}:
        techniques.append("T1046")

    return tuple(dict.fromkeys(techniques))


def format_mitre_badge(techniques: Iterable[str]) -> str:
    """Format inferred MITRE ATT&CK IDs into a concise human-readable tag."""
    uniq = tuple(dict.fromkeys(t for t in techniques if t))
    if not uniq:
        return ""
    labels = [
        f"{tid} ({MITRE_TECHNIQUE_NAMES[tid]})" if tid in MITRE_TECHNIQUE_NAMES else tid
        for tid in uniq[:3]
    ]
    return f"[MITRE: {', '.join(labels)}]"


def choose_prevention_actions(
    events: Iterable[WindowsEvent],
    *,
    risk_score: int = 0,
    reasons: Iterable[str] = (),
) -> tuple[PreventionAction, ...]:
    """Automatically determine concrete prevention actions to stop detected abnormal behavior."""
    observed = tuple(events)
    if risk_score < 60 and not observed:
        return ()

    reason_text = "; ".join(reasons) or f"Autonomous AI Agent prevention (risk_score={risk_score})"
    plan = choose_tools(observed, risk_score=max(risk_score, 60))
    actions: list[PreventionAction] = []
    seen_keys: set[tuple[str, str]] = set()

    for event in observed:
        # 1. Network / IP anomaly -> Automatically block offending IP on Windows Firewall
        if event.source_ip is not None:
            ip_str = str(event.source_ip)
            key = ("block_ip", ip_str)
            if key not in seen_keys and not event.source_ip.is_loopback:
                seen_keys.add(key)
                actions.append(
                    PreventionAction(
                        action_type="block_ip",
                        target=ip_str,
                        command=(
                            "netsh",
                            "advfirewall",
                            "firewall",
                            "add",
                            "rule",
                            f"name=GlobalBan-AutoBlock-{ip_str}",
                            "dir=in",
                            "action=block",
                            f"remoteip={ip_str}",
                            "enable=yes",
                        ),
                        reason=f"Tự động chặn IP nguồn bất thường {ip_str} ({reason_text})",
                        mitre_attack=plan.mitre_attack,
                    )
                )

        # 2. Malicious Process / Script Execution (Event 4688, 4104, Sysmon 1) -> Terminate process
        cmd_line = (event.command_line or "").strip()
        exe_path = (event.executable or "").strip()
        proc_id = (event.process_id or "").strip()
        exe_basename = exe_path.replace("/", "\\").split("\\")[-1].lower() if exe_path else ""
        if not exe_basename and cmd_line:
            first_token = cmd_line.split()[0].strip("\"'").replace("/", "\\").split("\\")[-1].lower()
            if first_token.endswith(".exe"):
                exe_basename = first_token
            elif any(tok in cmd_line.lower() for tok in ("-enc", "encodedcommand", "invoke-expression", "downloadstring")):
                exe_basename = "powershell.exe"

        is_suspicious_process = event.event_id in {1, 4688, 4104, 4103, 4100} and (
            risk_score >= 60
            or bool(plan.behavioral_indicators)
            or any(
                tok in f"{cmd_line} {exe_path}".lower()
                for tok in (
                    "-enc",
                    "encodedcommand",
                    "invoke-expression",
                    "downloadstring",
                    "invoke-webrequest",
                    "certutil",
                    "bitsadmin",
                    "mshta",
                    "rundll32",
                    "regsvr32",
                    "wevtutil",
                    "clear-eventlog",
                    "lsass",
                    "\\temp\\",
                    "\\appdata\\",
                    "\\public\\",
                )
            )
        )
        if is_suspicious_process:
            if proc_id and proc_id not in {"0", "4", "-"}:
                pid_val = str(int(proc_id, 16)) if proc_id.lower().startswith("0x") else proc_id
                key = ("terminate_process", f"PID:{pid_val}")
                if key not in seen_keys:
                    seen_keys.add(key)
                    actions.append(
                        PreventionAction(
                            action_type="terminate_process",
                            target=f"PID {pid_val} ({exe_basename or 'suspicious_process'})",
                            command=("taskkill", "/F", "/PID", pid_val),
                            reason=f"Tự động chấm dứt tiến trình bất thường theo đúng PID {pid_val} ({reason_text})",
                            mitre_attack=plan.mitre_attack,
                        )
                    )
            else:
                # An toàn thực thi: Không dùng fallback 'taskkill /F /IM <exe>' khi thiếu PID để tránh Self-DoS (giết nhầm toàn bộ phiên hệ thống)
                safe_target = f"{exe_basename or 'suspicious_script'} (chưa có PID - cô lập an toàn, không dùng /IM)"
                key = ("containment_alert", safe_target)
                if key not in seen_keys:
                    seen_keys.add(key)
                    actions.append(
                        PreventionAction(
                            action_type="containment_alert",
                            target=safe_target,
                            command=("cmd.exe", "/c", f"echo GlobalBan containment logged for {exe_basename or 'script'} (no PID)"),
                            reason=f"Phát hiện tiến trình/script bất thường nhưng không có PID; ghi nhận cô lập an toàn thay vì taskkill /IM ({reason_text})",
                            mitre_attack=plan.mitre_attack,
                        )
                    )

        # 3. Persistence via Scheduled Task (Event 4698, 4702 or schtasks command)
        task_name = (event.fields.get("TaskName") or "").strip()
        if not task_name and "schtasks" in cmd_line.lower():
            match = re.search(r"/tn\s+[\"']?([^\"'\s]+)[\"']?", cmd_line, re.IGNORECASE)
            if match:
                task_name = match.group(1)
        if event.event_id in {4698, 4702} or task_name:
            target_task = task_name or "\\GlobalBanSuspiciousTask"
            key = ("disable_scheduled_task", target_task)
            if key not in seen_keys:
                seen_keys.add(key)
                actions.append(
                    PreventionAction(
                        action_type="disable_scheduled_task",
                        target=target_task,
                        command=("schtasks", "/Delete", "/TN", target_task, "/F"),
                        reason=f"Tự động xóa Scheduled Task bám trụ bất thường '{target_task}' ({reason_text})",
                        mitre_attack=plan.mitre_attack or ("T1053.005",),
                    )
                )

        # 4. Persistence via Windows Service (Event 7045, 4697 or sc create / New-Service command)
        service_name = (event.fields.get("ServiceName") or "").strip()
        if not service_name and cmd_line:
            svc_match = re.search(
                r"\bsc(?:\.exe)?\s+create\s+[\"']?([A-Za-z0-9_.\-]+)[\"']?",
                cmd_line,
                re.IGNORECASE,
            ) or re.search(
                r"\bnew-service\b.*?-name\s+[\"']?([A-Za-z0-9_.\-]+)[\"']?",
                cmd_line,
                re.IGNORECASE,
            )
            if svc_match:
                service_name = svc_match.group(1)
        if event.event_id in {7045, 4697} or service_name:
            target_service = service_name or "SuspiciousService"
            key = ("disable_service", target_service)
            if key not in seen_keys:
                seen_keys.add(key)
                actions.append(
                    PreventionAction(
                        action_type="disable_service",
                        target=target_service,
                        command=("sc", "stop", target_service),
                        reason=f"Tự động dừng và vô hiệu hóa Service lạ '{target_service}' ({reason_text})",
                        mitre_attack=plan.mitre_attack or ("T1543.003",),
                    )
                )

        # 5. Unauthorized Account Creation / Privilege Escalation (Event 4720, 4728, 4732)
        if event.event_id in {4720, 4728, 4732}:
            target_user = (event.fields.get("TargetUserName") or event.username or "").strip()
            if target_user and target_user.lower() not in _PROTECTED_USERS:
                key = ("disable_user_account", target_user)
                if key not in seen_keys:
                    seen_keys.add(key)
                    actions.append(
                        PreventionAction(
                            action_type="disable_user_account",
                            target=target_user,
                            command=("net", "user", target_user, "/active:no"),
                            reason=f"Tự động khóa tài khoản có hành vi leo thang đặc quyền '{target_user}' ({reason_text})",
                            mitre_attack=plan.mitre_attack or ("T1136",),
                        )
                    )

    # Fallback autonomous containment if risk_score >= 60 but no specific PID/IP/Task was extracted
    if not actions and risk_score >= 60:
        host_target = observed[-1].host if observed and observed[-1].host else "WINDOWS-HOST"
        user_target = observed[-1].username if observed and observed[-1].username else "unknown"
        actions.append(
            PreventionAction(
                action_type="containment_alert",
                target=f"{host_target}:{user_target} (cô lập phiên bất thường an toàn - không dùng taskkill /IM)",
                command=("cmd.exe", "/c", f"echo GlobalBan safe session containment triggered for {host_target}:{user_target}"),
                reason=f"Tự động kích hoạt cảnh báo cô lập phiên bất thường trên {host_target} mà không giết tiến trình hàng loạt theo /IM ({reason_text})",
                mitre_attack=plan.mitre_attack,
            )
        )

    return tuple(actions)


def choose_tools(
    events: Iterable[WindowsEvent],
    *,
    risk_score: int = 0,
) -> ToolPlan:
    """Select an allowlisted investigation and autonomous response plan from normalized evidence."""
    observed = tuple(events)
    event_ids = {event.event_id for event in observed}
    text = " ".join(
        (event.command_line or "") + " " + (event.executable or "")
        for event in observed
    ).lower()
    tools = ["behavioral_context_builder", "anomaly_detection_engine"]
    hypotheses: list[str] = []
    techniques: list[str] = []
    for event in observed:
        raw_mitre = (event.fields.get("MitreTechniques") or "").strip()
        if raw_mitre:
            for item in raw_mitre.split(","):
                tid = item.strip()
                if tid:
                    techniques.append(tid)
    reasons: list[str] = []
    indicators: list[str] = []

    for event in observed:
        event_text = " ".join(
            value for value in (
                event.command_line,
                event.executable,
                event.fields.get("TaskName"),
                event.fields.get("ServiceName"),
                event.fields.get("TargetFilename"),
            ) if value
        ).lower()
        if any(token in event_text for token in ("-enc", "encodedcommand", "invoke-expression")):
            indicators.append("encoded or obfuscated script execution")
        if any(token in event_text for token in ("downloadstring", "invoke-webrequest", "curl", "bitsadmin")):
            indicators.append("script or utility initiated download")
        if any(token in event_text for token in ("\\temp\\", "\\appdata\\", "\\public\\", "\\downloads\\")):
            indicators.append("execution from user-writable or staging path")
        if any(token in event_text for token in ("schtasks", "scheduled task", "service")):
            indicators.append("persistence artifact observed")
        if any(token in event_text for token in ("lsass", "sam", "ntds.dit", "credential", "password")):
            indicators.append("credential-access indicator observed")
        if any(token in event_text for token in ("wevtutil", "clear-eventlog", "auditpol")):
            indicators.append("audit or log manipulation indicator observed")
    if len(observed) >= 2 and any(event.username for event in observed):
        process_users = {event.username for event in observed if event.executable or event.command_line}
        if len(process_users) == 1:
            indicators.append("same user linked across multiple event types")
    if any(event.parent_process_id and event.process_id for event in observed):
        indicators.append("parent-child process relationship available")

    if event_ids & {4624, 4625, 4648, 4672, 4740}:
        tools.append("security_event_collector")
        hypotheses.append("authentication or account activity")
        reasons.append("authentication-related event observed")
    if event_ids & {1, 4688}:
        tools.append("process_monitor")
        hypotheses.append("process execution")
        reasons.append("process creation event observed")
    if event_ids & {4698, 4702, 7045} or "persistence artifact observed" in indicators:
        tools.extend(("process_monitor", "security_event_collector"))
        hypotheses.append("persistence through task or service")
        techniques.append("T1053.005" if event_ids & {4698, 4702} else "T1543.003")
        reasons.append("persistence-related event observed")
    if event_ids & {1102, 4719} or "audit or log manipulation indicator observed" in indicators:
        tools.append("security_event_collector")
        hypotheses.append("defense evasion through audit manipulation")
        techniques.append("T1070.001" if 1102 in event_ids else "T1562.002")
        reasons.append("audit integrity event observed")
    if event_ids & {4720, 4728, 4732, 4740} or "credential-access indicator observed" in indicators:
        tools.append("security_event_collector")
        hypotheses.append("account or privilege manipulation")
        techniques.append("T1136" if 4720 in event_ids else "T1098")
        reasons.append("account or group change observed")
    if event_ids & {4104} or "encoded or obfuscated script execution" in indicators or any(
        token in text
        for token in ("-enc", "encodedcommand", "invoke-expression", "downloadstring")
    ):
        tools.extend(("process_monitor", "threat_intelligence_lookup"))
        hypotheses.append("suspicious PowerShell or script execution")
        techniques.append("T1059.001")
        reasons.append("script execution indicator observed")
    if event_ids & {3, 22, 5156, 5157} or "script or utility initiated download" in indicators or any(
        token in text for token in ("curl", "invoke-webrequest", "bitsadmin", "nslookup")
    ):
        tools.extend(("behavioral_context_builder", "threat_intelligence_lookup"))
        hypotheses.append("network discovery or C2 communication")
        if 22 in event_ids:
            techniques.append("T1071.004")
        elif event_ids & {3, 5156, 5157}:
            techniques.append("T1046")
        else:
            techniques.append("T1105")
        reasons.append("network activity indicator observed")
    if event_ids & {10, 4768, 4769}:
        tools.append("security_event_collector")
        hypotheses.append("credential access or Kerberos ticket abuse")
        if 10 in event_ids:
            techniques.append("T1003.001")
        if 4769 in event_ids:
            techniques.append("T1558.003")
        if 4768 in event_ids:
            techniques.append("T1558.004")
        reasons.append("credential-access telemetry observed")
    if event_ids & {5140, 5145}:
        tools.append("security_event_collector")
        hypotheses.append("lateral movement over SMB admin shares")
        techniques.append("T1021.002")
        reasons.append("SMB share access event observed")
    if event_ids & {19, 20, 21}:
        tools.append("security_event_collector")
        hypotheses.append("WMI event subscription persistence")
        techniques.append("T1546.003")
        reasons.append("WMI persistence event observed")
    if risk_score >= 60:
        tools.extend(("policy_gate", "action_enforcer"))
        reasons.append("abnormal behavior detected; autonomous prevention triggered")
    if risk_score >= 80:
        tools.append("ai_decision_engine")
        reasons.append("risk score requires structured AI assessment")
    if risk_score >= 90:
        tools.extend(("policy_gate", "action_enforcer", "audit_rollback_manager"))
        reasons.append("high risk requires controlled response review")

    from globalban.agent.skills import select_relevant_skills

    inferred_mitre = infer_mitre_attack(observed)
    all_techniques = tuple(dict.fromkeys((*techniques, *inferred_mitre)))
    relevant_skills = select_relevant_skills(observed)
    deduplicated_tools = tuple(dict.fromkeys(tools))
    return ToolPlan(
        attack_hypotheses=tuple(dict.fromkeys(hypotheses)),
        tools=deduplicated_tools,
        mitre_attack=all_techniques,
        requires_approval=bool({"action_enforcer", "policy_gate"} & set(deduplicated_tools)),
        reasons=tuple(dict.fromkeys(reasons)),
        behavioral_indicators=tuple(dict.fromkeys(indicators)),
        skills=relevant_skills,
    )