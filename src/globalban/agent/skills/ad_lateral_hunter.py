"""Skill 5: Active Directory Credential Access, Lateral Movement & Advanced Persistence Hunter.

Hunts deep Windows / Active Directory attack telemetry beyond basic process creation:
1. LSASS Memory Access (Sysmon Event 10 - T1003.001): Evaluates GrantedAccess masks
   (``0x1010``, ``0x1410``, ``0x1438``, ``0x143a``, ``0x1fffff``, ``0x1f3fff``, ``0x1038``)
   and suspicious CallTrace frames (``UNKNOWN``, ``dbgcore.dll``, ``dbghelp.dll``, ``comsvcs.dll``).
2. Lateral Movement Chains (T1021.001 / T1021.002 / T1569.002): Correlates
   Security 4624 (LogonType 3/10), 4648 (Explicit Credentials), 5140/5145
   (Admin Shares ``ADMIN$``/``C$``/``IPC$``), and System 7045 (PsExec/SMBExec services).
3. Kerberos Attacks (T1558.003 / T1558.004): Detects Kerberoasting (Event 4769
   RC4 encryption ``0x17`` on non-machine SPNs) and AS-REP Roasting (Event 4768 PreAuthType 0).
4. Advanced Persistence: WMI Event Subscription (Sysmon 19/20/21 - T1546.003) and
   IFEO Debugger / SilentProcessExit Hijacking (Sysmon 13 - T1546.012).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from globalban.models.events import WindowsEvent

_LSASS_SUSPICIOUS_ACCESS_MASKS = frozenset(
    {
        "0x1010",
        "0x1410",
        "0x1438",
        "0x143a",
        "0x1038",
        "0x1fffff",
        "0x1f3fff",
        "0x1f0fff",
        "0x1f1fff",
        "0x147a",
    }
)

_LSASS_BENIGN_SOURCES = frozenset(
    {
        "msmpeng.exe",
        "csrss.exe",
        "wininit.exe",
        "svchost.exe",
        "taskmgr.exe",
        "lsass.exe",
        "wmiprvse.exe",
    }
)

_LSASS_SUSPICIOUS_CALLTRACE_TOKENS = (
    "unknown",
    "dbgcore.dll",
    "dbghelp.dll",
    "comsvcs.dll",
    "ntdll.dll+9",
)

_ADMIN_SHARES = ("admin$", "c$", "ipc$")

_LATERAL_SERVICE_TOKENS = (
    "psexec",
    "psexesvc",
    "smbexec",
    "wmiexec",
    "csexec",
    "paexec",
    "cmd.exe /c",
    "powershell",
    "\\admin$\\",
)


def _basename(path_str: str) -> str:
    if not path_str:
        return ""
    return path_str.replace("/", "\\").rsplit("\\", 1)[-1].lower().strip()


def _normalize_ev(ev: Any) -> dict[str, Any]:
    if isinstance(ev, WindowsEvent):
        fields = {str(k): str(v) for k, v in ev.fields.items() if v is not None}
        return {
            "event_id": ev.event_id,
            "host": ev.host or "",
            "username": ev.username or fields.get("SubjectUserName") or fields.get("TargetUserName") or "",
            "ip_address": str(ev.source_ip) if ev.source_ip else (fields.get("IpAddress") or ""),
            "fields": fields,
        }
    if isinstance(ev, Mapping):
        raw_fields = ev.get("fields") or {}
        fields = {str(k): str(v) for k, v in raw_fields.items() if v is not None} if isinstance(raw_fields, Mapping) else {}
        return {
            "event_id": int(ev.get("event_id", 0) or 0),
            "host": str(ev.get("host") or ""),
            "username": str(ev.get("username") or fields.get("SubjectUserName") or fields.get("TargetUserName") or ""),
            "ip_address": str(ev.get("ip_address") or fields.get("IpAddress") or ""),
            "fields": fields,
        }
    return {"event_id": 0, "host": "", "username": "", "ip_address": "", "fields": {}}


def run_ad_lateral_hunter_skill(
    *,
    events: Iterable[Any] = (),
) -> dict[str, Any]:
    """Hunt LSASS access, Lateral Movement chains, Kerberos abuse, WMI & IFEO persistence."""
    normalized = [_normalize_ev(ev) for ev in events]

    findings: list[dict[str, Any]] = []
    mitre: list[str] = []

    lateral_signals: set[str] = set()
    lateral_ips: list[str] = []
    lateral_users: list[str] = []

    for item in normalized:
        eid = item["event_id"]
        fields = item["fields"]
        host = item["host"]
        user = item["username"]
        ip_val = item["ip_address"]

        # ── 1. Sysmon Event 10: LSASS Memory Access Forensics (T1003.001) ──
        if eid == 10:
            target_img = (fields.get("TargetImage") or "").lower()
            source_img = fields.get("SourceImage") or ""
            source_name = _basename(source_img)
            granted = (fields.get("GrantedAccess") or "").strip().lower()
            call_trace = (fields.get("CallTrace") or "").lower()

            if target_img.endswith("lsass.exe"):
                suspicious_mask = granted in _LSASS_SUSPICIOUS_ACCESS_MASKS
                suspicious_trace = any(tok in call_trace for tok in _LSASS_SUSPICIOUS_CALLTRACE_TOKENS)
                non_benign_src = source_name and source_name not in _LSASS_BENIGN_SOURCES
                if suspicious_mask and (suspicious_trace or non_benign_src):
                    findings.append(
                        {
                            "category": "credential_access",
                            "type": "lsass_memory_access_sysmon10",
                            "severity": "critical",
                            "mitre_technique": "T1003.001",
                            "host": host,
                            "source_image": source_img,
                            "granted_access": granted,
                            "suspicious_calltrace": suspicious_trace,
                            "detail": (
                                f"Phát hiện truy cập bộ nhớ LSASS (Sysmon 10) từ '{source_img}' "
                                f"với quyền GrantedAccess={granted}"
                                + (" và CallTrace bất thường (UNKNOWN/dbgcore/comsvcs)" if suspicious_trace else "")
                            ),
                        }
                    )
                    mitre.append("T1003.001")

        # ── 2. Kerberoasting (Event 4769 RC4 0x17) & AS-REP Roasting (Event 4768 PreAuthType 0) ──
        if eid == 4769:
            enc_type = (fields.get("TicketEncryptionType") or "").strip().lower()
            service_name = (fields.get("ServiceName") or "").strip()
            if enc_type in {"0x17", "23"} and service_name and not service_name.endswith("$") and service_name.lower() != "krbtgt":
                findings.append(
                    {
                        "category": "credential_access",
                        "type": "kerberoasting_rc4_tgs_request",
                        "severity": "high",
                        "mitre_technique": "T1558.003",
                        "host": host,
                        "username": user,
                        "service_name": service_name,
                        "encryption_type": enc_type,
                        "detail": f"Nghi ngờ Kerberoasting (Event 4769): tài khoản '{user}' xin vé TGS mã hóa RC4 (0x17) cho SPN '{service_name}'",
                    }
                )
                mitre.append("T1558.003")

        if eid == 4768:
            pre_auth = (fields.get("PreAuthType") or "").strip()
            if pre_auth == "0":
                findings.append(
                    {
                        "category": "credential_access",
                        "type": "asrep_roasting_preauth_disabled",
                        "severity": "high",
                        "mitre_technique": "T1558.004",
                        "host": host,
                        "username": user,
                        "detail": f"Nghi ngờ AS-REP Roasting (Event 4768): yêu cầu TGT không qua Pre-Authentication (PreAuthType=0) cho '{user}'",
                    }
                )
                mitre.append("T1558.004")

        # ── 3. Lateral Movement Signals (4624 Type 3/10, 4648, 5140/5145 Admin Shares, 7045 PsExec) ──
        if eid == 4624:
            logon_type = (fields.get("LogonType") or "").strip()
            if logon_type in {"3", "10"} and ip_val and ip_val not in {"-", "127.0.0.1", "::1"}:
                lateral_signals.add(f"remote_logon_type_{logon_type}")
                if ip_val not in lateral_ips:
                    lateral_ips.append(ip_val)
                if user and user not in lateral_users:
                    lateral_users.append(user)

        if eid == 4648:
            target_server = (fields.get("TargetServerName") or "").strip()
            target_user = (fields.get("TargetUserName") or "").strip()
            if target_server and target_server.lower() not in {"localhost", "127.0.0.1", host.lower()}:
                lateral_signals.add("explicit_credentials_4648")
                findings.append(
                    {
                        "category": "lateral_movement",
                        "type": "explicit_credential_logon_remote",
                        "severity": "medium",
                        "mitre_technique": "T1078",
                        "host": host,
                        "username": user,
                        "target_user": target_user,
                        "target_server": target_server,
                        "detail": f"Đăng nhập bằng thông tin xác thực tường minh (Event 4648): '{user}' -> '{target_user}' tới máy '{target_server}'",
                    }
                )
                mitre.append("T1078")

        if eid in {5140, 5145}:
            share_name = (fields.get("ShareName") or "").lower()
            if any(sh in share_name for sh in _ADMIN_SHARES):
                lateral_signals.add("admin_share_access")
                if ip_val and ip_val not in {"-", "127.0.0.1", "::1"} and ip_val not in lateral_ips:
                    lateral_ips.append(ip_val)
                findings.append(
                    {
                        "category": "lateral_movement",
                        "type": "smb_admin_share_access",
                        "severity": "high",
                        "mitre_technique": "T1021.002",
                        "host": host,
                        "username": user,
                        "share_name": fields.get("ShareName") or "",
                        "ip_address": ip_val,
                        "detail": f"Truy cập SMB Admin Share '{fields.get('ShareName')}' (Event {eid}) từ user '{user}' (IP={ip_val or 'local'})",
                    }
                )
                mitre.append("T1021.002")

        if eid == 7045:
            svc_name = (fields.get("ServiceName") or "").lower()
            img_path = (fields.get("ImagePath") or fields.get("ServiceFileName") or "").lower()
            if any(tok in f"{svc_name} {img_path}" for tok in _LATERAL_SERVICE_TOKENS):
                lateral_signals.add("remote_exec_service_7045")
                findings.append(
                    {
                        "category": "lateral_movement",
                        "type": "psexec_or_smbexec_service_install",
                        "severity": "critical",
                        "mitre_technique": "T1569.002",
                        "host": host,
                        "service_name": fields.get("ServiceName") or "",
                        "image_path": fields.get("ImagePath") or fields.get("ServiceFileName") or "",
                        "detail": f"Cài đặt dịch vụ thực thi từ xa (Event 7045 PsExec/SMBExec): Service='{fields.get('ServiceName')}'",
                    }
                )
                mitre.append("T1569.002")

        # ── 4. Advanced Persistence: WMI Event Subscription (Sysmon 19/20/21) & IFEO Hijack (Sysmon 13) ──
        if eid in {19, 20, 21}:
            wmi_name = fields.get("Name") or fields.get("Consumer") or fields.get("Filter") or ""
            findings.append(
                {
                    "category": "persistence",
                    "type": "wmi_event_subscription_persistence",
                    "severity": "critical",
                    "mitre_technique": "T1546.003",
                    "host": host,
                    "event_id": eid,
                    "artifact": wmi_name[:160],
                    "detail": f"Phát hiện cài cắm WMI Event Subscription (Sysmon Event {eid}): '{wmi_name[:120]}'",
                }
            )
            mitre.append("T1546.003")

        if eid == 13:
            target_obj = fields.get("TargetObject") or ""
            target_lower = target_obj.lower()
            details = fields.get("Details") or ""
            if "image file execution options" in target_lower and (
                "debugger" in target_lower or "silentprocessexit" in target_lower or "monitorprocess" in target_lower
            ):
                findings.append(
                    {
                        "category": "persistence",
                        "type": "ifeo_debugger_hijack",
                        "severity": "critical",
                        "mitre_technique": "T1546.012",
                        "host": host,
                        "target_object": target_obj,
                        "details": details[:160],
                        "detail": f"Phát hiện chiếm quyền thực thi qua IFEO Debugger/SilentProcessExit (Sysmon 13): '{target_obj}' -> '{details[:80]}'",
                    }
                )
                mitre.append("T1546.012")

    # Correlated Lateral Movement Chain summary if >= 2 lateral movement stages co-occur
    lateral_chain_detected = len(lateral_signals) >= 2
    if lateral_chain_detected:
        if "remote_logon_type_10" in lateral_signals:
            mitre.append("T1021.001")
        else:
            mitre.append("T1021.002")

    has_critical = any(f["severity"] == "critical" for f in findings)
    has_high = any(f["severity"] == "high" for f in findings)
    risk_boost = 40 if has_critical or lateral_chain_detected else (30 if has_high else (15 if findings else 0))

    return {
        "skill": "ad_lateral_hunter",
        "events_hunted": len(normalized),
        "findings_count": len(findings),
        "lateral_movement_chain_detected": lateral_chain_detected,
        "lateral_signals": sorted(lateral_signals),
        "lateral_source_ips": lateral_ips,
        "findings": findings[:12],
        "mitre_techniques": list(dict.fromkeys(mitre)),
        "risk_boost": risk_boost,
    }
