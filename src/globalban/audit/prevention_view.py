"""Cybersecurity Prevention Playbook, Evidence Loader, and Windows Firewall Inspector.

Provides structured visibility into *whether* GlobalBan prevented a threat and
*exactly how* it prevented it (detection trigger -> policy gate -> OS enforcement
command -> verification & rollback).
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from globalban.agent.router import MITRE_TECHNIQUE_NAMES


@dataclass(frozen=True, slots=True)
class PreventionMechanismSpec:
    action_type: str
    title_vi: str
    short_label: str
    layer: str
    trigger_events: str
    mitre_examples: str
    command_template: str
    how_it_stops: str
    safety_guardrail: str
    rollback_hint: str


PREVENTION_MECHANISMS: tuple[PreventionMechanismSpec, ...] = (
    PreventionMechanismSpec(
        action_type="block_ip",
        title_vi="Chặn IP trên Windows Defender Firewall",
        short_label="Firewall IP Block",
        layer="Tầng mạng (Network / L3-L4)",
        trigger_events="Event 4625 (Brute Force / Spray), Sysmon 3, 5156, SMB 5140/5145",
        mitre_examples="T1110.001, T1110.003, T1021.002, T1071.001",
        command_template="netsh advfirewall firewall add rule name=GlobalBan-AutoBlock-<IP> dir=in action=block remoteip=<IP> enable=yes",
        how_it_stops="Chèn rule chặn chiều vào (Inbound Block) ngay trên Windows Defender Firewall để cắt đứt toàn bộ kết nối từ IP nguồn tấn công.",
        safety_guardrail="Đi qua PolicyGate + PolicyGuard: kiểm tra Allowlist (127.0.0.1, ::1, gateway), chặn private IP có kiểm soát, chống tự khóa (Self-DoS).",
        rollback_hint="netsh advfirewall firewall delete rule name=GlobalBan-AutoBlock-<IP> (hỗ trợ RollbackManager có TTL).",
    ),
    PreventionMechanismSpec(
        action_type="terminate_process",
        title_vi="Chấm dứt tiến trình độc hại theo đúng PID",
        short_label="Kill Process (PID)",
        layer="Tầng tiến trình (Endpoint / Process)",
        trigger_events="Event 4688, Sysmon 1, PowerShell 4104 (Encoded / LOLBin / High Entropy)",
        mitre_examples="T1059.001, T1059.003, T1218.011, T1003.001",
        command_template="taskkill /F /PID <PID>",
        how_it_stops="Buộc dừng ngay tiến trình độc hại theo đúng Process ID (PID) trước khi payload hoàn tất giải mã, tải mã độc hoặc đọc bộ nhớ LSASS.",
        safety_guardrail="Bảo vệ danh sách tiến trình lõi Windows (lsass.exe, svchost.exe, csrss.exe, explorer.exe...) và CẤM dùng /IM hàng loạt khi thiếu PID.",
        rollback_hint="Tiến trình đã chấm dứt không thể hoàn tác trực tiếp; kiểm tra cây tiến trình cha-con và sự kiện Sysmon liên quan.",
    ),
    PreventionMechanismSpec(
        action_type="disable_scheduled_task",
        title_vi="Xóa Scheduled Task bám trụ",
        short_label="Delete Task",
        layer="Tầng duy trì bám trụ (Persistence)",
        trigger_events="Event 4698, 4702 hoặc lệnh schtasks /create bất thường",
        mitre_examples="T1053.005 (Scheduled Task Persistence)",
        command_template="schtasks /Delete /TN <TaskName> /F",
        how_it_stops="Gỡ bỏ tác vụ định kỳ trái phép khỏi Windows Task Scheduler để ngăn mã độc tự kích hoạt lại sau khi khởi động máy.",
        safety_guardrail="Chỉ nhắm đúng TaskName trích xuất từ trường XML sự kiện hoặc tham số /TN của dòng lệnh phát hiện.",
        rollback_hint="Khôi phục từ bản sao lưu XML tác vụ (nếu là tác vụ quản trị hợp lệ) qua schtasks /Create.",
    ),
    PreventionMechanismSpec(
        action_type="disable_service",
        title_vi="Dừng Windows Service lạ vừa cài đặt",
        short_label="Stop Service",
        layer="Tầng dịch vụ hệ thống (Service)",
        trigger_events="System Event 7045 (New Service Installed) / sc create",
        mitre_examples="T1543.003 (Windows Service Creation)",
        command_template="sc.exe stop <ServiceName>",
        how_it_stops="Gửi tín hiệu dừng ngay lập tức tới Service mới cài đặt bất thường để cắt chuỗi thực thi quyền SYSTEM.",
        safety_guardrail="Trích xuất đúng ServiceName từ sự kiện 7045, ghi nhật ký kiểm toán SHA-256 trước và sau xử lý.",
        rollback_hint="sc.exe start <ServiceName> nếu xác minh dịch vụ hợp lệ.",
    ),
    PreventionMechanismSpec(
        action_type="disable_user_account",
        title_vi="Khóa tài khoản leo thang đặc quyền",
        short_label="Lock Account",
        layer="Tầng định danh (Identity / AD)",
        trigger_events="Event 4720 (User Created), 4728 / 4732 (Added to Privileged Group)",
        mitre_examples="T1136 (Create Account), T1098 (Account Manipulation)",
        command_template="net user <Username> /active:no",
        how_it_stops="Vô hiệu hóa ngay tài khoản vừa bị tạo hoặc nâng quyền trái phép để kẻ tấn công không thể dùng lại tài khoản đó đăng nhập.",
        safety_guardrail="Không bao giờ khóa tài khoản hệ thống/lõi (SYSTEM, Administrator, Local Service, Network Service...).",
        rollback_hint="net user <Username> /active:yes để mở lại tài khoản sau khi xác minh.",
    ),
    PreventionMechanismSpec(
        action_type="containment_alert",
        title_vi="Cô lập phiên an toàn & Khóa bằng chứng",
        short_label="Safe Containment",
        layer="Tầng kiểm soát an toàn (Anti-Self-DoS)",
        trigger_events="PowerShell 4104 / Sự kiện rủi ro >= 60 khi log chưa cung cấp PID cụ thể",
        mitre_examples="T1059.001, T1070.001, T1562.002",
        command_template="Ghi nhận cô lập phiên + niêm phong chuỗi băm SHA-256 (không dùng taskkill /IM)",
        how_it_stops="Ngăn giết nhầm tiến trình hệ thống khi thiếu PID, đồng thời đẩy cảnh báo ưu tiên cao (HIGH/CRITICAL) và niêm phong bằng chứng vào chuỗi băm SHA-256.",
        safety_guardrail="Áp dụng nguyên tắc Fail-Safe / Anti-Self-DoS: chỉ leo thang sang hành động phá hủy khi có định danh mục tiêu chính xác.",
        rollback_hint="Không làm thay đổi trạng thái hệ điều hành; vận hành viên xem bằng chứng và phê duyệt hành động bổ sung nếu cần.",
    ),
)

MECHANISM_BY_TYPE: dict[str, PreventionMechanismSpec] = {
    spec.action_type: spec for spec in PREVENTION_MECHANISMS
}

# Event names in globalban-audit.jsonl that represent prevention or rollback actions
_AUDIT_PREVENTION_EVENTS = frozenset(
    {
        "autonomous_prevention_executed",
        "ip_blocked",
        "block_dry_run",
        "ip_rollback_executed",
        "e2e_live_firewall_block_verified",
        "e2e_live_firewall_rollback_verified",
        "policy_rejected",
    }
)


@dataclass(frozen=True, slots=True)
class PreventionEvidence:
    timestamp: str
    event_name: str
    action_type: str
    mechanism_label: str
    mode_category: str  # "live", "dry_run", "rollback", "rejected"
    status_badge: str
    target: str
    host: str
    username: str
    event_id: str
    score: int
    mitre_attack: tuple[str, ...]
    command: tuple[str, ...]
    reason: str
    message: str
    location: str
    source_file: str
    record_hash: str
    rule_name: str
    approved: bool | None


def _classify_mode(
    event_name: str,
    action_type: str,
    status: str,
    dry_run_flag: Any,
) -> tuple[str, str]:
    ev = event_name.lower()
    st = status.lower()
    at = action_type.lower()

    if "rollback" in ev or at == "rollback_ip":
        if dry_run_flag is True or "dry_run" in st:
            return "rollback", "↩ ROLLBACK (DRY-RUN)"
        return "rollback", "↩ ĐÃ HOÀN TÁC (ROLLBACK)"
    if st == "rejected" or "rejected" in ev:
        return "rejected", "⛔ TỪ CHỐI (POLICY GATE)"
    if (
        ev in {"ip_blocked", "e2e_live_firewall_block_verified"}
        or st in {"executed", "blocked"}
        or dry_run_flag is False
    ):
        if "verified" in ev:
            return "live", "✅ ĐÃ CHẶN THẬT (ĐÃ KIỂM CHỨNG)"
        return "live", "🛡️ ĐÃ CHẶN THẬT (LIVE)"
    return "dry_run", "🧪 MÔ PHỎNG AN TOÀN (DRY-RUN)"


def _mechanism_label(action_type: str) -> str:
    if action_type == "rollback_ip":
        return "Hoàn tác Rule Firewall (Rollback)"
    spec = MECHANISM_BY_TYPE.get(action_type)
    return spec.short_label if spec else (action_type or "containment")


def _normalize_command(raw_cmd: Any) -> tuple[str, ...]:
    if isinstance(raw_cmd, (list, tuple)):
        return tuple(str(x) for x in raw_cmd if str(x))
    if isinstance(raw_cmd, str) and raw_cmd.strip():
        return (raw_cmd.strip(),)
    return ()


def _normalize_mitre(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, (list, tuple)):
        return tuple(dict.fromkeys(str(x).strip() for x in raw if str(x).strip()))
    if isinstance(raw, str) and raw.strip():
        return (raw.strip(),)
    return ()


def _parse_audit_record(rec: dict[str, Any], source_file: str) -> PreventionEvidence | None:
    event_name = str(rec.get("event", "")).strip()
    action_type = str(rec.get("action_type", "")).strip()
    if event_name not in _AUDIT_PREVENTION_EVENTS and not action_type:
        return None
    if not action_type:
        if "rollback" in event_name:
            action_type = "rollback_ip"
        elif "block" in event_name:
            action_type = "block_ip"
        else:
            action_type = "containment_alert"

    status_raw = str(rec.get("status", "")).strip()
    dry_run_flag = rec.get("dry_run")
    mode_cat, badge = _classify_mode(event_name, action_type, status_raw, dry_run_flag)

    target = str(rec.get("target") or rec.get("source_network") or "-").strip()
    host = str(rec.get("host") or "-").strip()
    username = str(rec.get("username") or "-").strip()
    raw_eid = rec.get("event_id") or rec.get("event_ids") or "-"
    event_id = str(raw_eid)
    try:
        score = int(rec.get("score") or 0)
    except (TypeError, ValueError):
        score = 0
    command = _normalize_command(rec.get("command"))
    rule_name = str(rec.get("rule_name") or "").strip()
    if not rule_name and action_type in {"block_ip", "rollback_ip"} and target and target != "-":
        rule_name = f"GlobalBan-AutoBlock-{target}"

    location = str(
        rec.get("location")
        or f"{host} | User: {username} | EventID: {event_id}"
    )
    approved_val = rec.get("approved")
    approved = bool(approved_val) if isinstance(approved_val, bool) else None

    return PreventionEvidence(
        timestamp=str(rec.get("timestamp", "-"))[:19].replace("T", " "),
        event_name=event_name or "prevention",
        action_type=action_type,
        mechanism_label=_mechanism_label(action_type),
        mode_category=mode_cat,
        status_badge=badge,
        target=target,
        host=host,
        username=username,
        event_id=event_id,
        score=score,
        mitre_attack=_normalize_mitre(rec.get("mitre_attack")),
        command=command,
        reason=str(rec.get("reason") or "").strip(),
        message=str(rec.get("message") or "").strip(),
        location=location,
        source_file=source_file,
        record_hash=str(rec.get("record_hash") or "").strip(),
        rule_name=rule_name,
        approved=approved,
    )


def load_prevention_evidence(
    audit_path: Path,
    live_alerts_path: Path | None = None,
    *,
    limit: int = 400,
) -> list[PreventionEvidence]:
    """Load and normalize prevention & rollback evidence, newest first."""
    items: list[PreventionEvidence] = []
    seen_keys: set[tuple[str, str, str, str]] = set()

    if audit_path.exists():
        try:
            lines = audit_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        for line in lines:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict):
                continue
            item = _parse_audit_record(rec, audit_path.name)
            if item is None:
                continue
            dedup = (item.timestamp[:16], item.action_type, item.target, item.event_name)
            seen_keys.add(dedup)
            items.append(item)

    if live_alerts_path is not None and live_alerts_path.exists():
        try:
            lines = live_alerts_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        for line in lines:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict) or rec.get("event") != "LIVE_ALERT":
                continue
            ts = str(rec.get("timestamp", "-"))[:19].replace("T", " ")
            score = int(rec.get("score") or 0)
            host = str(rec.get("host") or "-")
            username = str(rec.get("username") or "-")
            eids = str(rec.get("event_ids") or "-")
            mitre = _normalize_mitre(rec.get("mitre_attack"))
            for act in rec.get("prevention_actions") or []:
                if not isinstance(act, dict):
                    continue
                act_type = str(act.get("action_type") or "containment_alert")
                target = str(act.get("target") or "-")
                dedup = (ts[:16], act_type, target, "autonomous_prevention_executed")
                if dedup in seen_keys:
                    continue
                seen_keys.add(dedup)
                mode_cat, badge = _classify_mode(
                    "LIVE_ALERT",
                    act_type,
                    str(act.get("status") or ""),
                    None,
                )
                items.append(
                    PreventionEvidence(
                        timestamp=ts,
                        event_name="LIVE_ALERT",
                        action_type=act_type,
                        mechanism_label=_mechanism_label(act_type),
                        mode_category=mode_cat,
                        status_badge=badge,
                        target=target,
                        host=str(act.get("host") or host),
                        username=str(act.get("username") or username),
                        event_id=str(act.get("event_id") or eids),
                        score=score,
                        mitre_attack=_normalize_mitre(act.get("mitre_attack")) or mitre,
                        command=_normalize_command(act.get("command")),
                        reason=str(act.get("reason") or " ; ".join(rec.get("reasons") or [])),
                        message=str(act.get("message") or ""),
                        location=str(act.get("location") or f"{host} | User: {username} | EID: {eids}"),
                        source_file=live_alerts_path.name,
                        record_hash="",
                        rule_name=f"GlobalBan-AutoBlock-{target}" if act_type == "block_ip" else "",
                        approved=None,
                    )
                )

    items.sort(key=lambda x: x.timestamp, reverse=True)
    return items[:limit]


def summarize_prevention_evidence(items: Iterable[PreventionEvidence]) -> dict[str, int]:
    counts = {
        "total": 0,
        "live": 0,
        "dry_run": 0,
        "rollback": 0,
        "rejected": 0,
        "block_ip": 0,
        "terminate_process": 0,
        "persistence": 0,
        "containment": 0,
    }
    for item in items:
        counts["total"] += 1
        if item.mode_category in counts:
            counts[item.mode_category] += 1
        if item.action_type == "block_ip":
            counts["block_ip"] += 1
        elif item.action_type == "terminate_process":
            counts["terminate_process"] += 1
        elif item.action_type in {"disable_scheduled_task", "disable_service", "disable_user_account"}:
            counts["persistence"] += 1
        elif item.action_type == "containment_alert":
            counts["containment"] += 1
    return counts


def format_prevention_explanation(item: PreventionEvidence) -> str:
    """Build a 4-step cybersecurity forensic breakdown showing HOW GlobalBan prevented the threat."""
    spec = MECHANISM_BY_TYPE.get(item.action_type)
    cmd_str = " ".join(item.command) if item.command else "(Không có lệnh OS trực tiếp)"
    mitre_lines = (
        ", ".join(
            f"{tid} ({MITRE_TECHNIQUE_NAMES[tid]})" if tid in MITRE_TECHNIQUE_NAMES else tid
            for tid in item.mitre_attack
        )
        if item.mitre_attack
        else "Chưa gắn mã MITRE cụ thể"
    )

    if item.mode_category == "live":
        execution_explain = (
            "ĐÃ THỰC THI THẬT TRÊN HỆ ĐIỀU HÀNH WINDOWS (dry_run=false). "
            "Lệnh ngăn chặn đã tác động trực tiếp xuống hệ thống và trả kết quả xác nhận."
        )
    elif item.mode_category == "rollback":
        execution_explain = (
            "HÀNH ĐỘNG HOÀN TÁC (ROLLBACK) ĐÃ ĐƯỢC THỰC HIỆN để gỡ bỏ rule chặn trước đó "
            "và khôi phục kết nối về trạng thái ban đầu."
        )
    elif item.mode_category == "rejected":
        execution_explain = (
            "POLICY GATE ĐÃ CHẶN LỆNH TRƯỚC KHI THỰC THI (Anti-Self-DoS / Allowlist Protection) "
            "để bảo vệ địa chỉ tin cậy hoặc hạ tầng nội bộ."
        )
    else:
        execution_explain = (
            "CHẾ ĐỘ AN TOÀN (dry_run=true): Hệ thống đã phát hiện, lập kế hoạch phản ứng và sinh đúng câu lệnh OS, "
            "nhưng CHƯA thực thi thật để tránh gián đoạn ngoài ý muốn. Bật công tắc LIVE (chạy quyền Admin) để chặn thật."
        )

    mechanism_desc = (
        spec.how_it_stops
        if spec
        else (
            "Xóa rule chặn tương ứng trên Windows Defender Firewall để khôi phục lưu lượng hợp lệ."
            if item.action_type == "rollback_ip"
            else "Ghi nhận cô lập hành vi bất thường và niêm phong bằng chứng vào nhật ký kiểm toán."
        )
    )
    guardrail_desc = (
        spec.safety_guardrail
        if spec
        else "Yêu cầu xác nhận vận hành viên (Human-in-the-Loop) và ghi vết đầy đủ vào audit log."
    )
    if item.action_type == "block_ip" and item.rule_name:
        verify_cmd = f'netsh advfirewall firewall show rule name="{item.rule_name}"'
        rollback_cmd = f'netsh advfirewall firewall delete rule name="{item.rule_name}"'
    elif spec is not None:
        verify_cmd = f"Kiểm tra chuỗi băm SHA-256 trong {item.source_file}"
        rollback_cmd = spec.rollback_hint
    else:
        verify_cmd = f"Kiểm tra bản ghi trong {item.source_file}"
        rollback_cmd = "Không yêu cầu hoàn tác bổ sung."

    hash_display = item.record_hash if item.record_hash else "(Bản ghi từ luồng live alert / trước khi bật hash chain)"

    lines = [
        f"═══ HỒ SƠ PHÂN TÍCH NGĂN CHẶN (FORENSIC PREVENTION BREAKDOWN) ═══",
        f"Trạng thái   : {item.status_badge}",
        f"Thời gian    : {item.timestamp}  |  Nguồn log: {item.source_file} ({item.event_name})",
        "",
        "【BƯỚC 1 — PHÁT HIỆN & NGỮ CẢNH BẤT THƯỜNG (DETECTION)】",
        f"• Vị trí      : {item.location}",
        f"• Điểm rủi ro : {item.score}/100  |  Event ID: {item.event_id}",
        f"• MITRE ATT&CK: {mitre_lines}",
        f"• Lý do chặn  : {item.reason or item.message or 'Phát hiện chuỗi hành vi lệch khỏi UEBA Baseline / Luật Sigma'}",
        "",
        "【BƯỚC 2 — CỔNG CHÍNH SÁCH & BẢO VỆ AN TOÀN (POLICY GATE)】",
        f"• Kết quả thực thi : {execution_explain}",
        f"• Cơ chế chống lỗi : {guardrail_desc}",
        "",
        "【BƯỚC 3 — CÁCH THỨC NGĂN CHẶN CỤ THỂ (HOW IT BLOCKED)】",
        f"• Loại cơ chế : {spec.title_vi if spec else item.mechanism_label} [{item.action_type}]",
        f"• Tầng bảo vệ : {spec.layer if spec else 'Tầng Firewall / Hệ thống'}",
        f"• Mục tiêu    : {item.target}",
        f"• Nguyên lý   : {mechanism_desc}",
        f"• Lệnh OS     : {cmd_str}",
        f"• Phản hồi OS : {item.message or 'Đã ghi nhận'}",
        "",
        "【BƯỚC 4 — KIỂM CHỨNG & KHÔI PHỤC (VERIFICATION & ROLLBACK)】",
        f"• Lệnh kiểm chứng : {verify_cmd}",
        f"• Hướng hoàn tác  : {rollback_cmd}",
        f"• SHA-256 Audit   : {hash_display}",
    ]
    return "\n".join(lines)


def parse_netsh_firewall_rules(raw_output: str, *, prefix: str = "GlobalBan-") -> list[dict[str, str]]:
    """Parse `netsh advfirewall firewall show rule name=all` output for rules matching prefix."""
    rules: list[dict[str, str]] = []
    current: dict[str, str] = {}

    def _flush() -> None:
        name = current.get("Rule Name", "")
        if name and name.lower().startswith(prefix.lower()):
            rules.append(
                {
                    "name": name,
                    "enabled": current.get("Enabled", "-"),
                    "direction": current.get("Direction", "-"),
                    "action": current.get("Action", "-"),
                    "remote_ip": current.get("RemoteIP", "-"),
                    "profiles": current.get("Profiles", "-"),
                }
            )

    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("---"):
            continue
        match = re.match(r"^([^:]+):\s*(.*)$", line)
        if not match:
            continue
        key = match.group(1).strip()
        val = match.group(2).strip()
        if key == "Rule Name":
            if current:
                _flush()
            current = {"Rule Name": val}
        elif current:
            current[key] = val
    if current:
        _flush()
    return rules


def inspect_active_windows_firewall_rules(
    *, prefix: str = "GlobalBan-", timeout_seconds: float = 10.0
) -> tuple[bool, list[dict[str, str]], str]:
    """Read-only check of real Windows Defender Firewall rules created by GlobalBan."""
    if sys.platform != "win32":
        return False, [], "Chỉ hỗ trợ kiểm tra trực tiếp Windows Defender Firewall trên Windows."
    try:
        completed = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_seconds,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, [], f"Không thể truy vấn netsh advfirewall: {exc}"

    output = completed.stdout or ""
    if completed.returncode != 0 and not output.strip():
        err = (completed.stderr or "").strip() or f"exit code {completed.returncode}"
        return False, [], f"netsh trả về lỗi: {err}"

    rules = parse_netsh_firewall_rules(output, prefix=prefix)
    if not rules:
        return True, [], f"Hiện không có rule '{prefix}*' nào đang chặn trên Windows Defender Firewall (hệ thống sạch / đang ở chế độ Safe Dry-Run hoặc đã Rollback)."
    return True, rules, f"Phát hiện {len(rules)} rule '{prefix}*' đang hoạt động trên Windows Defender Firewall."
