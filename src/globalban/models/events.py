"""Authentication event models."""

from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Mapping, TypeAlias

IPAddress: TypeAlias = IPv4Address | IPv6Address


def _parse_powershell_context(text: str) -> dict[str, str]:
    """Parse ``Key = Value`` lines of PowerShell ContextInfo (EventID 4100/4103).

    Only the first ``=`` splits a line, so command lines containing ``=`` survive.
    """
    result: dict[str, str] = {}
    for raw_line in text.splitlines():
        key, sep, value = raw_line.partition("=")
        if not sep:
            continue
        key = key.strip()
        value = value.strip()
        if key and value and key not in result:
            result[key] = value
    return result


@dataclass(frozen=True, slots=True)
class AuthEvent:
    source_ip: IPAddress
    timestamp: datetime
    username: str
    event_type: str
    raw: str = ""

    @property
    def failed(self) -> bool:
        return self.event_type == "failed"


@dataclass(frozen=True, slots=True)
class WindowsEvent:
    timestamp: datetime
    event_id: int
    provider: str
    fields: Mapping[str, str]
    host: str = ""
    raw: str = ""

    @property
    def priority(self) -> str:
        if self.event_id in {4624, 4625, 4648, 4672, 4688, 4698, 4702, 4719, 1102,
                             4720, 4724, 4728, 4732, 4740, 4104, 1, 13, 7045, 1116, 1117}:
            return "P0"
        if self.event_id in {4697, 4700, 4616, 4907, 4722, 4723, 4725, 4726, 4729,
                             4733, 4735, 4738, 4768, 4769, 4771, 4776, 4946, 4947,
                             4948, 4950, 4956, 5025, 5157, 4103, 3, 6, 8, 10, 11,
                             12, 16, 19, 20, 21, 22, 25, 7040, 1149, 21}:
            return "P1"
        return "P2"

    @property
    def event_type(self) -> str:
        return f"windows_event_{self.event_id}"

    @property
    def username(self) -> str:
        return (
            self.fields.get("TargetUserName")
            or self.fields.get("SubjectUserName")
            or self.fields.get("User")
            or self.powershell_context.get("User", "")
        )

    @property
    def powershell_context(self) -> dict[str, str]:
        """Parse PowerShell 4100/4103 ContextInfo ("Host Application = ...")."""
        text = self.fields.get("ContextInfo")
        return _parse_powershell_context(text) if text else {}

    @property
    def source_ip(self) -> IPAddress | None:
        value = (
            self.fields.get("IpAddress")
            or self.fields.get("SourceIp")
            or self.fields.get("SourceAddress")
        )
        if not value or value == "-":
            return None
        try:
            return ip_address(value)
        except ValueError:
            return None

    @property
    def process_id(self) -> str | None:
        return self.fields.get("ProcessId")

    @property
    def parent_process_id(self) -> str | None:
        return self.fields.get("ParentProcessId")

    @property
    def executable(self) -> str | None:
        return self.fields.get("NewProcessName") or self.fields.get("Image")

    @property
    def command_line(self) -> str | None:
        direct = self.fields.get("CommandLine") or self.fields.get("ScriptBlockText")
        if direct:
            return direct
        context_text = self.fields.get("ContextInfo")
        payload = (self.fields.get("Payload") or "").strip()
        if not context_text and not payload:
            return None
        context = _parse_powershell_context(context_text) if context_text else {}
        parts: list[str] = []
        host_app = context.get("Host Application", "")
        if host_app:
            parts.append(host_app)
        elif context_text:
            # ContextInfo bị bản địa hóa/không chuẩn: giữ nguyên văn bản để vẫn chấm điểm được.
            parts.append(" ".join(context_text.split())[:1000])
        command_name = context.get("Command Name", "")
        if command_name and command_name.lower() not in host_app.lower():
            parts.append(f"[Command: {command_name}]")
        if payload:
            parts.append(" ".join(payload.split())[:1000])
        return " | ".join(parts) or None

    @property
    def event_record_id(self) -> str | None:
        return self.fields.get("EventRecordID")
