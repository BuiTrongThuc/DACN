import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from globalban.ai.client import is_local_ai_endpoint


def load_dotenv(path: str | Path | None = None) -> None:
    """Load key-value pairs from .env into os.environ if not already set."""
    if path:
        env_path = Path(path)
    else:
        env_path = Path(".env")
        if not env_path.exists():
            root_env = Path(__file__).resolve().parents[2] / ".env"
            if root_env.exists():
                env_path = root_env
    if not env_path.exists():
        return
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("'\"")
        if key and key not in os.environ and value:
            os.environ[key] = value


@dataclass(frozen=True, slots=True)
class IngestionConfig:
    log_path: str = "/var/log/auth.log"
    poll_interval_seconds: float = 1.0
    source: str = "file"
    log_names: tuple[str, ...] = (
        "Security",
        "System",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-Windows Defender/Operational",
    )


@dataclass(frozen=True, slots=True)
class DetectionConfig:
    window_seconds: int = 300
    failed_attempt_threshold: int = 5
    baseline_path: str | None = "globalban-baseline.json"
    baseline_warmup_events: int = 20
    behavior_state_path: str | None = "globalban-behavior-state.json"


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    allowlist: tuple[str, ...] = ("127.0.0.1", "::1")
    block_private_addresses: bool = True


@dataclass(frozen=True, slots=True)
class ActionsConfig:
    dry_run: bool = True
    firewall_command: tuple[str, ...] = (
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=GlobalBan-AutoBlock-{ip}",
        "dir=in",
        "action=block",
        "remoteip={ip}",
        "enable=yes",
    )
    rollback_command: tuple[str, ...] = (
        "netsh",
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        "name=GlobalBan-AutoBlock-{ip}",
    )


@dataclass(frozen=True, slots=True)
class AuditConfig:
    path: str = "globalban-audit.jsonl"


@dataclass(frozen=True, slots=True)
class AIConfig:
    enabled: bool = False
    provider: str = "ollama"
    base_url: str = "http://localhost:11434/v1"
    model: str = "qwen2.5:7b-instruct"


@dataclass(frozen=True, slots=True)
class HardwareConfig:
    os: str = "Windows 11 64-bit"
    device_model: str = "Laptop Gaming / Workstation (AMD Ryzen 5 7535HS + RTX 2050)"
    cpu: str = "AMD Ryzen 5 7535HS with Radeon Graphics (6 Cores, 12 Threads)"
    ram_gb: int = 16
    gpu: str = "NVIDIA GeForce RTX 2050 Laptop GPU (4GB GDDR6 VRAM + Hybrid DDR5 RAM)"
    local_ai_runtime: str = "Ollama / LM Studio (100% Local Hybrid GPU+RAM Inference, 15-25 tokens/s)"
    open_models: tuple[str, ...] = (
        "qwen2.5:7b-instruct",
        "deepseek-r1:7b",
        "qwen2.5-coder:3b-instruct",
    )


@dataclass(frozen=True, slots=True)
class NotificationsConfig:
    whatsapp_enabled: bool = False


@dataclass(frozen=True, slots=True)
class RemoteIngestConfig:
    enabled: bool = False
    bind_host: str = "0.0.0.0"
    port: int = 8765
    auth_token: str = ""
    block_remote_agent_ip: bool = True


@dataclass(frozen=True, slots=True)
class FileWatcherConfig:
    enabled: bool = True
    poll_interval_seconds: float = 2.0
    watch_dirs: tuple[str, ...] = ()
    ioc_file: str | None = "config/malware_iocs.json"
    sha256_iocs: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AppConfig:
    ingestion: IngestionConfig = field(default_factory=IngestionConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    actions: ActionsConfig = field(default_factory=ActionsConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    ai: AIConfig = field(default_factory=AIConfig)
    hardware: HardwareConfig = field(default_factory=HardwareConfig)
    notifications: NotificationsConfig = field(default_factory=NotificationsConfig)
    remote_ingest: RemoteIngestConfig = field(default_factory=RemoteIngestConfig)
    file_watcher: FileWatcherConfig = field(default_factory=FileWatcherConfig)


def _section(data: dict[str, Any], name: str) -> dict[str, Any]:
    value = data.get(name, {})
    if not isinstance(value, dict):
        raise ValueError(f"Configuration section '{name}' must be a mapping")
    return value


def load_config(path: str | Path) -> AppConfig:
    """Load YAML configuration, validating values rather than silently defaulting."""
    load_dotenv()
    with Path(path).open("r", encoding="utf-8") as file:
        data = yaml.safe_load(file) or {}
    if not isinstance(data, dict):
        raise ValueError("Configuration root must be a mapping")

    ingestion = _section(data, "ingestion")
    detection = _section(data, "detection")
    policy = _section(data, "policy")
    actions = _section(data, "actions")
    audit = _section(data, "audit")
    ai = _section(data, "ai")
    hardware = _section(data, "hardware")
    notifications = _section(data, "notifications")
    remote_ingest = _section(data, "remote_ingest")
    file_watcher = _section(data, "file_watcher")

    config = AppConfig(
        ingestion=IngestionConfig(
            log_path=str(ingestion.get("log_path", "/var/log/auth.log")),
            poll_interval_seconds=float(ingestion.get("poll_interval_seconds", 1.0)),
            source=str(ingestion.get("source", "file")),
            log_names=_string_tuple(
                ingestion.get(
                    "log_names",
                    (
                        "Security",
                        "System",
                        "Microsoft-Windows-PowerShell/Operational",
                        "Microsoft-Windows-Sysmon/Operational",
                        "Microsoft-Windows-Windows Defender/Operational",
                    ),
                ),
                "ingestion.log_names",
            ),
        ),
        detection=DetectionConfig(
            window_seconds=int(detection.get("window_seconds", 300)),
            failed_attempt_threshold=int(detection.get("failed_attempt_threshold", 5)),
            baseline_path=(
                str(detection["baseline_path"])
                if detection.get("baseline_path")
                else None
            ),
            baseline_warmup_events=int(detection.get("baseline_warmup_events", 20)),
            behavior_state_path=(
                str(detection["behavior_state_path"])
                if detection.get("behavior_state_path")
                else None
            ),
        ),
        policy=PolicyConfig(
            allowlist=tuple(policy.get("allowlist", ("127.0.0.1", "::1"))),
            block_private_addresses=_bool_value(
                policy.get("block_private_addresses", True),
                "policy.block_private_addresses",
            ),
        ),
        actions=ActionsConfig(
            dry_run=_bool_value(actions.get("dry_run", True), "actions.dry_run"),
            firewall_command=_string_tuple(
                actions.get(
                    "firewall_command",
                    (
                        "netsh",
                        "advfirewall",
                        "firewall",
                        "add",
                        "rule",
                        "name=GlobalBan-AutoBlock-{ip}",
                        "dir=in",
                        "action=block",
                        "remoteip={ip}",
                        "enable=yes",
                    ),
                ),
                "actions.firewall_command",
            ),
            rollback_command=_string_tuple(
                actions.get(
                    "rollback_command",
                    (
                        "netsh",
                        "advfirewall",
                        "firewall",
                        "delete",
                        "rule",
                        "name=GlobalBan-AutoBlock-{ip}",
                    ),
                ),
                "actions.rollback_command",
            ),
        ),
        audit=AuditConfig(path=str(audit.get("path", "globalban-audit.jsonl"))),
        ai=AIConfig(
            enabled=_bool_value(ai.get("enabled", False), "ai.enabled"),
            provider=str(ai.get("provider", "ollama")),
            base_url=str(ai.get("base_url", "http://localhost:11434/v1")),
            model=str(ai.get("model", "qwen2.5:7b-instruct")),
        ),
        hardware=HardwareConfig(
            os=str(hardware.get("os", "Windows 11 64-bit")),
            device_model=str(hardware.get("device_model", "Laptop Gaming / Workstation (AMD Ryzen 5 7535HS + RTX 2050)")),
            cpu=str(hardware.get("cpu", "AMD Ryzen 5 7535HS with Radeon Graphics (6 Cores, 12 Threads)")),
            ram_gb=int(hardware.get("ram_gb", 16)),
            gpu=str(hardware.get("gpu", "NVIDIA GeForce RTX 2050 Laptop GPU (4GB GDDR6 VRAM + Hybrid DDR5 RAM)")),
            local_ai_runtime=str(hardware.get("local_ai_runtime", "Ollama / LM Studio (100% Local Hybrid GPU+RAM Inference, 15-25 tokens/s)")),
            open_models=_string_tuple(
                hardware.get(
                    "open_models",
                    (
                        "qwen2.5:7b-instruct",
                        "deepseek-r1:7b",
                        "qwen2.5-coder:3b-instruct",
                    ),
                ),
                "hardware.open_models",
            ),
        ),
        notifications=NotificationsConfig(
            whatsapp_enabled=_bool_value(
                notifications.get("whatsapp_enabled", False),
                "notifications.whatsapp_enabled",
            )
        ),
        remote_ingest=RemoteIngestConfig(
            enabled=_bool_value(
                remote_ingest.get("enabled", False),
                "remote_ingest.enabled",
            ),
            bind_host=str(remote_ingest.get("bind_host", "0.0.0.0")),
            port=int(remote_ingest.get("port", 8765)),
            auth_token=str(
                remote_ingest.get("auth_token")
                or os.getenv("GLOBALBAN_INGEST_TOKEN", "")
            ),
            block_remote_agent_ip=_bool_value(
                remote_ingest.get("block_remote_agent_ip", True),
                "remote_ingest.block_remote_agent_ip",
            ),
        ),
        file_watcher=FileWatcherConfig(
            enabled=_bool_value(
                file_watcher.get("enabled", True),
                "file_watcher.enabled",
            ),
            poll_interval_seconds=float(
                file_watcher.get("poll_interval_seconds", 2.0)
            ),
            watch_dirs=_string_tuple(
                file_watcher.get("watch_dirs", ()),
                "file_watcher.watch_dirs",
            ),
            ioc_file=(
                str(file_watcher["ioc_file"])
                if file_watcher.get("ioc_file")
                else ("config/malware_iocs.json" if "ioc_file" not in file_watcher else None)
            ),
            sha256_iocs=_string_tuple(
                file_watcher.get("sha256_iocs", ()),
                "file_watcher.sha256_iocs",
            ),
        ),
    )
    if config.ingestion.poll_interval_seconds <= 0:
        raise ValueError("ingestion.poll_interval_seconds must be greater than zero")
    if config.ingestion.source not in {"file", "windows_event_log"}:
        raise ValueError("ingestion.source must be 'file' or 'windows_event_log'")
    if not 1 <= config.remote_ingest.port <= 65535:
        raise ValueError("remote_ingest.port must be between 1 and 65535")
    if config.detection.window_seconds <= 0:
        raise ValueError("detection.window_seconds must be greater than zero")
    if config.detection.failed_attempt_threshold <= 0:
        raise ValueError("detection.failed_attempt_threshold must be greater than zero")
    if config.detection.baseline_warmup_events <= 0:
        raise ValueError("detection.baseline_warmup_events must be greater than zero")
    if not config.actions.firewall_command:
        raise ValueError("actions.firewall_command cannot be empty")
    if not is_local_ai_endpoint(config.ai.base_url):
        raise ValueError(
            "ai.base_url must be a local Ollama (http://localhost:11434/v1) or LM Studio (http://localhost:1234/v1) endpoint; cloud APIs are not allowed"
        )
    return config


def _string_tuple(value: Any, name: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or not all(
        isinstance(item, str) and item for item in value
    ):
        raise ValueError(f"{name} must be a sequence of non-empty strings")
    return tuple(value)


def _bool_value(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value
