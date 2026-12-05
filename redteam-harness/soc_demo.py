"""Replay a harmless abnormal-process event through the monitor and local SOC agent."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from attack_simulator.core.engine import BuiltinGlobalBanEngine
from attack_simulator.core.xml_utils import ParsedWinEvent
from globalban.ai_agent.local_soc_agent import (
    LocalSOCInvestigationTools,
    LocalSOCReActAgent,
    runtime_hardware_profile,
)

DEMO_IP = "203.0.113.42"


def build_demo_events() -> list[ParsedWinEvent]:
    now = datetime.now(timezone.utc)
    return [
        ParsedWinEvent(
            provider="Microsoft-Windows-Security-Auditing",
            computer="WIN-LAB-DEMO",
            event_id=4688,
            timestamp=now,
            data={
                "TargetUserName": "demo-user",
                "NewProcessName": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "ParentProcessName": r"C:\Windows\explorer.exe",
                "ProcessId": "4242",
                "CommandLine": (
                    "powershell.exe -EncodedCommand [REDACTED-DEMO-PAYLOAD] "
                    f"-Server {DEMO_IP}"
                ),
            },
        ),
    ]


def make_demo_agent(model: str, base_url: str) -> LocalSOCReActAgent:
    event_records = [
        {
            "time": event.timestamp.isoformat(),
            "event_id": event.event_id,
            "provider": event.provider,
            "computer": event.computer,
            "fields": event.data,
        }
        for event in build_demo_events()
    ]
    tools = LocalSOCInvestigationTools(
        threat_intel={
            DEMO_IP: {
                "verdict": "demo-only reference indicator; not a real threat-intel IOC",
                "source": "local demo fixture",
            },
        },
        process_provider=lambda: [
            {"image": "explorer.exe", "pid": "1200", "note": "demo fixture"},
            {
                "image": "powershell.exe",
                "pid": "4242",
                "parent": "explorer.exe",
                "note": "demo fixture; encoded command is redacted",
            },
        ],
        event_provider=lambda log_name, event_id, minutes, max_results: [
            event
            for event in event_records
            if event_id is None or event["event_id"] == event_id
        ][:max_results],
    )
    return LocalSOCReActAgent(
        tools=tools,
        model=model,
        base_url=base_url,
    )


def run_demo(model: str, base_url: str) -> None:
    print("Cấu hình máy:", json.dumps(runtime_hardware_profile(), ensure_ascii=False))
    print(f"AI cục bộ: Ollama / {model} / {base_url}")
    print("Demo dùng telemetry fixture an toàn, không thực thi lệnh hay kết nối IP.")

    monitor = BuiltinGlobalBanEngine()
    events = build_demo_events()
    alerts: list[dict[str, Any]] = []
    for event in events:
        print(f"[LIVE MONITOR] Nhận Event {event.event_id} từ {event.computer}")
        for signal in monitor.process_event(event):
            alerts.append(signal)
            print(f"[LIVE MONITOR] CẢNH BÁO {signal['rule_id']}: {signal['explanation']}")

    if not alerts:
        raise RuntimeError("The live monitor did not produce an alert from the demo event")

    incident = {
        "host": events[0].computer,
        "username": events[0].username,
        "event_id": events[0].event_id,
        "process": events[0].data["NewProcessName"],
        "command_line": events[0].data["CommandLine"],
        "candidate_indicators": [DEMO_IP],
        "monitor_alerts": alerts,
        "telemetry_note": "All event and process results are demo fixtures.",
    }
    print("\n[SOC AGENT] Mô hình cục bộ bắt đầu tự chọn công cụ điều tra...")
    result = make_demo_agent(model, base_url).investigate(incident)
    for index, step in enumerate(result.steps, start=1):
        print(
            f"[REACT {index}] TOOL {step['tool']} "
            f"args={json.dumps(step['arguments'], ensure_ascii=False)}"
        )
        print(f"[REACT {index}] OBSERVATION {json.dumps(step['observation'], ensure_ascii=False)}")
    print("\n[KẾT LUẬN SOC]")
    print(result.conclusion)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--model",
        default=os.environ.get("OLLAMA_MODEL", "qwen2.5:3b"),
        help="Local Ollama model (default: qwen2.5:3b)",
    )
    parser.add_argument(
        "--ollama-url",
        default=os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"),
        help="Local Ollama URL; remote hosts are rejected",
    )
    args = parser.parse_args()
    run_demo(args.model, args.ollama_url)


if __name__ == "__main__":
    main()
