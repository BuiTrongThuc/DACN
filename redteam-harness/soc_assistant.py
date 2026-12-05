"""Investigate a local alert JSON file using read-only Ollama SOC tools."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from globalban.ai_agent.local_soc_agent import (
    LocalSOCInvestigationTools,
    LocalSOCReActAgent,
    runtime_hardware_profile,
)


def read_json_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alert", required=True, type=Path, help="Local alert JSON file")
    parser.add_argument(
        "--ioc-feed",
        type=Path,
        help="Optional local JSON object mapping indicators to verdicts",
    )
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

    alert = read_json_object(args.alert)
    threat_intel = read_json_object(args.ioc_feed) if args.ioc_feed else {}
    tools = LocalSOCInvestigationTools(threat_intel=threat_intel)
    agent = LocalSOCReActAgent(
        tools=tools,
        model=args.model,
        base_url=args.ollama_url,
    )
    print("Cấu hình máy:", json.dumps(runtime_hardware_profile(), ensure_ascii=False))
    print(f"AI cục bộ: Ollama / {agent.model} / {agent.base_url}")

    result = agent.investigate(alert)
    for index, step in enumerate(result.steps, start=1):
        print(
            f"[REACT {index}] TOOL {step['tool']} "
            f"args={json.dumps(step['arguments'], ensure_ascii=False)}"
        )
        print(f"[REACT {index}] OBSERVATION {json.dumps(step['observation'], ensure_ascii=False)}")
    print("\n[KẾT LUẬN SOC]")
    print(result.conclusion)


if __name__ == "__main__":
    main()
