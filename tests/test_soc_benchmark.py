from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "redteam-harness"))

from globalban.ai_agent.explainer_agent import ExplainerAgent
from globalban.ai_agent.local_soc_agent import (
    LocalSOCInvestigationTools,
    LocalSOCReActAgent,
)
from globalban.baseline.entity_profiler import EntityProfiler
from globalban.detector.ueba_scorer import UEBAScorer
from globalban.evaluation.sigma_benchmark import SigmaBenchmark
from globalban.ingestion.evtx import _parse_event_xml
from attack_simulator.core.engine import BuiltinGlobalBanEngine
from soc_demo import build_demo_events
from run_campaign import is_allowed_target_ip


def event(
    *,
    username: str,
    timestamp: datetime,
    image: str,
    command_line: str = "",
    parent: str = "explorer.exe",
) -> dict:
    return {
        "event_id": 4688,
        "timestamp": timestamp,
        "host": "LAB-HOST",
        "username": username,
        "fields": {
            "Image": image,
            "NewProcessName": image,
            "ParentImage": parent,
            "CommandLine": command_line,
        },
    }


class SOCBenchmarkTests(unittest.TestCase):
    def test_target_ip_is_limited_to_the_blue_lab_subnet(self) -> None:
        self.assertTrue(is_allowed_target_ip("192.168.52.136"))
        self.assertTrue(is_allowed_target_ip("127.0.0.1"))
        self.assertFalse(is_allowed_target_ip("192.168.17.1"))
        self.assertFalse(is_allowed_target_ip("192.168.invalid"))
        self.assertFalse(is_allowed_target_ip("8.8.8.8"))

    def test_evtx_record_parser_preserves_detection_fields(self) -> None:
        event_record = _parse_event_xml(
            """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <Provider Name="Microsoft-Windows-Security-Auditing"/>
                <EventID>4688</EventID>
                <TimeCreated SystemTime="2026-12-01T10:00:00Z"/>
                <Computer>LAB-HOST</Computer>
              </System>
              <EventData>
                <Data Name="SubjectUserName">LAB\\user_dev</Data>
                <Data Name="NewProcessName">powershell.exe</Data>
                <Data Name="CommandLine">Get-Process</Data>
              </EventData>
            </Event>"""
        )
        self.assertEqual(event_record.event_id, 4688)
        self.assertEqual(event_record.provider, "Microsoft-Windows-Security-Auditing")
        self.assertEqual(event_record.host, "LAB-HOST")
        self.assertEqual(event_record.username, "user_dev")
        self.assertEqual(event_record.fields["CommandLine"], "Get-Process")

    def test_demo_event_triggers_the_live_monitor(self) -> None:
        monitor = BuiltinGlobalBanEngine()
        alerts = [
            alert
            for demo_event in build_demo_events()
            for alert in monitor.process_event(demo_event)
        ]
        self.assertIn("OBFUSCATED-COMMAND-LINE", [alert["rule_id"] for alert in alerts])

    def test_compares_all_three_detectors_without_label_based_shortcuts(self) -> None:
        profiler = EntityProfiler()
        profiler.fit([
            event(
                username="user_dev",
                timestamp=datetime(2026, 12, 1, 10),
                image="powershell.exe",
                parent="explorer.exe",
            ),
            event(
                username="user_office",
                timestamp=datetime(2026, 12, 1, 10),
                image="explorer.exe",
                parent="userinit.exe",
            ),
        ])
        benchmark = SigmaBenchmark(
            profiler,
            UEBAScorer(profiler, threshold=60),
            ExplainerAgent(),
        )
        cases = [
            {
                "case_id": "benign-dev-command",
                "is_malicious": False,
                "host": "LAB-HOST",
                "username": "user_dev",
            },
            {
                "case_id": "off-hours-context-deviation",
                "is_malicious": True,
                "host": "LAB-HOST",
                "username": "user_office",
            },
            {
                "case_id": "encoded-command",
                "is_malicious": True,
                "host": "LAB-HOST",
                "username": "user_dev",
            },
        ]
        events = {
            "benign-dev-command": [
                event(
                    username="user_dev",
                    timestamp=datetime(2026, 12, 2, 10),
                    image="powershell.exe",
                    command_line="Get-Process",
                )
            ],
            "off-hours-context-deviation": [
                event(
                    username="user_office",
                    timestamp=datetime(2026, 12, 2, 2),
                    image="unknown.exe",
                    parent="unusual-parent.exe",
                )
            ],
            "encoded-command": [
                event(
                    username="user_dev",
                    timestamp=datetime(2026, 12, 2, 10),
                    image="powershell.exe",
                    command_line="powershell.exe -EncodedCommand redacted",
                )
            ],
        }

        results = benchmark.run_benchmark(cases, events)

        self.assertEqual(results["sigma_metrics"]["fp"], 1)
        self.assertEqual(results["ueba_metrics"]["tp"], 1)
        self.assertEqual(results["ueba_metrics"]["fn"], 1)
        self.assertEqual(results["combined_metrics"]["tp"], 2)
        self.assertEqual(results["combined_metrics"]["fp"], 1)
        self.assertEqual(
            results["missed_by_sigma_caught_by_ueba"],
            ["off-hours-context-deviation"],
        )
        self.assertEqual(
            results["missed_by_ueba_caught_by_sigma"],
            ["encoded-command"],
        )
        self.assertTrue(all(
            "mean_detection_time_ms" in results[key]
            for key in ("sigma_metrics", "ueba_metrics", "combined_metrics")
        ))
        with tempfile.TemporaryDirectory() as temporary_directory:
            report_path = Path(temporary_directory) / "comparison.md"
            benchmark.export_markdown_report(results, report_path)
            report = report_path.read_text(encoding="utf-8")
        self.assertIn("Sigma + UEBA (OR)", report)
        self.assertIn("Thời gian phát hiện TB/ca (ms)", report)
        self.assertIn("off-hours-context-deviation", report)
        self.assertIn("encoded-command", report)

    def test_local_tools_validate_arguments_and_use_local_intel_only(self) -> None:
        tools = LocalSOCInvestigationTools(
            threat_intel={"203.0.113.42": {"verdict": "demo fixture"}},
            process_provider=lambda: [{"image": "powershell.exe"}],
            event_provider=lambda log, event_id, minutes, maximum: [
                {"event_id": event_id, "log": log}
            ],
        )
        self.assertEqual(
            tools.execute("lookup_local_threat_intel", {"indicator": "203.0.113.42"})[
                "verdict"
            ],
            {"verdict": "demo fixture"},
        )
        self.assertEqual(
            tools.execute(
                "collect_recent_events",
                {
                    "log_name": "Security",
                    "event_id": 4688,
                    "minutes": 5,
                    "max_results": 10,
                },
            )["count"],
            1,
        )
        with self.assertRaises(ValueError):
            tools.execute(
                "collect_recent_events",
                {
                    "log_name": "arbitrary",
                    "event_id": 4688,
                    "minutes": 5,
                    "max_results": 10,
                },
            )
        with self.assertRaises(ValueError):
            LocalSOCReActAgent(base_url="https://example.com")

    def test_local_agent_selects_tools_in_multiple_rounds(self) -> None:
        tools = LocalSOCInvestigationTools(
            threat_intel={"203.0.113.42": {"verdict": "demo fixture"}},
            process_provider=lambda: [{"image": "powershell.exe"}],
        )
        agent = LocalSOCReActAgent(tools=tools)
        responses = [
            {
                "message": {
                    "role": "assistant",
                    "tool_calls": [{
                        "function": {
                            "name": "list_running_processes",
                            "arguments": {},
                        }
                    }],
                }
            },
            {
                "message": {
                    "role": "assistant",
                    "tool_calls": [{
                        "function": {
                            "name": "lookup_local_threat_intel",
                            "arguments": {"indicator": "203.0.113.42"},
                        }
                    }],
                }
            },
            {
                "message": {
                    "role": "assistant",
                    "content": "Đã đối chiếu tiến trình và IOC cục bộ.",
                }
            },
        ]
        with patch.object(agent, "_chat", side_effect=responses):
            result = agent.investigate({"alert": "demo"})

        self.assertEqual(
            [step["tool"] for step in result.steps],
            ["list_running_processes", "lookup_local_threat_intel"],
        )
        self.assertIn("IOC", result.conclusion)


if __name__ == "__main__":
    unittest.main()
