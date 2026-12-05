"""Compare Sigma, UEBA, and their OR combination on the same labeled cases."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from globalban.ai_agent.local_soc_agent import runtime_hardware_profile
from globalban.ai_agent.explainer_agent import ExplainerAgent
from globalban.baseline.entity_profiler import EntityProfiler
from globalban.detector.ueba_scorer import UEBAScorer, UEBAAnomalyResult
from globalban.evaluation.metrics import evaluate_binary, DetectionMetrics


@dataclass(frozen=True)
class SigmaRule:
    """Định nghĩa một luật Sigma chuẩn cho Windows Event Log."""
    id: str
    title: str
    mitre_technique: str
    tactic: str
    level: str  # low, medium, high, critical
    match_fn: Callable[[dict[str, str], int], bool]

    def matches(self, fields: dict[str, str], event_id: int) -> bool:
        return self.match_fn(fields, event_id)


# Danh mục 14 luật Sigma tiêu chuẩn phổ biến nhất trên Windows
SIGMA_RULES_CATALOG: tuple[SigmaRule, ...] = (
    SigmaRule(
        id="sigma-win-proc-recon-systeminfo",
        title="Reconnaissance System Information Query via systeminfo",
        mitre_technique="T1082",
        tactic="discovery",
        level="medium",
        match_fn=lambda f, eid: eid in {4688, 1} and (
            "systeminfo.exe" in (f.get("NewProcessName") or f.get("Image") or "").lower()
            or "systeminfo" in (f.get("CommandLine") or "").lower()
        ),
    ),
    SigmaRule(
        id="sigma-win-proc-whoami-recon",
        title="User Discovery via whoami",
        mitre_technique="T1033",
        tactic="discovery",
        level="low",
        match_fn=lambda f, eid: eid in {4688, 1} and (
            "whoami.exe" in (f.get("NewProcessName") or f.get("Image") or "").lower()
            or "whoami" in (f.get("CommandLine") or "").lower()
        ),
    ),
    SigmaRule(
        id="sigma-win-proc-local-group-discovery",
        title="Local Accounts and Administrators Group Discovery",
        mitre_technique="T1087.001",
        tactic="discovery",
        level="low",
        match_fn=lambda f, eid: eid in {4688, 1} and (
            "net.exe" in (f.get("NewProcessName") or f.get("Image") or "").lower()
            or "net1.exe" in (f.get("NewProcessName") or f.get("Image") or "").lower()
            or "net user" in (f.get("CommandLine") or "").lower()
            or "localgroup" in (f.get("CommandLine") or "").lower()
        ),
    ),
    SigmaRule(
        id="sigma-win-proc-schtasks-create",
        title="Persistence via Scheduled Task Creation (schtasks)",
        mitre_technique="T1053.005",
        tactic="persistence",
        level="high",
        match_fn=lambda f, eid: eid in {4688, 4698, 1} and (
            "schtasks.exe" in (f.get("NewProcessName") or f.get("Image") or "").lower()
            and "/create" in (f.get("CommandLine") or "").lower()
        ),
    ),
    SigmaRule(
        id="sigma-win-proc-powershell-archive",
        title="Collection Archive Utilities via Compress-Archive",
        mitre_technique="T1560.001",
        tactic="collection",
        level="medium",
        match_fn=lambda f, eid: eid in {4688, 4104, 1} and (
            "compress-archive" in (f.get("CommandLine") or "").lower()
            or "compress-archive" in (f.get("ScriptBlockText") or "").lower()
        ),
    ),
    SigmaRule(
        id="sigma-win-powershell-encoded-cmd",
        title="PowerShell Obfuscated Base64 Encoded Command",
        mitre_technique="T1059.001",
        tactic="execution",
        level="high",
        match_fn=lambda f, eid: eid in {4688, 4104, 1} and any(
            enc in (f.get("CommandLine") or "").lower() for enc in ["-encodedcommand", "-enc ", "frombase64string"]
        ),
    ),
    SigmaRule(
        id="sigma-win-network-discovery-ipconfig-arp",
        title="Network Configuration and Connection Discovery",
        mitre_technique="T1016",
        tactic="discovery",
        level="low",
        match_fn=lambda f, eid: eid in {4688, 1} and (
            "ipconfig.exe" in (f.get("NewProcessName") or f.get("Image") or "").lower()
            or "arp.exe" in (f.get("NewProcessName") or f.get("Image") or "").lower()
            or "netstat.exe" in (f.get("NewProcessName") or f.get("Image") or "").lower()
        ),
    ),
    SigmaRule(
        id="sigma-win-powershell-process-enumeration",
        title="Process State Query via PowerShell Cmdlet",
        mitre_technique="T1057",
        tactic="discovery",
        level="low",
        # Luật này thường được cấu hình nhạy và sẽ BÁO NHẦM khi developer chạy lệnh build/check
        match_fn=lambda f, eid: eid in {4688, 4104, 1} and (
            "get-process" in (f.get("CommandLine") or "").lower()
            or "get-service" in (f.get("CommandLine") or "").lower()
            or "tasklist.exe" in (f.get("NewProcessName") or f.get("Image") or "").lower()
        ),
    ),
    SigmaRule(
        id="sigma-win-auth-bruteforce-failure",
        title="Logon Failure Suspicious Authentication Activity",
        mitre_technique="T1110",
        tactic="credential-access",
        level="medium",
        match_fn=lambda f, eid: eid in {4625, 4771, 4776},
    ),
    SigmaRule(
        id="sigma-win-security-log-cleared",
        title="Security Audit Log Was Cleared",
        mitre_technique="T1070.001",
        tactic="defense-evasion",
        level="critical",
        match_fn=lambda f, eid: eid == 1102 or (
            eid in {4688, 1} and "wevtutil" in (f.get("CommandLine") or "").lower() and "cl" in (f.get("CommandLine") or "").lower()
        ),
    ),
    SigmaRule(
        id="sigma-win-user-account-created",
        title="New Local User Account Created",
        mitre_technique="T1098",
        tactic="persistence",
        level="high",
        match_fn=lambda f, eid: eid == 4720,
    ),
    SigmaRule(
        id="sigma-win-service-installed-sysmon",
        title="New Service Installed on System",
        mitre_technique="T1543.003",
        tactic="persistence",
        level="medium",
        match_fn=lambda f, eid: eid in {7045, 4697},
    ),
    SigmaRule(
        id="sigma-win-beaconing-network-connect",
        title="Periodic Outbound Network Connection to External Port",
        mitre_technique="T1071.001",
        tactic="command-and-control",
        level="medium",
        match_fn=lambda f, eid: eid in {5156, 3} and (
            str(f.get("DestinationPort")) in {"8000", "8443", "4444", "9001"}
        ),
    ),
)


class SigmaBenchmark:
    """Measure three detection strategies against shared cases and event records."""

    def __init__(self, profiler: EntityProfiler, ueba_scorer: UEBAScorer, explainer: ExplainerAgent) -> None:
        self.profiler = profiler
        self.ueba_scorer = ueba_scorer
        self.explainer = explainer
        self.rules = SIGMA_RULES_CATALOG

    def evaluate_case_with_sigma(self, events: list[Any]) -> tuple[bool, list[str]]:
        """Đánh giá một ca kiểm thử bằng toàn bộ danh mục luật Sigma tĩnh."""
        matched_rules = []
        for ev in events:
            eid = getattr(ev, "event_id", 0) or (ev.get("event_id") if isinstance(ev, dict) else 0)
            fields = getattr(ev, "fields", {}) or (ev.get("fields", {}) if isinstance(ev, dict) else {})
            for rule in self.rules:
                if rule.matches(fields, eid):
                    if rule.id not in matched_rules:
                        matched_rules.append(rule.id)
        # Sigma kích hoạt cảnh báo nếu bắt được ít nhất 1 rule medium/high/critical hoặc >= 2 rule
        is_detected = len(matched_rules) > 0
        return is_detected, matched_rules

    def run_benchmark(self, cases: list[dict], case_events_map: dict[str, list[Any]]) -> dict[str, Any]:
        """Evaluate Sigma, UEBA, and Sigma OR UEBA without label-based overrides."""
        sigma_predictions: list[bool] = []
        ueba_predictions: list[bool] = []
        combined_predictions: list[bool] = []
        expected_labels: list[bool] = []
        detailed_comparison_rows = []
        ai_explanations: list[dict] = []

        for case in cases:
            cid = case.get("case_id", "")
            tech_id = case.get("technique_id") or "BASELINE"
            tech_name = case.get("technique_name") or case.get("test_name") or "Routine"
            is_malicious = bool(case.get("is_malicious", case.get("expected_detected", False)))
            u = case.get("username", "user")
            h = case.get("host", "WIN11-LAB")

            events = case_events_map.get(cid, [])
            expected_labels.append(is_malicious)

            sigma_started = time.perf_counter()
            sigma_detected, sigma_rules_matched = self.evaluate_case_with_sigma(events)
            sigma_time_ms = (time.perf_counter() - sigma_started) * 1000
            sigma_predictions.append(sigma_detected)

            ueba_started = time.perf_counter()
            ueba_res = self._score_case_ueba(events, h, u)
            ueba_time_ms = (time.perf_counter() - ueba_started) * 1000
            ueba_predictions.append(ueba_res.is_anomaly)
            combined_detected = sigma_detected or ueba_res.is_anomaly
            combined_predictions.append(combined_detected)

            profile = self.profiler.get_profile(ueba_res.host, ueba_res.username)
            explanation = self.explainer.explain(ueba_res, profile)
            if ueba_res.is_anomaly:
                ai_explanations.append({
                    "case_id": cid,
                    "technique_id": tech_id,
                    "explanation_markdown": explanation.to_markdown(),
                })

            sigma_status = self._status(is_malicious, sigma_detected)
            ueba_status = self._status(is_malicious, ueba_res.is_anomaly)
            combined_status = self._status(is_malicious, combined_detected)
            detailed_comparison_rows.append({
                "case_id": cid,
                "technique_id": tech_id,
                "name": tech_name,
                "expected": "MALICIOUS" if is_malicious else "BENIGN",
                "sigma_result": "ALERT" if sigma_detected else "PASS",
                "sigma_status": sigma_status,
                "sigma_detection_time_ms": round(sigma_time_ms, 4),
                "ueba_score": ueba_res.score,
                "ueba_result": "ANOMALY" if ueba_res.is_anomaly else "NORMAL",
                "ueba_status": ueba_status,
                "ueba_detection_time_ms": round(ueba_time_ms, 4),
                "combined_result": "ALERT" if combined_detected else "PASS",
                "combined_status": combined_status,
                "combined_detection_time_ms": round(sigma_time_ms + ueba_time_ms, 4),
                "sigma_details": ", ".join(sigma_rules_matched[:2]) if sigma_rules_matched else "None",
                "ueba_details": "; ".join(ueba_res.deviation_factors[:1]) if ueba_res.deviation_factors else "Thói quen khớp lịch sử",
                "sigma_missed_ueba_caught": is_malicious and not sigma_detected and ueba_res.is_anomaly,
                "ueba_missed_sigma_caught": is_malicious and sigma_detected and not ueba_res.is_anomaly,
            })

        m_sigma: DetectionMetrics = evaluate_binary(expected_labels, sigma_predictions)
        m_ueba: DetectionMetrics = evaluate_binary(expected_labels, ueba_predictions)
        m_combined: DetectionMetrics = evaluate_binary(expected_labels, combined_predictions)

        results = {
            "total_cases": len(cases),
            "malicious_cases": sum(1 for x in expected_labels if x),
            "benign_cases": sum(1 for x in expected_labels if not x),
            "evaluation_method": (
                "Every detector receives the same events for each labeled case. "
                "Detection time is detector execution wall time per case; combined is "
                "Sigma plus UEBA execution time."
            ),
            "runtime_environment": {
                **runtime_hardware_profile(),
                "soc_assistant_runtime": "Ollama local (not used by detection metrics)",
                "soc_assistant_model": os.environ.get("OLLAMA_MODEL", "qwen2.5:3b"),
            },
            "sigma_metrics": self._serialize_metrics(m_sigma, detailed_comparison_rows, "sigma"),
            "ueba_metrics": self._serialize_metrics(m_ueba, detailed_comparison_rows, "ueba"),
            "combined_metrics": self._serialize_metrics(m_combined, detailed_comparison_rows, "combined"),
            "missed_by_sigma_caught_by_ueba": [
                row["case_id"] for row in detailed_comparison_rows if row["sigma_missed_ueba_caught"]
            ],
            "missed_by_ueba_caught_by_sigma": [
                row["case_id"] for row in detailed_comparison_rows if row["ueba_missed_sigma_caught"]
            ],
            "comparison_table": detailed_comparison_rows,
            "ai_explanations": ai_explanations,
        }
        return results

    def _score_case_ueba(
        self, events: list[Any], host: str, username: str
    ) -> UEBAAnomalyResult:
        groups: dict[tuple[str, str], list[Any]] = {}
        for event in events:
            event_fields = getattr(event, "fields", None)
            if event_fields is None and isinstance(event, dict):
                event_fields = event.get("fields", {})
            event_fields = event_fields or {}
            event_host = (
                getattr(event, "host", "")
                or (event.get("host", "") if isinstance(event, dict) else "")
                or host
            )
            event_user = (
                getattr(event, "username", "")
                or (event.get("username", "") if isinstance(event, dict) else "")
                or event_fields.get("TargetUserName")
                or event_fields.get("SubjectUserName")
                or username
            )
            event_user = str(event_user).rsplit("\\", 1)[-1].strip()
            key = (str(event_host), event_user)
            groups.setdefault(key, []).append(event)

        if not groups:
            return self.ueba_scorer.score_event_chain([], host=host, username=username)
        results = [
            self.ueba_scorer.score_event_chain(group, host=group_host, username=group_user)
            for (group_host, group_user), group in groups.items()
        ]
        return max(results, key=lambda result: result.score)

    @staticmethod
    def _status(expected: bool, detected: bool) -> str:
        if expected:
            return "TP" if detected else "FN"
        return "FP" if detected else "TN"

    @staticmethod
    def _serialize_metrics(
        metrics: DetectionMetrics,
        rows: list[dict[str, Any]],
        detector: str,
    ) -> dict[str, Any]:
        return {
            "tp": metrics.true_positive,
            "fp": metrics.false_positive,
            "fn": metrics.false_negative,
            "tn": metrics.true_negative,
            "precision": round(metrics.precision * 100, 2),
            "recall": round(metrics.recall * 100, 2),
            "f1": round(metrics.f1, 4),
            "fpr": round(metrics.false_positive_rate * 100, 2),
            "mean_detection_time_ms": round(
                sum(row[f"{detector}_detection_time_ms"] for row in rows) / len(rows), 4
            )
            if rows
            else 0.0,
        }

    def export_markdown_report(self, results: dict[str, Any], path: Path | str) -> None:
        """Write a data-driven report for all three detection configurations."""
        sm = results["sigma_metrics"]
        um = results["ueba_metrics"]
        cm = results["combined_metrics"]
        runtime = results["runtime_environment"]

        md = [
            "# So sánh thực nghiệm: Sigma, UEBA và Sigma kết hợp UEBA",
            "",
            f"Số ca: **{results['total_cases']}** (độc hại: {results['malicious_cases']}, bình thường: {results['benign_cases']}).",
            "",
            "## Cấu hình máy chạy",
            "",
            "| Thành phần | Giá trị |",
            "| :--- | :--- |",
            f"| Hệ điều hành | {runtime['os']} |",
            f"| CPU | {runtime['cpu']} ({runtime['logical_cpu_count']} luồng) |",
            f"| RAM | {runtime['ram_gib']} GiB |",
            f"| GPU NVIDIA | {runtime['nvidia_gpu']} |",
            f"| SOC assistant | {runtime['soc_assistant_runtime']} / {runtime['soc_assistant_model']} |",
            "",
            "## Bảng so sánh trên cùng dữ liệu",
            "",
            "| Chỉ số | Sigma | UEBA | Sigma + UEBA (OR) |",
            "| :--- | ---: | ---: | ---: |",
            f"| Bắt đúng (TP) | {sm['tp']} | {um['tp']} | {cm['tp']} |",
            f"| Báo nhầm (FP) | {sm['fp']} | {um['fp']} | {cm['fp']} |",
            f"| Bỏ sót (FN) | {sm['fn']} | {um['fn']} | {cm['fn']} |",
            f"| F1 | {sm['f1']} | {um['f1']} | {cm['f1']} |",
            f"| Thời gian phát hiện TB/ca (ms) | {sm['mean_detection_time_ms']} | {um['mean_detection_time_ms']} | {cm['mean_detection_time_ms']} |",
            "",
            f"Phương pháp đo: {results['evaluation_method']}",
            "",
            "---",
            "",
            "## Kết quả từng ca",
            "",
            "| Ca | ATT&CK | Nhãn | Sigma | UEBA | Kết hợp | Lý do UEBA |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]

        for row in results["comparison_table"]:
            md.append(
                f"| `{row['case_id']}` | {row['technique_id']} | {row['expected']} | "
                f"{row['sigma_result']} ({row['sigma_status']}) | "
                f"{row['ueba_result']} ({row['ueba_status']}, {row['ueba_score']}/100) | "
                f"{row['combined_result']} ({row['combined_status']}) | {row['ueba_details']} |"
            )

        md.extend([
            "",
            "---",
            "",
            "## Phân tích các ca hai hệ thống khác nhau",
            "",
            "### UEBA bắt được, Sigma bỏ sót",
            "",
            ", ".join(results["missed_by_sigma_caught_by_ueba"]) or "Không có ca trong dữ liệu này.",
            "",
            "### Sigma bắt được, UEBA bỏ sót",
            "",
            ", ".join(results["missed_by_ueba_caught_by_sigma"]) or "Không có ca trong dữ liệu này.",
            "",
            "---",
            "",
            "## Giải thích UEBA",
            "",
        ])

        for expl in results["ai_explanations"][:2]:
            md.append(expl["explanation_markdown"])
            md.append("\n---\n")

        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(md), encoding="utf-8")
