"""Command-line entry point for labeled evaluation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from globalban.evaluation.protocol import evaluate_cases, load_labeled_cases


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate labeled Windows events or Red Team handoff JSONL.")
    parser.add_argument("--labels", type=Path, required=False, help="Labeled cases JSON/JSONL file")
    parser.add_argument(
        "--handoff",
        type=Path,
        required=False,
        help="Red Team blue_handoff_cases.jsonl for 3-way Sigma vs UEBA vs Context-Aware Hybrid evaluation",
    )
    parser.add_argument(
        "--train-baseline",
        type=Path,
        required=False,
        help="Optional separate benign baseline JSONL file for UEBA EntityProfiler training",
    )
    parser.add_argument("--output", type=Path, required=True, help="Output JSON report path")
    parser.add_argument("--markdown-output", type=Path, required=False, help="Optional Markdown report path")
    parser.add_argument("--window-seconds", type=int, default=300)
    args = parser.parse_args()

    if args.handoff is not None:
        from globalban.ai_agent.explainer_agent import ExplainerAgent
        from globalban.baseline.entity_profiler import EntityProfiler
        from globalban.detector.ueba_scorer import UEBAScorer
        from globalban.evaluation.sigma_benchmark import SigmaBenchmark, evaluate_handoff_jsonl

        results = evaluate_handoff_jsonl(
            args.handoff,
            train_baseline_path=args.train_baseline,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(results, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        if args.markdown_output is not None:
            prof = EntityProfiler()
            bench = SigmaBenchmark(prof, UEBAScorer(prof, 60), ExplainerAgent())
            bench.export_markdown_report(results, args.markdown_output)
        print(
            json.dumps(
                {
                    "source_file": results["source_file"],
                    "train_split_mode": results["train_split_mode"],
                    "total_cases": results["total_cases"],
                    "sigma_metrics": results["sigma_metrics"],
                    "ueba_metrics": results["ueba_metrics"],
                    "combined_metrics": results["combined_metrics"],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return

    if args.labels is None:
        parser.error("either --labels or --handoff is required")

    report = evaluate_cases(
        load_labeled_cases(args.labels),
        window_seconds=args.window_seconds,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
