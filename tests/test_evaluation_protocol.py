import json

from globalban.evaluation.protocol import evaluate_cases, load_labeled_cases
from globalban.evaluation.metrics import compare_methods


def test_labeled_protocol_reproduces_fixture_metrics(tmp_path):
    labels = tmp_path / "labels.jsonl"
    labels.write_text(
        "\n".join(
            [
                json.dumps({
                    "case_id": "benign",
                    "expected_detected": False,
                    "events": [{
                        "timestamp": "2025-01-01T00:00:00+00:00",
                        "event_id": 4624,
                        "fields": {"TargetUserName": "alice"},
                    }],
                }),
                json.dumps({
                    "case_id": "attack",
                    "expected_detected": True,
                    "events": [
                        {
                            "timestamp": "2025-01-01T00:00:00+00:00",
                            "event_id": 4624,
                            "fields": {"TargetUserName": "alice"},
                        },
                        {
                            "timestamp": "2025-01-01T00:00:01+00:00",
                            "event_id": 4688,
                            "fields": {"SubjectUserName": "alice"},
                        },
                        {
                            "timestamp": "2025-01-01T00:00:02+00:00",
                            "event_id": 4698,
                            "fields": {"SubjectUserName": "alice"},
                        },
                    ],
                }),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = evaluate_cases(load_labeled_cases(labels))

    assert report.cases == 2
    assert report.metrics.precision == 1.0
    assert report.metrics.recall == 1.0
    assert report.metrics.f1 == 1.0


def test_compare_methods_uses_the_same_ground_truth():
    expected = [True, False, True, False]

    report = compare_methods(
        expected,
        {
            "behavior_baseline": [True, False, False, False],
            "sigma": [True, True, True, False],
        },
    )

    assert report["behavior_baseline"].recall == 0.5
    assert report["sigma"].precision == 2 / 3


def test_three_way_benchmark_sigma_ueba_and_combined_with_discrepancy_explanations():
    from globalban.ai_agent.explainer_agent import ExplainerAgent
    from globalban.detector.ueba_scorer import UEBAScorer
    from globalban.evaluation.sigma_benchmark import SigmaBenchmark, build_standard_benchmark_suite

    profiler, cases, case_events_map = build_standard_benchmark_suite()
    scorer = UEBAScorer(profiler=profiler, threshold=60)
    benchmark = SigmaBenchmark(profiler=profiler, ueba_scorer=scorer, explainer=ExplainerAgent())
    results = benchmark.run_benchmark(cases, case_events_map)

    sigma_m = results["sigma_metrics"]
    ueba_m = results["ueba_metrics"]
    comb_m = results["combined_metrics"]

    # All three methods have TP, FP, F1, and detection time (ms)
    for m in (sigma_m, ueba_m, comb_m):
        assert "tp" in m and "fp" in m and "f1" in m and "avg_detection_time_ms" in m
        assert m["avg_detection_time_ms"] > 0.0

    # Discrepancy cases are explicitly identified and explained
    assert len(results["ueba_caught_sigma_missed"]) >= 1
    assert len(results["sigma_caught_ueba_missed"]) >= 1
    assert len(results["sigma_false_positives_suppressed"]) >= 1

    # Combined (Sigma + UEBA) outperforms standalone Sigma and standalone UEBA
    assert comb_m["f1"] > sigma_m["f1"]
    assert comb_m["f1"] > ueba_m["f1"]
    assert comb_m["fp"] == 0
    assert comb_m["fn"] == 0

