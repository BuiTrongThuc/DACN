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


def test_labeled_protocol_supports_utf8_bom_and_red_handoff_is_malicious(tmp_path):
    handoff = tmp_path / "blue_handoff_cases.jsonl"
    handoff.write_text(
        json.dumps({
            "case_id": "atomic-T1059-001",
            "is_malicious": True,
            "events": [{
                "timestamp": "2026-12-26T11:18:01Z",
                "event_id": 4688,
                "fields": {"SubjectUserName": "pc1", "CommandLine": "powershell.exe -EncodedCommand SQBFAFgA"},
            }],
        }) + "\n",
        encoding="utf-8-sig",
    )
    loaded = load_labeled_cases(handoff)
    assert len(loaded) == 1
    assert loaded[0].expected_detected is True
    rep = evaluate_cases(loaded)
    assert rep.metrics.true_positive == 1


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

    # Verify Self-Evolving Dynamic Sigma auto-generated rules for case-07, case-08, case-09
    auto_rules = results.get("auto_generated_dynamic_sigma_rules", [])
    assert len(auto_rules) == 3
    evolved_cases = {r["created_from_case"] for r in auto_rules}
    assert "case-07-attack-lotl-offhours-staging" in evolved_cases
    assert "case-08-attack-greyzone-in-hours-certutil-lolbin" in evolved_cases
    assert "case-09-attack-killchain-discovery-to-registry-run" in evolved_cases
    assert all(r["hot_reload_verified"] is True for r in auto_rules)


def test_dynamic_sigma_yaml_reload_and_adaptive_role_threshold(tmp_path):
    from globalban.baseline.entity_profiler import EntityProfile
    from globalban.detection.dynamic_sigma import DynamicSigmaEngine, DynamicSigmaRule

    yaml_path = tmp_path / "dynamic_sigma_generated.yml"
    engine = DynamicSigmaEngine(rules_path=yaml_path)

    # 1. Add a low-level discovery rule and verify adaptive role threshold on Developer vs Office user
    recon_rule = DynamicSigmaRule(
        id="sigma-dyn-test-whoami",
        title="Whoami Recon Command",
        mitre_technique="T1033",
        tactic="discovery",
        level="low",
        event_ids=(4688,),
        image_contains=("whoami.exe",),
        source="yaml_dynamic",
    )
    engine.dynamic_rules[recon_rule.id] = recon_rule
    engine.save_yaml_rules()

    reloaded_engine = DynamicSigmaEngine(rules_path=yaml_path)
    assert "sigma-dyn-test-whoami" in reloaded_engine.dynamic_rules

    dev_profile = EntityProfile(host="DESKTOP-3K305I1", username="user_dev", role="dev", working_hours_range=(9, 19))
    dev_profile.executables["whoami.exe"] = 10
    office_profile = EntityProfile(host="DESKTOP-3K305I1", username="user_vanphong", role="vanphong", working_hours_range=(8, 17))

    sample_events = [
        {
            "timestamp": "2026-11-10T10:30:00Z",
            "event_id": 4688,
            "fields": {"NewProcessName": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all"},
        }
    ]

    # Developer in working hours -> suppressed to informational (no alert)
    dev_eval = reloaded_engine.evaluate_events(sample_events, profile=dev_profile, ueba_score=10)
    assert dev_eval["detected"] is False
    assert "sigma-dyn-test-whoami" in dev_eval["suppressed_rule_ids"]

    # Office user -> promoted to high alert
    office_eval = reloaded_engine.evaluate_events(sample_events, profile=office_profile, ueba_score=65)
    assert office_eval["detected"] is True
    assert "high" in office_eval["matched_levels"]

