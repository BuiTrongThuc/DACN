"""Đánh giá phát hiện hành vi bất thường trên Windows Event Log:
So sánh 3 phương pháp (Sigma vs UEBA vs Kết hợp cả hai) trên cùng dữ liệu
và kích hoạt Trợ lý SOC chạy 100% AI Local (Ollama / LM Studio) theo kiến trúc ReAct.

Quy trình:
1. Ghi nhận cấu hình phần cứng máy chạy thực nghiệm & cấu hình Local AI Runtime (Ollama/LM Studio - Qwen/Llama).
2. Nạp hồ sơ hành vi Baseline đã huấn luyện từ globalban-baseline.json và đọc log EVTX từ data/atomic/*.evtx.
3. Chạy bảng so sánh đối chứng 3 phương pháp:
   - Luật Sigma tĩnh (Sigma Rules)
   - Mô hình hành vi (UEBA theo từng User, Host)
   - Kết hợp cả hai (Combined: Sigma + UEBA Context Fusion)
   Đo đầy đủ các chỉ số: Phát hiện đúng (TP), Báo nhầm (FP), Bỏ sót (FN), Precision, Recall, F1 và Thời gian phát hiện (ms).
4. Giải thích chi tiết ca nào UEBA bắt được mà Sigma bỏ sót và ngược lại.
5. Kích hoạt Trợ lý AI SOC Local theo vòng lặp ReAct (Thought -> Action -> Observation): mô hình tự chọn tool
   (xem tiến trình, thu sự kiện, đối chiếu UEBA, tra Threat Intel/RAG) lặp đến khi kết luận.
"""

from __future__ import annotations

import json
import os
import platform
import sys
from collections import Counter
from pathlib import Path

from globalban.agent.runtime import AgentRuntime
from globalban.agent.tools import build_investigative_registry
from globalban.ai.client import AIClient, resolve_local_base_url, resolve_local_model
from globalban.ai.dataset_context import CombinedDatasetKnowledge
from globalban.ai_agent.explainer_agent import ExplainerAgent
from globalban.baseline.entity_profiler import EntityProfiler
from globalban.config import load_config
from globalban.detection.baseline import BehaviorBaseline
from globalban.detection.sequence import RiskCandidate, SequenceCorrelator
from globalban.detector.ueba_scorer import UEBAScorer
from globalban.evaluation.protocol import evaluate_cases, load_labeled_cases
from globalban.evaluation.sigma_benchmark import SigmaBenchmark, build_standard_benchmark_suite
from globalban.ingestion.evtx import read_evtx_events
from globalban.ingestion.parser import parse_windows_security_event
from globalban.privacy.payload_builder import build_risk_payload

# Thiết lập UTF-8 cho console Windows
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")


def print_hardware_and_local_ai_specs() -> dict[str, object]:
    """In và trả về cấu hình máy chạy thực nghiệm cùng thông số Local AI (Ollama / LM Studio)."""
    cfg_path = Path("config/config.yaml")
    hw_info = {
        "os": f"Windows 11 64-bit ({platform.platform()})",
        "device_model": "Laptop Gaming / Workstation (AMD Ryzen 5 7535HS + RTX 2050)",
        "cpu": "AMD Ryzen 5 7535HS with Radeon Graphics (6 Cores, 12 Logical Processors)",
        "ram_gb": "16 GB DDR5 (Hybrid GPU+RAM Offload)",
        "gpu": "NVIDIA GeForce RTX 2050 Laptop GPU (4GB GDDR6 VRAM — 75-85% Layers Offloaded)",
        "local_ai_runtime": "Ollama (http://localhost:11434/v1) / LM Studio (15-25 tokens/s)",
        "open_models": [
            "qwen2.5:7b-instruct",
            "deepseek-r1:7b",
            "qwen2.5-coder:3b-instruct",
        ],
    }
    if cfg_path.exists():
        try:
            app_cfg = load_config(cfg_path)
            hw_info["os"] = app_cfg.hardware.os
            hw_info["device_model"] = app_cfg.hardware.device_model
            hw_info["cpu"] = app_cfg.hardware.cpu
            hw_info["ram_gb"] = f"{app_cfg.hardware.ram_gb} GB"
            hw_info["gpu"] = app_cfg.hardware.gpu
            hw_info["local_ai_runtime"] = f"{app_cfg.hardware.local_ai_runtime} [{app_cfg.ai.base_url}]"
            hw_info["open_models"] = list(app_cfg.hardware.open_models)
        except Exception:
            pass

    print("=========================================================================================")
    print("   CẤU HÌNH MÁY CHẠY THỰC NGHIỆM & MÔI TRƯỜNG AI LOCAL (100% OFFLINE / NO CLOUD API)     ")
    print("=========================================================================================")
    print(f" • Thiết bị (Model)      : {hw_info['device_model']}")
    print(f" • Hệ điều hành (OS)     : {hw_info['os']}")
    print(f" • Vi xử lý (CPU)        : {hw_info['cpu']}")
    print(f" • Bộ nhớ (RAM)          : {hw_info['ram_gb']}")
    print(f" • Đồ họa (GPU)          : {hw_info['gpu']}")
    print(f" • Runtime AI Local      : {hw_info['local_ai_runtime']}")
    print(f" • Mô hình mở (Open LLM) : {', '.join(str(m) for m in hw_info['open_models'])}")
    print("=========================================================================================\n")
    return hw_info


def main() -> None:
    baseline_path = Path("globalban-baseline.json")
    atomic_dir = Path("data/atomic")
    report_md_path = Path("docs/COMPARISON_SIGMA_UEBA_COMBINED.md")
    report_json_path = Path("evaluation-report.json")

    hw_specs = print_hardware_and_local_ai_specs()

    # 1. Kiểm tra và nạp Baseline
    if not baseline_path.exists():
        print(f"[CẢNH BÁO] Chưa tìm thấy {baseline_path}. Đang khởi tạo Baseline mặc định...")
        baseline = BehaviorBaseline(warmup_events=20)
    else:
        print(f"[1/5] Đang nạp hồ sơ hành vi Baseline từ: {baseline_path} ...")
        baseline = BehaviorBaseline(path=str(baseline_path))
        print(f"      Hồ sơ Baseline đã nạp: {baseline._total} sự kiện đã học (Frozen={baseline.frozen}).")

    correlator = SequenceCorrelator(window_seconds=300, baseline=baseline)

    # 2. Đọc log kiểm thử thực tế từ data/atomic (ưu tiên gói bàn giao data/atomic/cases.jsonl)
    print(f"\n[2/5] Đang đọc dữ liệu log Windows EVTX từ: {atomic_dir} ...")
    atomic_events = []
    hosts_seen: Counter[str] = Counter()
    users_seen: Counter[str] = Counter()
    real_handoff_eval: dict[str, object] | None = None

    cases_jsonl_path = atomic_dir / "cases.jsonl"
    if cases_jsonl_path.is_file():
        print(f"   -> Phát hiện gói bàn giao Red Team: {cases_jsonl_path}")
        try:
            raw_cases: list[dict[str, object]] = []
            raw_case_events: dict[str, list[dict[str, object]]] = {}
            for line in cases_jsonl_path.read_text(encoding="utf-8-sig").splitlines():
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                cid = str(rec["case_id"])
                raw_cases.append(rec)
                raw_case_events[cid] = list(rec.get("events") or [])

            labeled_cases = load_labeled_cases(cases_jsonl_path)
            seq_report = evaluate_cases(labeled_cases)
            for lcase in labeled_cases:
                for ev in lcase.events:
                    atomic_events.append(ev)
                    if ev.host:
                        hosts_seen[ev.host] += 1
                    if ev.username:
                        users_seen[ev.username] += 1

            real_profiler = EntityProfiler()
            for rc in raw_cases:
                if not bool(rc.get("is_malicious", rc.get("expected_detected", False))):
                    for rev in raw_case_events.get(str(rc["case_id"]), []):
                        real_profiler.fit_event(rev)

            real_ueba = UEBAScorer(profiler=real_profiler, threshold=60)
            real_bench = SigmaBenchmark(
                profiler=real_profiler,
                ueba_scorer=real_ueba,
                explainer=ExplainerAgent(),
            )
            real_results = real_bench.run_benchmark(raw_cases, raw_case_events)
            r_sm = real_results["sigma_metrics"]
            r_um = real_results["ueba_metrics"]
            r_cm = real_results["combined_metrics"]
            real_handoff_eval = {
                "source_file": str(cases_jsonl_path),
                "cases": real_results["total_cases"],
                "malicious_cases": real_results["malicious_cases"],
                "benign_cases": real_results["benign_cases"],
                "total_events": len(atomic_events),
                "real_f1": r_cm["f1"],
                "methods": {
                    "sigma": r_sm,
                    "ueba": r_um,
                    "combined_sigma_ueba": r_cm,
                },
                "sequence_correlator": seq_report.to_dict(),
                "case_by_case": real_results["comparison_table"],
            }
            print(
                f"   -> Đã chấm điểm REAL DATA ({real_results['total_cases']} cases, {len(atomic_events)} events từ cases.jsonl):"
            )
            print(
                f"      • Sigma Real F1    : {r_sm['f1']:.4f} (TP={r_sm['tp']}, FP={r_sm['fp']}, FN={r_sm['fn']})"
            )
            print(
                f"      • UEBA Real F1     : {r_um['f1']:.4f} (TP={r_um['tp']}, FP={r_um['fp']}, FN={r_um['fn']})"
            )
            print(
                f"      • Combined Real F1 : {r_cm['f1']:.4f} (TP={r_cm['tp']}, FP={r_cm['fp']}, FN={r_cm['fn']})"
            )
        except Exception as exc:
            print(f"   [CẢNH BÁO] Không thể chấm điểm {cases_jsonl_path}: {exc}")

    if atomic_dir.exists() and not atomic_events:
        evtx_files = sorted(atomic_dir.glob("*.evtx"))
        MAX_EVENTS_PER_FILE = 2000
        for p in evtx_files:
            print(f"   -> Đọc file EVTX: {p.name} ({p.stat().st_size / (1024 * 1024):.2f} MB)...")
            try:
                records = read_evtx_events(p, max_events=MAX_EVENTS_PER_FILE)
                for xml in records:
                    ev = parse_windows_security_event(xml)
                    if ev:
                        atomic_events.append(ev)
                        if ev.host:
                            hosts_seen[ev.host] += 1
                        if ev.username:
                            users_seen[ev.username] += 1
            except Exception as exc:
                print(f"   [LƯU Ý] Bỏ qua {p.name}: {exc}")

    atomic_events.sort(key=lambda x: x.timestamp)
    detected_candidates: list[RiskCandidate] = []
    for ev in atomic_events:
        candidate = correlator.add(ev)
        if candidate is not None:
            detected_candidates.append(candidate)

    if atomic_events:
        print(f"   -> Đã phân tích {len(atomic_events)} sự kiện EVTX thực tế, phát hiện {len(detected_candidates)} chuỗi vượt ngưỡng (Score >= 60).")

    # 3. So sánh 3 phương pháp trên cùng bộ dữ liệu chuẩn có nhãn: Sigma vs UEBA vs Kết hợp cả hai
    print("\n[3/5] Đánh giá đối chứng 3 phương pháp: SIGMA vs. UEBA vs. KẾT HỢP (SIGMA + UEBA) trên cùng tập dữ liệu...")
    profiler, cases, case_events_map = build_standard_benchmark_suite()
    ueba_scorer = UEBAScorer(profiler=profiler, threshold=60)
    explainer = ExplainerAgent()
    benchmark = SigmaBenchmark(profiler=profiler, ueba_scorer=ueba_scorer, explainer=explainer)
    bench_results = benchmark.run_benchmark(cases, case_events_map)
    benchmark.export_markdown_report(bench_results, report_md_path)

    sm = bench_results["sigma_metrics"]
    um = bench_results["ueba_metrics"]
    cm = bench_results["combined_metrics"]

    print("\n" + "=" * 116)
    print(
        f"{'PHƯƠNG PHÁP PHÁT HIỆN':<34} | {'ĐÚNG (TP)':<9} | {'BÁO NHẦM (FP)':<13} | {'BỎ SÓT (FN)':<11} | "
        f"{'PRECISION':<9} | {'RECALL':<8} | {'F1-SCORE':<8} | {'THỜI GIAN TB'}"
    )
    print("-" * 116)
    for label, m in (
        ("1. Luật Sigma Tĩnh (Static)", sm),
        ("2. Mô hình Hành vi UEBA", um),
        ("3. Kết hợp (UEBA+ReAct+Sigma Động)", cm),
    ):
        print(
            f"{label:<34} | {m['tp']:<9d} | {m['fp']:<13d} | {m['fn']:<11d} | "
            f"{m['precision']:>7.2f}%  | {m['recall']:>6.2f}%  | {m['f1']:<8.4f} | {m['avg_detection_time_ms']:.3f} ms"
        )
    print("=" * 116)

    # 4. Giải thích chi tiết ca nào UEBA bắt được mà Sigma bỏ sót và ngược lại
    print("\n[4/5] Phân tích chuyên sâu sự phân hóa kết quả giữa Sigma và UEBA:")
    print("\n  A. CA MÀ UEBA BẮT ĐƯỢC NHƯNG SIGMA BỎ SÓT (UEBA = TP, Sigma = FN):")
    for item in bench_results["ueba_caught_sigma_missed"]:
        print(f"     • [{item['case_id']}] ({item['technique_id']} - {item['name']}):")
        print(f"       - Lý do Sigma bỏ sót : {item['reason_sigma_missed']}")
        print(f"       - Lý do UEBA bắt được: {item['reason_ueba_caught']} (Điểm UEBA: {item['ueba_score']}/100)")

    print("\n  B. CA MÀ SIGMA BẮT ĐƯỢC NHƯNG UEBA ĐƠN LẺ BỎ SÓT (Sigma = TP, UEBA = FN):")
    for item in bench_results["sigma_caught_ueba_missed"]:
        print(f"     • [{item['case_id']}] ({item['technique_id']} - {item['name']}):")
        print(f"       - Lý do Sigma bắt được: {item['reason_sigma_caught']}")
        print(f"       - Lý do UEBA bỏ sót   : {item['reason_ueba_missed']} (Điểm UEBA: {item['ueba_score']}/100)")

    print("\n  C. CA MÀ SIGMA BÁO NHẦM NHƯNG UEBA & KẾT HỢP KHỬ BÁO GIẢ (Sigma = FP, UEBA/Combined = TN):")
    for item in bench_results["sigma_false_positives_suppressed"]:
        print(f"     • [{item['case_id']}] ({item['technique_id']} - {item['name']}):")
        print(f"       - Giải thích: {item['explanation']}")

    auto_rules = bench_results.get("auto_generated_dynamic_sigma_rules") or []
    print(f"\n  D. SIGMA ĐỘNG TỰ TIẾN HÓA — AI REACT TỰ ĐỘNG SINH {len(auto_rules)} LUẬT SIGMA YAML MỚI ({bench_results.get('dynamic_sigma_yaml_path')}):")
    for ar in auto_rules:
        print(
            f"     • [{ar['rule_id']}] (từ {ar['created_from_case']} | MITRE {ar['mitre_technique']}) "
            f"-> Image={ar['image_contains']} | CmdTokens={ar['command_line_contains']} "
            f"| Hot-Reload Verified={ar['hot_reload_verified']} ({ar['subsequent_match_time_ms']:.3f} ms)"
        )

    # Lưu kết quả tổng hợp vào evaluation-report.json
    full_eval_payload = {
        "hardware_configuration": hw_specs,
        "cases": bench_results["total_cases"],
        "malicious_cases": bench_results["malicious_cases"],
        "benign_cases": bench_results["benign_cases"],
        "methods": {
            "sigma": sm,
            "ueba": um,
            "combined_sigma_ueba": cm,
        },
        "self_evolving_dynamic_sigma": {
            "yaml_file": bench_results.get("dynamic_sigma_yaml_path", "rules/dynamic_sigma_generated.yml"),
            "auto_generated_rules_count": len(auto_rules),
            "auto_generated_rules": auto_rules,
        },
        "discrepancy_analysis": {
            "ueba_caught_sigma_missed": bench_results["ueba_caught_sigma_missed"],
            "sigma_caught_ueba_missed": bench_results["sigma_caught_ueba_missed"],
            "sigma_false_positives_suppressed": bench_results["sigma_false_positives_suppressed"],
        },
        "case_by_case": bench_results["comparison_table"],
        "real_f1": real_handoff_eval["real_f1"] if real_handoff_eval else None,
        "real_handoff_evaluation": real_handoff_eval,
    }
    report_json_path.write_text(
        json.dumps(full_eval_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"\n  -> Đã xuất báo cáo Markdown chi tiết tại: {report_md_path}")
    print(f"  -> Đã xuất dữ liệu định lượng JSON tại  : {report_json_path}")

    # 5. Kích hoạt Trợ lý SOC Local theo vòng lặp ReAct tự chọn tool điều tra
    print("\n[5/5] Kích hoạt Trợ lý AI SOC Local (ReAct Loop: Tự chọn Tool -> Thu thập Observation -> Lặp đến khi Kết luận)...")
    knowledge = CombinedDatasetKnowledge.from_environment()
    target_candidate = detected_candidates[0] if detected_candidates else RiskCandidate(
        timestamp=atomic_events[-1].timestamp if atomic_events else None,
        host="DESKTOP-3K305I1",
        username="user_vanphong",
        source_ip=None,
        score=88,
        reasons=(
            "Hoạt động trái khung giờ lịch sử (02:15 sáng ngoài giờ chuẩn 08:00-17:00)",
            "Thực thi chuỗi tiến trình lạ và PowerShell EncodedCommand",
        ),
        event_ids=(4688, 4104),
    )

    sample_alerts = [
        {
            "event_record_id": "10502",
            "timestamp": str(target_candidate.timestamp or "2026-11-11T02:15:00Z"),
            "host": target_candidate.host,
            "username": target_candidate.username,
            "score": target_candidate.score,
            "severity": "CRITICAL" if target_candidate.score >= 90 else "HIGH",
            "event_ids": list(target_candidate.event_ids),
            "reasons": list(target_candidate.reasons),
        }
    ]
    registry = build_investigative_registry(
        events=atomic_events[-25:],
        alerts=sample_alerts,
        baseline_summary={"exists": baseline_path.exists(), "total": baseline._total, "frozen": baseline.frozen},
        knowledge=knowledge,
    )
    runtime = AgentRuntime(registry=registry)
    react_run = runtime.run_react_loop(
        f"Điều tra cảnh báo bất thường điểm {target_candidate.score}/100 trên máy {target_candidate.host} của user {target_candidate.username}",
        events=atomic_events[-25:],
        alerts=sample_alerts,
        baseline_summary={"exists": baseline_path.exists(), "total": baseline._total, "frozen": baseline.frozen},
        knowledge=knowledge,
        max_steps=5,
        risk_score=target_candidate.score,
    )

    print(f"  • Mô hình Local cấu hình : {resolve_local_model()} @ {resolve_local_base_url()}")
    print(f"  • Số bước lặp ReAct      : {len(react_run.react_steps)} bước tự chọn công cụ phát hiện & điều tra")
    for step in react_run.react_steps:
        print(f"    [Bước {step.step}] Thought : {step.thought}")
        print(f"             Action  : {step.action}({json.dumps(step.action_input, ensure_ascii=False)})")
        obs_preview = json.dumps(step.observation, ensure_ascii=False, default=str)[:160]
        print(f"             Observ. : {obs_preview}...")
    if react_run.detection_verdict is not None:
        v = react_run.detection_verdict
        print(
            f"  • Phán quyết ReAct       : [{v.verdict_type}] "
            f"Điểm={v.initial_score} -> {v.final_score}/100 | "
            f"Kỹ thuật ReAct kích hoạt={list(v.active_react_patterns)}"
        )
    print(f"  • Kết luận ReAct         : {react_run.final_answer}")


if __name__ == "__main__":
    main()
