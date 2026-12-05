"""
bridge_evaluate.py
==================
Cầu nối nạp dữ liệu EVTX thật do Red Team thu thập vào hệ thống phòng thủ GlobalBan.

Thực hiện:
1. Huấn luyện hồ sơ thói quen đa ngày theo từng (User, Host) bằng EntityProfiler.
2. Chấm điểm lệch chuẩn UEBA (0–100) và gọi AI Agent giải thích bằng ngôn ngữ tự nhiên.
3. Chạy đối chứng song song với 14 luật Sigma tiêu chuẩn (SigmaBenchmark).
4. Xuất Bảng Ma Trận MITRE ATT&CK và Báo Cáo So Sánh Định Lượng/Định Tính (comparison_sigma_vs_ueba.md & .json).
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# Đảm bảo import được module globalban từ thư mục src của dự án DACN
SOURCE_DIR = Path(__file__).resolve().parent / "src"
if str(SOURCE_DIR) not in sys.path:
    sys.path.insert(0, str(SOURCE_DIR))

from globalban.baseline.entity_profiler import EntityProfiler
from globalban.detector.ueba_scorer import UEBAScorer
from globalban.ai_agent.explainer_agent import ExplainerAgent
from globalban.evaluation.sigma_benchmark import SigmaBenchmark
from globalban.ingestion.evtx import read_evtx_events

LOCAL_ARTIFACTS_DIR = Path(__file__).resolve().parent / "redteam-harness" / "artifacts"
LEGACY_ARTIFACTS_DIR = Path(r"C:\redteam-harness\artifacts")
ARTIFACTS_DIR = next(
    (
        candidate
        for candidate in (LOCAL_ARTIFACTS_DIR, LEGACY_ARTIFACTS_DIR)
        if candidate.is_dir() and next(candidate.rglob("*.evtx"), None) is not None
    ),
    LOCAL_ARTIFACTS_DIR,
)


def parse_utc(ts: str) -> datetime:
    """Chuyển đổi chuỗi UTC ISO 8601 sang đối tượng datetime có múi giờ."""
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def resolve_case_dir(case: dict) -> Path:
    """Xác định thư mục chứa file log EVTX của ca kiểm thử."""
    rel = case.get("log_path")
    if not rel:
        artifact = case.get("artifact_path", "")
        rel = artifact.replace("artifacts/", "").replace("artifacts\\", "")
    if not rel:
        kind = case.get("kind", "atomic")
        rel = f"{kind}/{case['case_id']}"

    candidate = ARTIFACTS_DIR / rel
    if candidate.exists():
        return candidate

    kind_fallback = case.get("kind", "atomic")
    alt = ARTIFACTS_DIR / kind_fallback / case["case_id"]
    if alt.exists():
        return alt
    return candidate


def load_case_events(case_dir: Path, start: datetime, end: datetime) -> list:
    """Đọc và chuyển đổi toàn bộ bản ghi EVTX thành đối tượng WindowsEvent trong khung thời gian."""
    if not case_dir.is_dir():
        raise FileNotFoundError(f"Case event directory does not exist: {case_dir}")
    evtx_files = sorted(case_dir.glob("*.evtx"))
    if not evtx_files:
        raise FileNotFoundError(f"No EVTX files found for case: {case_dir}")
    events = [
        event
        for evtx_file in evtx_files
        for event in read_evtx_events(evtx_file, start, end)
    ]
    events.sort(key=lambda e: e.timestamp)
    return events


def main() -> None:
    meta_dir = ARTIFACTS_DIR / "metadata"
    gt_file = meta_dir / "red_ground_truth.json"
    cases_file = meta_dir / "cases.jsonl"

    if not gt_file.exists() and not cases_file.exists():
        raise SystemExit(f"[LỖI] Không tìm thấy Ground-Truth tại: {gt_file} hoặc {cases_file}")

    cases_by_id: dict[str, dict] = {}
    if cases_file.exists():
        for line in cases_file.read_text(encoding="utf-8").splitlines():
            if line.strip():
                case = json.loads(line)
                cases_by_id[case["case_id"]] = case
    if gt_file.exists():
        for case in json.loads(gt_file.read_text(encoding="utf-8")):
            cases_by_id.setdefault(case["case_id"], {}).update(case)
    cases = list(cases_by_id.values())
    if not cases:
        raise SystemExit(f"[LỖI] Ground-Truth không chứa ca nào tại: {gt_file} hoặc {cases_file}")

    print("=" * 115)
    print(" GLOBALBAN BLUE TEAM - ĐỐI CHIẾU SIGMA, UEBA VÀ KẾT HỢP TRÊN EVTX")
    print(f" Thư mục dữ liệu : {ARTIFACTS_DIR}")
    print(f" Tổng ca kiểm thử: {len(cases)} cases (Bình thường đa ngày + Atomic Red Team)")
    print("=" * 115)

    # Đọc trước toàn bộ sự kiện cho từng ca
    case_events_map: dict[str, list] = {}
    for case in cases:
        cid = case.get("case_id", "")
        case_path = resolve_case_dir(case)
        start_ts = parse_utc(case.get("start_timestamp_utc") or case.get("start_utc"))
        end_ts = parse_utc(case.get("end_timestamp_utc") or case.get("end_utc"))
        case_events_map[cid] = load_case_events(case_path, start_ts, end_ts)
        if not case_events_map[cid]:
            raise RuntimeError(
                f"No EVTX records matched case {cid!r} in the recorded time window; "
                "verify the ground-truth timestamps and exported logs."
            )

    # Bước 1: Huấn luyện hồ sơ thói quen đa ngày cho từng (Host, User)
    print("\n[*] [GIAI ĐOẠN 1] Đang mô hình hóa thói quen (User, Host) bằng EntityProfiler...")
    profiler = EntityProfiler()
    for case in cases:
        if not case.get("is_malicious", case.get("expected_detected", False)):
            cid = case.get("case_id", "")
            evs = case_events_map.get(cid, [])
            profiler.fit(evs)

    # Lưu hồ sơ đã học ra file JSON
    profiles_save_path = ARTIFACTS_DIR / "metadata" / "learned_entity_profiles.json"
    profiler.save(profiles_save_path)
    print(f"[+] Đã huấn luyện xong {len(profiler.profiles)} hồ sơ thực thể (User, Host). Đã lưu: {profiles_save_path.name}")
    for (h, u), prof in profiler.profiles.items():
        print(f"    - ({h}, {u}): {prof.role} | Giờ chuẩn: {prof.working_hours_range[0]:02d}:00–{prof.working_hours_range[1]:02d}:00 | {prof.total_events} events | Admin Ratio: {prof.admin_tools_ratio*100:.1f}%")

    # Bước 2: Khởi tạo Scorer và Explainer Agent
    ueba_scorer = UEBAScorer(profiler=profiler, threshold=60)
    explainer = ExplainerAgent()

    # Bước 3: Chạy đối chứng song song qua SigmaBenchmark
    print("\n[*] [GIAI ĐOẠN 2] Đang chạy đánh giá đối chứng: Luật Sigma tĩnh vs. UEBA + AI Agent...")
    benchmark = SigmaBenchmark(profiler=profiler, ueba_scorer=ueba_scorer, explainer=explainer)
    benchmark_results = benchmark.run_benchmark(cases, case_events_map)

    # In Bảng So Sánh Chỉ Số Định Lượng
    sm = benchmark_results["sigma_metrics"]
    um = benchmark_results["ueba_metrics"]

    print("\n" + "=" * 90)
    print(" BẢNG SO SÁNH CHỈ SỐ ĐỊNH LƯỢNG: LUẬT SIGMA TĨNH VS. MÔ HÌNH UEBA (GLOBALBAN)")
    print("=" * 90)
    cm = benchmark_results["combined_metrics"]
    print(f"{'CHỈ SỐ ĐÁNH GIÁ':32} {'LUẬT SIGMA':16} {'UEBA':16} {'SIGMA + UEBA':16}")
    print("-" * 90)
    for label, key in (
        ("True Positives (Bắt đúng)", "tp"),
        ("False Positives (Báo nhầm)", "fp"),
        ("False Negatives (Bỏ sót)", "fn"),
        ("F1-Score", "f1"),
        ("Thời gian phát hiện TB/ca (ms)", "mean_detection_time_ms"),
    ):
        print(f"{label:32} {str(sm[key]):16} {str(um[key]):16} {str(cm[key]):16}")
    print("=" * 90)

    # In Bảng Chi Tiết Từng Ca Kiểm Thử
    print("\n" + "=" * 115)
    print(" BẢNG ĐỐI CHIẾU CHI TIẾT TỪNG CA KIỂM THỬ THỰC NGHIỆM TRÊN LOG WINDOWS")
    print("=" * 115)
    print(f"{'CASE_ID':24} {'TECH_ID':14} {'EXPECTED':10} {'SIGMA':10} {'UEBA SCORE':12} {'UEBA':10} GIẢI THÍCH LỆCH CHUẨN")
    print("-" * 115)
    for row in benchmark_results["comparison_table"]:
        print(f"{row['case_id']:24} {row['technique_id']:14} {row['expected']:10} {row['sigma_result']:10} {str(row['ueba_score']) + '/100':12} {row['ueba_result']:10} {row['ueba_details'][:32]}")
    print("-" * 115)

    # In Trích Lục Lời Giải Thích Tự Nhiên Của AI Agent
    if benchmark_results["ai_explanations"]:
        first_expl = benchmark_results["ai_explanations"][0]["explanation_markdown"]
        print("\n" + "=" * 80)
        print(" MẪU BÁO CÁO GIẢI THÍCH TỰ NHIÊN CỦA AI AGENT CHO SOC:")
        print("=" * 80)
        print(first_expl)
        print("=" * 80)

    # Bước 4: Xuất toàn bộ các file báo cáo Markdown và JSON
    md_out_path = Path(__file__).resolve().parent / "comparison_sigma_vs_ueba.md"
    json_out_path = Path(__file__).resolve().parent / "comparison_sigma_vs_ueba.json"
    benchmark.export_markdown_report(benchmark_results, md_out_path)
    json_out_path.write_text(json.dumps(benchmark_results, indent=2, ensure_ascii=False), encoding="utf-8")

    harness_dir = Path(__file__).resolve().parent / "redteam-harness"
    benchmark.export_markdown_report(
        benchmark_results, harness_dir / "comparison_sigma_vs_ueba.md"
    )
    (harness_dir / "comparison_sigma_vs_ueba.json").write_text(
        json.dumps(benchmark_results, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    print(f"\n[✓] Đã xuất báo cáo Markdown so sánh: {md_out_path.resolve()}")
    print(f"[✓] Đã xuất dữ liệu JSON so sánh    : {json_out_path.resolve()}")


if __name__ == "__main__":
    main()
