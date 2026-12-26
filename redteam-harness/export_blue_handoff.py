"""
export_blue_handoff.py
======================
Chuyển đổi gói bằng chứng EVTX thật của Red Team (redteam-export / artifacts / redteam-harness/artifacts)
sang tệp JSONL chuẩn bàn giao:
    redteam-harness/artifacts/metadata/blue_handoff_cases.jsonl

Mỗi dòng chứa metadata case và danh sách `events` đã chuẩn hóa (tương thích cả nhánh `red` lẫn `LabeledCase` phía Blue Team).
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from globalban.ingestion.evtx import read_evtx_events

DEFAULT_OUTPUT = (
    Path(__file__).resolve().parent / "artifacts" / "metadata" / "blue_handoff_cases.jsonl"
)


def _parse_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _discover_cases_file(explicit: Path | None) -> tuple[Path, Path]:
    if explicit is not None:
        if not explicit.is_file():
            raise FileNotFoundError(f"Không tìm thấy file metadata cases: {explicit}")
        return explicit, explicit.parent.parent

    candidates = [
        (REPO_ROOT / "redteam-export" / "metadata" / "cases.jsonl", REPO_ROOT / "redteam-export"),
        (REPO_ROOT / "metadata" / "cases.jsonl", REPO_ROOT),
        (
            Path(__file__).resolve().parent / "artifacts" / "metadata" / "cases.jsonl",
            Path(__file__).resolve().parent / "artifacts",
        ),
        (
            Path(__file__).resolve().parent / "artifacts" / "metadata" / "red_ground_truth.json",
            Path(__file__).resolve().parent / "artifacts",
        ),
    ]
    for cases_path, base_root in candidates:
        if cases_path.is_file():
            return cases_path, base_root
    raise FileNotFoundError(
        "Không tìm thấy metadata cases.jsonl trong redteam-export/, metadata/ hoặc redteam-harness/artifacts/metadata/."
    )


def _load_case_records(cases_path: Path) -> list[dict[str, Any]]:
    raw = cases_path.read_text(encoding="utf-8-sig").strip()
    if not raw:
        return []
    if cases_path.suffix.lower() == ".json":
        parsed = json.loads(raw)
        return list(parsed) if isinstance(parsed, list) else [parsed]
    records: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def _resolve_evtx_dir(case: dict[str, Any], base_root: Path) -> Path | None:
    cid = str(case.get("case_id", "")).strip()
    kind = str(
        case.get("kind")
        or ("baseline" if str(case.get("log_path", "")).startswith("baseline/") else "atomic")
    )
    rel_candidates: list[Path] = []
    if case.get("log_path"):
        rel_candidates.append(Path(str(case["log_path"])))
    if case.get("artifact_path"):
        rel_candidates.append(Path(str(case["artifact_path"])))
    rel_candidates.append(Path(kind) / cid)
    rel_candidates.append(Path("artifacts") / kind / cid)

    search_roots = [
        base_root,
        REPO_ROOT / "redteam-export",
        REPO_ROOT / "artifacts",
        REPO_ROOT,
        Path(__file__).resolve().parent / "artifacts",
    ]
    for root in search_roots:
        for rel in rel_candidates:
            candidate = root / rel
            if candidate.is_dir() and any(candidate.glob("*.evtx")):
                return candidate
    return None


def _export_case_events(
    evtx_dir: Path,
    *,
    start_utc: datetime | None,
    end_utc: datetime | None,
) -> list[dict[str, Any]]:
    serialized: list[dict[str, Any]] = []
    window_start = start_utc - timedelta(seconds=2) if start_utc else None
    window_end = end_utc + timedelta(seconds=2) if end_utc else None

    for evtx_file in sorted(evtx_dir.glob("*.evtx")):
        try:
            # Đọc toàn bộ bản ghi từ file EVTX (đã lọc cửa sổ khi export) rồi lọc UTC chuẩn bằng Python
            # để tránh lệch múi giờ +07:00 của Get-WinEvent -FilterHashtable StartTime/EndTime.
            events = read_evtx_events(evtx_file)
        except Exception as exc:
            print(f"   [CẢNH BÁO] Bỏ qua {evtx_file.name}: {exc}", file=sys.stderr)
            continue

        for event in events:
            ts = event.timestamp
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            ts_utc = ts.astimezone(timezone.utc)
            if window_start and ts_utc < window_start:
                continue
            if window_end and ts_utc > window_end:
                continue
            fields = dict(event.fields)
            fields.setdefault("SourceEvtx", evtx_file.name)
            serialized.append(
                {
                    "timestamp": ts_utc.isoformat(),
                    "event_id": int(event.event_id),
                    "provider": str(event.provider),
                    "host": str(event.host),
                    "username": str(event.username),
                    "fields": fields,
                }
            )

    serialized.sort(key=lambda item: item["timestamp"])
    return serialized


def export_blue_handoff(
    *,
    cases_file: Path | None = None,
    output_path: Path = DEFAULT_OUTPUT,
) -> Path:
    src_cases, base_root = _discover_cases_file(cases_file)
    cases = _load_case_records(src_cases)
    if not cases:
        raise SystemExit(f"[LỖI] Không có case nào trong: {src_cases}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    exported_lines: list[str] = []

    print("=" * 100)
    print(" GLOBALBAN RED -> BLUE HANDOFF EXPORTER (blue_handoff_cases.jsonl)")
    print(f" Nguồn metadata : {src_cases}")
    print(f" Tệp xuất đích  : {output_path}")
    print("=" * 100)
    print(f"{'CASE_ID':28} {'KIND':10} {'TECH_ID':12} {'EXPECTED':10} {'EVENTS':8} EVTX_DIR")
    print("-" * 100)

    total_events = 0
    for case in cases:
        cid = str(case["case_id"])
        kind = str(
            case.get("kind")
            or ("baseline" if str(case.get("log_path", "")).startswith("baseline/") else "atomic")
        )
        tech_id = case.get("technique_id")
        expected = bool(case.get("expected_detected", False))
        start_str = case.get("start_utc") or case.get("start_timestamp_utc")
        end_str = case.get("end_utc") or case.get("end_timestamp_utc")

        evtx_dir = _resolve_evtx_dir(case, base_root)
        events: list[dict[str, Any]] = []
        if evtx_dir is not None:
            events = _export_case_events(
                evtx_dir,
                start_utc=_parse_utc(start_str),
                end_utc=_parse_utc(end_str),
            )
        total_events += len(events)

        handoff_record = {
            "case_id": cid,
            "expected_detected": expected,
            "is_malicious": expected,
            "technique_id": tech_id,
            "test_name": case.get("test_name") or case.get("technique_name"),
            "kind": kind,
            "host": case.get("host", ""),
            "username": case.get("username", ""),
            "start_utc": start_str,
            "end_utc": end_str,
            "log_path": case.get("log_path") or f"{kind}/{cid}",
            "events": events,
        }
        exported_lines.append(json.dumps(handoff_record, ensure_ascii=False))
        dir_label = (
            str(evtx_dir.relative_to(REPO_ROOT))
            if evtx_dir and evtx_dir.is_relative_to(REPO_ROOT)
            else str(evtx_dir or "MISSING")
        )
        print(
            f"{cid:28} {kind:10} {str(tech_id or 'BASELINE'):12} "
            f"{str(expected):10} {len(events):<8d} {dir_label}"
        )

    output_path.write_text("\n".join(exported_lines) + "\n", encoding="utf-8")

    print("=" * 100)
    print(f"[✓] Đã xuất {len(exported_lines)} cases ({total_events} Windows events thật) -> {output_path}")
    print("=" * 100)
    return output_path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Export Red Team EVTX cases to Blue Team handoff JSONL."
    )
    parser.add_argument("--cases", type=Path, default=None, help="Đường dẫn cases.jsonl nguồn.")
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Đường dẫn file blue_handoff_cases.jsonl đầu ra.",
    )
    args = parser.parse_args()
    export_blue_handoff(cases_file=args.cases, output_path=args.output)


if __name__ == "__main__":
    main()
