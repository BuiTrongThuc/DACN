"""
simulate_normal_days.py
=======================
Bộ tạo lập dữ liệu thói quen nhiều ngày (Multi-day Normal Baseline Generator).

Mô phỏng chuỗi hoạt động bình thường cho người dùng văn phòng / lập trình viên,
trích xuất tệp .evtx thật lọc theo cửa sổ thời gian thực thi (không tạo file EVTX giả),
tính mã băm SHA-256 và cập nhật upsert vào red_ground_truth.json & cases.jsonl.
"""

from __future__ import annotations

import argparse
import os
import socket
import time
from pathlib import Path

from run_campaign import (
    DEFAULT_BLUE_IP,
    ROOT_DIR,
    export_evtx_and_hash_detailed,
    run_ps,
    upsert_case_metadata,
    utc_now,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Multi-day Normal Baseline Generator for Windows UEBA")
    parser.add_argument("--days", type=int, default=5, help="Số phiên/ngày bình thường muốn sinh (mặc định 5)")
    parser.add_argument("--host", default=socket.gethostname(), help="Tên máy trạm mô phỏng")
    args = parser.parse_args()

    meta_dir = ROOT_DIR / "metadata"
    meta_dir.mkdir(parents=True, exist_ok=True)
    gt_file = meta_dir / "red_ground_truth.json"

    print("=" * 85)
    print(" BỘ SINH DỮ LIỆU THÓI QUEN BÌNH THƯỜNG (MULTI-DAY NORMAL BASELINE)")
    print(f" Host: {args.host} | Số ca baseline: {args.days}")
    print("=" * 85)

    for day_idx in range(1, args.days + 1):
        case_id = f"baseline-day-{day_idx:02d}"
        start_utc = utc_now()
        print(f"\n[*] Đang thực thi tác vụ bình thường cho: {case_id} ({day_idx}/{args.days})...")

        run_ps(
            "whoami | Out-Null; Get-Date | Out-Null; Get-Service | Select-Object -First 3 | Out-Null",
            timeout=15.0,
        )
        time.sleep(1.2)
        end_utc = utc_now()

        exported_files, failed_channels = export_evtx_and_hash_detailed(
            "baseline",
            case_id,
            start_utc=start_utc,
            end_utc=end_utc,
            artifacts_root=ROOT_DIR,
        )

        record = {
            "step_id": day_idx,
            "case_id": case_id,
            "kind": "baseline",
            "tactic": "baseline",
            "technique_id": None,
            "technique_name": f"Day {day_idx} Routine (Office + Dev normal activities)",
            "test_name": f"Day {day_idx} Routine (Office + Dev normal activities)",
            "executed_command": "whoami; Get-Date; Get-Service | Select-Object -First 3",
            "start_timestamp_utc": start_utc,
            "end_timestamp_utc": end_utc,
            "start_utc": start_utc,
            "end_utc": end_utc,
            "expected_windows_event_ids": [4624, 4688],
            "is_malicious": False,
            "expected_detected": False,
            "host": args.host,
            "username": os.getenv("USERNAME", "user_vanphong"),
            "target_ip": DEFAULT_BLUE_IP,
            "log_path": f"baseline/{case_id}",
            "artifact_path": f"artifacts/baseline/{case_id}",
            "exported_channels": exported_files,
            "failed_channels": failed_channels,
        }
        upsert_case_metadata(record, artifacts_root=ROOT_DIR)

        print(f"    [+] Khung giờ UTC    : {start_utc} -> {end_utc}")
        print(f"    [+] Xuất log EVTX    : {exported_files}")
        if failed_channels:
            print(f"    [!] Kênh chưa xuất   : {failed_channels} (cần Run as Administrator / cài Sysmon)")
        if exported_files:
            print(f"    [+] Lưu mã băm SHA256: hashes/{case_id}.csv")

    print("\n" + "=" * 85)
    print(f"[✓] Đã cập nhật {args.days} ca Baseline bình thường tại: {ROOT_DIR / 'baseline'}")
    print(f"[✓] File nhãn chuẩn: {gt_file.resolve()}")
    print("=" * 85)


if __name__ == "__main__":
    main()
