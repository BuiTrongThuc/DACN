# Báo cáo công việc tuần 10

**Thời gian:** 21/12/2026 - 28/12/2026  
**Dự án:** GlobalBan - Hệ thống phát hiện hành vi bất thường trên Windows Event Log (Context-Aware Hybrid Sigma + UEBA + 4-Mode ReAct Local AI Agent + FileDeliveryWatcher + Enterprise SOC Console)  
**Người thực hiện:** Nhóm sinh viên

## 1. Công việc đã thực hiện (Đã làm được)

- **Đồng bộ mã nguồn Red–Blue cục bộ & nâng cấp giao diện lên Enterprise SOC Desktop Console (`bff350f`, `09006e3`, `66cc16f`, `8ed590d`, `7fb1f51`, `3742c35`, `049efc7`):**
  + Đồng bộ toàn bộ bộ thu/chuyển tiếp EVTX (`src/globalban/ingestion/receiver.py`, `src/globalban/redteam/forwarder.py`, `tools/forward_logs_to_blueteam.ps1`, `tools/start_blue_receiver.ps1`), bộ test khởi động Local AI & trạng thái live (`test_app_local_ai_startup.py`, `test_app_live_status.py`, `test_evtx_forwarder.py`, `test_dataset_context.py`).
  + Xây dựng mới hoàn toàn giao diện **GlobalBan Enterprise SOC Console** chạy trên nền **FastAPI + pywebview (Edge WebView2)** (`src/globalban/console/service.py`, `src/globalban/web/api.py`, `desktop.py`, frontend tại `src/globalban/web/static/`), bổ sung launcher gốc `main.py`, cơ chế tự động chuyển sang `.venv` của dự án, tự làm mới bảng Live Red Team & Prevention mỗi 3 giây, bộ lọc `EVENT`, và bảo vệ đồng bộ luồng snapshot.
- **Bổ sung đánh giá Real F1, tab Purple Benchmark & phát hiện chiến dịch Red Team sâu hơn (`97e3c95`, `4c72b4d`, `7639d94`, `2dc8989`, `c98e3c3`):**
  + Tích hợp bộ tính **Real F1** trực tiếp từ `data/atomic/cases.jsonl` và xây dựng tab **Purple Benchmark** cùng API chấm điểm đối chứng Blue Team.
  + Mở rộng phát hiện chiến dịch tấn công qua `PowerShell 4100/4103 ContextInfo`, cải thiện hiển thị Sysmon/Defender, khử trùng lặp cảnh báo (dedup), đồng bộ trạng thái Live Triage.
  + Tạo bộ script khởi chạy một cú nhấp chuột chuẩn Windows CRLF (`start_blue.cmd`, `setup_blue_admin.cmd`, `enable_attack_telemetry.cmd`, `scripts/enable_attack_telemetry.ps1`) giúp tái hiện môi trường thí nghiệm dễ dàng.
- **Triển khai 5 hạng mục phối hợp Red–Blue & gia cố bảo mật bộ phân tích (`f17d7cd`, `391a17a`):**
  + Triển khai **Context-Aware Hybrid Scoring** (`ueba_scorer.py`, `entity_profiler.py`, `sigma_benchmark.py`, `cli.py`): luật Sigma mức `Critical/High` luôn báo động ngay, còn luật `Low/Medium` dễ gây nhiễu được đối chiếu với hồ sơ `(Host, User)` để khử báo giả (`FALSE_POSITIVE_SUPPRESSED`) thay vì dùng phép gộp cứng `Sigma OR UEBA`.
  + Gia cố `src/globalban/ingestion/parser.py` chống lỗ hổng **XXE** và trích xuất các trường SMB (`ShareName`, `DestPort`), hỗ trợ đọc file bàn giao UTF-8 BOM (`protocol.py`), phát hiện dò chia sẻ quản trị SMB (`5140/5145`) và quét cổng mạng (`5156`) kèm bộ lọc nhiễu loopback `5156`.
  + Mở quy tắc lab SMB 445, đồng bộ giờ UTC giữa hai máy và hoàn thiện giao diện **Gỡ chặn IP (Unblock)** + bộ đếm tự động hoàn tác **TTL** trên cả tab Prevention và Audit.
- **Khắc phục điểm mù giai đoạn Delivery bằng `FileDeliveryWatcher`, chuyển đổi giao diện Sáng/Tối & dọn sạch kho mã (`aa7aa81`, `787e3b4`):**
  + Xây dựng `src/globalban/detection/file_watcher.py` cùng kho `config/malware_iocs.json` và kiểm thử `tests/test_file_watcher.py`: kiểm tra mã băm SHA-256 IOC (gồm mẫu chuẩn EICAR), 7 luật tĩnh kiểu YARA (512 KB đầu tệp), phát hiện phần mở rộng kép (`T1036.007`) và đọc nhãn `MOTW` (`Zone.Identifier` trên NTFS).
  + Khắc phục triệt để báo động giả của `FileDeliveryWatcher` đối với tệp sạch sinh ra trong `%TEMP%` (chỉ cảnh báo tại `%TEMP%` khi có chỉ báo xác thực như SHA-256, YARA, đuôi kép hoặc MOTW `ZoneId >= 3`).
  + Bổ sung nút chuyển đổi chế độ **Nền Sáng / Nền Tối (`☀ Sáng` / `🌙 Tối`)** đồng bộ thanh tiêu đề Windows (`pywinstyles`) để chụp ảnh báo cáo nền trắng chữ đen rõ nét; đồng bộ thống kê nguồn Telemetry một nguồn chuẩn, sửa ánh xạ MITRE trên AI SOC Chat và dọn dẹp các tệp runtime/cấu hình tạm khỏi Git (`.gitignore`).
- **Hoàn thiện tài liệu hiệu chỉnh báo cáo & chuẩn bị bảo vệ hội đồng:**
  + Soạn `docs/BO_SUNG_BAO_CAO_BLUE_TEAM.md` đáp ứng đầy đủ góp ý giảng viên (Bảng ký hiệu viết tắt, bảng phân công đóng góp 50%–50%, Chương III hướng dẫn tái hiện & mã giả không lẫn tên tệp code, cơ chế ReAct & kiểm soát gọi công cụ, phân quyền 12 công cụ Agent, cấu hình tham số, cơ sở chọn bộ 3 SLM `qwen2.5:7b-instruct`, `deepseek-r1:7b`, `qwen2.5-coder:3b-instruct`, và 13 tài liệu tham khảo chuẩn APA 7th).
  + Soạn `docs/CAU_HOI_PHAN_BIEN_HOI_DONG.md` tổng hợp 15 câu hỏi phản biện trọng tâm kèm đáp án đối chiếu trực tiếp từ mã nguồn và số liệu thực nghiệm.

## 2. Kết quả đạt được

- **Kiểm thử hồi quy tự động (`pytest`):** Toàn bộ bộ kiểm thử tăng từ `78` ca (Tuần 08) lên **153 / 153 passed (`0 failed`)**, bao phủ đầy đủ XML XXE guard, Remote Ingest, Sequence/SMB/Port-scan, Context-Aware Hybrid, FileDeliveryWatcher, 4-Mode ReAct + 7 Skills, E2E Firewall Rollback và Console Web API.
- **Hiệu năng đối chứng định lượng:**
  + **Bộ 11 kịch bản chuẩn hóa (`docs/COMPARISON_SIGMA_UEBA_COMBINED.md`):** Sigma Tĩnh (`F1 = 0.6667`, `FPR = 66.67%`) vs. UEBA (`F1 = 0.8571`, `FPR = 0.00%`) vs. Kết hợp UEBA + ReAct + Sigma Động (`TP = 8, FP = 0, FN = 0, TN = 3`, `Precision = 100%`, `Recall = 100%`, `F1 = 1.0000`, `FPR = 0.00%`; sinh tự động 3 luật Sigma động verified hot-reload `< 0.15 ms`).
  + **Tập EVTX thực tế bàn giao từ Red Team (`blue_handoff_cases.jsonl`, không rò rỉ nhãn):** Sigma tĩnh và phép gộp `Sigma OR UEBA` chỉ đạt `Precision = 25.00%`, `F1 = 0.4000`, `FPR = 100.00%` (3 FP trên phiên sạch có PowerShell hợp lệ); **GlobalBan Context-Aware Hybrid** đạt `TP = 1, FP = 0, FN = 0, TN = 3`, `Precision = 100.00%`, `Recall = 100.00%`, `F1 = 1.0000`, `FPR = 0.00%`.
- **Trạng thái kho mã nguồn:** Sạch, ổn định trên nhánh `main` (commit `787e3b4`), đã loại bỏ các tệp tạo tác runtime không cần thiết.

## 3. Những việc chưa làm được / Khó khăn và tồn đọng

- **Cần chụp lại bộ ảnh minh họa chế độ Nền Sáng cho bản Word báo cáo cuối cùng:** Bộ ảnh cũ trong `docs/screenshots/` vẫn ở giao diện nền tối từ Tuần 08; cần bật chế độ `☀ Sáng` trên Console mới để chụp lại 6 hình minh họa nền trắng chữ đen theo góp ý của giảng viên.
- **Hoàn tất căn chỉnh bản Word/PDF nộp cuối và tổng duyệt demo:** Cần dán nội dung từ `docs/BO_SUNG_BAO_CAO_BLUE_TEAM.md` vào file báo cáo Word chính thức, kiểm tra lại bìa HUTECH, định dạng gạch đầu dòng `-`, mục lục tự động và chạy tổng duyệt lại kịch bản trình diễn 2 máy trước buổi bảo vệ.

## 4. Kế hoạch tiếp theo (Hoàn tất nộp báo cáo & Bảo vệ đồ án)

- Chụp lại đầy đủ bộ ảnh giao diện ở chế độ **Nền Sáng (`☀ Sáng`)** và chèn vào báo cáo Word kèm đúng caption và câu tham chiếu.
- Rà soát trọn bộ checklist góp ý giảng viên, xuất bản PDF báo cáo tổng kết và hoàn thiện slide thuyết trình bảo vệ.
- Ôn tập 15 câu hỏi phản biện trong `docs/CAU_HOI_PHAN_BIEN_HOI_DONG.md` và tổng duyệt kịch bản demo trực tiếp hai máy Red–Blue.
