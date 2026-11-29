# Báo cáo công việc tuần 07

**Thời gian:** 23/11/2026 - 29/11/2026  
**Dự án:** GlobalBan - Hệ thống phát hiện hành vi bất thường trên Windows Event Log (Sigma + UEBA + 4-Mode ReAct Local AI Agent)  
**Người thực hiện:** Nhóm sinh viên

## 1. Công việc đã thực hiện (Đã làm được)

- **Xây dựng bộ lập hồ sơ hành vi theo từng thực thể (`src/globalban/baseline/entity_profiler.py`) và bộ chấm điểm lệch chuẩn (`src/globalban/detector/ueba_scorer.py`):**
  + Tách biệt hồ sơ thói quen cho từng cặp `(Host, User)` và tự động nhận diện vai trò (`vanphong`, `dev`, `general`).
  + Theo dõi phân phối khung giờ hoạt động, tỷ lệ dùng công cụ quản trị (`admin_tools_ratio`), tiến trình quen thuộc (`executables`), chuỗi tiến trình cha-con (`ParentImage -> Image`), thư mục làm việc và kết nối mạng.
  + Chấm điểm lệch chuẩn hành vi (`0–100`) trong cửa sổ 5 phút kèm danh sách lý do giải thích rõ ràng (`deviation_factors`).
- **Phát triển kiến trúc 4-Mode ReAct-as-Detector (`src/globalban/agent/runtime.py`):**
  + *ReAct #1 (Grey-Zone Triage):* Điều tra các sự kiện vùng xám (`30 <= score < 60`) như chạy LOLBin `certutil -urlcache` trong giờ hành chính bằng cách kết hợp độ hiếm trong `EntityProfile` và tra cứu tri thức RAG/LOLBin để nâng lên cảnh báo thật (`GREY_ZONE_PROMOTED`).
  + *ReAct #2 (Cross-Channel Event Correlation):* Liên kết sự kiện qua nhiều kênh (`Security 4624/4688`, `PowerShell 4104`, `Sysmon 1/3/13`, `System 7045`) theo `LogonId` và `ProcessId` để tìm IP nguồn tấn công từ xa.
  + *ReAct #3 (Multi-Stage Kill-Chain Hunting):* Chủ động săn chuỗi tấn công đa giai đoạn từ bước trinh sát (Discovery) đến bước cài cắm bám trụ (Persistence qua Scheduled Task 4698, Registry Run Key Sysmon 13, Service 7045).
  + *ReAct #4 (Comparative Sigma vs. UEBA Arbitration):* Phân xử xung đột giữa Sigma và UEBA — khử cảnh báo giả (`FALSE_POSITIVE_SUPPRESSED`) khi tài khoản Developer chạy lệnh kiểm tra hệ thống thường ngày, và bắt chính xác các sự kiện đơn lẻ mức Critical của Sigma (`SIGMA_CRITICAL_CONFIRMED`) như xóa nhật ký `EventID 1102` hay dump `LSASS MiniDump` trong giờ hành chính.
- **Xây dựng Trợ lý SOC Ngôn ngữ Tự nhiên & Agent Giải thích (`src/globalban/agent/assistant.py`, `src/globalban/ai_agent/explainer_agent.py`):**
  + Hỗ trợ hỏi đáp tiếng Việt tự nhiên, đối chiếu thói quen lịch sử với hành vi bất thường vừa xảy ra, ánh xạ kỹ thuật MITRE ATT&CK và sinh khuyến nghị phản ứng cho SOC.
- **Chuyển đổi sang vận hành 100% AI Local (Offline Inference):**
  + Cấu hình `AIClient` và `config/config.yaml` kết nối trực tiếp với Local AI Runtime (**Ollama** `http://localhost:11434/v1` / **LM Studio** `http://localhost:1234/v1`) sử dụng mô hình mở `qwen2.5:7b-instruct` và `llama3.1:8b-instruct` trên máy thực nghiệm Dell Latitude 5430 (Intel Core i7-1255U, 16GB RAM), đảm bảo không gửi dữ liệu log ra ngoài Internet.
- **Hoàn thiện Benchmark Đối chứng 3 Phương pháp (`src/globalban/evaluation/sigma_benchmark.py`, `run_evaluation_pipeline.py`):**
  + Chạy thực nghiệm so sánh định lượng giữa **Luật Sigma tĩnh**, **Mô hình UEBA**, và **Kết hợp (Sigma + UEBA + 4-Mode ReAct)** trên cùng tập 11 kịch bản kiểm thử chuẩn hóa.
  + Xuất báo cáo phân tích chuyên sâu tại `docs/COMPARISON_SIGMA_UEBA_COMBINED.md` và `evaluation-report.json`.

## 2. Kết quả đạt được

- **Bảng đối chiếu hiệu năng 3 phương pháp (`docs/COMPARISON_SIGMA_UEBA_COMBINED.md`):**
  + **Sigma tĩnh:** `TP=5, FP=2, FN=3, TN=1` | Precision = `71.43%`, Recall = `62.50%`, F1 = `0.6667`, FPR = `66.67%`.
  + **UEBA đơn lẻ:** `TP=6, FP=0, FN=2, TN=3` | Precision = `100.0%`, Recall = `75.00%`, F1 = `0.8571`, FPR = `0.00%`.
  + **Kết hợp (Sigma + UEBA + 4-Mode ReAct):** `TP=8, FP=0, FN=0, TN=3` | Precision = `100.0%`, Recall = `100.0%`, F1 = `1.0000`, FPR = `0.00%`, thời gian phát hiện trung bình `0.434 ms`.
- **Kiểm thử tự động:** Bổ sung các bộ test mới (`tests/test_natural_language_agent.py`, mở rộng `tests/test_agent_runtime.py`, `tests/test_evaluation_protocol.py`, `tests/test_router.py`), đảm bảo toàn bộ pipeline hoạt động ổn định.

## 3. Những việc chưa làm được / Khó khăn và tồn đọng

- **Chưa nhận đủ bộ log EVTX thực tế dài ngày (3–7 ngày) và gói bàn giao đợt mới từ Red Team:** Hiện mới có tập log EVTX đợt 1 (`2.725 sự kiện`) và bộ 11 ca benchmark chuẩn hóa; vẫn cần Red Team bàn giao gói `redteam-export/` đầy đủ (gồm `Security.evtx`, `Sysmon.evtx`, `PowerShell.evtx`, `Defender.evtx`, `metadata/cases.jsonl` và file băm `SHA256`) cho các kịch bản tấn công mở rộng.
- **Chưa đo đạc đầy đủ tốc độ sinh token và độ trễ của Local LLM khi xảy ra bão cảnh báo (Alert Burst):** Khi gọi trực tiếp mô hình 7B/8B qua Ollama trên CPU/iGPU (Intel UHD Graphics), thời gian phản hồi của LLM chậm hơn nhiều so với luồng chấm điểm tất định (`0.434 ms`), cần cơ chế hàng đợi bất đồng bộ để không làm trễ luồng `live_monitor.py`.
- **Chưa kiểm thử thực chiến tính năng chặn tường lửa tự động (`dry_run: false`) và hoàn tác (`rollback`) trên VM Lab:** Các thao tác phản ứng vẫn đang chạy ở chế độ mô phỏng an toàn (`dry_run: true`).
- **Chưa commit các tệp mã nguồn mới nhất lên Git:** Nhiều module mới trong tuần 07 vẫn đang ở trạng thái modified/staged trong working tree.

## 4. Kế hoạch tiếp theo (Tuần 08)

- Phối hợp với Red Team để nhận gói log EVTX đợt mới có đầy đủ `cases.jsonl` và mã băm SHA256, chạy lại toàn bộ pipeline đánh giá trên dữ liệu VM thực tế.
- Tối ưu hóa hàng đợi gọi Local LLM (Ollama / LM Studio) và đo đạc thời gian phản hồi thực tế của mô hình `qwen2.5:7b-instruct` / `llama3.1:8b-instruct`.
- Kiểm thử quy trình phê duyệt chặn tường lửa (Active Mitigation) và Rollback trên máy ảo Windows Lab.
- Commit toàn bộ mã nguồn đã kiểm thử lên GitHub và hoàn thiện cuốn báo cáo tổng kết đồ án cùng slide thuyết trình bảo vệ.
