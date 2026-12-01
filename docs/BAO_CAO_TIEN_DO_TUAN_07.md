# BÁO CÁO TỔNG KẾT CÔNG VIỆC TUẦN 07 (23/11/2026 – 29/11/2026)

**Dự án:** GlobalBan — Hệ thống phát hiện hành vi bất thường trên Windows Event Log theo hướng phòng thủ và có thể giải thích (Sigma + UEBA + 4-Mode ReAct Local AI Agent)  
**Thời gian:** 23/11/2026 – 29/11/2026  
**Môi trường thực nghiệm:** Dell Latitude 5430 | Intel Core i7-1255U (10 nhân, 12 luồng) | 16 GB RAM | Windows 11 Pro (Build 26200) | 100% Local AI Runtime (Ollama / LM Studio với `qwen2.5:7b-instruct`, `llama3.1:8b-instruct`)

---

## 1. Những công việc ĐÃ LÀM ĐƯỢC trong tuần này

### 1.1. Xây dựng hệ thống Hồ sơ Hành vi theo từng Thực thể (`EntityProfiler`) & Chấm điểm UEBA (`UEBAScorer`)
- **Mô hình hóa thói quen theo từng cặp `(Host, User)`** tại `src/globalban/baseline/entity_profiler.py`:
  - Theo dõi độc lập thói quen của từng vai trò người dùng (ví dụ: nhân viên văn phòng `user_vanphong` vs. kỹ thuật viên/lập trình viên `user_dev`).
  - Lưu trữ phân phối khung giờ làm việc chuẩn (`hourly_distribution`, `working_hours_range`), tỷ lệ sử dụng công cụ quản trị (`admin_tools_ratio`), danh sách tiến trình quen thuộc (`executables`), chuỗi tiến trình cha-con (`ParentImage -> Image`), thư mục làm việc và đích kết nối mạng.
- **Bộ chấm điểm lệch chuẩn hành vi theo ngữ cảnh (`UEBAScorer`)** tại `src/globalban/detector/ueba_scorer.py`:
  - Tính điểm lệch chuẩn (`0–100`) theo cửa sổ thời gian 5 phút dựa trên độ hiếm (Rarity / Surprise Score): hoạt động trái khung giờ lịch sử (+25đ), tiến trình chưa từng xuất hiện trong hồ sơ user, chuỗi tiến trình cha-con bất thường, dấu hiệu mã hóa/che giấu dòng lệnh (`-EncodedCommand`, `FromBase64String`, `IEX`) và gom cụm lệnh trinh sát (`whoami`, `ipconfig`, `net`, `tasklist`).

### 1.2. Phát triển Kiến trúc 4-Mode ReAct-as-Detector (`AgentRuntime`) & Trợ lý SOC Ngôn ngữ Tự nhiên (`SOCAssistant`)
- **Nâng cấp `AgentRuntime` (`src/globalban/agent/runtime.py`) thành bộ phát hiện chủ động theo vòng lặp ReAct (`Thought -> Action -> Observation`) với 4 cơ chế cốt lõi:**
  1. **Grey-Zone Triage ReAct (Xử lý vùng xám `30 <= score < 60`):** Chủ động điều tra các tín hiệu vùng xám (như chạy LOLBin `certutil -urlcache` ngay trong giờ hành chính) bằng cách tra cứu độ hiếm trong hồ sơ `EntityProfile` và tri thức RAG/LOLBin để nâng cảnh báo tấn công thật lên mức `ALERT (>= 85)` hoặc hạ cảnh báo nếu hợp lệ.
  2. **Cross-Channel Event Correlation ReAct (Tương quan đa kênh log):** Liên kết các sự kiện phân mảnh giữa `Security` (4624/4688), `PowerShell` (4104), `Sysmon` (1/3/13) và `System` (7045) qua `LogonId` và `ProcessId` để truy vết địa chỉ IP máy tấn công từ xa (ví dụ: đăng nhập WinRM từ xa kèm thực thi PowerShell).
  3. **Multi-Stage Kill-Chain Hunting ReAct (Săn chuỗi tấn công đa giai đoạn):** Khi phát hiện kỹ thuật trinh sát ban đầu (Discovery `T1033`/`T1016`), tự động truy tìm các bước cài cắm bám trụ phía sau (Persistence qua Registry Run Key Sysmon Event 13, Scheduled Task Event 4698, hoặc Service Event 7045).
  4. **Comparative Sigma vs. UEBA Verdict ReAct (Trọng tài phân xử Sigma & UEBA):** Giải quyết xung đột khi Sigma và UEBA bất đồng — tự động **khử báo giả (False Positive Suppression)** đối với các luật Sigma mức Low/Medium báo nhầm thao tác quản trị thường ngày của tài khoản Developer (`user_dev`), đồng thời **bắt chính xác sự kiện đơn lẻ nguy hiểm mức Critical/High** (như xóa nhật ký `EventID 1102` hoặc dump `LSASS MiniDump`) diễn ra ngay trong giờ làm việc mà UEBA đơn lẻ chưa đủ điểm vượt ngưỡng.
- **Xây dựng Trợ lý SOC Ngôn ngữ Tự nhiên (`src/globalban/agent/assistant.py`, `src/globalban/ai_agent/explainer_agent.py`):**
  - Cho phép vấn đáp tiếng Việt tự nhiên về tình trạng an ninh, giải thích ngữ cảnh lịch sử đối chiếu với hành vi vừa xảy ra, ánh xạ MITRE ATT&CK và đề xuất danh sách hành động ứng phó cho SOC / Blue Team.
  - Bổ sung bộ kiểm thử chuyên biệt `tests/test_natural_language_agent.py` và mở rộng `tests/test_agent_runtime.py`.

### 1.3. Chuyển đổi hoàn toàn sang Kiến trúc 100% AI Local (Offline Inference)
- Cấu hình toàn bộ hệ thống (`src/globalban/ai/client.py`, `src/globalban/config.py`, `config/config.yaml`) chạy **100% nội bộ qua Ollama (`http://localhost:11434/v1`) và LM Studio (`http://localhost:1234/v1`)** với các mô hình ngôn ngữ mở (`qwen2.5:7b-instruct`, `llama3.1:8b-instruct`).
- Đảm bảo dữ liệu nhật ký sự kiện Windows nhạy cảm không bao giờ gửi ra Cloud bên ngoài, đồng thời vẫn duy trì cơ chế allowlist payload (`build_risk_payload`) và kiểm toán lời gọi công cụ (`AuditLogger`).

### 1.4. Hoàn thiện Benchmark Đối chứng 3 Phương pháp (Sigma vs. UEBA vs. Kết hợp + ReAct)
- Xây dựng bộ đánh giá chuẩn hóa `src/globalban/evaluation/sigma_benchmark.py`, mở rộng `src/globalban/evaluation/metrics.py` và nâng cấp `run_evaluation_pipeline.py`.
- Xuất báo cáo thực nghiệm chi tiết tại `docs/COMPARISON_SIGMA_UEBA_COMBINED.md` và `evaluation-report.json` trên 11 kịch bản kiểm thử đại diện (3 kịch bản hợp lệ của Văn phòng/Dev + 8 kịch bản tấn công MITRE ATT&CK):
  - **Luật Sigma tĩnh:** `TP = 5, FP = 2, FN = 3, TN = 1` | Precision = `71.43%`, Recall = `62.50%`, F1 = `0.6667`, FPR = `66.67%`.
  - **Mô hình UEBA đơn lẻ:** `TP = 6, FP = 0, FN = 2, TN = 3` | Precision = `100.0%`, Recall = `75.00%`, F1 = `0.8571`, FPR = `0.00%`.
  - **Phương pháp Kết hợp (Sigma + UEBA + 4-Mode ReAct):** `TP = 8, FP = 0, FN = 0, TN = 3` | Precision = `100.0%`, Recall = `100.0%`, F1 = `1.0000`, FPR = `0.00%`, thời gian xử lý trung bình `0.434 ms/ca`.

### 1.5. Nâng cấp Giao diện Desktop Dashboard (`src/globalban/app.py`) & Tài liệu Bàn giao
- Cập nhật giao diện điều khiển trực quan hiển thị bảng so sánh 3 phương pháp, chi tiết từng bước suy luận ReAct (`Thought / Action / Observation`), khung chat Trợ lý SOC và màn hình giám sát trực tiếp `LIVE RED TEAM`.
- Hoàn thiện bộ tài liệu hướng dẫn bàn giao và vận hành: `docs/KE_HOACH_BAN_GIAO.md`, `docs/RED_TEAM_HANDOFF.md`, `docs/OPERATIONS.md`, `docs/COMPARISON_SIGMA_UEBA_COMBINED.md` và `README.md`.

---

## 2. Những công việc CHƯA LÀM ĐƯỢC / ĐANG TỒN ĐỌNG cần hoàn thành tiếp

### 2.1. Thu thập và Đánh giá trên Tập Log EVTX Thực tế Dài ngày từ Máy ảo Red Team (3–7 ngày)
- **Hiện trạng:** Pipeline đọc EVTX, huấn luyện baseline (`train_baseline.py`), bộ đối chiếu 3 phương pháp và 11 ca benchmark chuẩn hóa đã hoạt động hoàn chỉnh, cộng với tập log EVTX đợt đầu (`2.725 sự kiện` trên máy `DESKTOP-3K305I1`). Tuy nhiên, theo tiêu chuẩn nghiệm thu tại `docs/KE_HOACH_BAN_GIAO.md` (Mục 4 & Mục 6), nhóm vẫn cần:
  - Thu thập đủ **ít nhất 3–7 ngày log baseline bình thường liên tục** trên VM Windows tách biệt cho nhiều vai trò người dùng mà không chạy tấn công xen lẫn.
  - Nhận bàn giao đầy đủ gói `redteam-export/` từ nhóm Red Team cho đợt kịch bản tấn công mới (gồm đầy đủ 4 kênh `Security.evtx`, `Sysmon.evtx`, `PowerShell.evtx`, `Defender.evtx`, tệp nhãn `metadata/cases.jsonl` có thời gian `start_utc`/`end_utc`, và bảng mã băm `hashes/*.csv` SHA256).

### 2.2. Đo đạc Hiệu năng & Độ trễ Thực tế của Local LLM (Ollama / LM Studio) khi Chạy Tải Liên tục
- **Hiện trạng:** Chế độ suy luận ReAct có cơ chế dự phòng tất định (deterministic ReAct fallback) rất nhanh (`~0.434 ms/ca`), nhưng khi bật kết nối trực tiếp tới Local LLM (`qwen2.5:7b-instruct` hoặc `llama3.1:8b-instruct` qua Ollama/LM Studio trên CPU/iGPU Intel UHD Graphics của máy Dell Latitude 5430):
  - Chưa có bảng thống kê chi tiết về **thời gian sinh lời giải thích của LLM (tokens/giây, độ trễ mỗi vòng lặp ReAct từ 2–5 bước)** khi xuất hiện hàng loạt cảnh báo đồng thời (alert burst).
  - Cần bổ sung cơ chế hàng đợi bất đồng bộ (async queue / rate-limiting cho LLM) trong `live_monitor.py` để luồng chấm điểm thời gian thực không bị nghẽn khi chờ LLM sinh báo cáo dài.

### 2.3. Kiểm thử Thực chiến Cơ chế Phản ứng Tự động (Active Mitigation & Rollback) trên Môi trường Lab (✅ ĐÃ HOÀN THÀNH)
- **Hiện trạng & Kết quả đã thực hiện:**
  - Đã chuẩn hóa cấu hình lệnh chặn và hoàn tác sang **Windows Defender Firewall (`netsh advfirewall firewall add/delete rule name=GlobalBan-AutoBlock-{ip}`)** tại `src/globalban/config.py`, `config/config.yaml` và `config/config.example.yaml`.
  - Đã nâng cấp `ActionEnforcer` (`src/globalban/actions/enforcer.py`), `RollbackManager` (`src/globalban/audit/rollback.py`) và bổ sung 2 nút tác chiến có phê duyệt của vận hành viên (**"🛡️ Phê duyệt Chặn IP (`dry_run=false`)"** và **"↩ Phê duyệt Hoàn tác (Rollback)"**) ngay trên tab Nhật ký kiểm tra của giao diện `src/globalban/app.py`.
  - Đã xây dựng và chạy thành công kịch bản kiểm thử End-to-End `verify_live_firewall_rollback.py` cùng bộ test tự động `tests/test_e2e_live_firewall_rollback.py` ở chế độ `dry_run: false` (có phê duyệt `approved=True`), xác nhận tạo rule chặn IP `198.41.0.4`, khóa tài khoản hậu môn `backdoor_redteam` (`EventID 4720`) và thực thi lệnh `rollback` xóa rule khôi phục 100% trạng thái ban đầu.

### 2.4. Đóng gói Commit & Đồng bộ Kho mã Git (`git status` còn thay đổi chưa commit)
- **Hiện trạng:** Trong thư mục làm việc hiện tại còn một số tệp mới và tệp cập nhật quan trọng chưa được commit lên nhánh chính (`src/globalban/baseline/entity_profiler.py`, `src/globalban/detector/ueba_scorer.py`, `src/globalban/ai_agent/explainer_agent.py`, `src/globalban/evaluation/sigma_benchmark.py`, `docs/COMPARISON_SIGMA_UEBA_COMBINED.md`, `requirements.txt`, cùng các bản sửa trong `runtime.py`, `metrics.py`, `run_evaluation_pipeline.py`).
- **Việc cần làm:** Chạy rà soát toàn bộ test suite (`pytest`), kiểm tra không lộ dữ liệu nhạy cảm/EVTX thô và thực hiện commit/push sạch sẽ lên GitHub.

### 2.5. Hoàn thiện Báo cáo Tổng kết Đồ án & Kịch bản Live Demo Bảo vệ (✅ ĐÃ HOÀN THÀNH)
- **Kết quả đã thực hiện:**
  - Đã biên soạn cuốn báo cáo chính thức tại `docs/BAO_CAO_CHINH_THUC_DO_AN.md` tích hợp đầy đủ bảng số liệu đối chứng 3 phương pháp (Sigma vs. UEBA vs. Kết hợp + 4-Mode ReAct), sơ đồ kiến trúc 12 công cụ allowlisted và bộ 4 hình chụp giao diện Desktop Dashboard (`docs/screenshots/dashboard_01_monitor.png` .. `dashboard_04_audit_rollback.png`).
  - Đã ghi rõ mục **Giới hạn thực nghiệm (Experimental Limitations)** theo đúng quy định tại Mục 7 của `docs/KE_HOACH_BAN_GIAO.md`, phân biệt minh bạch giữa số liệu trên bộ 11 ca kiểm thử đối chứng chuẩn hóa (`F1 = 1.0000`) và số liệu vận hành pipeline trên tập log EVTX thực tế thu từ máy `DESKTOP-3K305I1` (`2.725 sự kiện`).
  - Đã xây dựng kịch bản trình diễn trực tiếp 4 phân cảnh tại `docs/KICH_BAN_LIVE_DEMO.md` phối hợp Red Team tấn công – Blue Team phát hiện, phê duyệt chặn Firewall (`dry_run: false`), hoàn tác (`rollback`) và vấn đáp ReAct Agent ngay trên Dashboard.

---

## 3. Bảng Tóm tắt Trạng thái Theo Hạng mục

| Hạng mục công việc | Trạng thái | Mức độ hoàn thành | Ghi chú / Tệp liên quan |
| :--- | :---: | :---: | :--- |
| Bộ đọc EVTX & Parser chuẩn hóa XML Windows | ✅ Hoàn thành | 100% | `src/globalban/ingestion/evtx.py`, `parser.py` |
| Hồ sơ hành vi theo `(Host, User)` & `UEBAScorer` | ✅ Hoàn thành | 100% | `src/globalban/baseline/entity_profiler.py`, `ueba_scorer.py` |
| Động cơ 4-Mode ReAct-as-Detector & 12 Tools | ✅ Hoàn thành | 100% | `src/globalban/agent/runtime.py`, `tools.py` |
| Trợ lý SOC ngôn ngữ tự nhiên & `ExplainerAgent` | ✅ Hoàn thành | 100% | `src/globalban/agent/assistant.py`, `explainer_agent.py` |
| Cấu hình 100% AI Local (Ollama / LM Studio) | ✅ Hoàn thành | 100% | `src/globalban/ai/client.py`, `config/config.yaml` |
| Benchmark đối chứng Sigma vs UEBA vs Kết hợp | ✅ Hoàn thành | 100% | `docs/COMPARISON_SIGMA_UEBA_COMBINED.md`, `evaluation-report.json` |
| Giao diện Desktop Dashboard & Live Monitor | ✅ Hoàn thành | 100% | `src/globalban/app.py`, `live_monitor.py`, `docs/screenshots/` |
| Nhận gói EVTX 3–7 ngày + SHA256 mới từ Red Team | ⏳ Đang chờ | 60% | Đã có log đợt 1 (2.725 events), chờ đợt kịch bản mở rộng |
| Đo độ trễ Local LLM thực tế khi tải cao (Burst) | ⏳ Chưa xong | 50% | Cần đo tốc độ sinh token của Qwen/Llama trên CPU/iGPU |
| Kiểm thử Live Firewall Mitigation & Rollback trên VM | ✅ Hoàn thành | 100% | `verify_live_firewall_rollback.py`, `test_e2e_live_firewall_rollback.py` |
| Báo cáo chính thức Đồ án & Kịch bản Live Demo | ✅ Hoàn thành | 100% | `docs/BAO_CAO_CHINH_THUC_DO_AN.md`, `docs/KICH_BAN_LIVE_DEMO.md` |
