# BÁO CÁO TỔNG KẾT CÔNG VIỆC TUẦN 08 (30/11/2026 – 05/12/2026)

**Dự án:** GlobalBan — Hệ thống phát hiện hành vi bất thường trên Windows Event Log theo hướng phòng thủ và có thể giải thích (Sigma Động + UEBA + 4-Mode ReAct Local AI Agent + 7 Cybersecurity Skills)  
**Thời gian:** 30/11/2026 – 05/12/2026  
**Kho mã nguồn GitHub:** https://github.com/BuiTrongThuc/DACN (nhánh `main`, commit mới nhất: `c4833bb`)  
**Môi trường vận hành:** Windows 11 64-bit | 100% Local AI Runtime (Ollama / LM Studio với `qwen2.5:7b-instruct`, `deepseek-r1:7b`, `qwen2.5-coder:3b-instruct`)  
**Kết quả kiểm thử tự động:** `78 / 78` bài kiểm thử `pytest` đạt **100%** (`0` lỗi hồi quy)

---

## 1. Những công việc ĐÃ LÀM ĐƯỢC trong tuần qua

### 1.1. Dạy 7 Kỹ năng An ninh mạng Chuyên sâu (`7 Cybersecurity Skills`) cho AI Agent
Thiết kế kiến trúc Skill dạng module tại `src/globalban/agent/skills/` theo mô hình **2 lớp** (*Deterministic Python Core* chạy trong `< 2 ms` + *Progressive Disclosure* chỉ nạp 2–4 skill liên quan nhất vào prompt của Local LLM 7B/8B để không loãng ngữ cảnh):

| STT | Tên Skill | Tệp mã nguồn | Năng lực cốt lõi đã tích hợp |
| :---: | :--- | :--- | :--- |
| **01** | `sigma_rule_validator` | `src/globalban/agent/skills/sigma_rule_validator.py` | Backtest luật Sigma tự sinh trên tập Baseline sạch (tính Projected FPR), chặn đầu độc luật (anti-poisoning), khử trùng lặp, tự siết selector hoặc chuyển vào hàng đợi `pending_human_review`. |
| **02** | `script_deobfuscator` | `src/globalban/agent/skills/script_deobfuscator.py` | Giải mã đa tầng PowerShell backtick (``I`E`X``), CMD caret (`^`), nối chuỗi (`'a'+'b'`), toán tử `-f`, mảng `[char[]]`, Base64 nhiều lớp, `GZipStream`/`DeflateStream`, `-bxor`, trích xuất IOC và phân loại ý định mã độc. |
| **03** | `process_lineage_forensics` | `src/globalban/agent/skills/process_lineage_forensics.py` | Dựng cây phả hệ từ `ProcessTree`; phát hiện cặp cha-con bất thường (Office/WMI/WebServer → Shell, `svchost.exe` sai cha `services.exe`), giả mạo đường dẫn (`T1036.005`), typosquatting (`scvhost.exe`, `lssas.exe`), phần mở rộng kép (`invoice.pdf.exe` — `T1036.007`). |
| **04** | `network_c2_analyzer` | `src/globalban/agent/skills/network_c2_analyzer.py` | Phát hiện nhịp C2 Beaconing (`Sysmon 3`/`5156`) qua hệ số biến thiên Jitter CV (`T1071.001`), DNS Tunneling & DGA (`Sysmon 22`) qua Shannon Entropy (`T1071.004`/`T1568.002`) và đối chiếu danh mục IOC cục bộ 100% offline. |
| **05** | `ad_lateral_hunter` | `src/globalban/agent/skills/ad_lateral_hunter.py` | Săn `Sysmon 10` LSASS (`GrantedAccess` bitmask & `CallTrace` — `T1003.001`), Kerberoasting (`4769` RC4 `0x17` — `T1558.003`), AS-REP Roasting (`4768`), chuỗi Lateral Movement (`4624/4648/5140/5145/7045`), WMI Event Subscription (`19–21`) và IFEO Hijack (`13`). |
| **06** | `soc_feedback_learner` | `src/globalban/agent/skills/soc_feedback_learner.py` | Học ngoại lệ từ phản hồi SOC theo phạm vi chặt `(Host, User, ParentImage, Image, CommandPattern)` có hạn dùng TTL 30 ngày & ghi chuỗi băm kiểm toán; khóa cứng bất khả miễn trừ đối với sự kiện Critical (`Event 1102`, `4719`, `Sysmon 10`, LSASS). |
| **07** | `dfir_timeline_exporter` | `src/globalban/agent/skills/dfir_timeline_exporter.py` | Dựng chuỗi thời gian pháp chứng (DFIR Attack Timeline + sơ đồ Mermaid `flowchart LR`), xuất tệp **MITRE ATT&CK Navigator Layer v4.5 (`.json`)** và gói **STIX 2.1 IOC Bundle (`.json`)**. |

- **Tích hợp đầy đủ vào toàn bộ hệ thống:** Cả 7 skill đã được kết nối trực tiếp vào `AgentRuntime` (`src/globalban/agent/runtime.py`), bộ định tuyến `ToolPlan` (`src/globalban/agent/router.py`), 12 công cụ lõi (`src/globalban/agent/tools.py`), `DynamicSigmaEngine` (`src/globalban/detection/dynamic_sigma.py`), Trợ lý SOC (`src/globalban/agent/assistant.py`) và `live_monitor.py`.

### 1.2. Self-Evolving Dynamic Sigma, Shannon Entropy, SHA-256 Audit Chain & Vá lỗi Tự đầu độc Luật
- **Bộ máy Sigma Động Tự Tiến Hóa (`src/globalban/detection/dynamic_sigma.py`):** Tự động tổng hợp luật Sigma chuẩn YAML vào `rules/dynamic_sigma_generated.yml` khi UEBA + ReAct bắt được ca tấn công mà Sigma Tĩnh bỏ sót (`case-07`, `case-08`, `case-09`), tự co giãn mức độ nghiêm trọng theo vai trò (`dev` vs. `vanphong`) và được kiểm chứng bởi **Skill 1** trước khi nạp nóng.
- **Khắc phục triệt để lỗi tự học nhầm luật nội bộ (Self-Monitoring Feedback Loop):**
  - Phát hiện và xóa rule bị tự học nhầm `sigma-dyn-auto-live-eid-4104-1796090539` trong `rules/dynamic_sigma_generated.yml` (do Windows PowerShell Event `4104` tách riêng khối ScriptBlock con của chính lệnh đọc log GlobalBan).
  - Vá nguồn đọc log tại `src/globalban/ingestion/windows_source.py` (nhúng `# GLOBALBAN_INTERNAL_POLL` vào bên trong cả hai khối `Where-Object` và `ForEach-Object`) và bổ sung lớp lọc dự phòng trong `live_monitor.py`.
- **Toàn vẹn kiểm toán & An toàn thực thi:** Hoàn thiện chuỗi băm chống chỉnh sửa `SHA-256 Audit Hash Chain` (`src/globalban/audit/logger.py`), kiểm thử E2E chặn Windows Firewall & hoàn tác Rollback (`verify_live_firewall_rollback.py`, `tests/test_e2e_live_firewall_rollback.py`), và loại bỏ nguy cơ Self-DoS bằng nguyên tắc chỉ dừng tiến trình theo đúng `PID`.

### 1.3. Nâng cấp Giao diện Desktop Dashboard (`src/globalban/app.py`)
- **Đồng bộ bố cục chuẩn `dashboard_01`:** 4 thẻ KPI viết hoa đồng nhất, khối 6 bước Analysis Pipeline (`12 ALLOWLISTED TOOLS + 7 SKILLS`), thanh cấu hình gọn 2 dòng và khung nhật ký màu 5 cấp độ.
- **Màn hình sạch trước khi giám sát & thanh cuộn dọc Dark-Mode:** Trước khi bấm **Bắt đầu giám sát**, các bộ đếm ở mức `0` và khung log/bảng **Recent Events** hoàn toàn trống. Khi giám sát chạy, cả khung nhật ký và bảng **Recent Events** (lưu tối đa 200 sự kiện gần nhất) đều có thanh kéo lên xuống mượt mà và hỗ trợ con lăn chuột.
- **Tối ưu hiển thị DPI 125% trên Windows 11:** Tinh chỉnh kích thước cửa sổ (`1440×830`) và bố cục thanh nút ở tab *Nhật ký & Rollback*, tab *Live Red Team* để không bị đè chữ hay tràn nút.

### 1.4. Kiểm thử Tự động & Đồng bộ GitHub
- Bổ sung bộ kiểm thử chuyên sâu `tests/test_agent_skills.py` (8 test bao phủ cả 7 skill và luồng tích hợp). Toàn bộ suite `pytest` đạt **78/78 passed** (`0 failed`).
- Cập nhật `.gitignore` (bỏ qua `globalban-soc-exceptions.jsonl` và các tệp runtime/bí mật) và đẩy mã nguồn lên nhánh `main` tại https://github.com/BuiTrongThuc/DACN (commit `c4833bb`).

---

## 2. Kết quả Chạy Demo Thực tế (2 Phút) & Ảnh Chụp Màn Hình

Hệ thống đã được chạy thử nghiệm trực tiếp trong 2 phút trên Windows 11 (đọc trực tiếp các kênh Windows Event Log ở chế độ an toàn `dry-run`) và ghi nhận bộ 4 ảnh chụp giao diện mới nhất tại `docs/screenshots/`:

### Hình 1: Màn hình Giám sát (`dashboard_01_monitor.png`)
![Màn hình Giám sát GlobalBan](screenshots/dashboard_01_monitor.png)

### Hình 2: Màn hình Live Red Team & AI Auto-Prevention (`dashboard_02_live_redteam.png`)
![Màn hình Live Red Team](screenshots/dashboard_02_live_redteam.png)

### Hình 3: Màn hình Trợ lý AI SOC Chat (`dashboard_03_ai_soc_chat.png`)
![Màn hình AI SOC Chat](screenshots/dashboard_03_ai_soc_chat.png)

### Hình 4: Màn hình Nhật ký Kiểm tra & Rollback (`dashboard_04_audit_rollback.png`)
![Màn hình Nhật ký kiểm tra và Rollback](screenshots/dashboard_04_audit_rollback.png)

---

## 3. Bảng Tóm tắt Trạng thái Dự án

| Hạng mục | Trạng thái | Kết quả / Minh chứng |
| :--- | :---: | :--- |
| Benchmark đối chứng 3 phương pháp (Sigma vs. UEBA vs. Kết hợp) | ✅ Hoàn thành | Sigma `F1 = 0.6667` \| UEBA `F1 = 0.8571` \| Kết hợp + ReAct + Sigma Động `F1 = 1.0000` (`TP=8, FP=0, FN=0`) |
| 7 Kỹ năng An ninh mạng AI Agent (Skills 1–7) | ✅ Hoàn thành | `src/globalban/agent/skills/`, tích hợp `runtime.py`, `router.py`, `tools.py`, `assistant.py`, `dynamic_sigma.py` |
| Chống tự đầu độc luật đọc log nội bộ | ✅ Hoàn thành | Xóa rule lỗi `#5` trong `rules/dynamic_sigma_generated.yml`, vá `windows_source.py` & `live_monitor.py` |
| Giao diện Desktop Dashboard & Thanh cuộn dọc | ✅ Hoàn thành | `src/globalban/app.py`, 4 ảnh demo thực tế mới nhất trong `docs/screenshots/` |
| Kiểm thử tự động (`pytest`) | ✅ Hoàn thành | **78 / 78 tests passed** (`tests/test_agent_skills.py`, `tests/test_e2e_live_firewall_rollback.py`, ...) |
| Đồng bộ mã nguồn GitHub (`main`) | ✅ Hoàn thành | Commit `c4833bb` đã đẩy lên https://github.com/BuiTrongThuc/DACN |

---

## 4. Kế hoạch tiếp theo (Chuẩn bị Bảo vệ Đồ án)

- Tổng duyệt kịch bản trình diễn trực tiếp 4 phân cảnh theo `docs/KICH_BAN_LIVE_DEMO.md` cùng bộ ảnh demo mới nhất.
- Chạy bổ sung nếu nhận thêm gói log EVTX mở rộng từ nhóm Red Team và xuất bản đồ MITRE ATT&CK Navigator bằng Skill 7 đưa vào slide thuyết trình.
- Đẩy bản cập nhật báo cáo tuần 08 và bộ ảnh demo mới lên GitHub, hoàn thiện bản in báo cáo tổng kết đồ án.
