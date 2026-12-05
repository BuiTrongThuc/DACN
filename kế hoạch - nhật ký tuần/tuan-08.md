# Báo cáo công việc tuần 08

**Thời gian:** 30/11/2026 - 05/12/2026  
**Dự án:** GlobalBan - Hệ thống phát hiện hành vi bất thường trên Windows Event Log (Sigma Động + UEBA + 4-Mode ReAct Local AI Agent + 7 Cybersecurity Skills)  
**Người thực hiện:** Nhóm sinh viên

## 1. Công việc đã thực hiện (Đã làm được)

- **Dạy 7 kỹ năng an ninh mạng chuyên sâu cho AI Agent (`src/globalban/agent/skills/`):**
  + *Skill 1 — `sigma_rule_validator`:* Backtest luật Sigma tự sinh trên tập Baseline sạch (tính Projected FPR), chặn đầu độc luật (anti-poisoning), khử trùng lặp, tự siết selector hoặc đẩy vào hàng đợi `pending_human_review`.
  + *Skill 2 — `script_deobfuscator`:* Giải mã đa tầng PowerShell backtick (``I`E`X``), CMD caret (`^`), nối chuỗi, toán tử `-f`, mảng `[char[]]`, Base64 nhiều lớp, `GZipStream`/`DeflateStream`, `-bxor`, tự trích xuất IOC và phân loại ý định mã độc.
  + *Skill 3 — `process_lineage_forensics`:* Dựng cây phả hệ từ `ProcessTree`; phát hiện chuỗi cha-con bất thường (Office/WMI/WebServer → Shell, `svchost` sai cha `services.exe`), giả mạo đường dẫn hệ thống (`T1036.005`), typosquatting (`scvhost.exe`, `lssas.exe`), phần mở rộng kép (`invoice.pdf.exe` — `T1036.007`).
  + *Skill 4 — `network_c2_analyzer`:* Phát hiện nhịp C2 Beaconing (`Sysmon 3`/`5156`) theo Jitter CV (`T1071.001`), DNS Tunneling & DGA (`Sysmon 22`) bằng Shannon Entropy (`T1071.004`/`T1568.002`) và đối chiếu danh mục IOC cục bộ 100% offline.
  + *Skill 5 — `ad_lateral_hunter`:* Săn `Sysmon 10` LSASS (`GrantedAccess` + `CallTrace` — `T1003.001`), Kerberoasting (`4769` RC4 `0x17`), AS-REP (`4768`), Lateral Movement (`4624/4648/5140/5145/7045`), WMI Event Subscription (`19–21`) và IFEO Hijack (`13`).
  + *Skill 6 — `soc_feedback_learner`:* Học ngoại lệ từ phản hồi SOC theo phạm vi chặt `(Host, User, ParentImage, Image, CommandPattern)` có hạn dùng TTL 30 ngày & ghi chuỗi băm kiểm toán; khóa cứng bất khả miễn trừ đối với sự kiện Critical (`1102`, `4719`, `Sysmon 10`, LSASS).
  + *Skill 7 — `dfir_timeline_exporter`:* Dựng DFIR Attack Timeline (Mermaid), xuất bản đồ **MITRE ATT&CK Navigator Layer v4.5 (`.json`)** và gói **STIX 2.1 IOC Bundle (`.json`)**.
  + Tích hợp toàn diện 7 skill vào `AgentRuntime`, `router.py`, `tools.py`, `assistant.py`, `DynamicSigmaEngine` và `live_monitor.py` theo cơ chế nạp động ngữ cảnh (Progressive Disclosure).
- **Hoàn thiện Self-Evolving Dynamic Sigma, Shannon Entropy, SHA-256 Audit Chain & An toàn thực thi:**
  + Xây dựng `DynamicSigmaEngine` (`src/globalban/detection/dynamic_sigma.py`), bổ sung chuỗi băm chống sửa log `SHA-256` (`audit/logger.py`), kiểm thử E2E chặn Windows Firewall + Rollback (`verify_live_firewall_rollback.py`, `tests/test_e2e_live_firewall_rollback.py`), và loại bỏ nguy cơ Self-DoS bằng chính sách chỉ chấm dứt tiến trình theo đúng `PID`.
  + **Khắc phục triệt để lỗi tự đầu độc luật nội bộ:** Xóa rule học nhầm `sigma-dyn-auto-live-eid-4104-1796090539` trong `rules/dynamic_sigma_generated.yml` (do PowerShell 4104 tách khối ScriptBlock con) và vá bộ lọc nội bộ ở `src/globalban/ingestion/windows_source.py` + `live_monitor.py`.
- **Nâng cấp Giao diện Desktop Dashboard (`src/globalban/app.py`) & Chạy Demo chụp lại bộ ảnh mới:**
  + Đồng bộ bố cục chuẩn `dashboard_01`, đảm bảo màn hình sạch (`0` sự kiện / `0` cảnh báo / bảng trống) trước khi bấm **Bắt đầu giám sát**.
  + Thêm thanh cuộn dọc (dark-mode) mượt mà cho khung nhật ký và bảng **Recent Events** (hỗ trợ cuộn 200 sự kiện gần nhất), sửa lỗi tràn nút ở màn hình DPI 125%.
  + Chạy trực tiếp hệ thống trong 2 phút và cập nhật lại toàn bộ 4 ảnh demo thực tế trong `docs/screenshots/` (`dashboard_01_monitor.png` .. `dashboard_04_audit_rollback.png`).
- **Kiểm thử tự động, xuất báo cáo Word & đồng bộ GitHub:**
  + Bổ sung `tests/test_agent_skills.py` (8 test mới); toàn bộ suite `pytest` đạt **78/78 passed** (`0 failed`).
  + Đẩy mã nguồn sạch lên GitHub (`https://github.com/BuiTrongThuc/DACN`, commit `c4833bb`) và xuất báo cáo tuần bản Word hoàn chỉnh tại `docs/BAO_CAO_TUAN_08.docx`.

## 2. Kết quả đạt được

- **Hiệu năng kiểm thử tự động:** `78 passed / 0 failed` (bao gồm 7 skill mới, 4-mode ReAct, E2E Firewall + Rollback, SHA-256 Audit Chain).
- **Kết quả Benchmark 3 phương pháp:** Sigma Tĩnh (`F1 = 0.6667`) vs. UEBA (`F1 = 0.8571`) vs. Kết hợp + ReAct + Sigma Động (`F1 = 1.0000`, `TP = 8, FP = 0, FN = 0`).
- **Tài liệu & minh chứng:** Đầy đủ file báo cáo Word `docs/BAO_CAO_TUAN_08.docx` nhúng sẵn 4 ảnh chạy demo thực tế mới nhất tại `docs/screenshots/`.

## 3. Kế hoạch tiếp theo (Chuẩn bị bảo vệ đồ án)

- Tổng duyệt kịch bản trình diễn 4 phân cảnh theo `docs/KICH_BAN_LIVE_DEMO.md`.
- Kiểm thử bổ sung nếu nhận thêm gói log EVTX mở rộng từ nhóm Red Team và xuất lớp bản đồ MITRE ATT&CK Navigator bằng Skill 7 đưa vào slide thuyết trình.
- Hoàn thiện bản in báo cáo tổng kết đồ án và slide bảo vệ.
