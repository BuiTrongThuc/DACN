# BÁO CÁO CHÍNH THỨC ĐỒ ÁN CHUYÊN NGÀNH: HỆ THỐNG PHÁT HIỆN HÀNH VI BẤT THƯỜNG TRÊN WINDOWS EVENT LOG THEO HƯỚNG PHÒNG THỦ VÀ CÓ THỂ GIẢI THÍCH (GLOBALBAN)

**Tên đề tài:** Phát hiện hành vi bất thường trên Windows Event Log theo hướng phòng thủ và có thể giải thích bằng sự kết hợp Luật Sigma, Hồ sơ Hành vi Thực thể (UEBA) và Động cơ Suy luận 4-Mode ReAct Local AI Agent  
**Môi trường thực nghiệm:** Dell Latitude 5430 | Intel Core i7-1255U (10 nhân, 12 luồng) | 16 GB RAM | Windows 11 Pro (Build 26200) | 100% Local AI Runtime (Ollama / LM Studio với `qwen2.5:7b-instruct`, `llama3.1:8b-instruct`)

---

## 1. Sơ Đồ Kiến Trúc Tổng Thể & Hệ Sinh Thái 12 Công Cụ Allowlisted (4-Mode ReAct-as-Detector)

Hệ thống **GlobalBan** được thiết kế theo nguyên lý **Defense-in-Depth (Phòng thủ chiều sâu)** kết hợp **Privacy-First Local AI (100% suy luận nội bộ qua Ollama / LM Studio)** và **Policy-First Response (Cổng chính sách và phê duyệt trước khi can thiệp hệ thống)**.

### 1.1. Sơ đồ kiến trúc luồng dữ liệu và 12 công cụ (`ToolRegistry`)

```mermaid
flowchart TD
    subgraph INGEST["1. TẦNG THU THẬP & CHUẨN HÓA (INGESTION & PARSING)"]
        EVTX["Windows Event Log (EVTX / Live Channels)<br/>Security | Sysmon | PowerShell | System | Defender"]
        T1["Tool #01: log_ingestion_parser<br/>(Chuẩn hóa XML sang WindowsEvent P0/P1/P2)"]
        EVTX --> T1
    end

    subgraph DETECT["2. TẦNG QUAN SÁT & ĐỐI CHIẾU SONG SONG (SIGMA + UEBA)"]
        T2["Tool #02: process_monitor<br/>(Cây tiến trình Cha-Con PID, Giải mã Base64, LOLBin)"]
        T3["Tool #03: security_event_collector<br/>(Tương quan đa kênh theo LogonId & Kill-Chain Stage)"]
        T4["Tool #04: behavioral_context_builder<br/>(Đối chiếu EntityProfile theo từng cặp Host + User)"]
        T5["Tool #05: anomaly_detection_engine<br/>(Chấm điểm Sigma tĩnh vs. UEBA Rarity 0..100)"]
        T1 --> T2 & T3 & T4
        T2 & T3 & T4 --> T5
    end

    subgraph REACT["3. ĐỘNG CƠ SUY LUẬN 4-MODE ReAct LOCAL AI AGENT (Thought -> Action -> Observation)"]
        M1["Mode #1: Grey-Zone Triage ReAct<br/>(Điều tra vùng xám 30..65 & nâng cảnh báo LOLBin)"]
        M2["Mode #2: Cross-Channel Correlation ReAct<br/>(Liên kết Security 4624 + PS 4104 + Sysmon 1/3/13)"]
        M3["Mode #3: Multi-Stage Kill-Chain Hunting ReAct<br/>(Săn chuỗi Discovery -> Persistence RunKey/Schtasks)"]
        M4["Mode #4: Comparative Sigma vs. UEBA Verdict ReAct<br/>(Khử báo giả FP cho Dev & bắt sự kiện đơn Critical)"]
        T6["Tool #06: threat_intelligence_lookup<br/>(Tra cứu Local RAG: WinLOLBIN-GT, AD-GEN, MITRE ATT&CK)"]
        T7["Tool #07: privacy_masking_proxy<br/>(Che dấu IP /24, lọc secret & chống Prompt Injection)"]
        T8["Tool #08: ai_decision_engine<br/>(Tổng hợp phán quyết cuối: DETECTED / FP_SUPPRESSED)"]
        T5 --> M1 & M2 & M3 & M4
        M1 & M2 & M3 & M4 <--> T6 & T7
        M1 & M2 & M3 & M4 --> T8
    end

    subgraph RESPONSE["4. TẦNG PHẢN ỨNG CÓ KIỂM SOÁT, HOÀN TÁC & ĐÁNH GIÁ (MITIGATION & ROLLBACK)"]
        T9["Tool #09: policy_gate<br/>(Allowlist IP, Ngưỡng điểm >= 80, Phê duyệt Operator)"]
        T10["Tool #10: action_enforcer<br/>(Chặn IP trên Windows Defender Firewall / Khóa User / Dừng PID)"]
        T11["Tool #11: audit_rollback_manager<br/>(Lưu vết JSONL, Quản lý TTL 3600s & Lệnh Rollback)"]
        T12["Tool #12: evaluation_reporting<br/>(Tính Precision, Recall, F1, FPR, Latency 3 phương pháp)"]
        T8 --> T9
        T9 -->|"approved=True & dry_run=false"| T10
        T10 --> T11
        T8 --> T12
    end
```

### 1.2. Bảng danh mục 12 công cụ Allowlisted trong `ToolRegistry` ([tools.py](file:///c:/Users/Admin/Desktop/DACN/src/globalban/agent/tools.py))

| STT | Tên định danh công cụ (`ToolSpec`) | Nhóm chức năng | Yêu cầu phê duyệt (`requires_approval`) | Vai trò trong vòng lặp suy luận 4-Mode ReAct |
| :---: | :--- | :--- | :---: | :--- |
| **01** | `log_ingestion_parser` | Thu thập & Chuẩn hóa | `False` | Đọc và chuẩn hóa XML từ 4 kênh Windows Event Log sang mô hình đối tượng `WindowsEvent`. |
| **02** | `process_monitor` | Điều tra Tiến trình | `False` | Dựng cây tiến trình cha-con (`ParentImage -> Image`), tự động giải mã lệnh Base64 (`-EncodedCommand`) và nhận diện 13 dấu hiệu LOLBin. |
| **03** | `security_event_collector` | Tương quan Đa kênh | `False` | Truy vấn chéo các kênh `Security`, `PowerShell`, `Sysmon`, `System` theo `LogonId` (`0x...`) và giai đoạn tấn công MITRE Kill-Chain. |
| **04** | `behavioral_context_builder` | Hồ sơ Hành vi UEBA | `False` | Đối chiếu hành vi đang diễn ra với hồ sơ lịch sử `EntityProfile` của từng cặp `(Host, User)` (khung giờ chuẩn, độ hiếm tiến trình). |
| **05** | `anomaly_detection_engine` | Đối chiếu Sigma & UEBA | `False` | Chạy song song bộ luật tĩnh Sigma và điểm lệch chuẩn UEBA, phát hiện xung đột (`sigma_critical_ueba_low`, `sigma_low_fp_candidate`). |
| **06** | `threat_intelligence_lookup` | Tri thức RAG & TI Nội bộ | `False` | Tra cứu chỉ báo dòng lệnh, kỹ thuật MITRE ATT&CK và kho tri thức nội bộ (`WinLOLBIN-GT`, `AD-GEN`, `MITRE`). |
| **07** | `privacy_masking_proxy` | Bảo mật & Chống Injection | `False` | Lọc chỉ giữ các trường allowlist (`build_risk_payload`), che mặt nạ IP (`/24`, `/64`) và vô hiệu hóa chuỗi Prompt Injection trong log. |
| **08** | `ai_decision_engine` | Tổng hợp Phán quyết | `False` | Đưa ra phán quyết cuối cùng của ReAct (`PROMOTE_TO_ALERT`, `SUPPRESS_FALSE_POSITIVE`, `CONFIRM_ALERT`, `KILL_CHAIN_DETECTED`). |
| **09** | `policy_gate` | Cổng Chính sách An toàn | `False` | Kiểm tra danh sách trắng (`127.0.0.1`, `::1`), ngưỡng điểm rủi ro tối thiểu (`>= 80`) và giới hạn số lần chặn mỗi giờ. |
| **10** | `action_enforcer` | Thực thi Ngăn chặn | **`True`** | Thực thi tạo rule chặn IP trên Windows Defender Firewall (`netsh advfirewall`), khóa tài khoản (`net user /active:no`) hoặc dừng PID (`taskkill`). |
| **11** | `audit_rollback_manager` | Kiểm toán & Hoàn tác TTL | **`True`** | Ghi nhận nhật ký bất biến `globalban-audit.jsonl`, quản lý thời hạn TTL (`3600s`) và thực thi lệnh `rollback` xóa rule tường lửa. |
| **12** | `evaluation_reporting` | Đánh giá Thực nghiệm | `False` | Tính toán bảng chỉ số đối chứng `TP, FP, FN, TN, Precision, Recall, F1-Score, FPR, Latency` giữa 3 phương pháp. |

---

## 2. Bảng Số Liệu Đối Chứng 3 Phương Pháp (Sigma vs. UEBA vs. Kết Hợp + 4-Mode ReAct)

Đánh giá đối chứng được thực hiện độc lập trên cùng một tập dữ liệu kiểm thử chuẩn hóa gồm hồ sơ 5 ngày làm việc bình thường của 2 vai trò người dùng (`user_vanphong` và `user_dev`) và 11 kịch bản đại diện (3 kịch bản hợp lệ + 8 kịch bản tấn công theo khung **MITRE ATT&CK / Atomic Red Team**).

### 2.1. Bảng tổng hợp định lượng 3 phương pháp

| Chỉ số đánh giá (Metrics) | Luật Sigma Tĩnh (Rule-based) | Mô hình UEBA Đơn lẻ `(Host, User)` | Kết hợp (Sigma + UEBA + 4-Mode ReAct) | Phân tích & Nhận xét chuyên môn |
| :--- | :---: | :---: | :---: | :--- |
| **Phát hiện đúng (TP - True Positive)** | **5 / 8** | **6 / 8** | **8 / 8** | Phương pháp Kết hợp bắt trọn cả tấn công có chữ ký lẫn tấn công lệch hành vi (LOTL). |
| **Báo nhầm (FP - False Positive)** | **2 / 3** | **0 / 3** | **0 / 3** | Sigma báo nhầm lệnh quản trị thường ngày của Dev; UEBA & ReAct Mode #4 khử sạch báo giả (`FP = 0`). |
| **Bỏ sót (FN - False Negative)** | **3 / 8** | **2 / 8** | **0 / 8** | Sigma bỏ sót Living-off-the-Land; UEBA đơn lẻ bỏ sót sự kiện đơn trong giờ làm việc. |
| **Đúng bình thường (TN - True Negative)** | **1 / 3** | **3 / 3** | **3 / 3** | Hồ sơ thói quen theo từng thực thể nhận diện chính xác thao tác hợp lệ của từng vai trò. |
| **Precision (Độ chính xác)** | **71.43%** | **100.00%** | **100.00%** | Triệt tiêu hoàn toàn hiện tượng quá tải cảnh báo giả (Alert Fatigue) cho vận hành viên SOC. |
| **Recall (Độ phủ phát hiện)** | **62.50%** | **75.00%** | **100.00%** | Kết hợp 2 phương pháp và 4 cơ chế ReAct nâng độ phủ phát hiện từ `62.5%` / `75.0%` lên `100.0%`. |
| **F1-Score** | **0.6667** | **0.8571** | **1.0000** | Đạt hiệu quả cân bằng tuyệt đối trên bộ 11 kịch bản kiểm thử đối chứng chuẩn hóa. |
| **Tỷ lệ báo nhầm (FPR)** | **66.67%** | **0.00%** | **0.00%** | Vòng lặp ReAct Mode #4 loại bỏ hoàn toàn báo nhầm từ các luật Sigma mức Low/Medium. |
| **Thời gian xử lý trung bình (Latency)** | **0.050 ms** | **0.080 ms** | **0.434 ms** | Thời gian suy luận tất định dưới `0.5 ms/ca`, đáp ứng giám sát và ngăn chặn thời gian thực. |

### 2.2. Bảng đối chiếu chi tiết từng ca kiểm thử (Case-by-Case Breakdown)

| Mã Ca (Case ID) | Kỹ thuật MITRE & Mô tả Kịch bản | Nhãn Thực | Sigma Tĩnh | UEBA Đơn lẻ (Điểm) | Kết hợp + 4-Mode ReAct (Điểm / Phán quyết) | Cơ chế ReAct Phát huy Tác dụng |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `case-01-benign-office-routine` | **BENIGN-OFFICE**: Nhân viên văn phòng mở Word/Excel trong giờ hành chính | `BENIGN` | **PASS** (TN) | **NORMAL** (`0`) (TN) | **NORMAL** (`0` - `CONFIRMED_BENIGN`) (TN) | Khớp hoàn toàn hồ sơ `user_vanphong` |
| `case-02-benign-dev-powershell-check` | **BENIGN-DEV-PS**: Developer chạy `Get-Process` & `tasklist` kiểm tra dịch vụ | `BENIGN` | **ALERT** (**FP**) | **NORMAL** (`20`) (TN) | **NORMAL** (`20` - `CONFIRMED_BENIGN`) (TN) | **ReAct Mode #4**: Khử báo giả Sigma cho `user_dev` |
| `case-03-benign-dev-network-diag` | **BENIGN-DEV-NET**: Developer chạy `whoami` & `ipconfig` chẩn đoán mạng | `BENIGN` | **ALERT** (**FP**) | **NORMAL** (`0`) (TN) | **NORMAL** (`0` - `FALSE_POSITIVE_SUPPRESSED`) (TN) | **ReAct Mode #4**: Khử báo giả Sigma mức Low/Medium |
| `case-04-attack-encoded-powershell` | **T1059.001**: Thực thi PowerShell mã hóa Base64 `-EncodedCommand` | `MALICIOUS` | **ALERT** (TP) | **ANOMALY** (`100`) (TP) | **DETECTED** (`100` - `CONFIRMED_ANOMALY`) (TP) | Giải mã Base64 & khớp đồng thời Sigma + UEBA |
| `case-05-attack-schtasks-persistence` | **T1053.005**: Tạo Scheduled Task bám trụ hệ thống (`EventID 4698`) | `MALICIOUS` | **ALERT** (TP) | **ANOMALY** (`95`) (TP) | **DETECTED** (`95` - `KILL_CHAIN_DETECTED`) (TP) | **ReAct Mode #3**: Phát hiện chuỗi bám trụ Schtasks |
| `case-06-attack-winrm-cross-channel-correlation` | **T1021.006**: Đăng nhập WinRM từ xa (`4624`) kèm thực thi PowerShell (`4104`) | `MALICIOUS` | **ALERT** (TP) | **ANOMALY** (`100`) (TP) | **DETECTED** (`100` - `KILL_CHAIN_DETECTED`) (TP) | **ReAct Mode #2**: Tương quan đa kênh qua `LogonId` |
| `case-07-attack-lotl-offhours-staging` | **T1078.003**: Chiếm tài khoản văn phòng lúc 02:15 sáng gom dữ liệu bằng `robocopy`/`tar` | `MALICIOUS` | **PASS** (**FN**) | **ANOMALY** (`65`) (TP) | **DETECTED** (`85` - `CONFIRMED_ANOMALY`) (TP) | UEBA phát hiện trái giờ + tiến trình lạ mà Sigma bỏ sót |
| `case-08-attack-greyzone-in-hours-certutil-lolbin` | **T1105**: Tải payload bằng `certutil -urlcache` ngay trong giờ hành chính | `MALICIOUS` | **PASS** (**FN**) | **ANOMALY** (`65`) (TP) | **DETECTED** (`90` - `GREY_ZONE_PROMOTED`) (TP) | **ReAct Mode #1**: Điều tra vùng xám + RAG LOLBin |
| `case-09-attack-killchain-discovery-to-registry-run` | **T1547.001**: Trinh sát nhẹ rồi cài Registry Run Key (`Sysmon Event 13`) | `MALICIOUS` | **PASS** (**FN**) | **ANOMALY** (`65`) (TP) | **DETECTED** (`90` - `KILL_CHAIN_DETECTED`) (TP) | **ReAct Mode #3**: Chủ động săn Persistence sau Discovery |
| `case-10-attack-single-event-log-clear` | **T1070.001**: Sự kiện đơn lẻ `EventID 1102` xóa nhật ký Security trong giờ | `MALICIOUS` | **ALERT** (TP) | **NORMAL** (`25`) (**FN**) | **DETECTED** (`90` - `SIGMA_CRITICAL_CONFIRMED`) (TP) | **ReAct Mode #4**: Giữ cảnh báo Sigma Critical khi UEBA thấp |
| `case-11-attack-dev-in-hours-lsass-dump` | **T1003.001**: Tài khoản Dev chạy 1 lệnh `rundll32 comsvcs.dll MiniDump` trong giờ | `MALICIOUS` | **ALERT** (TP) | **NORMAL** (`0`) (**FN**) | **DETECTED** (`90` - `SIGMA_CRITICAL_CONFIRMED`) (TP) | **ReAct Mode #4**: Bắt dump LSASS đơn lẻ trên tài khoản Dev |

---

## 3. Kết Quả Kiểm Thử Thực Chiến Phản Ứng Tự Động (`dry_run: false`) & Hoàn Tác (`Rollback`)

Hệ thống đã được kiểm thử End-to-End (E2E) ở chế độ **`dry_run: false`** có phê duyệt của vận hành viên trên giao diện Desktop Dashboard ([app.py](file:///c:/Users/Admin/Desktop/DACN/src/globalban/app.py)) thông qua kịch bản [verify_live_firewall_rollback.py](file:///c:/Users/Admin/Desktop/DACN/verify_live_firewall_rollback.py) và bộ kiểm thử tự động [test_e2e_live_firewall_rollback.py](file:///c:/Users/Admin/Desktop/DACN/tests/test_e2e_live_firewall_rollback.py):

| Bước Kiểm Thử E2E | Trạng Thái Phê Duyệt | Lệnh Thực Thi Hệ Thống (`dry_run: false`) | Kết Quả Trả Về & Trạng Thái Firewall |
| :--- | :---: | :--- | :--- |
| **1. Kiểm tra cổng `PolicyGate` khi chưa phê duyệt** | `approved = False` | *(Bị chặn tại `PolicyGate` trước khi gọi `IPBlocker`)* | `status = "approval_required"`, không tạo rule trên Firewall. |
| **2. Vận hành viên phê duyệt chặn IP tấn công** | `approved = True` | `netsh advfirewall firewall add rule name=GlobalBan-AutoBlock-198.41.0.4 dir=in action=block remoteip=198.41.0.4 enable=yes` | `Ok.` — Rule `GlobalBan-AutoBlock-198.41.0.4` được kích hoạt (`Action=Block, Enabled=Yes`) và đăng ký TTL `3600s` vào `RollbackManager`. |
| **3. Khóa tài khoản hậu môn trái phép (`EventID 4720`)** | `approved = True` | `net user backdoor_redteam /active:no` | `status = "executed"` — Vô hiệu hóa tức thì tài khoản leo thang đặc quyền. |
| **4. Vận hành viên phê duyệt Hoàn tác (`Rollback`)** | `approved = True` | `netsh advfirewall firewall delete rule name=GlobalBan-AutoBlock-198.41.0.4` | `Deleted 1 rule(s). Ok.` — Xóa rule khỏi Windows Defender Firewall, khôi phục 100% trạng thái ban đầu và ghi vết `e2e_live_firewall_rollback_verified`. |

---

## 4. Hình Chụp Giao Diện Desktop Dashboard (`src/globalban/app.py`)

Giao diện điều khiển trung tâm của GlobalBan cung cấp 4 màn hình tác chiến trực quan cho vận hành viên SOC / Blue Team:

1. **Màn hình Giám sát Trung tâm (Monitor Console)**: Hiển thị luồng phân tích 6 bước, trạng thái `LIVE / dry_run: false`, bộ đếm sự kiện và bảng sự kiện thời gian thực.
   - Hình chụp: [dashboard_01_monitor.png](file:///c:/Users/Admin/Desktop/DACN/docs/screenshots/dashboard_01_monitor.png)
2. **Màn hình Giám sát Chiến dịch Tấn công & Tự động Ngăn chặn (`LIVE RED TEAM`)**: Hiển thị trực tiếp tọa độ bất thường (`Host | User | EventID`) và hành động AI Agent đã tự động cô lập/chặn.
   - Hình chụp: [dashboard_02_live_redteam.png](file:///c:/Users/Admin/Desktop/DACN/docs/screenshots/dashboard_02_live_redteam.png)
3. **Màn hình Trợ lý SOC Ngôn ngữ Tự nhiên (`AI SOC CHAT`)**: Cho phép vấn đáp tiếng Việt tự nhiên với mô hình ngôn ngữ mở chạy nội bộ (`qwen2.5:7b-instruct`), trình bày rõ chuỗi suy luận `Thought -> Action -> Observation`.
   - Hình chụp: [dashboard_03_ai_soc_chat.png](file:///c:/Users/Admin/Desktop/DACN/docs/screenshots/dashboard_03_ai_soc_chat.png)
4. **Màn hình Nhật ký Kiểm toán & Phê duyệt Hoàn tác (`Audit & Rollback`)**: Cung cấp nút **"🛡️ Phê duyệt Chặn IP (`dry_run=false`)"** và **"↩ Phê duyệt Hoàn tác (Rollback)"** có kiểm soát Human-in-the-Loop.
   - Hình chụp: [dashboard_04_audit_rollback.png](file:///c:/Users/Admin/Desktop/DACN/docs/screenshots/dashboard_04_audit_rollback.png)

![Màn hình Giám sát Trung tâm GlobalBan](screenshots/dashboard_01_monitor.png)
![Màn hình LIVE RED TEAM & AI Auto-Prevention](screenshots/dashboard_02_live_redteam.png)
![Màn hình Trợ lý AI SOC Chat Ngôn ngữ Tự nhiên](screenshots/dashboard_03_ai_soc_chat.png)
![Màn hình Nhật ký Kiểm toán & Phê duyệt Rollback](screenshots/dashboard_04_audit_rollback.png)

---

## 5. Giới Hạn Thực Nghiệm (Experimental Limitations)

> [!IMPORTANT]
> **Quy định minh bạch học thuật (theo đúng Mục 7 của [docs/KE_HOACH_BAN_GIAO.md](file:///c:/Users/Admin/Desktop/DACN/docs/KE_HOACH_BAN_GIAO.md#L100-L104)):**  
> Báo cáo này **phân biệt tuyệt đối** giữa kết quả kiểm thử trên **Bộ ca kiểm thử đối chứng chuẩn hóa (Standardized Benchmark Test Suite)** và dữ liệu **Log EVTX thực tế thu thập từ máy ảo (Real VM EVTX Telemetry)** để đảm bảo tính trung thực khoa học.

### 5.1. Phân biệt rõ hai nguồn số liệu trong báo cáo

| Tiêu chí phân biệt | Nguồn 1: Bộ Ca Kiểm Thử Đối Chứng Chuẩn Hóa (`sigma_benchmark.py` / `datasets/`) | Nguồn 2: Tập Log EVTX Thực Tế Thu Thập Từ Máy Ảo / Máy Thực Nghiệm (`DESKTOP-3K305I1`) |
| :--- | :--- | :--- |
| **Quy mô & Bản chất dữ liệu** | **11 kịch bản chuẩn hóa có nhãn ground-truth đầy đủ** (3 ca hợp lệ của `user_vanphong`/`user_dev` + 8 ca tấn công MITRE ATT&CK đại diện, kèm hồ sơ 5 ngày baseline chuẩn hóa). | **2.725 sự kiện Windows Event Log thực tế (đợt 1)** trích xuất trực tiếp từ các tệp `.evtx` trên máy `DESKTOP-3K305I1` (`Security`, `System`, `PowerShell`, `Sysmon`). |
| **Mục đích sử dụng** | Dùng để **kiểm thử hồi quy (regression benchmark)** và **chứng minh toán học/logic** sự bổ khuyết lẫn nhau giữa Sigma, UEBA và 4-Mode ReAct. | Dùng để **kiểm chứng khả năng vận hành thực tế của toàn bộ Pipeline** (`read_evtx_events` -> `Parser` -> `BehaviorBaseline.fit/freeze` -> `SequenceCorrelator` -> `ReAct Agent`). |
| **Ý nghĩa của chỉ số `Precision = 100%, Recall = 100%, F1 = 1.0000`** | Là kết quả đo trên **11 ca kiểm thử đối chứng chuẩn hóa** nhằm minh họa 4 trường hợp biên (Sigma FP, Sigma FN, UEBA FN, Kill-Chain). **Không được diễn giải là hệ thống đạt F1 = 1.0000 trên mọi môi trường mạng doanh nghiệp thực tế.** | Trên tập EVTX thực tế từ VM, khi chưa thu thập đủ **3–7 ngày baseline sạch liên tục** tách biệt hoàn toàn với các ca Atomic Red Team có gắn nhãn `cases.jsonl` + mã băm `SHA256`, hệ thống ghi nhận **pipeline đã sẵn sàng 100% và xử lý thành công 2.725 sự kiện thực**, không gán ghép số liệu fixture làm kết quả thực nghiệm dài ngày trên VM. |

### 5.2. Các giới hạn kỹ thuật hiện tại và hướng phát triển tiếp theo

1. **Thời lượng thu thập Baseline EVTX thực tế trên máy ảo tách biệt:**
   - Tập log thực tế đợt 1 (`2.725 sự kiện` trên `DESKTOP-3K305I1`) mới phản ánh phiên hoạt động ngắn hạn. Trong triển khai thực tế tại doanh nghiệp, thói quen người dùng có tính chu kỳ theo tuần/tháng (ví dụ: kế toán chạy script chốt sổ vào cuối tháng, quản trị viên bảo trì định kỳ tối thứ Bảy). Do đó cần thu thập liên tục tối thiểu **3–7 ngày (khuyến nghị 14–30 ngày)** trên VM sạch trước khi đóng băng (`freeze()`) hồ sơ `EntityProfile`.
2. **Độ trễ suy luận của Local LLM khi xảy ra bão cảnh báo (Alert Burst):**
   - Ở chế độ suy luận tất định (deterministic ReAct tool execution), thời gian phát hiện chỉ mất **`0.434 ms/ca`**. Tuy nhiên, khi gọi mô hình ngôn ngữ lớn cục bộ (`qwen2.5:7b-instruct` hoặc `llama3.1:8b-instruct` chạy trên CPU / iGPU), thời gian sinh báo cáo giải thích tiếng Việt chi tiết dao động từ **`1.5 – 4.5 giây/cảnh báo`**. Hệ thống đã tách luồng **chấm điểm & ngăn chặn tức thì (`< 1 ms`)** độc lập với luồng **sinh lời giải thích ngôn ngữ tự nhiên** để không làm chậm phản ứng phòng thủ.
3. **Phạm vi kênh nhật ký và đối phó kỹ thuật né tránh nâng cao (Advanced Evasion):**
   - Hệ thống hiện tập trung vào 5 kênh cốt lõi của Windows (`Security`, `System`, `PowerShell/Operational`, `Sysmon/Operational`, `Windows Defender/Operational`). Nếu kẻ tấn công đã chiếm quyền `SYSTEM` và vô hiệu hóa driver Sysmon hoặc dùng kỹ thuật Direct Syscalls không đi qua tiến trình con thông thường, hệ thống cần bổ sung thêm nguồn telemetry từ **ETW (Event Tracing for Windows)** và cảm biến mức nhân (Kernel Callbacks) trong các phiên bản tiếp theo.
