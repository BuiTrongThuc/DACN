# BÁO CÁO ĐÁNH GIÁ THỰC NGHIỆM: SIGMA vs. UEBA vs. KẾT HỢP (SIGMA + UEBA + 4-MODE ReAct AGENT)

Đánh giá độc lập trên cùng một tập dữ liệu **Windows Event Log (Security, PowerShell, Sysmon EVTX)** gồm hồ sơ 5 ngày làm việc bình thường của từng cặp `(Host, User)` (`user_vanphong`, `user_dev`) và các kịch bản tấn công theo **MITRE ATT&CK / Atomic Red Team**.

## 1. Bảng So Sánh Định Lượng 3 Phương Pháp (Sigma vs. UEBA vs. Kết Hợp Cả Hai)

| Chỉ số đánh giá | Luật Sigma Tĩnh (Rule-based) | Mô hình UEBA (User, Host) | Kết hợp (Sigma + UEBA + ReAct) | Nhận xét chuyên môn |
| :--- | :---: | :---: | :---: | :--- |
| **Phát hiện đúng (TP)** | **5** | **6** | **8** | Kết hợp cả hai + ReAct bắt trọn cả tấn công có chữ ký lẫn tấn công lệch hành vi. |
| **Báo nhầm (FP)** | **2** | **0** | **0** | Sigma báo nhầm lệnh quản trị của Dev; UEBA & ReAct #4 khử sạch báo giả (FP = 0). |
| **Bỏ sót (FN)** | **3** | **2** | **0** | Sigma bỏ sót Living-off-the-Land; UEBA đơn lẻ bỏ sót sự kiện đơn trong giờ. |
| **Đúng bình thường (TN)** | **1** | **3** | **3** | Hồ sơ thói quen giúp nhận diện chính xác thao tác hợp lệ của từng vai trò. |
| **Precision (Độ chính xác)** | **71.43%** | **100.0%** | **100.0%** | Giảm tải cảnh báo giả (Alert Fatigue) cho vận hành viên SOC. |
| **Recall (Độ phủ phát hiện)** | **62.5%** | **75.0%** | **100.0%** | Kết hợp hai phương pháp và 4 cơ chế ReAct nâng độ phủ phát hiện lên 100%. |
| **F1-Score** | **0.6667** | **0.8571** | **1.0** | Phương pháp Kết hợp (Sigma + UEBA + ReAct) đạt F1-Score tối đa (1.0000). |
| **Tỷ lệ báo nhầm (FPR)** | **66.67%** | **0.0%** | **0.0%** | Vòng lặp ReAct #4 loại bỏ báo nhầm từ các luật Sigma mức Low/Medium. |
| **Thời gian phát hiện TB (ms)** | **0.050 ms** | **0.080 ms** | **0.434 ms** | Đáp ứng hoàn toàn yêu cầu giám sát và phản ứng thời gian thực. |

---

## 2. Bảng Đối Chiếu Chi Tiết Từng Ca Kiểm Thử (Case-by-Case Comparison)

| Mã Ca (Case ID) | Kỹ thuật MITRE | Nhãn Thực | Sigma | UEBA (Điểm) | Kết Hợp + ReAct (Điểm / Phán quyết) | Thời gian (Sigma / UEBA / Kết hợp) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `case-01-benign-office-routine` | **BENIGN-OFFICE** - Nhân viên văn phòng mở Word  | `BENIGN` | **PASS** (TN) | **NORMAL** (`0`) (TN) | **NORMAL** (`0` - `CONFIRMED_BENIGN`) (TN) | `0.05` / `0.08` / `1.56` ms |
| `case-02-benign-dev-powershell-check` | **BENIGN-DEV-PS** - Developer chạy Get-Process & | `BENIGN` | **ALERT** (FP) | **NORMAL** (`20`) (TN) | **NORMAL** (`20` - `CONFIRMED_BENIGN`) (TN) | `0.05` / `0.08` / `0.35` ms |
| `case-03-benign-dev-network-diag` | **BENIGN-DEV-NET** - Developer chạy whoami & ipco | `BENIGN` | **ALERT** (FP) | **NORMAL** (`0`) (TN) | **NORMAL** (`0` - `FALSE_POSITIVE_SUPPRESSED`) (TN) | `0.05` / `0.08` / `0.32` ms |
| `case-04-attack-encoded-powershell` | **T1059.001** - Thực thi PowerShell mã hóa B | `MALICIOUS` | **ALERT** (TP) | **ANOMALY** (`100`) (TP) | **DETECTED** (`100` - `CONFIRMED_ANOMALY`) (TP) | `0.05` / `0.08` / `0.32` ms |
| `case-05-attack-schtasks-persistence` | **T1053.005** - Tạo Scheduled Task bám trụ h | `MALICIOUS` | **ALERT** (TP) | **ANOMALY** (`95`) (TP) | **DETECTED** (`95` - `KILL_CHAIN_DETECTED`) (TP) | `0.05` / `0.08` / `0.31` ms |
| `case-06-attack-winrm-cross-channel-correlation` | **T1021.006** - Đăng nhập WinRM từ xa (4624) | `MALICIOUS` | **ALERT** (TP) | **ANOMALY** (`100`) (TP) | **DETECTED** (`100` - `KILL_CHAIN_DETECTED`) (TP) | `0.05` / `0.08` / `0.35` ms |
| `case-07-attack-lotl-offhours-staging` | **T1078.003** - Chiếm tài khoản văn phòng lú | `MALICIOUS` | **PASS** (FN) | **ANOMALY** (`65`) (TP) | **DETECTED** (`85` - `CONFIRMED_ANOMALY`) (TP) | `0.05` / `0.08` / `0.35` ms |
| `case-08-attack-greyzone-in-hours-certutil-lolbin` | **T1105** - Tải payload bằng certutil -u | `MALICIOUS` | **PASS** (FN) | **ANOMALY** (`65`) (TP) | **DETECTED** (`90` - `GREY_ZONE_PROMOTED`) (TP) | `0.05` / `0.08` / `0.31` ms |
| `case-09-attack-killchain-discovery-to-registry-run` | **T1547.001** - Trinh sát nhẹ rồi cài Regist | `MALICIOUS` | **PASS** (FN) | **ANOMALY** (`65`) (TP) | **DETECTED** (`90` - `KILL_CHAIN_DETECTED`) (TP) | `0.05` / `0.08` / `0.31` ms |
| `case-10-attack-single-event-log-clear` | **T1070.001** - Sự kiện đơn lẻ EventID 1102  | `MALICIOUS` | **ALERT** (TP) | **NORMAL** (`25`) (FN) | **DETECTED** (`90` - `SIGMA_CRITICAL_CONFIRMED`) (TP) | `0.05` / `0.08` / `0.28` ms |
| `case-11-attack-dev-in-hours-lsass-dump` | **T1003.001** - Tài khoản Dev chạy 1 lệnh ru | `MALICIOUS` | **ALERT** (TP) | **NORMAL** (`0`) (FN) | **DETECTED** (`90` - `SIGMA_CRITICAL_CONFIRMED`) (TP) | `0.05` / `0.08` / `0.33` ms |

---

## 3. Phân Tích Chuyên Sâu: Ca Nào UEBA Bắt Được Mà Sigma Bỏ Sót Và Ngược Lại?

### 3.1. Các ca UEBA & ReAct bắt được mà Sigma bỏ sót (UEBA = TP, Sigma = FN)

- **`case-07-attack-lotl-offhours-staging` (T1078.003 — Chiếm tài khoản văn phòng lúc 02:15 sáng dùng robocopy/tar gom tài liệu (Living-off-the-Land))**:
  - *Vì sao Sigma bỏ sót (FN)*: Kẻ tấn công chỉ sử dụng công cụ hợp sẵn của Windows (robocopy, tar, certutil, reg) mà không khớp bộ chữ ký tĩnh đang bật của Sigma.
  - *Vì sao UEBA & ReAct bắt được (TP, Score=65/100, ReAct=[])*: Hoạt động trái khung giờ lịch sử (02:15 ngoài giờ chuẩn 08:00–17:00 của user user_vanphong); Tiến trình mới chưa từng có trong lịch sử user văn phòng: tar.exe, robocopy.exe; Chuỗi tiến trình bất thường: wmiprvse.exe -> robocopy.exe, wmiprvse.exe -> tar.exe
- **`case-08-attack-greyzone-in-hours-certutil-lolbin` (T1105 — Tải payload bằng certutil -urlcache trong giờ hành chính (ReAct #1 xử lý vùng xám))**:
  - *Vì sao Sigma bỏ sót (FN)*: Kẻ tấn công chỉ sử dụng công cụ hợp sẵn của Windows (robocopy, tar, certutil, reg) mà không khớp bộ chữ ký tĩnh đang bật của Sigma.
  - *Vì sao UEBA & ReAct bắt được (TP, Score=65/100, ReAct=['multi_stage_kill_chain', 'grey_zone_triage_promotion'])*: Hoạt động trái khung giờ lịch sử (15:30 ngoài giờ chuẩn 08:00–17:00 của user user_vanphong); Tiến trình mới chưa từng có trong lịch sử user văn phòng: certutil.exe; Chuỗi tiến trình bất thường: cmd.exe -> certutil.exe
- **`case-09-attack-killchain-discovery-to-registry-run` (T1547.001 — Trinh sát nhẹ rồi cài Registry Run Key (Sysmon Event 13) bám trụ (ReAct #3 săn Kill-Chain))**:
  - *Vì sao Sigma bỏ sót (FN)*: Kẻ tấn công chỉ sử dụng công cụ hợp sẵn của Windows (robocopy, tar, certutil, reg) mà không khớp bộ chữ ký tĩnh đang bật của Sigma.
  - *Vì sao UEBA & ReAct bắt được (TP, Score=65/100, ReAct=['multi_stage_kill_chain'])*: Hoạt động trái khung giờ lịch sử (01:40 ngoài giờ chuẩn 08:00–17:00 của user user_vanphong); Tiến trình mới chưa từng có trong lịch sử user văn phòng: reg.exe; Chuỗi tiến trình bất thường: cmd.exe -> reg.exe

### 3.2. Các ca Sigma & ReAct bắt được mà UEBA đơn lẻ bỏ sót (Sigma = TP, UEBA = FN)

- **`case-10-attack-single-event-log-clear` (T1070.001 — Sự kiện đơn lẻ EventID 1102 xóa nhật ký Security trong giờ hành chính (ReAct #4))**:
  - *Vì sao Sigma & ReAct #4 bắt được (TP)*: Khớp trực tiếp chữ ký hành vi nguy hiểm mức Critical/High (sigma-win-security-log-cleared) ngay trên 1 sự kiện đơn lẻ.
  - *Vì sao UEBA đơn lẻ bỏ sót (FN, Score=25/100)*: Sự kiện diễn ra ngay trong khung giờ làm việc chuẩn (09:00–17:00) trên tài khoản kỹ thuật (user_dev) vốn đã có lịch sử chạy nhiều tiện ích hệ thống (rundll32, powershell) và chỉ phát sinh 1 sự kiện đơn lẻ nên tổng điểm lệch thói quen UEBA chưa vượt ngưỡng 60.
- **`case-11-attack-dev-in-hours-lsass-dump` (T1003.001 — Tài khoản Dev chạy 1 lệnh rundll32 comsvcs.dll MiniDump trong giờ làm việc (ReAct #4))**:
  - *Vì sao Sigma & ReAct #4 bắt được (TP)*: Khớp trực tiếp chữ ký hành vi nguy hiểm mức Critical/High (sigma-win-lsass-credential-dump-rundll32) ngay trên 1 sự kiện đơn lẻ.
  - *Vì sao UEBA đơn lẻ bỏ sót (FN, Score=0/100)*: Sự kiện diễn ra ngay trong khung giờ làm việc chuẩn (09:00–17:00) trên tài khoản kỹ thuật (user_dev) vốn đã có lịch sử chạy nhiều tiện ích hệ thống (rundll32, powershell) và chỉ phát sinh 1 sự kiện đơn lẻ nên tổng điểm lệch thói quen UEBA chưa vượt ngưỡng 60.

### 3.3. Các ca Sigma báo nhầm nhưng UEBA và ReAct #4 khử báo giả thành công (Sigma = FP, UEBA/Combined = TN)

- **`case-02-benign-dev-powershell-check` (BENIGN-DEV-PS — Developer chạy Get-Process & tasklist kiểm tra dịch vụ (ReAct #4 khử FP))**: Sigma báo nhầm (FP) vì luật tĩnh (sigma-win-powershell-process-enumeration) không phân biệt được vai trò người dùng; còn UEBA và vòng lặp ReAct #4 ghi nhận đúng là bình thường (TN, điểm 20/100) nhờ đối chiếu hồ sơ 5 ngày của user_dev.
- **`case-03-benign-dev-network-diag` (BENIGN-DEV-NET — Developer chạy whoami & ipconfig kiểm tra mạng (ReAct #4 khử FP))**: Sigma báo nhầm (FP) vì luật tĩnh (sigma-win-network-discovery-ipconfig-arp) không phân biệt được vai trò người dùng; còn UEBA và vòng lặp ReAct #4 ghi nhận đúng là bình thường (TN, điểm 0/100) nhờ đối chiếu hồ sơ 5 ngày của user_dev.

---

## 4. Cấu Hình Máy Thực Nghiệm & Môi Trường AI Local

- **Hệ điều hành**: Windows 11 Pro 64-bit (Build 10.0.26200)
- **Thiết bị**: Dell Inc. Latitude 5430
- **Vi xử lý (CPU)**: 12th Gen Intel(R) Core(TM) i7-1255U (10 nhân, 12 luồng)
- **Bộ nhớ (RAM)**: 16 GB (15.69 GB khả dụng)
- **Đồ họa (GPU)**: Intel(R) UHD Graphics (Shared Memory)
- **Runtime AI Local**: Ollama (`http://localhost:11434/v1`) / LM Studio (`http://localhost:1234/v1`) — chạy 100% nội bộ, không gọi Cloud API
- **Mô hình ngôn ngữ mở (Open-weight LLM)**: `qwen2.5:7b-instruct` / `llama3.1:8b-instruct` (vòng lặp điều tra 4-Mode ReAct tự chọn tool)
