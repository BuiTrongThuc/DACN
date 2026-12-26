# BÁO CÁO ĐÁNH GIÁ THỰC NGHIỆM: SIGMA TĨNH vs. UEBA vs. HỆ THỐNG KẾT HỢP (UEBA + ReAct + SIGMA ĐỘNG TỰ TIẾN HÓA)

Đánh giá ba phương pháp trên cùng một bộ 11 kịch bản Windows Event Log tổng hợp, có nhãn và hồ sơ hành vi bình thường của `(Host, User)`. Đây là benchmark kiểm thử chức năng, không đại diện cho hiệu năng production.

Trong benchmark này, vòng ReAct chạy fallback cục bộ xác định để giữ kết quả lặp lại được; không gọi LLM. Vì vậy thời gian kết hợp không phải thời gian inference của Ollama/LM Studio hay độ trễ end-to-end của trợ lý SOC.

## 1. Bảng So Sánh Định Lượng 3 Phương Pháp (Sigma Tĩnh vs. UEBA vs. Kết Hợp UEBA + ReAct + Sigma Động)

| Chỉ số đánh giá | 1. Luật Sigma Tĩnh (Static Baseline) | 2. Mô hình UEBA (User, Host) | 3. Kết hợp (UEBA + ReAct + Sigma Động Tự Tiến Hóa) | Nhận xét chuyên môn |
| :--- | :---: | :---: | :---: | :--- |
| **Phát hiện đúng (TP)** | **5** | **6** | **8** | Số ca có nhãn tấn công được phát hiện. |
| **Báo nhầm (FP)** | **2** | **0** | **0** | Số ca bình thường bị cảnh báo. |
| **Bỏ sót (FN)** | **3** | **2** | **0** | Số ca tấn công không được phát hiện. |
| **Đúng bình thường (TN)** | **1** | **3** | **3** | Số ca bình thường được phân loại đúng. |
| **Precision (Độ chính xác)** | **71.43%** | **100.0%** | **100.0%** | Tỷ lệ cảnh báo đúng trong tất cả cảnh báo. |
| **Recall (Độ phủ phát hiện)** | **62.5%** | **75.0%** | **100.0%** | Tỷ lệ ca tấn công được phát hiện. |
| **F1-Score** | **0.6667** | **0.8571** | **1.0** | Trung bình điều hòa của precision và recall. |
| **Tỷ lệ báo nhầm (FPR)** | **66.67%** | **0.0%** | **0.0%** | FP chia cho tổng số ca bình thường. |
| **Thời gian phát hiện TB (đường xử lý, ms)** | **0.060 ms** | **0.607 ms** | **67.145 ms** | Combined gồm Sigma, UEBA, ReAct fallback và Sigma Động; không gồm inference LLM. |

---

## 2. Bảng Đối Chiếu Chi Tiết Từng Ca Kiểm Thử (Case-by-Case Comparison)

| Mã Ca (Case ID) | Kỹ thuật MITRE | Nhãn Thực | Sigma | UEBA (Điểm) | Kết Hợp + ReAct (Điểm / Phán quyết) | Thời gian (Sigma / UEBA / Kết hợp) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `case-01-benign-office-routine` | **BENIGN-OFFICE** - Nhân viên văn phòng mở Word  | `BENIGN` | **PASS** (TN) | **NORMAL** (`0`) (TN) | **NORMAL** (`0` - `CONFIRMED_BENIGN`) (TN) | `0.05` / `0.12` / `14.41` ms |
| `case-02-benign-dev-powershell-check` | **BENIGN-DEV-PS** - Developer chạy Get-Process & | `BENIGN` | **ALERT** (FP) | **NORMAL** (`25`) (TN) | **NORMAL** (`20` - `CONFIRMED_BENIGN`) (TN) | `0.05` / `0.10` / `62.59` ms |
| `case-03-benign-dev-network-diag` | **BENIGN-DEV-NET** - Developer chạy whoami & ipco | `BENIGN` | **ALERT** (FP) | **NORMAL** (`0`) (TN) | **NORMAL** (`0` - `FALSE_POSITIVE_SUPPRESSED`) (TN) | `0.16` / `0.24` / `62.39` ms |
| `case-04-attack-encoded-powershell` | **T1059.001** - Thực thi PowerShell mã hóa B | `MALICIOUS` | **ALERT** (TP) | **ANOMALY** (`100`) (TP) | **DETECTED** (`100` - `CONFIRMED_ANOMALY`) (TP) | `0.05` / `0.12` / `70.61` ms |
| `case-05-attack-schtasks-persistence` | **T1053.005** - Tạo Scheduled Task bám trụ h | `MALICIOUS` | **ALERT** (TP) | **ANOMALY** (`100`) (TP) | **DETECTED** (`100` - `KILL_CHAIN_DETECTED`) (TP) | `0.05` / `1.92` / `61.40` ms |
| `case-06-attack-winrm-cross-channel-correlation` | **T1021.006** - Đăng nhập WinRM từ xa (4624) | `MALICIOUS` | **ALERT** (TP) | **ANOMALY** (`100`) (TP) | **DETECTED** (`100` - `KILL_CHAIN_DETECTED`) (TP) | `0.05` / `1.19` / `72.53` ms |
| `case-07-attack-lotl-offhours-staging` | **T1078.003** - Chiếm tài khoản văn phòng lú | `MALICIOUS` | **PASS** (FN) | **ANOMALY** (`100`) (TP) | **DETECTED** (`100` - `CONFIRMED_ANOMALY`) (TP) | `0.05` / `0.19` / `119.38` ms |
| `case-08-attack-greyzone-in-hours-certutil-lolbin` | **T1105** - Tải payload bằng certutil -u | `MALICIOUS` | **PASS** (FN) | **ANOMALY** (`100`) (TP) | **DETECTED** (`100` - `KILL_CHAIN_DETECTED`) (TP) | `0.05` / `0.12` / `69.29` ms |
| `case-09-attack-killchain-discovery-to-registry-run` | **T1547.001** - Trinh sát nhẹ rồi cài Regist | `MALICIOUS` | **PASS** (FN) | **ANOMALY** (`100`) (TP) | **DETECTED** (`100` - `KILL_CHAIN_DETECTED`) (TP) | `0.05` / `2.35` / `92.09` ms |
| `case-10-attack-single-event-log-clear` | **T1070.001** - Sự kiện đơn lẻ EventID 1102  | `MALICIOUS` | **ALERT** (TP) | **NORMAL** (`25`) (FN) | **DETECTED** (`90` - `SIGMA_CRITICAL_CONFIRMED`) (TP) | `0.05` / `0.24` / `47.43` ms |
| `case-11-attack-dev-in-hours-lsass-dump` | **T1003.001** - Tài khoản Dev chạy 1 lệnh ru | `MALICIOUS` | **ALERT** (TP) | **NORMAL** (`20`) (FN) | **DETECTED** (`90` - `SIGMA_CRITICAL_CONFIRMED`) (TP) | `0.05` / `0.10` / `66.48` ms |

---

## 3. Phân Tích Chuyên Sâu: Ca Nào UEBA Bắt Được Mà Sigma Bỏ Sót Và Ngược Lại?

### 3.1. Các ca UEBA & ReAct bắt được mà Sigma bỏ sót (UEBA = TP, Sigma = FN)

- **`case-07-attack-lotl-offhours-staging` (T1078.003 — Chiếm tài khoản văn phòng lúc 02:15 sáng dùng robocopy/tar gom tài liệu (Living-off-the-Land))**:
  - *Vì sao Sigma bỏ sót (FN)*: Kẻ tấn công chỉ sử dụng công cụ hợp sẵn của Windows (robocopy, tar, certutil, reg) mà không khớp bộ chữ ký tĩnh đang bật của Sigma. Sau khi bắt được, cơ chế kết hợp đã sinh luật Sigma Động 'sigma-dyn-auto-case-07-attack-lotl-offhours-staging' vào rules\dynamic_sigma_generated.yml để bắt tức thì ở lần sau.
  - *Vì sao UEBA & ReAct bắt được (TP, Score=100/100, ReAct=['skill:process_lineage_forensics', 'multi_model_consensus_judge'])*: Hoạt động trái khung giờ lịch sử (02:15 ngoài giờ chuẩn 08:00–17:00 của user user_vanphong); Gom và nén dữ liệu vào thư mục tạm (Data Staging / Collection); Độ ngẫu nhiên dòng lệnh cao bất thường (Shannon Entropy H=4.65 bits/char ≥ 4.35); Gom và nén dữ liệu vào thư mục tạm (Data Staging / Collection); Độ ngẫu nhiên dòng lệnh cao bất thường (Shannon Entropy H=4.37 bits/char ≥ 4.35); Tiến trình mới chưa từng có trong lịch sử user văn phòng: robocopy.exe, tar.exe; Chuỗi tiến trình bất thường: wmiprvse.exe -> tar.exe, wmiprvse.exe -> robocopy.exe
- **`case-08-attack-greyzone-in-hours-certutil-lolbin` (T1105 — Tải payload bằng certutil -urlcache trong giờ hành chính (ReAct #1 xử lý vùng xám))**:
  - *Vì sao Sigma bỏ sót (FN)*: Kẻ tấn công chỉ sử dụng công cụ hợp sẵn của Windows (robocopy, tar, certutil, reg) mà không khớp bộ chữ ký tĩnh đang bật của Sigma. Sau khi bắt được, cơ chế kết hợp đã sinh luật Sigma Động 'sigma-dyn-auto-case-08-attack-greyzone-in-hours-certutil-lolbin' vào rules\dynamic_sigma_generated.yml để bắt tức thì ở lần sau.
  - *Vì sao UEBA & ReAct bắt được (TP, Score=100/100, ReAct=['multi_stage_kill_chain', 'multi_model_consensus_judge'])*: Hoạt động trái khung giờ lịch sử (15:30 ngoài giờ chuẩn 08:00–17:00 của user user_vanphong); Tải tệp từ bên ngoài qua công cụ hệ thống LOLBin (certutil / urlcache); Độ ngẫu nhiên dòng lệnh cao bất thường (Shannon Entropy H=4.63 bits/char ≥ 4.35); Tiến trình mới chưa từng có trong lịch sử user văn phòng: certutil.exe; Chuỗi tiến trình bất thường: cmd.exe -> certutil.exe
- **`case-09-attack-killchain-discovery-to-registry-run` (T1547.001 — Trinh sát nhẹ rồi cài Registry Run Key (Sysmon Event 13) bám trụ (ReAct #3 săn Kill-Chain))**:
  - *Vì sao Sigma bỏ sót (FN)*: Kẻ tấn công chỉ sử dụng công cụ hợp sẵn của Windows (robocopy, tar, certutil, reg) mà không khớp bộ chữ ký tĩnh đang bật của Sigma. Sau khi bắt được, cơ chế kết hợp đã sinh luật Sigma Động 'sigma-dyn-auto-case-09-attack-killchain-discovery-to-registry-run' vào rules\dynamic_sigma_generated.yml để bắt tức thì ở lần sau.
  - *Vì sao UEBA & ReAct bắt được (TP, Score=100/100, ReAct=['multi_stage_kill_chain', 'multi_model_consensus_judge'])*: Hoạt động trái khung giờ lịch sử (01:40 ngoài giờ chuẩn 08:00–17:00 của user user_vanphong); Cài đặt khóa khởi động cùng Windows (Registry Run Key Persistence); Độ ngẫu nhiên dòng lệnh cao bất thường (Shannon Entropy H=4.92 bits/char ≥ 4.35); Tiến trình mới chưa từng có trong lịch sử user văn phòng: reg.exe; Chuỗi tiến trình bất thường: cmd.exe -> reg.exe

### 3.2. Các ca Sigma & ReAct bắt được mà UEBA đơn lẻ bỏ sót (Sigma = TP, UEBA = FN)

- **`case-10-attack-single-event-log-clear` (T1070.001 — Sự kiện đơn lẻ EventID 1102 xóa nhật ký Security trong giờ hành chính (ReAct #4))**:
  - *Vì sao Sigma & ReAct #4 bắt được (TP)*: Khớp trực tiếp chữ ký hành vi nguy hiểm mức Critical/High (sigma-win-security-log-cleared) ngay trên 1 sự kiện đơn lẻ.
  - *Vì sao UEBA đơn lẻ bỏ sót (FN, Score=25/100)*: Sự kiện diễn ra ngay trong khung giờ làm việc chuẩn (09:00–17:00) trên tài khoản kỹ thuật (user_dev) vốn đã có lịch sử chạy nhiều tiện ích hệ thống (rundll32, powershell) và chỉ phát sinh 1 sự kiện đơn lẻ nên tổng điểm lệch thói quen UEBA chưa vượt ngưỡng 60.
- **`case-11-attack-dev-in-hours-lsass-dump` (T1003.001 — Tài khoản Dev chạy 1 lệnh rundll32 comsvcs.dll MiniDump trong giờ làm việc (ReAct #4))**:
  - *Vì sao Sigma & ReAct #4 bắt được (TP)*: Khớp trực tiếp chữ ký hành vi nguy hiểm mức Critical/High (sigma-win-lsass-credential-dump-rundll32) ngay trên 1 sự kiện đơn lẻ.
  - *Vì sao UEBA đơn lẻ bỏ sót (FN, Score=20/100)*: Sự kiện diễn ra ngay trong khung giờ làm việc chuẩn (09:00–17:00) trên tài khoản kỹ thuật (user_dev) vốn đã có lịch sử chạy nhiều tiện ích hệ thống (rundll32, powershell) và chỉ phát sinh 1 sự kiện đơn lẻ nên tổng điểm lệch thói quen UEBA chưa vượt ngưỡng 60.

### 3.3. Các ca Sigma báo nhầm nhưng UEBA và ReAct #4 khử báo giả thành công (Sigma = FP, UEBA/Combined = TN)

- **`case-02-benign-dev-powershell-check` (BENIGN-DEV-PS — Developer chạy Get-Process & tasklist kiểm tra dịch vụ (ReAct #4 khử FP))**: Sigma báo nhầm (FP) vì luật tĩnh (sigma-win-powershell-process-enumeration) không phân biệt được vai trò người dùng; còn UEBA và vòng lặp ReAct #4 ghi nhận đúng là bình thường (TN, điểm 25/100) nhờ đối chiếu hồ sơ 5 ngày của user_dev.
- **`case-03-benign-dev-network-diag` (BENIGN-DEV-NET — Developer chạy whoami & ipconfig kiểm tra mạng (ReAct #4 khử FP))**: Sigma báo nhầm (FP) vì luật tĩnh (sigma-win-network-discovery-ipconfig-arp) không phân biệt được vai trò người dùng; còn UEBA và vòng lặp ReAct #4 ghi nhận đúng là bình thường (TN, điểm 0/100) nhờ đối chiếu hồ sơ 5 ngày của user_dev.

### 3.4. Các Luật Sigma Động (YAML) Được AI ReAct Tự Động Sinh & Nạp Nóng (`rules/dynamic_sigma_generated.yml`)

- **`sigma-dyn-auto-case-07-attack-lotl-offhours-staging`** (sinh từ `case-07-attack-lotl-offhours-staging`, MITRE `T1078.003`, EventID `[4688, 1]`, Image `['robocopy.exe', 'tar.exe']`, CmdTokens `['c:\\users\\public', 'robocopy.exe']`) → Hot-reload verified: **`True`** (`0.304 ms`).
- **`sigma-dyn-auto-case-08-attack-greyzone-in-hours-certutil-lolbin`** (sinh từ `case-08-attack-greyzone-in-hours-certutil-lolbin`, MITRE `T1105`, EventID `[4688, 1]`, Image `['certutil.exe']`, CmdTokens `['-urlcache', '-split']`) → Hot-reload verified: **`True`** (`0.171 ms`).
- **`sigma-dyn-auto-case-09-attack-killchain-discovery-to-registry-run`** (sinh từ `case-09-attack-killchain-discovery-to-registry-run`, MITRE `T1547.001`, EventID `[4688, 1, 13]`, Image `['reg.exe']`, CmdTokens `['currentversion\\run', 'c:\\users\\public']`) → Hot-reload verified: **`True`** (`0.352 ms`).

---

## 4. Cấu Hình Máy Thực Nghiệm & Môi Trường AI Local

- **Hệ điều hành**: Windows 11 64-bit
- **Thiết bị**: Laptop Gaming / Workstation (AMD Ryzen 5 7535HS + RTX 2050)
- **Vi xử lý (CPU)**: AMD Ryzen 5 7535HS with Radeon Graphics (6 Cores, 12 Threads)
- **Bộ nhớ (RAM)**: 16 GB DDR5
- **Đồ họa (GPU)**: NVIDIA GeForce RTX 2050 Laptop GPU (4GB GDDR6 VRAM + Hybrid DDR5 RAM)
- **Runtime AI Local**: Ollama (`http://localhost:11434/v1`) / LM Studio (`http://localhost:1234/v1`) — 100% Local Hybrid GPU+RAM Inference (15-25 tokens/s), không gọi Cloud API
- **Mô hình ngôn ngữ mở (Open-weight LLM)**: `qwen2.5:7b-instruct`, `deepseek-r1:7b`, `qwen2.5-coder:3b-instruct` (vòng lặp điều tra 4-Mode ReAct & Hội đồng 3 giám khảo)
