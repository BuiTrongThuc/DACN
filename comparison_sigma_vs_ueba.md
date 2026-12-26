# So sánh thực nghiệm: Sigma, UEBA và Sigma kết hợp UEBA

Số ca: **4** (độc hại: 1, bình thường: 3).

## Cấu hình máy chạy

| Thành phần | Giá trị |
| :--- | :--- |
| Hệ điều hành | Windows-10-10.0.19045-SP0 |
| CPU | 12th Gen Intel(R) Core(TM) i7-1255U (2 luồng) |
| RAM | 2.0 GiB |
| GPU NVIDIA | not detected (nvidia-smi unavailable) |
| SOC assistant | Ollama local (not used by detection metrics) / qwen2.5:3b |

## Bảng so sánh trên cùng dữ liệu

| Chỉ số | Sigma | UEBA | Sigma + UEBA (OR) |
| :--- | ---: | ---: | ---: |
| Bắt đúng (TP) | 1 | 1 | 1 |
| Báo nhầm (FP) | 3 | 0 | 3 |
| Bỏ sót (FN) | 0 | 0 | 0 |
| F1 | 0.4 | 1.0 | 0.4 |
| Thời gian phát hiện TB/ca (ms) | 0.2648 | 0.7768 | 1.0416 |

Phương pháp đo: Every detector receives the same events for each labeled case. Detection time is detector execution wall time per case; combined is Sigma plus UEBA execution time.

---

## Kết quả từng ca

| Ca | ATT&CK | Nhãn | Sigma | UEBA | Kết hợp | Lý do UEBA |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `baseline-day-01` | BASELINE | BENIGN | ALERT (FP) | NORMAL (TN, 0/100) | ALERT (FP) | Thói quen khớp lịch sử |
| `atomic-T1059-001-test-01` | T1059.001 | MALICIOUS | ALERT (TP) | ANOMALY (TP, 100/100) | ALERT (TP) | Phát hiện lệnh PowerShell làm rối/mã hóa Base64 (-EncodedCommand / IEX) |
| `baseline-day-02` | BASELINE | BENIGN | ALERT (FP) | NORMAL (TN, 0/100) | ALERT (FP) | Thói quen khớp lịch sử |
| `baseline-day-03` | BASELINE | BENIGN | ALERT (FP) | NORMAL (TN, 0/100) | ALERT (FP) | Thói quen khớp lịch sử |

---

## Phân tích các ca hai hệ thống khác nhau

### UEBA bắt được, Sigma bỏ sót

Không có ca trong dữ liệu này.

### Sigma bắt được, UEBA bỏ sót

Không có ca trong dữ liệu này.

---

## Giải thích UEBA

### 🛡️ CẢNH BÁO BẤT THƯỜNG UEBA: [CRITICAL] Điểm Lệch Chuẩn 100/100
- **Đối tượng (User, Host)**: `PC1` trên máy `DESKTOP-T0VNRLI`
- **Kỹ thuật MITRE ATT&CK**: `T1059.001` — Command and Scripting: PowerShell (Lệnh PowerShell mã hóa Base64)
- **Chiến thuật**: Thực thi lệnh mã độc (Execution)

#### 1. Lời Giải Thích Ngữ Cảnh Từ AI Agent:
> Phát hiện chuỗi hành vi lệch chuẩn nghiêm trọng (Điểm Anomaly = 100/100) trên tài khoản `PC1` tại máy `DESKTOP-T0VNRLI`. Các sự kiện vi phạm: Phát hiện lệnh PowerShell làm rối/mã hóa Base64 (-EncodedCommand / IEX); Phát hiện lệnh PowerShell làm rối/mã hóa Base64 (-EncodedCommand / IEX); Tiến trình lạ: git-remote-https.exe; Chuỗi tiến trình bất thường: git.exe -> git-remote-https.exe (chuỗi lệnh: `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInter`...). Ánh xạ MITRE ATT&CK: **Command and Scripting: PowerShell (Lệnh PowerShell mã hóa Base64)**.

#### 2. Đối Chiếu Hồ Sơ Lịch Sử & Hành Vi Quan Sát:
- **Thói quen lịch sử**: Tài khoản `PC1` có vai trò người dùng tiêu chuẩn. Trong 1 ngày qua chỉ hoạt động trong khung giờ 08:00–18:00 các ngày làm việc, chủ yếu sử dụng các ứng dụng `sysmon64.exe, powershell.exe, git.exe, conhost.exe`. Tỷ lệ dùng công cụ dòng lệnh quản trị chỉ chiếm 11.5% tổng số sự kiện.
- **Hành vi vừa diễn ra**: Vào lúc 11:18:01 ngày 26/12/2026, hệ thống ghi nhận 55 sự kiện Windows liên tiếp. Lý do cảnh báo: Phát hiện lệnh PowerShell làm rối/mã hóa Base64 (-EncodedCommand / IEX); Phát hiện lệnh PowerShell làm rối/mã hóa Base64 (-EncodedCommand / IEX); Tiến trình lạ: git-remote-https.exe; Chuỗi tiến trình bất thường: git.exe -> git-remote-https.exe.

#### 3. Khuyến Nghị Hành Động (SOC Recommendations):
- [ ] Khóa tạm thời phiên đăng nhập của tài khoản `PC1` và yêu cầu xác thực lại đa yếu tố (MFA).
- [ ] Cô lập máy trạm `DESKTOP-T0VNRLI` khỏi dải mạng nội bộ nếu phát hiện tiến trình lạ vẫn đang duy trì kết nối.
- [ ] Kiểm tra lại toàn bộ Scheduled Tasks và dịch vụ khởi động tự động vừa được đăng ký gần nhất.
- [ ] Trích xuất bộ EVTX trong khung giờ 11:18:01 ngày 26/12/2026 để đối chiếu pháp chứng số chuyên sâu.

---
