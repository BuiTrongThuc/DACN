# Hướng Dẫn Liên Kết 2 Nhánh: Máy Thật (`main`) ↔ Máy Ảo VMware (`redteam-toolkit`)

Tài liệu hướng dẫn thiết lập mô hình **1 Máy Thật Windows 11 (Blue Team — nhánh `main`)** liên kết thời gian thực qua mạng với **1 Máy Ảo VMware (Red Team — nhánh `redteam-toolkit`)** ở 2 địa chỉ IP khác nhau.

---

## 1. Kiến trúc kết nối đã triển khai (Phương án B — SIEM/EDR Bridge)

```text
[VMware — nhánh redteam-toolkit (VD: 192.168.17.135)]
   ├── 5 kỹ thuật tấn công mạng (SMB Brute Force 4625, Spray, Port Scan, C2)
   │        └──► Đánh trực tiếp vào IP máy thật (192.168.17.1)
   │             -> Windows máy thật tự sinh Event 4625 / 5140 / 5156
   │
   └── 19 kỹ thuật host-based (PowerShell -enc, schtasks, reg, sc, rundll32, certutil...)
            └──► red_forwarder.py đọc Event Log VMware mỗi 2.5s
                 -> POST http://192.168.17.1:8765/api/v1/ingest/xml (Header: X-GlobalBan-Token)
                                      │
                                      ▼
[Máy thật Windows 11 — nhánh main (VMnet8 IP: 192.168.17.1)]
   ├── RemoteIngestServer (TCP :8765) + Local Event Log Poller (`live_monitor.py`)
   ├── WindowsBehaviorDetector (4625) + UEBA SequenceCorrelator + Dynamic Sigma + 7 Skills
   ├── Dashboard `app.py` (Tab 🔴 05 LIVE RED TEAM & Tab ≡ 03 Nhật ký & Rollback)
   └── ActionEnforcer -> `netsh advfirewall` chặn IP máy VMware (`192.168.17.135`)
```

---

## 2. Cấu hình mạng VMware (1 phút)

1. Trên VMware Workstation, vào **VM → Settings → Network Adapter** của máy ảo Red Team:
   - Chọn **NAT (Used to share the host's IP address)** (dùng `VMnet8`).
2. Kiểm tra IP trên cả 2 máy bằng `ipconfig`:
   - **Máy thật (`main`):** Card `VMware Network Adapter VMnet8` hiện đang là **`192.168.17.1`**.
   - **Máy ảo VMware (`red`):** Sẽ nhận IP cùng lớp mạng **`192.168.17.xxx`** (ví dụ `192.168.17.128` hoặc `192.168.17.135`).
3. Thử `ping 192.168.17.1` từ trong VMware. Nếu thông mạng là xong bước mạng.

> **Lưu ý về safe-guard trong nhánh `redteam-toolkit`:**  
> Trong `redteam-harness/run_campaign.py` (nhánh `redteam-toolkit`), có dòng kiểm tra cứng `args.target_ip.startswith("192.168.52.")`. Bạn có 2 cách chọn:
> - **Cách 1 (Không sửa code nhánh red):** Mở **VMware → Edit → Virtual Network Editor → VMnet8 (NAT)** → đổi **Subnet IP** sang `192.168.52.0` (khi đó máy thật sẽ là `192.168.52.1`, nhớ thêm `192.168.52.1` và `192.168.52.2` vào `policy.allowlist` trong `config/config.yaml`).
> - **Cách 2 (Giữ nguyên mạng `192.168.17.0/24` hiện có):** Sửa nhẹ dòng safe-guard trong `run_campaign.py` trên VMware thành `args.target_ip.startswith(("192.168.52.", "192.168.17."))`.

---

## 3. Thiết lập trên Máy Thật (`main` — Blue Team)

### Bước 3.1: Mở cổng nhận log `8765` (chỉ cho dải VMware) & bật Audit Log (chạy 1 lần)
Mở **PowerShell bằng quyền Administrator** tại thư mục dự án `DACN`:

```powershell
.\scripts\setup_host_vmware_bridge.ps1
```

Script này sẽ:
- Tự phát hiện card `VMnet8` (`192.168.17.1`) và mở Firewall Inbound TCP `8765` **chỉ cho dải mạng VMware** (`192.168.17.0/24`).
- Bật Windows Audit Policy (`Logon` + `Process Creation` + CommandLine) để ghi nhận Event `4625` khi VMware chạy SMB Brute Force.

### Bước 3.2: Kiểm tra cấu hình `config/config.yaml`
File [config/config.yaml](../config/config.yaml) đã được cấu hình sẵn cho mô hình này:
- `policy.block_private_addresses: false` (cho phép chặn IP private của máy ảo VMware).
- `policy.allowlist`: đã bảo vệ `127.0.0.1`, `::1`, `192.168.17.1` (máy thật), `192.168.17.2` (NAT gateway), `192.168.18.1` (VMnet1) để **không bao giờ tự khóa máy thật**.
- `remote_ingest.enabled: true`, `port: 8765`, `auth_token: globalban-lab-2026`.

### Bước 3.3: Khởi động Blue Team trên Máy Thật
Mở PowerShell (**Administrator** nếu muốn chặn Windows Firewall thật):

- **Cách 1 — Chạy trực tiếp Live Monitor + Remote VMware Ingest:**
  ```powershell
  # Chế độ an toàn (mô phỏng lệnh chặn):
  .\.venv\Scripts\python.exe live_monitor.py

  # Chế độ LIVE (tự động tạo rule chặn IP VMware trên Windows Defender Firewall):
  .\.venv\Scripts\python.exe live_monitor.py --live
  ```
- **Cách 2 — Mở Giao diện Desktop Dashboard (`app.py`):**
  ```powershell
  .\.venv\Scripts\python.exe -m globalban.app
  ```
  Nếu muốn chặn Firewall thật: tích ô **`LIVE / Firewall thật`** ở tab Giám sát → chuyển sang tab **`🔴 05 LIVE RED TEAM`** → bấm **`▶ Khởi động Live Monitor`**.

---

## 4. Thiết lập & Chạy trên Máy Ảo VMware (`redteam-toolkit` — Red Team)

1. Copy **1 file duy nhất** `scripts\red_forwarder.py` từ máy thật sang máy ảo VMware (ví dụ đặt tại `C:\redteam-harness\red_forwarder.py`). Không cần cài thêm bất kỳ thư viện Python nào.
2. Trên VMware, mở PowerShell (**Administrator** để đọc được kênh `Security` / `Sysmon`) và khởi chạy Forwarder:
   ```powershell
   python C:\redteam-harness\red_forwarder.py --server http://192.168.17.1:8765 --token globalban-lab-2026
   ```
   *(Nếu muốn VMware tự thực thi cả lệnh cô lập host-level allowlisted như `taskkill /PID`, xóa Scheduled Task, dừng Service do Blue Team gửi ngược về, thêm cờ `--active-response`.)*
3. Mở thêm 1 cửa sổ khác trên VMware và chạy bộ tấn công của nhánh `redteam-toolkit`:
   ```powershell
   python C:\redteam-harness\redteam_gui.py
   ```
   Nhập **Target IP = `192.168.17.1`** và bấm bất kỳ kỹ thuật nào trong **24 kỹ thuật ATT&CK**.

---

## 5. Kịch bản kiểm chứng kết quả (Proof of Detection & Blocking)

1. **Test kỹ thuật Host-based từ VMware (VD `T1059.001` PowerShell Base64 hoặc `T1053.005` Scheduled Task):**
   - Trong 2–5 giây, `red_forwarder.py` đẩy Event `4104`/`4688`/`4698` từ VMware sang `192.168.17.1:8765`.
   - Tab **`🔴 05 LIVE RED TEAM`** hiển thị telemetry nhận được dưới dạng `EVENT`; chỉ khi bộ phát hiện xác nhận rủi ro thì mới có `LIVE_ALERT` và mức độ nghiêm trọng tương ứng.
   - Chỉ hành động ngăn chặn được chính sách chấp thuận mới tạo rule Firewall; số event đã gửi không đồng nghĩa với số cảnh báo hoặc hành động chặn.
2. **Test kỹ thuật Mạng trực tiếp (VD `T1110.001` SMB Brute Force):**
   - VMware bắn 5 lần đăng nhập sai `net use \\192.168.17.1\IPC$` → Windows máy thật tự sinh 5 Event `4625` với `IpAddress = 192.168.17.xxx`.
   - `WindowsBehaviorDetector` trên máy thật bắt ngay `fast brute-force` → chặn IP VMware trên Windows Defender Firewall.
   - Kiểm chứng trên VMware: chạy `ping 192.168.17.1` hoặc `Test-NetConnection 192.168.17.1 -Port 445` → **bị chặn hoàn toàn (`Request timed out` / `False`)**!
3. **Hoàn tác (Rollback) sau khi demo:**
   - Trên máy thật, mở tab **`≡ 03 Nhật ký & Rollback`** trong `app.py` → bấm **Phê duyệt Hoàn tác (Rollback)** và nhập IP máy VMware (`192.168.17.xxx`) → kết nối từ VMware thông lại ngay lập tức!
   - Hoặc xóa nhanh bằng PowerShell Admin trên máy thật:
     ```powershell
     netsh advfirewall firewall delete rule name=GlobalBan-AutoBlock-192.168.17.xxx
     ```
