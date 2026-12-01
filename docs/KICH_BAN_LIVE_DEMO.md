# KỊCH BẢN DEMO TRỰC TIẾP (LIVE DEMO SCRIPT): RED TEAM TẤN CÔNG – BLUE TEAM PHÁT HIỆN, NGĂN CHẶN (`dry_run: false`) & ReAct AGENT GIẢI THÍCH TRÊN DASHBOARD

**Thời lượng trình bày dự kiến:** 7 – 10 phút  
**Mục tiêu buổi Demo trước Hội đồng Bảo vệ:**
1. Chứng minh khả năng **khử báo giả (False Positive Suppression)** cho tài khoản kỹ thuật viên (`user_dev`) mà luật Sigma tĩnh báo nhầm.
2. Chứng minh khả năng **bắt tấn công Living-off-the-Land / Vùng xám & Đa giai đoạn (Kill-Chain)** mà Sigma hoặc UEBA đơn lẻ bỏ sót.
3. Trình diễn **4-Mode ReAct Local AI Agent** (`qwen2.5:7b-instruct` chạy 100% nội bộ qua Ollama) tự chọn công cụ trong 12 công cụ allowlisted để giải thích bằng chứng theo tiếng Việt tự nhiên.
4. Trình diễn **Phản ứng chủ động có phê duyệt (`dry_run: false`)** tạo rule chặn thật trên **Windows Defender Firewall** và thực hiện lệnh **Hoàn tác (`Rollback`)** khôi phục trạng thái ban đầu ngay trên giao diện `app.py`.

---

## 1. Chuẩn Bị Trước Khi Bắt Đầu Demo (Pre-Flight Checklist — 60 giây)

Mở 2 cửa sổ PowerShell (khuyến nghị chạy với quyền **Administrator** trên máy Lab VM để thấy rõ rule trong Windows Defender Firewall):

### Cửa sổ 1 (Blue Team — Khởi chạy GlobalBan Desktop Dashboard & Local AI)
```powershell
cd C:\Users\Admin\Desktop\DACN
.\.venv\Scripts\Activate.ps1

# 1. Kiểm tra nhanh kết nối Ollama Local (không gửi dữ liệu ra Cloud)
ollama list

# 2. Mở giao diện điều khiển trung tâm GlobalBan Desktop Dashboard
python -m globalban.app
```

### Cửa sổ 2 (Red Team & Benchmark — Thực thi kịch bản tấn công và kiểm chứng Firewall)
```powershell
cd C:\Users\Admin\Desktop\DACN
.\.venv\Scripts\Activate.ps1
```

---

## 2. Kịch Bản Diễn Giải Trực Tiếp Theo 4 Phân Cảnh (4-Act Live Walkthrough)

```mermaid
sequenceDiagram
    autonumber
    actor RT as 🔴 Red Team (Kẻ tấn công)
    participant WIN as 🪟 Windows Event Log (Security/Sysmon/PS)
    participant DET as 🧠 GlobalBan (Sigma + UEBA + 4-Mode ReAct)
    participant UI as 🖥️ Desktop Dashboard (app.py)
    actor BT as 🛡️ Blue Team (Vận hành viên SOC)

    RT->>WIN: Cảnh 1: user_dev chạy lệnh quản trị thường ngày (whoami, ipconfig, Get-Process)
    WIN->>DET: EventID 4688 / 4104
    DET->>UI: Sigma = ALERT (FP) | UEBA = 0đ | ReAct Mode #4 -> FALSE_POSITIVE_SUPPRESSED (TN)

    RT->>WIN: Cảnh 2: Chiếm user_vanphong chạy certutil -urlcache + Cài Registry Run Key (Event 13)
    WIN->>DET: EventID 4624 (IP 198.41.0.4) -> 4688 -> 4104 (-enc) -> 13 -> 4720
    DET->>UI: ReAct Mode #1, #2, #3 -> KILL_CHAIN_DETECTED (95/100 CRITICAL)

    BT->>UI: Cảnh 3: Mở tab "06 AI SOC CHAT" hỏi nguyên nhân & chuỗi suy luận ReAct
    UI-->>BT: Trình bày Thought -> Action -> Observation + Bằng chứng EventID + MITRE ATT&CK

    BT->>UI: Cảnh 4: Mở tab "03 Nhật ký & Rollback" -> Bấm "Phê duyệt Chặn IP (dry_run=false)"
    UI->>WIN: netsh advfirewall firewall add rule name=GlobalBan-AutoBlock-198.41.0.4 ...
    BT->>UI: Bấm "Phê duyệt Hoàn tác (Rollback)"
    UI->>WIN: netsh advfirewall firewall delete rule name=GlobalBan-AutoBlock-198.41.0.4
```

---

### PHÂN CẢNH 1 (2 phút): Đối Chứng 3 Phương Pháp — Khử Báo Giả Cho Dev & Bắt Sống Tấn Công Vùng Xám

- **Thao tác của Người trình bày (Cửa sổ 2):**
  ```powershell
  python run_evaluation_pipeline.py
  ```
- **Điểm nhấn thuyết minh trước Hội đồng:**
  1. Chỉ vào bảng kết quả đối chứng vừa xuất ra trên màn hình:
     - **Luật Sigma tĩnh:** Báo nhầm 2 ca (`FP = 2`, `FPR = 66.67%`) khi lập trình viên `user_dev` chạy `Get-Process`, `whoami`, `ipconfig`, đồng thời bỏ sót 3 ca tấn công Living-off-the-Land (`FN = 3`, `F1 = 0.6667`).
     - **Mô hình UEBA đơn lẻ:** Không báo nhầm (`FP = 0`), nhưng bỏ sót 2 ca tấn công sự kiện đơn lẻ diễn ra ngay trong giờ làm việc trên tài khoản `user_dev` (`EventID 1102` xóa nhật ký và `rundll32 comsvcs.dll MiniDump` LSASS, `F1 = 0.8571`).
     - **Phương pháp Kết hợp (Sigma + UEBA + 4-Mode ReAct):** Đạt `TP = 8/8, FP = 0/3, F1 = 1.0000` trên bộ 11 kịch bản chuẩn hóa với tốc độ suy luận trung bình chỉ `0.434 ms/ca`.

---

### PHÂN CẢNH 2 (2.5 phút): Red Team Tấn Công Đa Giai Đoạn – Blue Team Phát Hiện Tức Thì Trên Tab `LIVE RED TEAM`

- **Thao tác của Blue Team (trên giao diện `app.py`):**
  1. Tích chọn ô **`☑ LIVE / Firewall thật`** ở khung Cấu hình Giám sát và bấm **`Bắt đầu giám sát`**.
  2. Chuyển sang tab **`🔴 05 LIVE RED TEAM`** ở thanh menu bên trái.
- **Thao tác của Red Team (Cửa sổ 2):**
  Thực thi kịch bản mô phỏng tấn công xâm nhập từ IP `198.41.0.4`, giải mã Base64 PowerShell, tạo tài khoản hậu môn `backdoor_redteam` (`EventID 4720`) và kích hoạt phản ứng ở chế độ `dry_run: false`:
  ```powershell
  python verify_live_firewall_rollback.py
  ```
- **Điểm nhấn thuyết minh trên Dashboard (`LIVE RED TEAM`):**
  - Bảng theo dõi lập tức sáng đỏ dòng cảnh báo `CRITICAL (95/100)` với đầy đủ tọa độ:
    - **Ở đâu (Máy/Host):** `DESKTOP-3K305I1` / `LAB-WIN11-VM`
    - **Tài khoản (User):** `user_vanphong` -> `backdoor_redteam`
    - **Kênh / Event ID:** `Security (4624, 4720)`, `PowerShell (4104)`, `Sysmon (1, 13)`
    - **🛡️ AI Agent Đã Ngăn Chặn:** `✓ BLOCK_IP: 198.41.0.4 ; ✓ DISABLE_USER_ACCOUNT: backdoor_redteam`

---

### PHÂN CẢNH 3 (2.5 phút): Vấn Đáp Trợ Lý SOC Ngôn Ngữ Tự Nhiên & Giải Thích Chuỗi Suy Luận ReAct

- **Thao tác của Blue Team (trên giao diện `app.py`):**
  1. Bấm vào tab **`💬 06 AI SOC CHAT`**.
  2. Nhập (hoặc bấm nút gợi ý nhanh) câu hỏi tiếng Việt:
     > *"Giải thích cảnh báo mới nhất trên máy DESKTOP-3K305I1 và cho biết vì sao hệ thống kết luận đây là tấn công thật chứ không phải thao tác quản trị bình thường?"*
- **Điểm nhấn thuyết minh khi AI SOC Agent trả lời (Streaming từng cụm từ):**
  - Chỉ rõ cho Hội đồng thấy AI **không hề phán đoán cảm tính**, mà trích xuất đúng bằng chứng từ các công cụ đã gọi trong vòng lặp ReAct:
    1. **`process_monitor` & `security_event_collector`**: Đã giải mã chuỗi Base64 `-EncodedCommand` và liên kết `LogonId` giữa sự kiện đăng nhập từ xa `4624` (IP `198.41.0.4`) với lệnh tạo tài khoản `4720`.
    2. **`behavioral_context_builder`**: Đối chiếu hồ sơ `EntityProfile` 5 ngày của `user_vanphong` — phát hiện hoạt động trái khung giờ hành chính (`02:15` sáng so với `08:00–17:00`) và tiến trình `certutil.exe`/`powershell.exe` có độ hiếm `Rarity = 100%`.
    3. **`threat_intelligence_lookup`**: Đối chiếu kho tri thức RAG nội bộ (`WinLOLBIN-GT`, `MITRE ATT&CK`), ánh xạ chính xác sang kỹ thuật **`T1059.001`**, **`T1105`**, **`T1547.001`** và **`T1136`**.

---

### PHÂN CẢNH 4 (2 phút): Kiểm Thử Phê Duyệt Chặn Firewall Thật (`dry_run: false`) & Hoàn Tác (`Rollback`)

- **Thao tác của Blue Team (trên giao diện `app.py`):**
  1. Chuyển sang tab **`≡ 03 Nhật ký kiểm tra`** (Audit Log).
  2. Bấm nút màu đỏ **`🛡️ Phê duyệt Chặn IP (Dry-Run=False / Test E2E)`** ở góc trên bên phải:
     - Nhập IP tấn công: `198.41.0.4` -> Xác nhận phê duyệt của vận hành viên.
     - Hộp thoại thông báo lệnh `netsh advfirewall firewall add rule name=GlobalBan-AutoBlock-198.41.0.4 dir=in action=block remoteip=198.41.0.4 enable=yes` đã thực thi và lưu vào bảng nhật ký với màu xanh lá.
  3. **(Nếu đang mở PowerShell Administrator trên máy ảo Lab)** Kiểm tra trực tiếp trên Windows Defender Firewall:
     ```powershell
     netsh advfirewall firewall show rule name="GlobalBan-AutoBlock-198.41.0.4"
     ```
  4. Ngay trên tab **`≡ 03 Nhật ký kiểm tra`**, chọn dòng vừa chặn và bấm nút màu vàng **`↩ Phê duyệt Hoàn tác (Rollback)`**:
     - Xác nhận hoàn tác cho IP `198.41.0.4`.
     - Hệ thống kiểm tra bản ghi còn trong thời hạn TTL (`3600s`), thực thi lệnh `netsh advfirewall firewall delete rule name=GlobalBan-AutoBlock-198.41.0.4` và ghi nhận sự kiện `ip_rollback_executed` khôi phục hoàn toàn trạng thái ban đầu của máy Lab.
