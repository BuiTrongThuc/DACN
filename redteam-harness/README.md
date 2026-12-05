# 🔴 GlobalBan — Red Team Toolkit (`redteam-toolkit`)

> **Bộ công cụ Red Team & Purple Team** mô phỏng tấn công chuẩn MITRE ATT&CK và đánh giá đối chuẩn hệ thống phòng thủ UEBA  
> Đề tài ĐACN 2026 — Phát hiện hành vi bất thường người dùng (UEBA) trên Windows bằng AI Agent

---

## 📌 Tổng quan nhánh này

Nhánh `redteam-toolkit` chứa **toàn bộ công cụ thực chiến phía Red Team** bao gồm 24 kỹ thuật MITRE ATT&CK bao quát 9 Tactics, giao diện đồ họa SOC Console, bộ kiểm chuẩn chữ ký số SHA-256 và cầu nối đánh giá Sigma vs. UEBA.

```
redteam-toolkit/
├── redteam-harness/              # 🔴 BỘ CÔNG CỤ RED TEAM HARNESS & GUI CONSOLE
│   ├── run_campaign.py           # Bộ điều phối 24 kỹ thuật ATT&CK (9 Tactics), xuất EVTX thật & băm SHA-256
│   ├── redteam_gui.py            # Giao diện SOC-style Console (PySide6) — Chạy tuần tự & Nút DỪNG khẩn cấp
│   ├── validate_handoff.py       # Kiểm chuẩn toàn vẹn gói bằng chứng SHA-256 trước khi giao Blue Team
│   ├── simulate_normal_days.py   # Sinh 5 ngày log hành vi văn phòng bình thường (Multi-day Baseline)
│   ├── bridge_evaluate.py        # Cầu nối nạp EVTX thật vào GlobalBan → Báo cáo Precision / Recall / F1
│   ├── package_for_vm.ps1        # Script đóng gói công cụ thành zip để triển khai lên máy ảo nạn nhân
│   ├── deploy_on_vm.bat          # Batch script cài đặt nhanh trên Windows 11 VM
│   └── artifacts/                # 📦 Bằng chứng thực nghiệm (Manifest, CSV SHA-256, Ground-Truth)
│       ├── baseline/             # EVTX & manifest hành vi bình thường
│       ├── atomic/               # EVTX & manifest từng đòn tấn công ATT&CK
│       ├── hashes/               # Chữ ký số SHA-256 từng file chống giả mạo
│       └── metadata/             # red_ground_truth.json & cases.jsonl
├── attack_simulator/             # Trình mô phỏng & phân tích dữ liệu Windows Event Log
├── attack_globalban_studio.py    # Giao diện Studio phân tích nâng cao (Tkinter)
├── bridge_evaluate.py            # Cầu nối đối chuẩn tại thư mục gốc
├── comparison_sigma_vs_ueba.md   # Báo cáo Sigma, UEBA và kết hợp trên cùng dữ liệu
├── comparison_sigma_vs_ueba.json # Chỉ số, thời gian xử lý và kết quả theo từng ca
└── src/globalban/                # Các module lõi phục vụ đánh giá hành vi
    ├── ai_agent/                 # Agent SOC ReAct chạy local bằng Ollama
    ├── baseline/                 # Per-(User, Host) Behavioral Profiler đa ngày
    ├── detector/                 # UEBA Anomaly Scorer (0–100) theo độ hiếm và chuỗi sự kiện
    ├── evaluation/               # Danh mục đối chứng 14 Sigma Rules
    └── ingestion/                # Đọc Windows Security & Sysmon EVTX
```

---

## ⚔️ Danh mục 24 Kỹ thuật MITRE ATT&CK (Bao quát 9 Tactics)

| STT | Chiến thuật (Tactic) | Kỹ thuật (Technique ID) | Tên bài kiểm thử | Hành vi / Lệnh thực thi thực tế |
|:---:|---|:---:|---|---|
| **01** | **Initial Access / Baseline** | `BASELINE` | Normal Workstation Routine | Tác vụ văn phòng thông thường (`whoami`, `Get-Date`, notepad chuẩn) |
| **02** | **Discovery** | `T1082` | System Information Discovery | Chạy dồn dập `hostname`, `ver`, `systeminfo` trong < 2 giây |
| **03** | **Discovery** | `T1033` | System Owner/User Discovery | `whoami /all`, `net user`, `net localgroup` qua tiến trình ẩn |
| **04** | **Discovery** | `T1016` | System Network Config Discovery | Thu thập cấu hình card mạng & routing: `ipconfig /all`, `route print` |
| **05** | **Discovery** | `T1049` | System Network Connections | Thu thập kết nối mạng & ARP: `netstat -ano`, `arp -a` |
| **06** | **Discovery** | `T1057` | Process Discovery | Liệt kê tiến trình đang chạy: `tasklist /v`, `Get-Process` |
| **07** | **Discovery** | `T1083` | File & Directory Discovery | Quét tìm thư mục và file nhạy cảm: `dir /s /b *.txt` |
| **08** | **Discovery** | `T1087.001` | Local Account Discovery | Dò quét nhóm quản trị viên: `net localgroup administrators` |
| **09** | **Discovery** | `T1046` | Network Service Scanning | Quét cổng mạng (Port Probes: 22, 80, 443, 445, 3389, 5985) tới máy mục tiêu |
| **10** | **Execution** | `T1059.001` | PowerShell Obfuscation | Thực thi lệnh PowerShell mã hóa Base64 (`-EncodedCommand`) |
| **11** | **Execution** | `T1059.003` | Windows Command Shell | Chạy chuỗi lệnh batch/cmd nối chuỗi: `cmd.exe /c "set & cd & ver"` |
| **12** | **Persistence** | `T1053.005` | Scheduled Task | Tạo tác vụ định kỳ bằng `schtasks /create` & tự dọn dẹp |
| **13** | **Persistence** | `T1547.001` | Registry Run Keys Autostart | Cắm chốt khởi động trong Registry: `HKCU\...\Run` & tự dọn dẹp |
| **14** | **Persistence / PrivEsc**| `T1543.003` | Windows Service Creation | Đăng ký dịch vụ hệ thống bằng `sc.exe create` & dọn dẹp |
| **15** | **Defense Evasion** | `T1218.011` | Rundll32 LOLBin Execution | Lợi dụng tiến trình hệ thống hợp lệ: `rundll32.exe user32.dll,MessageBeep` |
| **16** | **Defense Evasion** | `T1105` | Ingress Tool Transfer | Dò quét tiện ích tải tệp nhị phân: `certutil.exe -v -urlcache` |
| **17** | **Defense Evasion** | `T1070.004` | Indicator Removal: File Deletion | Tạo file tạm và xóa dấu vết bằng `cmd.exe /c del /f /q` |
| **18** | **Defense Evasion** | `T1070.001` | Event Log Tampering Recon | Thăm dò can thiệp nhật ký sự kiện Windows: `wevtutil qe Security` |
| **19** | **Credential Access** | `T1110.001` | Brute Force SMB | Thử đăng nhập sai liên tiếp qua SMB IPC$ (`net use`) → Event 4625 |
| **20** | **Credential Access** | `T1110.003` | Password Spraying SMB | Thử 1 mật khẩu chung trên 5 tài khoản tới máy Blue Team → Event 4625 |
| **21** | **Lateral Movement** | `T1021.002` | SMB Admin Shares Recon | Dò quét chia sẻ file từ xa: `net view \\192.168.52.136` & kết nối IPC$ |
| **22** | **Collection** | `T1560.001` | Archive Collected Data | Gom tệp vào thư mục tạm và nén lại bằng `Compress-Archive` |
| **23** | **Command & Control** | `T1071.001` | Application Layer Protocol | Tạo xung nhịp C2 Beaconing định kỳ (HTTP/TCP) về IP mục tiêu |
| **24** | **Context Deviation** | `T1059-LotL` | Living-off-the-Land Off-Hours | Lệnh Windows chuẩn chạy ngoài giờ làm việc (UEBA bắt lệch chuẩn) |

---

## 🖥️ Giao diện Red Team Studio (PySide6)

Khởi động giao diện điều khiển thực chiến:

```powershell
python .\redteam-harness\redteam_gui.py
```

Ô **Target IP** mặc định là `192.168.52.136` theo IP Blue Team trong ảnh `ipconfig`; GUI và CLI giới hạn mục tiêu trong `192.168.52.0/24` hoặc `127.0.0.1`.

* **24 Nút kỹ thuật:** Kích hoạt riêng lẻ từng bài kiểm thử với trạng thái trực quan (🔵 Waiting, 🟡 Running, 🟢 Done, 🔴 Failed).
* **Nút `[🚀 CHẠY TOÀN BỘ (24 BÀI)]`:** Tự động điều phối toàn bộ chiến dịch tuần tự với thời gian giãn cách Cooldown tùy chỉnh.
* **Nút `[⏹ DỪNG]`:** Ngắt khẩn cấp ngay lập tức chiến dịch đang chạy, an toàn cho hệ thống lab.
* **Bảng điều khiển tích hợp:** Nút kiểm tra toàn vẹn SHA-256 (`validate_handoff`), nạp đánh giá đối sánh Sigma vs. UEBA (`bridge_evaluate`), và mở nhanh thư mục lưu trữ `artifacts/`.

---

## 🛡️ Trợ lý SOC AI cục bộ

Trợ lý chạy qua Ollama trên máy local, mặc định `qwen2.5:3b` với context 4096 phù hợp máy ít tài nguyên. Mô hình tự chọn tool chỉ-đọc (xem tiến trình, thu sự kiện Windows, tra IOC trong feed local), nhận kết quả rồi có thể chọn tool tiếp theo trước khi kết luận. Endpoint chỉ chấp nhận localhost/loopback; không gửi telemetry đến Gemini hay dịch vụ cloud.

```powershell
ollama pull qwen2.5:3b
$env:PYTHONPATH = "$PWD\src"
python .\redteam-harness\soc_demo.py
```

Demo chạy Event 4688 fixture đã che payload qua live monitor rồi chuyển cảnh báo cho agent. Fixture không thực thi lệnh, không kết nối mạng và IOC ví dụ là địa chỉ TEST-NET, không phải threat intel thật. Để điều tra cảnh báo local thực tế:

```powershell
python .\redteam-harness\soc_assistant.py --alert .\alert.json --ioc-feed .\ioc-feed.json
```

IOC feed là JSON object ánh xạ indicator sang verdict; nếu bỏ qua, tra cứu sẽ chỉ trả về “không có trong feed local”. Báo cáo ghi hệ điều hành, tên CPU, số luồng, RAM, GPU NVIDIA nếu có, cùng tên model đã cấu hình.

## 🔁 Contract gửi event demo sang Blue Team

Red gửi từng event tới `POST https://192.168.52.136:8500/api/log` theo schema `globalban.windows-event.v1`. `case_id` gửi sang Blue là tham chiếu đã băm (`redcase-` + 16 ký tự đầu SHA-256 của ID gốc), không chứa tên kỹ thuật dạng rõ; đây chỉ là metadata tương quan, không phải cơ chế bảo mật và không đưa vào detector/feature của agent. `telemetry_mode` có thể là `fixture`, `evtx` hoặc `live`. Sender hỗ trợ fixture Event 4688 đã redacted, `--case-id` để đọc EVTX của case, hoặc `--lookback-minutes N` để đọc trực tiếp log Security/PowerShell trên máy Red. Các chế độ chỉ lọc theo thời gian, không dùng nhãn `expected_windows_event_ids`; giới hạn tối đa 100 event/lượt và dừng nếu không đọc được log, vượt giới hạn hoặc không có event trong cửa sổ. Không chạy lệnh tấn công trong bước forwarding. Log từ máy Red phải giữ đúng `host`/`source`, không giả làm log thu trên endpoint Blue.

Blue receiver cần chuyển event được xác thực vào detector/correlator của Blue, để ReAct SOC agent dùng tool chỉ đọc tìm event/tiến trình/IOC liên quan và giải thích alert. Không chỉ ghi event thẳng vào dashboard JSONL rồi gọi đó là phát hiện. Khắc phục phải đi qua policy gate Blue (dry-run, analyst approval, TTL/rollback); không tự động thực thi hành động từ log nhận vào.

Ví dụ body request:

```json
{
  "schema": "globalban.windows-event.v1",
  "case_id": "redcase-<sha256-prefix>",
  "event_key": "<sha256>",
  "telemetry_mode": "fixture",
  "source": "redteam-harness",
  "event": {
    "provider": "Microsoft-Windows-Security-Auditing",
    "event_id": 4688,
    "timestamp": "<ISO-8601 UTC>",
    "host": "WIN-LAB-DEMO",
    "username": "demo-user",
    "fields": {
      "NewProcessName": "powershell.exe",
      "CommandLine": "powershell.exe -EncodedCommand [REDACTED-DEMO-PAYLOAD]"
    }
  }
}
```

`event_key` là SHA-256 của JSON compact/canonical hóa theo `schema`, `case_id`, `telemetry_mode` và `event`; sender gửi giá trị này thêm trong header `Idempotency-Key`. Blue phản hồi `{"accepted":true,"event_key":"<cùng giá trị>","alerts":[...]}` sau khi chuyển event qua detector. Receiver không được thực thi `fields`; dashboard chỉ nhận cảnh báo mà Blue monitor thực sự phát hiện.

Trước khi gửi, Blue cần bảo vệ receiver bằng HTTPS với chứng thư được Red tin cậy và có IP SAN phù hợp `192.168.52.136`, bearer token tối thiểu 32 ký tự, validation schema/size và firewall giới hạn nguồn đến IP Red. Firewall hiện đã giới hạn Red `192.168.52.134` tới Blue `192.168.52.136:8500`; TCP handshake từ Red thành công, nhưng HTTPS route, token, receiver ACK và dashboard alert chưa được kiểm tra. Sender từ chối HTTP tới IP Blue và chỉ xác nhận khi response có `accepted`, `event_key` khớp cùng danh sách `alerts`; chưa gửi telemetry.

Để xem payload mà không phát request mạng:

```powershell
python .\redteam-harness\send_demo_events.py --dry-run
```

Để preview event thật trong EVTX của case đã chạy (không gửi request):

```powershell
python .\redteam-harness\send_demo_events.py --case-id atomic-T1059-001 --dry-run
```

Để preview log Security/PowerShell 15 phút gần nhất trên Red (không gửi request):

```powershell
python .\redteam-harness\send_demo_events.py --lookback-minutes 15 --dry-run
```

Script wrapper `.\tools\forward_logs_to_blueteam.ps1` cũng preview mặc định. Chỉ sau khi Blue xác nhận HTTPS receiver, chứng thư, token và contract, mới gửi rõ ràng bằng `--send`:

```powershell
$env:GLOBALBAN_INGEST_TOKEN = "TOKEN_LAB_DO_BLUE_CAP"
python .\redteam-harness\send_demo_events.py --lookback-minutes 15 --send
```

Nếu dùng private CA, truyền CA đã được Blue cung cấp bằng `--ca-cert C:\duong-dan\blue-ca.pem`; chứng thư phải xác thực đúng IP `.136`, không tắt TLS verification. Kiểm thử tự động dùng receiver giả trên loopback, không kết nối Blue. Chỉ xác nhận tích hợp sau khi Blue chấp nhận event, monitor phát hiện và dashboard thực tế hiện alert.

## 📊 Đối chiếu ba cấu hình phát hiện

```powershell
python .\redteam-harness\bridge_evaluate.py
```

Pipeline dùng chung dữ liệu và nhãn cho Sigma, UEBA, và Sigma OR UEBA; báo cáo có TP, báo nhầm (FP), bỏ sót (FN), F1, thời gian xử lý phát hiện trung bình mỗi ca và hai nhóm ca lệch nhau. Không ép kết quả theo tên ca. Nếu thiếu EVTX hoặc thời gian trong ground-truth không khớp log, pipeline dừng thay vì phát hành số liệu không hợp lệ. Báo cáo hiện đang chờ vì ca `baseline-01` không có event khớp khoảng thời gian đã gắn nhãn.

---

## ⚠️ Giới hạn kiểm chứng

Blue Team và Red Team phát triển song hành, không khẳng định đã tích hợp hoặc kiểm chứng production. Theo trạng thái Blue Team nhóm cung cấp: benchmark hiện có 11 ca tổng hợp; ReAct fallback xác định không đo inference LLM; bài test firewall dùng mock, chưa chứng minh đã tác động Windows Firewall thật. Demo Ollama trong harness gọi model local khi chạy, nhưng inference chưa được đo trong benchmark phát hiện. Khi thuyết trình, phân biệt tính năng triển khai với kết quả đã kiểm chứng.

---

## 🔒 Quy chuẩn an toàn & Pháp chứng số

1. **Safe-guard bắt buộc:** Chỉ cho phép thực thi nhắm vào dải mạng lab VMware NAT `192.168.52.0/24`, yêu cầu cờ xác nhận `--approved`.
2. **Tính toàn vẹn bằng chứng (Forensic Integrity):** Mỗi tệp `.evtx` xuất ra được băm SHA-256 tức thì vào file `.csv`. Bộ kiểm chuẩn `validate_handoff.py` tự động xác thực đối chứng trước khi bàn giao Blue Team.
3. **Dọn dẹp tự động (Auto-Cleanup):** Các tác vụ tạo Scheduled Task, Registry Key, Service hay thư mục nén tạm đều được lập trình dọn dẹp sạch sẽ ngay sau khi sinh bằng chứng telemetry.
