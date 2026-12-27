# 🔴 GlobalBan — Red Team Toolkit (`redteam-toolkit`)

> **Bộ công cụ Red Team & Purple Team** mô phỏng tấn công chuẩn MITRE ATT&CK và đánh giá đối chuẩn hệ thống phòng thủ UEBA  
> Đề tài ĐACN 2026 — Phát hiện hành vi bất thường người dùng (UEBA) trên Windows bằng AI Agent

---

## 📌 Tổng quan nhánh này

Nhánh `redteam-toolkit` chứa **toàn bộ công cụ thực chiến phía Red Team** bao gồm 24 kỹ thuật MITRE ATT&CK bao quát 9 Tactics, giao diện đồ họa SOC Console, bộ kiểm chuẩn chữ ký số SHA-256 và cầu nối đánh giá Sigma vs. UEBA.

```
redteam-toolkit/
├── attack_globalban_studio.py    # 🖥️ Entrypoint chính: Enterprise WebView2 & FastAPI Console (hoặc --web-only / --cli)
├── redteam_web/                  # Giao diện điều hành Red Team hiện đại (FastAPI REST + SSE + Edge WebView2)
├── redteam-harness/              # 🔴 BỘ CÔNG CỤ RED TEAM HARNESS & TELEMETRY AGENT
│   ├── run_campaign.py           # Bộ điều phối 24 kỹ thuật ATT&CK (9 Tactics), lọc EVTX theo XPath & băm SHA-256
│   ├── red_forwarder.py          # Agent đọc Event Log realtime (FilterHashtable) đẩy XML sang Blue Team (:8765)
│   ├── export_blue_handoff.py    # Xuất gói chuẩn blue_handoff_cases.jsonl bàn giao Blue Team
│   ├── validate_handoff.py       # Kiểm chuẩn toàn vẹn gói bằng chứng SHA-256 trước khi giao Blue Team
│   ├── simulate_normal_days.py   # Sinh log hành vi văn phòng bình thường (Multi-day Baseline)
│   ├── send_demo_events.py       # Chuyển tiếp sự kiện JSON v1 qua HTTPS (:8500/api/log)
│   ├── bridge_evaluate.py        # Cầu nối nạp EVTX thật vào GlobalBan → Báo cáo Sigma vs. UEBA
│   ├── redteam_gui.py            # Giao diện Qt/PySide6 dự phòng (Legacy Desktop Console)
│   ├── package_for_vm.ps1        # Script đóng gói công cụ thành zip để triển khai lên máy ảo nạn nhân
│   ├── deploy_on_vm.bat          # Batch script cài đặt nhanh trên Windows 11 VM
│   └── artifacts/                # 📦 Bằng chứng thực nghiệm (Manifest, CSV SHA-256, Ground-Truth)
├── attack_simulator/             # Service điều phối chung (RLock) & trình sinh dữ liệu Windows Event XML
├── bridge_evaluate.py            # Wrapper gọi redteam-harness/bridge_evaluate.py tại thư mục gốc
└── src/globalban/                # Các module lõi đọc EVTX, AI Agent SOC local (Ollama) & Sigma/UEBA benchmark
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

## 🖥️ Giao diện Red Team Attack Console (Edge WebView2 + FastAPI)

Khởi động giao diện điều hành thực chiến hiện đại (tự động gắn loopback `127.0.0.1` kèm token phiên bảo mật):

```powershell
python .\attack_globalban_studio.py
# Hoặc mở trên trình duyệt mặc định:
python .\attack_globalban_studio.py --web-only
# Giao diện PySide6 dự phòng trên VM không có WebView2:
python .\redteam-harness\redteam_gui.py
```

Ô **Target Blue IP** mặc định là `192.168.17.1` (cổng VMnet8 host hoặc đổi sang `192.168.52.136` tùy cấu hình mạng Lab). Toàn bộ GUI, CLI và Forwarder đều có rào chắn Safe-guard chỉ chấp nhận dải mạng Lab cô lập `192.168.0.0/16` (tùy biến qua `GLOBALBAN_LAB_SUBNET`) hoặc `127.0.0.1`.

* **Attack Command & Live Forwarder:** Giám sát độ trễ kết nối tới máy Blue Team (`:8765` / `:8500` / `:445`), tự phát hiện khi bị Firewall cô lập, bật/tắt `red_forwarder.py` đẩy Windows Event XML theo thời gian thực.
* **MITRE ATT&CK Matrix (24 kỹ thuật / 9 Tactics):** Xem trước payload (Dry-Run Safe Mode) hoặc thực thi trực tiếp khi đã bật `--approved`, tự động xuất `.evtx` lọc theo khung thời gian XPath và ghi chữ ký số SHA-256.
* **Atomic & Handoff:** Chạy `preflight.ps1`, chạy đủ 22 bài Atomic được phê duyệt, kiểm chuẩn SHA-256 (`validate_handoff.py`) và đóng gói một chạm `blue_handoff_cases.jsonl` (`export_blue_handoff.py`).

---

## 🛡️ Trợ lý SOC AI cục bộ và demo điều tra

Trợ lý dùng **Ollama chạy trên máy local**, mặc định mô hình mở `qwen2.5:3b` với context 4096 để phù hợp cấu hình máy ít tài nguyên. Agent nhận cảnh báo rồi tự chọn tool, đọc kết quả, có thể gọi tool ở nhiều vòng và chỉ kết luận sau khi đã điều tra. Không có API Gemini/cloud trong luồng này; URL của model bị giới hạn ở `localhost`/loopback.

### Cài và chạy

```powershell
ollama pull qwen2.5:3b
$env:PYTHONPATH = "$PWD\src"
$env:OLLAMA_MODEL = "qwen2.5:3b"
python .\redteam-harness\soc_demo.py
```

Demo phát một Event 4688 fixture có lệnh PowerShell mã hóa đã che payload qua live monitor; khi monitor tạo cảnh báo, agent có thể chọn xem tiến trình, thu sự kiện Windows và tra IOC trong feed local. Toàn bộ fixture không chạy lệnh và không kết nối IP. Bản chạy trên máy thật dùng tool chỉ-đọc `tasklist`/Windows Event Log; threat intel chỉ tra feed cục bộ do nhóm cung cấp.

Demo và báo cáo tự ghi cấu hình máy gồm hệ điều hành, CPU, số luồng, RAM và GPU NVIDIA nếu `nvidia-smi` có sẵn. Cần ghi lại thông tin này cùng tên model khi nộp kết quả; kết quả benchmark không phụ thuộc mô hình ngôn ngữ.

## 📊 Đánh giá Sigma, UEBA và kết hợp

Khi đã có EVTX và ground-truth trong `redteam-harness\artifacts`, chạy:

```powershell
python .\redteam-harness\bridge_evaluate.py
```

Báo cáo được sinh lại tại thư mục gốc và `redteam-harness`, so sánh Sigma, UEBA và kết hợp Sigma **OR** UEBA trên cùng các ca, gồm TP, FP, FN, F1 và thời gian xử lý phát hiện trung bình mỗi ca. Báo cáo cũng liệt kê ca UEBA bắt/Sigma bỏ sót và chiều ngược lại. Không có kết quả nào được ép dựa vào tên ca hoặc nhãn; nếu thiếu EVTX hoặc timestamp ground-truth lệch với log, pipeline dừng thay vì sinh số liệu giả. Báo cáo hiện để trạng thái chờ vì ca `baseline-01` không có event khớp khoảng thời gian đã gắn nhãn; cần đồng bộ lại dữ liệu trước khi nộp kết quả định lượng.

### Giao ước phối hợp Blue/Red

Red Team xuất case có `case_id`, `host`, `username`, `start_utc`/`end_utc`, nhãn `is_malicious`/`expected_detected` và `log_path`; Windows events được chuẩn hóa thành `event_id`, `timestamp`, `host`, `username`, `fields`. Blue Team có thể dùng cùng case/log để chấm phát hiện và benchmark. Với điều tra, trợ lý nhận một JSON object cảnh báo (khuyến nghị có `host`, `username`, `event_id`, `monitor_alerts`, `candidate_indicators`); `soc_assistant.py` là điểm vào local cho alert của monitor. Hai phía có thể thay detector riêng nhưng giữ chung case ID, event timestamps và labels để kết quả đối chiếu được.

### Contract chuyển event Red → Blue

Red gửi từng event tới Blue `POST /api/log` theo contract `globalban.windows-event.v1`: `case_id` tham chiếu đã băm, `event_key` chống trùng, `telemetry_mode` (`fixture`, `evtx` hoặc `live`), provider, event ID, timestamp UTC, host, user và fields. `case_id` truyền đi là `redcase-` cộng 16 ký tự đầu SHA-256 của ID gốc; đây chỉ là metadata tương quan, không phải cơ chế bảo mật và không được đưa vào detector/feature của agent. Mặc định sender dùng fixture Event 4688 đã redacted; `--case-id` đọc EVTX của case; `--lookback-minutes N` đọc log Windows Security và PowerShell cục bộ trong khoảng thời gian gần nhất. Mọi nguồn chỉ lọc theo thời gian, không dùng nhãn `expected_windows_event_ids` hoặc gửi tactic/expected result sang detector. Tối đa 100 event mỗi lượt; nếu vượt giới hạn, không đọc được log hoặc không có event trong cửa sổ, sender dừng trước khi gửi. Log được giữ đúng host/source Red, không giả làm log thu trên Blue.

Blue receiver cần đưa event được chấp nhận vào cùng detector/correlator của Blue, sau đó ReAct SOC agent tìm thêm event/progress/IOC bằng tool chỉ đọc và đưa ra kết luận/khuyến nghị. Không chỉ append event vào dashboard JSONL rồi tuyên bố đã phát hiện. Hành động khắc phục phải qua policy gate của Blue: dry-run trước, analyst phê duyệt và TTL/rollback; không tự động thực thi từ dữ liệu nhận.

Body một event mẫu; `event_key` là SHA-256 của JSON compact/canonical hóa theo `schema`, `case_id`, `telemetry_mode` và `event`:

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

Receiver trả JSON xác nhận `{"accepted":true,"event_key":"<sha256>","alerts":[...]}`; `event_key` phải khớp request. Blue tự quyết định nội dung `alerts` sau khi chạy detector. Receiver phải coi `fields` là dữ liệu không tin cậy, không thực thi chúng, chống trùng theo `Idempotency-Key` và chỉ ghi alert do monitor tạo vào dashboard.

**Điều kiện bảo mật trước khi gửi:** receiver Blue phải bật HTTPS với chứng thư được Red tin cậy và có IP SAN phù hợp `192.168.52.136`, yêu cầu bearer token tối thiểu 32 ký tự và kiểm tra schema/giới hạn request. Firewall đã được giới hạn cho Red `192.168.52.134` tới Blue `192.168.52.136:8500`; TCP reachability đã kiểm tra thành công, nhưng HTTPS route, token, receiver ACK và alert Blue chưa được xác nhận. Sender từ chối HTTP tới IP Blue và chỉ báo event đã nhận khi response JSON có `accepted: true`, đúng `event_key` và danh sách `alerts`. Source receiver Blue chưa có trong checkout Red; chưa gửi telemetry.

Xem payload mà không gửi request:

```powershell
python .\redteam-harness\send_demo_events.py --dry-run
```

Xem các event thật của một case đã chạy, không gửi request:

```powershell
python .\redteam-harness\send_demo_events.py --case-id atomic-T1059-001 --dry-run
```

Preview log Windows gần nhất 15 phút; không phát request mạng:

```powershell
python .\redteam-harness\send_demo_events.py --lookback-minutes 15 --dry-run
```

Script wrapper `.\tools\forward_logs_to_blueteam.ps1` cũng preview mặc định. Sau khi Blue xác nhận HTTPS receiver, chứng thư, token và contract, gửi có chủ đích bằng `--send`:

```powershell
$env:GLOBALBAN_INGEST_URL = "https://192.168.52.136:8500/api/log"
$env:GLOBALBAN_INGEST_TOKEN = "TOKEN_LAB_DO_BLUE_CAP"
python .\redteam-harness\send_demo_events.py --lookback-minutes 15 --send
```

Nếu Blue dùng CA nội bộ chưa có trong trust store của Red, truyền CA đã được Blue cung cấp bằng `--ca-cert C:\duong-dan\blue-ca.pem`; chứng thư cần IP SAN phù hợp và không tắt xác minh TLS. Test hiện tại chỉ chạy HTTP loopback trong máy kiểm thử. Chỉ xác nhận phối hợp thành công sau khi Blue receiver chấp nhận event, detector tạo alert và dashboard thực tế hiện alert.

## ⚠️ Giới hạn kiểm chứng khi trình bày

Hai nhóm phát triển song hành, không đồng nghĩa mọi thành phần đã tích hợp hoặc kiểm chứng production. Theo trạng thái Blue Team được nhóm cung cấp, benchmark hiện có 11 ca tổng hợp; ReAct fallback xác định không đo inference LLM; bài test firewall dùng mock và chưa chứng minh hoạt động trên Windows Firewall thật. Demo Ollama trong nhánh này gọi model local khi được chạy, nhưng latency/chất lượng inference chưa nằm trong chỉ số benchmark phát hiện. Chỉ mô tả các tính năng đã triển khai và nêu rõ các giới hạn trên.

---

## 🔒 Quy chuẩn an toàn & Pháp chứng số

1. **Safe-guard bắt buộc:** Chỉ cho phép thực thi nhắm vào dải mạng lab cô lập `192.168.0.0/16` (có thể khóa chặt về `/24` qua biến môi trường `GLOBALBAN_LAB_SUBNET`) hoặc `127.0.0.1`, yêu cầu cờ xác nhận `--approved`.
2. **Tính toàn vẹn bằng chứng (Forensic Integrity):** Mỗi tệp `.evtx` thật xuất ra (lọc theo XPath thời gian, không tạo file giả khi thiếu quyền) được băm SHA-256 tức thì vào file `.csv` và lưu metadata tăng dần sau từng ca. Bộ kiểm chuẩn `validate_handoff.py` tự động xác thực đối chứng trước khi xuất `blue_handoff_cases.jsonl` bàn giao Blue Team.
3. **Dọn dẹp & Bảo vệ hệ thống (Auto-Cleanup & OS Denylist):** Các tác vụ tạo Scheduled Task, Registry Key, Service hay thư mục nén tạm đều nằm trong khối `try...finally` tự dọn dẹp sạch sẽ; chế độ `--active-response` của `red_forwarder.py` áp dụng cả allowlist lệnh lẫn denylist bảo vệ các tiến trình và dịch vụ cốt lõi của Windows (`lsass.exe`, `EventLog`, `WinDefend`, `mpssvc`...).
