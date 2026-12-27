# GlobalBan

GlobalBan là công cụ phát hiện hành vi bất thường trên Windows theo hướng
phòng thủ và có thể giải thích. Công cụ đọc Windows Event Log qua PowerShell,
xây dựng đường cơ sở theo từng người dùng và máy, liên kết các sự kiện bảo
mật thành chuỗi hành vi, rồi tạo bằng chứng để agent giải thích vì sao một
hoạt động lệch khỏi thói quen. Phần SSH được giữ để tương thích với mã cũ,
nhưng không còn là trọng tâm đánh giá của đề tài.

## Chạy nhanh 1 chạm (Windows)

| File | Chạy trên | Tác dụng |
| :--- | :--- | :--- |
| `start_blue.cmd` | Máy Blue | Tự tạo `.venv` lần đầu, mở giao diện SOC, in địa chỉ ingest cho Red Team. Không cần `Activate.ps1` (tránh lỗi *running scripts is disabled*). Thêm `--legacy-tk` để mở giao diện cũ. |
| `setup_blue_admin.cmd` | Máy Blue | Tự xin quyền Admin, mở Firewall TCP 8765 và bật audit log. |
| `enable_attack_telemetry.cmd` | Máy chạy tấn công (Red) | Bật 4688 + CommandLine, PowerShell 4104/4103, audit Logon/Task/Service/Account, rồi tự kiểm tra. Thiếu bước này thì Blue chỉ nhận được event vòng đời PowerShell (40961/40962/53504) và **không có cảnh báo**. |

> Trên máy Red, nhớ chạy `red_forwarder.py` trong PowerShell **Administrator** để đọc được log Security.

## Yêu cầu

- Python 3.10 trở lên
- PyYAML

## Cài đặt

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -e ".[dev]"
Copy-Item .env.example .env
Copy-Item config\config.example.yaml config\config.yaml
```

Trên Linux/macOS, kích hoạt môi trường bằng
`source .venv/bin/activate`.

Trên Windows 11, dùng `py -m venv .venv` và
`.venv\\Scripts\\Activate.ps1`. Nguồn Windows Event Log sử dụng
`powershell.exe` tích hợp sẵn, không cần cài thêm gói sự kiện Windows.

## Cấu hình và chạy

Chỉnh sửa `config/config.yaml`, đặt `ingestion.source: windows_event_log` và
cấu hình các kênh Windows cần thu thập. Trước tiên hãy chạy ở chế độ mô
phỏng:

```powershell
globalban --config config/config.yaml --dry-run
```

Theo mặc định, thay đổi tường lửa bị vô hiệu hóa. Muốn bật, hãy cấu hình lệnh
tường lửa cho hệ điều hành, đặt `actions.dry_run: false` và chạy với quyền
phù hợp. Hãy xem lại lệnh và thử trên hệ thống tạm trước khi bật.

Bản ghi XML Windows Security Event 4625 cũng được bộ phân tích tiếp nhận. AI
tùy chọn chỉ kết nối tới Ollama hoặc LM Studio trên máy chạy ứng dụng hay
mạng lab riêng; endpoint cloud bị từ chối. Nhật ký Windows thô không được gửi
tới dịch vụ AI bên ngoài.

Có thể cung cấp bí mật cấu hình qua biến môi trường; xem `.env.example`. Ứng
dụng tải `.env` từ thư mục hiện tại hoặc thư mục gốc của kho mã nếu biến chưa
được đặt. Cũng có thể dùng cơ chế quản lý bí mật của trình quản lý tiến trình.
Thông báo WhatsApp và phần giải thích AI tùy chọn bị tắt nếu chưa cấu hình.

## Giám sát sự kiện Windows

Để đọc các kênh Windows theo thời gian thực, cấu hình:

```yaml
ingestion:
	source: windows_event_log
	poll_interval_seconds: 5
	log_names:
		- Security
		- System
		- Microsoft-Windows-PowerShell/Operational
		- Microsoft-Windows-Sysmon/Operational
		- Microsoft-Windows-Windows Defender/Operational
```

Chạy từ PowerShell đã nâng quyền khi kênh được cấu hình yêu cầu:

```powershell
globalban --config config/config.yaml --dry-run
```

Bộ điều hợp sử dụng `Get-WinEvent`, không bật chính sách kiểm tra, cài Sysmon
hay thay đổi Windows. Hãy cấu hình riêng và có chủ đích. Khả năng có sẵn của
sự kiện phụ thuộc vào phiên bản Windows, cấu hình nhà cung cấp, chính sách
kiểm tra, luật Sysmon và cài đặt Defender.

### Chuyển tiếp Windows Event Log từ Red sang Blue trong lab

Receiver mặc định chạy HTTP để phát triển cục bộ. Muốn nhận dữ liệu qua mạng,
Blue phải cấu hình HTTPS và Bearer token; forwarder sẽ từ chối gửi nếu thiếu
một trong hai. Token phải được Blue cấp, đặt trong môi trường tiến trình bằng
cơ chế quản lý bí mật, tối thiểu 32 ký tự; không ghi token vào repo, dòng lệnh
hay gửi token qua HTTP.

Trên máy Blue (`192.168.52.136` trong lab hiện tại), dùng chứng thư có SAN
khớp IP Blue và khóa riêng được bảo vệ. Token do Blue cấp được giữ trong user
environment `GLOBALBAN_RECEIVER_TOKEN`; script khởi chạy nạp biến này mà không
in giá trị ra terminal. Chạy từ thư mục gốc repo; allowlist mặc định chỉ gồm
IP Red đã xác nhận (`192.168.52.134`):

```powershell
.\tools\start_blue_receiver.ps1
```

Receiver cho phép loopback và các IP được nêu bằng `--allow-client`; các client
khác bị từ chối. Mỗi event XML được nhận sẽ được ghi thành `WINDOWS_EVENT` để
dashboard hiển thị; chỉ event đạt ngưỡng UEBA mới thêm `LIVE_ALERT`. Chạy
dashboard từ cùng thư mục repo để xem kết quả. HTTPS mode chỉ nhận JSON
`schema_version=1.0`, có `telemetry_mode` là `live` hoặc `historical`, cùng
`source`, `event` và XML gốc trong `xml`. Nếu CA ký chứng thư không nằm trong
Windows trust store của Red, cung cấp riêng CA certificate bằng
`-CaCertFile`; không tắt xác minh chứng thư. Chỉ mở cổng này trong mạng lab
được kiểm soát; nếu Windows Firewall chặn kết nối, chỉ cho phép TCP 8500 từ IP
Red đã xác nhận và gỡ luật sau buổi demo.
Chỉ chuyển `certs\blue-ca.crt` sang Red; tuyệt đối không chuyển
`certs\blue-ca.key` hoặc `certs\blue.key`.

Chạy Red Team Studio không tự chuyển tiếp event. Trên máy Red, mở một terminal
riêng trong repo để xem trước tối đa 100 event Windows Security và PowerShell
Operational trong lookback mặc định 15 phút; preview không tạo request mạng:

```powershell
.\tools\forward_logs_to_blueteam.ps1 -BlueTeamIP "192.168.52.136" -Port 8500 -LookbackMinutes 15
```

Có thể đặt lookback từ 1 đến 1440 phút và giới hạn số event từ 1 đến 100 bằng
các tham số `-LookbackMinutes` và `-MaxEvents`. Script chỉ đọc Windows Event
Log hiện có; không chạy lệnh trong event và không tự theo dõi liên tục. Nếu Red
Team Studio chỉ ghi log nội bộ, không tạo Windows Event Log, các log đó sẽ
không được forward bằng script này.

Sau khi Blue xác nhận HTTPS endpoint, token và hợp đồng ACK, đặt cùng token
được Blue cấp vào môi trường Red qua secret manager. Khi đó mới bật gửi:

```powershell
.\tools\forward_logs_to_blueteam.ps1 -BlueTeamIP "192.168.52.136" -Port 8500 -LookbackMinutes 15 -CaCertFile .\certs\blue-ca.crt -Send
```

`-CaCertFile` chỉ cần khi CA chưa được cài vào trust store của Red. Bỏ tham số
này nếu chứng thư được hệ điều hành tin cậy.

Forwarder EVTX cũng mặc định chỉ preview, tối đa 100 event:

```powershell
python -m globalban.redteam.forwarder --input .\path\to\security.evtx --endpoint https://192.168.52.136:8500/api/log --max-events 100
```

Forwarder EVTX có thể gửi theo thứ tự thời gian sau khi receiver HTTPS đã được
cấu hình, bằng cách đặt token được Blue cấp trong môi trường Red và thêm
`--send` cùng `--ca-cert` nếu cần. Không lưu token vào repo hay gửi token bằng
HTTP.

Sender chỉ đọc EVTX và gửi XML event; không chạy lệnh trong log hay phát sinh
hành vi tấn công. `/api/upload_evtx` chỉ lưu tệp lên Blue, không đưa từng event
vào detector nên không dùng cho luồng live này.

Để phát lại fixture an toàn, dùng `datasets/windows_events.xmll`. File chỉ
chứa IP dùng cho tài liệu và sự kiện tổng hợp; không thực thi lệnh hay cuộc
tấn công thật. Kiểm thử hồi quy phát lại nằm trong
`tests/test_windows_fixture.py`.

## Cấu hình máy chạy thực nghiệm & AI Local (100% Offline)

Toàn bộ dự án vận hành **100% AI Local** (không gọi bất kỳ API Cloud nào như Gemini hay OpenAI), đảm bảo tính riêng tư tuyệt đối cho dữ liệu Windows Event Log:

- **Thiết bị thực nghiệm**: Laptop Gaming / Workstation (AMD Ryzen 5 7535HS + RTX 2050)
- **Hệ điều hành**: Windows 11 64-bit
- **Vi xử lý (CPU)**: AMD Ryzen 5 7535HS with Radeon Graphics (6 Cores, 12 Threads)
- **Bộ nhớ (RAM)**: 16 GB DDR5 (Hybrid GPU+RAM Offload)
- **Đồ họa (GPU)**: NVIDIA GeForce RTX 2050 Laptop GPU (4GB GDDR6 VRAM + Hybrid DDR5 RAM, 15-25 tokens/s)
- **Nền tảng chạy mô hình (Local AI Runtime)**:
  - **Ollama**: `http://localhost:11434/v1`
  - **LM Studio**: `http://localhost:1234/v1`
- **Mô hình ngôn ngữ mở (Open-weight Models)**:
  - `qwen2.5:7b-instruct` (Primary Lead Judge)
  - `deepseek-r1:7b` (Deep Reasoning Judge)
  - `qwen2.5-coder:3b-instruct` (Code & Script De-obfuscation Specialist)
- **Kiến trúc Trợ lý SOC (ReAct Loop)**: Mô hình tự quyết định chọn công cụ điều tra theo vòng lặp `Thought -> Action -> Observation` (`process_monitor` xem tiến trình cha-con -> `security_event_collector` thu thập sự kiện bảo mật -> `behavioral_context_builder` đối chiếu hồ sơ UEBA -> `threat_intelligence_lookup` tra cứu Threat Intel & RAG nội bộ) cho đến khi đủ bằng chứng kết luận. Trọng tâm của dự án là **kết quả phát hiện hành vi bất thường** (Sigma vs. UEBA vs. Kết hợp cả hai), giao diện trợ lý chỉ là phần phụ hỗ trợ vận hành.

## Quy trình phát hiện

Quy trình hiện được triển khai:

```text
Windows Event Log hoặc fixture
	-> WindowsEvent đã chuẩn hóa
	-> lọc trùng lặp và liên kết theo cửa sổ thời gian
	-> đối chiếu Sigma vs. UEBA vs. kết hợp Sigma + UEBA trên cùng tập case có nhãn
	-> RiskCandidate có thể kiểm toán & chuỗi băm SHA-256 chống chỉnh sửa log (Tamper-Evident Audit Hash Chain)
	-> Vòng ReAct: mô hình local tự chọn tool điều tra, nhận quan sát và lặp đến kết luận
	-> Báo cáo TP, FP, FN, Precision, Recall, F1, FPR, thời gian xử lý và phân tích ca lệch
```

Benchmark tích hợp hiện dùng 11 kịch bản tổng hợp có nhãn và fallback ReAct xác
định; số liệu trong báo cáo không phải đo production và không tính thời gian
inference LLM. Trợ lý SOC live dùng mô hình local riêng để chọn tool.

Bộ phát hiện chuỗi hiện có các luật dễ giải thích cho đăng nhập/tiến trình,
quyền hạn/tiến trình, duy trì bám trụ, thay đổi nhật ký kiểm tra, cảnh báo mã
độc hại và một số chỉ báo lệnh PowerShell/Sysmon. Đường cơ sở là đường cơ sở
tần suất theo user/máy trong giai đoạn làm nóng, được lưu tại
`globalban-baseline.json`;
đây không phải mô hình ML đã huấn luyện và dự án không tuyên bố kết quả
precision, recall hay F1 nếu chưa có dữ liệu gắn nhãn.

Các sự kiện xác thực Windows cũng dùng bộ phát hiện hành vi liên tục trong 24
giờ. Bộ phát hiện bao phủ brute force nhanh, tấn công chậm, tự động hóa định
kỳ, password spraying, dò tài khoản không tồn tại, tấn công phân tán vào một
người dùng và đăng nhập thành công sau nhiều lần thất bại. Kết quả được phát
ra dưới dạng các ứng viên rủi ro có thể giải thích giống luồng chính sách và
kiểm toán hiện có.

File trạng thái được cấu hình bằng `detection.behavior_state_path`. Bộ phát
hiện không bỏ qua danh sách cho phép, chế độ mô phỏng, cổng phê duyệt hay bộ
điều hợp hành động tường lửa. Các hành động rủi ro Windows được ghi nhận là
cần phê duyệt cho tới khi người vận hành tin cậy phê duyệt rõ ràng.

Đối với đánh giá trên dữ liệu thật, đường cơ sở phải được học trước từ các
EVTX bình thường đã được kiểm tra, sau đó đóng băng trước khi đọc các ca
Atomic Red Team. Có thể dùng `BehaviorBaseline.fit(...)` để học và
`BehaviorBaseline.score(...)` để chấm điểm mà không làm nhiễm đường cơ sở bởi
dữ liệu kiểm thử. EVTX được thu trên VM có thể đọc offline trên máy phân tích
bằng `globalban.ingestion.evtx.read_evtx_events`; hàm này dùng
`Get-WinEvent -Path` của Windows và không sửa file nguồn. Payload giải thích
của agent bao gồm host, user, thời gian, điểm và các lý do đã chuẩn hóa, giúp
giải thích đúng hành vi lệch khỏi hồ sơ của từng user trên từng máy.

AI chỉ nhận bằng chứng đã chuẩn hóa và nằm trong danh sách cho phép. AI được
gọi qua `ai.base_url` đã cấu hình tới Ollama/LM Studio local hoặc trong mạng
lab; code từ chối endpoint cloud. Kết quả gồm mức độ nghiêm
trọng, độ tin cậy, bằng chứng, giả thuyết, tham chiếu MITRE ATT&CK tùy chọn,
dữ liệu còn thiếu và khuyến nghị do con người xem xét. AI không thể thực thi
lệnh, thay đổi chính sách tường lửa hay tự quyết định chặn địa chỉ.

## Ánh xạ mười hai công cụ của tác nhân

Dự án giữ mười hai công cụ được yêu cầu dưới dạng các hợp đồng Python đáng tin
cậy thay vì mười hai dịch vụ độc lập. Ánh xạ hiện tại:

1. Tiếp nhận/phân tích nhật ký: `ingestion/parser.py`, `ingestion/windows_source.py`
2. Giám sát tiến trình: `detection/process_monitor.py`
3. Thu thập bảo mật: `ingestion/windows_source.py`
4. Ngữ cảnh hành vi: `detection/context.py`
5. Động cơ bất thường: `detection/aggregator.py`, `detection/baseline.py`, `detection/sequence.py`
6. Thông tin tình báo mối đe dọa: `threat_intel.py`, chỉ bật khi cấu hình rõ
7. Proxy riêng tư: `proxy.py`, `privacy/`
8. Động cơ quyết định AI: `ai/client.py`, `ai/schemas.py`
9. Cổng chính sách: `policy/gate.py`, `policy/guard.py`
10. Bộ thực thi hành động: `actions/enforcer.py`, bộ điều hợp mô phỏng
11. Kiểm toán/khôi phục: `audit/logger.py`, `audit/rollback.py`
12. Đánh giá/báo cáo: `evaluation/metrics.py`

`agent/tools.py` cung cấp danh mục cho phép và từ chối các công cụ chưa đăng
ký. Trong vòng ReAct, mô hình local chọn công cụ điều tra chỉ đọc, nhận kết
quả quan sát rồi chọn bước tiếp theo hoặc kết luận. Công cụ có tác động như
thực thi hành động vẫn cần phê duyệt rõ ràng; LLM không thể gọi lệnh tùy ý.

Vòng ReAct chọn công cụ bằng mô hình local được bật mặc định. Đặt
`GLOBALBAN_DISABLE_LOCAL_LLM_NETWORK=1` để buộc chạy chế độ heuristic/RAG
offline; khi đó báo cáo cần được hiểu là kết quả của fallback, không phải
quyết định do LLM chọn tool.

## Dữ liệu đánh giá Atomic-EVTX

Bộ dữ liệu bên ngoài [Atomic-EVTX](https://github.com/arniki/atomic-evtx)
báo cáo 1.064 kịch bản tấn công Windows 10 thuộc nhiều nhóm như truy cập ban
đầu, thực thi, truy cập thông tin xác thực, nâng quyền, duy trì bám trụ, khám
phá, né tránh phòng thủ, di chuyển ngang, thu thập, điều khiển, lấy dữ liệu và
phá hoại. Kho mã chỉ giữ siêu dữ liệu tại
`datasets/atomic_evtx_manifest.json`; không sao chép EVTX/JSON thô vì dữ liệu
lớn và nguồn không công bố giấy phép rõ ràng.

Tải riêng bộ dữ liệu, sau đó nạp danh mục tấn công:

```powershell
python -c "from globalban.evaluation.atomic_catalog import load_atomic_catalog; print(len(load_atomic_catalog(r'C:\\path\\full_list_of_attacks_simulated.csv')))"
```

Dùng nhật ký chưa lọc để kiểm tra phân tích, `atomic_removed` để giảm tạo tác
của bộ sinh và `atomic_and_tools_removed` để kiểm tra phát hiện dựa trên hành
vi mà không phụ thuộc vào tên công cụ dễ nhận biết. Không tuyên bố độ chính
xác của mô hình cho tới khi nhật ký được chuyển thành nhãn và đánh giá bằng
mô-đun chỉ số.

## Kế hoạch đo lường và so sánh Sigma

Tập đánh giá cần có hai phần: nhiều ngày log Windows bình thường để làm
baseline, và các phiên log có nhãn bất thường. Mỗi phiên nên ghi `case_id`,
thời gian, host, user, các event Windows và `expected_detected`. Chạy bộ đánh
giá bằng:

```powershell
globalban-evaluate --labels path\to\windows_eval.jsonl --output evaluation-report.json
```

Trên chính các case đó, chạy các luật Sigma tương ứng rồi ghi kết quả vào bảng
so sánh gồm true positive, false positive, false negative, precision, recall,
F1, false-positive rate và thời gian phát hiện. Hiện repo đã có parser, baseline,
detector và module metrics; chưa ghi số đo thật khi chưa có log Windows đã gắn
nhãn. Nhóm Red Team cần bàn giao sau: danh sách kỹ thuật đã chạy, thời điểm
bắt đầu/kết thúc, host/user sử dụng, log thu được và kết quả Sigma trên cùng
tập test.

## Proxy cho inference local qua mạng lab

Proxy tùy chọn chuyển tiếp yêu cầu đã kiểm tra tới Ollama/LM Studio local hoặc
trên mạng lab. Upstream công khai, bao gồm Gemini và OpenAI, bị từ chối:

```bash
python -m pip install -e .
GLOBALBAN_PROXY_BIND=0.0.0.0 \
GLOBALBAN_PROXY_PORT=8080 \
GLOBALBAN_PROXY_UPSTREAM=http://127.0.0.1:11434/v1 \
globalban-proxy
```

Nếu Ollama chạy trên máy proxy, máy Windows có thể cấu hình
`ai.base_url: http://<IP-mạng-lab>:8080/v1`. Giới hạn cổng bằng tường lửa và
chỉ cho phép máy khách tin cậy; bind mặc định là `127.0.0.1`. Không cần khóa
API cloud.

## Chạy kiểm thử

```powershell
py -m pytest
```

## Ứng dụng máy tính

Trên Windows, khởi chạy bảng điều khiển từ môi trường ảo đã kích hoạt:

```powershell
globalban-app
```

Ứng dụng khởi chạy bộ giám sát hiện có ở chế độ mô phỏng, hiển thị các sự kiện
quan trọng và giữ nguyên logic backend. Tab Live Monitor có nút bắt đầu/dừng
riêng; khi đóng ứng dụng, tiến trình monitor này cũng được dừng. Dashboard phân
biệt rõ phát hiện, hành động `DRY-RUN`, hành động bị policy từ chối và hành
động đã thực thi thật; bản ghi cũ không đủ trạng thái sẽ không bị tính là đã
chặn. Nếu `GLOBALBAN_LIVE_ENFORCE` bật, giao diện yêu cầu xác nhận trước khi
khởi động Live Monitor.

Trong AI SOC Chat, ứng dụng dùng model và endpoint local đã chọn trong cấu hình,
hiển thị rõ chế độ trả lời (local LLM hoặc offline fallback), các tool ReAct đã
gọi và quan sát tương ứng; không hiển thị phần suy luận nội bộ của mô hình.
Nếu Ollama được ứng dụng khởi động, trạng thái giao diện được cập nhật khi API
sẵn sàng. Mỗi yêu cầu inference local có timeout 30 giây; khi model không trả
lời được, giao diện phải ghi rõ đang dùng offline fallback, không giả là LLM đã
chạy. AI không được cấp quyền thực thi hành động tường lửa từ giao diện chat.

## Cấu trúc dự án

- `src/globalban/ingestion`: phân tích và đọc nối tiếp nhật ký SSH
- `src/globalban/detection`: gom nhóm các lần thử thất bại
- `src/globalban/detection/baseline.py`: đường cơ sở sự kiện cục bộ dễ giải thích
- `src/globalban/detection/sequence.py`: liên kết chuỗi Windows và ứng viên rủi ro
- `src/globalban/detection/process_monitor.py`: quan sát tiến trình và quan hệ cha-con
- `src/globalban/detection/context.py`: ngữ cảnh thực thể theo cửa sổ thời gian
- `src/globalban/policy`: kiểm tra chính sách địa chỉ an toàn để chặn
- `src/globalban/policy/gate.py`: cổng phê duyệt và giới hạn tốc độ
- `src/globalban/actions`: bộ điều hợp hành động tường lửa
- `src/globalban/actions/enforcer.py`: ranh giới hành động theo chính sách
- `src/globalban/privacy`: lọc dữ liệu gửi đi và che IP
- `src/globalban/threat_intel.py`: bộ điều hợp tình báo mối đe dọa tùy chọn
- `src/globalban/agent/tools.py`: danh mục mười hai công cụ được cho phép
- `src/globalban/evaluation/metrics.py`: chỉ số phát hiện có nhãn
- `src/globalban/ai`: ứng dụng khách giải thích tùy chọn tương thích OpenAI
- `src/globalban/ingestion/windows_source.py`: bộ điều hợp Windows Event Log qua PowerShell
- `src/globalban/audit`: nhật ký kiểm toán dạng JSON Lines
- `src/globalban/audit/rollback.py`: bản ghi khôi phục có TTL
- `src/globalban/notifications`: thông báo WhatsApp tùy chọn
- `datasets/`: ví dụ SSH và bản ghi đánh giá minh họa nhỏ
- `tests/`: kiểm thử đơn vị

GlobalBan là dự án học tập và quản trị phòng thủ, không thay thế cho tường
lửa, hệ thống ngăn chặn xâm nhập hay quy trình ứng phó sự cố được quản lý
đúng cách. Hãy kiểm tra chính sách và bản sao lưu trước khi bật chặn tự động.
