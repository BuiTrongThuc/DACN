# Báo cáo công việc tuần 09

**Thời gian:** 06/12/2026 - 20/12/2026  
**Dự án:** GlobalBan - Hệ thống phát hiện hành vi bất thường trên Windows Event Log (Sigma Động + UEBA + 4-Mode ReAct Local AI Agent + Cầu nối Red–Blue thời gian thực)  
**Người thực hiện:** Nhóm sinh viên

## 1. Công việc đã thực hiện (Đã làm được)

- **Xây dựng cầu nối thu thập Telemetry thời gian thực giữa 2 máy VMware Red Team và Blue Team (`f3dfe2c`, `92240a0`):**
  + Triển khai máy chủ tiếp nhận HTTP cục bộ cổng `8765` tại `src/globalban/ingestion/remote_server.py` (cung cấp `/api/v1/health` và `/api/v1/ingest/xml` có xác thực `X-GlobalBan-Token`).
  + Xây dựng script chuyển tiếp nhật ký từ máy ảo tấn công (`scripts/red_forwarder.py`), script cấu hình tường lửa & cầu nối trên máy chủ Windows (`scripts/setup_host_vmware_bridge.ps1`), cùng tài liệu hướng dẫn triển khai 2 máy (`docs/HUONG_DAN_LIEN_KET_VMWARE_RED_MAIN.md`).
  + Khắc phục lỗi treo/timeout 20 giây khi đọc Windows Event Log cục bộ bằng cách chuyển sang truy vấn `FilterHashtable` trong `src/globalban/ingestion/windows_source.py` và kích hoạt luồng remote ingest trực tiếp trong `src/globalban/main.py`.
  + Bổ sung bộ kiểm thử tích hợp `tests/test_remote_ingest.py` cho luồng gửi/nhận log qua mạng cục bộ.
- **Tự động suy luận kỹ thuật MITRE ATT&CK và hiển thị trực quan trên Dashboard (`e9789e5`, `bf38301`):**
  + Mở rộng `src/globalban/agent/router.py`, `src/globalban/main.py` và `live_monitor.py` để tự động ánh xạ các sự kiện Windows sang mã kỹ thuật MITRE ATT&CK.
  + Hiển thị nhãn (badge) kỹ thuật MITRE trực tiếp trên các dòng cảnh báo cũng như các dòng sự kiện `WINDOWS_EVENT` trong bảng giám sát thời gian thực.
- **Xây dựng Trung tâm Ngăn chặn (`Prevention Center`) kèm phân tích pháp chứng 4 bước (`af2603e`):**
  + Bổ sung module `src/globalban/audit/prevention_view.py` và tab **Prevention Center** trong giao diện quản trị để giải thích trực quan 4 bước từ phát hiện → đối chiếu bằng chứng → ra quyết định chính sách → thực thi tường lửa.
  + Tích hợp trình kiểm tra trực tiếp các quy tắc đang kích hoạt trên Windows Firewall và bổ sung kiểm thử đơn vị tại `tests/test_prevention_view.py`.
- **Quay video demo, chạy thử nghiệm liên máy Red–Blue & phát triển cục bộ bộ thu/chuyển tiếp EVTX (`3fe628a`, chuẩn bị cho đợt đồng bộ `09006e3`):**
  + Cập nhật đường dẫn video trình diễn trên YouTube vào kho mã nguồn.
  + Trong giai đoạn giữa tháng 12, nhóm tập trung dựng và chạy thử nghiệm thực tế hai máy (máy thật Blue Team kết nối máy ảo VMware Red Team), hoàn thiện cục bộ bộ chuyển tiếp/nhận EVTX (`ingestion/receiver.py`, `redteam/forwarder.py`, `tools/forward_logs_to_blueteam.ps1`, `tools/start_blue_receiver.ps1`), cập nhật ngữ cảnh dữ liệu AI Local và rà soát lại các góp ý của giảng viên cho tài liệu báo cáo (các thay đổi cục bộ này chưa đẩy lẻ trong giữa tháng mà được gom đồng bộ lên Git đầu tuần 10).

## 2. Kết quả đạt được

- **Kết nối thành công luồng Telemetry 2 máy thời gian thực:** Sự kiện phát sinh trên máy ảo Red Team (VMware) được chuyển tiếp ổn định sang máy chủ Blue Team qua cổng `8765`, hiển thị kèm thẻ MITRE ATT&CK và đối chiếu được trên tab **Prevention Center**.
- **Ổn định luồng đọc Windows Event Log:** Loại bỏ hoàn toàn lỗi timeout 20 giây khi truy vấn kênh nhật ký lớn nhờ `FilterHashtable`.
- **Mở rộng kiểm thử tự động:** Bổ sung `tests/test_remote_ingest.py` và `tests/test_prevention_view.py`, kiểm chứng an toàn cho luồng nhận log từ xa và khung hiển thị pháp chứng ngăn chặn.

## 3. Những việc chưa làm được / Khó khăn và tồn đọng

- **Giao diện Desktop Tkinter đã tới giới hạn mở rộng:** Khi bổ sung thêm nhiều bảng sự kiện live, tab Prevention Center, biểu đồ và tương tác lọc nhanh, giao diện Tkinter cũ dễ nặng khung hình, khó đồng bộ trạng thái thời gian thực và thiếu chế độ nền sáng (nền trắng chữ đen) để đưa vào báo cáo.
- **Báo động giả (FP) vẫn phát sinh khi chạy thực chiến với gói bàn giao EVTX từ Red Team:** Nếu chỉ ghép Sigma tĩnh và UEBA bằng phép gộp cứng `OR`, các lệnh PowerShell quản trị hợp lệ trong phiên nền sạch của Red Team vẫn kích hoạt luật Sigma mức Low/Medium gây giảm mạnh Precision.
- **Điểm mù giai đoạn Delivery & độ an toàn bộ phân tích XML:** Hệ thống thuần Event Log chưa phát hiện được tệp mã độc vừa chép/tải xuống đĩa nhưng chưa thực thi; bộ phân tích XML cần gia cố thêm chống XXE và bóc tách thêm trường SMB/Port Scan (`5140`, `5145`, `5156`).
- **Chưa đồng bộ hết các bản chỉnh sửa cục bộ trong giữa tháng lên GitHub:** Một số module `receiver.py`, `forwarder.py` và bài test AI Local startup đang giữ cục bộ chờ hoàn thiện giao diện mới để đẩy đồng bộ.

## 4. Kế hoạch tiếp theo (Tuần 10)

- Đồng bộ toàn bộ mã nguồn thử nghiệm Red–Blue cục bộ lên GitHub và nâng cấp giao diện GlobalBan sang kiến trúc **Enterprise SOC Desktop Console (FastAPI + pywebview / Edge WebView2)** có chế độ nền sáng/tối.
- Triển khai **Context-Aware Hybrid Scoring** để xử lý triệt để báo động giả trên tập EVTX thực tế bàn giao từ Red Team, bổ sung tab **Purple Benchmark** và đo chỉ số Real F1.
- Gia cố bộ phân tích XML chống XXE, mở rộng phát hiện SMB/Port Scan và PowerShell `4100/4103`, bổ sung bộ giám sát tệp tĩnh giai đoạn Delivery (`FileDeliveryWatcher`) và nút gỡ chặn IP / bộ đếm TTL.
- Hoàn thiện bộ tài liệu hiệu chỉnh báo cáo theo góp ý giảng viên, bộ câu hỏi phản biện hội đồng và tổng kiểm thử toàn bộ hệ thống trước khi bảo vệ.
