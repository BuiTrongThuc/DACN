# Trạng thái báo cáo đối chứng

## Chưa có số liệu hợp lệ

Báo cáo cũ đã bị vô hiệu hóa: phiên bản trước có kết quả bị ép theo tên ca/nhãn, nên TP, FP, F1 và kết luận định tính không thể dùng làm kết quả thực nghiệm.

Pipeline mới đo **Sigma**, **UEBA** và **Sigma OR UEBA** trên cùng log và ground-truth, không sửa dự đoán theo tên ca. Lần chạy kiểm tra dữ liệu hiện có dừng ở ca `baseline-01`: không có bản ghi EVTX nào nằm trong khoảng thời gian ghi ở ground-truth. Vì vậy không phát hành số liệu thay thế.

| Chỉ số | Sigma | UEBA | Sigma + UEBA |
| :--- | ---: | ---: | ---: |
| Bắt đúng (TP) | Chờ EVTX khớp ground-truth | Chờ EVTX khớp ground-truth | Chờ EVTX khớp ground-truth |
| Báo nhầm (FP) | Chờ EVTX khớp ground-truth | Chờ EVTX khớp ground-truth | Chờ EVTX khớp ground-truth |
| F1 | Chờ EVTX khớp ground-truth | Chờ EVTX khớp ground-truth | Chờ EVTX khớp ground-truth |
| Thời gian phát hiện TB/ca | Chờ EVTX khớp ground-truth | Chờ EVTX khớp ground-truth | Chờ EVTX khớp ground-truth |

Xuất lại báo cáo sau khi đồng bộ timestamp và EVTX:

```powershell
python .\redteam-harness\bridge_evaluate.py
```

Pipeline sẽ ghi cấu hình OS/CPU/RAM/GPU và danh sách ca UEBA bắt được mà Sigma bỏ sót (và ngược lại).
