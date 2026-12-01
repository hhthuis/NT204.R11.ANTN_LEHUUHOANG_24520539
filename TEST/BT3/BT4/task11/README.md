# Bài 4 — Task 11: Report Generator và khoảng thời gian

Task này tạo điểm vào đầu tiên của Report Module:

```text
AlertQuery → SQLite repository → SecurityReport
```

Generator ghi đúng period, thời điểm sinh báo cáo, `top_n`, số nhóm Alert và
tổng count. Query dùng khoảng `first_seen` nửa mở `[from_time, to_time)` và giữ
các filter của repository. Một repository không có Alert trả báo cáo hợp lệ
với các số đếm bằng 0 và các bảng thống kê rỗng.

Đây là report envelope. Severity distribution, Top-N và protocol/time được bổ
sung tuần tự ở Task 12–14. Lỗi query/database không bị báo nhầm thành report
rỗng; repository vẫn do caller quản lý.

## Chạy lại

```bash
./venv/bin/python -m pytest tests/bt4/test_report_generator.py -v
./venv/bin/python -m pytest -q
```
