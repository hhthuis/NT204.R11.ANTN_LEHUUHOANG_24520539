# Bài 4 — Task 14: Protocol và time bucket

Task này bổ sung:

- phân bố transport protocol;
- phân bố application protocol;
- bucket UTC cố định một giờ theo `Alert.first_seen`.

Mỗi protocol/bucket có `alert_count` và `event_count`. Protocol được chuẩn hóa
uppercase. Bucket là khoảng nửa mở `[start, end)`; Alert đúng đầu giờ thuộc
bucket mới. Chỉ bucket có Alert được xuất.

## Chạy lại

```bash
./venv/bin/python -m pytest tests/bt4/test_report_protocol_time_statistics.py -v
./venv/bin/python -m pytest -q
```

TC13 được lưu và commit riêng sau commit triển khai Task 14.
