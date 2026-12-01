# Bài 4 — Task 09: Truy vấn Alert

Task này thêm truy vấn SQLite theo khoảng thời gian bắt buộc và các bộ lọc tùy
chọn: severity, SID, source IP, destination IP.

```text
AlertQuery
  ├── [from_time, to_time) theo first_seen
  ├── severities IN (...)
  ├── sids IN (...)
  ├── src_ip = ...
  └── dst_ip = ...
             ↓ AND
SQLiteAlertRepository.query()
             ↓
tuple[Alert, ...] theo first_seen, alert_id
```

Query dùng placeholder SQLite. Timestamp được chuẩn hóa UTC, IP được chuẩn hóa
IPv4/IPv6 và dữ liệu query không hợp lệ bị từ chối trước khi chạy SQL.

## Chạy lại

```bash
./venv/bin/python -m pytest tests/bt4/test_repository_query.py -v
./venv/bin/python -m pytest -q
```
