# Bài 4 — Task 04: Priority sang severity

Task này thêm `map_priority_to_severity()` và `SeverityDecision`.

- Priority có trong mapping dùng severity được cấu hình.
- Priority `None` dùng default và ghi nguồn `default_missing_priority`.
- Priority dương chưa map dùng default và ghi nguồn `default_unmapped_priority`.
- Priority sai kiểu/miền không bị âm thầm coi là thiếu.

`minimum_severity` chưa được dùng; lọc theo ngưỡng thuộc Task 05.

Lệnh kiểm tra:

```bash
./venv/bin/python -m pytest tests/bt4/test_severity.py -v
./venv/bin/python -m pytest -q
```
