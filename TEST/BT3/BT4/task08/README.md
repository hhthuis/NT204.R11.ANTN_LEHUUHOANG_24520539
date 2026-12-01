# Bài 4 — Task 08: Alert Manager

Task này nối pipeline Alert:

```text
DetectionEvent → validation → severity → filtering → aggregation → SQLite
```

Manager trả `created`, `aggregated`, `filtered` hoặc `rejected`; chỉ báo thành
công sau khi repository ghi xong. Lỗi storage/aggregation có code riêng và
được đếm trong summary. Event bị lọc hoặc invalid không được lưu.

```bash
./venv/bin/python -m pytest tests/bt4/test_manager.py -v
./venv/bin/python -m pytest -q
```
