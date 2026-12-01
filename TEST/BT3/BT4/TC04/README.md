# TC04 — Lọc theo minimum severity

Cấu hình đặt minimum là HIGH. Event LOW phải trả `filtered`, code
`severity_below_minimum` và không được lưu. Event HIGH kế tiếp phải tạo Alert.

Expected kiểm tra repository chỉ chứa SID của event HIGH, count bằng 1 và
summary ghi đúng một event filtered.

```bash
./venv/bin/python -m tests.bt4.reproduce_tc04
./venv/bin/python -m pytest tests/bt4/test_tc04_severity_filter.py -v
./venv/bin/python -m pytest -q
```
