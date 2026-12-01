# TC06 — Detection khác nhau tạo nhóm độc lập

Ba detection nằm trong cùng cửa sổ 60 giây:

- event 1 và 2 khác SID;
- event 1 và 3 cùng SID nhưng khác source IP.

Mong đợi cả ba trả `created`, tạo ba `alert_id` khác nhau và repository có ba
nhóm `count=1`. Runner sử dụng SQLite thật trong temporary directory.

```bash
./venv/bin/python -m tests.bt4.reproduce_tc06
./venv/bin/python -m pytest tests/bt4/test_tc06_distinct_groups.py -v
./venv/bin/python -m pytest -q
```
