# TC07 — Detection lặp trong cửa sổ

Ba detection có cùng aggregation key và đều thuộc cửa sổ
`[10:00:00, 10:01:00)`. Event thứ ba có timestamp 10:00:10 nhưng được đưa vào
sau event 10:00:20 để kiểm tra out-of-order.

Mong đợi `created → aggregated → aggregated`, cùng một `alert_id`, count tăng
`1 → 2 → 3`; repository cuối cùng chỉ có một nhóm với first/last time đúng và
các port/flow/packet được hợp nhất.

```bash
./venv/bin/python -m tests.bt4.reproduce_tc07
./venv/bin/python -m pytest tests/bt4/test_tc07_repeat_in_window.py -v
./venv/bin/python -m pytest -q
```
