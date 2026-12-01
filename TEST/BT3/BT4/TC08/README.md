# TC08 — Detection ngoài cửa sổ tạo nhóm mới

Hai detection có cùng aggregation key. Event đầu ở thời điểm cuối cùng của cửa
sổ `[10:00:00, 10:01:00)`; event thứ hai đúng `10:01:00`, tức thuộc cửa sổ kế
tiếp theo quy tắc `end` exclusive.

Mong đợi cả hai trả `created`, có hai alert ID và repository chứa hai nhóm
`count=1`.

```bash
./venv/bin/python -m tests.bt4.reproduce_tc08
./venv/bin/python -m pytest tests/bt4/test_tc08_outside_window.py -v
./venv/bin/python -m pytest -q
```
