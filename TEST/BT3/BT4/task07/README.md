# Bài 4 — Task 07: Alert aggregation

Task này thêm aggregation theo cửa sổ UTC cố định `[start, end)`:

- cùng key và cùng window → cập nhật một Alert;
- khác key hoặc khác window → tạo Alert mới;
- event out-of-order vẫn cập nhật min/max thời gian đúng;
- aggregation tắt → mỗi detection tạo một Alert;
- find + create/update nằm trong một SQLite transaction;
- port, flow ID và packet ID được hợp nhất thành tập sắp xếp ổn định.

Lệnh kiểm tra:

```bash
./venv/bin/python -m pytest tests/bt4/test_aggregation.py -v
./venv/bin/python -m pytest -q
```
