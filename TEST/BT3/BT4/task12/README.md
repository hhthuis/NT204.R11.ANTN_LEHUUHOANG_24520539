# Bài 4 — Task 12: Tổng quan và severity

Task này thêm thống kê:

- `total_alerts`: số nhóm Alert được repository chọn;
- `total_count`: tổng `count` sau aggregation;
- phân bố severity với cả số nhóm (`alert_count`) và số detection đã gom
  (`event_count`).

Severity có dữ liệu được xuất theo thứ tự cố định `CRITICAL`, `HIGH`, `MEDIUM`,
`LOW`. Severity không xuất hiện được bỏ qua. Report rỗng giữ totals bằng 0 và
distribution rỗng.

## Chạy lại

```bash
./venv/bin/python -m pytest tests/bt4/test_report_statistics.py -v
./venv/bin/python -m pytest tests/bt4/test_report_generator.py -v
./venv/bin/python -m pytest -q
```

TC11 được lưu và commit riêng sau commit triển khai Task 12.
