# Bài 4 — Task 01: Model và phạm vi

Task này định nghĩa hợp đồng dữ liệu cho Alert và Report, đồng thời chốt khóa
aggregation, cửa sổ UTC và cách hiểu các số thống kê tại
[`docs/BT4_SCOPE.md`](../../../../docs/BT4_SCOPE.md).

Các file triển khai:

- `ids/alerts/models.py`: Alert, khóa nhóm, cửa sổ, kết quả xử lý và query.
- `ids/reports/models.py`: phần tử thống kê, time bucket và SecurityReport.
- `tests/bt4/test_models.py`: kiểm thử hợp đồng và JSON serialization.

Task 01 chưa có thuật toán xử lý Alert/Report nên chưa được tính là hoàn thành
bất kỳ test bắt buộc TC01–TC14 nào.

Lệnh kiểm tra:

```bash
./venv/bin/python -m pytest tests/bt4/test_models.py -v
./venv/bin/python -m pytest -q
```
