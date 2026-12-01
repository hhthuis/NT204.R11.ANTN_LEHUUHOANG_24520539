# Bài 4 — Task 06: SQLite Alert Repository

Task này thêm repository bền vững với Create/Read/Update/Delete, reopen, thứ tự
liệt kê ổn định và transaction commit/rollback nguyên khối.

Alert được lưu đủ metadata, timestamp UTC và các collection port/flow/packet.
SQLite chạy WAL, `synchronous=FULL`; lỗi database được trả bằng
`AlertRepositoryError`.

Lệnh kiểm tra:

```bash
./venv/bin/python -m pytest tests/bt4/test_repository.py -v
./venv/bin/python -m pytest -q
```

Query có filter thuộc Task 09; tìm nhóm/cập nhật aggregation thuộc Task 07.
