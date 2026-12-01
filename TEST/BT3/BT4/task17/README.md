# Bài 4 — Task 17: Tổng kiểm thử và hồ sơ nộp

Task 17 không thêm thuật toán Alert/Report mới. Mục tiêu là xác nhận toàn bộ
pipeline đã hoàn thành đúng PDF, bằng chứng có thể tái lập và thay đổi Bài 4
không làm hỏng Bài 1–3.

## Công việc

- Đối chiếu từng yêu cầu Alert, Report, tích hợp và cấu hình với source/test.
- Kiểm kê TC01–TC14: mỗi case phải có runner, pytest, README, result, input,
  expected và actual.
- Kiểm kê tài liệu của Task 01–17.
- Nạp lại `config/alerts.toml` bằng public loader.
- Chạy riêng audit, toàn bộ Bài 4 và toàn bộ project.
- Cập nhật README với kiến trúc, CLI Alert/Report, semantics của repository,
  vị trí bằng chứng và khai báo sử dụng AI.

## Lệnh kiểm thử

```bash
./venv/bin/python -m pytest tests/bt4/test_task17_submission_audit.py -v
./venv/bin/python -m pytest tests/bt4 -q
./venv/bin/python -m pytest -q
```

Kết quả chính xác của lần chạy cuối nằm trong `result.txt`. Bảng đối chiếu đầy
đủ nằm trong `BT4_REQUIREMENTS_AUDIT.md`.
