# Bài 4 — Task 15: Text và JSON Report

Task này cung cấp:

- `render_json_report()` cho document machine-readable đầy đủ;
- `render_text_report()` cho báo cáo người vận hành đọc được;
- `write_report_files()` để lưu đồng thời JSON và text.

Hai renderer dùng cùng `SecurityReport`. Text luôn có period, overview và mọi
section thống kê; section rỗng ghi `(none)`. Writer tạo thư mục cha, ghi UTF-8,
chặn hai path trùng nhau/hardlink và báo lỗi I/O bằng `ReportOutputError`.

## Chạy lại

```bash
./venv/bin/python -m pytest tests/bt4/test_report_output.py -v
./venv/bin/python -m pytest -q
```

TC14 được lưu và commit riêng sau commit triển khai Task 15.
