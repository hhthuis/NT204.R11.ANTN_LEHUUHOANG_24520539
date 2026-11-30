# Bài 4 — Task 02: Cấu hình Alert và Report

Task này thêm cấu hình TOML đã kiểm tra cho:

- priority → severity, severity mặc định và severity tối thiểu;
- danh sách SID bị suppression;
- bật/tắt aggregation và độ dài cửa sổ;
- SQLite storage type/path;
- số lượng phần tử Top-N trong report.

Đường dẫn tương đối được giải quyết theo vị trí file TOML. Cấu hình sai hoặc có
setting lạ trả `ConfigError`, không âm thầm dùng mặc định.

Lệnh kiểm tra:

```bash
./venv/bin/python -m pytest tests/bt4/test_config.py -v
./venv/bin/python -m pytest -q
```

Đây là kiểm thử cấu hình, chưa hoàn thành TC01–TC14 vì policy chưa được áp dụng
vào Alert Manager.
