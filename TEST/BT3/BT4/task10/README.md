# Bài 4 — Task 10: Alert Output

Task này xuất `AlertProcessingResult` thành hai dạng ngắn gọn:

- JSONL file cho chương trình hoặc lưu change log;
- một dòng console cho người vận hành.

Ví dụ một nhóm được tạo rồi cập nhật:

```text
[CREATED] HIGH SID=100010 192.0.2.10 -> 198.51.100.20 TCP/HTTP count=1 ...
[UPDATED] HIGH SID=100010 192.0.2.10 -> 198.51.100.20 TCP/HTTP count=2 ...
```

Hai dòng có thể mang cùng `alert_id`. Đây là lịch sử thay đổi, còn SQLite giữ
trạng thái cuối cùng để Report Module đọc. Kết quả `filtered` và `rejected`
không sinh dòng Alert.

Kiểm thử bao phủ record JSON, UTC timestamp, console format, file JSONL,
append, phân biệt created/updated, không output event bị loại, hợp đồng sai và
lỗi output.

## Chạy lại

```bash
./venv/bin/python -m pytest tests/bt4/test_alert_output.py -v
./venv/bin/python -m pytest -q
```
