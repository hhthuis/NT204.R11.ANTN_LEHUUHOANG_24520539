# TC09 — Persist và reload Alert

## Mục đích

Xác minh Alert được lưu vào SQLite, đóng repository, mở một repository mới và
đọc lại mà không mất trường thiết yếu.

`input.json` chứa toàn bộ field của Alert, bao gồm nhiều port, flow ID và packet
ID. Timestamp đầu vào dùng UTC+7; `expected.json` viết trước mong đợi timestamp
được lưu/đọc lại ở UTC. So sánh thực hiện trên toàn bộ JSON, không chỉ một vài
field mẫu.

Runner tạo database trong temporary directory:

```text
input.json → SQLite repository → close → reopen → actual.json
```

Không commit database nhị phân; file tự động bị xóa sau lần chạy. Input,
expected, actual và log được giữ trong repository.

## Tái hiện

```bash
./venv/bin/python -m tests.bt4.reproduce_tc09
./venv/bin/python -m pytest tests/bt4/test_tc09_persistence.py -v
./venv/bin/python -m pytest -q
```
