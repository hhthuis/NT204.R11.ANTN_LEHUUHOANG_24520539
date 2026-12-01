# TC01 — DetectionEvent hợp lệ tạo Alert đúng và ID duy nhất

Hai DetectionEvent hợp lệ (TCP/HTTP và UDP/DNS) đi qua toàn bộ Alert Manager.
Expected kiểm tra metadata đã normalize, severity từ cấu hình, count, các tập
port/flow/packet, dữ liệu thực trong SQLite và summary.

Hai ID được tạo là UUID hợp lệ và khác nhau. Runner dùng chuỗi UUID cố định để
`actual.json` có thể tái hiện; unit test của Task 08 cũng kiểm tra UUID mặc định
do module tự sinh.

```bash
./venv/bin/python -m tests.bt4.reproduce_tc01
./venv/bin/python -m pytest tests/bt4/test_tc01_valid_alert.py -v
./venv/bin/python -m pytest -q
```
