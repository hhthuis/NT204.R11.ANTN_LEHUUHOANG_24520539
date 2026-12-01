# TC03 — DetectionEvent thiếu/sai trường

Event đầu có `sid=null` và message rỗng. Manager phải trả `rejected`, giữ cả
hai lý do và không lưu Alert. Event hợp lệ đặt ngay sau đó phải vẫn tạo Alert,
chứng minh lỗi đầu vào không làm dừng luồng xử lý.

Expected còn kiểm tra repository chỉ có event hợp lệ và summary ghi đúng một
`invalid_sid`.

```bash
./venv/bin/python -m tests.bt4.reproduce_tc03
./venv/bin/python -m pytest tests/bt4/test_tc03_invalid_detection.py -v
./venv/bin/python -m pytest -q
```
