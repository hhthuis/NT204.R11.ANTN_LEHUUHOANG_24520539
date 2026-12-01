# TC05 — SID suppression

Cấu hình suppression chứa SID 105001. Event mang SID này phải trả `filtered`,
code `sid_suppressed` và không được lưu như Alert. Event SID 105002 ngay sau đó
vẫn phải được lưu bình thường.

Expected kiểm tra repository chỉ có SID 105002 và summary ghi đúng một event bị
suppression.

```bash
./venv/bin/python -m tests.bt4.reproduce_tc05
./venv/bin/python -m pytest tests/bt4/test_tc05_sid_suppression.py -v
./venv/bin/python -m pytest -q
```
