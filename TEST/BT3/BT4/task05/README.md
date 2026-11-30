# Bài 4 — Task 05: Filtering theo severity và SID

Task này thêm `filter_alert()` với hai policy:

1. SID nằm trong `suppressed_sids` → `filtered`, code `sid_suppressed`.
2. Severity thấp hơn `minimum_severity` → `filtered`, code
   `severity_below_minimum`.
3. Còn lại → `allowed`.

SID suppression được kiểm tra trước để một detection chỉ có một lý do quyết
định ổn định. Severity bằng đúng minimum vẫn được phép.

Lệnh kiểm tra:

```bash
./venv/bin/python -m pytest tests/bt4/test_filtering.py -v
./venv/bin/python -m pytest -q
```

Task 05 kiểm thử policy nhưng chưa có repository. Bằng chứng TC04/TC05 về việc
alert bị lọc thực sự không được lưu sẽ hoàn thiện khi có Alert Manager.
