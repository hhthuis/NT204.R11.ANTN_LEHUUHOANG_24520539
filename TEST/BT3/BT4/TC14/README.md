# TC14 — Human-readable và JSON Report

## Mục đích

Xác minh một `SecurityReport` hoàn chỉnh được xuất thành:

- `actual-report.json` cho máy đọc;
- `actual-report.txt` cho người vận hành.

Runner đi qua SQLite repository, ReportGenerator và writer thật. Hai output
được so sánh chính xác với expected tương ứng. Ngoài exact match, runner còn
đối chiếu totals và các dòng severity, Top-N, protocol trong text với JSON để
chứng minh số liệu nhất quán.

Fixture chứa ba nhóm được chọn và một nhóm đúng `to_time` có count 100 để phát
hiện lỗi lấy sai biên.

## Tái hiện

```bash
./venv/bin/python -m tests.bt4.reproduce_tc14
./venv/bin/python -m pytest tests/bt4/test_tc14_report_output.py -v
./venv/bin/python -m pytest -q
```
