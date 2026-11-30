# TC02 — Priority sang severity theo cấu hình

## Mục đích

Xác minh severity được quyết định từ file cấu hình, không hardcode theo priority.
Mapping trong `input.toml` cố ý khác mặc định của dự án:

| Priority | Kết quả mong đợi | Nguồn |
|---:|---|---|
| 1 | HIGH | mapping |
| 2 | LOW | mapping |
| 5 | CRITICAL | mapping |
| null | MEDIUM | default_missing_priority |
| 99 | MEDIUM | default_unmapped_priority |

`minimum_severity` không tham gia TC02 vì lọc thuộc TC04 của đề/Task 05 triển
khai. Runner đọc `input.toml` và `input.json`, sinh `actual.json`, sau đó so sánh
với `expected.json` được viết trước.

## Tái hiện

```bash
./venv/bin/python -m tests.bt4.reproduce_tc02
./venv/bin/python -m pytest tests/bt4/test_tc02_severity_mapping.py -v
./venv/bin/python -m pytest -q
```

Kết quả chi tiết nằm trong `result.txt`.
