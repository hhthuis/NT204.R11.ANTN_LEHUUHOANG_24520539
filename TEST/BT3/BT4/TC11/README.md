# TC11 — Tổng và phân bố severity

## Mục đích

Xác minh Report Module tính đúng:

- số nhóm Alert (`total_alerts`);
- tổng số detection sau aggregation (`total_count`);
- `alert_count` và `event_count` của từng severity.

Fixture có năm nhóm trong period với tổng count 15. Một Alert trước `from_time`
và một Alert đúng `to_time` có count lớn để chứng minh chúng không bị lấy nhầm.
Hai nhóm HIGH lần lượt có count 3 và 4, vì vậy kết quả HIGH phải là hai nhóm và
bảy detection.

`expected.json` là kết quả độc lập được so sánh chính xác với `actual.json`.

## Tái hiện

```bash
./venv/bin/python -m tests.bt4.reproduce_tc11
./venv/bin/python -m pytest tests/bt4/test_tc11_severity_statistics.py -v
./venv/bin/python -m pytest -q
```
