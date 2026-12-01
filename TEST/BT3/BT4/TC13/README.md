# TC13 — Protocol và thống kê theo thời gian

## Mục đích

Xác minh Report Module tính đúng phân bố transport/application protocol và
bucket UTC một giờ theo `first_seen`.

Period bắt đầu lúc 03:30 UTC để chứng minh bucket vẫn neo ở 03:00. Alert lúc
04:00 UTC phải vào bucket mới. Không có Alert ở giờ 05 nên bucket này không
được tạo. Alert đúng `to_time` có count 100 phải bị loại hoàn toàn.

Fixture cũng phân biệt số nhóm và tổng count cho TCP, UDP, HTTP, DNS và SMTP.
`expected.json` được so sánh chính xác với `actual.json`.

## Tái hiện

```bash
./venv/bin/python -m tests.bt4.reproduce_tc13
./venv/bin/python -m pytest tests/bt4/test_tc13_protocol_time_statistics.py -v
./venv/bin/python -m pytest -q
```
