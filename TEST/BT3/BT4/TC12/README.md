# TC12 — Top-N SID và source/destination IP

## Mục đích

Xác minh Report Module nhóm đúng SID, classtype, source IP và destination IP,
sau đó lấy Top-2 theo policy:

```text
alert_count giảm dần → khóa tăng dần
```

SID 100 và 200 cùng có hai nhóm nhưng event count khác nhau; SID 100 phải đứng
trước theo tie-break số. Source `10.0.0.2` và `10.0.0.3` cũng cùng hai nhóm nên
được xử lý tương tự. Alert đúng `to_time` có count 100 dùng để chứng minh dữ
liệu ngoài khoảng không ảnh hưởng ranking.

`expected.json` được so sánh chính xác với `actual.json`, bao gồm cả bảng đầy
đủ và Top-N.

## Tái hiện

```bash
./venv/bin/python -m tests.bt4.reproduce_tc12
./venv/bin/python -m pytest tests/bt4/test_tc12_top_rankings.py -v
./venv/bin/python -m pytest -q
```
