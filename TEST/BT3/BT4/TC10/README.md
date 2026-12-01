# TC10 — Query theo thời gian và bộ lọc kết hợp

## Mục đích

Xác minh repository truy vấn theo khoảng `first_seen` nửa mở
`[from_time, to_time)` và ít nhất một điều kiện khác. Case này dùng đồng thời:

- severity `HIGH`;
- SID `100010`;
- source IP `192.0.2.10`;
- destination IP `198.51.100.20`.

`input.json` có một Alert khớp và sáu Alert đối chứng, lần lượt sai thời gian,
severity, SID, source IP, destination IP hoặc nằm đúng biên `to_time`. Chỉ
`tc10-match` được phép xuất hiện trong `actual.json`.

## Tái hiện

```bash
./venv/bin/python -m tests.bt4.reproduce_tc10
./venv/bin/python -m pytest tests/bt4/test_tc10_repository_query.py -v
./venv/bin/python -m pytest -q
```
