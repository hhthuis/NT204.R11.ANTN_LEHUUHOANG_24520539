# TC03 — Rule dùng keyword ngoài phạm vi

## Mục đích

PDF yêu cầu: "Đánh dấu unsupported; không crash." Thêm yêu cầu của dự án: rule
unsupported **không bao giờ** được dựng thành Rule một phần (bỏ keyword lạ rồi
đánh giá phần còn lại có thể gây match sai). Luồng thật:
input.rules → load_rules() → parse_rule() → actual.json.

## Input và kết quả mong đợi (expected.json, viết tay trước khi chạy)

| Dòng | Keyword ngoài phạm vi | Mong đợi (status, code, keyword) |
|---|---|---|
| 2 | `pcre` (PDF ghi là không bắt buộc) | unsupported, keyword_unsupported, pcre |
| 3 | `byte_test` (PDF: không bắt buộc) | unsupported, keyword_unsupported, byte_test |
| 4 | `flowbits` | unsupported, keyword_unsupported, flowbits |
| 5 | `content:!"Mozilla"` (content phủ định) | unsupported, negated_content, content |
| 6 | `http_uri` (sticky buffer) | unsupported, keyword_unsupported, http_uri |
| 7 | `flow:stateless` | unsupported, flow_unsupported, flow |
| 8 | `content:"A",offset -1` (Snort cho phép offset âm) | unsupported, negative_offset, offset |
| 9 | Không có, rule hợp lệ sau 7 rule trên | valid, content "admin" với nocase |

Cả 7 rule unsupported đều có `rule=null` dù phần còn lại (msg, content...) đúng.
sid vẫn được giữ để báo cáo. So sánh status, sid, status/code/keyword của lý do
và tóm tắt Rule; message có trong actual.json.

Kết quả thực tế: 8/8 khớp (7 unsupported, 1 valid), không exception.

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc03
./venv/bin/python -m pytest tests/bt3/test_tc03_unsupported_rules.py -v
./venv/bin/python -m pytest -q
```

result.txt: script TC03 PASS, test 1 passed, toàn bộ suite 1146 passed; cả ba exit code 0.
