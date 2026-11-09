# TC02 — Rule sai cú pháp

## Mục đích

PDF yêu cầu: "Đánh dấu invalid, có lý do; engine tiếp tục chạy." Rule sai được
đặt **xen giữa** hai rule đúng trong cùng một file. Luồng thật:
input.rules → load_rules() → parse_rule() cho từng rule → actual.json.

## Input và kết quả mong đợi (expected.json, viết tay trước khi chạy)

| Dòng | Lỗi | Mong đợi (status, code, field) | Căn cứ |
|---|---|---|---|
| 2 | Không lỗi | valid, Rule sid 1002001, content `47 45 54` ("GET") | — |
| 3 | msg mở nháy nhưng không đóng | invalid, unterminated_quote, msg; sid null vì không tách được | Cú pháp chuỗi |
| 4 | `;` chưa escape trong msg | invalid, unescaped_character, msg | Snort msg: phải escape `;` |
| 5 | `sid:abc` | invalid, value_syntax, sid; sid null | sid là số |
| 6 | `content:"GHI",offset 6,within 3` | invalid, modifier_conflict | Ví dụ sai trong tài liệu Snort |
| 7 | `content:"ABCDEF",depth 3` | invalid, modifier_too_small, depth | depth ≥ độ dài pattern |
| 8 | Hex `\|0A 1\|` lẻ chữ số | invalid, content_hex | Hex theo cặp byte |
| 9 | `flow:to_server,to_client` | invalid, flow_conflict | Mỗi nhóm flow một giá trị |
| 10 | `dsize:70000` | invalid, dsize_range | dsize 0–65535 |
| 11 | Thiếu rev | invalid, missing_option, rev | **Chính sách dự án** (Snort mặc định rev=1) |
| 12 | Không lỗi, sau các rule sai | valid, Rule sid 1002002, content `2e 2e 2f`, flow to_server+established | — |

Mỗi rule invalid có `rule=null`: không rule sai nào được đưa vào repository.
Rule đọc được sid vẫn giữ sid để báo cáo. So sánh status, sid, status/code/field
của lý do và tóm tắt Rule; message đầy đủ nằm trong actual.json.

Kết quả thực tế: 11/11 khớp (2 valid, 9 invalid), không exception, rule cuối vẫn parse.

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc02
./venv/bin/python -m pytest tests/bt3/test_tc02_invalid_rules.py -v
./venv/bin/python -m pytest -q
```

result.txt: script TC02 PASS, test 1 passed, toàn bộ suite 1145 passed; cả ba exit code 0.
