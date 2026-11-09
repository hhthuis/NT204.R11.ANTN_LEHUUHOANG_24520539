# Bài 3 — Giai đoạn 2, Task 05: Parse options và validate

Mã: [ids/engine/parser.py](../../../ids/engine/parser.py) (split_options, giải mã
từng option, parse_rule), [ids/engine/validator.py](../../../ids/engine/validator.py)
(build_rule), RuleParseResult trong [ids/engine/models.py](../../../ids/engine/models.py),
max_content_bytes trong config/engine.toml. Chi tiết: docs/BT3_SCOPE.md mục 11.

135 kiểm thử trong tests/bt3/test_parser_options.py (cùng 24 test config chạy lại
vì thêm max_content_bytes):

| Nhóm | Nội dung kiểm tra |
|---|---|
| Tách option | `;` trong nháy, `\"`, `sid: 1;`; nháy không đóng, thiếu `;` cuối, `;;`, `MSG`, thiếu `:` → một lý do |
| Rule đầy đủ | Header + msg/sid/rev + content + flow + classtype + priority thành Rule; sid 100001 vẫn valid; file/dòng nguồn |
| content | ASCII, hex có/không khoảng trắng, trộn, escape, UTF-8, `\|7C\|`; rỗng, hex lẻ/không đóng/rỗng, `;` chưa escape, escape lạ |
| Modifier | Inline và tách riêng cho cùng kết quả; gắn vào content trước; content đầu có distance/within; distance âm; depth/within bằng độ dài pattern |
| Modifier lỗi | offset+within, depth/within nhỏ hơn pattern, ngoài range, lặp, đứng trước content, `depth:5` trong inline |
| Unsupported | content:!, offset âm, fast_pattern/width, content dài hơn giới hạn, pcre/byte_test/flowbits/http_uri/metadata/reference |
| flow | to_server/to_client/from_*, established/not_established; cùng nhóm → invalid; stateless/only_stream/no_frag → unsupported |
| flags | S, AS, +SA, *SA, !F, SF,CE, 0; chữ lạ/lặp/thường, +0, mask trùng; flags trên rule udp |
| dsize | `<>`, `<=>`, các toán tử, khoảng trắng ngoài; > 65535, min ≥ max, sai dạng |
| msg/sid/rev/priority/classtype | Thiếu, sai kiểu, 0/âm, lặp, priority 1..2147483647; priority không suy từ classtype |
| Ít nhiễu | Giá trị sai không bị báo thêm "missing"; lỗi format chỉ một lý do; header sai + keyword unsupported giữ cả hai theo thứ tự |

```bash
./venv/bin/python -m pytest tests/bt3/test_parser_options.py tests/bt3/test_engine_config.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 159 passed; toàn bộ suite 1144 passed; cả hai exit code 0.
Đây là kiểm thử module, chưa phải bằng chứng TC02/TC03.
