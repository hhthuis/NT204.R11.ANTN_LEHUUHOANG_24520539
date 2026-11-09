# Bài 3 — Giai đoạn 2, Task 04: Parse header

Mã: [ids/engine/parser.py](../../../ids/engine/parser.py) (split_rule, parse_header)
và RuleReason trong [ids/engine/models.py](../../../ids/engine/models.py).
Chưa parse options (msg/sid/rev/content...), đó là Task 05.

71 kiểm thử trong tests/bt3/test_parser_header.py:

| Nhóm | Nội dung kiểm tra |
|---|---|
| Tách rule | `header (options)`; `(` `)` trong chuỗi options giữ nguyên; thiếu `(`, thiếu `)` cuối hoặc có chữ sau `)` → rule_format |
| Header hợp lệ | any; IPv4 đơn; CIDR /0, /8, /24, /32; port đơn, `a:b`, `:b`, `a:`, `0:65535`; `->`, `<>`; tcp/udp/ip/any; nhiều khoảng trắng/tab |
| CIDR | Host bit bị xóa: 10.0.0.5/24 → 10.0.0.0/24; `<>` chỉ ghi nhận, không đảo |
| Port sai | 65536, start > end, `:`, `1:2:3`, `+80`, `-1`, `8_0`, `²`, `80,443`, `0x50` → port_invalid |
| IP sai | Octet 256, thiếu octet, số 0 đứng đầu, /33, prefix rỗng/có dấu, tên miền, `ANY` → address_invalid |
| Unsupported | `$VAR`, `!`, `[...]`, IPv6, action drop/pass, icmp, service http, `alert http (...)`, port cụ thể với ip/any |
| Invalid | `<-`, `=>`, protocol gõ sai, `ALERT`/`TCP` chữ hoa, sai số field |
| Nhiều lỗi | Giữ tất cả lý do; có lý do invalid thì status invalid, chỉ unsupported thì unsupported |

```bash
./venv/bin/python -m pytest tests/bt3/test_parser_header.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 71 passed; toàn bộ suite 1008 passed; cả hai exit code 0.
Đây là kiểm thử module, chưa phải bằng chứng TC04.
