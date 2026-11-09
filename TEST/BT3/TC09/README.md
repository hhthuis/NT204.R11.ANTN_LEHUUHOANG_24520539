# TC09 — content có/không có nocase

## Mục đích

PDF yêu cầu: "Phân biệt/không phân biệt hoa thường đúng." Mặc định content phân
biệt hoa thường; có nocase thì không phân biệt (chỉ với chữ ASCII).

Luồng: input.rules → load_rules() → parse_rule() → match_rule() cho mọi cặp
rule × event (4 × 7 = 28, không qua indexer). Content tìm trên full payload bytes.

## Rule

| SID | Content |
|---|---|
| 1009001 | `content:"admin"` (phân biệt hoa thường) |
| 1009002 | `content:"admin"; nocase;` (dạng tách riêng) |
| 1009003 | `content:"ADMIN"` (phân biệt hoa thường) |
| 1009004 | `content:"GET"; content:"admin",nocase;` (hai content, nocase dạng inline chỉ áp dụng content thứ hai) |

## Kết quả mong đợi (bảng tính tay trong expected.json)

| Payload | 1009001 | 1009002 | 1009003 | 1009004 |
|---|---|---|---|---|
| `GET /admin HTTP/1.1` | **[5,10)** | **[5,10)** | không | **[0,3) [5,10)** |
| `GET /ADMIN HTTP/1.1` | không | **[5,10)** | **[5,10)** | **[0,3) [5,10)** |
| `get /AdMiN HTTP/1.1` | không | **[5,10)** | không | không: content #1 ("GET" phân biệt hoa thường) |
| `GET /index.html HTTP/1.1` | không | không | không | không: content #2 |
| rỗng | không | không | không | không: content #1 |
| PCAP TC08 gói 4: `GET /admin ...` | **[5,10)** | **[5,10)** | không | **[0,3) [5,10)** |
| PCAP TC08 gói 10: `GET /login ...` | không | không | không | không: content #2 |

[a,b) là vị trí byte khớp (b không tính). "không" = NO_MATCH, content_not_found.

Điểm chính:
- Cùng chữ "admin", không có nocase chỉ khớp đúng dạng viết; có nocase khớp mọi
  dạng hoa/thường.
- Ở rule 1009004, nocase chỉ thuộc content "admin": "get" viết thường vẫn làm
  "GET" không khớp. Modifier gắn đúng vào content đứng trước nó.
- Payload rỗng là NO_MATCH, không phải SKIPPED. Hai gói từ PCAP thật cho cùng kết quả
  với payload tổng hợp tương ứng.

So sánh status, content không tìm thấy và vị trí khớp; test kiểm tra thêm byte tại vị
trí khớp bằng pattern (sau khi hạ chữ). Kết quả thực tế: 28/28 khớp (10 MATCH).

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc09
./venv/bin/python -m pytest tests/bt3/test_tc09_nocase.py -v
./venv/bin/python -m pytest -q
```

result.txt: script TC09 PASS, test 1 passed, toàn bộ suite 1231 passed; cả ba exit code 0.
