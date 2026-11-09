# TC10 — offset/depth

## Mục đích

PDF yêu cầu: "Chỉ match trong vùng được chỉ định." Content có offset/depth chỉ
khớp khi **toàn bộ** pattern nằm trong vùng byte [offset, offset + depth) tính từ
đầu payload.

Luồng: input.rules → load_rules() → parse_rule() → match_rule() cho mọi cặp
rule × payload (5 × 9 = 45, không qua indexer).

## Rule

| SID | Content | Vùng tìm |
|---|---|---|
| 1010001 | `"admin",offset 5` | [5, cuối) |
| 1010002 | `"GET",depth 3` | [0, 3) |
| 1010003 | `"\|FE\|SMB",depth 4,offset 4` (ví dụ tài liệu Snort) | [4, 8) |
| 1010004 | `"admin"; offset:5; depth:5;` (dạng Snort 2) | [5, 10) |
| 1010005 | `"ADMIN",nocase,offset 5,depth 5` | [5, 10), không phân biệt hoa thường |

## Payload và kết quả mong đợi (bảng tính tay trong expected.json)

| Payload | 001 [5,∞) | 002 [0,3) | 003 [4,8) | 004 [5,10) | 005 [5,10) nocase |
|---|---|---|---|---|---|
| P1 `GET /admin HTTP/1.1` | [5,10) | [0,3) | – | **[5,10)** đúng biên | [5,10) |
| P2 ` GET /admin` (lệch 1) | [6,11) | – (GET ở byte 1) | – | – **vượt 1 byte** | – |
| P3 `GET //admin` | [6,11) | [0,3) | – | – vượt 1 byte | – |
| P4 `GET/admin` | – (admin bắt đầu ở 4) | [0,3) | – | – | – |
| P5 `admin /admin` | **[7,12)** lần thứ hai | – | – | – (lần thứ hai ra ngoài vùng) | – |
| P6 `00 00 00 00 FE SMB rest` | – | – | **[4,8)** | – | – |
| P7 `00 00 00 00 00 FE SMB` | – | – | – lệch 1 byte | – | – |
| P8 `GET /AdMiN` | – (hoa thường) | [0,3) | – | – | **[5,10)** |
| P9 PCAP TC08 gói 4 `GET /admin ...` | [5,10) | [0,3) | – | [5,10) | [5,10) |

[a,b) = MATCH tại byte a..b-1; – = NO_MATCH.

Điểm chính:
- Cùng chữ "admin": đúng ở byte 5–9 thì khớp rule 004; lệch 1 byte (P2, P3) hoặc
  bắt đầu trước offset (P4) thì không.
- P5: lần xuất hiện đầu nằm trước offset bị bỏ qua, lần sau trong vùng vẫn được tìm thấy.
- Ví dụ tài liệu Snort: FE SMB ở byte 4 khớp, ở byte 5 thì không (P6, P7).
- nocase dùng đúng vùng của content (P8).

So sánh status và vị trí khớp; test kiểm tra thêm mọi vị trí khớp nằm trong vùng
của rule. Kết quả thực tế: 45/45 khớp (16 MATCH).

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc10
./venv/bin/python -m pytest tests/bt3/test_tc10_offset_depth.py -v
./venv/bin/python -m pytest -q
```

result.txt: script TC10 PASS, test 1 passed, toàn bộ suite 1255 passed; cả ba exit code 0.
