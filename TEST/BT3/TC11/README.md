# TC11 — Hai content với distance/within

## Mục đích

PDF yêu cầu: "Relative matching đúng." Content có distance/within được tìm tương
đối với vị trí kết thúc match của content đứng trước:
vùng = [prev_end + distance, prev_end + distance + within).

Luồng: input.rules → load_rules() → parse_rule() → match_rule() cho mọi cặp
rule × payload (6 × 11 = 66, không qua indexer).

## Rule

| SID | Content | Ghi chú |
|---|---|---|
| 1011001 | `"ABC"; "EFG",within 10` | ví dụ tài liệu Snort |
| 1011002 | `"ABC"; "EFG",distance 1,within 3` | ví dụ tài liệu Snort |
| 1011003 | `"DEF"; "GHI",within 3` | ví dụ tài liệu Snort |
| 1011004 | `"user"; "pass",within 12` | quay lui ở content mốc |
| 1011005 | `"X"; "Y",within 8; "Z",within 2` | quay lui ở content giữa chuỗi 3 content |
| 1011006 | `"GET",depth 3; "admin",distance 1,within 6` | relative sau content tuyệt đối, HTTP thật |

## Kết quả mong đợi (bảng tính tay trong expected.json)

| Payload | Rule khớp và vị trí | Giải thích |
|---|---|---|
| P1 `ABCxEFG` | 001 [0,3)[4,7); 002 [0,3)[4,7) | EFG bắt đầu 1 byte sau ABC, nằm trong [4,7) |
| P2 `ABCEFG` | 001 [0,3)[3,6) | 002 không: distance 1 bỏ qua byte 3, EFG đến quá sớm |
| P3 `ABCxxEFG` | 001 [0,3)[5,8) | 002 không: EFG kết thúc ở 8, vượt vùng [4,7) **1 byte** |
| P4 `ABC1234567EFG` | 001 [0,3)[10,13) | EFG kết thúc **đúng** 10 byte sau ABC |
| P5 `ABC12345678EFG` | không rule nào | vượt within 10 một byte |
| P6 `DEFGHI` | 003 [0,3)[3,6) | |
| P7 `DEF-GHI` | không rule nào | GHI kết thúc ở 7 > 3+3 |
| P8 `user=bob; ... user=eve&pass=1` | 004 **[26,30)**[35,39) | "user" đầu tiên (byte 0) không có pass trong 12 byte; quay lui dùng "user" thứ hai |
| P9 `X_Y___YZzzzzzZ` | 005 [0,1)**[6,7)**[7,8) | Y đầu (byte 2) không có Z trong 2 byte; Y thứ hai nối được Z |
| P10 PCAP TC08 gói 4 `GET /admin ...` | 006 [0,3)[5,10) | admin trong [4,10) sau GET |
| P11 `GET //admin` | không rule nào | admin kết thúc ở 11 > 10 |

Mọi ô còn lại là NO_MATCH.

Điểm chính:
- Ví dụ `distance 1,within 3` của tài liệu khớp P1. Điều này chỉ đúng khi within
  tính từ điểm distance (xem docs/BT3_SCOPE.md mục 17).
- Lần xuất hiện đầu không nối được chuỗi nhưng lần sau nối được: engine quay lui
  và bằng chứng ghi **vị trí của lần sau** (P8, P9).
- Biên: P4 đúng biên khớp, P5 và P3 vượt 1 byte thì không.

So sánh status và vị trí khớp; test kiểm tra thêm mọi cặp content liền nhau trong
kết quả nằm đúng vùng distance/within. Kết quả thực tế: 66/66 khớp (9 MATCH).

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc11
./venv/bin/python -m pytest tests/bt3/test_tc11_distance_within.py -v
./venv/bin/python -m pytest -q
```

result.txt: script TC11 PASS, test 1 passed, toàn bộ suite 1277 passed; cả ba exit code 0.
