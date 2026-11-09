# TC12 — flags và dsize

## Mục đích

PDF yêu cầu: "Match/không match đúng theo event." Kết quả của flags và dsize
phải đổi theo cờ TCP và kích thước payload của **từng gói**.

Luồng: input.rules → load_rules() → parse_rule() → match_rule() cho mọi cặp
rule × gói (8 × 13 = 104, không qua indexer). Gói thật: 12 gói của
TEST/BT3/TC08/input.pcap và gói DNS query UDP của TEST/lab02/T10/input.pcap.
Kích thước payload được đọc độc lập bằng Scapy khi viết expected (0, 7, 39, 40, 30).

Mọi rule dùng header `ip any any <> any any` để header luôn qua, chỉ flags/dsize quyết định.

## Rule

| SID | Điều kiện | Nghĩa |
|---|---|---|
| 1012001 | `flags:S` | chỉ SYN |
| 1012002 | `flags:SA` | đúng SYN+ACK |
| 1012003 | `flags:+F` | có FIN, cờ khác tùy ý |
| 1012004 | `flags:!A` | không có ACK |
| 1012005 | `dsize:0` | payload rỗng |
| 1012006 | `dsize:>30` | payload > 30 byte |
| 1012007 | `flags:PA; dsize:30<>50` | đúng PSH+ACK **và** 30 < payload < 50 |
| 1012008 | `flags:A,P` | đúng ACK, bỏ qua PSH |

## Kết quả mong đợi (bảng tính tay trong expected.json; M = MATCH)

| Gói | Cờ | Payload | 001 | 002 | 003 | 004 | 005 | 006 | 007 | 008 |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | SYN | 0 | M | | | M | M | | | |
| 2 | SYN,ACK | 0 | | M | | | M | | | |
| 3, 7, 9, 11 | ACK | 0 | | | | | M | | | M |
| 4, 10 | PSH,ACK (HTTP request) | 39 | | | | | | M | M | M |
| 5 | PSH,ACK (HTTP response) | 40 | | | | | | M | M | M |
| 6, 8 | FIN,ACK | 0 | | | M | | M | | | |
| 12 | PSH,ACK (không phải HTTP) | 7 | | | | | | | | M |
| 13 | UDP DNS | **30** | | | | | | | | |

Ô trống = NO_MATCH tại stage packet, `failed` nêu flags, dsize hoặc cả hai.

Điểm chính:
- `flags:S` mặc định là **đúng tập cờ**: SYN/ACK không khớp. `+F` khớp FIN,ACK
  vì cờ khác tùy ý; `!A` chỉ khớp SYN (gói duy nhất không có ACK).
- `flags:A,P` khớp cả ACK lẫn PSH,ACK vì PSH bị bỏ qua, không khớp SYN,ACK hay FIN,ACK.
- Rule 007 cần **cả hai**: gói 12 đúng cờ nhưng 7 byte → NO_MATCH (failed: dsize);
  gói ACK rỗng → failed: flags, dsize.
- Gói DNS 30 byte nằm **đúng biên**: `>30` không khớp, `30<>50` không tính biên nên
  cũng không. Gói UDP không có cờ TCP → mọi rule flags NO_MATCH (không phải SKIPPED).

So sánh status và field sai; test kiểm tra thêm mọi NO_MATCH đều ở stage packet.
Kết quả thực tế: 104/104 khớp (27 MATCH).

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc12
./venv/bin/python -m pytest tests/bt3/test_tc12_flags_dsize.py -v
./venv/bin/python -m pytest -q
```

result.txt: script TC12 PASS, test 1 passed, toàn bộ suite 1327 passed; cả ba exit code 0.
