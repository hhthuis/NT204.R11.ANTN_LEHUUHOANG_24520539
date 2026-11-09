# TC07 — Header không match

## Mục đích

PDF yêu cầu: "Rule bị loại trước content matching." Khi header (protocol, IP,
port, chiều) không khớp, matcher dừng ngay; stage content không được chạy.

TC07 được làm sau Task 09 (thay vì ngay sau Task 07) để có content matcher thật:
trước đó "content không chạy" là điều hiển nhiên, không chứng minh được gì.

Luồng: input.rules → load_rules() → parse_rule() → match_rule(rule, event, calls)
cho 6 rule × 2 event. Cố ý không qua indexer: kiểm tra chính bước header của matcher.
`calls` là bộ đếm thật của matcher, tăng mỗi khi một stage thực sự chạy.

## Thiết kế để bằng chứng có ý nghĩa

- **Mọi rule đều tìm "admin" và "admin" có trong payload.** Nếu content được chạy,
  nó sẽ khớp; vì vậy rule bị loại chỉ có thể là do header.
- Hai rule đối chứng có header khớp: 1007001 (content có → MATCH) và 1007006
  (content "zzz" không có → NO_MATCH **ở stage content**). Cả hai cho thấy content
  chạy được (content ran = 1) khi header qua.

| SID | Header | Lý do header sai với gói TCP |
|---|---|---|
| 1007001 | `tcp any any -> any 80` | (đối chứng, khớp) |
| 1007002 | `tcp any any -> any 443` | port đích |
| 1007003 | `tcp 10.9.9.0/24 any -> any 80` | mạng nguồn |
| 1007004 | `udp any any -> any 80` | protocol |
| 1007005 | `tcp 192.168.1.20 80 -> any any` | sai chiều (rule cho gói server → client) |
| 1007006 | `tcp any any -> any 80`, content "zzz" | (đối chứng, header khớp) |

## Kết quả mong đợi (expected.json, viết tay trước khi chạy)

Event 1 — gói 4 PCAP TC08, HTTP `GET /admin` TCP 10.0.0.5:52133 → 192.168.1.20:80:

| SID | Kết quả | header chạy | content chạy |
|---|---|---|---|
| 1007001 | MATCH, "admin" tại [5,10) | 1 | 1 |
| 1007002 | NO_MATCH tại header: dst_port | 1 | **0** |
| 1007003 | NO_MATCH tại header: src_ip | 1 | **0** |
| 1007004 | NO_MATCH tại header: protocol | 1 | **0** |
| 1007005 | NO_MATCH tại header: src_ip | 1 | **0** |
| 1007006 | NO_MATCH tại content: content #1 | 1 | 1 |

Event 2 — UDP 10.0.0.5:5353 → 192.168.1.20:80 với payload "admin": chỉ 1007004 (udp)
qua header và MATCH tại [0,5) (content chạy 1); 5 rule tcp NO_MATCH tại header:
protocol, content chạy 0.

Tổng: header chạy 12 lần, content chỉ 3 lần — đúng bằng số lần header qua.

So sánh status, stage, field sai, vị trí khớp và số lần chạy của từng stage.
Kết quả thực tế: khớp expected.json.

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc07
./venv/bin/python -m pytest tests/bt3/test_tc07_header_mismatch.py -v
./venv/bin/python -m pytest -q
```

result.txt: script TC07 PASS, test 1 passed, toàn bộ suite 1232 passed; cả ba exit code 0.
