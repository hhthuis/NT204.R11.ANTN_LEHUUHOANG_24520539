# TC06 — Indexer với IP, TCP, UDP và any

## Mục đích

PDF yêu cầu: "Trả đúng tập candidate rules." Indexer phải chọn đúng rule theo
protocol/port, không bỏ sót rule có thể khớp và không duyệt toàn bộ rule.

Luồng thật: engine.toml (có disabled_sids) → load_rules() → parse_rule() →
RuleRepository → candidates_for(EngineInput). EngineInput lấy từ 5 gói tổng hợp
và 2 PCAP bài 2 (T01 HTTP, T10 DNS) chạy qua decoder/preprocessor/tracker/adapter.

## Rule (input.rules)

| Dòng | SID | Rule | Ghi chú |
|---|---|---|---|
| 2 | 1006001 | tcp → port 80 | port đích |
| 3 | 1006002 | tcp port nguồn 80 → any | chỉ port nguồn |
| 4 | 1006003 | tcp → 1024:65535 | range |
| 5 | 1006004 | tcp → 0:65535 | range đầy đủ = any |
| 6 | 1006005 | tcp `<>` port 21 | hai chiều |
| 7 | 1006006 | udp → 53 | |
| 8 | 1006007 | udp any | |
| 9 | 1006008 | **ip** any | áp dụng TCP và UDP |
| 10 | 1006009 | protocol **any** | alias dự án, như ip |
| 11 | 1006090 | tcp → 80 | **bị tắt** bằng disabled_sids trong engine.toml |
| 12–13 | 1006010 | tcp → 443, rev 1 rồi rev 2 | chỉ rev 2 hoạt động |
| 14 | 1006091 | port 99999 | invalid |

Repository mong đợi: total 13, valid 12, invalid 1, disabled 1, superseded 1,
active 10; issue superseded_revision cho sid 1006010 dòng 12.

## Kết quả mong đợi (expected.json, viết tay trước khi chạy)

| Event | Candidates | Vì sao |
|---|---|---|
| TCP 10.0.0.5:52133 → 192.168.1.20:80 | 1006001, 1006004, 1006008, 1006009 | port đích 80; không có 1006090 (tắt) |
| TCP 192.168.1.20:80 → 10.0.0.5:52133 | 1006002, 1006003, 1006004, 1006008, 1006009 | port nguồn 80; 52133 trong range |
| TCP 10.0.0.9:21 → 10.0.0.5:40000 | 1006003, 1006004, **1006005**, 1006008, 1006009 | `<>` 21 khớp khi đảo chiều |
| TCP → 1.1.1.1:443 | 1006004, 1006008, 1006009, 1006010 **rev 2** | rev cũ không còn |
| UDP 5000 → 6000 | 1006007, 1006008, 1006009 | không có rule tcp nào |
| T01 PCAP ×5: TCP 51000 → 8080 | 1006003, 1006004, 1006008, 1006009 | 8080 trong 1024:65535 |
| T10 PCAP query: UDP 53000 → 53 | 1006006, 1006007, 1006008, 1006009 | |
| T10 PCAP response: UDP 53 → 53000 | 1006007, 1006008, 1006009 | 1006006 chỉ khớp port đích 53 |

Mỗi event chỉ có 3–5/10 rule active là candidate. Rule ip/any xuất hiện cho cả
TCP lẫn UDP; rule tcp không bao giờ cho UDP và ngược lại. Candidate theo thứ tự
nạp, không lặp. So sánh toàn bộ report (issue theo code/sid/dòng) và từng tập
candidate [sid, rev].

Kết quả thực tế: report và 12 tập candidate khớp expected.json.

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc06
./venv/bin/python -m pytest tests/bt3/test_tc06_indexer.py -v
./venv/bin/python -m pytest -q
```

result.txt: script TC06 PASS, test 1 passed, toàn bộ suite 1162 passed; cả ba exit code 0.
