# TC05 — Direction -> và <>

## Mục đích

PDF yêu cầu: "So khớp đúng chiều/bidirectional." Rule `->` chỉ khớp gói đi từ
phía nguồn của rule sang phía đích; rule `<>` khớp cả chiều ngược lại, khi đó IP
**và** port của hai đầu đổi chỗ cùng lúc.

Luồng: input.rules → load_rules() → parse_rule() → match_rule() cho **mọi cặp**
rule × event (7 × 7 = 49). Cố ý không qua indexer để thấy cả kết quả NO_MATCH.
Rule chỉ có điều kiện header nên kết quả là MATCH/NO_MATCH đầy đủ, không SKIPPED.

## Rule

| SID | Rule | Ý nghĩa |
|---|---|---|
| 1005001 | `tcp 10.0.0.5 any -> 192.168.1.20 80` | Một chiều client → web |
| 1005002 | `tcp 10.0.0.5 any <> 192.168.1.20 80` | Hai chiều |
| 1005003 | `tcp 10.0.0.0/24 1024:65535 <> 192.168.1.0/24 80` | Hai chiều với CIDR và range |
| 1005004 | `tcp 10.0.0.2 8080 -> any any` | Server T01 làm nguồn, một chiều |
| 1005005 | `tcp 10.0.0.2 8080 <> any any` | Như trên, hai chiều |
| 1005006 | `udp 10.0.0.1 53 -> any any` | DNS server T10 làm nguồn, một chiều |
| 1005007 | `udp 10.0.0.1 53 <> any any` | Như trên, hai chiều |

## Kết quả mong đợi (bảng tính tay trong expected.json)

| Event | 001 | 002 | 003 | 004 | 005 | 006 | 007 |
|---|---|---|---|---|---|---|---|
| Client 10.0.0.5:52133 → 192.168.1.20:80 | **fwd** | **fwd** | **fwd** | src_ip | src_ip/src_ip | protocol | protocol |
| Web 192.168.1.20:80 → 10.0.0.5:52133 | src_ip | **rev** | **rev** | src_ip | src_ip/src_ip | protocol | protocol |
| Bẫy 192.168.1.20:52133 → 10.0.0.5:80 | src_ip | src_ip/**dst_port** | src_ip/**src_port** | src_ip | src_ip/src_ip | protocol | protocol |
| 10.0.0.6:40000 → 192.168.1.20:80 | src_ip | src_ip/src_ip | **fwd** | src_ip | src_ip/src_ip | protocol | protocol |
| T01 PCAP 10.0.0.1:51000 → 10.0.0.2:8080 | src_ip | src_ip/src_ip | dst_ip/dst_ip | src_ip | **rev** | protocol | protocol |
| T10 query 10.0.0.2:53000 → 10.0.0.1:53 | protocol | protocol | protocol | protocol | protocol | src_ip | **rev** |
| T10 response 10.0.0.1:53 → 10.0.0.2:53000 | protocol | protocol | protocol | protocol | protocol | **fwd** | **fwd** |

fwd/rev = MATCH theo chiều thuận/đảo. Ô khác = NO_MATCH với field sai; `a/b` là
field sai ở chiều thuận/chiều đảo của rule `<>`.

Điểm chính:
- Cùng một gói trả lời từ web: rule `->` (001) NO_MATCH, rule `<>` (002, 003) MATCH reverse.
- Hàng "bẫy": IP đã đổi chỗ nhưng port không, rule `<>` vẫn NO_MATCH vì chiều đảo
  phải đổi IP và port **cùng lúc**.
- PCAP thật: T01 gửi đến server 8080 nên rule lấy server làm nguồn chỉ khớp khi
  là `<>`; T10 query khớp `<>` (reverse), response khớp cả `->` và `<>` (forward).

So sánh status, chiều (forward/reverse) và danh sách field sai; message không so.
Bảng được tính tay, sau đó ghi ra expected.json.

Kết quả thực tế: 49/49 khớp (10 MATCH, 39 NO_MATCH).

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc05
./venv/bin/python -m pytest tests/bt3/test_tc05_direction.py -v
./venv/bin/python -m pytest -q
```

result.txt: script TC05 PASS, test 1 passed, toàn bộ suite 1194 passed; cả ba exit code 0.
