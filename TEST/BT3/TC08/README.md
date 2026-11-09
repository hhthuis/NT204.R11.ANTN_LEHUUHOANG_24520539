# TC08 — flow:to_server,established

## Mục đích

PDF yêu cầu: "Match đúng theo Flow Tracker." Mỗi gói được đánh giá bằng snapshot
Flow Tracker **của chính gói đó** (trạng thái và client/server tại thời điểm gói
đến), không dùng trạng thái cuối phiên.

Luồng thật: input.pcap → parser → decoder → preprocessor → FlowTracker → adapter →
match_rule() cho mọi cặp rule × gói (4 × 12 = 48; không qua indexer để thấy mọi kết quả).

## Input

input.pcap tạo bằng `tests/bt3/generate_tc08_pcap.py` (timestamp cố định; sha256 trong result.txt):

| Gói | Luồng | Nội dung | Snapshot mong đợi |
|---|---|---|---|
| 1–3 | A | SYN, SYN/ACK, ACK giữa 10.0.0.5:52133 và 192.168.1.20:80 | HANDSHAKE (chưa), HANDSHAKE (chưa), ESTABLISHED; client từ SYN |
| 4–5 | A | HTTP request (client→server), HTTP response (server→client) | ESTABLISHED |
| 6–8 | A | FIN/ACK client, ACK server, FIN/ACK server | CLOSING, vẫn established |
| 9 | A | ACK cuối | CLOSED, không còn established |
| 10–11 | B | Bắt giữa kết nối: HTTP request 10.0.0.6:40000→:80, ACK trả lời | Client biết nhờ HTTP request; established **chưa biết** |
| 12 | C | Bắt giữa kết nối, byte không phải HTTP đến :9000 | Client/server **chưa biết** |

## Rule

| SID | Rule |
|---|---|
| 1008001 | `tcp any any -> any 80`, **flow:to_server,established** (đúng case PDF) |
| 1008002 | `tcp any 80 -> any any`, flow:to_client,established |
| 1008003 | `tcp any any <> any 80`, flow:not_established |
| 1008004 | `tcp any any <> any any`, flow:to_server |

## Kết quả mong đợi (bảng tính tay trong expected.json)

| Gói | 1008001 to_server,est | 1008002 to_client,est | 1008003 not_est | 1008004 to_server |
|---|---|---|---|---|
| 1 SYN | flow sai: established | header | **MATCH** | **MATCH** |
| 2 SYN/ACK | header | flow sai: established | **MATCH** | flow sai: direction |
| 3 ACK | **MATCH** | header | flow sai | **MATCH** |
| 4 HTTP request | **MATCH** | header | flow sai | **MATCH** |
| 5 HTTP response | header | **MATCH** | flow sai | flow sai: direction |
| 6 FIN client | **MATCH** | header | flow sai | **MATCH** |
| 7, 8 server | header | **MATCH** | flow sai | flow sai: direction |
| 9 ACK cuối | flow sai: established (CLOSED) | header | **MATCH** | **MATCH** |
| 10 B request | SKIPPED: established | header | SKIPPED | **MATCH** |
| 11 B ACK | header | SKIPPED: established | SKIPPED | flow sai: direction |
| 12 C | header | header | header | SKIPPED: direction |

"header" = NO_MATCH ở stage header (port/IP không hợp); "flow sai" = NO_MATCH
flow_mismatch; SKIPPED = flow_unknown.

Điểm chính:
- Rule của PDF chỉ MATCH ở gói 3, 4, 6: client gửi khi kết nối đã established.
  Gói SYN (1) cùng chiều nhưng chưa established; gói 9 sau khi đóng hẳn thì không.
- Chiều to_server/to_client lấy từ client/server role, không từ port hay thứ tự gói.
- Luồng B bắt giữa kết nối: biết chiều nhưng không biết established nên SKIPPED,
  **không** đoán là not_established. Luồng C không biết role nên to_server SKIPPED.

So sánh snapshot (state/established/client) và status/stage/code/field của từng
kết quả. Kết quả thực tế: 48/48 khớp (15 MATCH, 28 NO_MATCH, 5 SKIPPED).

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.generate_tc08_pcap   # tạo lại input.pcap
./venv/bin/python -m tests.bt3.reproduce_tc08
./venv/bin/python -m pytest tests/bt3/test_tc08_flow.py -v
./venv/bin/python -m pytest -q
```

result.txt: tạo PCAP, script TC08 PASS, test 1 passed, toàn bộ suite 1215 passed;
mọi exit code 0.
