# TC13 — Một event match đồng thời ≥ 2 rule

## Mục đích

PDF yêu cầu: "Sinh đầy đủ các kết quả match." Evaluation Engine không dừng ở
rule khớp đầu tiên: mỗi rule khớp sinh một Detection Event riêng.

Chạy **toàn bộ engine** trên gói thật: input.rules → load_rules() → parse_rule() →
RuleRepository → Evaluator.evaluate() → detections_for() → JsonlWriter.
Gói: 12 gói của TEST/BT3/TC08/input.pcap qua decoder → preprocessor → FlowTracker → adapter.

## Rule

| SID | Rule | Nhắm vào |
|---|---|---|
| 1013001 | `tcp → :80`, content "GET" depth 3 | mọi HTTP request |
| 1013002 | `tcp → :80`, content "admin" nocase, flow:to_server,established, priority 2 | request /admin trong phiên đã bắt tay |
| 1013003 | `tcp → :80`, content "Host: web.test" | header Host |
| 1013004 | `ip <>`, flags:PA, dsize:>30 | mọi gói dữ liệu PSH+ACK lớn |
| 1013005 | `tcp → :80`, content "POST" | là candidate nhưng không bao giờ khớp |
| 1013006 | `tcp → :443`, content "GET" | không bao giờ là candidate |
| 1013007 | `tcp :80 →`, content "200 OK", flow:to_client,established | HTTP response |

## Kết quả mong đợi (expected.json, viết tay trước khi chạy)

| Gói | Nội dung | Candidate | Detection |
|---|---|---|---|
| 1, 3, 6, 9 | SYN / ACK / FIN client → :80 | 5 | 0 |
| 2, 7, 8 | SYN-ACK / ACK / FIN :80 → client | 2 | 0 |
| **4** | HTTP GET /admin (phiên đã established) | 5 | **4**: 1013001, 1013002, 1013003, 1013004 |
| **5** | HTTP 200 OK :80 → client | 2 | **2**: 1013004, 1013007 |
| **10** | HTTP GET /login (bắt giữa kết nối) | 5 | **3**: 1013001, 1013003, 1013004 |
| 11 | ACK :80 → client giữa kết nối | 2 | 0 |
| 12 | dữ liệu không phải HTTP → :9000 | 1 | 0 |

Thống kê: events_evaluated 12, events_matched 3, candidates 41, matches 9,
no_matches 32, skipped 0; detections.jsonl có đúng 9 dòng.

Điểm chính:
- Gói 4 khớp **bốn** rule cùng lúc, cả 4 Detection Event đều được sinh (cùng
  packet_id và flow_id), không dừng ở rule đầu tiên.
- Gói 10 không có 1013002: flow giữa kết nối chưa biết established, nhưng content
  "admin" chắc chắn không có trong "/login" nên là NO_MATCH (sai chắc chắn thắng
  chưa biết) — không bị đếm là skipped.
- 1013006 (port 443) không bao giờ là candidate; 1013005 là candidate nhưng không
  khớp. matches + no_matches + skipped = candidates (9 + 32 + 0 = 41).

So sánh số candidate và danh sách SID detection của từng gói, thống kê và số dòng
detections.jsonl. Kết quả thực tế: khớp expected.json.

## File

- input.rules, expected.json, actual.json (detection rút gọn kèm match_summary, thống kê đầy đủ)
- detections.jsonl: 9 Detection Event đầy đủ do JsonlWriter ghi
- result.txt: lệnh, output, exit code

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc13
./venv/bin/python -m pytest tests/bt3/test_tc13_multiple_matches.py -v
./venv/bin/python -m pytest -q
```

result.txt: script TC13 PASS, test 1 passed, toàn bộ suite 1347 passed; cả ba exit code 0.
`.gitignore` được bổ sung `!TEST/BT3/**/*.jsonl` để detections.jsonl được commit.
