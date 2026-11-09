# TC14 — Detection Event

## Mục đích

PDF yêu cầu: "Có đủ sid/msg/flow/5-tuple/protocol/match info." Mục 5 của PDF cho
ví dụ: `100001 / 1`, `Directory traversal detected / 1`,
`10.0.0.5:52133 → 192.168.1.20:80 / TCP`, `HTTP / flow`, `content="../"`.
TC14 dựng đúng tình huống đó trên gói thật và kiểm tra từng field.

Luồng: input.rules → load_rules() → parse_rule() → RuleRepository → Evaluator →
detections_for() → JsonlWriter → đọc lại detections.jsonl và so với expected.json.

## Input

- input.pcap (tạo bằng `tests/bt3/generate_tc14_pcap.py`, timestamp cố định): SYN,
  SYN/ACK, ACK rồi `GET /static/../../etc/passwd HTTP/1.1` từ 10.0.0.5:52133 đến
  192.168.1.20:80.
- Gói DNS query `Example.Test` của TEST/lab02/T10/input.pcap.

| SID | Rule |
|---|---|
| 100001 | Ví dụ PDF: `tcp → :80`, flow:to_server,established, content "../", classtype web-application-attack, priority 1 |
| 1014002 | `udp <> :53`, content `\|07\|example\|04\|test` nocase, classtype policy-violation, rev 2 |
| 1014003 | `tcp`, flags:S, dsize:0, **không** priority/classtype |

## Kết quả mong đợi (expected.json)

| Field | 1014003 (SYN) | 100001 (ví dụ PDF) | 1014002 (DNS) |
|---|---|---|---|
| timestamp | 2026-10-27T11:20:00.000000Z | 2026-10-27T11:20:03.000000Z | 2026-10-09T00:00:00.000000Z |
| sid / rev | 1014003 / 1 | **100001 / 1** | 1014002 / 2 |
| msg | TC14 bare SYN… | **Directory traversal detected** | TC14 DNS query… |
| priority / classtype | null / null | **1** / web-application-attack | null / policy-violation |
| src → dst | 10.0.0.5:52133 → 192.168.1.20:80 | **10.0.0.5:52133 → 192.168.1.20:80** | 10.0.0.2:53000 → 10.0.0.1:53 |
| protocol | TCP | **TCP** | UDP |
| application_protocol | unknown | **HTTP** | DNS |
| flow_id | flow-25cc37df… | **cùng flow-25cc37df…** | flow-b9c4049d… |
| packet_id | 1 | 4 | 1 |
| match | flags:SYN dsize:0 | **content:"../" payload[12:15]**; flow:to_server,established | content:"\|07\|example\|04\|test" payload[12:25] |

Mọi field được viết tay, trừ hai giá trị được **suy ra độc lập**, không lấy từ
output của engine: timestamp từ thời gian gói trong PCAP; flow_id bằng hàm
`make_flow_id` của bài 2 từ 5-tuple đã biết và generation 1. Hai detection
TCP có cùng flow_id vì cùng một kết nối.

Điểm chính:
- Detection của ví dụ PDF có đủ sid/rev/msg/priority, 5-tuple, protocol, HTTP,
  flow_id, vị trí "../" trong payload và các điều kiện flow đã thỏa.
- Rule không ghi priority/classtype cho null (không đoán); ứng dụng không nhận
  diện được cho "unknown".
- Trường `match` giữ bằng chứng có cấu trúc (buffer, start, end, pattern Base64);
  `match_summary` là bản đọc được.

So sánh mọi field tối thiểu, packet_id, schema_version, trạng thái và vị trí khớp.
Kết quả thực tế: 3/3 Detection Event khớp.

## File

input.pcap, input.rules, expected.json, actual.json (field đã so sánh),
detections.jsonl (3 Detection Event đầy đủ), result.txt.

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.generate_tc14_pcap   # tạo lại input.pcap
./venv/bin/python -m tests.bt3.reproduce_tc14
./venv/bin/python -m pytest tests/bt3/test_tc14_detection_event.py -v
./venv/bin/python -m pytest -q
```

result.txt: tạo PCAP, script TC14 PASS, test 1 passed, toàn bộ suite 1348 passed;
mọi exit code 0.
