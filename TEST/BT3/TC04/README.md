# TC04 — Parse header TCP + any/single IP/CIDR + port/range

## Mục đích

PDF yêu cầu: "Internal Rule Object đúng". TC04 kiểm tra phần header của Internal
Rule Object (RuleHeader). msg, sid, rev và các option khác thuộc Task 05/TC02–03.

Luồng thật từ file rule: input.rules → load_rules() → split_rule() → parse_header()
→ actual.json.

## Input và kết quả mong đợi (expected.json, viết tay trước khi chạy)

| Dòng | Header | Mong đợi |
|---|---|---|
| 3 | `tcp any any -> any any` | valid; IP "any", port null (any) |
| 4 | `tcp 10.0.0.5 52133 -> 192.168.1.20 80` | valid; IP đơn, port đơn = PortRange(start=end) |
| 5 | `tcp 10.0.0.0/24 any -> 192.168.1.0/24 1024:65535` | valid; CIDR giữ nguyên, range 1024–65535 |
| 6 | `tcp any :1023 -> any 8000:` | valid; range mở → 0–1023 và 8000–65535 |
| 7 | `tcp 192.168.1.77/16 any <> 0.0.0.0/0 21` | valid; host bit bị xóa → 192.168.0.0/16; direction `<>` chỉ ghi nhận |
| 8 | `udp 10.10.10.10/32 any -> 8.8.8.8 53` | valid; UDP, CIDR /32 |
| 10 | IP 10.0.0.256 | invalid, address_invalid tại src_ip |
| 11 | Port 2000:1000 | invalid, port_invalid tại src_port (start > end) |
| 12 | 10.0.0.0/33 và port 70000 | invalid, giữ **cả hai** lý do dst_ip và dst_port |
| 13 | Direction `<-` | invalid, direction_invalid |
| 14 | `$HOME_NET` và `[80,443]` | unsupported, hai lý do; không bị coi là sai cú pháp |

So sánh: header đầy đủ và status/code/field của từng lý do. Nội dung message
có trong actual.json nhưng không so sánh từng chữ; test chỉ yêu cầu message không rỗng.

Kết quả thực tế: 11/11 rule khớp expected.json (6 valid, 4 invalid, 1 unsupported).

## Tái hiện

```bash
./venv/bin/python -m tests.bt3.reproduce_tc04
./venv/bin/python -m pytest tests/bt3/test_tc04_header_parsing.py -v
./venv/bin/python -m pytest -q
```

result.txt: script TC04 PASS, test 1 passed, toàn bộ suite 1009 passed; cả ba exit code 0.
