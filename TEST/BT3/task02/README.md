# Bài 3 — Task 02: Adapter và flow context

Ngày thực hiện: 25/10/2026.

## Công việc và file

| File | Đã làm |
|---|---|
| ids/engine/adapter.py | adapt_event(), AdapterResult/Issue; chuẩn bị EngineInput từ dữ liệu bài 2 |
| ids/flows/roles.py | RoleEvidence/FlowSnapshot, update_roles() và tcp_established() |
| ids/flows/tracker.py | Giữ evidence theo lifetime, snapshot_for(event), dọn evidence khi remove/expiry/capacity/finish |
| tests/bt3/test_adapter.py | Kiểm tra payload/metadata, role, state, lifecycle, stale snapshot và import không Scapy |
| tests/bt3/test_adapter_pipeline.py | Kiểm thử 7 PCAP có sẵn qua pipeline bài 2 và Adapter |
| tests/bt3/reproduce_task02.py | Chạy lại pipeline/API, xuất AdapterResult và hash input |
| docs/BT3_SCOPE.md | Ghi interface, nguồn metadata, capability thiếu và semantics role/establishment |
| README.md | Cập nhật tiến độ, hỗ trợ AI và bước tiếp theo |

Chưa có rule loader/matcher/evaluator, chưa nối runtime CLI. Các test không
thay TC08 Flow Matcher hoặc TC14 Detection Generator; formal bài 3 vẫn 0/14.

## API và ý nghĩa dữ liệu

```python
saved = tracker.track(preprocessed_event)
result = adapt_event(saved, tracker)
engine_input = result.engine_input
```

Gọi cùng thread ngay sau tracking. Adapter dùng model, không import Scapy;
script replay có parser/PCAP reader chỉ để tạo dữ liệu bài 2 cho kiểm thử.

- engine_input=None: metadata cơ bản không an toàn/không nhất quán/chưa preprocess.
- engine_input.event.normalized: metadata đã đối chiếu raw; thêm payload_length
  đã xác minh để dsize sau này sử dụng. Không lấy captured_length làm dsize.
- buffers.payload: bytes đầy đủ, không dùng preview/text có replacement.
- Payload lỗi/thiếu/quá giới hạn: bỏ buffer, payload_length=None và thêm issue;
  các rule header còn có thể dùng input. Payload rỗng hợp lệ là b"", length 0.
- TCP flags raw thiếu: flags=None trong input engine; zero flags thật là [].
- flow: snapshot state/statistics sau packet, không phải summary cuối phiên.
- client/server: dựa trên SYN/SYN-ACK hoặc request/response HTTP/DNS/SMTP.
  Response-first có thể khiến endpoint A là server, dù direction=forward.
- Không suy luận theo port. Unknown dùng None; mâu thuẫn role giữ unknown đến
  lifetime mới. Establishment độc lập role: chỉ có HTTP không chứng minh handshake.
- TCP established=True khi đã thấy handshake, tiếp tục True trong CLOSING;
  CLOSED/RESET=False; NEW/FIN giữa phiên chưa đủ bằng chứng=None; UDP=None.
- Không lấy context mới gắn vào event cũ; snapshot_for() kiểm tra observation
  mới nhất cùng flow. Sau expiry/reuse/finish/remove không trả record cũ.
- FlowContext/EngineInput đã xuất không đổi khi tracker cập nhật packet sau.

Packet IDs cần phân biệt observation trong một input stream; API không cung cấp
capture namespace hoặc lịch sử snapshot cho replay event tùy ý sau này.
Role inference dựa trên metadata parser và flags, chưa xác thực protocol session.

## Bằng chứng PCAP

Script không tạo lại/sửa PCAP cũ. cases.json ghi input path/SHA-256 và output.
Mỗi file .json chứa array AdapterResult thực tế; bytes xuất Base64+length.

| Output | Input có sẵn | Events | Contexts |
|---|---|---:|---:|
| http-url.json | TEST/lab02/T01/input.pcap | 5 | 4 |
| tcp-handshake.json | TEST/lab02/T07/input.pcap | 3 | 3 |
| tcp-fin.json | TEST/lab02/T09/fin/input.pcap | 7 | 7 |
| tcp-rst.json | TEST/lab02/T09/rst/input.pcap | 4 | 4 |
| dns-udp.json | TEST/lab02/T10/input.pcap | 2 | 2 |
| http-response-first.json | TEST/http-response.pcap | 1 | 1 |
| smtp-response-first.json | TEST/smtp-response.pcap | 4 | 4 |
| **Tổng** | | **26** | **25** |

HTTP URL case thứ tư bị policy bài 2 skip_tracking vì URI lỗi. Adapter vẫn giữ
input có metadata/payload an toàn nhưng flow=None, không tạo flow/context giả.
Các output này không có Detection Event hoặc MATCH do rule engine sinh ra.

## Chạy lại

```bash
./venv/bin/python -m tests.bt3.reproduce_task02 --output-dir /tmp/ids-bt3-task02
./venv/bin/python -m pytest tests/bt3/test_adapter.py tests/bt3/test_adapter_pipeline.py -v
./venv/bin/python -m pytest -q
```

Lệnh replay mặc định ghi vào TEST/BT3/task02; dùng output-dir khác để giữ evidence.
Stdout/stderr, lệnh kiểm thử và exit code lưu trong result.txt.

## Kết quả

- 44 kiểm thử Adapter/lifecycle và 7 kiểm thử pipeline PCAP: **51 passed**.
- Script replay: 7/7 PASS, 26 inputs và 25 flow contexts.
- Toàn bộ suite gồm bài 1–2 và bài 3 hiện có: **894 passed**.
- Tất cả lệnh trong result.txt có exit code 0.
