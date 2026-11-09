# Bài 3 — Giai đoạn 5, Task 15: Nối engine vào pipeline

Mã: [ids/engine/runtime.py](../../../ids/engine/runtime.py) (EngineRuntime,
RuntimeSummary), [ids/processing_pipeline.py](../../../ids/processing_pipeline.py)
(tham số engine tùy chọn), [ids/cli.py](../../../ids/cli.py) (run_processed_pcap /
run_processed_live nhận repository và detections_path). Chi tiết: docs/BT3_SCOPE.md mục 21.

9 kiểm thử trong tests/bt3/test_engine_runtime.py, cùng 24 test CLI bài 2 chạy lại:

| Nhóm | Nội dung kiểm tra |
|---|---|
| Không ảnh hưởng bài 2 | Cùng PCAP TC08: events.jsonl và flows.jsonl có engine và không có engine **giống từng byte**; số gói/flow như cũ |
| Snapshot từng gói | Qua pipeline thật: established ở gói 3, 4, 6; not_established ở 1, 2 và gói ACK cuối 9 (CLOSED); content ở gói 4 |
| Thời điểm gọi | Gọi adapter cho gói SYN **sau khi** SYN/ACK đã được track → không có context (flow_context_unavailable): lý do engine phải chạy ngay trong process() |
| flow_id | Mỗi detection mang đúng flow_id mà bài 2 ghi cho gói đó |
| Event không an toàn | malformed-packet.pcap: 4 event nhận, 2 bị adapter từ chối (metadata_invalid) và không được đánh giá; events.jsonl vẫn đủ 4 dòng |
| Không có rule | Repository rỗng → detections.jsonl rỗng |
| Tham số | Thiếu repository hoặc detections_path → lỗi trước khi mở output; detections_path trùng output khác → lỗi, file cũ giữ nguyên |
| Live | Capture live (giả lập) cũng chạy engine và ghi detection |

```bash
./venv/bin/python -m pytest tests/bt3/test_engine_runtime.py tests/lab02/test_processed_cli.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 33 passed; toàn bộ suite 1357 passed; cả hai exit code 0.
Lựa chọn trên dòng lệnh (--rules, --engine-config, --detections-output) thuộc Task 16.
