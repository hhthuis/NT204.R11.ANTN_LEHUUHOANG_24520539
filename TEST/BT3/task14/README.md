# Bài 3 — Giai đoạn 4, Task 14: Detection Event Generator

Mã: [ids/engine/detection.py](../../../ids/engine/detection.py) (detection_for,
detections_for, snort_text); DetectionEvent thêm field match_summary trong
[ids/engine/models.py](../../../ids/engine/models.py). Chi tiết: docs/BT3_SCOPE.md mục 20.

13 kiểm thử trong tests/bt3/test_detection.py (chạy lại 5 test model vì
DetectionEvent có field mới):

| Nhóm | Nội dung kiểm tra |
|---|---|
| Đủ field | sid/rev/msg, priority/classtype, src/dst, protocol, application_protocol (HTTP), flow_id từ tracker, packet_id, timestamp UTC, bằng chứng content |
| JSON | Ghi qua JsonlWriter: có mọi field tối thiểu của PDF, timestamp kết thúc Z, pattern Base64, match_summary đọc được |
| Nhiều rule | Một event khớp 2 rule → 2 DetectionEvent cùng flow_id/packet_id, theo thứ tự nạp |
| Chiều | Rule `<>` khớp chiều đảo: src/dst vẫn là chiều thật của gói; summary ghi header:reverse |
| Thiếu thông tin | UDP không nhận diện ứng dụng → "unknown"; không có flow → flow_id null; priority null khi rule không ghi |
| Không content | Rule chỉ flags/dsize: summary ghi các check đã qua |
| An toàn | Chỉ MATCH của đúng rule mới tạo event; NO_MATCH không tạo event |
| snort_text | ASCII giữ nguyên; byte khác và `" ; \ \|` viết dạng \|hex\| |

```bash
./venv/bin/python -m pytest tests/bt3/test_detection.py tests/bt3/test_models.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 18 passed; toàn bộ suite 1346 passed; cả hai exit code 0.
Đây là kiểm thử module, chưa phải bằng chứng TC13/TC14.
