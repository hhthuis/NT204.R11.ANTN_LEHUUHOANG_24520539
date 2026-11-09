# Bài 3 — Giai đoạn 3, Task 08: Flow matcher

Mã: [ids/engine/matching/flow.py](../../../ids/engine/matching/flow.py) (match_flow),
đăng ký stage "flow" sau header trong
[ids/engine/matching/matcher.py](../../../ids/engine/matching/matcher.py).
[tests/bt3/engine_support.py](../../../tests/bt3/engine_support.py): make_input() nhận
thêm tracker (flow context thật theo từng gói) và http=request/response; pcap_inputs()
dùng config.toml riêng của PCAP nếu có. Chi tiết: docs/BT3_SCOPE.md mục 14.

20 kiểm thử trong tests/bt3/test_flow_matcher.py, mọi flow context đi qua
FlowTracker và adapter thật:

| Nhóm | Nội dung kiểm tra |
|---|---|
| Phiên đầy đủ | SYN, SYN/ACK, ACK, dữ liệu client→server, server→client, FIN, RST |
| to_server / to_client | Theo client/server role; from_client/from_server là alias |
| established | SYN/SYN-ACK = chưa; sau ACK = rồi; FIN vẫn established; RST → không còn |
| not_established | Khớp ở handshake và sau RST |
| Snapshot | Gói SYN vẫn được đánh giá bằng trạng thái HANDSHAKE của chính nó |
| Bắt giữa kết nối | Biết chiều nhờ HTTP request, không biết established → skip; sai chiều vẫn là fail |
| Role chưa biết | Không đoán theo port/forward → skip |
| Không có context, UDP | skip (UDP không có established) |
| Điều phối | header → flow; flow sai → NO_MATCH stage flow; flow chưa biết → SKIPPED; header sai dừng trước flow |

```bash
./venv/bin/python -m pytest tests/bt3/test_flow_matcher.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 20 passed; toàn bộ suite 1214 passed; cả hai exit code 0.
Đây là kiểm thử module, chưa phải bằng chứng TC08.
