# Bài 3 — Giai đoạn 2, Task 06: Rule Repository / Indexer

Mã: [ids/engine/repository.py](../../../ids/engine/repository.py) (RuleRepository,
RepositoryReport, RepositoryIssue). Hỗ trợ kiểm thử:
[tests/bt3/engine_support.py](../../../tests/bt3/engine_support.py) tạo EngineInput
thật qua chuỗi bài 2 (gói tổng hợp hoặc replay PCAP), dùng lại cho các TC sau.
Chi tiết: docs/BT3_SCOPE.md mục 12.

15 kiểm thử trong tests/bt3/test_repository.py:

| Nhóm | Nội dung kiểm tra |
|---|---|
| Kích hoạt | Chỉ valid và không bị tắt; giữ thứ tự nạp; invalid/unsupported/disabled không vào repository |
| SID trùng | rev cao hơn ở sau thay thế rev trước và đứng ở vị trí của nó; rev thấp hơn ở sau bị bỏ; cùng rev giữ bản đầu; issue có file/dòng |
| Không ghi đè | Rule invalid có rev mới hơn không thay rule valid; có cảnh báo inactive_newer_revision |
| disabled_sids | Tắt mọi revision của SID; SID của rule invalid vẫn tính là đã biết; SID không có rule nào → disabled_sid_unknown |
| Số liệu | valid+invalid+unsupported = total; active = valid − disabled − superseded − duplicates |
| Không bỏ sót | 18 header (any, đơn, range, 0:65535, `<>`, src-only, ip, any) × 23 port × 23 port × TCP/UDP: candidates **bằng đúng** bộ lọc tuyến tính chuẩn |
| Có lọc thật | UDP 40000→443 chỉ còn 3/18 rule; rule `<>` trúng cả hai port chỉ xuất hiện một lần, đúng thứ tự |
| EngineInput | candidates_for() với EngineInput qua adapter: "TCP"/"UDP" chữ hoa ánh xạ đúng bucket tcp/udp/ip |

```bash
./venv/bin/python -m pytest tests/bt3/test_repository.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 15 passed; toàn bộ suite 1161 passed; cả hai exit code 0.
Đây là kiểm thử module, chưa phải bằng chứng TC06.
