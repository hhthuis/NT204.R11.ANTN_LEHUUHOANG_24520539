# Bài 3 — Giai đoạn 3, Task 10: offset/depth

Mã: hàm `_window` và tìm trong vùng của
[ids/engine/matching/content.py](../../../ids/engine/matching/content.py).
Chi tiết: docs/BT3_SCOPE.md mục 16.

22 kiểm thử trong tests/bt3/test_offset_depth.py (chạy lại test content; test
"modifier chưa có stage" đổi từ depth sang distance):

| Nhóm | Nội dung kiểm tra |
|---|---|
| offset | Bắt đầu đúng tại match; lệch 1 byte sau → không; kết thúc đúng cuối buffer; offset = độ dài buffer; offset vượt buffer |
| depth | depth = độ dài pattern; match kết thúc đúng cuối vùng; vượt 1 byte → không; depth lớn hơn buffer |
| offset + depth | Vùng [offset, offset+depth); vùng cắt ngang match → không; thứ tự modifier không quan trọng; dạng Snort 2 |
| Nhiều lần xuất hiện | Lần đầu nằm trước offset, lần sau trong vùng → khớp lần sau |
| Ví dụ tài liệu Snort | `content:"\|FE\|SMB",depth 4,offset 4` chỉ khớp byte 4..7 |
| nocase | Dùng cùng vùng |
| Nhiều content | Mỗi content có vùng riêng |

```bash
./venv/bin/python -m pytest tests/bt3/test_offset_depth.py tests/bt3/test_content_matcher.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 37 passed; toàn bộ suite 1254 passed; cả hai exit code 0.
Đây là kiểm thử module, chưa phải bằng chứng TC10.
