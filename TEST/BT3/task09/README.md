# Bài 3 — Giai đoạn 3, Task 09: Content và nocase

Mã: [ids/engine/matching/content.py](../../../ids/engine/matching/content.py)
(match_content), đăng ký stage "content" trong
[ids/engine/matching/matcher.py](../../../ids/engine/matching/matcher.py).
Chi tiết: docs/BT3_SCOPE.md mục 15.

15 kiểm thử trong tests/bt3/test_content_matcher.py (chạy lại test header/flow vì
hai test dùng content làm ví dụ "chưa có stage" được đổi sang dsize):

| Nhóm | Nội dung kiểm tra |
|---|---|
| nocase | admin / ADMIN / AdMiN / adm1n, có và không nocase, cả dạng inline; pattern hoa khớp payload thường |
| ASCII only | nocase không gộp É với é; byte không phải chữ giữ nguyên |
| Vị trí | Span [start, end) là byte offset của lần xuất hiện đầu; ký tự UTF-8 2 byte |
| Nhị phân/biên | Hex ở đầu và cuối buffer; pattern dài hơn buffer; pattern bằng buffer |
| Thiếu dữ liệu | Payload rỗng → NO_MATCH; không có buffer payload → skip buffer_unavailable |
| Preview | Không bao giờ tìm trong text preview |
| Nhiều content | Tất cả phải có; không có relative modifier thì thứ tự không quan trọng; nêu content không tìm thấy |
| Tạm thời | offset/depth/distance/within chưa đánh giá → skip stage_not_implemented, content khác không thấy vẫn NO_MATCH |
| Matcher | MATCH kèm ContentMatch; header sai → content không chạy (calls["content"] = 0) |

```bash
./venv/bin/python -m pytest tests/bt3/test_content_matcher.py tests/bt3/test_header_matcher.py tests/bt3/test_flow_matcher.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 66 passed; toàn bộ suite 1230 passed; cả hai exit code 0.
Đây là kiểm thử module, chưa phải bằng chứng TC09/TC07.
