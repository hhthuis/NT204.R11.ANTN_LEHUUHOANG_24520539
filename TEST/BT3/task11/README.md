# Bài 3 — Giai đoạn 3, Task 11: distance/within

Mã: [ids/engine/matching/content.py](../../../ids/engine/matching/content.py) viết lại
phần tìm: vùng tương đối, quay lui qua các lần xuất hiện, ghi nhớ trạng thái thất
bại, kiểm tra sơ bộ và giới hạn số bước. Gỡ cơ chế tạm thời cho distance/within.
Chi tiết: docs/BT3_SCOPE.md mục 17.

21 kiểm thử trong tests/bt3/test_distance_within.py (chạy lại test content và
offset/depth; test tạm thời được thay bằng assert distance thật):

| Nhóm | Nội dung kiểm tra |
|---|---|
| Ví dụ tài liệu Snort | `distance 1,within 3`: ABCxEFG khớp; ABCEFG (sớm) và ABCxxEFG (vượt 1 byte) không; `within 10` đúng biên và vượt 1 byte |
| distance | distance riêng chỉ đặt điểm bắt đầu; distance 0 không dùng lại byte của match trước |
| prev_end | Relative sau content tuyệt đối (GET depth 3); content đầu tính từ 0 |
| distance âm | Chồng lên match trước; vùng một phần trước byte 0 được kẹp; vùng hoàn toàn trước byte 0 → không khớp |
| Quay lui | Lần đầu của mốc không tạo được chuỗi, lần sau được; content giữa trong chuỗi 3 content cũng dùng lần sau |
| Chi phí | Payload 3000 byte lặp: kiểm tra sơ bộ và ghi nhớ giữ nhanh; vượt giới hạn bước → SKIPPED search_limit_exceeded; content chắc chắn thiếu vẫn NO_MATCH dù giới hạn rất nhỏ |
| Bằng chứng | Vị trí là của chuỗi khớp thành công (thường là lần xuất hiện sau) |

Test "vùng hoàn toàn trước byte 0" đã phát hiện lỗi trong lần viết đầu: end âm bị
bytes.find() hiểu là đếm từ cuối buffer. Đã sửa bằng cách kẹp cả end về ≥ 0 trước commit.

```bash
./venv/bin/python -m pytest tests/bt3/test_distance_within.py tests/bt3/test_content_matcher.py tests/bt3/test_offset_depth.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 58 passed; toàn bộ suite 1276 passed; cả hai exit code 0.
Đây là kiểm thử module, chưa phải bằng chứng TC11.
