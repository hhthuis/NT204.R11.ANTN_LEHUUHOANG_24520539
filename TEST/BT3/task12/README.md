# Bài 3 — Giai đoạn 3, Task 12: flags/dsize

Mã: [ids/engine/matching/packet.py](../../../ids/engine/matching/packet.py) (match_packet),
stage "packet" chèn trước content trong
[ids/engine/matching/matcher.py](../../../ids/engine/matching/matcher.py). Gỡ cơ chế
tạm thời stage_not_implemented. Chi tiết: docs/BT3_SCOPE.md mục 18.

48 kiểm thử trong tests/bt3/test_packet_matcher.py (chạy lại test header/flow: hai
test dựa vào cơ chế tạm thời được thay bằng assert thật và một test bảo vệ):

| Nhóm | Nội dung kiểm tra |
|---|---|
| flags mặc định | Đúng tập cờ: S khớp SYN, không khớp SYN+ACK; thứ tự cờ không quan trọng |
| + / * / ! | Đủ các cờ (thêm cờ khác được) / ít nhất một / không cờ nào; `!SF` sai nếu có SYN |
| flags:0 và mask | Không cờ nào; cờ trong mask bị xóa trước khi so (SF,CE; 0,A) |
| NS | Cờ NS của bài 2 không tính (ngoài byte cờ của Snort) |
| Không phải TCP / chưa biết cờ | Gói UDP → NO_MATCH; cờ chưa biết → SKIPPED, không coi là flags:0 |
| dsize | 8 toán tử với giá trị ngay dưới/đúng/ngay trên biên; `<>` không tính biên, `<=>` tính biên |
| Kích thước | Dùng payload_length (5), không dùng captured_length (59); UDP được; chưa biết → SKIPPED |
| Kết hợp | flags + dsize cùng lúc; nêu cả hai field sai |
| Thứ tự stage | packet chạy trước content; packet sai → content không chạy; packet chưa biết không che content chắc chắn thiếu |
| Bảo vệ | Mọi field điều kiện của Rule (contents, flow, flags, dsize) đều có stage áp dụng |

```bash
./venv/bin/python -m pytest tests/bt3/test_packet_matcher.py tests/bt3/test_header_matcher.py tests/bt3/test_flow_matcher.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 100 passed; toàn bộ suite 1326 passed; cả hai exit code 0.
Đây là kiểm thử module, chưa phải bằng chứng TC12.
