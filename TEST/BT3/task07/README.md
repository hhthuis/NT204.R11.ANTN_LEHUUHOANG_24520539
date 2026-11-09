# Bài 3 — Giai đoạn 3, Task 07: Header matcher

Mã: [ids/engine/matching/header.py](../../../ids/engine/matching/header.py) (match_header),
[ids/engine/matching/matcher.py](../../../ids/engine/matching/matcher.py) (match_rule,
điều phối các stage), [ids/engine/matching/stage.py](../../../ids/engine/matching/stage.py)
(StageResult); MatchResult thêm stage/code/failed. Chi tiết: docs/BT3_SCOPE.md mục 13.

31 kiểm thử trong tests/bt3/test_header_matcher.py (cùng 5 test model chạy lại vì
MatchResult có field mới):

| Nhóm | Nội dung kiểm tra |
|---|---|
| Direction | `->` chỉ khớp đúng chiều; `<>` khớp hai chiều và ghi forward/reverse |
| Bẫy `<>` | Chỉ đảo IP hoặc chỉ đảo port → NO_MATCH; nêu field sai của cả hai chiều |
| Hai chiều cùng khớp | Luôn ghi header:forward |
| Protocol | tcp không khớp UDP và ngược lại; ip/any khớp cả hai |
| CIDR | Địa chỉ network, broadcast, ngay ngoài hai phía; /0, /32, IP đơn; 10.0.0.5/24 (đã chuẩn hóa) khớp 10.0.0.200 |
| Port | Range: start−1, start, end, end+1 |
| Lý do | NO_MATCH nêu field: src_port, dst_ip, dst_port, protocol |
| Điều phối | Header sai dừng ngay, bộ đếm chỉ có header=1; điều kiện chưa có stage → SKIPPED stage_not_implemented (tạm thời); sai chắc chắn thắng chưa biết; skip thắng match; bộ đếm chỉ tính stage áp dụng |

Test thứ tự ưu tiên dùng stage giả để kiểm tra logic điều phối; không phải
bằng chứng TC.

```bash
./venv/bin/python -m pytest tests/bt3/test_header_matcher.py tests/bt3/test_models.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 36 passed; toàn bộ suite 1193 passed; cả hai exit code 0.
TC05 có bằng chứng riêng. **TC07 làm sau Task 09** vì cần content matcher thật
để chứng minh header sai thì content không chạy.
