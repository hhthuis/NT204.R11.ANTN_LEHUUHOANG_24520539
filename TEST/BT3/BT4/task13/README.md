# Bài 4 — Task 13: SID, classtype và Top-N IP

Task này bổ sung:

- bảng thống kê đầy đủ theo SID;
- bảng thống kê đầy đủ theo classtype;
- Top-N SID và classtype;
- Top-N source IP và destination IP.

Mỗi dòng có `alert_count` và `event_count`. Ranking dùng số nhóm Alert giảm
dần, rồi khóa tăng dần. SID được so sánh dạng số, IP theo giá trị địa chỉ và
classtype theo text. `classtype=None` được giữ ở nhóm `UNCLASSIFIED`.

## Chạy lại

```bash
./venv/bin/python -m pytest tests/bt4/test_report_group_statistics.py -v
./venv/bin/python -m pytest -q
```

TC12 được lưu và commit riêng sau commit triển khai Task 13.
