# Đối chiếu yêu cầu Bài tập 4

Tài liệu này đối chiếu trực tiếp các mục trong
`Bai-tap-04_Alert_Report_IDS.pdf` với mã nguồn và bằng chứng đã lưu. Trạng thái
`Đạt` chỉ được ghi khi có cả triển khai và kiểm thử tương ứng.

## 1. Module Alert

| Yêu cầu PDF | Triển khai | Bằng chứng | Trạng thái |
|---|---|---|---|
| Nhận Detection Event, không chạy lại matching | `AlertManager.handle()` nhận `DetectionEvent`; pipeline lấy tuple do `EngineRuntime` vừa sinh | `tests/bt4/test_alert_report_cli.py` | Đạt |
| Validate input, không crash khi event lỗi | `ids/alerts/validation.py` trả toàn bộ issue có cấu trúc | TC03 | Đạt |
| Alert ID duy nhất và dữ liệu chuẩn hóa | `ids/alerts/aggregation.py`, model `Alert` | TC01 | Đạt |
| Priority sang severity từ cấu hình | `ids/alerts/severity.py`, `[severity.mapping]` | TC02 | Đạt |
| Filter theo severity | `ids/alerts/filtering.py`, `minimum_severity` | TC04 | Đạt |
| Suppress theo SID | `ids/alerts/filtering.py`, `suppressed_sids` | TC05 | Đạt |
| Hai detection khác nhau tạo nhóm độc lập | `AlertGroupKey` có hướng và đầy đủ metadata nhóm | TC06 | Đạt |
| Gom event lặp trong window | `AlertAggregator`, fixed UTC window `[start, end)` | TC07 | Đạt |
| Ngoài window tạo nhóm mới | Biên cuối không thuộc window cũ | TC08 | Đạt |
| Giữ `first_seen`, `last_seen`, `count` | Model và transaction aggregation | TC07–TC08 | Đạt |
| Lưu bền vững | `SQLiteAlertRepository`, WAL, transaction/rollback | TC09 | Đạt |
| Query time/severity/SID/src/dst | `SQLiteAlertRepository.query()` dùng parameterized SQL và AND | TC10 | Đạt |
| Output console/file ngắn gọn | `AlertOutputWriter`: CREATED/UPDATED và JSONL change log | `tests/bt4/test_alert_output.py`, Task 16 | Đạt |

## 2. Module Report

| Yêu cầu PDF | Triển khai | Bằng chứng | Trạng thái |
|---|---|---|---|
| Chọn from/to; không dữ liệu vẫn hợp lệ | `ReportGenerator.generate()` | `tests/bt4/test_report_generator.py` | Đạt |
| Total alert và tổng count sau aggregation | `summarize_overview()` | TC11 | Đạt |
| Phân bố severity | `summarize_overview()` | TC11 | Đạt |
| SID/classtype và Top-N | `summarize_groups()` | TC12 | Đạt |
| Top-N source/destination IP | `summarize_groups()` | TC12 | Đạt |
| Transport/application protocol | `summarize_protocols_and_time()` | TC13 | Đạt |
| Thống kê theo thời gian | Bucket UTC cố định một giờ | TC13 | Đạt |
| Human-readable và JSON nhất quán | Hai renderer dùng cùng `SecurityReport` | TC14 | Đạt |

## 3. Tích hợp và cấu hình

| Yêu cầu PDF | Triển khai/bằng chứng | Trạng thái |
|---|---|---|
| Core Engine chỉ phát Detection Event | `ids/processing_pipeline.py`; test hồi quy so sánh output detect/alert từng byte | Đạt |
| Report chỉ đọc Alert Repository | CLI `--mode report` không yêu cầu PCAP và không dựng Engine | Đạt |
| Severity mapping/minimum | `[severity]` trong `config/alerts.toml` | Đạt |
| Aggregation enabled/window | `[aggregation]` | Đạt |
| Storage path/type | `[storage]` | Đạt |
| Report Top-N | `[report]` | Đạt |
| Không hard-code SID/IP/report result | Input nằm trong fixture; production code nhận model/config/query | Đạt |
| Restart/persistence | TC09 đóng và mở lại SQLite; CLI report đọc DB từ lần chạy alert trước | Đạt |
| Hồi quy Bài 1–3 | Full pytest suite và test byte-equivalence của Task 16 | Đạt |

## 4. Ma trận test case bắt buộc

| Case | Nội dung | Thư mục bằng chứng | Commit riêng |
|---|---|---|---|
| TC01 | Detection hợp lệ → Alert | `../TC01/` | `535e0b1` |
| TC02 | Priority → severity | `../TC02/` | `e86fc47` |
| TC03 | Event thiếu/sai trường | `../TC03/` | `ea57f14` |
| TC04 | Filter severity | `../TC04/` | `ab04abd` |
| TC05 | Suppress SID | `../TC05/` | `05f63f2` |
| TC06 | Hai nhóm độc lập | `../TC06/` | `1d3d83d` |
| TC07 | Lặp trong window | `../TC07/` | `8611dcc` |
| TC08 | Ngoài window | `../TC08/` | `1525bd2` |
| TC09 | Persistence/restart | `../TC09/` | `aad320b` |
| TC10 | Query kết hợp | `../TC10/` | `85187f5` |
| TC11 | Severity statistics | `../TC11/` | `03f89cb` |
| TC12 | Top SID/IP | `../TC12/` | `78feaca` |
| TC13 | Protocol/time | `../TC13/` | `cf89471` |
| TC14 | Text + JSON report | `../TC14/` | `a06ab0d` |

Mỗi thư mục TC chứa README, `result.txt`, input, expected và actual. Các script
`tests/bt4/reproduce_tcXX.py` cho phép tạo lại actual; test
`tests/bt4/test_tcXX_*.py` so sánh actual với expected.

## 5. Kết luận phạm vi

Bài 4 đã đạt đủ 14/14 test bắt buộc và tất cả nhóm yêu cầu trong mục 2–4 của
PDF. Dashboard web, SIEM integration và tự động block traffic cố ý không triển
khai vì PDF xác định chúng nằm ngoài phạm vi.
