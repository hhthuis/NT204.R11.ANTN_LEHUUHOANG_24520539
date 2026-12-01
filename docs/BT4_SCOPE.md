# Bài 4 — Alert và Report: phạm vi và hợp đồng dữ liệu

## 1. Phạm vi Task 01

Task 01 chỉ định nghĩa dữ liệu mà các thành phần Alert và Report sẽ trao đổi.
Task này chưa có cấu hình TOML, validation `DetectionEvent`, severity mapping,
filtering, aggregation, SQLite, tạo báo cáo, CLI hoặc tích hợp pipeline.

Đầu vào của Alert Module là `ids.engine.models.DetectionEvent` từ Bài 3. Alert
Module không đọc lại packet và không chạy matching lần thứ hai. Report Module
chỉ đọc các `Alert` đã lưu, không phụ thuộc packet, Scapy hoặc Core Engine.

## 2. DetectionEvent mà Alert Module sẽ nhận

Các trường bắt buộc ở biên Alert:

| Trường | Ý nghĩa |
|---|---|
| `timestamp` | Thời điểm detection, phải có timezone |
| `sid`, `rev`, `msg` | Danh tính và mô tả rule |
| `src.ip`, `dst.ip` | Hai đầu giao tiếp theo đúng chiều packet |
| `protocol` | Transport protocol |
| `application_protocol` | Application protocol hoặc `unknown` |
| `match` | Bằng chứng Core Engine đã match |

Các trường hợp lệ khi có giá trị `None`: `priority`, `classtype`, `flow_id` và
`packet_id`. Task 03 mới chịu trách nhiệm kiểm tra dữ liệu thật và trả lý do khi
event bị từ chối.

## 3. Alert

`Alert` là trạng thái hiện tại của một nhóm detection đã được lưu. Các trường
định danh và thống kê bắt buộc gồm:

- `alert_id`: ID duy nhất của nhóm alert.
- `first_seen`, `last_seen`: thời điểm detection đầu tiên và cuối cùng trong nhóm.
- `count`: tổng số detection thuộc nhóm.
- `sid`, `rev`, `msg`, `severity`: metadata của rule và mức nghiêm trọng.
- `src_ip`, `dst_ip`, `protocol`, `application_protocol`: metadata dùng cho
  aggregation, query và report.

`priority` và `classtype` được phép `None`, vì Bài 3 cũng cho phép rule không có
hai trường này. `src_ports`, `dst_ports`, `flow_ids`, `packet_ids` là tuple có
thể rỗng. Chúng lưu các giá trị đã quan sát trong cả nhóm; vì vậy một port hoặc
flow của event đầu tiên không bị hiểu nhầm là đại diện cho mọi detection.

Tất cả model là immutable (`frozen`) để các tầng không vô tình sửa chung một
object. `to_dict()` tạo dữ liệu JSON độc lập, đổi enum thành chuỗi và chuẩn hóa
mọi datetime về UTC dạng `...Z`. Datetime thiếu timezone không được tự đoán.

## 4. Khóa aggregation và cửa sổ thời gian

Khóa nhóm đã chốt:

```text
(sid, rev, src_ip, dst_ip, severity, protocol, application_protocol)
```

Khóa này chứa tối thiểu `SID + src_ip + dst_ip` như đề yêu cầu. `src` và `dst`
có hướng nên hai chiều giao tiếp không tự động bị gom chung. Port và `flow_id`
không nằm trong khóa; các giá trị khác nhau được giữ trong các tuple của Alert.

Aggregation dùng cửa sổ UTC cố định, biểu diễn bởi `AggregationWindow`:

```text
[start, end)
```

`start` được tính vào cửa sổ, `end` không được tính. Ví dụ event đúng
`10:01:00` thuộc `[10:01:00, 10:02:00)`, không thuộc cửa sổ trước. Độ dài cửa
sổ sẽ do Task 02 cấu hình; cách tìm và cập nhật nhóm thuộc Task 07.

## 5. Kết quả xử lý Alert

`AlertProcessingResult` có bốn trạng thái:

| Trạng thái | Ý nghĩa | `alert` |
|---|---|---|
| `created` | Tạo nhóm mới và lưu thành công | Alert vừa tạo |
| `aggregated` | Cập nhật nhóm có sẵn thành công | Alert sau cập nhật |
| `filtered` | Bị policy lọc, không lưu như alert thường | `None` |
| `rejected` | Input không hợp lệ hoặc không xử lý được | `None` |

`code` là lý do dành cho chương trình; `reason` là mô tả cho người đọc. Các
task sau phải bảo đảm không trả `created`/`aggregated` nếu repository chưa lưu
thành công.

## 6. AlertQuery và chính sách chọn dữ liệu

`AlertQuery` chứa `from_time`, `to_time` và các bộ lọc tùy chọn: severity, SID,
source IP, destination IP. Khoảng thời gian là nửa mở `[from_time, to_time)`.

Report chọn nhóm theo policy:

```text
from_time <= alert.first_seen < to_time
```

Vì một nhóm có thể chứa detection xảy ra sau `first_seen`, `total_count` là tổng
`count` của các nhóm được chọn. Nó không được mô tả là số packet/detection xảy
ra chính xác bên trong khoảng report.

## 7. SecurityReport và ý nghĩa số đếm

`SecurityReport` là model chuẩn duy nhất mà Task 15 sẽ dùng để xuất cả text và
JSON. Report luôn có timeframe, `top_n`, tổng quan và các nhóm thống kê theo:

- severity;
- SID và classtype;
- source IP và destination IP;
- transport protocol và application protocol;
- time bucket.

Hai đại lượng được giữ riêng:

- `total_alerts` / `alert_count`: số nhóm Alert.
- `total_count` / `event_count`: tổng số DetectionEvent sau aggregation.

Ví dụ Alert A có `count=5`, Alert B có `count=3` thì `total_alerts=2` và
`total_count=8`. Mỗi `ReportStatistic` cũng có cả `alert_count` và
`event_count`. `TimeBucketStatistic` dùng khoảng `[start, end)` và cùng hai số
đếm. Việc tính toán, xếp hạng và xử lý đồng hạng thuộc Tasks 12–14.

## 8. Quan hệ giữa các model

```text
DetectionEvent
      |
      v
AlertProcessingResult
      |-- created/aggregated --> Alert --> Repository
      `-- filtered/rejected --> code + reason

AlertQuery --> Repository --> tuple[Alert, ...] --> SecurityReport
```

Các model trong Task 01 là hợp đồng chung. Chúng chưa chứng minh TC01–TC14 vì
chưa có thuật toán Alert/Report thực tế.

## 9. Cấu hình Alert và Report

Task 02 thêm `ids.alerts.config` và file mẫu `config/alerts.toml`. Cấu hình được
chia thành năm section:

| Section | Setting | Mặc định | Ý nghĩa |
|---|---|---:|---|
| `severity` | `mapping` | priority 1–4 | Đổi priority thành severity |
| `severity` | `default_severity` | `LOW` | Dùng khi priority thiếu/chưa được map |
| `severity` | `minimum_severity` | `LOW` | Ngưỡng lọc thấp nhất |
| `filtering` | `suppressed_sids` | `[]` | SID không lưu như alert thường |
| `aggregation` | `enabled` | `true` | Bật/tắt gom detection lặp |
| `aggregation` | `window_seconds` | `60` | Độ dài cửa sổ UTC cố định |
| `storage` | `type` | `sqlite` | Backend bền vững của dự án |
| `storage` | `path` | `output/alerts.db` | File database |
| `report` | `top_n` | `10` | Số phần tử tối đa trong bảng Top-N |

Các model cấu hình là immutable. Severity mapping được sao chép thành read-only
mapping và danh sách SID được chuẩn hóa thành `frozenset`. Đường dẫn storage
tương đối trong TOML được giải quyết theo thư mục chứa file cấu hình. Section,
setting, enum, kiểu dữ liệu hoặc giới hạn không hợp lệ đều tạo `ConfigError`;
không âm thầm dùng giá trị mặc định khi người dùng đã nhập sai.

Task 02 mới đọc và kiểm tra policy. Các policy này chỉ bắt đầu tác động đến
DetectionEvent khi Tasks 04, 05, 07, 08 và 11–15 được triển khai.

## 10. Validation và normalization của DetectionEvent

Task 03 đặt `validate_detection()` tại biên giữa Core Engine và Alert Module:

```text
DetectionEvent
      |
      v
validate_detection()
      |-- valid ----> NormalizedDetection
      `-- rejected -> ValidationIssue(field, code, message)
```

Validator kiểm tra timestamp có timezone, SID/revision dương, message không
rỗng, IP và port hợp lệ, protocol TCP/UDP, application protocol không rỗng và
`match` thực sự mang trạng thái `MATCH` của cùng SID/revision. `priority` và
`packet_id` nếu có phải là số nguyên dương; `classtype` và `flow_id` nếu có phải
là text không rỗng. Bốn trường này vẫn hợp lệ khi có giá trị `None`.

`NormalizedDetection` chuẩn hóa timestamp sang UTC, IP bằng `ipaddress`, bỏ
khoảng trắng ngoài của text và đưa transport/application protocol về chữ hoa.
Input `DetectionEvent` không bị sửa. Nếu có nhiều lỗi, kết quả giữ toàn bộ lỗi
theo thứ tự field ổn định; input không phải DetectionEvent cũng bị từ chối bằng
kết quả có cấu trúc thay vì làm pipeline crash.

Task 03 chưa tạo `Alert`, UUID hoặc severity. Vì vậy đây là điều kiện chuẩn bị
cho TC01 và TC03, chưa tự hoàn thành hai test tích hợp đó.

## 11. Priority sang severity

Task 04 thêm `map_priority_to_severity(priority, SeverityConfig)`. Hàm chỉ nhận
priority đã qua Task 03 và trả một `SeverityDecision` gồm:

- priority đầu vào;
- severity cuối cùng;
- nguồn quyết định để có thể kiểm tra lại.

Ba nguồn quyết định là `mapping`, `default_missing_priority` và
`default_unmapped_priority`. Priority có trong mapping dùng đúng severity từ
TOML. Priority `None` hoặc số dương chưa được map dùng `default_severity` đã
cấu hình. Giá trị sai như `0`, số âm, boolean hoặc text không bị coi như trường
hợp thiếu; chúng bị từ chối vì đáng lẽ Task 03 đã chặn trước đó.

`minimum_severity` chưa được áp dụng ở đây. Nó thuộc filtering của Task 05. Vì
vậy Task 04 chỉ quyết định nhãn severity, chưa quyết định alert có được lưu hay
không.

## 12. Lọc theo severity và SID

Task 05 thêm `filter_alert()` sau validation và severity mapping:

```text
NormalizedDetection + SeverityDecision
                 |
                 v
           filter_alert()
                 |-- allowed  -> được đi tiếp đến aggregation/storage
                 `-- filtered -> dừng, có code và reason
```

Thứ tự policy đã chốt:

1. Nếu SID nằm trong `filtering.suppressed_sids`, trả `sid_suppressed`.
2. Nếu severity thấp hơn `severity.minimum_severity`, trả
   `severity_below_minimum`.
3. Các trường hợp còn lại trả `allowed`.

Thứ tự này làm kết quả ổn định khi một detection vừa có SID bị suppression vừa
có severity dưới ngưỡng. So sánh severity dùng thứ tự
`LOW < MEDIUM < HIGH < CRITICAL`; severity bằng đúng minimum vẫn được phép.

Filter chỉ tạo quyết định và không tự ghi dữ liệu. TC04/TC05 chỉ có thể chứng
minh điều kiện “không lưu” sau khi Alert Manager và repository được nối ở Task
08; Task 05 mới kiểm thử đầy đủ policy ở cấp module.

## 13. SQLite Alert Repository

Task 06 dùng một SQLite database để lưu trạng thái hiện tại của từng nhóm
Alert. `alert_id` là primary key. Mỗi row giữ đủ các trường của model Alert;
các tập port, flow ID và packet ID được lưu dưới dạng JSON array trong SQLite.
Timestamp luôn được ghi ở UTC và được dựng lại thành datetime có timezone.

Repository cung cấp:

- `create(alert)`;
- `get(alert_id)`;
- `update(alert)`;
- `delete(alert_id)`;
- `list_all()` và `count()` phục vụ kiểm thử/trạng thái cơ bản;
- `transaction()` dùng `BEGIN IMMEDIATE`, commit toàn bộ khi thành công và
  rollback toàn bộ nếu một thao tác hoặc caller phát sinh lỗi.

Connection chạy autocommit cho thao tác đơn. Aggregation ở Task 07 sẽ đặt bước
tìm nhóm và cập nhật nhóm trong cùng một transaction. Nested transaction bị từ
chối rõ ràng. Repository bật WAL và `synchronous=FULL`; lỗi SQLite được chuyển
thành `AlertRepositoryError` thay vì bị hiểu nhầm là đã lưu thành công.

Task 06 mới có đọc theo ID và liệt kê toàn bộ. Query theo thời gian, severity,
SID và IP vẫn thuộc Task 09.

## 14. Aggregation theo cửa sổ cố định

Task 07 thêm `AlertAggregator`. Với mỗi `NormalizedDetection` đã có severity:

1. Tính cửa sổ UTC cố định `[start, end)` dựa trên Unix epoch.
2. Mở `BEGIN IMMEDIATE`.
3. Tìm Alert có cùng `AlertGroupKey` và `first_seen` trong cửa sổ.
4. Nếu chưa có, tạo Alert mới với UUID và `count=1`.
5. Nếu đã có, cập nhật `count`, min `first_seen`, max `last_seen` và hợp nhất
   các tập port/flow/packet.
6. Commit cả bước tìm và create/update; lỗi ở bất kỳ bước nào sẽ rollback.

Event đến không đúng thứ tự vẫn cập nhật đúng time bounds. Event đúng `end`
thuộc cửa sổ kế tiếp. Khi `aggregation.enabled=false`, mỗi detection luôn tạo
một Alert mới. Repository mở lại vẫn tìm và tiếp tục nhóm cũ.

Metadata rule `msg`, `priority`, `classtype` không nằm trong khóa vì SID/revision
phải đại diện cho cùng một rule. Nếu hai detection cùng khóa có metadata rule
mâu thuẫn, aggregator từ chối merge và rollback thay vì âm thầm chọn một giá
trị. Optional metadata đang `None` có thể được bổ sung từ detection sau.

## 15. Alert Manager

Task 08 thêm điểm vào `AlertManager.handle(event)`:

```text
DetectionEvent
      ↓
validate → severity → filter → aggregate/repository
      ↓
AlertProcessingResult
```

Kết quả `created` và `aggregated` chỉ được trả sau khi SQLite đã ghi thành công.
Event sai trả `rejected` với lý do validation. Event dưới ngưỡng hoặc SID bị
suppression trả `filtered` và không gọi aggregator/repository. Lỗi SQLite trả
`rejected`, code `storage_error`; lỗi merge trả `aggregation_error`. Hai trường
hợp này được đếm thêm trong `processing_failures`, không bị báo nhầm là thành
công và không làm mất transaction rollback.

`AlertManagerSummary` giữ tổng event nhận, số created/aggregated/filtered/
rejected, số lỗi xử lý và bảng đếm reason code được sắp xếp ổn định. Repository
do caller quản lý vòng đời; manager không tự đóng database dùng chung.

## 16. Truy vấn Alert

Task 09 hiện thực `SQLiteAlertRepository.query(AlertQuery)`. Mỗi query bắt buộc
có khoảng thời gian; repository chọn Alert theo:

```text
from_time <= alert.first_seen < to_time
```

Đây là khoảng nửa mở nên Alert đúng `to_time` không thuộc kết quả. Các mốc có
timezone được đổi sang UTC trước khi truy vấn; mốc naive hoặc khoảng rỗng/ngược
bị từ chối bằng `AlertQueryError`.

Các điều kiện tùy chọn gồm một hoặc nhiều severity, một hoặc nhiều SID, source
IP và destination IP. Nếu có nhiều điều kiện, tất cả được nối bằng `AND`; tuple
rỗng nghĩa là không lọc theo trường đó. IP được chuẩn hóa bằng `ipaddress`, vì
vậy IPv6 viết đầy đủ vẫn khớp địa chỉ dạng rút gọn đã lưu. Severity, SID và IP
sai kiểu/giá trị bị chặn trước khi SQLite được gọi.

SQL dùng placeholder cho toàn bộ giá trị đầu vào. Kết quả luôn sắp theo
`first_seen ASC, alert_id ASC`, giúp test và report sau này có thứ tự ổn định.
Task này chỉ trả các Alert đã lưu; serialize output và sinh report thuộc các
task kế tiếp.

## 17. Alert Output

Task 10 thêm `AlertOutputWriter` để xuất kết quả thành công của Alert Manager:

```text
AlertProcessingResult
         |
         |-- created    -> action = created
         |-- aggregated -> action = updated
         `-- filtered/rejected -> không sinh dòng Alert
                         |
                         +--> JSONL file
                         `--> concise console line
```

Mỗi JSONL record gồm action, alert ID, time bounds, count, severity, SID,
message, source/destination và protocol. Timestamp được serialize UTC. Console
hiện rõ `[CREATED]` hoặc `[UPDATED]`; writer có thể ghi file, console hoặc cả
hai và không đóng console do caller sở hữu.

File output là **change log**: một `alert_id` có thể có dòng `created` rồi nhiều
dòng `updated`. Nó không phải bảng trạng thái và không được dùng để cộng report,
vì các dòng cũ chứa count trước khi cập nhật. SQLite repository vẫn chỉ chứa
trạng thái hiện tại của mỗi nhóm và là nguồn dữ liệu của Report Module.

Writer hỗ trợ tạo mới hoặc append file. Lỗi mở, ghi, flush hoặc đóng file được
chuyển thành `AlertOutputError`; caller không được xem thao tác đó là thành
công. Hợp đồng processing không nhất quán cũng bị từ chối thay vì xuất dữ liệu
sai.

## 18. Report Generator và khoảng thời gian

Task 11 thêm `ReportGenerator.generate(AlertQuery)`. Generator không đọc packet,
Detection Event hay Alert change log; nó gọi repository để lấy trạng thái hiện
tại của các nhóm Alert:

```text
AlertQuery + ReportConfig
            |
            v
SQLiteAlertRepository.query()
            |
            v
SecurityReport envelope
```

Period tiếp tục dùng policy `from_time <= first_seen < to_time` cùng các filter
tùy chọn của `AlertQuery`. Timestamp period và `generated_at` được chuẩn hóa
sang UTC. Clock được inject để kiểm thử tái lập được; clock sai hoặc thất bại
trả `ReportGenerationError`.

Ở bước nền này, report đã giữ `top_n`, `total_alerts` là số nhóm được chọn và
`total_count` là tổng `Alert.count` của các nhóm đó. Nếu không có dữ liệu, hai
giá trị bằng 0 và mọi collection thống kê là tuple rỗng; đây vẫn là một
`SecurityReport` hợp lệ. Severity distribution được triển khai ở Task 12, các
bảng Top-N ở Task 13, protocol/time ở Task 14.

Lỗi query hoặc repository phải truyền ra caller, không được đổi thành report
rỗng vì như vậy sẽ che giấu lỗi lưu trữ. Generator không đóng repository do
caller sở hữu.

## 19. Tổng quan và phân bố severity

Task 12 thêm `summarize_overview()` trong `ids/reports/statistics.py`. Hàm nhận
các Alert hiện tại đã được repository chọn và tính hai loại số đếm:

```text
total_alerts = số nhóm Alert
total_count  = tổng Alert.count của các nhóm
```

Mỗi `ReportStatistic` severity cũng có `alert_count` và `event_count` theo đúng
hai ý nghĩa trên. Ví dụ hai nhóm HIGH có count 3 và 4 tạo thống kê
`HIGH(alert_count=2, event_count=7)`.

Distribution chỉ chứa severity có dữ liệu và luôn theo thứ tự
`CRITICAL, HIGH, MEDIUM, LOW`; vì vậy output không phụ thuộc thứ tự row SQLite.
Không có Alert trả totals bằng 0 và tuple distribution rỗng. Alert có count
không phải số nguyên dương hoặc severity sai hợp đồng bị từ chối bằng
`ReportStatisticsError`, tránh xuất báo cáo có số liệu không đáng tin.

`ReportGenerator` dùng overview này sau repository query, nên Alert ngoài
period hoặc không khớp filter không tham gia bất kỳ tổng hay distribution nào.
TC11 kiểm tra độc lập tổng và severity distribution bằng fixture lưu trong
`TEST/BT3/BT4/TC11`.

## 20. SID, classtype và Top-N IP

Task 13 thêm `summarize_groups(alerts, top_n)`. Kết quả gồm bảng đầy đủ theo SID
và classtype, cùng Top-N SID, classtype, source IP và destination IP. Mỗi dòng
tiếp tục giữ cả `alert_count` và `event_count`.

Chính sách ranking thống nhất:

1. `alert_count` giảm dần;
2. nếu bằng nhau, khóa tăng dần.

SID được so sánh như số nguyên; IP được parse rồi so sánh theo version và giá
trị địa chỉ, nên `192.0.2.2` đứng trước `192.0.2.10`. Classtype so sánh theo
text. `event_count` được báo cáo nhưng không tham gia ranking, đúng chính sách
đã chốt trong kế hoạch. `top_n` lấy từ cấu hình report và phải là số nguyên
dương.

Alert có `classtype=None` được đưa vào nhóm `UNCLASSIFIED`, không bị âm thầm bỏ
khỏi thống kê. SID/IP/classtype sai hợp đồng trả `ReportStatisticsError`.
`ReportGenerator` chỉ thống kê tập Alert đã qua query period/filter, rồi ghi sáu
collection tương ứng vào `SecurityReport`. TC12 kiểm tra Top-N SID và hai hướng
IP bằng fixture độc lập.

## 21. Protocol và thống kê theo thời gian

Task 14 thêm `summarize_protocols_and_time()`. Transport protocol và application
protocol được chuẩn hóa uppercase, nhóm theo key và sắp alphabet. Mỗi dòng vẫn
có số nhóm Alert và tổng count. Transport hiện chấp nhận TCP/UDP đúng phạm vi
pipeline; protocol hoặc application protocol rỗng/sai bị từ chối.

Thống kê thời gian dùng bucket UTC cố định một giờ theo `Alert.first_seen`:

```text
[03:00:00, 04:00:00)
[04:00:00, 05:00:00)
```

Alert đúng 04:00 thuộc bucket thứ hai. Timestamp có offset được đổi UTC trước
khi xếp bucket. Chỉ bucket có dữ liệu được xuất và được sắp theo start tăng dần.
Nếu period bắt đầu/kết thúc giữa giờ, biên bucket vẫn là đầu giờ UTC; tuy nhiên
chỉ Alert đã qua repository query mới được đếm.

`event_count` của bucket là tổng count đầy đủ của các nhóm được chọn theo
first_seen, giống policy tổng quan; nó không khẳng định mọi detection con xảy
ra trong đúng giờ đó. `ReportGenerator` ghi transport/application distributions
và time buckets vào `SecurityReport`. TC13 kiểm tra các bảng này bằng fixture
độc lập.

## 22. Text và JSON Report

Task 15 thêm `ids/reports/output.py`. Cả hai renderer nhận cùng một
`SecurityReport`; text cũng lấy dữ liệu qua `report.to_dict()` thay vì tự tính
lại, nên không có thuật toán thống kê thứ hai dễ gây lệch số liệu.

JSON là document UTF-8 đầy đủ, giữ schema, period, overview và mọi collection
thống kê. Text có header, generated time, period end-exclusive, selection
policy, Top-N, overview và các section severity, SID, classtype, Top-N, protocol
và time bucket. Collection rỗng được hiển thị `(none)` thay vì làm renderer
crash hoặc bỏ mất section.

`write_report_files()` ghi một file `.json` machine-readable và một file `.txt`
human-readable. Hai path phải khác nhau, kể cả hardlink đang tồn tại. Thư mục
cha được tạo tự động, output dùng UTF-8 và được ghi đè cho mỗi lần sinh report.
Lỗi serialize hoặc I/O trả `ReportOutputError`; sai kiểu public API vẫn là
`TypeError`. Key thống kê được JSON-escape khi đưa vào text để control character
không thể chèn thêm dòng giả.

TC14 sinh hai file từ một report thực, so sánh chính xác với expected JSON/text
và kiểm tra tính nhất quán của các số liệu bắt buộc.

## 23. Tích hợp pipeline và CLI

Task 16 nối Bài 4 sau Core Engine mà không đổi trách nhiệm của các module trước:

```text
ProcessedEvent + Flow snapshot
            |
            v
Core Engine -> DetectionEvent JSONL
            |
            v
AlertManager -> SQLite current state
            |
            `-> Alert created/updated JSONL (+ console tùy chọn)
```

`EngineRuntime.handle()` vẫn chịu trách nhiệm evaluation và ghi DetectionEvent,
đồng thời trả tuple detections. `ProcessingPipeline` chuyển từng detection đó
cho `AlertManager`; Core Engine không import hay biết thuật toán Alert. Kết quả
Alert chỉ được xuất sau khi manager đã xử lý storage. Event filtered/rejected
không tạo dòng Alert, nhưng được giữ trong summary.

CLI có thêm hai mode:

```bash
python main.py --mode alert --pcap input.pcap \
  --rules rules/local.rules --alert-config config/alerts.toml \
  --output output/events.jsonl --flows-output output/flows.jsonl \
  --detections-output output/detections.jsonl \
  --alerts-output output/alerts.jsonl --alerts-console

python main.py --mode report --alert-config config/alerts.toml \
  --report-from 2026-12-01T00:00:00Z \
  --report-to 2026-12-02T00:00:00Z \
  --report-json output/security-report.json \
  --report-text output/security-report.txt
```

Report mode không cần PCAP/interface và không chạy parser/engine. Nó yêu cầu
repository đã tồn tại để tránh âm thầm tạo database rỗng. Query CLI hỗ trợ lặp
`--report-severity`, `--report-sid` và lọc source/destination IP. Timestamp phải
có timezone.

Mọi input/config/output/database path được kiểm tra alias, symlink/hardlink và
directory trước khi truncate output. Flags Alert/Report bị từ chối ở mode sai.
Kiểm thử hồi quy so sánh byte event, flow và detection giữa detect/alert mode;
bật Bài 4 không thay đổi output của Bài 2–3.
