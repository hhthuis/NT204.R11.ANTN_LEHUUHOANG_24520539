# Bài 3 — Giai đoạn 1, Task 01: Model và phạm vi

## 1. Phạm vi của task này

Định nghĩa Rule và các điều kiện, EngineInput, FlowContext, MatchResult,
DetectionEvent; ghi rõ cú pháp hỗ trợ và policy lỗi. Mã tại
[ids/engine/models.py](../ids/engine/models.py).

**Tại mốc Task 01** chưa có adapter hoặc suy luận role; Task 02 đã bổ sung hai
phần này, xem mục 7. Chưa có config loader, rule loader/parser/validator/indexer,
matcher, evaluator, detection generator hay nối CLI/pipeline.
Hai task nền tảng chưa hoàn thành case nào trong TC01–TC14. Tên các keyword dưới đây
là phạm vi sẽ triển khai ở task tương ứng, không phải tính năng hiện đã chạy.

## 2. Các model và quan hệ

```text
RuleHeader + Content/Flow/Flags/SizeCondition → Rule

ProcessedEvent bài 2 + FlowContext + buffers → EngineInput
Rule + EngineInput → Matching Engine sau này → MatchResult
Rule + EngineInput + MatchResult → Generator sau này → DetectionEvent
```

| Model | Vai trò |
|---|---|
| PortRange | Port đơn khi start=end; range inclusive; None ở header là any |
| RuleHeader | Action, protocol, IP/port nguồn/đích và direction |
| ContentCondition | Pattern bytes, buffer và các modifier của riêng content đó |
| FlowCondition | Chiều client/server và yêu cầu established/not_established |
| FlagsCondition | Tập TCP flags, mode so khớp và tập flags bỏ qua |
| SizeCondition | Toán tử dsize, giá trị và upper bound nếu có |
| Rule | Header, metadata và các điều kiện; giữ nguyên thứ tự contents |
| FlowContext | Snapshot FlowRecord, direction, establishment và role evidence |
| EngineInput | ProcessedEvent, context và dictionary tên buffer → bytes |
| ContentMatch | Content nào, buffer nào, pattern và span byte [start,end) |
| MatchResult | SID/rev, MATCH/NO_MATCH/SKIPPED, bằng chứng và reason |
| DetectionEvent | Timestamp, SID/rev/msg, 5-tuple, ứng dụng, flow và match info |

Engine dùng lại ProcessedEvent, Endpoint, FlowRecord, FlowDirection và
FlowProtocol của bài 2. Không tạo phiên bản thay thế cho những model này;
không import Scapy. FlowContext/EngineInput sao chép dữ liệu lồng để không sửa
nhầm event hoặc flow của bên gọi. Đây không phải các lớp thuật toán.

Type hints mô tả hợp đồng, **không tự validate mọi giá trị**. Parser & Validator
ở task sau kiểm tra cú pháp, range và tổ hợp điều kiện; Adapter kiểm tra dữ liệu
đầu vào. Không xem việc dựng được dataclass là chứng minh rule text valid.

## 3. Cú pháp sẽ hỗ trợ

| Nhóm | Phạm vi |
|---|---|
| Action | alert |
| Protocol | tcp, udp; thêm ip/any theo ghi chú TC06 dưới đây |
| IP | any, IPv4 đơn, IPv4 CIDR |
| Port | any, single, range start:end inclusive; range mở dùng 0/65535 |
| Direction | ->, <>; chiều đảo đổi cả IP và port |
| Identification | msg, sid, rev bắt buộc |
| Content | Positive content; ASCII, escape, hex trong pipe và mixed ASCII/hex |
| Modifiers | nocase, offset, depth, distance, within |
| Packet/TCP | flags, dsize |
| Flow | to_server, to_client, established, not_established |
| Classification | classtype, priority tùy chọn |

Hỗ trợ cách viết modifier riêng (`content:"ABC"; nocase; offset:0;`) và inline
(`content:"ABC",nocase,offset 0;`), cùng chuyển về ContentCondition. Parser sau
này phải hiểu quotes/escape, không split(';') hoặc cắt comment bên trong chuỗi.

Mục 3 PDF chỉ nêu TCP/UDP nhưng TC06 nhắc IP/TCP/UDP/any. Chốt cho dự án:
`ip` là nhóm chung cho đầu vào IPv4 TCP/UDP đang hỗ trợ; protocol `any` là alias
mở rộng riêng cho TC06. **Protocol any không được coi là cú pháp Snort chuẩn**;
khác với any ở vị trí IP/port. Chưa mở rộng capture/tracker sang ICMP/IPv6.

Không bắt buộc và chưa hỗ trợ: pcre, byte_test/byte_jump, file inspection, TLS,
Lua/plugin, flowbits, negated content, sticky buffers, biến mạng và toàn bộ
cú pháp Snort. Không tự bỏ keyword lạ rồi đánh giá phần rule còn lại.

## 4. Hợp đồng dữ liệu để matcher dùng sau này

- Mặc định content tìm trong buffer `payload`: bytes đầy đủ khôi phục từ raw
  payload của event bài 2; không dùng preview hoặc chuỗi Base64 làm nội dung.
- Model cho phép buffer có tên khác để mở rộng sau; baseline chưa tự match
  decoded URI/body và chưa hỗ trợ sticky buffer keyword.
- Offset/depth tính từ đầu buffer; distance/within tính tương đối với content
  trước trong cùng buffer. Không trộn hai nhóm modifier trên một content.
- Nội dung không có positional modifier được tìm từ đầu buffer. Giữ thứ tự
  content; khi relative matching phải xét các occurrence cần thiết, không mặc
  định chỉ chọn lần xuất hiện đầu.
- Nocase dùng ASCII bytes; offsets theo byte, không theo số ký tự Unicode.
- Dsize dùng packet.payload.length, không dùng captured_length hoặc flow.byte_count.
- FlagsCondition giữ tên flags như dữ liệu normalized: SYN, ACK, FIN, RST...
  Mode exact mặc định; + → all, * → any, ! → none; hỗ trợ ignore mask và flags:0.
- Dsize gồm =, !, <, <=, >, >=, <> exclusive và <=> inclusive, giá trị 0..65535.
- FlowContext.direction là forward/backward. Không tự coi forward là to_server.
  Client/server chưa biết dùng None; role_reason giải thích khi đã xác định.
- Context.established=True/False/None là đã biết established/đã biết chưa
  established/chưa xác định. Khác FlowCondition.established=None: không ràng buộc.
- Context phải ứng với packet hiện tại, không dùng state/counters cuối phiên
  để đánh giá packet trước đó. Cách lấy snapshot và xác định role thuộc Task 02.
- Không có key payload trong buffers khác key payload có giá trị b"".
- DetectionEvent.src/dst là Endpoint chứa IP/port. priority/classtype/flow_id
  có thể null khi chưa có giá trị. Không tạo flow ID giả.
- Matcher không in cảnh báo. Một event được phép match nhiều rule. Detection
  generator ở task sau chỉ dựng DetectionEvent từ match thành công.

## 5. Policy lỗi và trạng thái

| Trường hợp | Policy cho module sẽ triển khai |
|---|---|
| Rule đúng và thuộc subset | valid, đưa vào repository nếu được bật |
| Rule sai cú pháp/kiểu/range/thiếu field bắt buộc | invalid, ghi source/code/reason; tiếp tục rule khác |
| Keyword hoặc feature ngoài subset | unsupported, ghi source/keyword/reason; không kích hoạt rule |
| Header/content không thỏa | NO_MATCH |
| Thỏa tất cả điều kiện | MATCH, kèm match information |
| Thiếu buffer/context cần thiết hoặc hết giới hạn xử lý | SKIPPED, có reason; không tạo DetectionEvent |
| Metadata bắt buộc của event unsafe | Bỏ qua evaluation event và ghi diagnostic |
| Không mở được file/config hoặc ghi output thất bại | Báo lỗi vận hành, không báo phiên chạy thành công |

Không đồng nhất skip_tracking của bài 2 với bỏ tất cả rule; rule không cần flow
có thể đánh giá nếu metadata cần thiết vẫn an toàn. Flow/context chưa biết không
được coi là bằng chứng not_established hoặc to_server.

Chốt policy SID trùng cho repository sau này: trong các rule valid và được bật,
giữ rev cao nhất; nếu cùng SID/rev, giữ bản xuất hiện trước và báo duplicate.
Rule invalid/unsupported không ghi đè bản valid. Enable/disable và giới hạn
kích thước/chi phí sẽ cấu hình ở task cấu hình/loader, chưa viết trong Task 01.

## 6. Export và kiểm tra model

Model có to_dict(): enum thành string, tuple thành array, bytes thành object
Base64+length, datetime có timezone thành UTC microsecond Z. Timestamp thiếu
timezone bị từ chối khi export. Field đơn thiếu dùng null, collections dùng []/{}.
Export tạo dữ liệu tách biệt; FlowRecord dùng exporter bài 2 để giữ duration.

Kiểm tra riêng hợp đồng bằng:

```bash
./venv/bin/python -m pytest tests/bt3/test_models.py -v
```

Các test này không chạy parser, không tìm content và không chứng minh Detection
Generator đã hoạt động. Formal TC01–TC14 sẽ có kết quả riêng ở TEST/BT3/ khi làm
đến module tương ứng.

## 7. Task 02 — Adapter và flow context

API đã có trong [ids/engine/adapter.py](../ids/engine/adapter.py):

```python
from ids.engine.adapter import adapt_event

saved = tracker.track(preprocessed_event)
result = adapt_event(saved, tracker)  # Cùng thread, ngay sau tracking.
if result.engine_input is not None:
    engine_input = result.engine_input
    # Task sau mới đưa engine_input vào evaluator.
# Caller cần giữ result.issues để ghi log, không bỏ qua âm thầm.
```

`AdapterResult.engine_input=None` khi metadata cơ bản unsafe. Payload/context
không khả dụng chỉ làm mất capability tương ứng; issue có code/message.
Không sửa event của bài 2, không thay status/errors cũ hoặc tăng counters.
Adapter không thực hiện tracking lần nữa, không tạo flow giả và không import Scapy.

| Dữ liệu sau adapt | Ý nghĩa |
|---|---|
| engine_input.event.normalized.network/transport | Metadata đã đối chiếu raw IP/port/protocol/flags |
| engine_input.event.normalized.timestamp | Timestamp UTC được đối chiếu raw |
| engine_input.buffers["payload"] | Full payload bytes sau khôi phục Base64; không dùng preview |
| engine_input.event.normalized.payload_length | Độ dài buffer đã xác minh; None khi buffer không khả dụng |
| engine_input.flow.record | Snapshot đầy đủ FlowRecord: state, counters, thời gian, duration |
| engine_input.flow.direction | forward/backward; chưa tự diễn giải thành client/server |
| engine_input.flow.client/server/role_reason | Endpoint và bằng chứng; None nếu chưa biết hoặc mâu thuẫn |
| engine_input.flow.established | True/False/None theo bằng chứng TCP, độc lập với role |

Adapter bổ sung payload_length vào bản sao normalized; khi raw TCP flags thiếu,
thay flags=[] mà normalizer bài 2 tạo ra bằng flags=None trong bản sao engine.
Điều này phân biệt cờ chưa biết với packet thực sự có zero flags. UDP flags=None.
Raw event và output JSONL bài 2 không bị thay đổi.

Payload limit mặc định 1 MiB, thay được bằng tham số max_payload_bytes; đây không
phải một config subsystem mới. Kiểm tra declared length và độ dài chuỗi Base64
trước cấp phát bytes; sai Base64, length mismatch, thiếu hoặc vượt giới hạn thì
không có payload buffer/payload_length và có issue. Không cắt ngắn rồi báo đủ.

FlowTracker.snapshot_for(saved) tra theo key, chỉ trả snapshot của observation
mới nhất trong flow, cùng ID/direction/state và metadata quan sát. Event cũ
không đọc được thống kê mới hơn dù state chưa đổi; flow đã expire/remove/finish
hoặc generation mới cũng không trả context cũ. API dành cho một stream với
packet_id phân biệt các observation, gọi cùng thread ngay sau track(); không
phải cơ chế xác thực chống giả mạo hoặc replay nhiều capture có ID trùng nhau.

Bằng chứng được giữ trong tracker theo vòng đời, không có cache role không
giới hạn riêng ở adapter. Remove/expiry/capacity/finish dọn role và observation;
generation mới bắt đầu lại evidence. Thay đổi role được chuẩn bị trước commit
record để lỗi transition không cập nhật nửa chừng.

| Bằng chứng | Xác định role |
|---|---|
| SYN không ACK/FIN/RST | src là client |
| SYN/ACK không FIN/RST | src là server, kể cả capture bắt đầu ở SYN/ACK |
| HTTP request / response | src là client / server |
| DNS query / response | src là client / server |
| SMTP command / response | src là client / server |
| Port thấp/cao, chỉ ACK, SMTP DATA/MIME, UDP chưa nhận diện | Không đủ bằng chứng |
| Bằng chứng trái ngược trong cùng lifetime | Xóa client/server; giữ unknown tới lifetime mới, có issue |

Application hint chỉ dùng khi protocol/kind normalized giữ đúng identity từ
parser. Đây là nhận diện bảo thủ từ packet đã parse, không xác thực danh tính
client/server và không mô phỏng toàn bộ protocol session.

Establishment: HANDSHAKE=False; đã thấy ESTABLISHED thì giữ True khi CLOSING;
CLOSED/RESET=False; chỉ ACK/FIN giữa phiên chưa có handshake=None; UDP=None.
Role từ HTTP request không tự chứng minh TCP established.

Evidence/log: [TEST/BT3/task02/](../TEST/BT3/task02/README.md). Kiểm thử bằng model
và 7 PCAP có sẵn đi qua pipeline bài 2. Chưa có Flow Matcher nên chưa tính TC08
hoàn thành. Chưa nối Adapter vào CLI/pipeline runtime; đây là bước tích hợp sau.

## 8. Quyết định chốt trước Task 03

| Câu hỏi | Quyết định | Task thực hiện |
|---|---|---|
| Cấu hình engine | File riêng config/engine.toml, nạp bằng ids/engine/config.py; config bài 1–2 giữ nguyên | 03 |
| Path rule trong config | Path tương đối tính theo thư mục chứa file config; file rule do CLI truyền vào tính theo CWD | 03, 16 |
| Kết quả validate | Model RuleParseResult: status, rule (chỉ khi valid), reasons, file/dòng nguồn | 05 |
| Hình dạng lỗi | Load issue và parse/validate reason cùng dạng: code, message, source_file, source_line (+ keyword nếu có) | 03, 05 |
| Rule nhiều dòng | Dòng kết thúc bằng `\` nối với dòng sau; giữ số dòng bắt đầu của rule | 03 |
| Disable rule | Cấp file: loader bỏ qua file enabled=false. Cấp rule: disabled_sids trong config, rule vẫn được parse/báo cáo nhưng repository không kích hoạt | 03, 06 |
| application_protocol chưa nhận diện | Ghi "unknown", không để null | 14 |
| distance âm | Snort cho phép -65535..65535 nên được hỗ trợ. Khi vị trí bắt đầu tìm lùi về trước đầu buffer thì kẹp về 0 — lựa chọn của dự án, tài liệu Snort không nói | 05, 11 |
| distance/within ở content đầu tiên | Hỗ trợ, tính tương đối từ vị trí 0 của buffer — lựa chọn của dự án (tài liệu Snort không nói); thay cho dự kiến cũ là invalid | 05, 11 |
| Không có file rule nào được bật | Loader trả report rỗng; CLI detection báo lỗi vận hành | 03, 16 |

## 9. Task 03 — Engine config và Rule Loader

```python
from ids.engine.config import load_engine_config
from ids.engine.loader import load_rules

config = load_engine_config("config/engine.toml")
report = load_rules(config.rules.files, config.limits)
# report.rules: RuleText(text, source_file, source_line) theo thứ tự file rồi dòng.
# report.issues: LoadIssue(code, message, source_file, source_line).
```

- Loader chỉ bỏ dòng trống và dòng có ký tự khác trắng đầu tiên là `#`. Không cắt
  comment cuối dòng vì `#` có thể nằm trong content. Comment được xác định trước
  khi nối dòng, nên `# alert ... \` không nuốt rule phía sau.
- Dòng kết thúc bằng `\` nối với dòng sau bằng một khoảng trắng; không hỗ trợ cắt
  giữa chuỗi trong dấu nháy. Gặp dòng trống, comment, dòng lỗi UTF-8 hoặc EOF khi
  đang nối thì bỏ rule đó và báo unterminated_continuation tại dòng bắt đầu.
- Mỗi dòng decode UTF-8 riêng; BOM đầu file và CRLF được chấp nhận.
- File tắt chỉ ghi vào files_disabled. File thiếu, không phải file thường hoặc vượt
  max_file_bytes vào files_failed kèm issue. Đọc tối đa max_file_bytes+1 byte.
  Cùng một file (so theo path đã resolve, kể cả symlink) chỉ nạp một lần.
- Rule vượt max_rule_bytes bị bỏ kèm issue. Đạt max_rules thì dừng, truncated=true;
  caller không được coi đó là nạp đầy đủ.
- Loader không kiểm tra cú pháp: include, var hoặc rule sai vẫn chuyển cho parser
  để được báo unsupported/invalid kèm vị trí.

## 10. Task 04 — Parse header

```python
from ids.engine.parser import RuleError, parse_header, split_rule

header_text, options_text = split_rule(rule_text.text)
header = parse_header(header_text)  # RuleHeader, hoặc RuleError(reasons)
```

- split_rule: phần trước `(` đầu tiên là header; rule phải kết thúc bằng `)`.
  Chữ sau `)` (kể cả `# note`) là invalid rule_format — đã chốt mục còn treo
  của Task 05.
- Header đúng 7 field: action protocol src_ip src_port direction dst_ip dst_port.
- Mỗi field được kiểm tra; giữ **tất cả** RuleReason(status, code, message,
  keyword=tên field). Có lý do invalid thì rule invalid, chỉ unsupported thì
  unsupported. File/dòng nguồn gắn ở kết quả parse (Task 05), không ở từng lý do.
- Số (port, prefix CIDR) phải là chữ số ASCII có giới hạn độ dài trước khi đổi
  sang int, vì int() tự chấp nhận ` 80`, `8_0`, `+80` hoặc `²`.
- Parser chỉ ghi nhận `<>`; việc đảo IP và port cùng lúc thuộc matcher (Task 07).

| Field | Hợp lệ | Unsupported | Invalid |
|---|---|---|---|
| action | alert | block, drop, log, pass, react, reject, rewrite, sdrop | từ khác |
| protocol | tcp, udp, ip, any | icmp, tên service (http, dns, smtp...) | từ khác |
| IP | any, IPv4, IPv4/0–32 | `$VAR`, `!`, `[...]`, IPv6 | sai IPv4/prefix |
| port | any, 0–65535, a:b, :b, a: | `$VAR`, `!`, `[...]` | ngoài range, start > end, ký tự lạ |
| direction | ->, <> | — | `<-` và mọi ký hiệu khác |
| Dạng ngắn | — | `alert http (...)`, `alert file (...)` | — |

Đối chiếu tài liệu Snort: danh sách action, protocol ip/icmp/tcp/udp, service
đặt ở vị trí protocol, hai direction `->`/`<>`, các dạng IP và port.

**Lựa chọn của dự án** (tài liệu Snort không quy định):
- Action/protocol phân biệt hoa thường; `ALERT`, `TCP` là invalid.
- CIDR có host bit được chuẩn hóa về network: `10.0.0.5/24` → `10.0.0.0/24`, nên
  vẫn khớp 10.0.0.200 ở matcher.
- Protocol ip/any chỉ nhận port any; port cụ thể là unsupported (không khẳng định
  là sai cú pháp Snort).

## 11. Task 05 — Parse options và validate

```python
from ids.engine.parser import parse_rule

result = parse_rule(rule_text, config.limits)  # RuleText từ loader; không ném lỗi
result.status   # valid / invalid / unsupported
result.rule     # Rule đầy đủ, chỉ khi valid
result.reasons  # RuleReason theo thứ tự header rồi option; file/dòng ở result
result.sid      # giữ khi đọc được, kể cả rule không valid (repository/báo cáo)
```

Hai lớp:

- **parser.py — cú pháp.** split_options tách `kw:value;` theo `;` nằm ngoài
  dấu nháy; trong nháy `\` escape ký tự kế tiếp. Lỗi tách (nháy không đóng, thiếu
  `;`, option rỗng, keyword không hợp lệ) chỉ báo **một** lý do vì phần sau không
  còn tách tin cậy được. Sau đó từng option được giải mã: chuỗi, hex, số, flags,
  dsize. Content inline (`content:"x",nocase,depth 5`) được tách thành các option
  modifier riêng, giống hệt dạng Snort 2 (`content:"x"; nocase; depth:5;`).
- **validator.py — ngữ nghĩa.** Option bắt buộc/trùng, modifier gắn vào content
  đứng trước gần nhất, range và độ dài pattern, xung đột modifier, nhóm flow,
  flags với udp. Chỉ dựng Rule khi không có lý do nào.

| Keyword | Hỗ trợ | Invalid | Unsupported |
|---|---|---|---|
| msg | Chuỗi trong nháy, escape `\"` `\\` `\;` | Không nháy, rỗng, `;`/`"` chưa escape, escape khác | — |
| sid, rev | Số nguyên 1..4294967295; `sid: 1;` có khoảng trắng | Không phải số, 0, âm, thiếu, lặp | — |
| content | ASCII/UTF-8, escape, hex `\|03 04\|` / `\|0304\|`, trộn | Rỗng, hex lẻ/không đóng/rỗng, `;` chưa escape | `content:!`, dài hơn max_content_bytes |
| nocase | Không có giá trị | Có giá trị, không có content trước, lặp | — |
| offset | 0..65535 | > 65535, trộn với distance/within | Âm (Snort cho phép) |
| depth, within | 1..65535 và ≥ độ dài pattern | Ngược lại; trộn nhóm | — |
| distance | -65535..65535 | Ngoài range; trộn nhóm | — |
| content modifier khác | — | Modifier lạ, `depth:5` trong dạng inline | fast_pattern, width, endian |
| flow | to_server, to_client, from_client, from_server, established, not_established | Từ lạ, hai từ cùng nhóm | stateless, no_stream, only_stream, no_frag, only_frag |
| flags | `[+*!]` + chữ FSRPAUCE hoặc `0`, mask sau `,` | Chữ lạ/lặp/thường, `+0`, cờ vừa kiểm vừa bỏ qua, rule udp | — |
| dsize | `[<\|>\|=\|!\|<=\|>=]n`, `a<>b`, `a<=>b`, 0..65535 | Ngoài range, min ≥ max, sai dạng | — |
| classtype | Tên chữ/số/`-`/`_` | Có ký tự khác | — |
| priority | 1..2147483647 | Ngoài range | — |
| Keyword khác | — | — | pcre, byte_test, flowbits, sticky buffer, metadata, reference... |

Theo tài liệu Snort: escape `"` `;` `\`; dạng hex; modifier inline bằng dấu phẩy;
range offset/distance; depth/within ≥ độ dài pattern; offset+within là ví dụ sai;
nhóm flow; chữ cái flags; toán tử dsize; range priority.

**Chính sách/lựa chọn của dự án** (không phải quy định Snort):
- msg/sid/rev bắt buộc (mục 5); Snort mặc định rev=1 và chỉ khuyến nghị có sid.
- Mọi option phải kết thúc bằng `;`; keyword phải chữ thường; escape ngoài
  `\"` `\\` `\;` là invalid; `|` dùng `|7C|`.
- from_client/from_server được hiểu là to_server/to_client (tài liệu mô tả giống nhau).
- Priority **không** suy ra từ classtype vì chưa có bảng classification:
  DetectionEvent.priority là null nếu rule không có priority.
- Content dài hơn max_content_bytes là unsupported: không sai cú pháp, chỉ vượt
  giới hạn cấu hình.
- flags trên rule udp là invalid vì điều kiện không bao giờ thỏa; flow:established
  trên udp vẫn valid, matcher sẽ trả SKIPPED khi không xác định được.
- Keyword ngoài phạm vi (kể cả metadata/reference chỉ mang thông tin) làm cả rule
  unsupported; không bỏ keyword rồi đánh giá phần còn lại.
- Ngữ nghĩa flags `+`/`!` và việc bỏ qua cờ NS sẽ kiểm tra lại trước Task 12;
  Task 05 chỉ lưu mode.

## 12. Task 06 — Rule Repository / Indexer

```python
from ids.engine.repository import RuleRepository

results = [parse_rule(rule, config.limits) for rule in load_report.rules]
repository = RuleRepository(results, config.rules.disabled_sids)
repository.rules                        # Rule đang hoạt động, theo thứ tự nạp
repository.report                       # Số liệu và issue
repository.candidates_for(engine_input) # Rule có thể khớp protocol/port của event
```

**Kích hoạt rule** (nhận RuleParseResult để đếm đủ trạng thái):

| Trường hợp | Xử lý |
|---|---|
| invalid / unsupported | Không kích hoạt; không bao giờ ghi đè rule valid cùng SID |
| SID trong disabled_sids | Không kích hoạt mọi revision; rule vẫn được parse và báo cáo |
| Cùng SID, rev cao hơn | Giữ rev cao nhất ở vị trí nạp của chính nó; bản kia → superseded_revision |
| Cùng SID và rev | Giữ bản xuất hiện trước; bản sau → duplicate_sid |
| SID tắt nhưng không có rule nào (kể cả invalid) mang SID đó | disabled_sid_unknown |
| Rule không valid có rev mới hơn rule đang chạy | inactive_newer_revision (người viết có thể tưởng bản mới đã chạy) |

Với Task 03, yêu cầu bật/tắt rule của PDF mục 4.1 giờ đã đủ: tắt theo file ở
loader, tắt theo SID ở repository. Nếu một file vừa được khai báo tắt vừa được
khai báo bật trong config thì file vẫn được nạp, đường dẫn có mặt trong cả
files_disabled và files_loaded.

**Index.** Bucket theo protocol rule: tcp, udp và ip (gồm cả ip và alias any).
Event TCP tra bucket tcp + ip; UDP tra udp + ip. Trong bucket:

| Rule | Lưu ở | Tra bằng |
|---|---|---|
| Hai port đều any (kể cả `0:65535`) | danh sách any | Luôn trả |
| `->`, port đích cụ thể | map dst | Port đích của event |
| `->`, chỉ port nguồn cụ thể | map src | Port nguồn của event |
| `<>`, có port cụ thể | map both | Cả port nguồn lẫn port đích (vì hai đầu có thể đảo) |

Mỗi map giữ port đơn trong dict và range trong danh sách ngắn. Sau khi gom từ
bucket, candidate được kiểm tra lại cả hai port (và chiều đảo với `<>`) để tập
trả về **bằng đúng** các rule có protocol/port phù hợp: không bỏ sót, không thừa.
Kết quả theo thứ tự nạp, không lặp. IP không đưa vào index; `0.0.0.0/0` và IP
cụ thể đều để header matcher (Task 07) kiểm tra.

## 13. Task 07 — Header matcher và điều phối matcher

```python
from collections import Counter
from ids.engine.matching.matcher import match_rule

calls = Counter()                               # tùy chọn: số lần mỗi stage chạy
result = match_rule(rule, engine_input, calls)  # MatchResult, không in cảnh báo
result.status   # MATCH / NO_MATCH / SKIPPED
result.checks   # stage đã qua, ví dụ ("header:reverse",)
result.stage, result.code, result.failed  # stage quyết định, mã, field sai
```

**Header stage** (matching/header.py) tự kiểm tra protocol, IP và port; không
dựa vào repository vì repository bỏ qua IP.

- Protocol: tcp ↔ TCP, udp ↔ UDP; ip và any áp dụng cho cả hai.
- IP: any, hoặc IP của event nằm trong network của rule (IP đơn = /32). Parser
  đã xóa host bit nên 10.0.0.5/24 được hiểu là 10.0.0.0/24.
- Port: any hoặc start ≤ port ≤ end.
- `->`: phía nguồn của rule so với nguồn của event, phía đích so với đích.
- `<>`: thử chiều thuận; nếu sai thì thử chiều đảo, **đổi đồng thời IP và port**
  của hai đầu. Chỉ đảo IP hoặc chỉ đảo port không khớp. Hai chiều cùng khớp thì
  ghi forward.
- NO_MATCH có code header_mismatch và failed: field sai đầu tiên, với `<>` là
  `forward:<field>` và `reverse:<field>`.

**Kết hợp kết quả các stage** (matching/matcher.py). Thứ tự header → flow →
flags/dsize → content (stage sau thêm ở Task 08–12):

| Tình huống | Kết quả |
|---|---|
| Header sai | NO_MATCH ngay, không stage nào khác chạy |
| Một stage sau sai chắc chắn | NO_MATCH, kể cả khi stage trước bị skip (biết sai thắng chưa biết) |
| Không stage nào sai, có stage skip | SKIPPED với lý do skip đầu tiên |
| Tất cả qua | MATCH kèm checks và bằng chứng content |

Bộ đếm `calls` chỉ tăng khi stage thực sự chạy cho rule đó; Evaluation Engine
(Task 13) dùng lại cho metrics, TC07 dùng để chứng minh content không chạy.

**Tạm thời, gỡ ở Task 12:** rule có điều kiện mà stage tương ứng chưa được viết
(contents, flow, flags, dsize) trả SKIPPED với code stage_not_implemented, không
bao giờ MATCH. Khác SKIPPED do thiếu dữ liệu ở mục 5. Task 12 thêm test bảo đảm
mọi loại điều kiện trong Rule đều có stage.

**Thứ tự test case thay đổi:** TC07 cần content matcher thật để chứng minh header
sai thì content không được chạy, nên làm sau Task 09 (sau TC09) thay vì ngay sau
Task 07.

## 14. Task 08 — Flow matcher

Stage "flow" (matching/flow.py) chạy sau header khi rule có `flow:`. Dữ liệu là
FlowContext của adapter: snapshot Flow Tracker **tại chính gói đó**.

| Điều kiện | Qua khi | Sai khi | Chưa biết (skip) khi |
|---|---|---|---|
| to_server | Nguồn gói = client | Nguồn gói = server | Không context, role chưa biết hoặc mâu thuẫn |
| to_client | Nguồn gói = server | Nguồn gói = client | Như trên |
| established | context.established = True | = False | None (giữa kết nối, UDP, không context) |
| not_established | context.established = False | = True | None |

- Client/server lấy từ bằng chứng role của Task 02 (SYN, SYN/ACK, HTTP/DNS/SMTP
  request/response); không suy từ forward/backward hay port.
- Established theo Task 02: HANDSHAKE = chưa; đã thấy ESTABLISHED thì vẫn
  established khi CLOSING; CLOSED/RESET = không; ACK/FIN giữa phiên chưa thấy
  handshake = chưa biết; UDP = chưa biết.
- Có field sai → fail (flow_mismatch); không sai nhưng có field chưa biết → skip
  (flow_unknown); `failed` liệt kê direction/established tương ứng. Theo mục 13,
  sai chắc chắn ở stage sau vẫn làm rule NO_MATCH dù flow bị skip.
- Check khi qua: `flow:to_server,established`.

## 15. Task 09 — Content và nocase

Stage "content" (matching/content.py) chạy sau flow khi rule có content.

- Buffer: `engine_input.buffers["payload"]`, full payload bytes do adapter khôi
  phục; không tìm trong preview. Không có buffer → skip (buffer_unavailable);
  payload rỗng → content không tìm thấy → NO_MATCH.
- Content không có modifier vị trí được tìm **từ đầu buffer** (theo tài liệu
  Snort), lấy lần xuất hiện đầu. Nhiều content: tất cả phải có, xét theo thứ tự
  khai báo; content đầu tiên không thấy → fail content_not_found, `failed` nêu
  `content #n`.
- nocase: so sánh sau khi hạ chữ hoa ASCII A–Z (bytes.lower()); byte khác,
  kể cả UTF-8 như É/é, giữ nguyên. Vị trí là byte offset.
- Bằng chứng: ContentMatch(content_index, buffer, start, end, pattern) với end
  không tính; check `content:<số content>`.
- **Tạm thời (Task 10–11):** content có offset/depth/distance/within trả skip
  stage_not_implemented, không bỏ qua modifier để báo MATCH; content khác chắc
  chắn không thấy vẫn làm NO_MATCH. (offset/depth đã xử lý ở Task 10, mục 16.)

## 16. Task 10 — offset/depth

Content tuyệt đối (không distance/within) được tìm trong vùng byte:

```text
start = offset            (không có offset → 0)
end   = start + depth     (không có depth → cuối buffer; luôn kẹp ≤ cuối buffer)
match hợp lệ khi start ≤ vị trí đầu và vị trí đầu + len(pattern) ≤ end
```

- depth tính **từ offset**, không từ đầu buffer, theo ví dụ tài liệu Snort
  `content:"|FE|SMB",depth 4,offset 4` (chỉ xét byte 4..7).
- Toàn bộ pattern phải nằm trong vùng: kết thúc đúng tại end thì khớp, vượt 1 byte
  thì không. offset bằng hoặc lớn hơn độ dài buffer → không khớp.
- Trong vùng lấy lần xuất hiện đầu; lần xuất hiện nằm trước offset bị bỏ qua.
- nocase dùng cùng vùng trên buffer đã hạ chữ (độ dài không đổi).
- Parser đã bảo đảm 0 ≤ offset ≤ 65535, depth ≥ độ dài pattern; offset âm là unsupported.
- **Tạm thời (Task 11):** distance/within vẫn trả skip stage_not_implemented.
  (Đã xử lý ở Task 11, mục 17.)

## 17. Task 11 — distance/within

Content có distance hoặc within là **tương đối** với content đứng ngay trước nó
trong rule (kể cả content tuyệt đối):

```text
prev_end = vị trí kết thúc match của content trước (content đầu tiên: 0)
start    = prev_end + distance            (không có distance → 0)
end      = start + within                 (không có within → cuối buffer)
tính chưa kẹp, sau đó kẹp start và end vào [0, độ dài buffer]
```

**within tính từ điểm distance, không từ cuối match trước.** Căn cứ: (1) tài liệu
Snort mô tả distance giống offset và within giống depth, chỉ khác là tương đối;
(2) với cách hiểu ngược lại, ví dụ của chính tài liệu
`content:"ABC"; content:"EFG",distance 1,within 3;` không bao giờ khớp được (EFG 3
byte phải bắt đầu ≥ prev_end+1 và kết thúc ≤ prev_end+3); (3) tài liệu yêu cầu
within ≥ độ dài pattern, không phải ≥ độ dài pattern + distance.

- distance 0 bắt đầu ngay sau match trước: `ABC` hai lần trên `ABCABC` → [0,3) [3,6).
- distance âm (lựa chọn của dự án): vùng được kẹp về byte 0; vùng nằm hoàn toàn
  trước byte 0 không khớp gì.
- **Quay lui:** nếu content i+1 tương đối, các lần xuất hiện sau của content i
  được thử khi chuỗi không hoàn thành. Content i+1 tuyệt đối không phụ thuộc vị trí
  của i nên không cần thử lại. Bằng chứng ContentMatch là vị trí của **chuỗi khớp
  thành công**, có thể là lần xuất hiện sau.
- **Chi phí:** trạng thái thất bại (content, prev_end) được ghi nhớ, nên số lần tìm
  khoảng k·n thay vì nᵏ. Trước khi tìm, kiểm tra sơ bộ: content tuyệt đối phải có
  trong vùng, content tương đối phải có ở đâu đó trong buffer, nếu không → NO_MATCH
  ngay. Giới hạn MAX_SEARCH_STEPS = 10000 lần tìm cho một lần đánh giá rule; vượt
  thì SKIPPED search_limit_exceeded (mục 5). Hằng số này sẽ được đưa vào config khi
  làm CLI/cấu hình (Task 16).
- Hết cơ chế tạm thời cho content; mọi modifier đều được đánh giá.

## 18. Task 12 — flags/dsize

Stage "packet" (matching/packet.py) chạy sau flow, **trước content** (rẻ hơn).
Thứ tự stage cuối cùng: header → flow → packet → content.

**flags** — theo mã nguồn Snort 3 (`src/ips_options/ips_flags.cc`, TcpFlagOption::eval):

```text
cờ_gói = cờ của gói − cờ trong mask (phần sau dấu phẩy)
(không)  cờ_gói == cờ_rule          chỉ đúng các cờ này
+        cờ_rule ⊆ cờ_gói           đủ các cờ này, cờ khác tùy ý
*        cờ_rule ∩ cờ_gói ≠ ∅       ít nhất một
!        cờ_rule ∩ cờ_gói = ∅       không cờ nào
flags:0  cờ_gói == ∅
```

- Câu chữ của trang tài liệu về `+` ("any of the specified bits, plus any others")
  dễ hiểu nhầm thành `*`; mã nguồn xác nhận `+` là "all set".
- Chỉ 8 cờ FIN SYN RST PSH ACK URG ECE CWR được xét; cờ NS mà bài 2 có thể ghi
  nhận nằm ngoài byte cờ của Snort nên bị bỏ qua.
- Gói không phải TCP → NO_MATCH (Snort: không có TCP header thì không khớp).
  Cờ chưa biết (adapter đặt flags=None khi raw thiếu) → SKIPPED, không coi là flags:0.

**dsize** so với `payload_length` mà adapter đã xác minh (độ dài payload buffer),
không dùng captured_length. `=` `!` `<` `<=` `>` `>=` như thông thường; `a<>b` là
a < size < b (không tính biên), `a<=>b` là a ≤ size ≤ b. Áp dụng cho TCP và UDP;
kích thước chưa biết → SKIPPED.

Cả hai cùng có trong rule: field sai → fail packet_mismatch (nêu field), field chưa
biết → skip packet_unknown. Check khi qua, ví dụ `flags:PSH,ACK dsize:5`.

Cơ chế tạm thời stage_not_implemented (mục 13) đã được gỡ. Một test bảo đảm mọi
field điều kiện của Rule đều có stage áp dụng, để điều kiện mới không thể bị bỏ qua
âm thầm.

## 19. Task 13 — Rule Evaluation Engine

```python
from ids.engine.evaluator import Evaluator

evaluator = Evaluator(repository)
result = evaluator.evaluate(engine_input)   # một event
result.matches     # tuple[RuleMatch(rule, result)] — mọi rule MATCH, theo thứ tự nạp
result.skipped     # MatchResult SKIPPED (để chẩn đoán)
evaluator.stats    # EvaluationStats cộng dồn qua mọi event
```

- Luồng mỗi event: repository.candidates_for() → match_rule() cho **từng**
  candidate → giữ **tất cả** MATCH. Không dừng ở match đầu tiên (PDF 4.5); không có
  cấu hình dừng sớm. Rule không phải candidate không bao giờ được matcher chạy.
- Evaluator không in và không ghi gì; Detection Event do detection.py tạo (Task 14).

**Định nghĩa bộ đếm** (dùng thống nhất cho kiểm thử và hiệu năng):

| Bộ đếm | Ý nghĩa |
|---|---|
| events_evaluated | Số EngineInput đưa vào evaluate(); event bị adapter từ chối không tính ở đây (pipeline đếm riêng ở Task 15) |
| events_without_candidates | Event không có rule nào phù hợp protocol/port |
| events_matched | Event có ít nhất một MATCH |
| candidates | Tổng số rule được kiểm tra, mỗi rule tính một lần cho mỗi event |
| matches | Tổng MATCH = số Detection Event sẽ sinh; một event khớp hai rule đóng góp 2 |
| no_matches, skipped | Kết quả còn lại; matches + no_matches + skipped = candidates |
| stage_runs | Số lần mỗi stage của matcher thực sự chạy (header = candidates) |
| skip_reasons | Số SKIPPED theo mã (flow_unknown, packet_unknown, buffer_unavailable, search_limit_exceeded) |

## 20. Task 14 — Detection Event Generator

```python
from ids.engine.detection import detections_for

evaluation = evaluator.evaluate(engine_input)
for detection in detections_for(engine_input, evaluation):  # một DetectionEvent cho mỗi MATCH
    writer.write(detection)                                  # caller ghi; generator không in
```

| Field | Nguồn |
|---|---|
| timestamp | normalized timestamp của gói (UTC, đã được adapter đối chiếu), xuất `...Z` |
| sid, rev, msg | Rule |
| priority, classtype | Rule; null nếu rule không ghi (priority không suy từ classtype) |
| src, dst | IP/port **thật** của gói (nguồn → đích), kể cả khi rule `<>` khớp chiều đảo |
| protocol | TCP / UDP của gói |
| application_protocol | Giao thức ứng dụng parser nhận diện (HTTP/DNS/SMTP), không nhận diện → "unknown" |
| flow_id | ID flow bài 2 gắn cho gói; null nếu gói không được tracking |
| packet_id | Số thứ tự gói trong capture |
| match | MatchResult: các check đã qua và ContentMatch (buffer, start, end, pattern Base64) |
| match_summary | Bản đọc được, ví dụ `content:"../" payload[5:8]`, `flow:to_server`, `flags:SYN dsize:0` |
| schema_version | "1.0" |

- Một event khớp N rule → N DetectionEvent (cùng packet_id/flow_id), theo thứ tự nạp rule.
- Chỉ kết quả MATCH của đúng rule (cùng sid/rev) mới được chuyển thành event.
- match_summary viết pattern theo kiểu content của Snort: ASCII in được giữ nguyên,
  byte khác và các ký tự `" ; \ |` viết dạng `|hex|`, để không bị hiểu nhầm.

## 21. Task 15 — Nối engine vào pipeline

```text
packet → parser → decoder → preprocessor → tracker.track()
                                              │
                                              ├─► EngineRuntime.handle(event, tracker)
                                              │      adapt_event → Evaluator → detections_for
                                              │      → detections.jsonl (writer riêng)
                                              └─► events.jsonl, flows.jsonl (bài 2, không đổi)
```

- `ProcessingPipeline(config, events, flows, engine=None)`: engine được gọi trong
  process() **ngay sau track() của gói đó**, trước khi gói tiếp theo được track —
  đúng hợp đồng của adapter (Task 02). Gọi muộn hơn thì snapshot thuộc trạng thái
  sau, adapter từ chối context (đã có test).
- Không truyền engine → bài 2 chạy y như cũ. Có engine → events.jsonl/flows.jsonl
  vẫn giống từng byte; adapter không sửa event của bài 2.
- `run_processed_pcap(...)` / `run_processed_live(...)` nhận thêm `repository` và
  `detections_path` (phải có cả hai). detections_path được kiểm tra không trùng
  input/output khác trước khi mở bất kỳ file nào. RunResult.detection chứa
  RuntimeSummary.
- RuntimeSummary: events_received (mọi event đưa vào engine), events_rejected
  (adapter thấy metadata không an toàn → không đánh giá), detections_written,
  adapter_issues (theo mã, gồm cả issue không làm mất event như thiếu payload/flow)
  và thống kê của Evaluator (mục 19).
- Lỗi ghi detection không bị nuốt: ngoại lệ lan ra, phiên chạy không báo thành công.

## 22. Task 16 — CLI và cấu hình

`--mode detect` = pipeline bài 2 (`--mode processed`) + Core Engine. Thứ tự trong main():

1. Tham số detect (`--rules`, `--engine-config`, `--detections-output`,
   `--rules-report`) ở mode khác → lỗi.
2. Nạp config bài 2 và engine config; `build_ruleset()`: file trong engine config
   (path theo thư mục config) + `--rules` (path theo thư mục đang đứng), loader →
   parser → repository.
3. Kiểm tra mọi output khác nhau và khác mọi input (PCAP, hai config, mọi file rule).
4. In cảnh báo rule, ghi rules-report nếu có — vẫn **trước** khi mở events/flows/detections.
5. Chạy pipeline, in tổng kết pipeline, rule và detection.

| Tình huống | Xử lý |
|---|---|
| Không có file rule nào được bật | Lỗi vận hành, exit 2 |
| File rule không đọc được / quá lớn | Lỗi vận hành, exit 2 (khác loader: loader chỉ báo issue, CLI không chạy với bộ rule thiếu file) |
| Vượt max_rules (truncated) | Lỗi vận hành, exit 2: không chạy với bộ rule dở dang |
| Rule invalid/unsupported, dòng lỗi UTF-8/nối dòng, SID trùng, SID tắt không tồn tại | `warning:` trên stderr; rule đó không chạy, phần còn lại chạy |

Giới hạn mới trong `[limits]` của engine.toml, truyền xuống engine:

| Khóa | Mặc định | Dùng ở | Vượt giới hạn |
|---|---|---|---|
| max_payload_bytes | 1048576 | adapter | Không có payload buffer (issue payload_limit_exceeded) → rule có content SKIPPED buffer_unavailable |
| max_search_steps | 10000 | content stage | SKIPPED search_limit_exceeded |

rules-report (JSONL): mỗi load issue, mỗi rule đã parse (status, sid, rev, file,
dòng, lý do), mỗi repository issue, và một dòng `summary` (file nạp/tắt, số liệu repository).

## Nguồn đối chiếu

- [PDF bài 3](../Bai-tap-03_Core_Engine_IDS.pdf).
- [Snort content](https://docs.snort.org/rules/options/payload/content),
  [positional modifiers](https://docs.snort.org/rules/options/payload/oddw).
- [Snort flow](https://docs.snort.org/rules/options/non_payload/flow),
  [flags](https://docs.snort.org/rules/options/non_payload/flags),
  [dsize](https://docs.snort.org/rules/options/payload/dsize);
  mã nguồn flags: [snort3 src/ips_options/ips_flags.cc](https://github.com/snort3/snort3/blob/master/src/ips_options/ips_flags.cc).
- [Snort protocol header](https://docs.snort.org/rules/headers/protocols):
  căn cứ để tách alias protocol any của dự án khỏi cú pháp Snort chuẩn.
- [Snort actions](https://docs.snort.org/rules/headers/actions),
  [IP](https://docs.snort.org/rules/headers/ips),
  [ports](https://docs.snort.org/rules/headers/ports),
  [direction](https://docs.snort.org/rules/headers/directions).
- [msg](https://docs.snort.org/rules/options/general/msg),
  [sid](https://docs.snort.org/rules/options/general/sid),
  [rev](https://docs.snort.org/rules/options/general/rev),
  [classtype](https://docs.snort.org/rules/options/general/classtype),
  [priority](https://docs.snort.org/rules/options/general/priority).
