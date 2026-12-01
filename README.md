# Hệ thống IDS: Packet Parser, Flow Tracker, Core Engine, Alert & Report

Module bắt packet trực tiếp từ network interface hoặc đọc packet từ file PCAP,
phân tích IPv4, TCP, UDP, HTTP/1.x, DNS và SMTP, sau đó chuyển mỗi packet thành
một event chuẩn hóa và ghi ra file JSON Lines. Cấu trúc event được thiết kế để
các module IDS phía sau không cần truy cập trực tiếp đối tượng packet của Scapy.

Bài tập 2 bổ sung Decoder → Preprocessor → Flow Tracker, cấu hình TOML,
ProcessedEvent và flow summary JSONL. CLI `--mode processed` chạy pipeline này
cho PCAP hoặc interface; mode mặc định `parser` chạy bài 1.

Bài tập 3 bổ sung Core Engine đọc Snort rule và sinh `DetectionEvent`. Bài tập 4
chuyển các detection thành Alert có severity, filtering, aggregation và lưu bền
vững trong SQLite; Report Module truy vấn repository để sinh báo cáo text và
JSON. CLI `--mode alert` chạy xuyên suốt Bài 1–4, còn `--mode report` chỉ đọc
repository và không cần PCAP.

**Bài 1–2:** Task 01–17 bài 2 đã triển khai; bài 1 đạt 12/12 case bắt buộc,
bài 2 đạt T01–T14 (14/14). Suite tại mốc hoàn thành bài 2 **838 passed**. Task 17 có 13 lần chạy
CLI PCAP với 93 events/21 summaries; live được kiểm thử mô phỏng, chưa có
bằng chứng capture thật trong task này. Xem [kết quả Task 17](TEST/lab02/task17/README.md).
Các mục theo task bên dưới ghi kết quả tại thời điểm hoàn thành từng task;
những ghi chú “chưa nối CLI” trong task cũ mô tả trạng thái khi đó.

**Bài 3–4:** Core Engine đạt 14/14 test case bắt buộc; Alert & Report đạt
TC01–TC14 (14/14). Sau Task 17, toàn bộ project đạt **1655 passed**, riêng suite
Bài 4 đạt **279 passed**. Xem [bảng đối chiếu Bài 4](TEST/BT3/BT4/task17/BT4_REQUIREMENTS_AUDIT.md)
và [log tổng kiểm thử](TEST/BT3/BT4/task17/README.md).

### Khai báo sử dụng công cụ AI — Bài 3

| Công cụ | Mục đích | Phần liên quan |
|---|---|---|
| Claude Code (Claude Opus 5.5) | Rà soát thiết kế, viết mã nguồn, viết kiểm thử, tạo bằng chứng kiểm thử và tài liệu | Mục 8–9 trong docs/BT3_SCOPE.md; ids/engine/config.py, ids/engine/loader.py, config/engine.toml, rules/local.rules; tests/bt3/test_engine_config.py, tests/bt3/test_loader.py, tests/bt3/reproduce_tc01.py, tests/bt3/test_tc01_rule_loading.py; TEST/BT3/task03/, TEST/BT3/TC01/; các mục README của Task 03 và TC01 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 04 | ids/engine/parser.py, RuleReason trong ids/engine/models.py, tests/bt3/test_parser_header.py, TEST/BT3/task04/, mục 10 docs/BT3_SCOPE.md, mục README Task 04 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC04 | tests/bt3/reproduce_tc04.py, tests/bt3/test_tc04_header_parsing.py, TEST/BT3/TC04/, mục README TC04 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 05 | ids/engine/parser.py (phần options), ids/engine/validator.py, RuleParseResult trong ids/engine/models.py, max_content_bytes trong ids/engine/config.py và config/engine.toml, tests/bt3/test_parser_options.py, TEST/BT3/task05/, mục 8 và 11 docs/BT3_SCOPE.md, mục README Task 05 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC02 | tests/bt3/rule_case_support.py, tests/bt3/reproduce_tc02.py, tests/bt3/test_tc02_invalid_rules.py, TEST/BT3/TC02/, mục README TC02 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC03 | tests/bt3/reproduce_tc03.py, tests/bt3/test_tc03_unsupported_rules.py, TEST/BT3/TC03/, mục README TC03 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 06 | ids/engine/repository.py, tests/bt3/engine_support.py, tests/bt3/test_repository.py, TEST/BT3/task06/, mục 12 docs/BT3_SCOPE.md, mục README Task 06 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC06 | tests/bt3/reproduce_tc06.py, tests/bt3/test_tc06_indexer.py, TEST/BT3/TC06/, mục README TC06 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 07 | ids/engine/matching/ (__init__.py, stage.py, header.py, matcher.py), field mới của MatchResult trong ids/engine/models.py, tests/bt3/test_header_matcher.py, TEST/BT3/task07/, mục 13 docs/BT3_SCOPE.md, mục README Task 07 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC05 | tests/bt3/reproduce_tc05.py, tests/bt3/test_tc05_direction.py, TEST/BT3/TC05/, mục README TC05 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 08 | ids/engine/matching/flow.py, đăng ký stage trong ids/engine/matching/matcher.py, tracker/http trong tests/bt3/engine_support.py, tests/bt3/test_flow_matcher.py, TEST/BT3/task08/, mục 14 docs/BT3_SCOPE.md, mục README Task 08 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC08 | tests/bt3/generate_tc08_pcap.py, tests/bt3/reproduce_tc08.py, tests/bt3/test_tc08_flow.py, TEST/BT3/TC08/ (gồm input.pcap), mục README TC08 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 09 | ids/engine/matching/content.py, đăng ký stage trong ids/engine/matching/matcher.py, tests/bt3/test_content_matcher.py, chỉnh hai test trong tests/bt3/test_header_matcher.py và tests/bt3/test_flow_matcher.py, TEST/BT3/task09/, mục 15 docs/BT3_SCOPE.md, mục README Task 09 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC09 | tests/bt3/reproduce_tc09.py, tests/bt3/test_tc09_nocase.py, TEST/BT3/TC09/, mục README TC09 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC07 | tests/bt3/reproduce_tc07.py, tests/bt3/test_tc07_header_mismatch.py, TEST/BT3/TC07/, mục README TC07 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 10 | offset/depth trong ids/engine/matching/content.py, tests/bt3/test_offset_depth.py, chỉnh một test trong tests/bt3/test_content_matcher.py, TEST/BT3/task10/, mục 16 docs/BT3_SCOPE.md, mục README Task 10 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC10 | tests/bt3/reproduce_tc10.py, tests/bt3/test_tc10_offset_depth.py, TEST/BT3/TC10/, mục README TC10 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 11 | ids/engine/matching/content.py (vùng tương đối, quay lui, giới hạn), tests/bt3/test_distance_within.py, chỉnh một test trong tests/bt3/test_content_matcher.py, TEST/BT3/task11/, mục 17 docs/BT3_SCOPE.md, mục README Task 11 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC11 | tests/bt3/reproduce_tc11.py, tests/bt3/test_tc11_distance_within.py, TEST/BT3/TC11/, mục README TC11 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 12 | ids/engine/matching/packet.py, ids/engine/matching/matcher.py (stage packet, gỡ cơ chế tạm thời), tests/bt3/test_packet_matcher.py, chỉnh test trong tests/bt3/test_header_matcher.py và tests/bt3/test_flow_matcher.py, TEST/BT3/task12/, mục 18 docs/BT3_SCOPE.md, mục README Task 12 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC12 | tests/bt3/reproduce_tc12.py, tests/bt3/test_tc12_flags_dsize.py, TEST/BT3/TC12/, mục README TC12 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 13 | ids/engine/evaluator.py, tests/bt3/test_evaluator.py, TEST/BT3/task13/, mục 19 docs/BT3_SCOPE.md, mục README Task 13 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 14 | ids/engine/detection.py, field match_summary trong ids/engine/models.py, tests/bt3/test_detection.py, TEST/BT3/task14/, mục 20 docs/BT3_SCOPE.md, mục README Task 14 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC13 | tests/bt3/reproduce_tc13.py, tests/bt3/test_tc13_multiple_matches.py, TEST/BT3/TC13/, dòng `!TEST/BT3/**/*.jsonl` trong .gitignore, mục README TC13 |
| Claude Code (Claude Opus 5.5) | Như trên, cho TC14 | tests/bt3/generate_tc14_pcap.py, tests/bt3/reproduce_tc14.py, tests/bt3/test_tc14_detection_event.py, TEST/BT3/TC14/ (gồm input.pcap), mục README TC14 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 15 | ids/engine/runtime.py, tham số engine trong ids/processing_pipeline.py, repository/detections_path trong ids/cli.py, tests/bt3/test_engine_runtime.py, TEST/BT3/task15/, mục 21 docs/BT3_SCOPE.md, mục README Task 15 |
| Claude Code (Claude Opus 5.5) | Như trên, cho Task 16 | ids/engine/ruleset.py, mode detect trong ids/cli.py, giới hạn mới trong ids/engine/config.py và config/engine.toml, tham số giới hạn trong ids/engine/runtime.py, evaluator.py, matching/matcher.py, matching/content.py, tests/bt3/test_cli_detect.py, TEST/BT3/task16/, mục 22 docs/BT3_SCOPE.md, mục "Phát hiện bằng Snort rule" và Task 16 trong README |

Nhóm đã chốt các quyết định thiết kế và kiểm tra kết quả trước khi commit. Bảng
này được cập nhật khi các task sau có sử dụng AI.

### Khai báo sử dụng công cụ AI — Bài 4

| Công cụ | Mục đích | Phần liên quan |
|---|---|---|
| OpenAI Codex | Hỗ trợ phân tích yêu cầu PDF, thiết kế hợp đồng dữ liệu, triển khai/review mã, viết kiểm thử và tài liệu; người thực hiện chạy kiểm thử, kiểm tra kết quả và chịu trách nhiệm giải thích mã nguồn | `ids/alerts/`, `ids/reports/`, phần tích hợp trong `ids/processing_pipeline.py` và `ids/cli.py`, `config/alerts.toml`, `tests/bt4/`, `TEST/BT3/BT4/`, `docs/BT4_SCOPE.md` và các mục Bài 4 trong README |

Không dùng AI để thay thế việc chạy test hoặc tạo kết quả mong đợi tại runtime;
các expected artifact được lưu riêng và được so sánh với output thực tế. Dữ liệu
SID, IP và kết quả report không bị hard-code trong mã chương trình.

### Bài 3 — Giai đoạn 1, Task 01: Model và phạm vi

- Tạo `ids/engine/models.py`: Rule/các điều kiện, EngineInput, FlowContext,
  MatchResult và DetectionEvent. Tái sử dụng model bài 1–2, export JSON giữ
  binary bằng Base64 và thời gian UTC.
- [Phạm vi và policy lỗi](docs/BT3_SCOPE.md) ghi rõ cú pháp sẽ hỗ trợ và hợp đồng
  giữa các module. Task này chưa viết config, adapter, parser, matcher hoặc CLI.
- Chỉ kiểm thử hợp đồng model; các case bắt buộc TC01–TC14 bài 3 chưa triển khai.
  Chạy: `./venv/bin/python -m pytest tests/bt3/test_models.py -v`.
  Kết quả: **5 passed**; toàn bộ suite **843 passed**. Log tại
  [TEST/BT3/task01/](TEST/BT3/task01/README.md).
  Bước tiếp theo: Task 02 — Adapter và flow context.

### Bài 3 — Giai đoạn 1, Task 02: Adapter và flow context

- `ids/engine/adapter.py`: adapt_event() lấy normalized metadata, đối chiếu với
  raw event, khôi phục full payload bytes và tạo EngineInput. Lỗi metadata trả
  input=None; payload/context thiếu chỉ mất capability đó, kèm issues.
- `ids/flows/roles.py`: bằng chứng SYN/SYN-ACK, HTTP/DNS/SMTP request/response
  để nhận diện client/server; không đoán theo port hoặc forward. Mâu thuẫn giữ
  unknown đến generation mới. Establishment được giữ khi TCP chuyển CLOSING.
- `FlowTracker.snapshot_for(event)` trả state/statistics đúng observation; từ
  chối event cũ/final context. Role/observation được dọn khi flow rời bảng.
- Adapter không import Scapy, không gọi parser/tracker lần nữa và không sửa
  output bài 2. API sẵn sàng để evaluator dùng sau; chưa nối CLI/detection.
- 7 PCAP replay tạo 26 EngineInput/25 contexts. Có kiểm thử metadata/payload lỗi,
  role unknown/conflict, stale snapshot, lifecycle cleanup và Scapy-free import.
  Kết quả Task 02: **51 passed**; toàn bộ suite hiện tại **894 passed**.
  [Tài liệu và log Task 02](TEST/BT3/task02/README.md),
  [interface](docs/BT3_SCOPE.md#7-task-02--adapter-và-flow-context).
- Bước tiếp theo: Task 03 — Rule Loader. Formal TC01–TC14 bài 3 vẫn 0/14.

### Bài 3 — Giai đoạn 2, Task 03: Engine config và Rule Loader

- `ids/engine/config.py` + `config/engine.toml`: danh sách file rule có
  enabled, disabled_sids và giới hạn file/rule. Path tương đối tính theo thư mục
  file config. Key lạ hoặc sai kiểu bị từ chối như config bài 2.
- `ids/engine/loader.py`: load_rules() đọc một/nhiều file theo thứ tự, bỏ dòng
  trống và comment, nối dòng kết thúc bằng `\`, giữ file/dòng nguồn. Lỗi file
  hoặc dòng thành issue, các file/dòng khác vẫn nạp. Chưa parse cú pháp.
- `rules/local.rules` tạo sẵn, chưa có rule.
- Kết quả: **41 passed**; toàn bộ suite **935 passed**.
  [Log Task 03](TEST/BT3/task03/README.md), [chi tiết](docs/BT3_SCOPE.md#9-task-03--engine-config-và-rule-loader).
- Bước tiếp theo: TC01, sau đó Task 04 — Parse header.

### Bài 3 — TC01 Rule loading

- Hai file rule thật cùng một file bị tắt và một file không tồn tại. Có comment,
  dòng trống, rule nối dòng, `#` trong content, BOM/CRLF và dòng lỗi UTF-8.
- 7 rule đi sang parser đúng thứ tự, có file/dòng nguồn; actual.json khớp toàn
  bộ expected.json. Toàn bộ suite **936 passed**.
  [Bằng chứng TC01](TEST/BT3/TC01/README.md). Formal TC bài 3: **1/14**.
- Bước tiếp theo: Task 04 — Parse header.

### Bài 3 — Giai đoạn 2, Task 04: Parse header

- `ids/engine/parser.py`: split_rule() tách header và options; parse_header()
  tạo RuleHeader từ 7 field. Hỗ trợ alert; tcp/udp/ip/any; IP any/IPv4/CIDR;
  port any/đơn/range; `->` và `<>`.
- Lỗi được báo bằng RuleReason (status, code, message, field) và giữ tất cả lý
  do; cú pháp Snort ngoài phạm vi là unsupported, sai cú pháp là invalid.
- Kết quả: **71 passed**; toàn bộ suite **1008 passed**.
  [Log Task 04](TEST/BT3/task04/README.md), [chi tiết](docs/BT3_SCOPE.md#10-task-04--parse-header).
- Bước tiếp theo: TC04, sau đó Task 05 — Parse options và validate.

### Bài 3 — TC04 Header parsing

- 11 rule trong file .rules đi qua loader → split_rule → parse_header: 6 header
  hợp lệ (any, IP đơn, CIDR, port đơn, range đóng/mở, `->`/`<>`, TCP/UDP) và 5
  header âm (IP/CIDR/port/direction sai, biến và list).
- RuleHeader và lý do lỗi khớp expected.json. Toàn bộ suite **1009 passed**.
  [Bằng chứng TC04](TEST/BT3/TC04/README.md). Formal TC bài 3: **2/14**.
- Bước tiếp theo: Task 05 — Parse options và validate.

### Bài 3 — Giai đoạn 2, Task 05: Parse options và validate

- `ids/engine/parser.py`: parse_rule() nhận rule từ loader, tách option theo `;`
  ngoài dấu nháy, giải mã msg/sid/rev, content (ASCII, escape, hex, inline
  modifier), flow, flags, dsize, classtype, priority. Không bao giờ ném lỗi ra ngoài.
- `ids/engine/validator.py`: kiểm tra option bắt buộc/trùng, modifier thuộc
  content nào, depth/within ≥ pattern, không trộn offset/depth với distance/within,
  nhóm flow; chỉ tạo Rule khi không có lý do lỗi.
- RuleParseResult: status valid/invalid/unsupported, Rule (khi valid), lý do,
  file/dòng, sid. Keyword ngoài phạm vi làm cả rule unsupported.
- Thêm max_content_bytes vào config. distance/within ở content đầu được hỗ trợ
  (tính từ vị trí 0) thay vì invalid như dự kiến cũ.
- Kết quả: **135 passed**; toàn bộ suite **1144 passed**.
  [Log Task 05](TEST/BT3/task05/README.md), [chi tiết](docs/BT3_SCOPE.md#11-task-05--parse-options-và-validate).
- Bước tiếp theo: TC02 và TC03, sau đó Task 06 — Repository/Indexer.

### Bài 3 — TC02 Rule sai cú pháp

- 9 rule sai (nháy không đóng, `;` chưa escape, sid không phải số, offset+within,
  depth ngắn hơn pattern, hex lẻ, hai hướng flow, dsize quá lớn, thiếu rev) nằm
  giữa 2 rule đúng. Mỗi rule sai là invalid kèm file:dòng và mã lỗi; rule đúng
  cuối file vẫn được parse. Toàn bộ suite **1145 passed**.
  [Bằng chứng TC02](TEST/BT3/TC02/README.md). Formal TC bài 3: **3/14**.

### Bài 3 — TC03 Keyword ngoài phạm vi

- 7 rule dùng pcre, byte_test, flowbits, content:!, http_uri, flow:stateless,
  offset âm đều là unsupported, nêu keyword và không tạo Rule một phần; rule hợp
  lệ phía sau vẫn parse. Toàn bộ suite **1146 passed**.
  [Bằng chứng TC03](TEST/BT3/TC03/README.md). Formal TC bài 3: **4/14**.
- Bước tiếp theo: Task 06 — Repository/Indexer.

### Bài 3 — Giai đoạn 2, Task 06: Rule Repository / Indexer

- `ids/engine/repository.py`: RuleRepository chỉ kích hoạt rule valid không bị
  tắt; SID trùng giữ rev cao nhất, cùng rev giữ bản đầu; disabled_sids từ config
  được áp dụng (hoàn tất bật/tắt rule theo PDF 4.1). Report có số liệu và issue.
- Index theo protocol (tcp, udp, ip/any) và port (đích, nguồn, hai chiều cho `<>`);
  candidates_for(engine_input) trả đúng các rule có protocol/port phù hợp, không
  duyệt toàn bộ rule.
- Kiểm thử so index với bộ lọc tuyến tính trên 1058 tổ hợp protocol/port.
  Kết quả: **15 passed**; toàn bộ suite **1161 passed**.
  [Log Task 06](TEST/BT3/task06/README.md), [chi tiết](docs/BT3_SCOPE.md#12-task-06--rule-repository--indexer).
- Bước tiếp theo: TC06, sau đó Task 07 — Header matcher.

### Bài 3 — TC06 Indexer

- 13 rule (tcp/udp/ip/any; port đơn, range, 0:65535, `<>`; một SID tắt bằng
  config, một SID có hai rev, một rule invalid) chạy qua config → loader → parser
  → repository. 12 event (5 tổng hợp, 7 từ PCAP T01/T10) nhận đúng tập candidate,
  mỗi event 3–5/10 rule. Toàn bộ suite **1162 passed**.
  [Bằng chứng TC06](TEST/BT3/TC06/README.md). Formal TC bài 3: **5/14**.
- Bước tiếp theo: Task 07 — Header matcher.

### Bài 3 — Giai đoạn 3, Task 07: Header matcher

- `ids/engine/matching/header.py`: so protocol, IP/CIDR, port; `->` một chiều,
  `<>` thử chiều đảo với IP và port đổi cùng lúc; NO_MATCH nêu field sai.
- `ids/engine/matching/matcher.py`: match_rule() chạy các stage theo thứ tự,
  header sai thì dừng ngay; sai chắc chắn thắng chưa biết; đếm số lần mỗi stage
  chạy. Điều kiện chưa có stage trả SKIPPED tạm thời, không bao giờ MATCH.
- Kết quả: **31 passed** (+5 test model); toàn bộ suite **1193 passed**.
  [Log Task 07](TEST/BT3/task07/README.md), [chi tiết](docs/BT3_SCOPE.md#13-task-07--header-matcher-và-điều-phối-matcher).
- Thứ tự mới: TC05 ngay sau đây; **TC07 làm sau Task 09** vì cần content matcher
  thật để chứng minh header sai thì content không chạy.

### Bài 3 — TC05 Direction

- 7 rule × 7 event (4 tổng hợp, 3 từ PCAP T01/T10) qua match_rule: rule `->` chỉ
  khớp đúng chiều, rule `<>` khớp cả chiều đảo; đổi IP mà không đổi port thì không
  khớp. 49/49 kết quả khớp bảng tính tay. Toàn bộ suite **1194 passed**.
  [Bằng chứng TC05](TEST/BT3/TC05/README.md). Formal TC bài 3: **6/14**.
- Bước tiếp theo: Task 08 — Flow matcher.

### Bài 3 — Giai đoạn 3, Task 08: Flow matcher

- `ids/engine/matching/flow.py`: to_server/to_client theo client/server role từ
  Flow Tracker, established/not_established theo trạng thái TCP tại chính gói đó.
  Role hoặc trạng thái chưa biết → SKIPPED, không đoán theo port.
- Stage flow chạy sau header trong match_rule().
- Kết quả: **20 passed**; toàn bộ suite **1214 passed**.
  [Log Task 08](TEST/BT3/task08/README.md), [chi tiết](docs/BT3_SCOPE.md#14-task-08--flow-matcher).
- Bước tiếp theo: TC08, sau đó Task 09 — Content và nocase.

### Bài 3 — TC08 flow:to_server,established

- PCAP mới 12 gói: phiên TCP đầy đủ có HTTP, một luồng bắt giữa kết nối có HTTP
  request, một luồng không rõ role. 4 rule flow × 12 gói qua tracker → adapter →
  match_rule; rule `flow:to_server,established` chỉ khớp gói client gửi khi đã
  established; giữa kết nối thì SKIPPED, không đoán. 48/48 khớp bảng tính tay.
  Toàn bộ suite **1215 passed**.
  [Bằng chứng TC08](TEST/BT3/TC08/README.md). Formal TC bài 3: **7/14**.
- Bước tiếp theo: Task 09 — Content và nocase.

### Bài 3 — Giai đoạn 3, Task 09: Content và nocase

- `ids/engine/matching/content.py`: tìm từng content trên full payload bytes,
  nocase chỉ gộp chữ ASCII, ghi vị trí byte [start, end); nhiều content đều phải
  có. Không có payload buffer → SKIPPED; payload rỗng → NO_MATCH.
- Stage content chạy sau header/flow; header sai thì content không chạy.
  offset/depth/distance/within tạm trả SKIPPED đến Task 10–11.
- Kết quả: **15 passed**; toàn bộ suite **1230 passed**.
  [Log Task 09](TEST/BT3/task09/README.md), [chi tiết](docs/BT3_SCOPE.md#15-task-09--content-và-nocase).
- Bước tiếp theo: TC09, rồi TC07.

### Bài 3 — TC09 content và nocase

- 4 rule × 7 payload (5 tổng hợp, 2 gói HTTP từ PCAP TC08): không nocase phân
  biệt admin/ADMIN, có nocase khớp mọi dạng; nocase chỉ thuộc content đứng trước
  nó; payload rỗng là NO_MATCH. 28/28 kết quả và vị trí khớp đúng bảng tính tay.
  Toàn bộ suite **1231 passed**.
  [Bằng chứng TC09](TEST/BT3/TC09/README.md). Formal TC bài 3: **8/14**.

### Bài 3 — TC07 Header không match

- 6 rule cùng tìm "admin" (có trong payload) × 2 event (HTTP từ PCAP, UDP tổng
  hợp). Header sai vì port, mạng, protocol hoặc chiều → NO_MATCH tại header và bộ
  đếm của matcher cho thấy content chạy **0** lần; rule có header khớp thì content
  chạy. Tổng: header 12 lần, content 3 lần. Toàn bộ suite **1232 passed**.
  [Bằng chứng TC07](TEST/BT3/TC07/README.md). Formal TC bài 3: **9/14**.
- Bước tiếp theo: Task 10 — offset/depth.

### Bài 3 — Giai đoạn 3, Task 10: offset/depth

- Content tìm trong vùng [offset, offset+depth) tính từ đầu buffer; depth tính
  từ offset như ví dụ tài liệu Snort; cả pattern phải nằm trong vùng.
- Kiểm thử sát biên: khớp đúng tại biên, vượt 1 byte, offset bằng/vượt độ dài buffer,
  lần xuất hiện đầu nằm trước offset. distance/within vẫn tạm SKIPPED đến Task 11.
- Kết quả: **22 passed**; toàn bộ suite **1254 passed**.
  [Log Task 10](TEST/BT3/task10/README.md), [chi tiết](docs/BT3_SCOPE.md#16-task-10--offsetdepth).
- Bước tiếp theo: TC10, sau đó Task 11 — distance/within.

### Bài 3 — TC10 offset/depth

- 5 rule × 9 payload (8 tổng hợp, 1 gói HTTP từ PCAP): content chỉ khớp khi nằm
  trọn trong [offset, offset+depth); khớp đúng biên, lệch 1 byte thì không; lần
  xuất hiện trước offset bị bỏ qua; ví dụ |FE|SMB của tài liệu Snort.
  45/45 kết quả và vị trí khớp đúng bảng tính tay. Toàn bộ suite **1255 passed**.
  [Bằng chứng TC10](TEST/BT3/TC10/README.md). Formal TC bài 3: **10/14**.

### Bài 3 — Giai đoạn 3, Task 11: distance/within

- Content tương đối tìm trong [prev_end+distance, prev_end+distance+within);
  within tính từ điểm distance (căn cứ ví dụ tài liệu Snort). Quay lui qua các lần
  xuất hiện của content trước khi lần đầu không tạo được chuỗi.
- Ghi nhớ trạng thái thất bại và kiểm tra sơ bộ giữ chi phí thấp; vượt giới hạn
  bước → SKIPPED, nhưng content chắc chắn thiếu vẫn NO_MATCH.
- Kết quả: **21 passed**; toàn bộ suite **1276 passed**.
  [Log Task 11](TEST/BT3/task11/README.md), [chi tiết](docs/BT3_SCOPE.md#17-task-11--distancewithin).
- Bước tiếp theo: TC11, sau đó Task 12 — flags/dsize.

### Bài 3 — TC11 distance/within

- 6 rule × 11 payload: 3 ví dụ của tài liệu Snort (khớp và không khớp), đúng biên
  và vượt 1 byte, hai trường hợp quay lui (lần xuất hiện sau của content mốc và
  content giữa nối được chuỗi), HTTP thật từ PCAP. 66/66 kết quả và vị trí khớp
  đúng bảng tính tay. Toàn bộ suite **1277 passed**.
  [Bằng chứng TC11](TEST/BT3/TC11/README.md). Formal TC bài 3: **11/14**.

### Bài 3 — Giai đoạn 3, Task 12: flags/dsize

- `ids/engine/matching/packet.py`: flags theo mã nguồn Snort 3 (đúng tập cờ, `+`
  đủ, `*` một trong, `!` không cờ nào, mask bỏ qua, NS không tính); dsize so với
  độ dài payload, `<>` không tính biên, `<=>` tính biên. Chưa biết → SKIPPED.
- Stage packet chạy trước content. Gỡ cơ chế tạm thời; test bảo đảm mọi điều
  kiện của Rule đều có stage. Rule Matching Engine đủ các nhóm của PDF.
- Kết quả: **48 passed**; toàn bộ suite **1326 passed**.
  [Log Task 12](TEST/BT3/task12/README.md), [chi tiết](docs/BT3_SCOPE.md#18-task-12--flagsdsize).
- Bước tiếp theo: TC12, sau đó Task 13 — Evaluation Engine.

### Bài 3 — TC12 flags và dsize

- 8 rule × 13 gói thật (PCAP TC08 và DNS T10): đúng tập cờ, `+`, `!`, mask bỏ
  qua PSH; dsize 0, > 30, khoảng không tính biên; rule cần cả flags và dsize.
  Gói DNS 30 byte nằm đúng biên. 104/104 kết quả đúng bảng tính tay.
  Toàn bộ suite **1327 passed**.
  [Bằng chứng TC12](TEST/BT3/TC12/README.md). Formal TC bài 3: **12/14**.
- Bước tiếp theo: Task 13 — Evaluation Engine.

### Bài 3 — Giai đoạn 4, Task 13: Rule Evaluation Engine

- `ids/engine/evaluator.py`: Evaluator.evaluate() lấy candidate từ repository,
  chạy matcher cho từng rule và giữ **tất cả** rule khớp. EvaluationStats đếm
  event, candidate, match/no_match/skipped, số lần chạy từng stage và lý do skip;
  định nghĩa các bộ đếm ghi ở docs.
- Kết quả: **6 passed**; toàn bộ suite **1333 passed**.
  [Log Task 13](TEST/BT3/task13/README.md), [chi tiết](docs/BT3_SCOPE.md#19-task-13--rule-evaluation-engine).
- Bước tiếp theo: Task 14 — Detection Event Generator, sau đó TC13 và TC14.

### Bài 3 — Giai đoạn 4, Task 14: Detection Event Generator

- `ids/engine/detection.py`: mỗi MATCH thành một DetectionEvent gồm timestamp,
  sid/rev/msg, priority/classtype, src/dst theo chiều thật của gói, protocol,
  application_protocol ("unknown" nếu không nhận diện), flow_id, packet_id, bằng
  chứng match và match_summary dễ đọc (`content:"../" payload[5:8]`).
- Một event khớp hai rule sinh hai DetectionEvent. Generator không in cảnh báo.
- Kết quả: **13 passed**; toàn bộ suite **1346 passed**.
  [Log Task 14](TEST/BT3/task14/README.md), [chi tiết](docs/BT3_SCOPE.md#20-task-14--detection-event-generator).
- Bước tiếp theo: TC13 và TC14.

### Bài 3 — TC13 Một event khớp nhiều rule

- Toàn bộ engine (loader → parser → repository → evaluator → detection) trên 12 gói
  thật của PCAP TC08 với 7 rule: gói HTTP request sinh **4** Detection Event, gói
  response 2, gói request giữa kết nối 3; 41 candidate, 9 match, detections.jsonl
  9 dòng — khớp expected. Toàn bộ suite **1347 passed**.
  [Bằng chứng TC13](TEST/BT3/TC13/README.md). Formal TC bài 3: **13/14**.

### Bài 3 — TC14 Detection Event

- Đúng ví dụ của PDF trên PCAP mới (handshake + `GET /static/../../etc/passwd`):
  sid 100001, "Directory traversal detected", priority 1,
  10.0.0.5:52133 → 192.168.1.20:80, TCP, HTTP, flow_id, `content:"../" payload[12:15]`.
  Thêm detection DNS (UDP) và rule không có priority/classtype (null). 3 Detection
  Event đọc lại từ detections.jsonl khớp từng field. Toàn bộ suite **1348 passed**.
  [Bằng chứng TC14](TEST/BT3/TC14/README.md). Formal TC bài 3: **14/14**.
- Bước tiếp theo: Task 15 — nối engine vào pipeline.

### Bài 3 — Giai đoạn 5, Task 15: Nối engine vào pipeline

- `ids/engine/runtime.py`: EngineRuntime chạy adapter → evaluator → detection cho
  mỗi event ngay sau tracker, ghi detections.jsonl bằng writer riêng, đếm event bị
  adapter từ chối và issue.
- `ProcessingPipeline` nhận engine tùy chọn; `run_processed_pcap/live` nhận
  repository + detections_path. Không có engine, output bài 2 không đổi; có engine,
  events/flows vẫn giống từng byte.
- Kết quả: **9 passed** (+24 test CLI bài 2); toàn bộ suite **1357 passed**.
  [Log Task 15](TEST/BT3/task15/README.md), [chi tiết](docs/BT3_SCOPE.md#21-task-15--nối-engine-vào-pipeline).
- Bước tiếp theo: Task 16 — CLI và cấu hình.

### Bài 3 — Giai đoạn 5, Task 16: CLI và cấu hình

- `--mode detect` với `--rules` (lặp lại được), `--engine-config`,
  `--detections-output`, `--rules-report`; hướng dẫn ở mục
  [Phát hiện bằng Snort rule](#phát-hiện-bằng-snort-rule-bài-3---mode-detect).
- `ids/engine/ruleset.py`: config → loader → parser → repository; thiếu file rule,
  file không đọc được hoặc nạp dở → dừng trước khi mở output; rule lỗi → cảnh báo.
- max_payload_bytes và max_search_steps vào `[limits]` của engine.toml, có hiệu lực
  xuống adapter và content matcher.
- Kết quả: **19 passed**; toàn bộ suite **1376 passed**; log các lần chạy CLI thật.
  [Log Task 16](TEST/BT3/task16/README.md), [chi tiết](docs/BT3_SCOPE.md#22-task-16--cli-và-cấu-hình).
- Bài 3 đã hoàn thành **14/14** test case bắt buộc.

### Bài 4 — Alert và Report

Luồng Bài 4 bắt đầu từ `DetectionEvent`, không chạy lại rule matching:

```text
DetectionEvent
  → validate/normalize
  → priority-to-severity
  → severity/SID filter
  → fixed-window aggregation
  → SQLite Alert Repository
  ├→ Alert change log JSONL/console
  └→ query → statistics → SecurityReport → text + JSON
```

- Alert Manager kiểm tra dữ liệu, chuẩn hóa timestamp/IP/protocol, ánh xạ severity
  tập trung từ TOML và trả trạng thái `created`, `aggregated`, `filtered` hoặc
  `rejected` cùng mã lý do rõ ràng.
- Detection lặp được gom theo `SID + revision + src/dst IP + severity +
  transport/application protocol` trong cửa sổ UTC cấu hình được. Alert giữ
  `first_seen`, `last_seen`, `count` và toàn bộ port/flow/packet đã quan sát.
- SQLite là nguồn trạng thái bền vững. Repository hỗ trợ time range, severity,
  SID, source IP và destination IP; các điều kiện kết hợp bằng AND.
- Report phân biệt số nhóm Alert (`total_alerts`) với số detection sau gom
  (`total_count`), thống kê severity, SID/classtype, Top-N IP, protocol và bucket
  một giờ; cùng một model được render sang text và JSON.
- `config/alerts.toml` chứa severity mapping/minimum, suppressed SID,
  aggregation enabled/window, storage type/path và report Top-N.
- `--mode alert` chạy xuyên suốt Parser → Decoder/Preprocessor/Flow → Core Engine
  → Alert. `--mode report` chỉ đọc SQLite, không cần PCAP và không gọi Engine.
- Đã hoàn thành **TC01–TC14 (14/14)**, mỗi case có input, expected, actual, log và
  README riêng tại [`TEST/BT3/BT4/`](TEST/BT3/BT4/). Thiết kế chi tiết nằm trong
  [`docs/BT4_SCOPE.md`](docs/BT4_SCOPE.md).

## Trạng thái hiện tại

Đã triển khai:

- Đọc lần lượt từng packet từ file PCAP bằng Scapy `PcapReader`.
- Bắt packet trực tiếp từ network interface bằng Scapy `sniff`.
- Chuyển từng live packet ngay vào parsing pipeline và không lưu toàn bộ packet
  trong bộ nhớ.
- CLI yêu cầu chọn đúng một nguồn bằng `--pcap` hoặc `--interface`.
- PCAP và live capture sử dụng chung `parse_packet()` và `JsonlWriter`.
- Parse IPv4, TCP và UDP.
- Nhận diện HTTP, DNS và SMTP từ payload kết hợp thông tin transport/port.
- Nhận diện HTTP request và SMTP command trên port không chuẩn.
- Nhận diện DNS/UDP và DNS/TCP có length prefix.
- Parse HTTP request và response.
- Trích xuất HTTP method, target, version, status code, reason phrase,
  headers và body.
- Kiểm tra độ đầy đủ của HTTP body bằng Content-Length.
- Parse DNS query và response trên UDP hoặc TCP.
- Trích xuất DNS transaction ID, opcode, response code, flags, questions,
  answers, authority và additional records.
- Kiểm tra số lượng DNS record thực tế với các count trong header.
- Parse SMTP command và response.
- Trích xuất `HELO`, `EHLO`, `MAIL FROM`, `RCPT TO`, domain, mailbox và các
  tham số mở rộng của command.
- Trích xuất SMTP status code, message và multiline response.
- Hỗ trợ nhiều SMTP command hoặc response trong cùng một TCP payload.
- Ghi nhận timestamp của packet.
- Lưu payload dưới dạng Base64 và text preview.
- Chuẩn hóa dữ liệu bằng `PacketEvent`.
- Ghi mỗi event thành một dòng JSON.
- Hoàn thành đầy đủ 12/12 test case bắt buộc.
- Đánh dấu packet không hỗ trợ hoặc lỗi bằng `parse_status` và `errors`.

Chưa triển khai:

- TCP stream reassembly.

### Bài tập 2 — Model kết quả xử lý (Task 01)

- `ids/processing_models.py` định nghĩa `ProcessedEvent`, trạng thái decode,
  preprocess, action và lỗi xử lý theo stage/code/message.
- `packet` là bản sao sâu của `PacketEvent` gốc; `decoded` và `normalized`
  lưu kết quả riêng, không ghi đè raw URI/body/payload.
- Event mới có `decode_status="skipped"`, `preprocess_status=null` (chưa
  validation) và `processing_action="skip_tracking"`. Bỏ qua tracking vẫn
  cho phép ghi log event và nguyên nhân.
- Field đơn chưa có giá trị dùng `null`, danh sách dùng `[]`. Các dictionary
  `decoded`/`normalized` chỉ chứa dữ liệu tương thích JSON; byte dùng Base64.
- `flow=null` khi chưa tracking; sau Task 02 dùng model `FlowAssociation`.
- Model này chưa được nối vào CLI; Decoder, Preprocessor và Flow Tracker sẽ
  được triển khai ở các task tiếp theo.
- Kiểm tra hợp đồng dữ liệu bằng:
  `./venv/bin/python -m pytest tests/lab02/test_processing_models.py -v`.
  Đây là test nền tảng cho model, chưa phải các case T01–T14 của bài tập 2.
- Kết quả kiểm thử ngày 09/10/2026: 4 model tests passed, toàn bộ suite
  66 passed. Tài liệu và log tại `TEST/lab02/task01/`.

### Bài tập 2 — Model flow (Task 02)

- `ids/flows/models.py` định nghĩa `Endpoint`, `FlowKey`, `FlowRecord` và
  `FlowAssociation`, cùng enum protocol, direction và TCP state.
- `FlowKey` sắp xếp hai endpoint để tra cứu hai chiều, nhưng endpoint A/B trong
  `FlowRecord` giữ thứ tự quan sát: A là sender đầu tiên, A→B là forward.
- `FlowRecord` có đủ định danh, endpoint, thời gian, packet/byte counters tổng
  và hai chiều, SYN/ACK/FIN/RST counters và state theo yêu cầu bài 2.
- `byte_count` tính tổng `PacketEvent.captured_length`, gồm header; `duration`
  được tính từ hai timestamp có timezone, xuất timestamp dưới dạng UTC.
- UDP dùng `state=null`; TCP tracker sẽ cập nhật các trạng thái NEW,
  HANDSHAKE, ESTABLISHED, CLOSING, CLOSED, RESET ở task sau.
- `FlowAssociation` bất biến giữ flow ID, direction và state tại thời điểm
  xử lý packet; cập nhật `FlowRecord` không sửa state của event trước đó.
- Chưa có tạo flow ID, active table, tự cập nhật counters/state hay timeout.
  Test model không thay thế các case tracking T07–T13.
- Chạy: `./venv/bin/python -m pytest tests/lab02/test_flow_models.py -v`.
- Kết quả kiểm thử ngày 09/10/2026: 9 flow model tests mới; 13 model tests
  bài 2 passed và toàn bộ suite 75 passed.
- Tài liệu và log kiểm thử tại `TEST/lab02/task02/`.

### Bài tập 2 — Cấu hình xử lý (Task 03)

- `ids/config.py` định nghĩa config bất biến cho decoder/preprocessor/tracker,
  đọc TOML bằng thư viện chuẩn `tomllib` và báo lỗi bằng `ConfigError`.
- `config/default.toml` chứa charset ASCII/UTF-8, policy byte lỗi, giới hạn
  decode input/output, policy event invalid/unsupported, timeout TCP/UDP,
  chu kỳ kiểm tra expiry, giới hạn active flow và policy khi đầy bảng.
- Mặc định của dự án: decode input/output tối đa 1 MiB mỗi giá trị;
  TCP timeout 180 giây, UDP timeout 30 giây, kiểm tra expiry mỗi 1 giây,
  tối đa 10000 active flow. Đây là lựa chọn triển khai, không phải số do đề quy định.
- `load_config()` dùng mặc định trong code; `load_config(path)` đọc file và
  cho phép ghi đè một phần, giữ mặc định cho setting chưa có.
- Từ chối giá trị sai, timeout không hữu hạn, boolean thay số, policy không hỗ
  trợ và key viết nhầm. File lỗi/không tồn tại không âm thầm fallback.
- Các policy được mô tả trong file TOML và `TEST/lab02/task03/README.md`.
  Chưa nối cấu hình vào CLI hoặc thực thi decode/preprocess/track ở task này.
- Chạy test: `./venv/bin/python -m pytest tests/lab02/test_config.py -v`.
- Kết quả ngày 09/10/2026: 42 config tests passed, toàn bộ suite 117 passed.
  Tài liệu và log tại `TEST/lab02/task03/`.
- Hoàn thành giai đoạn 1 của bài 2: model kết quả xử lý, model flow và cấu hình.
  Bước tiếp theo: triển khai Decoder.

Ví dụ đọc cấu hình trong Python:

```python
from ids.config import load_config

config = load_config("config/default.toml")
print(config.tracker.tcp_idle_timeout)  # 180.0
```

### Bài tập 2 — Character decoder (Task 04)

- `ids/decoders/text.py` decode ASCII/UTF-8, trả text/charset/status/errors và
  sử dụng policy, giới hạn input/output của `DecoderConfig`.
- `ids/decoders/decoder.py` đọc payload Base64 đầy đủ từ `PacketEvent`, giữ
  raw packet và trả `ProcessedEvent` với `decoded.payload.text/charset/status`.
  Không dùng preview 256 byte làm nguồn decode.
- Byte lỗi: replace trả text có U+FFFD và status partial; strict trả error và
  text null. Charset sai/Base64 lỗi/raw thiếu được ghi nhận an toàn.
- Vượt giới hạn trả skipped/error theo policy, giữ raw và ghi reason. Output
  limit tính theo UTF-8 bytes trước JSON escaping, gồm expansion do replacement.
- Test: `./venv/bin/python -m pytest tests/lab02/test_decoder_text.py -v`.
- Kết quả ngày 09/10/2026: 25 test mới passed, toàn bộ suite 142 passed.
  Tài liệu/log tại `TEST/lab02/task04/`.
- HTTP URL/form được bổ sung ở Task 05, HTML ở Task 06, MIME ở Task 07;
  nối decoder vào CLI triển khai sau. T04 có bằng chứng và commit riêng.

### Bài tập 2 — T04 Invalid bytes

- PCAP gồm một packet UTF-8 lỗi và một packet hợp lệ tiếp theo; script chạy
  PCAP reader → parser bài 1 → character decoder → ProcessedEvent JSONL.
- Replace đánh dấu packet đầu partial, giữ text có U+FFFD; strict đánh dấu
  error và text null. Packet thứ hai vẫn ok trong cả hai policy, raw byte
  của hai packet giữ nguyên trong Base64.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t04`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t04_invalid_bytes.py -v`.
- PCAP, expected JSON, actual JSONL và tài liệu/log tại `TEST/lab02/T04/`.
- Kết quả ngày 09/10/2026: T04 2 passed; toàn bộ suite 144 passed.
  Đã hoàn thành T04; tiến độ các case tiếp theo được ghi bên dưới.

### Bài tập 2 — HTTP URL/form decoder (Task 05)

- `ids/decoders/http.py` percent-decode URI một lần, giữ literal `+` trong URI;
  form decoder xử lý `+` thành space, `%2B` thành `+`, tách delimiter trước decode.
- Form chỉ chạy với Content-Type application/x-www-form-urlencoded, hỗ trợ
  charset header ASCII/UTF-8, giữ giá trị lặp và blank values.
- `decode_event()` điều phối HTTP theo field; kết quả tại `decoded.http.uri`
  và `decoded.http.form`. Packet/raw target/body/payload giữ nguyên.
- Khôi phục URI bytes từ target Latin-1 của parser và form bytes từ body_base64,
  tránh đọc text body đã thay byte lỗi.
- Có status/reason cho escape sai, byte lỗi, Base64 hỏng, charset không hỗ trợ,
  message chưa đầy đủ và vượt giới hạn input/output theo DecoderConfig.
- Test: `./venv/bin/python -m pytest tests/lab02/test_decoder_http.py -v`.
- Kết quả ngày 09/10/2026: 41 test HTTP mới passed; toàn bộ suite 185 passed.
  Tài liệu/log tại `TEST/lab02/task05/`; T01/form có commit bằng chứng riêng.
- HTML decoding được bổ sung ở Task 06, MIME ở Task 07; nối decoder vào
  main CLI triển khai sau.

### Bài tập 2 — T01 HTTP URL decode

- PCAP 5 HTTP GET request kiểm tra percent decoding, UTF-8, giữ literal `+`,
  chỉ decode một lần, escape sai được đánh dấu partial và request tiếp theo vẫn ok.
- Raw URI và payload byte giữ nguyên; output decoder tại `decoded.http.uri`.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t01`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t01_url_decode.py -v`.
- Input, expected, actual JSONL và tài liệu/log tại `TEST/lab02/T01/`.
- Kết quả ngày 09/10/2026: T01 PASS, pytest 1 passed.
  Đã hoàn thành T01/T04 bài 2; các case còn lại sẽ triển khai sau.

### Bài tập 2 — Kiểm thử HTTP form bổ sung

- PCAP 7 POST request kiểm tra form parameter lặp, `+`/`%2B`, encoded
  delimiter, UTF-8/charset header, lỗi percent/byte, event tiếp theo, non-form
  Content-Type và body rỗng. Raw body/payload giữ nguyên trong output.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_http_form`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_http_form_pcap.py -v`.
- Bằng chứng tại `TEST/lab02/http-form/`; case form 1 passed.
- Kết quả ngày 09/10/2026 sau Task 05/T01/form: toàn bộ suite 187 passed.
  T01 và T04 đã hoàn thành (2/14); form là kiểm thử chức năng bổ sung.

### Bài tập 2 — HTML entity decoder (Task 06)

- `ids/decoders/html.py`: character-decode ASCII/UTF-8 rồi HTML5 entity-decode
  đúng một lần. Hỗ trợ named/decimal/hex entities: `&lt;script&gt;` → `<script>`,
  `&#60;`/`&#x3C;` → `<`; `&amp;lt;` → `&lt;`.
- Adapter HTTP áp dụng cho body có Content-Type text/html hoặc text/plain,
  request và response. Đọc body_base64, giữ nguyên PacketEvent/body/payload;
  kết quả riêng tại `decoded.http.html.text/charset/status/errors`.
- Không tự HTML-decode URI/form, JSON, binary, CSS hoặc body thiếu Content-Type.
  Với text/plain, đây là biểu diễn bổ sung để phân tích; raw text vẫn giữ nguyên.
- Unknown named entities giữ literal theo HTML5. Numeric entity NUL/surrogate/
  ngoài Unicode range được thay U+FFFD, partial và invalid_html_entity.
  Numeric reference rất dài không gây lỗi chuyển số nguyên; errors được giới hạn.
- Byte lỗi theo replace/strict; charset sai/Base64 lỗi/thiếu body ghi error/reason.
  Input bị chặn trước decode; output limit tính UTF-8 bytes sau entity decoding,
  không cắt text. HTTP chưa đầy đủ có partial/reason.
- Body gzip/chunked được skipped có reason vì chưa có decompression/dechunking.
- Test: `./venv/bin/python -m pytest tests/lab02/test_decoder_html.py -v`.
- Kết quả ngày 09/10/2026: 49 test mới passed; toàn bộ suite 236 passed.
  Tài liệu/log tại `TEST/lab02/task06/`; T02 có bằng chứng/commit riêng.
- Decoder vẫn chạy qua API/script kiểm thử; main CLI chưa gọi module bài 2.

### Bài tập 2 — T02 HTML entity

- PCAP 11 HTTP message kiểm tra named/decimal/hex entities, decode một lần,
  UTF-8 và charset header, numeric entity lỗi, byte lỗi và message kế tiếp,
  không decode JSON, body rỗng, charset không hỗ trợ và bỏ qua gzip có reason.
- Chạy cả replace/strict; raw URI, body và payload giữ nguyên trong JSONL.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t02`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t02_html_entity.py -v`.
- PCAP, expected JSON, actual-replace/actual-strict JSONL và tài liệu/log:
  `TEST/lab02/T02/`.
- Kết quả ngày 09/10/2026: T02 PASS cả hai policy, pytest 2 passed;
  toàn bộ suite 238 passed. T01/T02/T04 hoàn thành (3/14), form là case bổ sung.

### Bài tập 2 — SMTP/MIME decoder (Task 07)

- `ids/parsers/application/mime.py` đọc header/body MIME, giữ raw headers/body
  bằng Base64, giữ header lặp và unfold continuation. SMTP parser nhận message
  ngoài command/response; detector nhận MIME trên các SMTP port đã hỗ trợ.
- `ids/decoders/mime.py` giải mã đúng một lần theo Content-Transfer-Encoding:
  Base64 và Quoted-Printable; thiếu header dùng identity 7bit, không đoán Base64.
- Base64 hỗ trợ whitespace/line wrapping; alphabet/padding sai trả error.
  QP hỗ trợ =HH, soft line breaks; dấu `_`/`+` literal giữ nguyên; escape sai
  giữ literal và partial, không silently bỏ dấu `=` cuối body.
- Text được character-decode ASCII/UTF-8; charset header ưu tiên, thiếu thì
  dùng caller/config. Binary giữ decoded bytes Base64, không ép thành UTF-8.
- Kết quả tại `decoded.mime`: encoding/media type/charset/text/body_base64/
  body_length/status/errors. Dữ liệu gốc nằm nguyên trong `packet`.
- SMTP DATA terminator được tách ở parser; dot transparency được xử lý ở
  decoder, wire body và payload gốc giữ nguyên. DATA thiếu terminator có partial.
- Byte lỗi/charset sai/header encoding lặp/raw thiếu/Base64 hỏng có status/reason;
  giới hạn input/output dùng DecoderConfig, vượt limit không truncate dữ liệu.
- Multipart/nested MIME và encoding chưa hỗ trợ được skipped có reason;
  chưa TCP reassembly/SMTP session state hoặc TLS decryption.
- Test: `./venv/bin/python -m pytest tests/lab02/test_decoder_mime.py -v`.
- Kết quả ngày 09/10/2026: 63 test mới passed; toàn bộ suite 301 passed.
  Tài liệu/log tại `TEST/lab02/task07/`; T03 có bằng chứng/commit riêng.
- Main CLI vẫn chỉ chạy parser; bài 2 decoder chạy qua API/script kiểm thử.

### Bài tập 2 — T03 SMTP Base64/Quoted-Printable

- PCAP 14 mail DATA message gồm Base64 ASCII/UTF-8/line wrapping, QP UTF-8/
  soft line breaks, lỗi transfer encoding/character bytes và message tiếp theo,
  binary decoded bytes, không đoán Base64 khi thiếu CTE, multipart skip, body
  rỗng và SMTP DATA thiếu terminator. Chạy hai policy replace/strict.
- So sánh decoded body/text/status với expected, giữ nguyên raw headers/body/
  payload trong output, errors/reason phù hợp và không dừng sau message lỗi.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t03`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t03_smtp_mime.py -v`.
- PCAP/expected/actual JSONL và tài liệu/log tại `TEST/lab02/T03/`.
- Kết quả ngày 09/10/2026: T03 PASS cả hai policy, pytest 2 passed; toàn bộ
  suite 303 passed. Đã hoàn thành T01–T04 (4/14); form là case bổ sung.

### Bài tập 2 — Event validation (Task 08)

- `ids/preprocessors/validation.py`: validate_packet() trả ValidationResult
  gồm status/tracking_eligible/errors/reason; validate_event() trả bản sao
  ProcessedEvent với preprocess_status và lỗi stage=preprocess.
- Kiểm tra packet_id, captured_length, IP/network protocol, TCP/UDP và port
  0..65535; timestamp ISO có timezone và chuyển được sang UTC. Không coi bool/
  float/string là integer hợp lệ và không sửa raw values khi kiểm tra.
- valid: metadata đạt kiểm tra; invalid: field bắt buộc sai/thiếu hoặc packet
  malformed; partial: optional data lỗi/thiếu, parser partial hoặc unsupported.
- Unsupported network/transport, fragment không phải đầu, TCP flags sai hoặc
  parse errors ở network/transport không đủ điều kiện tracking. Lỗi application
  không tự loại metadata TCP/UDP tốt; UNKNOWN và payload rỗng vẫn được hỗ trợ.
- Decode status độc lập với validation; giữ errors/reason trước đó, cập nhật
  lỗi validation khi chạy lại, không sửa packet/decoded/normalized của caller.
- Đây là validation stage: action vẫn skip_tracking và flow=null cho tới khi
  hoàn thiện normalization/policy. Chưa dùng policy mark/skip ở task này.
- Test: `./venv/bin/python -m pytest tests/lab02/test_validation.py -v`.
- Kết quả ngày 09/10/2026: 80 test mới passed; toàn bộ suite 383 passed.
  Tài liệu/log tại `TEST/lab02/task08/`. T14 chưa hoàn thành; sẽ có artifacts
  riêng sau khi Preprocessor có đầy đủ normalization/policy.
- Validation được nối normalization ở Task 09 qua API; chưa nối vào main CLI.

### Bài tập 2 — Normalization (Task 09)

- `ids/preprocessors/normalization.py`: canonical protocol/IP/time/domain/
  header names/TCP flags/URI vào một view riêng trong ProcessedEvent.normalized.
- `ids/preprocessors/preprocessor.py`: preprocess_event() nối validation →
  normalization, giữ packet/decoded và lỗi stage trước đó; không tự tạo default
  IP/port/time khi dữ liệu sai. Chạy lại không cộng lặp lỗi hoặc giữ lỗi đã hết.
- Protocol canonical TCP/UDP/HTTP/DNS/SMTP/MIME/UNKNOWN, IPv4/IPv6; IP canonical,
  timestamp UTC microsecond Z; port/kích thước hợp lệ giữ integer.
- Domain DNS và SMTP dùng ASCII case normalization, bỏ một trailing dot; không
  áp dụng IDNA/Unicode mapping lần nữa. SMTP mailbox giữ local-part/quoted text,
  chỉ chuẩn hóa domain; hỗ trợ null reverse-path và IPv4/IPv6 address literal.
- Headers thành dict[str, list[str]], lowercase tên, giữ nguyên value và mọi giá
  trị lặp/case collision. DNS normalize question/RR names và CNAME/NS/PTR/DNAME
  domain data, A/AAAA IP data; TXT data giữ nguyên. Flags dedup và xếp theo bit order.
- HTTP URI bắt đầu từ raw target bytes: chỉ uppercase percent hex, percent-
  represent non-ASCII wire bytes; không decode tiếp, đổi '+' hoặc lowercase path,
  không collapse slash/dot-segments/sort query. Tách path/query trước decoded view.
- Origin/absolute/authority/asterisk target có target_form; form không hỗ trợ hoặc
  dữ liệu sai có normalization error/reason. Field lỗi/limit thành null, field
  thành công vẫn giữ; preprocess invalid không bị chuyển thành valid.
- Thêm preprocessor.max_input_bytes/max_output_bytes trong config/TOML (1 MiB
  mặc định). Giới hạn text tính UTF-8 bytes; collection tính compact JSON UTF-8
  bytes. Vượt limit bỏ cả field, không truncate và không thay đổi raw.
- Test: `./venv/bin/python -m pytest tests/lab02/test_normalization.py -v`.
- Kết quả ngày 09/10/2026: 81 test mới passed; toàn bộ suite 464 passed.
  Tài liệu/log tại `TEST/lab02/task09/`; T05 có bằng chứng và commit riêng.
- Tại commit Task 09, action vẫn skip_tracking, flow=null. Task 10 bên dưới
  bổ sung policy/action; chưa nối CLI.

### Bài tập 2 — T05 Normalization

- Input JSONL gồm 10 PacketEvent fixture: bốn cặp HTTP/DNS/SMTP EHLO/SMTP mailbox
  có cùng ý nghĩa nhưng khác case/format, một timestamp lỗi và event hợp lệ kế tiếp.
- So sánh toàn bộ normalized với expected, xác nhận mỗi cặp cho cùng view;
  raw PacketEvent và decoded fields giữ nguyên, duplicate header values và case
  local-part còn nguyên. Không double-decode URI hoặc thay '+' thành space.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t05`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t05_normalization.py -v`.
- Input JSONL/expected JSON/actual JSONL và tài liệu/log tại `TEST/lab02/T05/`.
  Đây là synthetic event input cho Preprocessor, không phải PCAP capture thật.
- Kết quả ngày 09/10/2026: T05 PASS, pytest 1 passed; toàn bộ suite 465 passed.
  Đây là snapshot tại Task 09 (5/14). Từ Task 10, script/test T05 dùng DNS
  missing lists=[] và action track cho metadata hợp lệ; giữ snapshot cũ, chạy
  regression ngoài repo với log tại TEST/lab02/task10/result.txt.

### Bài tập 2 — Missing/unsupported data và policy (Task 10)

- Preprocessor nối validation → normalization → policy, cấp track khi cả raw
  và normalized metadata an toàn. Preprocessor trả flow=null; Task 11 gắn flow
  khi gọi Tracker riêng sau bước này.
- DNS lists và SMTP commands thiếu dùng []; TCP flags thiếu dùng [] kèm warning,
  không suy đoán state; headers thiếu dùng {}; missing model/scalar dùng null.
  Malformed/over-limit field giữ null kèm lỗi, không bị default che mất; raw và
  decoded không đổi. Defaults vẫn chịu normalization limits.
- invalid_event_policy áp dụng malformed/normalization issues, gồm optional
  data lỗi trên partial event. unsupported_event_policy áp dụng dữ liệu chưa
  hỗ trợ. mark giữ cảnh báo và chỉ track khi metadata an toàn; skip giữ event
  log nhưng skip_tracking. Required invalid/unsafe luôn skip kể cả mark.
- Optional missing, repaired duplicate flags và application parser partial
  warning không tự kích hoạt invalid policy. UNKNOWN/TCP/UDP được tracking;
  decode errors độc lập. Network/transport errors và noninitial fragments chặn.
- Decoder không crash khi application/payload model null hoặc sai kiểu.
  Rerun thay cấu hình/sửa input tính lại action, bỏ diagnostics đã hết.
- Test: `./venv/bin/python -m pytest tests/lab02/test_preprocessor_policy.py -v`.
- Kết quả tại commit task: 74 test mới passed, T05 regression PASS, toàn bộ
  suite 539 passed. Quy tắc/API/log tại `TEST/lab02/task10/`.
- T06/T14 được thực hiện và commit riêng sau phần mã nguồn Task 10.
  Hai case đã hoàn thành, xem các mục tiếp theo; Preprocessor API đã đủ
  validation/normalization/defaults/policy, CLI bài 2 vẫn chưa được nối.

### Bài tập 2 — T06 Missing field

- 11 synthetic PacketEvent JSONL: optional scalars/model null, missing/null TCP
  flags, DNS lists thiếu/null, HTTP headers thiếu, SMTP commands thiếu/null và
  event hợp lệ tiếp theo. Source là mock, không phải PCAP capture mạng thật.
- Defaults null/[]/{} đúng ngữ cảnh; không sửa raw hay decoded, không tự tạo
  endpoint/time/state. Optional missing vẫn được track dưới invalid=skip nếu
  metadata an toàn; case này chỉ chạy tới Preprocessor nên flow=null.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t06`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t06_missing_fields.py -v`.
- Input/config/expected/actual và README/log tại `TEST/lab02/T06/`.
- Kết quả: T06 PASS 11/11, integration 1 passed; full suite 540 passed.
  Đây là snapshot tại commit T06; T14 có commit riêng bên dưới.

### Bài tập 2 — T14 Malformed/unsupported event

- 23 synthetic PacketEvent, chạy cả 4 tổ hợp invalid/unsupported mark/skip
  (92 lượt xử lý). Required IP/port/time/model sai, parser malformed/unsupported,
  IPv6/SCTP/FTP, optional TTL/URI/DNS fields sai, unsafe flags/fragment/lower-layer
  parse error, optional model sai kiểu, mixed errors và event hợp lệ kế tiếp.
- Không exception; status/action/error codes khớp expected; invalid hoặc unsafe
  metadata luôn skip dù mark. Optional malformed/unsupported áp dụng policy;
  mixed errors không để mark ghi đè skip. Raw/decoded và reason còn nguyên.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t14`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t14_malformed_events.py -v`.
- Input/bốn config/expected/bốn actual JSONL và README/log tại `TEST/lab02/T14/`.
  Fixture ở model boundary, không phải capture thật hoặc JSON syntax parser.
- Kết quả: T14 PASS 92/92, integration 1 passed; full suite 541 passed.
- Mandatory cases T01–T06 và T14 hoàn thành: 7/14. T07–T13 thuộc Tracker.

### Bài tập 2 — Flow identity/direction (Task 11)

- `ids/flows/tracker.py`: FlowTracker tra cứu theo normalized bidirectional
  FlowKey; A/B giữ sender/receiver đầu tiên, không dùng sort order hoặc port để
  đoán direction/client-server. Event được gắn FlowAssociation bất biến.
- flow_id dùng SHA-256 compact JSON key + per-key generation; ổn định hai chiều,
  giữa process hashseed và thứ tự flow khác. remove_flow() là thao tác detach
  rõ ràng cho task lifecycle sau; recreate cùng key có ID mới.
- skip_tracking không tạo/sửa flow. Tracker kiểm tra authorization/raw eligible/
  normalized metadata và policy skip diagnostics trước insertion; lỗi stage=track
  không làm dừng event tiếp theo. Caller/raw/decoded/normalized được giữ nguyên.
- active_flows/export_flows là snapshot độc lập. Tại commit Task 11, TCP NEW,
  UDP null và counters/time creation-only; Task 12 bổ sung statistics bên dưới.
- Test: `./venv/bin/python -m pytest tests/lab02/test_flow_tracker.py -v`.
- Kết quả tại commit task: 53 test mới passed; toàn bộ suite 594 passed.
  API/rules/log tại `TEST/lab02/task11/`; T08/T11 có commit riêng tiếp theo.
- T08 và T11 đã hoàn thành ở các mục bên dưới; Tracker identity/direction API
  hoạt động qua script PCAP test, chưa được nối vào main CLI.
- Chưa handshake/close/expiry/capacity enforcement, chưa nối main CLI.

### Bài tập 2 — T08 Bidirectional flow

- PCAP Scapy 5 TCP ACK packets A→B/B→A xen kẽ, A=10.0.0.2:51000 và
  B=10.0.0.1:8080. Sender đầu tiên khác endpoint_low của sorted key để kiểm
  tra direction không bị đảo. Không payload và không phải capture mạng thật.
- Reader → Parser → Decoder → Preprocessor → Tracker: 1 flow, cùng SHA-256 ID,
  directions forward/backward/forward/backward/forward; views trước Tracker
  giữ nguyên. Expected literal ID và creation snapshot độc lập với Tracker.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t08`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t08_bidirectional_flow.py -v`.
- PCAP/config/expected/actual/flow snapshot và README/log tại `TEST/lab02/T08/`.
- Kết quả: T08 PASS 5/5, integration 1 passed; full suite 595 passed.
  Đây là snapshot tại commit T08; T11 có commit riêng bên dưới.
- TCP NEW/counters zero/time creation-only phản ánh scope Task 11; chưa xác
  nhận handshake/close/statistics. main CLI bài 2 chưa được nối.

### Bài tập 2 — T11 Concurrent flows

- PCAP 16 packet: sáu flow TCP/UDP khác từng thành phần 5-tuple, reverse
  packets xen kẽ, một ICMP skipped rồi ba packet hợp lệ tiếp theo. F1 TCP và
  F4 UDP có endpoint pair giống hệt để kiểm tra protocol không bị bỏ khỏi key.
- 6 active flows/6 IDs; mọi phản hồi đúng ID/direction; ICMP không tạo flow mới.
  Raw/decoded/normalized/status/errors được giữ, reason giải thích skipped event.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t11`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t11_concurrent_flows.py -v`.
- PCAP/config/expected/actual/flow snapshots và README/log tại `TEST/lab02/T11/`.
- Kết quả: T11 PASS 16/16, integration 1 passed; full suite 596 passed.
- Mandatory T01–T06/T08/T11/T14 hoàn thành: 9/14. Còn T07/T09/T10/T12/T13.
  Đây là snapshot tại Task 11; Task 12 bổ sung counters/time bên dưới.

### Bài tập 2 — Flow statistics (Task 12)

- `ids/flows/statistics.py`: totals/directional packet/byte counts, SYN/ACK/FIN/
  RST counters, UTC min/max time và first-known application metadata. Mỗi accepted
  call tính một packet kể cả không payload/retransmission; bytes dùng captured
  length gồm headers, không payload length hay wire length.
- Out-of-order time không làm last_seen lùi và không đổi A/B/direction; duration
  từ time bounds. UNKNOWN nâng lên nhãn được hỗ trợ đầu tiên, không downgrade.
- Tracker kiểm tra length khớp raw, dựng record mới rồi commit vào bảng; skip/
  error không thay thống kê, lỗi updater không làm generation tăng dở. Snapshot
  cũ và packet/decoded/normalized được giữ nguyên.
- Test: `./venv/bin/python -m pytest tests/lab02/test_flow_statistics.py -v`.
- Kết quả tại commit task: 38 test mới passed, T08/T11 regression PASS, full
  suite 634 passed. API/rules/log tại `TEST/lab02/task12/`.
- T08/T11 artifacts cũ giữ làm snapshot Task 11; script/test mới so sánh thêm
  counters/time đúng. Regression chạy ngoài repo, hướng dẫn trong các README.
- T13 có PCAP/artifacts và commit riêng sau mã nguồn. TCP state vẫn NEW, UDP
  null; chưa handshake/close/timeout/capacity enforcement/main CLI bài 2.
  T13 đã hoàn thành ở mục tiếp theo.

### Bài tập 2 — T13 Flow statistics

- PCAP tổng hợp 13 packet: 9 TCP với SYN/ACK, HTTP GET/response nhận diện muộn,
  retransmission, FIN/ACK, RST/ACK; 3 UDP hai chiều cùng endpoint pair và 1 ICMP
  skipped. TCP/UDP đều có timestamp cũ hơn packet đầu tiên quan sát được.
- TCP 9/638 byte, forward 5/356, backward 4/282, flags SYN/ACK/FIN/RST=2/8/1/1,
  duration=1.6s, app=HTTP. UDP 3/137, forward 2/89, backward 1/48, duration=2s,
  TCP counters zero. ICMP tại offset 99s không làm thay flow statistics/time.
- Expected là literals độc lập; output exact-match, captured bytes/directional
  sums/retransmission/JSON round-trip và raw/decoded preservation đều đạt.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t13`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t13_flow_statistics.py -v`.
- PCAP/config/expected/actual/flows và README/log tại `TEST/lab02/T13/`.
- Kết quả: T13 PASS, integration 1 passed; full suite 635 passed.
- Mandatory T01–T06/T08/T11/T13/T14 hoàn thành: 10/14; còn T07/T09/T10/T12.
  TCP NEW/UDP null, chưa state/close/timeout/main CLI; không suy ra T07/T09 đạt
  chỉ từ flag counters, hoặc T10 đạt từ generic UDP statistics.

### Bài tập 2 — TCP handshake (Task 13)

- `ids/flows/tcp.py`: hàm update_handshake() trả state/context mới; cần quan
  sát SYN → SYN/ACK chiều ngược → ACK từ bên gửi SYN theo thứ tự đọc capture.
  State tương ứng HANDSHAKE → HANDSHAKE → ESTABLISHED. SYN/ACK đơn lẻ chỉ
  đánh dấu HANDSHAKE; ACK đơn lẻ/midstream vẫn NEW, không đoán ESTABLISHED.
- Initiator có thể ở direction forward hoặc backward; A/B luôn theo packet
  đầu tiên quan sát được. Context bất biến, riêng mỗi flow lifetime, xóa khi
  remove_flow(); không dùng counters để đoán bước handshake.
- SYN/SYN/ACK gửi lại không làm lùi evidence hoặc state; mỗi observation vẫn
  tăng statistics. ACK+PSH/ECE có thể hoàn tất; FIN/RST không hoàn tất handshake.
- Tracker dựng statistics/state/association trước khi commit bảng, context và
  generation. Skip/error không đổi các phần này; raw/decoded/normalized và
  association của event cũ được giữ nguyên. UDP vẫn state=null.
- 40 tests mới passed, T08/T11/T13 regression PASS; full suite 675 passed tại
  commit mã nguồn. Chi tiết và log tại `TEST/lab02/task13/`.
- T13 artifacts cũ là snapshot Task 12, TCP NEW. Script/test hiện tại xác nhận
  thêm handshake và TCP ESTABLISHED; regression chạy ngoài repo, không ghi đè
  bằng chứng lịch sử. T08/T11 chỉ ACK nên vẫn NEW.
- T07 có PCAP/artifacts và commit riêng sau mã nguồn, xem mục tiếp theo khi
  hoàn thành. Chưa FIN/RST close transitions, timeout/capacity hoặc main CLI
  bài 2; không kiểm tra sequence/ACK numbers, simultaneous open hay reassembly.

### Bài tập 2 — T07 TCP handshake

- PCAP 3 TCP packets không payload: SYN forward → SYN/ACK backward → ACK
  forward. Một flow ID, states HANDSHAKE/HANDSHAKE/ESTABLISHED; final flow
  ESTABLISHED, 3 packet/162 byte, forward 2/108, backward 1/54, SYN=2, ACK=2,
  FIN=RST=0, duration=0.2s và app=UNKNOWN.
- Parser → Decoder → Preprocessor → FlowTracker qua script; exact-match
  expected/actual, JSON round-trip, payload rỗng, sequence fixture và raw/
  decoded/normalized preservation. Không cần root hoặc traffic mạng thật.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t07`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t07_tcp_handshake.py -v`.
- PCAP/config/expected/actual/flows/README/log: `TEST/lab02/T07/`.
- Kết quả: T07 PASS, integration 1 passed; full suite 676 passed.
- Mandatory T01–T08/T11/T13/T14 hoàn thành: 11/14. Còn T09 (TCP close), T10
  (DNS UDP), T12 (timeout). Main CLI bài 2 và capacity cũng chưa triển khai;
  không kết luận đủ bài chỉ từ handshake/statistics đã đạt.

### Bài tập 2 — TCP close (Task 14)

- `ids/flows/tcp.py`: TcpClose frozen nhớ FIN của từng chiều và ACK từ chiều
  đối diện. FIN đầu tiên → CLOSING; chỉ khi cả hai FIN đã có ACK tương ứng mới
  CLOSED. FIN/ACK vừa xác nhận FIN đối diện vừa gửi FIN của mình; một FIN hoặc
  FIN retransmission không thể thay cho FIN của chiều còn lại.
- RST ở state chưa kết thúc → RESET ngay, ưu tiên hơn FIN/SYN. CLOSED/RESET
  giữ nguyên khi gặp late ACK/data/FIN/RST/SYN-ACK; những packet đó vẫn được
  tính vào lifetime đang giữ. SYN+FIN không cung cấp close evidence.
- Tracker giữ terminal record trong resident table cho tới remove/reuse;
  valid bare SYN (không ACK/FIN/RST) sau terminal tạo generation mới, reset
  counters/context/time/orientation, lưu summary lifetime cũ vào completed
  queue. Đây là capture-order heuristic, chưa phân biệt late SYN bằng seq.
- export_flows() trả resident records và queued summaries. Hàm mới
  drain_completed_flows() lấy/xóa queue để caller ghi output; remove_flow()
  trả summary cho caller và xóa hai loại context. Chưa timeout/capacity và
  queue limit; pipeline sau cần drain thường xuyên để giải phóng summaries.
- Statistics/handshake/close/association được tính trước khi commit. Lỗi hoặc
  skip không đổi table/context/generation/queue; raw/decoded/normalized và
  snapshots cũ được giữ nguyên. Sequence/ACK-number không được kiểm tra;
  ACK sau FIN từ chiều ngược là evidence logic, không xác nhận TCP wire state.
- 74 unit tests mới passed; T07/T08/T11/T13 regression PASS; full suite 750
  passed tại commit mã nguồn. API/rules/log: `TEST/lab02/task14/`.
- T13 expected hiện tại: packet 8 CLOSING, packet 9 RESET, final TCP RESET;
  packet/byte/flag/time values giữ nguyên. Artifacts T13 cũ là snapshot Task 12,
  regression mới chạy ngoài repo và lưu log Task 14.
- T09 FIN/RST có artifacts và commit test riêng sau mã nguồn. Còn DNS UDP T10,
  timeout T12, capacity và main CLI bài 2; sẽ triển khai ở các task tiếp theo.

### Bài tập 2 — T09 TCP close

- Hai PCAP độc lập không payload: sau handshake, FIN/ACK → ACK → FIN/ACK →
  ACK kết thúc CLOSED; handshake → RST/ACK kết thúc RESET. Mỗi capture một flow ID, đúng direction và
  state từng packet, thống kê và raw/decoded/normalized preservation.
- FIN: 7 packet/378 byte, forward 4/216, backward 3/162, SYN/ACK/FIN/RST=2/6/2/0,
  duration=0.6s. RST: 4/216, forward 2/108, backward 2/108, flags=2/3/0/1,
  duration=0.3s. App UNKNOWN vì chỉ có control packets.
- Expected literals exact-match; JSON round-trip, TCP flags, sequence fixture
  và directional sums được kiểm tra. Script dùng Parser → Decoder →
  Preprocessor → FlowTracker; main.py vẫn là CLI bài 1.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t09`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t09_tcp_close.py -v`.
- PCAP/config/expected/actual/flows trong `TEST/lab02/T09/fin/` và `rst/`;
  README và log chung tại `TEST/lab02/T09/`.
- Kết quả: T09 PASS cả FIN/RST; integration 2 passed; full suite 752 passed.
- Mandatory T01–T09/T11/T13/T14 hoàn thành: 12/14; còn T10 DNS UDP và T12
  idle timeout. Capacity/queue bound và main CLI bài 2 còn cần triển khai.

### Bài tập 2 — UDP DNS flow tracking (Task 15)

- DNS parser, Preprocessor và FlowTracker hiện có đã xử lý UDP hai chiều;
  task này bổ sung wire-packet fixtures và kiểm thử xuyên pipeline, không cần
  UDP tracker riêng hoặc thay đổi production APIs.
- `tests/lab02/udp_dns_support.py`: DNS query/response A với explicit MAC,
  Raw DNS bytes, UTC microseconds, tùy chọn name compression và payload rỗng/
  unknown; prepare_packet() reload Ethernet bytes rồi parse/decode/preprocess.
- `tests/lab02/test_udp_dns_flow.py`: 19 tests mới, query/response, transaction
  IDs/domain khác nhưng cùng 5-tuple, retransmission, changed IP/port, response
  first, TCP/UDP separation, empty/unknown→DNS, compression, normalization,
  preserved diagnostics, skipped/bad metadata và statistics atomicity.
- UDP state=null, TCP flag counters zero, không gọi TCP state handlers; app
  UNKNOWN nâng lên DNS khi nhận diện được. Direction dựa trên first sender,
  không ép query thành forward nếu capture bắt đầu bằng response.
- Query/response cơ bản: captured lengths 72/100, payload 30/58, totals 2/172,
  forward 1/72, backward 1/100, duration=0.2s. Compressed response 88 bytes,
  tổng cùng query=160 bytes; count wire captured length, không payload length.
- DNS response binary vẫn parse_status=ok, preprocess_status=valid/action=track;
  generic UTF-8 decoder hiện ghi partial/invalid_character_sequence. Đây là
  chẩn đoán character view, không phải lỗi DNS parse; raw Base64/DNS fields
  giữ nguyên. Task 15 kiểm tra bảo toàn chẩn đoán, không đổi decoder policy.
- Kết quả: 19 tests mới passed; T07/T08/T09/T11/T13 regression PASS; full suite
  771 passed tại commit task. Chi tiết API và log: `TEST/lab02/task15/`.
- T10 có PCAP/config/expected/actual/flow snapshots và commit test riêng sau
  phần task. Chưa timeout/capacity/queue bounds/CLI bài 2; fixture không có
  EDNS OPT, không kết luận toàn bộ DNS variants được hỗ trợ từ các tests này.

### Bài tập 2 — T10 DNS UDP query/response

- PCAP 2 packet: 10.0.0.2:53000 → 10.0.0.1:53 query Example.Test A; response
  chiều ngược cùng transaction ID 0x1234, answer 192.0.2.10/TTL300. Một UDP/DNS
  flow ID, direction forward/backward, state=null và TCP flag counters zero.
- Captured bytes query72/response100 (payload30/58); totals 2/172, forward1/72,
  backward1/100, duration=0.2s. Raw domain giữ Example.Test, normalized
  example.test; DNS question/type/answer/counts và diagnostics exact-match.
- DNS parse/preprocess/tracking đều hợp lệ. Response decode_status=partial
  với invalid_character_sequence do generic UTF-8 character view của binary
  payload; expected/log ghi rõ. Raw Base64 khớp PCAP; tracker giữ chẩn đoán.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t10`.
- Test: `./venv/bin/python -m pytest tests/lab02/test_t10_udp_dns.py -v`.
- PCAP/config/expected/actual/flows/README/log: `TEST/lab02/T10/`.
- Kết quả: T10 PASS; integration 1 passed; full suite 772 passed.
- Mandatory T01–T11/T13/T14 hoàn thành: 13/14; còn T12 idle timeout.
  Capacity/queue limits và main CLI bài 2 vẫn cần hoàn thiện ở các task sau.

### Bài tập 2 — Idle timeout/capacity (Task 16)

- FlowTracker(config.tracker) thực thi TCP/UDP timeout, >= boundary, UTC clock
  không lùi, quét theo interval và same-key expiry; skip/invalid không tiến clock.
- evict_oldest xuất/xóa least-recent flow với tie theo ID; skip_new ghi reason,
  giữ bảng. Pending summaries bounded bằng max_pending_summaries, đầy thì
  backpressure. Lifetime mới sau expiry có generation/ID/counters/context mới.
- Stream output dùng pending_summary()/acknowledge_summary() sau write thành
  công; end_reason/end_time/observed_state tách khỏi last_seen/duration. finish()
  xuất batch khi EOF/stop; generation history giữ ổn định ID và chưa bounded.
- 32 tests mới và regression T07–T11/T13 PASS; full suite804 passed. Source/API/
  log tại TEST/lab02/task16/. T12 có evidence và commit riêng ngay sau task.

### Bài tập 2 — T12 Idle timeout

- TCP ACK t0/t1, UDP t0, maintenance t2/t4 không có packet vẫn expire UDP/TCP;
  UDP t4.1 cùng tuple tạo generation2 rồi expire t6.1. Active2→1→0→1→0,
  contexts được dọn, 3 summaries tổng4 packet/192B, end_reason=idle_timeout.
- Tái hiện: `./venv/bin/python -m tests.lab02.reproduce_t12`.
- Evidence và log: TEST/lab02/T12/. Integration1 và full suite805 passed.
- Mandatory T01–T14 đạt14/14; Task17 còn nối config/pipeline/output/live vào CLI.

### Bài tập 2 — CLI pipeline (Task 17)

- `--mode processed`: PCAP/live → Parser → Decoder → Preprocessor → FlowTracker,
  dùng một tracker/phiên và config TOML. `--mode parser` mặc định giữ bài1.
- Event JSONL là ProcessedEvent (packet/decoded/normalized/status/errors/flow);
  flow JSONL là summary flat, thêm end_reason/end_time/observed_state/schema_version.
  Peek/write/ack và finish batches không làm mất/trùng summaries khi queue nhỏ.
- EOF xuất flow còn lại với capture_eof, state TCP theo capture; Ctrl+C live
  đóng socket/xuất capture_stopped. Idle tick vẫn expire dù không có packet.
  Callback và timer cùng thread, persistent socket giữa sniff sessions.
- Config/path/input validation trước output; reject aliases/hardlinks với input
  hoặc output khác. Lỗi capture/I/O exit2, graceful stop thành công exit0.
- Sửa .gitignore anchor /output/ để ids/output writer được commit và clone được.
- 32 new tests PASS; full suite837 passed. Source/API/log tại
  TEST/lab02/task17-source/. Live tests mô phỏng, chưa capture thật trong phiên này.
- Thêm kiểm thử executable qua 13 CLI subprocess: 93 events, 90 observations
  được tracking, 21 summaries. Evidence tại [TEST/lab02/task17/](TEST/lab02/task17/README.md).
  Kiểm thử này 1 passed; full suite sau cùng **838 passed**. Checkout Git sạch
  của commit source cũng đạt837 tests trước khi thêm test executable.

```bash
./venv/bin/python main.py --mode processed --pcap TEST/lab02/T10/input.pcap \
  --config config/default.toml --output output/processed-events.jsonl \
  --flows-output output/flows.jsonl
sudo ./venv/bin/python main.py --mode processed --interface eth0 \
  --config config/default.toml --output output/live-events.jsonl \
  --flows-output output/live-flows.jsonl
```

Chọn interface đúng trên máy. Runtime output vẫn ignore; artifacts kiểm thử nằm
trong TEST. Chưa stream reassembly/TLS và per-key generation history chưa bounded.

## Yêu cầu môi trường

- Python 3.12 trở lên.
- Linux hoặc WSL được khuyến nghị.
- Live capture cần quyền root hoặc Linux capabilities để truy cập raw socket.

Phiên bản đã dùng khi kiểm thử gần nhất ngày 09/10/2026:

- Python 3.12.3.
- Scapy 2.7.0.
- pytest 9.1.1.

## Cài đặt

```bash
python -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Sử dụng

Chương trình yêu cầu chọn đúng một trong hai nguồn packet: file PCAP hoặc network
interface.

### Đọc file PCAP

Đọc một file PCAP và ghi kết quả ra JSONL:

```bash
python main.py \
  --pcap path/to/input.pcap \
  --output output/events.jsonl
```

Ví dụ với dữ liệu kiểm thử transport:

```bash
python -m tests.generate_transport_pcap

python main.py \
  --pcap TEST/transport-test.pcap \
  --output TEST/transport-test.jsonl
```

Kết quả mong đợi:

```text
Created TEST/transport-test.pcap with 5 packets
Processed 5 packets. Output: TEST/transport-test.jsonl
```

### Live capture

Xem danh sách interface có trên máy:

```bash
ip link show
```

Hoặc lấy danh sách interface Scapy có thể sử dụng:

```bash
python - <<'PY'
from scapy.interfaces import get_if_list
print(get_if_list())
PY
```

Bắt packet trực tiếp từ `eth0` và ghi kết quả ra JSONL:

```bash
sudo ./venv/bin/python main.py \
  --interface eth0 \
  --output output/live-events.jsonl
```

Mỗi packet được chuyển ngay vào pipeline và ghi thành một dòng JSON. Nhấn
`Ctrl+C` để dừng capture; chương trình sẽ đóng file output và in tổng số packet
đã xử lý.

Không truyền đồng thời `--pcap` và `--interface`. CLI sẽ báo lỗi nếu thiếu cả hai
nguồn hoặc nếu cả hai cùng xuất hiện.

### Phát hiện bằng Snort rule (bài 3, `--mode detect`)

Chạy pipeline bài 2 kèm Core Engine; mỗi rule khớp sinh một Detection Event:

```bash
./venv/bin/python main.py --mode detect \
  --pcap TEST/BT3/TC08/input.pcap \
  --rules TEST/BT3/TC13/input.rules \
  --output output/events.jsonl \
  --flows-output output/flows.jsonl \
  --detections-output output/detections.jsonl \
  --rules-report output/rules-report.jsonl
```

| Tham số | Ý nghĩa |
|---|---|
| `--rules FILE` | File Snort rule; lặp lại được; đường dẫn tính theo thư mục đang đứng |
| `--engine-config FILE` | TOML của engine, ví dụ `config/engine.toml` (danh sách file rule có enabled, disabled_sids, giới hạn); không truyền thì dùng giá trị mặc định |
| `--detections-output FILE` | Detection Event JSONL (mặc định `output/detections.jsonl`) |
| `--rules-report FILE` | Tùy chọn: JSONL liệt kê mọi rule đã parse, lỗi nạp/rule và tổng kết |
| `--config`, `--flows-output` | Như mode processed của bài 2 |

- Rule invalid/unsupported, dòng lỗi và SID trùng được in thành `warning:` trên
  stderr; các rule đó không chạy, các rule khác vẫn chạy.
- Dừng với mã 2 **trước khi** mở output khi: không có file rule nào được bật, file
  rule không đọc được, nạp dở vì vượt `max_rules`, đường dẫn output trùng input
  hoặc trùng nhau, hoặc dùng tham số detect ở mode khác.
- Live capture: thay `--pcap` bằng `--interface eth0` (cần quyền root như trên).

Kết quả in ra, ví dụ:

```text
Processed 12 packets, wrote 3 flow summaries. Events: output/events.jsonl. Flows: output/flows.jsonl
Rules: 7 loaded, 7 active, 0 invalid, 0 unsupported, 0 disabled, 0 duplicate SID
Detection: 9 detections; 12 events evaluated, 0 rejected by the adapter; 41 candidate checks, 9 matches, 0 skipped. Detections: output/detections.jsonl
```

### Quản lý cảnh báo (bài 4, `--mode alert`)

Alert mode dùng toàn bộ output trung gian của Bài 1–3 và chuyển mỗi
`DetectionEvent` qua Alert Manager:

```bash
./venv/bin/python main.py --mode alert \
  --pcap TEST/BT3/TC08/input.pcap \
  --rules TEST/BT3/TC13/input.rules \
  --alert-config config/alerts.toml \
  --output output/events.jsonl \
  --flows-output output/flows.jsonl \
  --detections-output output/detections.jsonl \
  --alerts-output output/alerts.jsonl \
  --alerts-console
```

`--alerts-output` là change log: một `alert_id` có thể có dòng `created` rồi
nhiều dòng `updated`. Report không cộng các dòng này mà đọc current state trong
SQLite tại `storage.path` của `config/alerts.toml`, tránh đếm lặp các bản cũ.
Các event bị filter/reject vẫn xuất hiện trong summary nhưng không tạo dòng
Alert thông thường.

### Sinh báo cáo bảo mật (bài 4, `--mode report`)

Report mode chạy độc lập sau khi repository đã có dữ liệu:

```bash
./venv/bin/python main.py --mode report \
  --alert-config config/alerts.toml \
  --report-from 2026-12-01T00:00:00Z \
  --report-to 2026-12-02T00:00:00Z \
  --report-severity HIGH \
  --report-sid 100001 \
  --report-json output/security-report.json \
  --report-text output/security-report.txt
```

Khoảng thời gian là nửa mở `[from, to)` và chọn theo `Alert.first_seen`. Có thể
lặp `--report-severity`/`--report-sid`, đồng thời lọc thêm
`--report-src-ip`/`--report-dst-ip`. Bỏ các filter để báo cáo toàn bộ alert trong
period. Timestamp phải có timezone; repository phải tồn tại; report rỗng vẫn là
một text/JSON hợp lệ với số đếm bằng 0.

## Pipeline xử lý

```text
PCAP file ──→ PcapReader ──┐
                           ├──→ process_packet()
Interface ──→ sniff ───────┘
                                  ↓
                            parse_packet()
                                  ↓
IPv4 parser
    ↓
TCP/UDP parser
    ↓
Application protocol detector
    ├── HTTP parser
    ├── DNS parser
    ├── SMTP parser
    └── UNKNOWN
    ↓
PacketEvent → Decoder/Preprocessor → Flow Tracker → ProcessedEvent/Flow JSONL
                                              ↓
                                        Core Engine
                                              ↓
                                      DetectionEvent JSONL
                                              ↓
                                         Alert Manager
                                 ┌────────────┴─────────────┐
                                 ↓                          ↓
                         SQLite repository          Alert change log
                                 ↓                  JSONL/console
                        Report Generator
                                 ↓
                         Text + JSON report
```

Hai nguồn cùng gọi `parse_packet()` nên không có parser riêng cho live traffic
và PCAP. Core Engine chỉ phát detection; Alert Module quản lý cảnh báo; Report
Module chỉ đọc repository đã lưu.

## Cấu trúc project

```text
main.py                         Điểm khởi chạy chương trình
ids/
├── cli.py                     CLI và điều phối PCAP/live capture
├── models.py                  Cấu trúc PacketEvent
├── pipeline.py                Pipeline parse packet
├── processing_pipeline.py     Decoder/Preprocessor/Flow/Engine/Alert orchestration
├── capture/
│   ├── pcap.py                Đọc file PCAP
│   └── live.py                Bắt packet từ network interface
├── parsers/
│   ├── network.py             IPv4 parser
│   ├── transport.py           TCP/UDP parser
│   └── application/
│       ├── detector.py        Nhận diện HTTP, DNS và SMTP
│       ├── http.py            HTTP/1.x request/response parser
│       ├── dns.py             DNS query/response parser
│       ├── smtp.py            SMTP command/response/MIME adapter
│       └── mime.py            Header và raw body của MIME entity
├── engine/                    Rule loader/parser/matcher và DetectionEvent
├── alerts/                    Validation, severity, filter, aggregation, SQLite/output
├── reports/                   Query statistics, report model và text/JSON output
└── output/
    └── jsonl.py               JSON Lines writer
tests/                         Kiểm thử tự động và script sinh PCAP
TEST/                          PCAP, JSONL, log và tài liệu kiểm thử
```

## Cấu trúc event

Mỗi dòng trong output là một JSON object. Ví dụ rút gọn:

```json
{
  "schema_version": "1.0",
  "packet_id": 1,
  "timestamp": "2026-09-17T00:00:00.000000Z",
  "source": {
    "type": "pcap",
    "name": "transport-test.pcap"
  },
  "network": {
    "protocol": "IPv4",
    "src_ip": "10.0.0.1",
    "dst_ip": "10.0.0.2"
  },
  "transport": {
    "protocol": "TCP",
    "src_port": 51000,
    "dst_port": 8080,
    "fields": {
      "flags": ["SYN"],
      "sequence_number": 1000
    }
  },
  "application": {
    "protocol": "UNKNOWN",
    "kind": null,
    "fields": {}
  },
  "parse_status": "ok",
  "errors": []
}
```

## Kiểm thử

Chạy toàn bộ test:

```bash
./venv/bin/python -m pytest -q
```

Chạy riêng Bài 4 và kiểm tra hồ sơ nộp:

```bash
./venv/bin/python -m pytest tests/bt4 -q
./venv/bin/python -m pytest tests/bt4/test_task17_submission_audit.py -v
```

Bằng chứng chính thức của Bài 4 nằm trong
[`TEST/BT3/BT4/TC01` … `TC14`](TEST/BT3/BT4/). Mỗi thư mục có mô tả case,
input, expected, actual và log; [`task17`](TEST/BT3/BT4/task17/README.md) chứa
bảng đối chiếu yêu cầu PDF và kết quả hồi quy cuối.

Chạy từng test case transport:

```bash
python -m pytest -v tests/test_pcap_pipeline.py::test_tcp_handshake
python -m pytest -v tests/test_pcap_pipeline.py::test_tcp_data
python -m pytest -v tests/test_pcap_pipeline.py::test_udp_data
```

Chạy test cho application protocol detector:

```bash
python -m pytest -v tests/test_application_detector.py
```

Chạy các test HTTP bắt buộc:

```bash
python -m pytest -v tests/test_http_get.py
python -m pytest -v tests/test_http_post.py
python -m pytest -v tests/test_http_response.py
```

Chạy các test DNS bắt buộc:

```bash
python -m pytest -v tests/test_dns_query.py
python -m pytest -v tests/test_dns_response.py
```

Chạy các test SMTP hiện có:

```bash
python -m pytest -v tests/test_smtp_parser.py
python -m pytest -v tests/test_smtp_command.py
python -m pytest -v tests/test_smtp_response.py
```

Chạy test unknown protocol:

```bash
python -m pytest -v tests/test_unknown_protocol.py
```

Chạy test malformed packet:

```bash
python -m pytest -v tests/test_malformed_packet.py
```

Chạy test live capture adapter và live pipeline:

```bash
python -m pytest -v tests/test_live_capture.py
python -m pytest -v tests/test_live_pipeline.py
```

Các test live capture tự động mock Scapy `sniff`, vì vậy không cần quyền root,
không phụ thuộc interface của máy chạy test và vẫn kiểm tra packet được chuyển
vào pipeline chung rồi ghi ra JSONL.

Tài liệu và log kết quả:

- [TCP handshake](TEST/tcp-handshake.md)
- [TCP data](TEST/tcp-data.md)
- [UDP data](TEST/udp.md)
- [PCAP đầu vào](TEST/transport-test.pcap)
- [JSONL đầu ra](TEST/transport-test.jsonl)
- [HTTP GET](TEST/http-get.md)
- [HTTP POST](TEST/http-post.md)
- [HTTP response](TEST/http-response.md)
- [DNS query](TEST/dns-query.md)
- [DNS response](TEST/dns-response.md)
- [SMTP command](TEST/smtp-command.md)
- [SMTP response](TEST/smtp-response.md)
- [Unknown protocol](TEST/unknown-protocol.md)
- [Malformed packet](TEST/malformed-packet.md)

TC-09 SMTP command có đầy đủ artifact:

- [PCAP đầu vào](TEST/smtp-command.pcap)
- [JSONL đầu ra](TEST/smtp-command.jsonl)
- [Log kiểm thử](TEST/smtp-command-result.txt)

TC-10 SMTP response có đầy đủ artifact:

- [PCAP đầu vào](TEST/smtp-response.pcap)
- [JSONL đầu ra](TEST/smtp-response.jsonl)
- [Log kiểm thử](TEST/smtp-response-result.txt)

TC-11 unknown protocol có đầy đủ artifact:

- [PCAP đầu vào](TEST/unknown-protocol.pcap)
- [JSONL đầu ra](TEST/unknown-protocol.jsonl)
- [Log kiểm thử](TEST/unknown-protocol-result.txt)

TC-12 malformed packet có đầy đủ artifact:

- [PCAP đầu vào](TEST/malformed-packet.pcap)
- [JSONL đầu ra](TEST/malformed-packet.jsonl)
- [Log kiểm thử](TEST/malformed-packet-result.txt)

Kết quả kiểm thử hiện tại:

```text
62 passed
```

Tiến độ test case bắt buộc: 12/12, đạt 100%.

## Giới hạn hiện tại

- Live capture đã có automated test bằng packet giả lập, nhưng chưa lưu artifact
  của một phiên capture thủ công trên network interface thật trong `TEST/`.
- PCAP kiểm thử transport được tạo bằng Scapy, chưa phải capture từ traffic
  thực tế.
- HTTP parser xử lý một message nằm trọn trong một TCP packet; chưa ghép HTTP
  message bị chia trên nhiều TCP segment.
- Chưa giải mã `Transfer-Encoding: chunked`; body chunked hiện được giữ ở
  dạng raw body.
- Header trùng tên được nối bằng dấu phẩy trong output chuẩn hóa.
- DNS response bắt buộc hiện được kiểm thử với bản ghi `A`; parser lưu được
  các resource record khác dưới dạng dữ liệu JSON an toàn nhưng chưa có test
  riêng cho từng loại record.
- SMTP command và response hiện được kiểm thử bằng PCAP sinh bởi Scapy;
  chưa có capture SMTP từ lưu lượng thực tế.
- Malformed packet test sử dụng các frame bị cắt và payload lỗi được tạo có
  chủ đích bằng Scapy; chưa kiểm thử với PCAP hỏng thu từ môi trường thật.
- Parser làm việc trên từng packet và chưa ghép dữ liệu từ nhiều TCP segment.
- Chương trình mới hỗ trợ IPv4 với TCP hoặc UDP.

## Sử dụng AI

- Công cụ: OpenAI Codex.
- Mục đích: tư vấn kiến trúc, thiết kế cấu trúc event, hướng dẫn và hỗ trợ
  triển khai PCAP reader, live capture, IPv4/TCP/UDP parser, application protocol
  detector, pipeline, JSONL writer, kiểm thử tự động và tài liệu kiểm thử.
- Các phần có sử dụng hỗ trợ AI: `ids/models.py`, `ids/output/jsonl.py`,
  `ids/engine/__init__.py`, `ids/engine/models.py`, `tests/bt3/test_models.py`,
  `ids/engine/adapter.py`, `ids/flows/roles.py`, `tests/bt3/test_adapter.py`,
  `tests/bt3/test_adapter_pipeline.py`, `tests/bt3/reproduce_task02.py`,
  `docs/BT3_SCOPE.md`,
  `ids/processing_models.py`, `tests/lab02/test_processing_models.py`,
  `ids/flows/models.py`, `tests/lab02/test_flow_models.py`,
  `ids/flows/tracker.py`, `tests/lab02/test_flow_tracker.py`,
  `ids/flows/statistics.py`, `tests/lab02/test_flow_statistics.py`,
  `tests/lab02/reproduce_t12.py`, `tests/lab02/test_t12_idle_timeout.py`,
  `ids/processing_pipeline.py`, `tests/lab02/test_processed_cli.py`,
  `tests/lab02/test_processing_pipeline.py`, `tests/lab02/test_periodic_capture.py`,
  `tests/lab02/reproduce_task17_cli.py`, `tests/lab02/test_task17_cli_replay.py`,
  `ids/flows/expiry.py`, `tests/lab02/test_flow_expiry.py`,
  `ids/flows/tcp.py`, `tests/lab02/test_tcp_handshake.py`,
  `tests/lab02/test_tcp_close.py`,
  `tests/lab02/udp_dns_support.py`, `tests/lab02/test_udp_dns_flow.py`,
  `tests/lab02/reproduce_t10.py`, `tests/lab02/test_t10_udp_dns.py`,
  `tests/lab02/reproduce_t09.py`, `tests/lab02/test_t09_tcp_close.py`,
  `tests/lab02/reproduce_t07.py`, `tests/lab02/test_t07_tcp_handshake.py`,
  `tests/lab02/flow_pcap_support.py`,
  `tests/lab02/reproduce_t08.py`, `tests/lab02/test_t08_bidirectional_flow.py`,
  `tests/lab02/reproduce_t11.py`, `tests/lab02/test_t11_concurrent_flows.py`,
  `tests/lab02/reproduce_t13.py`, `tests/lab02/test_t13_flow_statistics.py`,
  `ids/config.py`, `config/default.toml`, `tests/lab02/test_config.py`,
  `ids/decoders/text.py`, `ids/decoders/decoder.py`,
  `tests/lab02/test_decoder_text.py`,
  `ids/decoders/http.py`, `tests/lab02/test_decoder_http.py`,
  `ids/decoders/html.py`, `tests/lab02/test_decoder_html.py`,
  `ids/parsers/application/mime.py`, `ids/decoders/mime.py`,
  `tests/lab02/test_decoder_mime.py`,
  `ids/preprocessors/__init__.py`, `ids/preprocessors/validation.py`,
  `tests/lab02/test_validation.py`,
  `ids/preprocessors/normalization.py`, `ids/preprocessors/preprocessor.py`,
  `tests/lab02/test_normalization.py`,
  `ids/preprocessors/policy.py`, `tests/lab02/test_preprocessor_policy.py`,
  `tests/lab02/preprocessor_case_support.py`,
  `tests/lab02/reproduce_t06.py`, `tests/lab02/test_t06_missing_fields.py`,
  `tests/lab02/reproduce_t14.py`, `tests/lab02/test_t14_malformed_events.py`,
  `tests/lab02/event_file_support.py`, `tests/lab02/reproduce_t05.py`,
  `tests/lab02/test_t05_normalization.py`,
  `tests/lab02/smtp_pcap_support.py`, `tests/lab02/reproduce_t03.py`,
  `tests/lab02/test_t03_smtp_mime.py`,
  `tests/lab02/reproduce_t02.py`, `tests/lab02/test_t02_html_entity.py`,
  `tests/lab02/http_pcap_support.py`,
  `tests/lab02/reproduce_t01.py`, `tests/lab02/test_t01_url_decode.py`,
  `tests/lab02/reproduce_http_form.py`, `tests/lab02/test_http_form_pcap.py`,
  `tests/lab02/reproduce_t04.py`, `tests/lab02/test_t04_invalid_bytes.py`,
  `ids/capture/pcap.py`, `ids/capture/live.py`, `ids/parsers/network.py`,
  `ids/parsers/transport.py`, `ids/parsers/application/detector.py`,
  `ids/parsers/application/http.py`, `ids/parsers/application/dns.py`,
  `ids/parsers/application/smtp.py`, `ids/pipeline.py`, `ids/cli.py`,
  `ids/alerts/`, `ids/reports/`, `config/alerts.toml`,
  `ids/processing_pipeline.py`, `main.py`, các file trong `tests/` và tài liệu
  trong `TEST/`, gồm toàn bộ mã/kiểm thử/tài liệu Bài 4 được khai báo cụ thể ở
  bảng “Khai báo sử dụng công cụ AI — Bài 4”.
- Người thực hiện có trách nhiệm kiểm tra, chạy thử và hiểu mã nguồn trước khi
  nộp bài.

## Kế hoạch tiếp theo

1. Kiểm thử traffic thực tế trên interface của máy, lưu events/flows/detections/
   alerts và log
   thao tác để bổ sung bằng chứng ngoài các PCAP tổng hợp và live mock tests.
2. Nghiên cứu TCP stream reassembly cho message qua nhiều segment; đây là
   hướng mở rộng từ giới hạn parser hiện tại.
3. Nếu mở rộng ngoài phạm vi bài tập: thêm retention/rotation cho Alert SQLite,
   export SIEM hoặc dashboard. Các mục này không phải yêu cầu Bài 4.
