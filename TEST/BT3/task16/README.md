# Bài 3 — Giai đoạn 5, Task 16: CLI và cấu hình

Mã: [ids/cli.py](../../../ids/cli.py) (`--mode detect`, `--rules`, `--engine-config`,
`--detections-output`, `--rules-report`, prepare_detection, print_detection_summary),
[ids/engine/ruleset.py](../../../ids/engine/ruleset.py) (build_ruleset, RuleSet,
RuleSetError), giới hạn max_payload_bytes và max_search_steps trong
[ids/engine/config.py](../../../ids/engine/config.py) và
[config/engine.toml](../../../config/engine.toml), truyền xuống adapter/matcher qua
EngineRuntime → Evaluator → match_rule → content. Chi tiết: docs/BT3_SCOPE.md mục 22.

## Chạy CLI thật (result.txt)

| Lệnh | Kết quả |
|---|---|
| detect với config/engine.toml + rule TC13 + rule TC03 trên PCAP TC08 | exit 0; 15 rule nạp, 8 chạy, 7 unsupported (7 dòng `warning:`); 10 detection; output trong `cli/` |
| detect không có file rule nào | exit 2: "No enabled rule file…", không tạo output |
| detect với `--rules missing.rules` | exit 2: "Cannot read rule file: file not found", không tạo output |
| processed với `--rules` | exit 2: tham số detect cần `--mode detect` |

`cli/`: events.jsonl (12), flows.jsonl (3), detections.jsonl (10), rules-report.jsonl
(15 rule + 1 tổng kết) của lần chạy thành công.

## Kiểm thử

19 kiểm thử trong tests/bt3/test_cli_detect.py (chạy lại cùng test config,
distance/within và CLI bài 2):

| Nhóm | Nội dung kiểm tra |
|---|---|
| Chạy đầy đủ | main() mode detect: số event/flow/detection, dòng tổng kết, cảnh báo unsupported trên stderr, rules-report |
| Không ảnh hưởng bài 2 | events/flows của mode detect giống từng byte mode processed |
| Kết hợp cấu hình | File trong engine.toml + `--rules`; disabled_sids tắt rule; SID tắt không tồn tại → cảnh báo |
| Lỗi vận hành | Không có file rule, file thiếu, vượt max_rules → dừng trước khi mở output, output cũ giữ nguyên |
| An toàn đường dẫn | `--detections-output` trùng file rule hoặc PCAP → từ chối, file gốc không bị ghi đè |
| Tham số sai mode | 4 tham số detect × mode parser/processed → exit 2 |
| Giới hạn | Mặc định: không skip; max_search_steps=1 → đúng 2 SKIPPED search_limit_exceeded; max_payload_bytes=10 → 3 issue payload_limit_exceeded và 4 SKIPPED buffer_unavailable |

```bash
./venv/bin/python -m pytest tests/bt3/test_cli_detect.py tests/bt3/test_engine_config.py tests/bt3/test_distance_within.py tests/lab02/test_processed_cli.py -v
./venv/bin/python -m pytest -q
```

Kết quả: 88 passed; toàn bộ suite 1376 passed; cả hai exit code 0.
