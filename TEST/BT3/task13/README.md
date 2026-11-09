# Bài 3 — Giai đoạn 4, Task 13: Rule Evaluation Engine

Mã: [ids/engine/evaluator.py](../../../ids/engine/evaluator.py) (Evaluator,
EvaluationResult, RuleMatch, EvaluationStats). Chi tiết: docs/BT3_SCOPE.md mục 19.

6 kiểm thử trong tests/bt3/test_evaluator.py:

| Nhóm | Nội dung kiểm tra |
|---|---|
| Nhiều match | Một event HTTP khớp 3 rule (2 content, 1 dsize ip/any) → trả cả 3, theo thứ tự nạp, kèm bằng chứng content |
| Phân loại | Candidate không khớp tính no_match; flow không có context → skipped kèm mã |
| Lọc candidate | Rule sai port/protocol không bao giờ được matcher chạy: số lần header chạy = tổng candidate |
| Bộ đếm | 3 event: events/candidates/matches/no_match/skipped; matches + no_matches + skipped = candidates; skip_reasons; stage_runs |
| Không có candidate | events_without_candidates, không stage nào chạy |
| disabled_sids | Rule bị tắt không được đánh giá |
| Flow context | Event qua FlowTracker thật, flow:to_server khớp |
| JSON | Thống kê và kết quả export được |

```bash
./venv/bin/python -m pytest tests/bt3/test_evaluator.py -v
./venv/bin/python -m pytest -q
```

Kết quả (result.txt): 6 passed; toàn bộ suite 1333 passed; cả hai exit code 0.
TC13 (một event khớp ≥ 2 rule, sinh đủ kết quả) làm sau Task 14 để kiểm chứng
đến tận Detection Event.
