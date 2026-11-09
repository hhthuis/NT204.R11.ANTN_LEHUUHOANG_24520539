"""TC13: one event matching two or more rules produces every match.

Full engine chain on real packets: input.rules → load_rules() → parse_rule() →
RuleRepository → Evaluator.evaluate() → detections_for() → JsonlWriter.
Packets: the 12 packets of TEST/BT3/TC08/input.pcap replayed through the Lab 2
decoder/preprocessor/tracker/adapter. Writes detections.jsonl and actual.json.
"""

import argparse
import json
import sys
from pathlib import Path

from ids.engine.config import RuleFile
from ids.engine.detection import detections_for
from ids.engine.evaluator import Evaluator
from ids.engine.loader import load_rules
from ids.engine.parser import parse_rule
from ids.engine.repository import RuleRepository
from ids.output.jsonl import JsonlWriter
from tests.bt3.engine_support import ROOT, pcap_inputs


CASE = ROOT / "TEST" / "BT3" / "TC13"
PCAP = ROOT / "TEST" / "BT3" / "TC08" / "input.pcap"
STAT_KEYS = ("events_evaluated", "events_without_candidates", "events_matched", "candidates",
             "matches", "no_matches", "skipped")


def build_evaluator() -> Evaluator:
    report = load_rules([RuleFile(CASE / "input.rules")])
    repository = RuleRepository(parse_rule(rule) for rule in report.rules)
    if report.issues or repository.report.active != repository.report.total:
        raise RuntimeError("TC13 rules must all load and be valid")
    return Evaluator(repository)


def run(output_dir: Path) -> dict:
    evaluator = build_evaluator()
    packets = []
    lines = 0
    output_dir.mkdir(parents=True, exist_ok=True)
    with JsonlWriter(output_dir / "detections.jsonl") as writer:
        for number, item in enumerate(pcap_inputs(PCAP), 1):
            evaluation = evaluator.evaluate(item)
            detections = detections_for(item, evaluation)
            for detection in detections:
                writer.write(detection)
                lines += 1
            packets.append({"packet": number, "candidates": evaluation.candidates,
                            "detections": [{"sid": item.sid, "msg": item.msg, "match_summary": list(item.match_summary)}
                                           for item in detections]})
    return {"packets": packets, "stats": evaluator.stats.to_dict(), "detection_lines": lines}


def comparable(actual: dict) -> dict:
    return {"packets": [{"packet": row["packet"], "candidates": row["candidates"],
                         "detections": [item["sid"] for item in row["detections"]]} for row in actual["packets"]],
            "stats": {key: actual["stats"][key] for key in STAT_KEYS},
            "detection_lines": actual["detection_lines"]}


def expected_view(expected: dict) -> dict:
    return {**expected, "packets": [{key: row[key] for key in ("packet", "candidates", "detections")}
                                    for row in expected["packets"]]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=CASE)
    args = parser.parse_args()

    actual = run(args.output_dir)
    (args.output_dir / "actual.json").write_text(json.dumps(actual, indent=1, ensure_ascii=False) + "\n",
                                                 encoding="utf-8")
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))

    for row in actual["packets"]:
        sids = ", ".join(str(item["sid"]) for item in row["detections"]) or "-"
        print(f"packet {row['packet']:>2}: candidates {row['candidates']}, detections {len(row['detections'])}: {sids}")
        for item in row["detections"]:
            print(f"      {item['sid']} {item['msg']} | {'; '.join(item['match_summary'])}")
    print("stats:", {key: actual["stats"][key] for key in STAT_KEYS})
    print(f"detections.jsonl lines: {actual['detection_lines']}")
    if comparable(actual) != expected_view(expected):
        print("TC13 FAIL: actual differs from expected.json")
        return 1
    print("TC13 PASS: packet 4 produced 4 detections, packet 5 two, packet 10 three; every match was kept")
    return 0


if __name__ == "__main__":
    sys.exit(main())
