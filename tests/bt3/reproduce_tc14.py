"""TC14: a Detection Event carries sid/msg/flow/5-tuple/protocol/match info.

Full engine chain: input.rules → load_rules() → parse_rule() → RuleRepository →
Evaluator → detections_for() → JsonlWriter. Packets: TEST/BT3/TC14/input.pcap
(the PDF's directory-traversal example, with handshake) and the DNS query of
TEST/lab02/T10/input.pcap. detections.jsonl is read back and compared field by
field with expected.json. Regenerate the PCAP with
`python -m tests.bt3.generate_tc14_pcap`.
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


CASE = ROOT / "TEST" / "BT3" / "TC14"
FIELDS = ("timestamp", "sid", "rev", "msg", "priority", "classtype", "src", "dst", "protocol",
          "application_protocol", "flow_id", "packet_id", "match_summary", "schema_version")


def run(output_dir: Path) -> list[dict]:
    report = load_rules([RuleFile(CASE / "input.rules")])
    repository = RuleRepository(parse_rule(rule) for rule in report.rules)
    if report.issues or repository.report.active != repository.report.total:
        raise RuntimeError("TC14 rules must all load and be valid")
    evaluator = Evaluator(repository)
    sources = [("TC14 pcap packet", pcap_inputs(CASE / "input.pcap")),
               ("T10 pcap packet", pcap_inputs(ROOT / "TEST/lab02/T10/input.pcap")[:1])]
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / "detections.jsonl"
    with JsonlWriter(path) as writer:
        for _, inputs in sources:
            for item in inputs:
                for detection in detections_for(item, evaluator.evaluate(item)):
                    writer.write(detection)
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def comparable(saved: list[dict]) -> list[dict]:
    rows = []
    for line in saved:
        row = {key: line[key] for key in FIELDS}
        row["match_status"] = line["match"]["status"]
        row["match_spans"] = [[item["buffer"], item["start"], item["end"]] for item in line["match"]["contents"]]
        rows.append(row)
    return rows


def expected_view(expected: list[dict]) -> list[dict]:
    return [{key: value for key, value in row.items() if key != "source"} for row in expected]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=CASE)
    args = parser.parse_args()

    saved = run(args.output_dir)
    (args.output_dir / "actual.json").write_text(json.dumps(comparable(saved), indent=1) + "\n", encoding="utf-8")
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))

    for line in saved:
        print(f"sid {line['sid']}/{line['rev']} \"{line['msg']}\" priority={line['priority']} "
              f"classtype={line['classtype']}")
        print(f"   {line['timestamp']}  {line['protocol']} {line['src']['ip']}:{line['src']['port']} -> "
              f"{line['dst']['ip']}:{line['dst']['port']}  app={line['application_protocol']} "
              f"packet={line['packet_id']}")
        print(f"   flow_id={line['flow_id']}")
        print(f"   match: {'; '.join(line['match_summary'])}")
    missing = [key for line in saved for key in FIELDS + ("match",) if key not in line]
    if missing or comparable(saved) != expected_view(expected):
        print("TC14 FAIL: detections.jsonl differs from expected.json" + (f"; missing {missing}" if missing else ""))
        return 1
    print(f"TC14 PASS: {len(saved)} Detection Events have every required field with the expected values")
    return 0


if __name__ == "__main__":
    sys.exit(main())
