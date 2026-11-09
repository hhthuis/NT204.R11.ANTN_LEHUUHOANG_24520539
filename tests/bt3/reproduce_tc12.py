"""TC12: flags and dsize match/do not match according to each event.

Chain: input.rules → load_rules() → parse_rule() → match_rule() for every rule ×
packet (indexer bypassed). Packets: all 12 of TEST/BT3/TC08/input.pcap (SYN,
SYN/ACK, ACK, PSH/ACK with data, FIN/ACK) and the UDP DNS query of
TEST/lab02/T10/input.pcap, replayed through decoder/preprocessor/tracker/adapter.
"""

import argparse
import json
import sys
from pathlib import Path

from ids.engine.config import RuleFile
from ids.engine.loader import load_rules
from ids.engine.matching.matcher import match_rule
from ids.engine.parser import parse_rule
from tests.bt3.engine_support import ROOT, pcap_inputs


CASE = ROOT / "TEST" / "BT3" / "TC12"


def rules() -> list:
    report = load_rules([RuleFile(CASE / "input.rules")])
    results = [parse_rule(rule) for rule in report.rules]
    if report.issues or any(result.rule is None for result in results):
        raise RuntimeError("TC12 rules must load and parse")
    return [result.rule for result in results]


def events() -> list:
    return pcap_inputs(ROOT / "TEST/BT3/TC08/input.pcap") + pcap_inputs(ROOT / "TEST/lab02/T10/input.pcap")[:1]


def run() -> list[dict]:
    loaded = rules()
    rows = []
    for number, item in enumerate(events(), 1):
        transport = item.event.normalized["transport"]
        rows.append({"packet": number, "protocol": transport["protocol"], "flags": transport["flags"],
                     "payload_length": item.event.normalized["payload_length"],
                     "results": [match_rule(rule, item).to_dict() for rule in loaded]})
    return rows


def comparable(actual: list[dict]) -> list[dict]:
    return [{"packet": row["packet"], "payload_length": row["payload_length"],
             "results": [{"sid": result["sid"], "status": result["status"], "failed": result["failed"]}
                         for result in row["results"]]}
            for row in actual]


def _expected_view(expected: list[dict]) -> list[dict]:
    return [{"packet": row["packet"], "payload_length": row["payload_length"], "results": row["results"]}
            for row in expected]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=CASE)
    args = parser.parse_args()

    actual = run()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "actual.json").write_text(json.dumps(actual, indent=1) + "\n", encoding="utf-8")
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))

    print("packet  protocol flags            size | " + " ".join(f"{sid % 1000:>4}" for sid in range(1012001, 1012009)))
    for row in actual:
        cells = " ".join(f"{'M' if result['status'] == 'MATCH' else '-':>4}" for result in row["results"])
        flags = ",".join(row["flags"]) if row["flags"] is not None else "n/a"
        print(f"#{row['packet']:<6} {row['protocol']:<8} {flags:<16} {row['payload_length']:>4} | {cells}")
    if comparable(actual) != _expected_view(expected):
        print("TC12 FAIL: actual.json differs from expected.json")
        return 1
    matches = sum(cell["status"] == "MATCH" for row in expected for cell in row["results"])
    print(f"TC12 PASS: {sum(len(row['results']) for row in expected)} results match expected.json ({matches} MATCH)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
