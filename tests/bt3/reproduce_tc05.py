"""TC05: direction -> and <> match the right way / both ways.

Chain: input.rules → load_rules() → parse_rule() → match_rule() for every
rule × event pair. The indexer is bypassed on purpose so every NO_MATCH is
visible. Events: synthetic packets plus the first T01 packet and both T10
packets replayed through decoder/preprocessor/tracker/adapter.
"""

import argparse
import json
import sys
from pathlib import Path

from ids.engine.config import RuleFile
from ids.engine.loader import load_rules
from ids.engine.matching.matcher import match_rule
from ids.engine.parser import parse_rule
from tests.bt3.engine_support import ROOT, make_input, pcap_inputs


CASE = ROOT / "TEST" / "BT3" / "TC05"
SYNTHETIC = [
    ("synthetic client to web", ("TCP", "10.0.0.5", 52133, "192.168.1.20", 80)),
    ("synthetic web reply", ("TCP", "192.168.1.20", 80, "10.0.0.5", 52133)),
    ("trap: IPs swapped, ports not", ("TCP", "192.168.1.20", 52133, "10.0.0.5", 80)),
    ("other host in 10.0.0.0/24", ("TCP", "10.0.0.6", 40000, "192.168.1.20", 80)),
]


def rules() -> list:
    report = load_rules([RuleFile(CASE / "input.rules")])
    results = [parse_rule(rule) for rule in report.rules]
    if report.issues or any(result.rule is None for result in results):
        raise RuntimeError("TC05 rules must load and parse")
    return [result.rule for result in results]


def events() -> list:
    labelled = [(label, make_input(*values, number=index)) for index, (label, values) in enumerate(SYNTHETIC, 1)]
    labelled.append(("T01 pcap packet 1", pcap_inputs(ROOT / "TEST/lab02/T01/input.pcap")[0]))
    dns = pcap_inputs(ROOT / "TEST/lab02/T10/input.pcap")
    labelled += [("T10 pcap packet 1 (query)", dns[0]), ("T10 pcap packet 2 (response)", dns[1])]
    return labelled


def _tuple(engine_input) -> str:
    network, transport = engine_input.event.normalized["network"], engine_input.event.normalized["transport"]
    return (f"{transport['protocol']} {network['src_ip']}:{transport['src_port']} -> "
            f"{network['dst_ip']}:{transport['dst_port']}")


def run() -> list[dict]:
    loaded = rules()
    return [{"label": label, "tuple": _tuple(item),
             "results": [match_rule(rule, item).to_dict() for rule in loaded]}
            for label, item in events()]


def comparable(actual: list[dict]) -> list[dict]:
    def cell(result: dict) -> dict:
        orientation = next((check.split(":")[1] for check in result["checks"] if check.startswith("header:")), None)
        return {"sid": result["sid"], "status": result["status"], "orientation": orientation, "failed": result["failed"]}
    return [{"label": row["label"], "tuple": row["tuple"], "results": [cell(result) for result in row["results"]]}
            for row in actual]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=CASE)
    args = parser.parse_args()

    actual = run()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "actual.json").write_text(json.dumps(actual, indent=1) + "\n", encoding="utf-8")
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))

    for row in comparable(actual):
        print(f"{row['label']}: {row['tuple']}")
        for result in row["results"]:
            detail = result["orientation"] or ", ".join(result["failed"])
            print(f"   {result['sid']}  {result['status']:<8} {detail}")
    if comparable(actual) != expected:
        print("TC05 FAIL: actual.json differs from expected.json")
        return 1
    matches = sum(cell["status"] == "MATCH" for row in expected for cell in row["results"])
    print(f"TC05 PASS: {sum(len(row['results']) for row in expected)} rule x event results match expected.json "
          f"({matches} MATCH)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
