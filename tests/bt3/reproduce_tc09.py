"""TC09: content with/without nocase tells case apart correctly.

Chain: input.rules → load_rules() → parse_rule() → match_rule() for every rule ×
event (indexer bypassed). Events: synthetic payloads and two HTTP requests from
TEST/BT3/TC08/input.pcap replayed through decoder/preprocessor/tracker/adapter.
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


CASE = ROOT / "TEST" / "BT3" / "TC09"
SYNTHETIC = [
    ("synthetic lowercase", b"GET /admin HTTP/1.1"),
    ("synthetic uppercase", b"GET /ADMIN HTTP/1.1"),
    ("synthetic mixed case, lowercase method", b"get /AdMiN HTTP/1.1"),
    ("synthetic no admin", b"GET /index.html HTTP/1.1"),
    ("synthetic empty payload", b""),
]


def rules() -> list:
    report = load_rules([RuleFile(CASE / "input.rules")])
    results = [parse_rule(rule) for rule in report.rules]
    if report.issues or any(result.rule is None for result in results):
        raise RuntimeError("TC09 rules must load and parse")
    return [result.rule for result in results]


def events() -> list:
    labelled = [(label, make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, payload=payload,
                                   flags=("PSH", "ACK"), number=index))
                for index, (label, payload) in enumerate(SYNTHETIC, 1)]
    replay = pcap_inputs(ROOT / "TEST/BT3/TC08/input.pcap")
    labelled += [("TC08 pcap packet 4", replay[3]), ("TC08 pcap packet 10", replay[9])]
    return labelled


def run() -> list[dict]:
    loaded = rules()
    return [{"label": label, "payload": item.buffers["payload"].decode("latin-1"),
             "results": [match_rule(rule, item).to_dict() for rule in loaded]}
            for label, item in events()]


def comparable(actual: list[dict]) -> list[dict]:
    def cell(result: dict) -> dict:
        return {"sid": result["sid"], "status": result["status"], "failed": result["failed"],
                "spans": [[match["start"], match["end"]] for match in result["contents"]]}
    return [{"label": row["label"], "payload": row["payload"], "results": [cell(result) for result in row["results"]]}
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
        print(f"{row['label']}: {row['payload'].splitlines()[0] if row['payload'] else '(empty)'!r}")
        for result in row["results"]:
            detail = " ".join(f"[{start},{end})" for start, end in result["spans"]) or ", ".join(result["failed"])
            print(f"   {result['sid']} {result['status']:<8} {detail}")
    if comparable(actual) != expected:
        print("TC09 FAIL: actual.json differs from expected.json")
        return 1
    matches = sum(cell["status"] == "MATCH" for row in expected for cell in row["results"])
    print(f"TC09 PASS: {sum(len(row['results']) for row in expected)} results match expected.json ({matches} MATCH)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
