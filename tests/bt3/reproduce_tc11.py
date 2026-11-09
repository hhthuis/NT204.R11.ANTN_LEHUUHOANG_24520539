"""TC11: two or more contents with distance/within — relative matching.

Chain: input.rules → load_rules() → parse_rule() → match_rule() for every rule ×
payload (indexer bypassed). Includes the three Snort documentation examples,
two backtracking cases (a later occurrence completes the chain) and a real HTTP
request from TEST/BT3/TC08/input.pcap.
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


CASE = ROOT / "TEST" / "BT3" / "TC11"
PAYLOADS = [
    ("P1 ABCxEFG", b"ABCxEFG"),
    ("P2 ABCEFG (EFG too early for distance 1)", b"ABCEFG"),
    ("P3 ABCxxEFG (one byte past within 3)", b"ABCxxEFG"),
    ("P4 EFG ends exactly 10 bytes after ABC", b"ABC1234567EFG"),
    ("P5 EFG ends 11 bytes after ABC", b"ABC12345678EFG"),
    ("P6 DEFGHI", b"DEFGHI"),
    ("P7 DEF-GHI", b"DEF-GHI"),
    ("P8 second user is the right anchor", b"user=bob; ............... user=eve&pass=1"),
    ("P9 second Y completes the chain", b"X_Y___YZzzzzzZ"),
]
EXTRA = [("P11 extra slash pushes admin out", b"GET //admin")]


def rules() -> list:
    report = load_rules([RuleFile(CASE / "input.rules")])
    results = [parse_rule(rule) for rule in report.rules]
    if report.issues or any(result.rule is None for result in results):
        raise RuntimeError("TC11 rules must load and parse")
    return [result.rule for result in results]


def _synthetic(label: str, payload: bytes, number: int):
    return label, make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, payload=payload,
                             flags=("PSH", "ACK"), number=number)


def events() -> list:
    labelled = [_synthetic(label, payload, index) for index, (label, payload) in enumerate(PAYLOADS, 1)]
    labelled.append(("P10 TC08 pcap packet 4", pcap_inputs(ROOT / "TEST/BT3/TC08/input.pcap")[3]))
    labelled += [_synthetic(label, payload, 100 + index) for index, (label, payload) in enumerate(EXTRA)]
    return labelled


def _show(payload: bytes) -> str:
    return payload.decode("latin-1").encode("unicode_escape").decode("ascii")


def run() -> list[dict]:
    loaded = rules()
    return [{"label": label, "payload": _show(item.buffers["payload"]),
             "results": [match_rule(rule, item).to_dict() for rule in loaded]}
            for label, item in events()]


def comparable(actual: list[dict]) -> list[dict]:
    def cell(result: dict) -> dict:
        return {"sid": result["sid"], "status": result["status"],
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
        found = [f"{result['sid'] % 1000}:" + "".join(f"[{a},{b})" for a, b in result["spans"])
                 for result in row["results"] if result["status"] == "MATCH"]
        print(f"{row['label']:<44} {'  '.join(found) or 'no rule matched'}")
    if comparable(actual) != expected:
        print("TC11 FAIL: actual.json differs from expected.json")
        return 1
    matches = sum(cell["status"] == "MATCH" for row in expected for cell in row["results"])
    print(f"TC11 PASS: {sum(len(row['results']) for row in expected)} results match expected.json ({matches} MATCH)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
