"""TC10: offset/depth — a content only matches inside the specified window.

Chain: input.rules → load_rules() → parse_rule() → match_rule() for every rule ×
payload (indexer bypassed). Payloads place the pattern on, just inside and one
byte outside the window; P9 is a real HTTP request from TEST/BT3/TC08/input.pcap.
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


CASE = ROOT / "TEST" / "BT3" / "TC10"
PAYLOADS = [
    ("P1 normal request", b"GET /admin HTTP/1.1"),
    ("P2 leading space shifts by 1", b" GET /admin"),
    ("P3 extra slash shifts admin by 1", b"GET //admin"),
    ("P4 admin starts before offset", b"GET/admin"),
    ("P5 first admin before offset, second after", b"admin /admin"),
    ("P6 FE SMB at byte 4", b"\x00\x00\x00\x00\xfeSMBrest"),
    ("P7 FE SMB at byte 5", b"\x00\x00\x00\x00\x00\xfeSMB"),
    ("P8 mixed case", b"GET /AdMiN"),
]


def rules() -> list:
    report = load_rules([RuleFile(CASE / "input.rules")])
    results = [parse_rule(rule) for rule in report.rules]
    if report.issues or any(result.rule is None for result in results):
        raise RuntimeError("TC10 rules must load and parse")
    return [result.rule for result in results]


def events() -> list:
    labelled = [(label, make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, payload=payload,
                                   flags=("PSH", "ACK"), number=index))
                for index, (label, payload) in enumerate(PAYLOADS, 1)]
    labelled.append(("P9 TC08 pcap packet 4", pcap_inputs(ROOT / "TEST/BT3/TC08/input.pcap")[3]))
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
        cells = "  ".join(f"{result['sid'] % 1000}:" + ("".join(f"[{a},{b})" for a, b in result["spans"]) or "-")
                          for result in row["results"])
        print(f"{row['label']:<45} {cells}")
    if comparable(actual) != expected:
        print("TC10 FAIL: actual.json differs from expected.json")
        return 1
    matches = sum(cell["status"] == "MATCH" for row in expected for cell in row["results"])
    print(f"TC10 PASS: {sum(len(row['results']) for row in expected)} results match expected.json ({matches} MATCH)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
