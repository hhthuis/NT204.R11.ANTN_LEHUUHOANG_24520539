"""TC07: a rule whose header does not match is rejected before content matching.

Chain: input.rules → load_rules() → parse_rule() → match_rule(rule, event, calls)
for every rule × event (indexer bypassed: the matcher's own header check is under
test). Every rule's content is present in the payload, so a rejection can only
come from the header. `calls` is the matcher's real per-stage run counter.
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from ids.engine.config import RuleFile
from ids.engine.loader import load_rules
from ids.engine.matching.matcher import match_rule
from ids.engine.parser import parse_rule
from tests.bt3.engine_support import ROOT, make_input, pcap_inputs


CASE = ROOT / "TEST" / "BT3" / "TC07"


def rules() -> list:
    report = load_rules([RuleFile(CASE / "input.rules")])
    results = [parse_rule(rule) for rule in report.rules]
    if report.issues or any(result.rule is None for result in results):
        raise RuntimeError("TC07 rules must load and parse")
    return [result.rule for result in results]


def events() -> list:
    http = pcap_inputs(ROOT / "TEST/BT3/TC08/input.pcap")[3]
    udp = make_input("UDP", "10.0.0.5", 5353, "192.168.1.20", 80, payload=b"admin")
    return [("TC08 pcap packet 4 (HTTP GET /admin)", http), ("synthetic UDP carrying admin", udp)]


def _tuple(engine_input) -> str:
    network, transport = engine_input.event.normalized["network"], engine_input.event.normalized["transport"]
    return (f"{transport['protocol']} {network['src_ip']}:{transport['src_port']} -> "
            f"{network['dst_ip']}:{transport['dst_port']}")


def run() -> dict:
    loaded = rules()
    totals = Counter()
    rows = []
    for label, item in events():
        assert b"admin" in item.buffers["payload"]
        results = []
        for rule in loaded:
            calls = Counter()
            result = match_rule(rule, item, calls).to_dict()
            result["calls"] = {"header": calls["header"], "content": calls["content"]}
            totals.update(calls)
            results.append(result)
        rows.append({"label": label, "tuple": _tuple(item), "results": results})
    return {"events": rows, "totals": {"header": totals["header"], "content": totals["content"]}}


def comparable(actual: dict) -> dict:
    def cell(result: dict) -> dict:
        return {"sid": result["sid"], "status": result["status"], "stage": result["stage"], "failed": result["failed"],
                "spans": [[match["start"], match["end"]] for match in result["contents"]], "calls": result["calls"]}
    return {"events": [{"label": row["label"], "tuple": row["tuple"], "results": [cell(item) for item in row["results"]]}
                       for row in actual["events"]],
            "totals": actual["totals"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=CASE)
    args = parser.parse_args()

    actual = run()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "actual.json").write_text(json.dumps(actual, indent=1) + "\n", encoding="utf-8")
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))

    for row in comparable(actual)["events"]:
        print(f"{row['label']}: {row['tuple']}")
        for result in row["results"]:
            where = "" if result["status"] == "MATCH" else f"at {result['stage']}: {', '.join(result['failed'])}"
            print(f"   {result['sid']} {result['status']:<8} {where:<28} header ran {result['calls']['header']}, "
                  f"content ran {result['calls']['content']}")
    print(f"Stage runs in total: {actual['totals']}")
    if comparable(actual) != expected:
        print("TC07 FAIL: actual.json differs from expected.json")
        return 1
    print("TC07 PASS: every header mismatch stopped before content (content ran 0 times for those rules)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
