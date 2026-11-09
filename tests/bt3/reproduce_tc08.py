"""TC08: flow:to_server,established matches according to the Flow Tracker.

Chain: input.pcap → parser → decoder → preprocessor → FlowTracker → adapter →
match_rule() for every rule × packet (indexer bypassed to show every result).
Each packet is judged with its own flow snapshot. Regenerate the PCAP with
`python -m tests.bt3.generate_tc08_pcap`.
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


CASE = ROOT / "TEST" / "BT3" / "TC08"


def rules() -> list:
    report = load_rules([RuleFile(CASE / "input.rules")])
    results = [parse_rule(rule) for rule in report.rules]
    if report.issues or any(result.rule is None for result in results):
        raise RuntimeError("TC08 rules must load and parse")
    return [result.rule for result in results]


def _summary(engine_input) -> str:
    network, transport = engine_input.event.normalized["network"], engine_input.event.normalized["transport"]
    application = engine_input.event.normalized.get("application") or {}
    text = (f"{network['src_ip']}:{transport['src_port']} -> {network['dst_ip']}:{transport['dst_port']} "
            f"{','.join(transport['flags'])}")
    if application.get("protocol") not in (None, "UNKNOWN"):
        text += f" {application['protocol']} {application['kind']}"
    return text


def run() -> list[dict]:
    loaded = rules()
    rows = []
    for number, item in enumerate(pcap_inputs(CASE / "input.pcap"), 1):
        context = item.flow
        rows.append({
            "packet": number, "packet_summary": _summary(item),
            "state": context.record.state.value if context else None,
            "established": context.established if context else None,
            "client": f"{context.client.ip}:{context.client.port}" if context and context.client else None,
            "role_reason": context.role_reason if context else None,
            "results": [match_rule(rule, item).to_dict() for rule in loaded],
        })
    return rows


def comparable(actual: list[dict]) -> list[dict]:
    keys = ("sid", "status", "stage", "code", "failed")
    return [{"packet": row["packet"], "packet_summary": row["packet_summary"], "state": row["state"],
             "established": row["established"], "client": row["client"],
             "results": [{key: result[key] for key in keys} for result in row["results"]]}
            for row in actual]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=CASE)
    args = parser.parse_args()

    actual = run()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "actual.json").write_text(json.dumps(actual, indent=1) + "\n", encoding="utf-8")
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))

    for row in actual:
        print(f"#{row['packet']:<2} {row['packet_summary']}")
        print(f"    context: state={row['state']} established={row['established']} client={row['client']} "
              f"({row['role_reason']})")
        for result in row["results"]:
            detail = "" if result["status"] == "MATCH" else f"{result['stage']}: {', '.join(result['failed'])}"
            print(f"    {result['sid']} {result['status']:<8} {detail}")
    if comparable(actual) != expected:
        print("TC08 FAIL: actual.json differs from expected.json")
        return 1
    counts = {status: sum(result["status"] == status for row in actual for result in row["results"])
              for status in ("MATCH", "NO_MATCH", "SKIPPED")}
    print(f"TC08 PASS: {len(actual)} packets x {len(actual[0]['results'])} rules match expected.json {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
