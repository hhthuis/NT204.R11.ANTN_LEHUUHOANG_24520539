"""TC06: the indexer returns the right candidate rules for IP/TCP/UDP/any.

Chain: engine.toml → load_rules() → parse_rule() → RuleRepository, then
candidates_for() on EngineInputs from synthetic packets and two Lab 2 PCAPs
(T01 HTTP, T10 DNS) replayed through decoder/preprocessor/tracker/adapter.
Writes actual.json and compares it with expected.json.
"""

import argparse
import json
import sys
from pathlib import Path

from ids.engine.config import load_engine_config
from ids.engine.loader import load_rules
from ids.engine.parser import parse_rule
from ids.engine.repository import RuleRepository
from tests.bt3.engine_support import ROOT, make_input, pcap_inputs


CASE = ROOT / "TEST" / "BT3" / "TC06"
SYNTHETIC = [
    ("synthetic client to web", ("TCP", "10.0.0.5", 52133, "192.168.1.20", 80)),
    ("synthetic web reply", ("TCP", "192.168.1.20", 80, "10.0.0.5", 52133)),
    ("synthetic FTP server to client", ("TCP", "10.0.0.9", 21, "10.0.0.5", 40000)),
    ("synthetic HTTPS", ("TCP", "10.0.0.5", 52000, "1.1.1.1", 443)),
    ("synthetic UDP other port", ("UDP", "10.0.0.5", 5000, "10.0.0.6", 6000)),
]
PCAPS = [("T01", "TEST/lab02/T01/input.pcap"), ("T10", "TEST/lab02/T10/input.pcap")]


def build_repository() -> RuleRepository:
    config = load_engine_config(CASE / "engine.toml")
    report = load_rules(config.rules.files, config.limits)
    if report.issues:
        raise RuntimeError(f"Unexpected loader issues: {report.issues}")
    return RuleRepository((parse_rule(rule, config.limits) for rule in report.rules), config.rules.disabled_sids)


def inputs() -> list:
    labelled = [(label, make_input(*values, number=index)) for index, (label, values) in enumerate(SYNTHETIC, 1)]
    for name, path in PCAPS:
        labelled += [(f"{name} pcap packet {index}", item) for index, item in enumerate(pcap_inputs(ROOT / path), 1)]
    return labelled


def _tuple(engine_input) -> str:
    network, transport = engine_input.event.normalized["network"], engine_input.event.normalized["transport"]
    return (f"{transport['protocol']} {network['src_ip']}:{transport['src_port']} -> "
            f"{network['dst_ip']}:{transport['dst_port']}")


def run() -> dict:
    repository = build_repository()
    report = repository.report.to_dict()
    events = [{"label": label, "tuple": _tuple(item),
               "candidates": [[rule.sid, rule.rev] for rule in repository.candidates_for(item)]}
              for label, item in inputs()]
    return {"repository": report, "events": events}


def comparable(actual: dict) -> dict:
    repository = dict(actual["repository"])
    repository["issues"] = [{key: issue[key] for key in ("code", "sid", "source_line")} for issue in repository["issues"]]
    return {"repository": repository, "events": actual["events"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=CASE)
    args = parser.parse_args()

    actual = run()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "actual.json").write_text(json.dumps(actual, indent=2) + "\n", encoding="utf-8")
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))

    report = actual["repository"]
    print(f"Rules: total={report['total']} valid={report['valid']} invalid={report['invalid']} "
          f"unsupported={report['unsupported']} disabled={report['disabled']} superseded={report['superseded']} "
          f"duplicates={report['duplicates']} active={report['active']}")
    for issue in report["issues"]:
        print(f"  issue {issue['code']} sid={issue['sid']} line={issue['source_line']}: {issue['message']}")
    for event in actual["events"]:
        found = ", ".join(f"{sid}/r{rev}" for sid, rev in event["candidates"])
        print(f"{event['label']:<32} {event['tuple']:<40} candidates {len(event['candidates'])}/{report['active']}: {found}")
    if comparable(actual) != expected:
        print("TC06 FAIL: actual.json differs from expected.json")
        return 1
    print(f"TC06 PASS: repository report and {len(actual['events'])} candidate sets match expected.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
