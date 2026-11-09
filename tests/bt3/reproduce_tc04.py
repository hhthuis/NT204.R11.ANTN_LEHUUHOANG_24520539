"""TC04: header TCP + any/single IP/CIDR + port/range gives the right RuleHeader.

Chain: input.rules → load_rules() → split_rule() → parse_header(). Writes
actual.json (with reason messages) and compares it with expected.json, which
lists status/code/field of each reason but not the message wording.
"""

import argparse
import json
import sys
from pathlib import Path

from ids.engine.config import RuleFile
from ids.engine.loader import load_rules
from ids.engine.models import RuleStatus
from ids.engine.parser import RuleError, parse_header, split_rule


ROOT = Path(__file__).resolve().parents[2]
CASE = ROOT / "TEST" / "BT3" / "TC04"


def run() -> list[dict]:
    report = load_rules([RuleFile(CASE / "input.rules")])
    if report.issues:
        raise RuntimeError(f"Unexpected loader issues: {report.issues}")
    rows = []
    for rule in report.rules:
        row = {"source_line": rule.source_line, "text": rule.text}
        try:
            header_text, _ = split_rule(rule.text)
            row.update(status=RuleStatus.VALID.value, header=parse_header(header_text).to_dict(), reasons=[])
        except RuleError as error:
            row.update(status=error.status.value, header=None, reasons=[reason.to_dict() for reason in error.reasons])
        rows.append(row)
    return rows


def comparable(rows: list[dict]) -> list[dict]:
    return [{"source_line": row["source_line"], "status": row["status"], "header": row["header"],
             "reasons": [{key: reason[key] for key in ("status", "code", "keyword")} for reason in row["reasons"]]}
            for row in rows]


def _port(port: dict | None) -> str:
    if port is None:
        return "any"
    return str(port["start"]) if port["start"] == port["end"] else f"[{port['start']}..{port['end']}]"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=CASE)
    args = parser.parse_args()

    actual = run()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "actual.json").write_text(json.dumps(actual, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))

    for row in actual:
        print(f"line {row['source_line']:>2} {row['status']:<11} {row['text'].split(' (')[0]}")
        if row["header"]:
            header = row["header"]
            print(f"   -> protocol={header['protocol']} src={header['src_ip']}:{_port(header['src_port'])} "
                  f"{header['direction']} dst={header['dst_ip']}:{_port(header['dst_port'])}")
        for reason in row["reasons"]:
            print(f"   -> {reason['status']} {reason['code']} [{reason['keyword']}]: {reason['message']}")
    if comparable(actual) != expected:
        print("TC04 FAIL: actual.json differs from expected.json")
        return 1
    counts = {status: sum(row["status"] == status for row in actual) for status in ("valid", "invalid", "unsupported")}
    print(f"TC04 PASS: {len(actual)} rules match expected.json {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
