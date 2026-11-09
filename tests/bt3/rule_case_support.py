"""Shared runner for rule-parsing test cases (TC02, TC03).

Chain: <case>/input.rules → load_rules() → parse_rule() for every rule.
actual.json keeps full results (with messages); comparison uses status, sid,
reason status/code/keyword and a short summary of the Rule for valid rules.
"""

import argparse
import base64
import json
from pathlib import Path

from ids.engine.config import RuleFile
from ids.engine.loader import load_rules
from ids.engine.parser import parse_rule


ROOT = Path(__file__).resolve().parents[2]


def run_case(case: Path) -> list[dict]:
    report = load_rules([RuleFile(case / "input.rules")])
    if report.issues:
        raise RuntimeError(f"Unexpected loader issues: {report.issues}")
    rows = []
    for rule in report.rules:
        data = parse_rule(rule).to_dict()  # Must not raise for any rule.
        data["source_file"] = Path(data["source_file"]).relative_to(ROOT).as_posix()
        if data["rule"] is not None:
            data["rule"]["source_file"] = data["source_file"]
        rows.append(data)
    return rows


def _summary(rule: dict | None) -> dict | None:
    if rule is None:
        return None
    return {"sid": rule["sid"], "rev": rule["rev"], "msg": rule["msg"],
            "contents": [_hex(item["pattern"]) for item in rule["contents"]], "flow": rule["flow"]}


def _hex(pattern: dict) -> str:
    return base64.b64decode(pattern["base64"]).hex(" ")


def comparable(rows: list[dict]) -> list[dict]:
    return [{"source_line": row["source_line"], "status": row["status"], "sid": row["sid"],
             "reasons": [{key: reason[key] for key in ("status", "code", "keyword")} for reason in row["reasons"]],
             "rule": _summary(row["rule"])}
            for row in rows]


def main(name: str, case: Path, description: str) -> int:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--output-dir", type=Path, default=case)
    return reproduce(name, case, parser.parse_args().output_dir)


def reproduce(name: str, case: Path, output_dir: Path) -> int:
    actual = run_case(case)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "actual.json").write_text(json.dumps(actual, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))

    for row in actual:
        print(f"{row['source_file']}:{row['source_line']}  {row['status']:<11} sid={row['sid']}")
        for reason in row["reasons"]:
            print(f"   -> {reason['status']} {reason['code']} [{reason['keyword']}]: {reason['message']}")
    counts = {status: sum(row["status"] == status for row in actual) for status in ("valid", "invalid", "unsupported")}
    print(f"Parsed {len(actual)} rules without stopping: {counts}")
    if comparable(actual) != expected:
        print(f"{name} FAIL: actual.json differs from expected.json")
        return 1
    print(f"{name} PASS: {len(actual)} rules match expected.json")
    return 0
