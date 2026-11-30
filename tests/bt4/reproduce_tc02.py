"""BT4 TC02: priority is mapped to severity using configuration."""

import json
import sys
from pathlib import Path

from ids.alerts.config import load_alert_config
from ids.alerts.severity import map_priority_to_severity


ROOT = Path(__file__).resolve().parents[2]
CASE = ROOT / "TEST" / "BT3" / "BT4" / "TC02"


def run_case() -> tuple[list[dict], list[dict]]:
    config = load_alert_config(CASE / "input.toml")
    inputs = json.loads((CASE / "input.json").read_text(encoding="utf-8"))
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    actual = [
        map_priority_to_severity(item["priority"], config.severity).to_dict()
        for item in inputs
    ]
    (CASE / "actual.json").write_text(
        json.dumps(actual, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return actual, expected


def main() -> int:
    actual, expected = run_case()
    for item in actual:
        print(
            f"priority={item['priority']!r:<4} -> severity={item['severity']:<8} "
            f"source={item['source']}"
        )
    if actual != expected:
        print("TC02 FAIL: actual.json differs from expected.json")
        return 1
    print(f"TC02 PASS: {len(actual)} severity decisions match expected.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
