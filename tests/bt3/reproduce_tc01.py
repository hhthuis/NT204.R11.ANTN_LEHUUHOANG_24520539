"""TC01: only rule lines from enabled files reach the parser, with sources.

Runs the real config loader and Rule Loader on TEST/BT3/TC01/input, writes
actual.json with repo-relative paths and compares it with expected.json.
"""

import argparse
import json
import sys
from pathlib import Path

from ids.engine.config import load_engine_config
from ids.engine.loader import load_rules


ROOT = Path(__file__).resolve().parents[2]
CASE = ROOT / "TEST" / "BT3" / "TC01"


def _relative(path: str) -> str:
    return Path(path).relative_to(ROOT).as_posix()


def run() -> dict:
    config = load_engine_config(CASE / "input" / "engine.toml")
    data = load_rules(config.rules.files, config.limits).to_dict()
    for item in data["rules"] + data["issues"]:
        if item["source_file"] is not None:
            item["source_file"] = _relative(item["source_file"])
    for name in ("files_loaded", "files_disabled", "files_failed"):
        data[name] = [_relative(path) for path in data[name]]
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=CASE)
    args = parser.parse_args()

    actual = run()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "actual.json").write_text(json.dumps(actual, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    expected = json.loads((CASE / "expected.json").read_text(encoding="utf-8"))

    print("Rules passed to the parser:")
    for rule in actual["rules"]:
        print(f"  {rule['source_file']}:{rule['source_line']}  {rule['text']}")
    print("Issues:")
    for issue in actual["issues"]:
        print(f"  {issue['code']}  {issue['source_file']}:{issue['source_line']}  {issue['message']}")
    print(f"Files loaded={actual['files_loaded']} disabled={actual['files_disabled']} failed={actual['files_failed']}")
    print(f"Dropped: {actual['comment_lines']} comment lines, {actual['blank_lines']} blank lines; truncated={actual['truncated']}")
    if actual != expected:
        print("TC01 FAIL: actual.json differs from expected.json")
        return 1
    print(f"TC01 PASS: {len(actual['rules'])} rules, {len(actual['issues'])} issues match expected.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
