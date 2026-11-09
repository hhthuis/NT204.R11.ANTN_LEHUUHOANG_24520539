import json

from tests.bt3.reproduce_tc02 import CASE
from tests.bt3.rule_case_support import comparable, run_case


def test_tc02_invalid_rules_are_reported_and_later_rules_still_parse():
    actual = run_case(CASE)

    assert comparable(actual) == json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    assert all(reason["message"] for row in actual for reason in row["reasons"])
    assert actual[-1]["status"] == "valid" and actual[-1]["rule"] is not None
