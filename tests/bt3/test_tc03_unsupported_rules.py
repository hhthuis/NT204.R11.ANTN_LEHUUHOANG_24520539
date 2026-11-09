import json

from tests.bt3.reproduce_tc03 import CASE
from tests.bt3.rule_case_support import comparable, run_case


def test_tc03_unsupported_keywords_never_yield_a_partial_rule():
    actual = run_case(CASE)

    assert comparable(actual) == json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    for row in actual[:-1]:
        assert row["status"] == "unsupported" and row["rule"] is None
        assert row["reasons"][0]["keyword"] and row["reasons"][0]["message"]
    assert actual[-1]["rule"]["contents"][0]["nocase"] is True
