import json

from tests.bt3.reproduce_tc07 import CASE, comparable, run


def test_tc07_header_mismatch_rejects_rule_before_content():
    actual = run()

    assert comparable(actual) == json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    for row in actual["events"]:
        for result in row["results"]:
            if result["stage"] == "header":
                assert result["calls"]["content"] == 0 and result["contents"] == []
            else:
                assert result["calls"]["content"] == 1
