import json

from tests.bt3.reproduce_tc04 import CASE, comparable, run


def test_tc04_headers_from_a_rule_file_build_the_expected_internal_object():
    actual = run()

    assert comparable(actual) == json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    assert all(reason["message"] for row in actual for reason in row["reasons"])
