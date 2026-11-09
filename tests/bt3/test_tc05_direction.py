import json

from tests.bt3.reproduce_tc05 import CASE, comparable, run


def test_tc05_direction_matrix_matches_expected():
    actual = run()

    assert comparable(actual) == json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    for row in actual:
        for result in row["results"]:
            assert result["status"] != "SKIPPED"  # Header-only rules are fully decided.
            if result["status"] == "NO_MATCH":
                assert result["stage"] == "header" and result["code"] == "header_mismatch" and result["reason"]
