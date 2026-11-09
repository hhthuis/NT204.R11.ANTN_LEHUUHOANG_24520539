import json

from tests.bt3.reproduce_tc12 import CASE, _expected_view, comparable, run


def test_tc12_flags_and_dsize_follow_each_event():
    actual = run()

    assert comparable(actual) == _expected_view(json.loads((CASE / "expected.json").read_text(encoding="utf-8")))
    for row in actual:
        for result in row["results"]:
            assert result["status"] != "SKIPPED"
            if result["status"] == "NO_MATCH":
                assert result["stage"] == "packet" and result["code"] == "packet_mismatch"
