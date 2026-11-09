import json

from tests.bt3.reproduce_tc08 import CASE, comparable, run


def test_tc08_flow_to_server_established_follows_the_flow_tracker():
    actual = run()

    assert comparable(actual) == json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    pdf_rule = {row["packet"]: row["results"][0]["status"] for row in actual}  # flow:to_server,established
    assert [packet for packet, status in pdf_rule.items() if status == "MATCH"] == [3, 4, 6]
