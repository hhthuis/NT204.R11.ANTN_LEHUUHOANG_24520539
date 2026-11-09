import json

from tests.bt3.reproduce_tc06 import CASE, comparable, run


def test_tc06_indexer_returns_expected_candidates_for_tcp_udp_ip_and_any():
    actual = run()

    assert comparable(actual) == json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    for event in actual["events"]:
        found = [sid for sid, _ in event["candidates"]]
        assert 1006090 not in found and 1006091 not in found  # Disabled by config / invalid.
        assert len(found) < actual["repository"]["active"]
