import json

from tests.bt3.reproduce_tc11 import CASE, comparable, rules, run


def test_tc11_relative_matching_with_distance_and_within():
    actual = run()

    assert comparable(actual) == json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    loaded = {rule.sid: rule.contents for rule in rules()}
    for row in actual:
        for result in row["results"]:
            assert result["status"] != "SKIPPED"
            matches = result["contents"]
            for previous, current in zip(matches, matches[1:]):
                content = loaded[result["sid"]][current["content_index"]]
                start = previous["end"] + (content.distance or 0)
                assert current["start"] >= start
                if content.within is not None:
                    assert current["end"] <= start + content.within
