import json

from tests.bt3.reproduce_tc10 import CASE, comparable, rules, run


def test_tc10_content_only_matches_inside_offset_depth_window():
    actual = run()

    assert comparable(actual) == json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    loaded = {rule.sid: rule.contents[0] for rule in rules()}
    for row in actual:
        for result in row["results"]:
            assert result["status"] != "SKIPPED"
            content = loaded[result["sid"]]
            low = content.offset or 0
            high = low + content.depth if content.depth is not None else None
            for match in result["contents"]:
                assert match["start"] >= low and (high is None or match["end"] <= high)
