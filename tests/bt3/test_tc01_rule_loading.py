import json

from tests.bt3.reproduce_tc01 import CASE, run


def test_tc01_only_rule_lines_from_enabled_files_reach_the_parser():
    actual = run()

    assert actual == json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    texts = [rule["text"] for rule in actual["rules"]]
    assert not any(text.lstrip().startswith("#") for text in texts)
    assert all("1000009" not in text and "1000099" not in text and "1000007" not in text for text in texts)
