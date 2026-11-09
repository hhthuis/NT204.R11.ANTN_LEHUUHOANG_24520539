import base64
import json

from tests.bt3.reproduce_tc09 import CASE, comparable, run


def test_tc09_content_with_and_without_nocase():
    actual = run()

    assert comparable(actual) == json.loads((CASE / "expected.json").read_text(encoding="utf-8"))
    for row in actual:
        payload = row["payload"].encode("latin-1")
        for result in row["results"]:
            assert result["status"] != "SKIPPED"
            for match in result["contents"]:
                pattern = base64.b64decode(match["pattern"]["base64"])
                assert payload[match["start"]:match["end"]].lower() == pattern.lower()
