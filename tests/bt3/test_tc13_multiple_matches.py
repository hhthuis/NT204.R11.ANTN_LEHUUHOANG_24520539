import json

from tests.bt3.reproduce_tc13 import CASE, comparable, expected_view, run


def test_tc13_one_event_matching_several_rules_keeps_every_match(tmp_path):
    actual = run(tmp_path)

    assert comparable(actual) == expected_view(json.loads((CASE / "expected.json").read_text(encoding="utf-8")))
    lines = [json.loads(line) for line in (tmp_path / "detections.jsonl").read_text(encoding="utf-8").splitlines()]
    packet_4 = [line for line in lines if line["packet_id"] == 4]
    assert [line["sid"] for line in packet_4] == [1013001, 1013002, 1013003, 1013004]
    assert len({line["flow_id"] for line in packet_4}) == 1
