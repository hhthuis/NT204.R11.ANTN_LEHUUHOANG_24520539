import json
from datetime import timezone

import pytest

from ids.config import TrackerConfig
from ids.engine.detection import detection_for, detections_for, snort_text
from ids.engine.evaluator import Evaluator, RuleMatch
from ids.engine.loader import RuleText
from ids.engine.matching.matcher import match_rule
from ids.engine.parser import parse_rule
from ids.engine.repository import RuleRepository
from ids.flows.models import Endpoint, FlowProtocol
from ids.flows.tracker import FlowTracker
from ids.output.jsonl import JsonlWriter
from tests.bt3.engine_support import make_input


def parsed(text: str, line: int = 1):
    return parse_rule(RuleText(text, "rules/local.rules", line))


def evaluate(engine_input, *texts: str):
    repository = RuleRepository(parsed(text, line) for line, text in enumerate(texts, 1))
    return detections_for(engine_input, Evaluator(repository).evaluate(engine_input))


def tracked_request(payload=b"GET /../etc/passwd HTTP/1.1"):
    tracker = FlowTracker(TrackerConfig())
    return make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, payload=payload, flags=("PSH", "ACK"),
                      http="request", tracker=tracker, number=7)


TRAVERSAL = ('alert tcp any any -> any 80 (msg:"Directory traversal detected"; content:"../"; '
             'flow:to_server; classtype:web-application-attack; priority:1; sid:100001; rev:1;)')


def test_detection_event_has_every_required_field():
    data = tracked_request()
    (event,) = evaluate(data, TRAVERSAL)

    assert (event.sid, event.rev, event.msg) == (100001, 1, "Directory traversal detected")
    assert (event.priority, event.classtype) == (1, "web-application-attack")
    assert (event.src, event.dst) == (Endpoint("10.0.0.5", 52133), Endpoint("192.168.1.20", 80))
    assert (event.protocol, event.application_protocol) == (FlowProtocol.TCP, "HTTP")
    assert event.flow_id == data.event.flow.flow_id and event.flow_id is not None
    assert event.packet_id == 7
    assert event.timestamp.utcoffset() == timezone.utc.utcoffset(None)
    assert event.timestamp.isoformat().startswith(data.event.normalized["timestamp"][:19])
    assert event.match.contents[0].start == 5
    assert event.match_summary == ('content:"../" payload[5:8]', "header:forward", "flow:to_server")


def test_json_export_matches_the_pdf_minimum_fields(tmp_path):
    (event,) = evaluate(tracked_request(), TRAVERSAL)
    path = tmp_path / "detections.jsonl"
    with JsonlWriter(path) as writer:
        writer.write(event)
    saved = json.loads(path.read_text(encoding="utf-8"))

    for key in ("timestamp", "sid", "rev", "msg", "priority", "classtype", "src", "dst", "protocol",
                "application_protocol", "flow_id", "match", "match_summary", "packet_id", "schema_version"):
        assert key in saved
    assert saved["timestamp"].endswith("Z")
    assert saved["src"] == {"ip": "10.0.0.5", "port": 52133} and saved["protocol"] == "TCP"
    assert saved["match"]["contents"][0]["pattern"] == {"base64": "Li4v", "length": 3}
    assert saved["match_summary"][0] == 'content:"../" payload[5:8]'


def test_one_event_matching_two_rules_gives_two_detection_events():
    data = tracked_request()
    events = evaluate(data, TRAVERSAL,
                      'alert tcp any any -> any 80 (msg:"passwd file"; content:"passwd"; sid:100002; rev:3;)',
                      'alert tcp any any -> any 80 (msg:"no"; content:"zzz"; sid:100003; rev:1;)')

    assert [(event.sid, event.rev) for event in events] == [(100001, 1), (100002, 3)]
    assert len({event.flow_id for event in events}) == 1 and len({event.packet_id for event in events}) == 1
    assert events[1].priority is None  # no priority option → null, even without classtype


def test_endpoints_are_the_packet_direction_even_for_a_reverse_match():
    reply = make_input("TCP", "192.168.1.20", 80, "10.0.0.5", 52133, payload=b"HTTP/1.1 200 OK", flags=("PSH", "ACK"))
    (event,) = evaluate(reply, 'alert tcp 10.0.0.5 any <> 192.168.1.20 80 (msg:"m"; content:"200"; sid:1; rev:1;)')
    assert (event.src, event.dst) == (Endpoint("192.168.1.20", 80), Endpoint("10.0.0.5", 52133))
    assert "header:reverse" in event.match_summary


def test_unknown_application_and_missing_flow():
    data = make_input("UDP", "10.0.0.5", 5353, "8.8.8.8", 53, payload=b"\x00\x01abc")
    (event,) = evaluate(data, 'alert udp any any -> any 53 (msg:"m"; content:"|00 01|abc"; dsize:5; sid:2; rev:1;)')
    assert event.application_protocol == "unknown" and event.flow_id is None
    assert event.protocol is FlowProtocol.UDP
    assert event.match_summary == ('content:"|00 01|abc" payload[0:5]', "header:forward", "dsize:5")


def test_rule_without_content_reports_the_matched_fields():
    data = make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, flags=("SYN",))
    (event,) = evaluate(data, 'alert tcp any any -> any any (msg:"syn"; flags:S; dsize:0; sid:3; rev:1;)')
    assert event.match_summary == ("header:forward", "flags:SYN dsize:0")
    assert event.match.contents == ()


def test_only_match_results_become_detection_events():
    data = make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, payload=b"GET /")
    rule = parsed('alert tcp any any -> any 80 (msg:"m"; content:"zzz"; sid:4; rev:1;)').rule
    with pytest.raises(ValueError):
        detection_for(data, RuleMatch(rule, match_rule(rule, data)))
    other = parsed('alert tcp any any -> any 80 (msg:"m"; content:"GET"; sid:5; rev:1;)').rule
    with pytest.raises(ValueError):
        detection_for(data, RuleMatch(rule, match_rule(other, data)))


def test_no_match_gives_no_detection_event():
    assert evaluate(tracked_request(b"GET /index.html"), TRAVERSAL) == ()


@pytest.mark.parametrize("pattern, text", [
    (b"../", "../"), (b"PK\x03\x04", "PK|03 04|"), (b"\xff\xfeSMB", "|FF FE|SMB"),
    (b'a"b;c\\d|e', "a|22|b|3B|c|5C|d|7C|e"), (b"", ""),
])
def test_snort_text_is_readable_and_unambiguous(pattern, text):
    assert snort_text(pattern) == text
