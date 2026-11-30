from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from ids.alerts.validation import DetectionValidationStatus, validate_detection
from ids.engine.models import DetectionEvent, MatchResult, MatchStatus
from ids.flows.models import Endpoint, FlowProtocol


SID = 100001
REV = 2


def detection(**changes) -> DetectionEvent:
    event = DetectionEvent(
        timestamp=datetime(
            2026, 11, 30, 10, 15, tzinfo=timezone(timedelta(hours=7))
        ),
        sid=SID,
        rev=REV,
        msg="  HTTP attack detected  ",
        src=Endpoint("2001:0db8:0:0::2", 51000),
        dst=Endpoint("192.0.2.10", 80),
        protocol=FlowProtocol.TCP,
        application_protocol="http",
        flow_id="  flow-1  ",
        match=MatchResult(SID, REV, MatchStatus.MATCH, checks=("header",)),
        priority=1,
        classtype="  web-application-attack  ",
        packet_id=7,
    )
    return replace(event, **changes)


def test_valid_detection_is_normalized_without_mutating_the_engine_event():
    event = detection()
    result = validate_detection(event)

    assert result.status is DetectionValidationStatus.VALID
    assert result.issues == () and result.code is result.reason is None
    assert result.detection is not None
    normalized = result.detection
    assert normalized.timestamp == datetime(2026, 11, 30, 3, 15, tzinfo=timezone.utc)
    assert (normalized.sid, normalized.rev, normalized.msg) == (
        SID,
        REV,
        "HTTP attack detected",
    )
    assert (normalized.src_ip, normalized.src_port) == ("2001:db8::2", 51000)
    assert (normalized.dst_ip, normalized.dst_port) == ("192.0.2.10", 80)
    assert (normalized.protocol, normalized.application_protocol) == ("TCP", "HTTP")
    assert (normalized.priority, normalized.classtype) == (
        1,
        "web-application-attack",
    )
    assert (normalized.flow_id, normalized.packet_id) == ("flow-1", 7)
    assert event.msg == "  HTTP attack detected  " and event.flow_id == "  flow-1  "


def test_nullable_detection_metadata_remains_null_and_valid():
    result = validate_detection(
        detection(priority=None, classtype=None, flow_id=None, packet_id=None)
    )

    assert result.status is DetectionValidationStatus.VALID
    assert result.detection is not None
    assert result.detection.priority is None
    assert result.detection.classtype is None
    assert result.detection.flow_id is None
    assert result.detection.packet_id is None


def test_protocol_string_is_canonicalized_for_defensive_input_handling():
    result = validate_detection(detection(protocol=" udp "))

    assert result.status is DetectionValidationStatus.VALID
    assert result.detection is not None
    assert result.detection.protocol == "UDP"


@pytest.mark.parametrize(
    "changes, code",
    [
        ({"timestamp": datetime(2026, 11, 30, 3, 15)}, "invalid_timestamp"),
        ({"timestamp": "2026-11-30T03:15:00Z"}, "invalid_timestamp"),
        ({"sid": None}, "invalid_sid"),
        ({"sid": True}, "invalid_sid"),
        ({"rev": 0}, "invalid_rev"),
        ({"msg": "   "}, "invalid_msg"),
        ({"src": None}, "invalid_src"),
        ({"src": Endpoint("bad-ip", 123)}, "invalid_src_ip"),
        ({"src": Endpoint("192.0.2.2", 65_536)}, "invalid_src_port"),
        ({"dst": Endpoint("192.0.2.10", True)}, "invalid_dst_port"),
        ({"protocol": "ICMP"}, "invalid_protocol"),
        ({"application_protocol": ""}, "invalid_application_protocol"),
        ({"priority": 0}, "invalid_priority"),
        ({"packet_id": "7"}, "invalid_packet_id"),
        ({"classtype": ""}, "invalid_classtype"),
        ({"flow_id": 123}, "invalid_flow_id"),
        ({"match": None}, "invalid_match"),
        (
            {"match": MatchResult(SID, REV, MatchStatus.NO_MATCH)},
            "match_status_not_match",
        ),
        (
            {"match": MatchResult(SID + 1, REV, MatchStatus.MATCH)},
            "match_rule_mismatch",
        ),
    ],
)
def test_invalid_required_or_optional_values_are_rejected(changes, code):
    result = validate_detection(detection(**changes))

    assert result.status is DetectionValidationStatus.REJECTED
    assert result.detection is None
    assert code in {issue.code for issue in result.issues}
    assert result.reason


@pytest.mark.parametrize("value", [None, {}, object(), "detection"])
def test_non_detection_input_is_rejected_without_crashing(value):
    result = validate_detection(value)

    assert result.status is DetectionValidationStatus.REJECTED
    assert result.detection is None
    assert result.code == "invalid_detection_event"
    assert result.reason == "Alert validation requires a DetectionEvent"


def test_all_detected_problems_are_reported_in_stable_field_order():
    result = validate_detection(
        detection(
            timestamp=None,
            sid=0,
            rev=False,
            msg=None,
            src=Endpoint("bad", -1),
            dst=None,
            protocol="",
            application_protocol=None,
            priority=-1,
            packet_id=0,
            classtype="",
            flow_id="",
            match=None,
        )
    )

    assert result.status is DetectionValidationStatus.REJECTED
    assert [issue.field for issue in result.issues] == [
        "timestamp",
        "sid",
        "rev",
        "msg",
        "src.ip",
        "src.port",
        "dst",
        "protocol",
        "application_protocol",
        "priority",
        "packet_id",
        "classtype",
        "flow_id",
        "match",
    ]


def test_validation_result_exports_normalized_utc_json():
    saved = validate_detection(detection()).to_dict()

    assert saved["status"] == "valid"
    assert saved["detection"]["timestamp"] == "2026-11-30T03:15:00.000000Z"
    assert saved["detection"]["src_ip"] == "2001:db8::2"
    assert saved["issues"] == []
