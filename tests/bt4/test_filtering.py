from datetime import datetime, timezone

import pytest

from ids.alerts.config import FilteringConfig, SeverityConfig
from ids.alerts.filtering import AlertFilterStatus, filter_alert
from ids.alerts.models import AlertSeverity
from ids.alerts.severity import SeverityDecision, SeverityDecisionSource
from ids.alerts.validation import NormalizedDetection


def normalized_detection(sid: int = 100001, priority: int | None = 1):
    return NormalizedDetection(
        timestamp=datetime(2026, 12, 1, tzinfo=timezone.utc),
        sid=sid,
        rev=1,
        msg="Test alert",
        src_ip="192.0.2.1",
        src_port=51000,
        dst_ip="192.0.2.2",
        dst_port=80,
        protocol="TCP",
        application_protocol="HTTP",
        priority=priority,
        classtype=None,
        flow_id=None,
        packet_id=None,
    )


def severity_decision(
    severity: AlertSeverity, priority: int | None = 1
) -> SeverityDecision:
    return SeverityDecision(priority, severity, SeverityDecisionSource.MAPPING)


@pytest.mark.parametrize(
    "minimum,severity,allowed",
    [
        ("LOW", "LOW", True),
        ("LOW", "MEDIUM", True),
        ("LOW", "HIGH", True),
        ("LOW", "CRITICAL", True),
        ("MEDIUM", "LOW", False),
        ("MEDIUM", "MEDIUM", True),
        ("MEDIUM", "HIGH", True),
        ("MEDIUM", "CRITICAL", True),
        ("HIGH", "LOW", False),
        ("HIGH", "MEDIUM", False),
        ("HIGH", "HIGH", True),
        ("HIGH", "CRITICAL", True),
        ("CRITICAL", "LOW", False),
        ("CRITICAL", "MEDIUM", False),
        ("CRITICAL", "HIGH", False),
        ("CRITICAL", "CRITICAL", True),
    ],
)
def test_minimum_severity_matrix(minimum, severity, allowed):
    decision = filter_alert(
        normalized_detection(),
        severity_decision(AlertSeverity(severity)),
        SeverityConfig(minimum_severity=minimum),
        FilteringConfig(),
    )

    expected = AlertFilterStatus.ALLOWED if allowed else AlertFilterStatus.FILTERED
    assert decision.status is expected
    if allowed:
        assert decision.code is decision.reason is None
    else:
        assert decision.code == "severity_below_minimum"
        assert minimum in decision.reason


def test_suppressed_sid_is_filtered_even_when_severity_is_high_enough():
    decision = filter_alert(
        normalized_detection(sid=100005),
        severity_decision(AlertSeverity.CRITICAL),
        SeverityConfig(minimum_severity="HIGH"),
        FilteringConfig(suppressed_sids={100005}),
    )

    assert decision.status is AlertFilterStatus.FILTERED
    assert decision.code == "sid_suppressed"
    assert decision.reason == "SID 100005 is suppressed by configuration"


def test_sid_suppression_reason_precedes_severity_reason_when_both_match():
    decision = filter_alert(
        normalized_detection(sid=100005),
        severity_decision(AlertSeverity.LOW),
        SeverityConfig(minimum_severity="CRITICAL"),
        FilteringConfig(suppressed_sids={100005}),
    )

    assert decision.status is AlertFilterStatus.FILTERED
    assert decision.code == "sid_suppressed"


def test_unsuppressed_sid_at_threshold_is_allowed():
    decision = filter_alert(
        normalized_detection(sid=100004),
        severity_decision(AlertSeverity.HIGH),
        SeverityConfig(minimum_severity="HIGH"),
        FilteringConfig(suppressed_sids={100005}),
    )

    assert decision.status is AlertFilterStatus.ALLOWED


def test_filter_decision_exports_auditable_json():
    decision = filter_alert(
        normalized_detection(),
        severity_decision(AlertSeverity.LOW),
        SeverityConfig(minimum_severity="MEDIUM"),
        FilteringConfig(),
    )

    assert decision.to_dict() == {
        "sid": 100001,
        "severity": "LOW",
        "status": "filtered",
        "code": "severity_below_minimum",
        "reason": "Severity LOW is below configured minimum MEDIUM",
    }


def test_severity_decision_must_belong_to_the_same_detection():
    with pytest.raises(ValueError, match="priority does not match"):
        filter_alert(
            normalized_detection(priority=1),
            severity_decision(AlertSeverity.HIGH, priority=2),
            SeverityConfig(),
            FilteringConfig(),
        )


@pytest.mark.parametrize(
    "position,replacement,message",
    [
        (0, object(), "NormalizedDetection"),
        (1, object(), "SeverityDecision"),
        (2, object(), "SeverityConfig"),
        (3, object(), "FilteringConfig"),
    ],
)
def test_filter_rejects_wrong_boundary_types(position, replacement, message):
    arguments = [
        normalized_detection(),
        severity_decision(AlertSeverity.HIGH),
        SeverityConfig(),
        FilteringConfig(),
    ]
    arguments[position] = replacement

    with pytest.raises(TypeError, match=message):
        filter_alert(*arguments)
