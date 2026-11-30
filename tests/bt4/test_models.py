import json
from datetime import datetime, timedelta, timezone

import pytest

from ids.alerts.models import (
    AggregationWindow,
    Alert,
    AlertGroupKey,
    AlertProcessingResult,
    AlertProcessingStatus,
    AlertQuery,
    AlertSeverity,
)
from ids.reports.models import ReportStatistic, SecurityReport, TimeBucketStatistic


START = datetime(2026, 11, 30, 3, tzinfo=timezone.utc)
END = START + timedelta(minutes=1)


def make_alert() -> Alert:
    return Alert(
        alert_id="alert-001",
        first_seen=START,
        last_seen=START + timedelta(seconds=20),
        count=3,
        sid=100001,
        rev=2,
        msg="HTTP attack",
        severity=AlertSeverity.HIGH,
        src_ip="10.0.0.2",
        dst_ip="10.0.0.1",
        protocol="TCP",
        application_protocol="HTTP",
        priority=1,
        classtype="web-application-attack",
        src_ports=(51000, 51001),
        dst_ports=(80,),
        flow_ids=("flow-1", "flow-2"),
        packet_ids=(7, 8, 9),
    )


def test_alert_contract_preserves_group_metadata_and_observation_sets():
    alert = make_alert()
    saved = json.loads(json.dumps(alert.to_dict()))

    assert saved["alert_id"] == "alert-001" and saved["count"] == 3
    assert saved["first_seen"] == "2026-11-30T03:00:00.000000Z"
    assert saved["severity"] == "HIGH"
    assert saved["src_ports"] == [51000, 51001]
    assert saved["flow_ids"] == ["flow-1", "flow-2"]
    assert saved["schema_version"] == "1.0"
    assert alert.group_key == AlertGroupKey(
        100001, 2, "10.0.0.2", "10.0.0.1", AlertSeverity.HIGH, "TCP", "HTTP"
    )


def test_group_key_and_fixed_window_make_aggregation_policy_explicit():
    window = AggregationWindow(START, END)
    saved = window.to_dict()

    assert saved == {
        "start": "2026-11-30T03:00:00.000000Z",
        "end": "2026-11-30T03:01:00.000000Z",
    }
    assert set(AlertSeverity) == {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


def test_processing_result_distinguishes_persisted_filtered_and_rejected_outcomes():
    created = AlertProcessingResult(AlertProcessingStatus.CREATED, alert=make_alert())
    filtered = AlertProcessingResult(
        AlertProcessingStatus.FILTERED,
        code="severity_below_minimum",
        reason="LOW is below configured minimum MEDIUM",
    )
    rejected = AlertProcessingResult(
        AlertProcessingStatus.REJECTED,
        code="missing_sid",
        reason="DetectionEvent.sid is required",
    )

    assert created.to_dict()["alert"]["alert_id"] == "alert-001"
    assert filtered.to_dict()["alert"] is None
    assert rejected.to_dict()["code"] == "missing_sid"
    assert set(AlertProcessingStatus) == {"created", "aggregated", "filtered", "rejected"}


def test_query_and_report_contract_keep_time_range_and_both_count_meanings():
    query = AlertQuery(
        START,
        END,
        severities=(AlertSeverity.HIGH,),
        sids=(100001,),
        src_ip="10.0.0.2",
    )
    item = ReportStatistic("HIGH", alert_count=1, event_count=3)
    report = SecurityReport(
        generated_at=END,
        from_time=query.from_time,
        to_time=query.to_time,
        top_n=5,
        total_alerts=1,
        total_count=3,
        severity_distribution=(item,),
        top_sids=(ReportStatistic("100001", 1, 3),),
        time_buckets=(TimeBucketStatistic(START, END, 1, 3),),
    )
    saved = report.to_dict()

    assert query.to_dict()["severities"] == ["HIGH"]
    assert (saved["total_alerts"], saved["total_count"]) == (1, 3)
    assert saved["severity_distribution"][0] == {
        "key": "HIGH",
        "alert_count": 1,
        "event_count": 3,
    }
    assert saved["selection_policy"] == "first_seen_in_range"


def test_contract_does_not_guess_timezone_for_alert_query_or_report():
    with pytest.raises(ValueError, match="timezone"):
        AlertQuery(datetime(2026, 11, 30, 3), END).to_dict()
