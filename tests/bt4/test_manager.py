from dataclasses import replace
from datetime import datetime, timedelta, timezone
from uuid import UUID

import pytest

from ids.alerts.config import AlertConfig, FilteringConfig, SeverityConfig
from ids.alerts.manager import AlertManager
from ids.alerts.models import AlertProcessingStatus, AlertSeverity
from ids.alerts.repository import SQLiteAlertRepository
from ids.engine.models import DetectionEvent, MatchResult, MatchStatus
from ids.flows.models import Endpoint, FlowProtocol


BASE = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)


def detection(**changes) -> DetectionEvent:
    item = DetectionEvent(
        timestamp=BASE,
        sid=100001,
        rev=1,
        msg="  HTTP attack  ",
        src=Endpoint("192.0.2.1", 51000),
        dst=Endpoint("198.51.100.10", 80),
        protocol=FlowProtocol.TCP,
        application_protocol="http",
        flow_id="flow-1",
        match=MatchResult(100001, 1, MatchStatus.MATCH, checks=("header",)),
        priority=1,
        classtype="web-application-attack",
        packet_id=1,
    )
    if "match" not in changes and ("sid" in changes or "rev" in changes):
        changes["match"] = MatchResult(
            changes.get("sid", item.sid),
            changes.get("rev", item.rev),
            MatchStatus.MATCH,
            checks=("header",),
        )
    return replace(item, **changes)


def ids(*values):
    return iter(values).__next__


def test_valid_detection_creates_correct_persisted_alert_with_uuid(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        manager = AlertManager(AlertConfig(), repository)
        result = manager.handle(detection())

        assert result.status is AlertProcessingStatus.CREATED
        assert result.alert is not None
        UUID(result.alert.alert_id)
        assert result.alert.msg == "HTTP attack"
        assert result.alert.severity is AlertSeverity.CRITICAL
        assert result.alert.application_protocol == "HTTP"
        assert result.alert.count == 1
        assert repository.get(result.alert.alert_id) == result.alert


def test_repeated_detection_runs_the_complete_pipeline_and_aggregates(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        manager = AlertManager(AlertConfig(), repository, ids("group-1"))
        first = manager.handle(detection())
        second = manager.handle(
            detection(timestamp=BASE + timedelta(seconds=5), packet_id=2)
        )

        assert first.status is AlertProcessingStatus.CREATED
        assert second.status is AlertProcessingStatus.AGGREGATED
        assert second.alert.count == 2 and repository.count() == 1


def test_malformed_detection_is_rejected_with_all_reasons_and_not_stored(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        manager = AlertManager(AlertConfig(), repository)
        result = manager.handle(detection(sid=None, msg=""))

        assert result.status is AlertProcessingStatus.REJECTED
        assert result.code == "invalid_sid"
        assert "sid must be a positive integer" in result.reason
        assert "msg must be non-empty text" in result.reason
        assert repository.count() == 0


def test_non_detection_input_is_rejected_without_crashing(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        result = AlertManager(AlertConfig(), repository).handle({"sid": 1})

        assert result.status is AlertProcessingStatus.REJECTED
        assert result.code == "invalid_detection_event"
        assert repository.count() == 0


def test_severity_below_minimum_is_filtered_and_never_stored(tmp_path):
    config = AlertConfig(
        severity=SeverityConfig(
            mapping={4: "LOW"}, default_severity="LOW", minimum_severity="HIGH"
        )
    )
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        result = AlertManager(config, repository).handle(detection(priority=4))

        assert result.status is AlertProcessingStatus.FILTERED
        assert result.code == "severity_below_minimum"
        assert repository.count() == 0


def test_suppressed_sid_is_filtered_and_never_stored(tmp_path):
    config = AlertConfig(filtering=FilteringConfig(suppressed_sids={100001}))
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        result = AlertManager(config, repository).handle(detection())

        assert result.status is AlertProcessingStatus.FILTERED
        assert result.code == "sid_suppressed"
        assert repository.count() == 0


def test_missing_priority_uses_default_severity_and_nullable_fields_survive(tmp_path):
    config = AlertConfig(
        severity=SeverityConfig(default_severity="MEDIUM", minimum_severity="LOW")
    )
    event = detection(priority=None, classtype=None, flow_id=None, packet_id=None)
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        result = AlertManager(config, repository, ids("group-1")).handle(event)

        assert result.status is AlertProcessingStatus.CREATED
        assert result.alert.severity is AlertSeverity.MEDIUM
        assert result.alert.priority is result.alert.classtype is None
        assert result.alert.flow_ids == result.alert.packet_ids == ()


def test_storage_failure_is_rejected_and_never_reported_as_created(tmp_path):
    repository = SQLiteAlertRepository(tmp_path / "alerts.db")
    manager = AlertManager(AlertConfig(), repository, ids("group-1"))
    repository.close()

    result = manager.handle(detection())

    assert result.status is AlertProcessingStatus.REJECTED
    assert result.code == "storage_error"
    assert manager.summary().processing_failures == 1


def test_aggregation_conflict_is_rejected_and_original_group_is_unchanged(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        manager = AlertManager(AlertConfig(), repository, ids("group-1"))
        manager.handle(detection())
        result = manager.handle(
            detection(
                msg="Different message",
                timestamp=BASE + timedelta(seconds=1),
                packet_id=2,
            )
        )

        assert result.status is AlertProcessingStatus.REJECTED
        assert result.code == "aggregation_error"
        assert repository.get("group-1").count == 1


def test_summary_counts_every_outcome_and_reason_deterministically(tmp_path):
    config = AlertConfig(
        severity=SeverityConfig(
            mapping={1: "HIGH", 4: "LOW"}, minimum_severity="MEDIUM"
        ),
        filtering=FilteringConfig(suppressed_sids={100005}),
    )
    repository = SQLiteAlertRepository(tmp_path / "alerts.db")
    manager = AlertManager(config, repository, ids("group-1", "group-2"))
    manager.handle(detection())
    manager.handle(detection(timestamp=BASE + timedelta(seconds=1), packet_id=2))
    manager.handle(detection(sid=100004, priority=4))
    manager.handle(detection(sid=100005))
    manager.handle(detection(sid=None))
    repository.close()
    manager.handle(detection(sid=100006))

    assert manager.summary().to_dict() == {
        "events_received": 6,
        "alerts_created": 1,
        "alerts_aggregated": 1,
        "events_filtered": 2,
        "events_rejected": 2,
        "processing_failures": 1,
        "reasons": [
            {"code": "invalid_sid", "count": 1},
            {"code": "severity_below_minimum", "count": 1},
            {"code": "sid_suppressed", "count": 1},
            {"code": "storage_error", "count": 1},
        ],
    }


@pytest.mark.parametrize(
    "config,repository,message",
    [
        ({}, None, "AlertConfig"),
        (AlertConfig(), object(), "SQLiteAlertRepository"),
    ],
)
def test_manager_requires_validated_config_and_repository(
    tmp_path, config, repository, message
):
    if repository is None:
        repository = SQLiteAlertRepository(tmp_path / "alerts.db")
    try:
        with pytest.raises(TypeError, match=message):
            AlertManager(config, repository)
    finally:
        if isinstance(repository, SQLiteAlertRepository):
            repository.close()
