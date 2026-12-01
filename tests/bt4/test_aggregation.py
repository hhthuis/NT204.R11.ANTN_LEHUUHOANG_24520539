from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from ids.alerts.aggregation import AlertAggregationError, AlertAggregator, fixed_window
from ids.alerts.config import AggregationConfig
from ids.alerts.models import AlertProcessingStatus, AlertSeverity
from ids.alerts.repository import SQLiteAlertRepository
from ids.alerts.severity import SeverityDecision, SeverityDecisionSource
from ids.alerts.validation import NormalizedDetection


BASE = datetime(2026, 12, 1, 10, 0, 10, tzinfo=timezone.utc)


def detection(**changes) -> NormalizedDetection:
    item = NormalizedDetection(
        timestamp=BASE,
        sid=100001,
        rev=1,
        msg="Repeated HTTP attack",
        src_ip="192.0.2.1",
        src_port=51000,
        dst_ip="192.0.2.2",
        dst_port=80,
        protocol="TCP",
        application_protocol="HTTP",
        priority=1,
        classtype="web-application-attack",
        flow_id="flow-1",
        packet_id=1,
    )
    return replace(item, **changes)


def severity(
    level: AlertSeverity = AlertSeverity.CRITICAL, priority: int | None = 1
) -> SeverityDecision:
    return SeverityDecision(priority, level, SeverityDecisionSource.MAPPING)


def ids(*values):
    return iter(values).__next__


def test_fixed_windows_are_utc_epoch_aligned_and_end_is_exclusive():
    local = datetime(2026, 12, 1, 17, 0, 59, 999999, tzinfo=timezone(timedelta(hours=7)))
    window = fixed_window(local, 60)
    next_window = fixed_window(local + timedelta(microseconds=1), 60)

    assert window.start == datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    assert window.end == next_window.start == datetime(
        2026, 12, 1, 10, 1, tzinfo=timezone.utc
    )


def test_repeated_detection_in_window_updates_one_group(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        aggregator = AlertAggregator(repository, AggregationConfig(), ids("group-1"))
        first = aggregator.process(detection(), severity())
        second = aggregator.process(
            detection(timestamp=BASE + timedelta(seconds=20), packet_id=2), severity()
        )

        assert first.status is AlertProcessingStatus.CREATED
        assert second.status is AlertProcessingStatus.AGGREGATED
        assert second.alert.alert_id == "group-1"
        assert second.alert.count == 2
        assert repository.count() == 1


def test_out_of_order_events_update_first_and_last_seen(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        aggregator = AlertAggregator(repository, AggregationConfig(), ids("group-1"))
        aggregator.process(detection(timestamp=BASE + timedelta(seconds=30)), severity())
        result = aggregator.process(detection(timestamp=BASE), severity())

        assert result.status is AlertProcessingStatus.AGGREGATED
        assert result.alert.first_seen == BASE
        assert result.alert.last_seen == BASE + timedelta(seconds=30)
        assert result.alert.count == 2


def test_event_at_next_window_boundary_creates_a_new_group(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        aggregator = AlertAggregator(
            repository, AggregationConfig(window_seconds=60), ids("group-1", "group-2")
        )
        first = aggregator.process(detection(timestamp=BASE), severity())
        second = aggregator.process(
            detection(timestamp=BASE.replace(second=0) + timedelta(minutes=1)), severity()
        )

        assert first.status is second.status is AlertProcessingStatus.CREATED
        assert first.alert.alert_id != second.alert.alert_id
        assert repository.count() == 2


@pytest.mark.parametrize(
    "changes,level",
    [
        ({"sid": 100002}, AlertSeverity.CRITICAL),
        ({"rev": 2}, AlertSeverity.CRITICAL),
        ({"src_ip": "192.0.2.10"}, AlertSeverity.CRITICAL),
        ({"dst_ip": "192.0.2.20"}, AlertSeverity.CRITICAL),
        ({}, AlertSeverity.HIGH),
        ({"protocol": "UDP"}, AlertSeverity.CRITICAL),
        ({"application_protocol": "UNKNOWN"}, AlertSeverity.CRITICAL),
    ],
)
def test_each_group_key_difference_creates_an_independent_group(
    tmp_path, changes, level
):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        aggregator = AlertAggregator(repository, AggregationConfig(), ids("a", "b"))
        aggregator.process(detection(), severity())
        result = aggregator.process(detection(**changes), severity(level))

        assert result.status is AlertProcessingStatus.CREATED
        assert repository.count() == 2


def test_disabled_aggregation_creates_one_alert_per_detection(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        aggregator = AlertAggregator(
            repository, AggregationConfig(enabled=False), ids("a", "b")
        )
        first = aggregator.process(detection(), severity())
        second = aggregator.process(detection(), severity())

        assert first.status is second.status is AlertProcessingStatus.CREATED
        assert repository.count() == 2


def test_merge_keeps_unique_sorted_ports_flows_and_packet_ids(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        aggregator = AlertAggregator(repository, AggregationConfig(), ids("group-1"))
        aggregator.process(detection(src_port=51001, flow_id="flow-b", packet_id=2), severity())
        result = aggregator.process(
            detection(src_port=51000, flow_id="flow-a", packet_id=1), severity()
        )
        result = aggregator.process(
            detection(src_port=51001, flow_id="flow-b", packet_id=2), severity()
        )

        assert result.alert.count == 3
        assert result.alert.src_ports == (51000, 51001)
        assert result.alert.flow_ids == ("flow-a", "flow-b")
        assert result.alert.packet_ids == (1, 2)


def test_reopened_repository_continues_existing_group(tmp_path):
    path = tmp_path / "alerts.db"
    with SQLiteAlertRepository(path) as repository:
        AlertAggregator(repository, AggregationConfig(), ids("group-1")).process(
            detection(), severity()
        )
    with SQLiteAlertRepository(path) as reopened:
        result = AlertAggregator(reopened, AggregationConfig(), ids("unused")).process(
            detection(timestamp=BASE + timedelta(seconds=5)), severity()
        )

        assert result.status is AlertProcessingStatus.AGGREGATED
        assert result.alert.alert_id == "group-1" and result.alert.count == 2


@pytest.mark.parametrize(
    "changes,match",
    [
        ({"msg": "Different message"}, "different messages"),
        ({"priority": 2}, "conflicting priority"),
        ({"classtype": "different-class"}, "conflicting classtype"),
    ],
)
def test_conflicting_rule_metadata_rolls_back_without_changing_group(
    tmp_path, changes, match
):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        aggregator = AlertAggregator(repository, AggregationConfig(), ids("group-1"))
        aggregator.process(detection(), severity())
        conflicting = detection(**changes)
        matching_priority = conflicting.priority
        with pytest.raises(AlertAggregationError, match=match):
            aggregator.process(conflicting, severity(priority=matching_priority))

        assert repository.get("group-1").count == 1


def test_severity_decision_must_match_detection_priority(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        aggregator = AlertAggregator(repository, AggregationConfig(), ids("group-1"))
        with pytest.raises(ValueError, match="priority does not match"):
            aggregator.process(detection(priority=1), severity(priority=2))

        assert repository.count() == 0


def test_id_factory_must_return_non_empty_text(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        aggregator = AlertAggregator(repository, AggregationConfig(), lambda: "")
        with pytest.raises(AlertAggregationError, match="non-empty"):
            aggregator.process(detection(), severity())

        assert repository.count() == 0
