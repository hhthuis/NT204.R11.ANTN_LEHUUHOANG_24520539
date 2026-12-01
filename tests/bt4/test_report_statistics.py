from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from ids.alerts.config import ReportConfig
from ids.alerts.models import Alert, AlertQuery, AlertSeverity
from ids.alerts.repository import SQLiteAlertRepository
from ids.reports.generator import ReportGenerator
from ids.reports.statistics import ReportStatisticsError, summarize_overview


BASE = datetime(2026, 12, 1, 3, tzinfo=timezone.utc)


def alert(alert_id: str, severity: AlertSeverity, count: int) -> Alert:
    return Alert(
        alert_id=alert_id,
        first_seen=BASE,
        last_seen=BASE + timedelta(seconds=10),
        count=count,
        sid=100012,
        rev=1,
        msg="statistics fixture",
        severity=severity,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        protocol="TCP",
        application_protocol="HTTP",
    )


def test_empty_overview_has_zero_totals_and_no_distribution_rows():
    overview = summarize_overview(())

    assert overview.total_alerts == 0
    assert overview.total_count == 0
    assert overview.severity_distribution == ()


def test_overview_counts_groups_and_aggregated_events_per_severity():
    overview = summarize_overview(
        (
            alert("critical", AlertSeverity.CRITICAL, 2),
            alert("high-a", AlertSeverity.HIGH, 3),
            alert("high-b", AlertSeverity.HIGH, 4),
            alert("medium", AlertSeverity.MEDIUM, 1),
            alert("low", AlertSeverity.LOW, 5),
        )
    )

    assert overview.total_alerts == 5
    assert overview.total_count == 15
    assert [item.to_dict() for item in overview.severity_distribution] == [
        {"key": "CRITICAL", "alert_count": 1, "event_count": 2},
        {"key": "HIGH", "alert_count": 2, "event_count": 7},
        {"key": "MEDIUM", "alert_count": 1, "event_count": 1},
        {"key": "LOW", "alert_count": 1, "event_count": 5},
    ]


def test_absent_severity_is_omitted_but_order_remains_fixed():
    overview = summarize_overview(
        (
            alert("low", AlertSeverity.LOW, 1),
            alert("critical", AlertSeverity.CRITICAL, 1),
        )
    )

    assert [item.key for item in overview.severity_distribution] == [
        "CRITICAL",
        "LOW",
    ]


def test_generator_uses_only_query_selected_alerts_for_severity(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        repository.create(alert("selected", AlertSeverity.HIGH, 3))
        repository.create(
            replace(
                alert("outside", AlertSeverity.LOW, 99),
                first_seen=BASE + timedelta(hours=1),
                last_seen=BASE + timedelta(hours=1),
            )
        )
        report = ReportGenerator(
            repository,
            ReportConfig(top_n=5),
            clock=lambda: BASE + timedelta(hours=2),
        ).generate(AlertQuery(BASE, BASE + timedelta(hours=1)))

    assert report.total_alerts == 1
    assert report.total_count == 3
    assert [item.to_dict() for item in report.severity_distribution] == [
        {"key": "HIGH", "alert_count": 1, "event_count": 3}
    ]


@pytest.mark.parametrize("bad_alerts", [None, "alerts", [object()]])
def test_overview_rejects_non_alert_input(bad_alerts):
    with pytest.raises(TypeError, match="Alert"):
        summarize_overview(bad_alerts)


@pytest.mark.parametrize("bad_count", [0, -1, True])
def test_overview_rejects_invalid_group_count(bad_count):
    invalid = replace(alert("invalid", AlertSeverity.HIGH, 1), count=bad_count)

    with pytest.raises(ReportStatisticsError, match="positive integer"):
        summarize_overview((invalid,))


def test_overview_rejects_invalid_severity():
    invalid = replace(alert("invalid", AlertSeverity.HIGH, 1), severity="HIGH")

    with pytest.raises(ReportStatisticsError, match="AlertSeverity"):
        summarize_overview((invalid,))
