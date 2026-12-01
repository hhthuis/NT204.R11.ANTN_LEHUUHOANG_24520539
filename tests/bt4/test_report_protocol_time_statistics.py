from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from ids.alerts.config import ReportConfig
from ids.alerts.models import Alert, AlertQuery, AlertSeverity
from ids.alerts.repository import SQLiteAlertRepository
from ids.reports.generator import ReportGenerator
from ids.reports.statistics import (
    ReportStatisticsError,
    summarize_protocols_and_time,
)


BASE = datetime(2026, 12, 1, 3, tzinfo=timezone.utc)


def alert(alert_id: str, minute: int, **changes) -> Alert:
    first_seen = BASE + timedelta(minutes=minute)
    item = Alert(
        alert_id=alert_id,
        first_seen=first_seen,
        last_seen=first_seen,
        count=1,
        sid=100014,
        rev=1,
        msg="protocol/time fixture",
        severity=AlertSeverity.HIGH,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        protocol="TCP",
        application_protocol="HTTP",
    )
    return replace(item, **changes)


def rows(values):
    return [item.to_dict() for item in values]


def test_empty_input_returns_empty_protocol_and_time_tables():
    result = summarize_protocols_and_time(())

    assert result.transport_protocols == ()
    assert result.application_protocols == ()
    assert result.time_buckets == ()


def test_protocol_tables_count_groups_and_events_in_key_order():
    result = summarize_protocols_and_time(
        (
            alert("http-a", 1, count=2),
            alert("http-b", 2, count=3),
            alert("dns", 3, count=4, protocol="UDP", application_protocol="DNS"),
            alert("smtp", 4, count=5, application_protocol="SMTP"),
        )
    )

    assert rows(result.transport_protocols) == [
        {"key": "TCP", "alert_count": 3, "event_count": 10},
        {"key": "UDP", "alert_count": 1, "event_count": 4},
    ]
    assert rows(result.application_protocols) == [
        {"key": "DNS", "alert_count": 1, "event_count": 4},
        {"key": "HTTP", "alert_count": 2, "event_count": 5},
        {"key": "SMTP", "alert_count": 1, "event_count": 5},
    ]


def test_protocol_values_are_normalized_before_grouping():
    result = summarize_protocols_and_time(
        (alert("normalized", 1, protocol=" tcp ", application_protocol=" http "),)
    )

    assert result.transport_protocols[0].key == "TCP"
    assert result.application_protocols[0].key == "HTTP"


def test_time_buckets_are_fixed_utc_hours_and_omit_empty_hours():
    plus_seven = timezone(timedelta(hours=7))
    result = summarize_protocols_and_time(
        (
            alert("first", 59, count=2),
            alert(
                "boundary",
                0,
                count=3,
                first_seen=datetime(2026, 12, 1, 11, tzinfo=plus_seven),
            ),
            alert("later", 180, count=4),
        )
    )

    assert rows(result.time_buckets) == [
        {
            "start": "2026-12-01T03:00:00.000000Z",
            "end": "2026-12-01T04:00:00.000000Z",
            "alert_count": 1,
            "event_count": 2,
        },
        {
            "start": "2026-12-01T04:00:00.000000Z",
            "end": "2026-12-01T05:00:00.000000Z",
            "alert_count": 1,
            "event_count": 3,
        },
        {
            "start": "2026-12-01T06:00:00.000000Z",
            "end": "2026-12-01T07:00:00.000000Z",
            "alert_count": 1,
            "event_count": 4,
        },
    ]


def test_generator_populates_protocol_and_time_fields_after_query(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        repository.create(alert("selected", 10, count=3))
        repository.create(alert("at-end", 60, count=99))
        report = ReportGenerator(
            repository,
            ReportConfig(),
            clock=lambda: BASE + timedelta(hours=2),
        ).generate(AlertQuery(BASE, BASE + timedelta(hours=1)))

    assert rows(report.transport_protocols) == [
        {"key": "TCP", "alert_count": 1, "event_count": 3}
    ]
    assert rows(report.application_protocols) == [
        {"key": "HTTP", "alert_count": 1, "event_count": 3}
    ]
    assert report.time_buckets[0].alert_count == 1
    assert report.time_buckets[0].event_count == 3


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"protocol": ""}, "protocol"),
        ({"protocol": "ICMP"}, "TCP or UDP"),
        ({"application_protocol": "   "}, "application_protocol"),
        ({"first_seen": datetime(2026, 12, 1, 3)}, "timezone-aware"),
        ({"first_seen": "2026-12-01T03:00:00Z"}, "timezone-aware"),
    ],
)
def test_invalid_protocol_or_time_is_rejected(changes, message):
    with pytest.raises(ReportStatisticsError, match=message):
        summarize_protocols_and_time((alert("invalid", 1, **changes),))
