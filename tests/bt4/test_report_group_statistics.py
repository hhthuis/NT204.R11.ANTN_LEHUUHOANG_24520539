from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from ids.alerts.config import ReportConfig
from ids.alerts.models import Alert, AlertQuery, AlertSeverity
from ids.alerts.repository import SQLiteAlertRepository
from ids.reports.generator import ReportGenerator
from ids.reports.statistics import (
    ReportStatisticsError,
    UNCLASSIFIED_KEY,
    summarize_groups,
)


BASE = datetime(2026, 12, 1, 3, tzinfo=timezone.utc)


def alert(alert_id: str, **changes) -> Alert:
    item = Alert(
        alert_id=alert_id,
        first_seen=BASE,
        last_seen=BASE,
        count=1,
        sid=200,
        rev=1,
        msg="group statistics fixture",
        severity=AlertSeverity.HIGH,
        src_ip="192.0.2.2",
        dst_ip="198.51.100.2",
        protocol="TCP",
        application_protocol="HTTP",
        classtype="web-application-attack",
    )
    return replace(item, **changes)


def rows(values):
    return [item.to_dict() for item in values]


def test_empty_groups_return_empty_full_and_top_tables():
    result = summarize_groups((), top_n=3)

    assert result.sid_statistics == ()
    assert result.classtype_statistics == ()
    assert result.top_sids == ()
    assert result.top_classtypes == ()
    assert result.top_sources == ()
    assert result.top_destinations == ()


def test_sid_statistics_are_numeric_and_top_rank_uses_alert_count_then_sid():
    result = summarize_groups(
        (
            alert("sid-200-a", sid=200, count=1),
            alert("sid-200-b", sid=200, count=1),
            alert("sid-100-a", sid=100, count=10),
            alert("sid-100-b", sid=100, count=1),
            alert("sid-30", sid=30, count=20),
        ),
        top_n=2,
    )

    assert rows(result.sid_statistics) == [
        {"key": "30", "alert_count": 1, "event_count": 20},
        {"key": "100", "alert_count": 2, "event_count": 11},
        {"key": "200", "alert_count": 2, "event_count": 2},
    ]
    assert [item.key for item in result.top_sids] == ["100", "200"]


def test_classtype_statistics_keep_unclassified_and_stable_ties():
    result = summarize_groups(
        (
            alert("web-a", classtype="web", count=2),
            alert("web-b", classtype="web", count=3),
            alert("scan-a", classtype="scan", count=4),
            alert("scan-b", classtype="scan", count=5),
            alert("unknown", classtype=None, count=10),
        ),
        top_n=2,
    )

    assert [item.key for item in result.classtype_statistics] == [
        "UNCLASSIFIED",
        "scan",
        "web",
    ]
    assert [item.key for item in result.top_classtypes] == ["scan", "web"]
    assert result.classtype_statistics[0].key == UNCLASSIFIED_KEY


def test_ip_top_n_uses_address_value_instead_of_lexical_order():
    result = summarize_groups(
        (
            alert("ip-10", src_ip="192.0.2.10", dst_ip="2001:db8::10"),
            alert("ip-2", src_ip="192.0.2.2", dst_ip="2001:db8::2"),
        ),
        top_n=2,
    )

    assert [item.key for item in result.top_sources] == ["192.0.2.2", "192.0.2.10"]
    assert [item.key for item in result.top_destinations] == [
        "2001:db8::2",
        "2001:db8::10",
    ]


def test_generator_populates_all_task13_report_fields(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        repository.create(alert("first", sid=100, count=2))
        repository.create(
            alert(
                "second",
                sid=200,
                count=3,
                classtype=None,
                src_ip="192.0.2.3",
                dst_ip="198.51.100.3",
            )
        )
        report = ReportGenerator(
            repository,
            ReportConfig(top_n=1),
            clock=lambda: BASE + timedelta(hours=2),
        ).generate(AlertQuery(BASE, BASE + timedelta(hours=1)))

    assert [item.key for item in report.sid_statistics] == ["100", "200"]
    assert [item.key for item in report.classtype_statistics] == [
        "UNCLASSIFIED",
        "web-application-attack",
    ]
    assert len(report.top_sids) == 1
    assert len(report.top_classtypes) == 1
    assert len(report.top_sources) == 1
    assert len(report.top_destinations) == 1


@pytest.mark.parametrize("top_n", [0, -1, True, 1.5])
def test_top_n_must_be_a_positive_integer(top_n):
    with pytest.raises(ReportStatisticsError, match="top_n"):
        summarize_groups((), top_n)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"sid": 0}, "sid"),
        ({"sid": True}, "sid"),
        ({"src_ip": "invalid"}, "src_ip"),
        ({"dst_ip": ""}, "dst_ip"),
        ({"classtype": "   "}, "classtype"),
    ],
)
def test_grouping_rejects_invalid_dimensions(changes, message):
    with pytest.raises(ReportStatisticsError, match=message):
        summarize_groups((alert("invalid", **changes),), top_n=3)
