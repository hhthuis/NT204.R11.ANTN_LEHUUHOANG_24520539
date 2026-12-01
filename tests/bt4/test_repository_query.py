from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from ids.alerts.models import Alert, AlertQuery, AlertSeverity
from ids.alerts.repository import (
    AlertQueryError,
    SQLiteAlertRepository,
)


BASE = datetime(2026, 12, 1, 3, tzinfo=timezone.utc)


def alert(alert_id: str, offset_minutes: int, **changes) -> Alert:
    first_seen = BASE + timedelta(minutes=offset_minutes)
    item = Alert(
        alert_id=alert_id,
        first_seen=first_seen,
        last_seen=first_seen + timedelta(seconds=10),
        count=1,
        sid=100001,
        rev=1,
        msg="query fixture",
        severity=AlertSeverity.HIGH,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        protocol="TCP",
        application_protocol="HTTP",
    )
    return replace(item, **changes)


@pytest.fixture
def repository(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as instance:
        instance.create(alert("before", -1))
        instance.create(alert("match-b", 10))
        instance.create(alert("match-a", 10))
        instance.create(
            alert(
                "low",
                20,
                severity=AlertSeverity.LOW,
                sid=100002,
                src_ip="192.0.2.11",
                dst_ip="198.51.100.21",
            )
        )
        instance.create(
            alert(
                "critical",
                30,
                severity=AlertSeverity.CRITICAL,
                sid=100003,
                src_ip="2001:db8::10",
                dst_ip="2001:db8::20",
            )
        )
        instance.create(alert("at-end", 60))
        yield instance


def query(**changes) -> AlertQuery:
    values = {
        "from_time": BASE,
        "to_time": BASE + timedelta(hours=1),
    }
    values.update(changes)
    return AlertQuery(**values)


def ids(repository, specification: AlertQuery) -> list[str]:
    return [item.alert_id for item in repository.query(specification)]


def test_time_range_is_half_open_and_results_have_stable_order(repository):
    assert ids(repository, query()) == ["match-a", "match-b", "low", "critical"]


def test_timezone_offsets_are_normalized_before_query(repository):
    utc_plus_seven = timezone(timedelta(hours=7))
    assert ids(
        repository,
        query(
            from_time=datetime(2026, 12, 1, 10, tzinfo=utc_plus_seven),
            to_time=datetime(2026, 12, 1, 11, tzinfo=utc_plus_seven),
        ),
    ) == ["match-a", "match-b", "low", "critical"]


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"severities": (AlertSeverity.HIGH,)}, ["match-a", "match-b"]),
        (
            {"severities": (AlertSeverity.LOW, AlertSeverity.CRITICAL)},
            ["low", "critical"],
        ),
        ({"sids": (100002,)}, ["low"]),
        ({"sids": (100003, 100001)}, ["match-a", "match-b", "critical"]),
        ({"src_ip": "192.0.2.11"}, ["low"]),
        ({"dst_ip": "198.51.100.21"}, ["low"]),
        ({"src_ip": "2001:0db8:0:0:0:0:0:10"}, ["critical"]),
    ],
)
def test_each_optional_filter(repository, changes, expected):
    assert ids(repository, query(**changes)) == expected


def test_all_optional_filters_are_combined_with_and(repository):
    assert ids(
        repository,
        query(
            severities=(AlertSeverity.LOW,),
            sids=(100002,),
            src_ip="192.0.2.11",
            dst_ip="198.51.100.21",
        ),
    ) == ["low"]


def test_valid_query_without_matches_returns_empty_tuple(repository):
    assert repository.query(query(sids=(999999,))) == ()


def test_duplicate_filter_values_do_not_duplicate_results(repository):
    assert ids(
        repository,
        query(
            severities=(AlertSeverity.HIGH, AlertSeverity.HIGH),
            sids=(100001, 100001),
        ),
    ) == ["match-a", "match-b"]


@pytest.mark.parametrize(
    ("specification", "message"),
    [
        (query(to_time=BASE), "earlier"),
        (query(from_time=BASE + timedelta(hours=2)), "earlier"),
        (query(from_time=datetime(2026, 12, 1, 3)), "timezone"),
        (query(to_time=datetime(2026, 12, 1, 4)), "timezone"),
        (query(severities=("HIGH",)), "AlertSeverity"),
        (query(severities=[AlertSeverity.HIGH]), "tuple"),
        (query(sids=(0,)), "positive integers"),
        (query(sids=(True,)), "positive integers"),
        (query(sids=[100001]), "tuple"),
        (query(src_ip="not-an-ip"), "valid IP"),
        (query(dst_ip=""), "valid IP"),
    ],
)
def test_invalid_query_is_rejected_before_sql(repository, specification, message):
    with pytest.raises(AlertQueryError, match=message):
        repository.query(specification)


def test_query_requires_alert_query_contract(repository):
    with pytest.raises(TypeError, match="AlertQuery"):
        repository.query({"from_time": BASE, "to_time": BASE + timedelta(hours=1)})
