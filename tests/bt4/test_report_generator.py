from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from ids.alerts.config import ReportConfig
from ids.alerts.models import Alert, AlertQuery, AlertSeverity
from ids.alerts.repository import (
    AlertQueryError,
    AlertRepositoryError,
    SQLiteAlertRepository,
)
from ids.reports.generator import ReportGenerationError, ReportGenerator


BASE = datetime(2026, 12, 1, 3, tzinfo=timezone.utc)
GENERATED = datetime(2026, 12, 1, 5, 30, tzinfo=timezone.utc)


def alert(alert_id: str, minute: int, **changes) -> Alert:
    first_seen = BASE + timedelta(minutes=minute)
    item = Alert(
        alert_id=alert_id,
        first_seen=first_seen,
        last_seen=first_seen + timedelta(seconds=20),
        count=1,
        sid=100011,
        rev=1,
        msg="report fixture",
        severity=AlertSeverity.HIGH,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        protocol="TCP",
        application_protocol="HTTP",
    )
    return replace(item, **changes)


def query(**changes) -> AlertQuery:
    values = {
        "from_time": BASE,
        "to_time": BASE + timedelta(hours=1),
    }
    values.update(changes)
    return AlertQuery(**values)


def generator(repository, *, top_n=5, clock=lambda: GENERATED):
    return ReportGenerator(repository, ReportConfig(top_n=top_n), clock=clock)


def test_empty_repository_returns_valid_zero_report(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        report = generator(repository).generate(query())

    assert report.to_dict() == {
        "generated_at": "2026-12-01T05:30:00.000000Z",
        "from_time": "2026-12-01T03:00:00.000000Z",
        "to_time": "2026-12-01T04:00:00.000000Z",
        "top_n": 5,
        "total_alerts": 0,
        "total_count": 0,
        "severity_distribution": [],
        "sid_statistics": [],
        "classtype_statistics": [],
        "top_sids": [],
        "top_classtypes": [],
        "top_sources": [],
        "top_destinations": [],
        "transport_protocols": [],
        "application_protocols": [],
        "time_buckets": [],
        "selection_policy": "first_seen_in_range",
        "schema_version": "1.0",
    }


def test_generator_reads_only_alerts_selected_by_query(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        repository.create(alert("before", -1, count=10))
        repository.create(alert("selected-a", 10, count=3))
        repository.create(alert("selected-b", 20, count=4))
        repository.create(alert("at-end", 60, count=20))

        report = generator(repository).generate(query())

        assert repository.count() == 4

    assert report.total_alerts == 2
    assert report.total_count == 7


def test_generator_forwards_optional_query_filters(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        repository.create(alert("high", 10, count=2))
        repository.create(
            alert(
                "low",
                20,
                count=5,
                sid=100012,
                severity=AlertSeverity.LOW,
                src_ip="192.0.2.11",
            )
        )
        report = generator(repository).generate(
            query(
                severities=(AlertSeverity.LOW,),
                sids=(100012,),
                src_ip="192.0.2.11",
            )
        )

    assert report.total_alerts == 1
    assert report.total_count == 5


def test_period_and_clock_are_normalized_to_utc(tmp_path):
    plus_seven = timezone(timedelta(hours=7))
    local_query = AlertQuery(
        datetime(2026, 12, 1, 10, tzinfo=plus_seven),
        datetime(2026, 12, 1, 11, tzinfo=plus_seven),
    )
    local_clock = lambda: datetime(2026, 12, 1, 12, 30, tzinfo=plus_seven)

    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        report = generator(repository, clock=local_clock).generate(local_query)

    assert report.from_time == BASE
    assert report.to_time == BASE + timedelta(hours=1)
    assert report.generated_at == GENERATED
    assert report.from_time.tzinfo is timezone.utc


@pytest.mark.parametrize(
    "bad_query",
    [
        query(to_time=BASE),
        query(from_time=datetime(2026, 12, 1, 3)),
    ],
)
def test_invalid_query_is_rejected_by_repository_policy(tmp_path, bad_query):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        with pytest.raises(AlertQueryError):
            generator(repository).generate(bad_query)


@pytest.mark.parametrize(
    ("clock", "message"),
    [
        (lambda: "2026-12-01T05:30:00Z", "datetime"),
        (lambda: datetime(2026, 12, 1, 5, 30), "timezone"),
    ],
)
def test_invalid_clock_result_is_rejected(tmp_path, clock, message):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        with pytest.raises(ReportGenerationError, match=message):
            generator(repository, clock=clock).generate(query())


def test_clock_failure_is_reported_with_generation_context(tmp_path):
    def broken_clock():
        raise RuntimeError("clock unavailable")

    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        with pytest.raises(ReportGenerationError, match="clock unavailable"):
            generator(repository, clock=broken_clock).generate(query())


def test_closed_repository_failure_is_not_misreported_as_empty_report(tmp_path):
    repository = SQLiteAlertRepository(tmp_path / "alerts.db")
    report_generator = generator(repository)
    repository.close()

    with pytest.raises(AlertRepositoryError, match="closed"):
        report_generator.generate(query())


def test_generator_validates_its_public_contract(tmp_path):
    with SQLiteAlertRepository(tmp_path / "alerts.db") as repository:
        with pytest.raises(TypeError, match="ReportConfig"):
            ReportGenerator(repository, object())
        with pytest.raises(TypeError, match="clock"):
            ReportGenerator(repository, ReportConfig(), clock=None)
        with pytest.raises(TypeError, match="AlertQuery"):
            generator(repository).generate(object())

    with pytest.raises(TypeError, match="SQLiteAlertRepository"):
        ReportGenerator(object(), ReportConfig())
