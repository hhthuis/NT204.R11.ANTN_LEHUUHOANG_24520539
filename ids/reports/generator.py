"""Build the canonical security-report envelope from persisted Alert state."""

from collections.abc import Callable
from datetime import datetime, timezone

from ids.alerts.config import ReportConfig
from ids.alerts.models import AlertQuery
from ids.alerts.repository import SQLiteAlertRepository
from ids.reports.models import SecurityReport
from ids.reports.statistics import (
    summarize_groups,
    summarize_overview,
    summarize_protocols_and_time,
)


Clock = Callable[[], datetime]


class ReportGenerationError(RuntimeError):
    """Report metadata could not be generated consistently."""


def _system_clock() -> datetime:
    return datetime.now(timezone.utc)


def _utc(value: datetime, field: str) -> datetime:
    if not isinstance(value, datetime):
        raise ReportGenerationError(f"{field} must return a datetime")
    if value.utcoffset() is None:
        raise ReportGenerationError(f"{field} must include a timezone")
    try:
        return value.astimezone(timezone.utc)
    except (OverflowError, ValueError) as error:
        raise ReportGenerationError(
            f"{field} is outside the supported datetime range"
        ) from error


class ReportGenerator:
    """Query current Alert groups and create a deterministic report envelope."""

    def __init__(
        self,
        repository: SQLiteAlertRepository,
        config: ReportConfig,
        *,
        clock: Clock = _system_clock,
    ) -> None:
        if not isinstance(repository, SQLiteAlertRepository):
            raise TypeError("repository must be a SQLiteAlertRepository instance")
        if not isinstance(config, ReportConfig):
            raise TypeError("config must be a ReportConfig instance")
        if not callable(clock):
            raise TypeError("clock must be callable")
        self.repository = repository
        self.config = config
        self.clock = clock

    def generate(self, query: AlertQuery) -> SecurityReport:
        """Generate one report using repository state at call time."""
        if not isinstance(query, AlertQuery):
            raise TypeError("query must be an AlertQuery instance")

        alerts = self.repository.query(query)
        try:
            clock_value = self.clock()
        except Exception as error:
            raise ReportGenerationError(f"report clock failed: {error}") from error
        generated_at = _utc(clock_value, "report clock")
        from_time = _utc(query.from_time, "from_time")
        to_time = _utc(query.to_time, "to_time")
        overview = summarize_overview(alerts)
        groups = summarize_groups(alerts, self.config.top_n)
        protocol_time = summarize_protocols_and_time(alerts)

        return SecurityReport(
            generated_at=generated_at,
            from_time=from_time,
            to_time=to_time,
            top_n=self.config.top_n,
            total_alerts=overview.total_alerts,
            total_count=overview.total_count,
            severity_distribution=overview.severity_distribution,
            sid_statistics=groups.sid_statistics,
            classtype_statistics=groups.classtype_statistics,
            top_sids=groups.top_sids,
            top_classtypes=groups.top_classtypes,
            top_sources=groups.top_sources,
            top_destinations=groups.top_destinations,
            transport_protocols=protocol_time.transport_protocols,
            application_protocols=protocol_time.application_protocols,
            time_buckets=protocol_time.time_buckets,
        )
