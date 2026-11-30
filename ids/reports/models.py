"""Shared data contracts for Lab 4 security reports."""

from dataclasses import dataclass, field
from datetime import datetime

from ids.alerts.models import JsonModel


@dataclass(frozen=True, slots=True)
class ReportStatistic(JsonModel):
    """One distribution/Top-N item with group and detection counts."""

    key: str
    alert_count: int
    event_count: int


@dataclass(frozen=True, slots=True)
class TimeBucketStatistic(JsonModel):
    """Counts for the half-open interval [start, end)."""

    start: datetime
    end: datetime
    alert_count: int
    event_count: int


@dataclass(frozen=True, slots=True)
class SecurityReport(JsonModel):
    """Canonical report rendered by both the text and JSON outputs."""

    generated_at: datetime
    from_time: datetime
    to_time: datetime
    top_n: int
    total_alerts: int
    total_count: int
    severity_distribution: tuple[ReportStatistic, ...] = ()
    sid_statistics: tuple[ReportStatistic, ...] = ()
    classtype_statistics: tuple[ReportStatistic, ...] = ()
    top_sids: tuple[ReportStatistic, ...] = ()
    top_classtypes: tuple[ReportStatistic, ...] = ()
    top_sources: tuple[ReportStatistic, ...] = ()
    top_destinations: tuple[ReportStatistic, ...] = ()
    transport_protocols: tuple[ReportStatistic, ...] = ()
    application_protocols: tuple[ReportStatistic, ...] = ()
    time_buckets: tuple[TimeBucketStatistic, ...] = ()
    selection_policy: str = "first_seen_in_range"
    schema_version: str = field(default="1.0", init=False)
