"""Report contracts for Lab 4."""

from ids.reports.generator import ReportGenerationError, ReportGenerator
from ids.reports.models import ReportStatistic, SecurityReport, TimeBucketStatistic
from ids.reports.statistics import (
    GroupStatistics,
    OverviewStatistics,
    ProtocolTimeStatistics,
    ReportStatisticsError,
    summarize_groups,
    summarize_overview,
    summarize_protocols_and_time,
)

__all__ = [
    "ReportGenerationError",
    "ReportGenerator",
    "GroupStatistics",
    "OverviewStatistics",
    "ProtocolTimeStatistics",
    "ReportStatistic",
    "ReportStatisticsError",
    "SecurityReport",
    "TimeBucketStatistic",
    "summarize_groups",
    "summarize_overview",
    "summarize_protocols_and_time",
]
