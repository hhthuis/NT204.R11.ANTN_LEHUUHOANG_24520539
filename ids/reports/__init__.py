"""Report contracts for Lab 4."""

from ids.reports.generator import ReportGenerationError, ReportGenerator
from ids.reports.models import ReportStatistic, SecurityReport, TimeBucketStatistic
from ids.reports.statistics import (
    GroupStatistics,
    OverviewStatistics,
    ReportStatisticsError,
    summarize_groups,
    summarize_overview,
)

__all__ = [
    "ReportGenerationError",
    "ReportGenerator",
    "GroupStatistics",
    "OverviewStatistics",
    "ReportStatistic",
    "ReportStatisticsError",
    "SecurityReport",
    "TimeBucketStatistic",
    "summarize_groups",
    "summarize_overview",
]
