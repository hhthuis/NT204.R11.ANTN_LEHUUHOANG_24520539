"""Report contracts for Lab 4."""

from ids.reports.generator import ReportGenerationError, ReportGenerator
from ids.reports.models import ReportStatistic, SecurityReport, TimeBucketStatistic
from ids.reports.statistics import (
    OverviewStatistics,
    ReportStatisticsError,
    summarize_overview,
)

__all__ = [
    "ReportGenerationError",
    "ReportGenerator",
    "OverviewStatistics",
    "ReportStatistic",
    "ReportStatisticsError",
    "SecurityReport",
    "TimeBucketStatistic",
    "summarize_overview",
]
