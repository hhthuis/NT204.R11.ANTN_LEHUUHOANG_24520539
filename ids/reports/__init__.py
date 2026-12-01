"""Report contracts for Lab 4."""

from ids.reports.generator import ReportGenerationError, ReportGenerator
from ids.reports.models import ReportStatistic, SecurityReport, TimeBucketStatistic
from ids.reports.output import (
    ReportOutputError,
    ReportOutputPaths,
    render_json_report,
    render_text_report,
    write_report_files,
)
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
    "ReportOutputError",
    "ReportOutputPaths",
    "SecurityReport",
    "TimeBucketStatistic",
    "render_json_report",
    "render_text_report",
    "summarize_groups",
    "summarize_overview",
    "summarize_protocols_and_time",
    "write_report_files",
]
