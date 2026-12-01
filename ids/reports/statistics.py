"""Reusable statistics over current Alert group state."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from ids.alerts.models import Alert, AlertSeverity, JsonModel
from ids.reports.models import ReportStatistic


class ReportStatisticsError(ValueError):
    """Alert data cannot produce trustworthy report statistics."""


@dataclass(frozen=True, slots=True)
class OverviewStatistics(JsonModel):
    """Overall group/event totals and severity distribution."""

    total_alerts: int
    total_count: int
    severity_distribution: tuple[ReportStatistic, ...] = ()


def summarize_overview(alerts: Iterable[Alert]) -> OverviewStatistics:
    """Count Alert groups and aggregated events by severity."""
    if isinstance(alerts, (str, bytes, bytearray)):
        raise TypeError("alerts must be an iterable of Alert instances")
    try:
        items = tuple(alerts)
    except TypeError as error:
        raise TypeError("alerts must be an iterable of Alert instances") from error

    alert_counts: Counter[AlertSeverity] = Counter()
    event_counts: Counter[AlertSeverity] = Counter()
    total_count = 0
    for index, alert in enumerate(items):
        if not isinstance(alert, Alert):
            raise TypeError(f"alerts[{index}] must be an Alert instance")
        if type(alert.count) is not int or alert.count <= 0:
            raise ReportStatisticsError(
                f"alerts[{index}].count must be a positive integer"
            )
        if not isinstance(alert.severity, AlertSeverity):
            raise ReportStatisticsError(
                f"alerts[{index}].severity must be an AlertSeverity value"
            )
        alert_counts[alert.severity] += 1
        event_counts[alert.severity] += alert.count
        total_count += alert.count

    distribution = tuple(
        ReportStatistic(
            key=severity.value,
            alert_count=alert_counts[severity],
            event_count=event_counts[severity],
        )
        for severity in AlertSeverity
        if alert_counts[severity]
    )
    return OverviewStatistics(
        total_alerts=len(items),
        total_count=total_count,
        severity_distribution=distribution,
    )
