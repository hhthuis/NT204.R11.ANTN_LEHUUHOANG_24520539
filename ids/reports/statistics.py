"""Reusable statistics over current Alert group state."""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Callable

from ids.alerts.models import Alert, AlertSeverity, JsonModel
from ids.reports.models import ReportStatistic, TimeBucketStatistic


class ReportStatisticsError(ValueError):
    """Alert data cannot produce trustworthy report statistics."""


@dataclass(frozen=True, slots=True)
class OverviewStatistics(JsonModel):
    """Overall group/event totals and severity distribution."""

    total_alerts: int
    total_count: int
    severity_distribution: tuple[ReportStatistic, ...] = ()


@dataclass(frozen=True, slots=True)
class GroupStatistics(JsonModel):
    """Full SID/classtype tables and ranked Top-N dimensions."""

    sid_statistics: tuple[ReportStatistic, ...] = ()
    classtype_statistics: tuple[ReportStatistic, ...] = ()
    top_sids: tuple[ReportStatistic, ...] = ()
    top_classtypes: tuple[ReportStatistic, ...] = ()
    top_sources: tuple[ReportStatistic, ...] = ()
    top_destinations: tuple[ReportStatistic, ...] = ()


@dataclass(frozen=True, slots=True)
class ProtocolTimeStatistics(JsonModel):
    """Transport/application distributions and fixed UTC hourly buckets."""

    transport_protocols: tuple[ReportStatistic, ...] = ()
    application_protocols: tuple[ReportStatistic, ...] = ()
    time_buckets: tuple[TimeBucketStatistic, ...] = ()


UNCLASSIFIED_KEY = "UNCLASSIFIED"


def _alert_items(alerts: Iterable[Alert]) -> tuple[Alert, ...]:
    if isinstance(alerts, (str, bytes, bytearray)):
        raise TypeError("alerts must be an iterable of Alert instances")
    try:
        items = tuple(alerts)
    except TypeError as error:
        raise TypeError("alerts must be an iterable of Alert instances") from error
    for index, alert in enumerate(items):
        if not isinstance(alert, Alert):
            raise TypeError(f"alerts[{index}] must be an Alert instance")
        if type(alert.count) is not int or alert.count <= 0:
            raise ReportStatisticsError(
                f"alerts[{index}].count must be a positive integer"
            )
    return items


def summarize_overview(alerts: Iterable[Alert]) -> OverviewStatistics:
    """Count Alert groups and aggregated events by severity."""
    items = _alert_items(alerts)

    alert_counts: Counter[AlertSeverity] = Counter()
    event_counts: Counter[AlertSeverity] = Counter()
    total_count = 0
    for index, alert in enumerate(items):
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


KeyOrder = Callable[[str], object]


def _statistics(
    keys: Iterable[tuple[str, int]],
    key_order: KeyOrder,
) -> tuple[ReportStatistic, ...]:
    alert_counts: Counter[str] = Counter()
    event_counts: Counter[str] = Counter()
    for key, count in keys:
        alert_counts[key] += 1
        event_counts[key] += count
    return tuple(
        ReportStatistic(key, alert_counts[key], event_counts[key])
        for key in sorted(alert_counts, key=key_order)
    )


def _top(
    statistics: tuple[ReportStatistic, ...],
    top_n: int,
    key_order: KeyOrder,
) -> tuple[ReportStatistic, ...]:
    return tuple(
        sorted(
            statistics,
            key=lambda item: (-item.alert_count, key_order(item.key)),
        )[:top_n]
    )


def _ip(value: str, field: str, index: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReportStatisticsError(f"alerts[{index}].{field} must be a valid IP")
    try:
        return str(ip_address(value.strip()))
    except ValueError as error:
        raise ReportStatisticsError(
            f"alerts[{index}].{field} must be a valid IP"
        ) from error


def _ip_order(value: str) -> tuple[int, int]:
    address = ip_address(value)
    return address.version, int(address)


def summarize_groups(alerts: Iterable[Alert], top_n: int) -> GroupStatistics:
    """Group SID/classtype/IP values and rank by group count then key."""
    if type(top_n) is not int or top_n <= 0:
        raise ReportStatisticsError("top_n must be a positive integer")
    items = _alert_items(alerts)

    sid_keys: list[tuple[str, int]] = []
    classtype_keys: list[tuple[str, int]] = []
    source_keys: list[tuple[str, int]] = []
    destination_keys: list[tuple[str, int]] = []
    for index, alert in enumerate(items):
        if type(alert.sid) is not int or alert.sid <= 0:
            raise ReportStatisticsError(
                f"alerts[{index}].sid must be a positive integer"
            )
        if alert.classtype is None:
            classtype = UNCLASSIFIED_KEY
        elif not isinstance(alert.classtype, str) or not alert.classtype.strip():
            raise ReportStatisticsError(
                f"alerts[{index}].classtype must be non-empty text or null"
            )
        else:
            classtype = alert.classtype.strip()

        sid_keys.append((str(alert.sid), alert.count))
        classtype_keys.append((classtype, alert.count))
        source_keys.append((_ip(alert.src_ip, "src_ip", index), alert.count))
        destination_keys.append((_ip(alert.dst_ip, "dst_ip", index), alert.count))

    sid_statistics = _statistics(sid_keys, lambda value: int(value))
    classtype_statistics = _statistics(classtype_keys, lambda value: value)
    source_statistics = _statistics(source_keys, _ip_order)
    destination_statistics = _statistics(destination_keys, _ip_order)
    return GroupStatistics(
        sid_statistics=sid_statistics,
        classtype_statistics=classtype_statistics,
        top_sids=_top(sid_statistics, top_n, lambda value: int(value)),
        top_classtypes=_top(classtype_statistics, top_n, lambda value: value),
        top_sources=_top(source_statistics, top_n, _ip_order),
        top_destinations=_top(destination_statistics, top_n, _ip_order),
    )


def _protocol(value: str, field: str, index: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReportStatisticsError(
            f"alerts[{index}].{field} must be non-empty text"
        )
    normalized = value.strip().upper()
    if field == "protocol" and normalized not in {"TCP", "UDP"}:
        raise ReportStatisticsError(
            f"alerts[{index}].protocol must be TCP or UDP"
        )
    return normalized


def _hour_start(value: datetime, index: int) -> datetime:
    try:
        if not isinstance(value, datetime) or value.utcoffset() is None:
            raise ValueError
        normalized = value.astimezone(timezone.utc)
        return normalized.replace(minute=0, second=0, microsecond=0)
    except (TypeError, ValueError, OverflowError) as error:
        raise ReportStatisticsError(
            f"alerts[{index}].first_seen must be a timezone-aware datetime"
        ) from error


def summarize_protocols_and_time(
    alerts: Iterable[Alert],
) -> ProtocolTimeStatistics:
    """Group protocols and Alert.first_seen into fixed one-hour UTC buckets."""
    items = _alert_items(alerts)
    transport_keys: list[tuple[str, int]] = []
    application_keys: list[tuple[str, int]] = []
    bucket_alert_counts: Counter[datetime] = Counter()
    bucket_event_counts: Counter[datetime] = Counter()

    for index, alert in enumerate(items):
        transport_keys.append(
            (_protocol(alert.protocol, "protocol", index), alert.count)
        )
        application_keys.append(
            (
                _protocol(
                    alert.application_protocol,
                    "application_protocol",
                    index,
                ),
                alert.count,
            )
        )
        start = _hour_start(alert.first_seen, index)
        bucket_alert_counts[start] += 1
        bucket_event_counts[start] += alert.count

    try:
        time_buckets = tuple(
            TimeBucketStatistic(
                start=start,
                end=start + timedelta(hours=1),
                alert_count=bucket_alert_counts[start],
                event_count=bucket_event_counts[start],
            )
            for start in sorted(bucket_alert_counts)
        )
    except OverflowError as error:
        raise ReportStatisticsError(
            "time bucket end is outside the supported datetime range"
        ) from error

    return ProtocolTimeStatistics(
        transport_protocols=_statistics(
            transport_keys,
            lambda value: value,
        ),
        application_protocols=_statistics(
            application_keys,
            lambda value: value,
        ),
        time_buckets=time_buckets,
    )
