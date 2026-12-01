"""Create or update Alert groups in fixed UTC aggregation windows."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, TypeVar
from uuid import uuid4

from ids.alerts.config import AggregationConfig
from ids.alerts.models import (
    AggregationWindow,
    Alert,
    AlertGroupKey,
    AlertProcessingResult,
    AlertProcessingStatus,
    AlertSeverity,
)
from ids.alerts.repository import AlertRepositoryError, SQLiteAlertRepository
from ids.alerts.severity import SeverityDecision
from ids.alerts.validation import NormalizedDetection


EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
Item = TypeVar("Item", int, str)


class AlertAggregationError(RuntimeError):
    """Detection/group metadata cannot be safely merged."""


def fixed_window(timestamp: datetime, window_seconds: int) -> AggregationWindow:
    """Return the epoch-aligned UTC half-open window containing timestamp."""
    if not isinstance(timestamp, datetime) or timestamp.utcoffset() is None:
        raise ValueError("aggregation timestamp must be timezone-aware")
    if type(window_seconds) is not int or window_seconds <= 0:
        raise ValueError("window_seconds must be a positive integer")
    utc = timestamp.astimezone(timezone.utc)
    delta = utc - EPOCH
    microseconds = (
        (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds
    )
    window_size = window_seconds * 1_000_000
    start = EPOCH + timedelta(microseconds=(microseconds // window_size) * window_size)
    return AggregationWindow(start, start + timedelta(seconds=window_seconds))


def _values(*collections: Iterable[Item]) -> tuple[Item, ...]:
    return tuple(sorted({item for collection in collections for item in collection}))


def _optional(value: Item | None) -> tuple[Item, ...]:
    return () if value is None else (value,)


def _key(
    detection: NormalizedDetection, severity: SeverityDecision
) -> AlertGroupKey:
    return AlertGroupKey(
        detection.sid,
        detection.rev,
        detection.src_ip,
        detection.dst_ip,
        severity.severity,
        detection.protocol,
        detection.application_protocol,
    )


class AlertAggregator:
    def __init__(
        self,
        repository: SQLiteAlertRepository,
        config: AggregationConfig,
        id_factory: Callable[[], str] | None = None,
    ) -> None:
        if not isinstance(repository, SQLiteAlertRepository):
            raise TypeError("repository must be a SQLiteAlertRepository instance")
        if not isinstance(config, AggregationConfig):
            raise TypeError("config must be an AggregationConfig instance")
        if id_factory is not None and not callable(id_factory):
            raise TypeError("id_factory must be callable")
        self.repository = repository
        self.config = config
        self.id_factory = id_factory or (lambda: str(uuid4()))

    def _new(
        self, detection: NormalizedDetection, severity: SeverityDecision
    ) -> Alert:
        alert_id = self.id_factory()
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise AlertAggregationError("id_factory must return non-empty text")
        return Alert(
            alert_id=alert_id.strip(),
            first_seen=detection.timestamp,
            last_seen=detection.timestamp,
            count=1,
            sid=detection.sid,
            rev=detection.rev,
            msg=detection.msg,
            severity=severity.severity,
            src_ip=detection.src_ip,
            dst_ip=detection.dst_ip,
            protocol=detection.protocol,
            application_protocol=detection.application_protocol,
            priority=detection.priority,
            classtype=detection.classtype,
            src_ports=(detection.src_port,),
            dst_ports=(detection.dst_port,),
            flow_ids=_optional(detection.flow_id),
            packet_ids=_optional(detection.packet_id),
        )

    def _merged(self, alert: Alert, detection: NormalizedDetection) -> Alert:
        if alert.msg != detection.msg:
            raise AlertAggregationError(
                "Cannot merge different messages for the same SID/revision"
            )
        for name in ("priority", "classtype"):
            old, new = getattr(alert, name), getattr(detection, name)
            if old is not None and new is not None and old != new:
                raise AlertAggregationError(
                    f"Cannot merge conflicting {name} for the same SID/revision"
                )
        return replace(
            alert,
            first_seen=min(alert.first_seen, detection.timestamp),
            last_seen=max(alert.last_seen, detection.timestamp),
            count=alert.count + 1,
            priority=alert.priority if alert.priority is not None else detection.priority,
            classtype=alert.classtype if alert.classtype is not None else detection.classtype,
            src_ports=_values(alert.src_ports, (detection.src_port,)),
            dst_ports=_values(alert.dst_ports, (detection.dst_port,)),
            flow_ids=_values(alert.flow_ids, _optional(detection.flow_id)),
            packet_ids=_values(alert.packet_ids, _optional(detection.packet_id)),
        )

    def process(
        self, detection: NormalizedDetection, severity: SeverityDecision
    ) -> AlertProcessingResult:
        if not isinstance(detection, NormalizedDetection):
            raise TypeError("detection must be a NormalizedDetection instance")
        if not isinstance(severity, SeverityDecision):
            raise TypeError("severity must be a SeverityDecision instance")
        if severity.priority != detection.priority:
            raise ValueError("severity decision priority does not match detection priority")
        if not isinstance(severity.severity, AlertSeverity):
            raise ValueError("severity decision must contain an AlertSeverity")

        if not self.config.enabled:
            alert = self._new(detection, severity)
            self.repository.create(alert)
            return AlertProcessingResult(AlertProcessingStatus.CREATED, alert)

        window = fixed_window(detection.timestamp, self.config.window_seconds)
        key = _key(detection, severity)
        with self.repository.transaction():
            current = self.repository.find_group(key, window)
            if current is None:
                alert = self._new(detection, severity)
                self.repository.create(alert)
                status = AlertProcessingStatus.CREATED
            else:
                alert = self._merged(current, detection)
                if not self.repository.update(alert):
                    raise AlertRepositoryError(
                        f"Alert {alert.alert_id!r} disappeared during aggregation"
                    )
                status = AlertProcessingStatus.AGGREGATED
        return AlertProcessingResult(status, alert)
