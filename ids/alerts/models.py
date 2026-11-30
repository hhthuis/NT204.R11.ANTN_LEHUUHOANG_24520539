"""Shared data contracts for the Lab 4 Alert module.

This module deliberately contains no validation, filtering, aggregation or
storage algorithm.  Those stages consume and produce the contracts defined
here in later tasks.
"""

from dataclasses import dataclass, field, fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum, StrEnum
from typing import Any


def _json_value(value: Any) -> Any:
    """Convert model values to detached, JSON-compatible data."""
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        if value.utcoffset() is None:
            raise ValueError("Alert timestamps must include a timezone")
        return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    if is_dataclass(value) and not isinstance(value, type):
        return {item.name: _json_value(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, dict):
        return {key: _json_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_json_value(item) for item in value]
    return value


class JsonModel:
    __slots__ = ()

    def to_dict(self) -> dict[str, Any]:
        """Return detached JSON-compatible data with timestamps normalized to UTC."""
        return _json_value(self)


class AlertSeverity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class AlertProcessingStatus(StrEnum):
    CREATED = "created"
    AGGREGATED = "aggregated"
    FILTERED = "filtered"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class AlertGroupKey(JsonModel):
    """Identity of one aggregation group; source/destination are directional."""

    sid: int
    rev: int
    src_ip: str
    dst_ip: str
    severity: AlertSeverity
    protocol: str
    application_protocol: str


@dataclass(frozen=True, slots=True)
class AggregationWindow(JsonModel):
    """A fixed UTC window with inclusive start and exclusive end."""

    start: datetime
    end: datetime


@dataclass(frozen=True, slots=True)
class Alert(JsonModel):
    """Persistable current state of one alert aggregation group.

    Ports, flow IDs and packet IDs are collections because one group may cover
    several observations.  No single observation is treated as representative
    of the entire group.
    """

    alert_id: str
    first_seen: datetime
    last_seen: datetime
    count: int
    sid: int
    rev: int
    msg: str
    severity: AlertSeverity
    src_ip: str
    dst_ip: str
    protocol: str
    application_protocol: str
    priority: int | None = None
    classtype: str | None = None
    src_ports: tuple[int, ...] = ()
    dst_ports: tuple[int, ...] = ()
    flow_ids: tuple[str, ...] = ()
    packet_ids: tuple[int, ...] = ()
    schema_version: str = field(default="1.0", init=False)

    @property
    def group_key(self) -> AlertGroupKey:
        return AlertGroupKey(
            sid=self.sid,
            rev=self.rev,
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            severity=self.severity,
            protocol=self.protocol,
            application_protocol=self.application_protocol,
        )


@dataclass(frozen=True, slots=True)
class AlertProcessingResult(JsonModel):
    """Outcome returned by AlertManager for one DetectionEvent."""

    status: AlertProcessingStatus
    alert: Alert | None = None
    code: str | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class AlertQuery(JsonModel):
    """Repository query using the half-open interval [from_time, to_time)."""

    from_time: datetime
    to_time: datetime
    severities: tuple[AlertSeverity, ...] = ()
    sids: tuple[int, ...] = ()
    src_ip: str | None = None
    dst_ip: str | None = None
