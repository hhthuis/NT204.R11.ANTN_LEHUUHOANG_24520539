"""Validate and normalize DetectionEvent data at the Alert module boundary."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from ipaddress import ip_address
from typing import Any

from ids.alerts.models import JsonModel
from ids.engine.models import DetectionEvent, MatchResult, MatchStatus
from ids.flows.models import Endpoint, FlowProtocol


class DetectionValidationStatus(StrEnum):
    VALID = "valid"
    REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class ValidationIssue(JsonModel):
    field: str
    code: str
    message: str


@dataclass(frozen=True, slots=True)
class NormalizedDetection(JsonModel):
    """Validated Alert input, independent from the mutable processing pipeline."""

    timestamp: datetime
    sid: int
    rev: int
    msg: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    application_protocol: str
    priority: int | None
    classtype: str | None
    flow_id: str | None
    packet_id: int | None


@dataclass(frozen=True, slots=True)
class DetectionValidationResult(JsonModel):
    status: DetectionValidationStatus
    detection: NormalizedDetection | None = None
    issues: tuple[ValidationIssue, ...] = ()

    @property
    def code(self) -> str | None:
        return self.issues[0].code if self.issues else None

    @property
    def reason(self) -> str | None:
        return "; ".join(issue.message for issue in self.issues) or None


def _positive_integer(value: Any) -> bool:
    return type(value) is int and value > 0


def _optional_positive_integer(
    value: Any, field: str, issues: list[ValidationIssue]
) -> int | None:
    if value is None:
        return None
    if not _positive_integer(value):
        issues.append(
            ValidationIssue(
                field,
                f"invalid_{field}",
                f"DetectionEvent.{field} must be a positive integer or null",
            )
        )
        return None
    return value


def _optional_text(
    value: Any, field: str, issues: list[ValidationIssue]
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        issues.append(
            ValidationIssue(
                field,
                f"invalid_{field}",
                f"DetectionEvent.{field} must be non-empty text or null",
            )
        )
        return None
    return value.strip()


def _endpoint(
    value: Any, field: str, issues: list[ValidationIssue]
) -> tuple[str, int] | None:
    if not isinstance(value, Endpoint):
        issues.append(
            ValidationIssue(
                field,
                f"invalid_{field}",
                f"DetectionEvent.{field} must be an Endpoint",
            )
        )
        return None

    valid = True
    try:
        normalized_ip = str(ip_address(value.ip))
    except (ValueError, TypeError):
        normalized_ip = ""
        valid = False
        issues.append(
            ValidationIssue(
                f"{field}.ip",
                f"invalid_{field}_ip",
                f"DetectionEvent.{field}.ip must be a valid IP address",
            )
        )
    if type(value.port) is not int or not 0 <= value.port <= 65_535:
        valid = False
        issues.append(
            ValidationIssue(
                f"{field}.port",
                f"invalid_{field}_port",
                f"DetectionEvent.{field}.port must be an integer from 0 to 65535",
            )
        )
    return (normalized_ip, value.port) if valid else None


def _timestamp(value: Any, issues: list[ValidationIssue]) -> datetime | None:
    try:
        if not isinstance(value, datetime) or value.utcoffset() is None:
            raise ValueError
        return value.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        issues.append(
            ValidationIssue(
                "timestamp",
                "invalid_timestamp",
                "DetectionEvent.timestamp must be a timezone-aware datetime",
            )
        )
        return None


def _protocol(value: Any, issues: list[ValidationIssue]) -> str | None:
    raw = value.value if isinstance(value, FlowProtocol) else value
    if isinstance(raw, str):
        normalized = raw.strip().upper()
        if normalized in {item.value for item in FlowProtocol}:
            return normalized
    issues.append(
        ValidationIssue(
            "protocol",
            "invalid_protocol",
            "DetectionEvent.protocol must be TCP or UDP",
        )
    )
    return None


def _match(value: Any, sid: Any, rev: Any, issues: list[ValidationIssue]) -> None:
    if not isinstance(value, MatchResult):
        issues.append(
            ValidationIssue(
                "match",
                "invalid_match",
                "DetectionEvent.match must be a MatchResult",
            )
        )
        return
    if value.status is not MatchStatus.MATCH:
        issues.append(
            ValidationIssue(
                "match.status",
                "match_status_not_match",
                "DetectionEvent.match.status must be MATCH",
            )
        )
    if (value.sid, value.rev) != (sid, rev):
        issues.append(
            ValidationIssue(
                "match",
                "match_rule_mismatch",
                "DetectionEvent.match SID/revision must equal the detection SID/revision",
            )
        )


def validate_detection(event: object) -> DetectionValidationResult:
    """Return normalized input or rejection reasons without raising on bad data."""
    if not isinstance(event, DetectionEvent):
        return DetectionValidationResult(
            DetectionValidationStatus.REJECTED,
            issues=(
                ValidationIssue(
                    "event",
                    "invalid_detection_event",
                    "Alert validation requires a DetectionEvent",
                ),
            ),
        )

    issues: list[ValidationIssue] = []
    timestamp = _timestamp(event.timestamp, issues)

    sid = event.sid if _positive_integer(event.sid) else None
    if sid is None:
        issues.append(
            ValidationIssue(
                "sid",
                "invalid_sid",
                "DetectionEvent.sid must be a positive integer",
            )
        )
    rev = event.rev if _positive_integer(event.rev) else None
    if rev is None:
        issues.append(
            ValidationIssue(
                "rev",
                "invalid_rev",
                "DetectionEvent.rev must be a positive integer",
            )
        )

    if isinstance(event.msg, str) and event.msg.strip():
        msg = event.msg.strip()
    else:
        msg = None
        issues.append(
            ValidationIssue(
                "msg",
                "invalid_msg",
                "DetectionEvent.msg must be non-empty text",
            )
        )

    src = _endpoint(event.src, "src", issues)
    dst = _endpoint(event.dst, "dst", issues)
    protocol = _protocol(event.protocol, issues)

    if isinstance(event.application_protocol, str) and event.application_protocol.strip():
        application_protocol = event.application_protocol.strip().upper()
    else:
        application_protocol = None
        issues.append(
            ValidationIssue(
                "application_protocol",
                "invalid_application_protocol",
                "DetectionEvent.application_protocol must be non-empty text",
            )
        )

    priority = _optional_positive_integer(event.priority, "priority", issues)
    packet_id = _optional_positive_integer(event.packet_id, "packet_id", issues)
    classtype = _optional_text(event.classtype, "classtype", issues)
    flow_id = _optional_text(event.flow_id, "flow_id", issues)
    _match(event.match, event.sid, event.rev, issues)

    if issues:
        return DetectionValidationResult(
            DetectionValidationStatus.REJECTED, issues=tuple(issues)
        )

    assert timestamp is not None
    assert sid is not None and rev is not None and msg is not None
    assert src is not None and dst is not None and protocol is not None
    assert application_protocol is not None
    return DetectionValidationResult(
        DetectionValidationStatus.VALID,
        detection=NormalizedDetection(
            timestamp=timestamp,
            sid=sid,
            rev=rev,
            msg=msg,
            src_ip=src[0],
            src_port=src[1],
            dst_ip=dst[0],
            dst_port=dst[1],
            protocol=protocol,
            application_protocol=application_protocol,
            priority=priority,
            classtype=classtype,
            flow_id=flow_id,
            packet_id=packet_id,
        ),
    )
