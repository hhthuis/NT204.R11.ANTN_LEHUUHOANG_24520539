"""Apply configured SID suppression and minimum-severity policies."""

from dataclasses import dataclass
from enum import StrEnum

from ids.alerts.config import FilteringConfig, SeverityConfig
from ids.alerts.models import AlertSeverity, JsonModel
from ids.alerts.severity import SeverityDecision
from ids.alerts.validation import NormalizedDetection


SEVERITY_RANK = {
    AlertSeverity.LOW: 1,
    AlertSeverity.MEDIUM: 2,
    AlertSeverity.HIGH: 3,
    AlertSeverity.CRITICAL: 4,
}


class AlertFilterStatus(StrEnum):
    ALLOWED = "allowed"
    FILTERED = "filtered"


@dataclass(frozen=True, slots=True)
class AlertFilterDecision(JsonModel):
    sid: int
    severity: AlertSeverity
    status: AlertFilterStatus
    code: str | None = None
    reason: str | None = None


def filter_alert(
    detection: NormalizedDetection,
    severity_decision: SeverityDecision,
    severity_config: SeverityConfig,
    filtering_config: FilteringConfig,
) -> AlertFilterDecision:
    """Return whether a normalized detection may proceed to aggregation/storage.

    Explicit SID suppression takes precedence over the severity threshold when
    both policies match, giving one deterministic reason for the decision.
    """
    if not isinstance(detection, NormalizedDetection):
        raise TypeError("detection must be a NormalizedDetection instance")
    if not isinstance(severity_decision, SeverityDecision):
        raise TypeError("severity_decision must be a SeverityDecision instance")
    if not isinstance(severity_config, SeverityConfig):
        raise TypeError("severity_config must be a SeverityConfig instance")
    if not isinstance(filtering_config, FilteringConfig):
        raise TypeError("filtering_config must be a FilteringConfig instance")
    if severity_decision.priority != detection.priority:
        raise ValueError("severity decision priority does not match detection priority")
    if not isinstance(severity_decision.severity, AlertSeverity):
        raise ValueError("severity decision must contain an AlertSeverity")

    if detection.sid in filtering_config.suppressed_sids:
        return AlertFilterDecision(
            detection.sid,
            severity_decision.severity,
            AlertFilterStatus.FILTERED,
            code="sid_suppressed",
            reason=f"SID {detection.sid} is suppressed by configuration",
        )

    minimum = severity_config.minimum_severity
    if SEVERITY_RANK[severity_decision.severity] < SEVERITY_RANK[minimum]:
        return AlertFilterDecision(
            detection.sid,
            severity_decision.severity,
            AlertFilterStatus.FILTERED,
            code="severity_below_minimum",
            reason=(
                f"Severity {severity_decision.severity.value} is below configured "
                f"minimum {minimum.value}"
            ),
        )

    return AlertFilterDecision(
        detection.sid,
        severity_decision.severity,
        AlertFilterStatus.ALLOWED,
    )
