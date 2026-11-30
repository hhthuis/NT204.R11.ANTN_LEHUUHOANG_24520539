"""Map validated detection priorities to configured alert severities."""

from dataclasses import dataclass
from enum import StrEnum

from ids.alerts.config import SeverityConfig
from ids.alerts.models import AlertSeverity, JsonModel


class SeverityDecisionSource(StrEnum):
    MAPPING = "mapping"
    DEFAULT_MISSING_PRIORITY = "default_missing_priority"
    DEFAULT_UNMAPPED_PRIORITY = "default_unmapped_priority"


@dataclass(frozen=True, slots=True)
class SeverityDecision(JsonModel):
    priority: int | None
    severity: AlertSeverity
    source: SeverityDecisionSource


def map_priority_to_severity(
    priority: int | None, config: SeverityConfig
) -> SeverityDecision:
    """Return a traceable mapping decision for one validated priority."""
    if not isinstance(config, SeverityConfig):
        raise TypeError("config must be a SeverityConfig instance")
    if priority is None:
        return SeverityDecision(
            priority,
            config.default_severity,
            SeverityDecisionSource.DEFAULT_MISSING_PRIORITY,
        )
    if type(priority) is not int or priority <= 0:
        raise ValueError("priority must be a positive integer or null")

    severity = config.mapping.get(priority)
    if severity is None:
        return SeverityDecision(
            priority,
            config.default_severity,
            SeverityDecisionSource.DEFAULT_UNMAPPED_PRIORITY,
        )
    return SeverityDecision(priority, severity, SeverityDecisionSource.MAPPING)
