"""Orchestrate DetectionEvent validation, severity, filtering and persistence."""

from collections import Counter
from dataclasses import dataclass
from typing import Callable

from ids.alerts.aggregation import AlertAggregationError, AlertAggregator
from ids.alerts.config import AlertConfig
from ids.alerts.filtering import AlertFilterStatus, filter_alert
from ids.alerts.models import (
    AlertProcessingResult,
    AlertProcessingStatus,
    JsonModel,
)
from ids.alerts.repository import AlertRepositoryError, SQLiteAlertRepository
from ids.alerts.severity import map_priority_to_severity
from ids.alerts.validation import validate_detection


@dataclass(frozen=True, slots=True)
class AlertReasonCount(JsonModel):
    code: str
    count: int


@dataclass(frozen=True, slots=True)
class AlertManagerSummary(JsonModel):
    events_received: int
    alerts_created: int
    alerts_aggregated: int
    events_filtered: int
    events_rejected: int
    processing_failures: int
    reasons: tuple[AlertReasonCount, ...] = ()


class AlertManager:
    """One-event entry point for the Lab 4 Alert pipeline."""

    def __init__(
        self,
        config: AlertConfig,
        repository: SQLiteAlertRepository,
        id_factory: Callable[[], str] | None = None,
    ) -> None:
        if not isinstance(config, AlertConfig):
            raise TypeError("config must be an AlertConfig instance")
        if not isinstance(repository, SQLiteAlertRepository):
            raise TypeError("repository must be a SQLiteAlertRepository instance")
        self.config = config
        self.repository = repository
        self.aggregator = AlertAggregator(
            repository, config.aggregation, id_factory=id_factory
        )
        self._received = 0
        self._created = 0
        self._aggregated = 0
        self._filtered = 0
        self._rejected = 0
        self._failures = 0
        self._reasons: Counter[str] = Counter()

    def _finish(
        self, result: AlertProcessingResult, *, failure: bool = False
    ) -> AlertProcessingResult:
        if result.status is AlertProcessingStatus.CREATED:
            self._created += 1
        elif result.status is AlertProcessingStatus.AGGREGATED:
            self._aggregated += 1
        elif result.status is AlertProcessingStatus.FILTERED:
            self._filtered += 1
        elif result.status is AlertProcessingStatus.REJECTED:
            self._rejected += 1
        if failure:
            self._failures += 1
        if result.code is not None:
            self._reasons[result.code] += 1
        return result

    def handle(self, event: object) -> AlertProcessingResult:
        """Process one event; invalid input and storage failures are isolated."""
        self._received += 1
        validation = validate_detection(event)
        if validation.detection is None:
            return self._finish(
                AlertProcessingResult(
                    AlertProcessingStatus.REJECTED,
                    code=validation.code,
                    reason=validation.reason,
                )
            )

        detection = validation.detection
        severity = map_priority_to_severity(
            detection.priority, self.config.severity
        )
        decision = filter_alert(
            detection,
            severity,
            self.config.severity,
            self.config.filtering,
        )
        if decision.status is AlertFilterStatus.FILTERED:
            return self._finish(
                AlertProcessingResult(
                    AlertProcessingStatus.FILTERED,
                    code=decision.code,
                    reason=decision.reason,
                )
            )

        try:
            result = self.aggregator.process(detection, severity)
        except AlertRepositoryError as error:
            return self._finish(
                AlertProcessingResult(
                    AlertProcessingStatus.REJECTED,
                    code="storage_error",
                    reason=str(error),
                ),
                failure=True,
            )
        except AlertAggregationError as error:
            return self._finish(
                AlertProcessingResult(
                    AlertProcessingStatus.REJECTED,
                    code="aggregation_error",
                    reason=str(error),
                ),
                failure=True,
            )
        return self._finish(result)

    def summary(self) -> AlertManagerSummary:
        reasons = tuple(
            AlertReasonCount(code, count)
            for code, count in sorted(self._reasons.items())
        )
        return AlertManagerSummary(
            events_received=self._received,
            alerts_created=self._created,
            alerts_aggregated=self._aggregated,
            events_filtered=self._filtered,
            events_rejected=self._rejected,
            processing_failures=self._failures,
            reasons=reasons,
        )
