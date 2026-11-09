"""Run the Core Engine on each tracked Lab 2 event inside the processing pipeline.

Called immediately after tracker.track() in the same thread, so the adapter
reads the flow snapshot of this very packet. Detection Events go to their own
writer; the Lab 2 event and flow outputs are not touched.
"""

from collections import Counter
from dataclasses import dataclass

from ids.engine.adapter import adapt_event
from ids.engine.config import LimitsConfig
from ids.engine.detection import detections_for
from ids.engine.evaluator import Evaluator
from ids.engine.models import DetectionEvent, JsonModel
from ids.engine.repository import RuleRepository
from ids.flows.tracker import FlowTracker
from ids.output.jsonl import JsonlWriter
from ids.processing_models import ProcessedEvent


@dataclass(frozen=True, slots=True)
class RuntimeSummary(JsonModel):
    events_received: int  # Every processed event handed to the engine.
    events_rejected: int  # Adapter found unsafe metadata; not evaluated (adapter_issues has the codes).
    detections_written: int
    adapter_issues: dict[str, int]
    evaluation: dict


class EngineRuntime:
    def __init__(self, repository: RuleRepository, detections: JsonlWriter, limits: LimitsConfig | None = None):
        self.limits = limits or LimitsConfig()
        self.evaluator = Evaluator(repository, self.limits.max_search_steps)
        self.detections = detections
        self.events_received = self.events_rejected = self.detections_written = 0
        self.adapter_issues: Counter = Counter()

    def handle(self, event: ProcessedEvent, tracker: FlowTracker) -> tuple[DetectionEvent, ...]:
        self.events_received += 1
        adapted = adapt_event(event, tracker, max_payload_bytes=self.limits.max_payload_bytes)
        self.adapter_issues.update(issue.code for issue in adapted.issues)
        if adapted.engine_input is None:
            self.events_rejected += 1
            return ()
        detections = detections_for(adapted.engine_input, self.evaluator.evaluate(adapted.engine_input))
        for detection in detections:
            self.detections.write(detection)  # A write error propagates: never report success silently.
            self.detections_written += 1
        return detections

    def summary(self) -> RuntimeSummary:
        return RuntimeSummary(self.events_received, self.events_rejected, self.detections_written,
                              dict(self.adapter_issues), self.evaluator.stats.to_dict())
