"""Shared single-thread streaming pipeline for processed PCAP/live capture.

Optional Lab 3 engine: runs right after tracking each packet, so detections
use that packet's flow snapshot. Without an engine the Lab 2 behaviour and
outputs are unchanged.

Optional Lab 4 Alert Manager consumes only DetectionEvent objects returned by
the engine.  It does not change Lab 2 event/flow or Lab 3 detection output.
"""

from datetime import datetime

from ids.alerts.manager import AlertManager
from ids.alerts.output import AlertOutputWriter
from ids.config import ProcessingConfig
from ids.decoders.decoder import decode_event
from ids.engine.runtime import EngineRuntime
from ids.flows.tracker import FlowTracker
from ids.models import CaptureSource
from ids.output.jsonl import JsonlWriter
from ids.pipeline import parse_packet
from ids.preprocessors.preprocessor import preprocess_event
from ids.processing_models import ProcessingAction, ProcessedEvent


class ProcessingPipeline:
    def __init__(
        self,
        config: ProcessingConfig,
        events: JsonlWriter,
        flows: JsonlWriter,
        engine: EngineRuntime | None = None,
        alert_manager: AlertManager | None = None,
        alert_output: AlertOutputWriter | None = None,
    ):
        if alert_manager is not None and engine is None:
            raise ValueError("Alert Manager requires the Core Engine")
        if alert_output is not None and alert_manager is None:
            raise ValueError("Alert output requires an Alert Manager")
        self.config = config
        self.events = events
        self.flows = flows
        self.engine = engine
        self.alert_manager = alert_manager
        self.alert_output = alert_output
        self.tracker = FlowTracker(config.tracker)
        self.packet_count = self.flow_count = 0

    def write_pending(self) -> None:
        while self.tracker.pending_count:
            summary = self.tracker.pending_summary()
            self.flows.write(summary)
            # Failed output leaves this summary pending; never silently drop it.
            self.tracker.acknowledge_summary(summary["flow_id"])
            self.flow_count += 1

    def expire(self, now: datetime) -> None:
        self.write_pending()
        while self.tracker.expire(now):
            self.write_pending()

    def process(self, packet, source: CaptureSource) -> ProcessedEvent:
        parsed = parse_packet(packet, self.packet_count + 1, source)
        event = preprocess_event(decode_event(parsed, self.config.decoder), self.config.preprocessor)
        self.write_pending()
        saved = self.tracker.track(event)
        # A failed capacity plan committed nothing. Drain bounded expiry batches
        # and retry this uncounted observation; normal traffic respects sweep interval.
        if (event.processing_action == ProcessingAction.TRACK and saved.errors
                and saved.errors[-1].code == "tracker_summary_capacity"):
            self.expire(datetime.fromisoformat(event.normalized["timestamp"]))
            saved = self.tracker.track(event)
        if self.engine is not None:
            # Adapter contract: right after this packet's track(), before the next one,
            # so the flow snapshot belongs to this packet and never to a later state.
            detections = self.engine.handle(saved, self.tracker)
            if self.alert_manager is not None:
                for detection in detections:
                    result = self.alert_manager.handle(detection)
                    if self.alert_output is not None:
                        self.alert_output.write(result)
        self.events.write(saved)
        self.packet_count += 1
        self.write_pending()
        return saved

    def finish(self, reason="capture_eof", now: datetime | None = None) -> None:
        self.write_pending()
        while self.tracker.active_count:
            self.tracker.finish(reason, now)
            self.write_pending()
