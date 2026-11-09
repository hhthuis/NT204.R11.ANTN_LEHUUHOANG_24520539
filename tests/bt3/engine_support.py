"""Build real EngineInputs for Lab 3 tests through the Lab 2 chain.

make_input(): one synthetic packet → decode → preprocess → adapt (no tracker).
pcap_inputs(): replay a PCAP through parser → decode → preprocess → tracker →
adapter, as the runtime pipeline will. Test helpers only.
"""

import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ids.capture.pcap import read_pcap
from ids.config import load_config
from ids.decoders.decoder import decode_event
from ids.engine.adapter import adapt_event
from ids.engine.models import EngineInput
from ids.flows.tracker import FlowTracker
from ids.models import ApplicationInfo, CaptureSource, NetworkInfo, PacketEvent, PayloadInfo, TransportInfo
from ids.pipeline import parse_packet
from ids.preprocessors.preprocessor import preprocess_event


ROOT = Path(__file__).resolve().parents[2]
BASE = datetime(2026, 11, 9, tzinfo=timezone.utc)


HTTP_FIELDS = {"request": {"method": "GET", "target": "/", "headers": {}, "body_length": 0, "message_complete": True},
               "response": {"status_code": 200, "headers": {}, "body_length": 0, "message_complete": True}}


def make_input(protocol: str, src: str, src_port: int, dst: str, dst_port: int, *,
               payload: bytes = b"", flags: tuple[str, ...] = ("ACK",), number: int = 1,
               http: str | None = None, tracker: FlowTracker | None = None) -> EngineInput:
    """http='request'/'response' marks the packet as parsed HTTP (role evidence).

    With a tracker the packet is tracked first, so the input carries the current
    flow context; packet numbers must then be unique within the tracker.
    """
    fields = {"flags": list(flags)} if protocol == "TCP" else {}
    application = ApplicationInfo("HTTP", http, HTTP_FIELDS[http]) if http else ApplicationInfo("UNKNOWN", None, {})
    packet = PacketEvent(
        number, (BASE + timedelta(seconds=number)).isoformat(), CaptureSource("pcap", "synthetic.pcap"),
        (54 if protocol == "TCP" else 42) + len(payload),
        network=NetworkInfo("IPv4", src, dst),
        transport=TransportInfo(protocol, src_port, dst_port, fields),
        application=application,
        payload=PayloadInfo(len(payload), base64.b64encode(payload).decode() if payload else None, None, False),
    )
    event = preprocess_event(decode_event(packet))
    if tracker is not None:
        event = tracker.track(event)
    result = adapt_event(event, tracker)
    assert result.engine_input is not None, result.issues
    return result.engine_input


def pcap_inputs(path: Path) -> list[EngineInput]:
    """Uses the PCAP's own config.toml when present, like the Lab 2 cases."""
    case_config = path.parent / "config.toml"
    config = load_config(case_config if case_config.exists() else ROOT / "config" / "default.toml")
    tracker = FlowTracker(config.tracker)
    inputs = []
    for index, packet in enumerate(read_pcap(path), 1):
        parsed = parse_packet(packet, index, CaptureSource("pcap", path.name))
        saved = tracker.track(preprocess_event(decode_event(parsed, config.decoder), config.preprocessor))
        result = adapt_event(saved, tracker)
        assert result.engine_input is not None, result.issues
        inputs.append(result.engine_input)
    tracker.finish()
    return inputs
