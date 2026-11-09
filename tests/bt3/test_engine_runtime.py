import json
from datetime import datetime, timezone

import pytest
from scapy.all import IP, TCP, Ether, Raw

from ids import cli
from ids.capture.pcap import read_pcap
from ids.config import ProcessingConfig
from ids.engine.adapter import adapt_event
from ids.engine.loader import RuleText
from ids.engine.parser import parse_rule
from ids.engine.repository import RuleRepository
from ids.models import CaptureSource
from ids.processing_pipeline import ProcessingPipeline
from tests.bt3.engine_support import ROOT


TC08 = ROOT / "TEST" / "BT3" / "TC08" / "input.pcap"


def repository(*texts: str) -> RuleRepository:
    return RuleRepository(parse_rule(RuleText(text, "t.rules", line)) for line, text in enumerate(texts, 1))


def rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


RULES = (
    'alert tcp any any -> any 80 (msg:"to server established"; flow:to_server,established; sid:1; rev:1;)',
    'alert tcp any any <> any 80 (msg:"not established"; flow:not_established; sid:2; rev:1;)',
    'alert tcp any any -> any 80 (msg:"admin"; content:"admin"; sid:3; rev:1;)',
)


def test_engine_does_not_change_lab2_outputs(tmp_path):
    plain = cli.run_processed_pcap(TC08, tmp_path / "a-events", tmp_path / "a-flows")
    with_engine = cli.run_processed_pcap(TC08, tmp_path / "b-events", tmp_path / "b-flows",
                                         repository=repository(*RULES), detections_path=tmp_path / "detections")

    assert (tmp_path / "a-events").read_bytes() == (tmp_path / "b-events").read_bytes()
    assert (tmp_path / "a-flows").read_bytes() == (tmp_path / "b-flows").read_bytes()
    assert (plain.packet_count, plain.flow_count) == (with_engine.packet_count, with_engine.flow_count) == (12, 3)
    assert plain.detection is None and with_engine.detection is not None


def test_each_packet_is_judged_with_its_own_snapshot_including_the_closing_one(tmp_path):
    result = cli.run_processed_pcap(TC08, tmp_path / "events", tmp_path / "flows",
                                    repository=repository(*RULES), detections_path=tmp_path / "detections")
    found = [(row["sid"], row["packet_id"]) for row in rows(tmp_path / "detections")]

    # Same packets as TC08: established 3,4,6; not established 1,2 and the final ACK 9 (CLOSED).
    assert sorted(packet for sid, packet in found if sid == 1) == [3, 4, 6]
    assert sorted(packet for sid, packet in found if sid == 2) == [1, 2, 9]
    assert [packet for sid, packet in found if sid == 3] == [4]
    summary = result.detection
    assert (summary.events_received, summary.events_rejected, summary.detections_written) == (12, 0, 7)
    assert summary.evaluation["events_evaluated"] == 12 and summary.evaluation["matches"] == 7


def test_engine_must_run_before_the_next_packet_is_tracked():
    """Why the pipeline calls the engine inside process(): a later call gets no context."""
    class Sink:
        def write(self, item):
            pass

    pipeline = ProcessingPipeline(ProcessingConfig(), Sink(), Sink())
    packets = read_pcap(TC08)
    syn = pipeline.process(next(packets), CaptureSource("pcap", "tc08"))
    assert adapt_event(syn, pipeline.tracker).engine_input.flow.established is False  # in time
    pipeline.process(next(packets), CaptureSource("pcap", "tc08"))  # SYN/ACK tracked afterwards
    late = adapt_event(syn, pipeline.tracker)
    assert late.engine_input.flow is None
    assert [issue.code for issue in late.issues] == ["flow_context_unavailable"]
    packets.close()


def test_detections_carry_the_lab2_flow_id_of_the_packet(tmp_path):
    cli.run_processed_pcap(TC08, tmp_path / "events", tmp_path / "flows",
                           repository=repository(*RULES), detections_path=tmp_path / "detections")
    flow_of = {row["packet"]["packet_id"]: row["flow"]["flow_id"] for row in rows(tmp_path / "events")}
    for detection in rows(tmp_path / "detections"):
        assert detection["flow_id"] == flow_of[detection["packet_id"]]


def test_unsafe_events_are_counted_not_evaluated(tmp_path):
    result = cli.run_processed_pcap(ROOT / "TEST" / "malformed-packet.pcap", tmp_path / "events", tmp_path / "flows",
                                    repository=repository('alert ip any any -> any any (msg:"any"; sid:9; rev:1;)'),
                                    detections_path=tmp_path / "detections")
    summary = result.detection
    assert (summary.events_received, summary.events_rejected) == (4, 2)
    assert summary.adapter_issues == {"metadata_invalid": 2}
    assert summary.evaluation["events_evaluated"] == 2
    assert len(rows(tmp_path / "events")) == 4  # Lab 2 still logs every event.


def test_empty_repository_writes_an_empty_detections_file(tmp_path):
    result = cli.run_processed_pcap(TC08, tmp_path / "events", tmp_path / "flows",
                                    repository=RuleRepository([]), detections_path=tmp_path / "detections")
    assert (tmp_path / "detections").read_text() == "" and result.detection.detections_written == 0


def test_detection_needs_both_repository_and_output_path(tmp_path):
    with pytest.raises(ValueError, match="both"):
        cli.run_processed_pcap(TC08, tmp_path / "events", tmp_path / "flows", repository=RuleRepository([]))
    with pytest.raises(ValueError, match="both"):
        cli.run_processed_pcap(TC08, tmp_path / "events", tmp_path / "flows", detections_path=tmp_path / "d")
    assert not (tmp_path / "events").exists()


def test_detections_path_cannot_alias_another_output(tmp_path):
    events = tmp_path / "events"
    events.write_text("keep")
    with pytest.raises(ValueError, match="distinct"):
        cli.run_processed_pcap(TC08, events, tmp_path / "flows", repository=RuleRepository([]), detections_path=events)
    assert events.read_text() == "keep"


def test_live_capture_runs_the_engine_too(tmp_path, monkeypatch):
    base = datetime(2026, 11, 9, tzinfo=timezone.utc)
    monkeypatch.setattr(cli, "validate_interface", lambda interface: None)
    monkeypatch.setattr(cli, "utc_now", lambda: base)
    packet = Ether() / IP(src="10.0.0.5", dst="192.168.1.20") / TCP(sport=52133, dport=80, flags="PA") / Raw(
        b"GET /admin HTTP/1.1\r\nHost: web.test\r\n\r\n")
    packet.time = base.timestamp()

    def capture(**kwargs):
        kwargs["packet_handler"](packet)
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "capture_live_periodic", capture)
    result = cli.run_processed_live("mock0", tmp_path / "events", tmp_path / "flows",
                                    repository=repository(*RULES), detections_path=tmp_path / "detections")
    assert result.stopped and result.detection.detections_written == 1
    (detection,) = rows(tmp_path / "detections")
    assert detection["sid"] == 3 and detection["application_protocol"] == "HTTP"
