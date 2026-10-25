import base64
import json
import subprocess
import sys
from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from ids.config import TrackerConfig
from ids.decoders.decoder import decode_event
from ids.engine.adapter import adapt_event
from ids.flows.models import FlowDirection, TcpState
from ids.flows.tracker import FlowTracker
from ids.models import ApplicationInfo, CaptureSource, NetworkInfo, PacketEvent, PayloadInfo, TransportInfo
from ids.preprocessors.preprocessor import preprocess_event
from ids.processing_models import ProcessingAction


BASE = datetime(2026, 10, 25, tzinfo=timezone.utc)


def event(number=1, *, reverse=False, flags=("ACK",), protocol="TCP", payload=b"", app="UNKNOWN", kind=None, seconds=0, port=51000):
    src, sport, dst, dport = ("10.0.0.1", 8080, "10.0.0.2", port) if reverse else ("10.0.0.2", port, "10.0.0.1", 8080)
    fields = {}
    if app == "HTTP":
        fields = {"headers": {}, "body_length": 0, "message_complete": True}
        fields.update({"method": "GET", "target": "/"} if kind == "request" else {"status_code": 200})
    elif app == "SMTP" and kind == "command":
        fields = {"command": "EHLO", "domain": "example.test"}
    packet = PacketEvent(number, (BASE + timedelta(seconds=seconds)).isoformat(), CaptureSource("pcap", "adapter.pcap"),
                         (54 if protocol == "TCP" else 42) + len(payload),
                         network=NetworkInfo("IPv4", src, dst),
                         transport=TransportInfo(protocol, sport, dport, {"flags": list(flags)} if protocol == "TCP" else {}),
                         application=ApplicationInfo(app, kind, fields),
                         payload=PayloadInfo(len(payload), base64.b64encode(payload).decode() if payload else None, "not the full payload", True))
    return preprocess_event(decode_event(packet))


def tracked(tracker, observation):
    saved = tracker.track(observation)
    assert saved.flow is not None
    result = adapt_event(saved, tracker)
    assert result.engine_input is not None, result.issues
    assert result.engine_input.flow is not None, result.issues
    return saved, result.engine_input


def test_binary_payload_normalized_metadata_flags_and_live_statistics_are_available_without_mutation():
    tracker = FlowTracker()
    prepared = event(payload=b"A\xff\x00B", flags=("ACK", "PSH"))
    original = deepcopy(prepared.to_dict())
    saved, item = tracked(tracker, prepared)
    assert prepared.to_dict() == original
    assert saved.normalized.get("payload_length") is None
    assert item.buffers == {"payload": b"A\xff\x00B"}
    assert item.event.decode_status == "partial"  # Binary text view is not the matching buffer.
    assert item.event.normalized["payload_length"] == 4
    assert set(item.event.normalized["transport"]["flags"]) == {"PSH", "ACK"}
    assert item.flow.record.packet_count == 1 and item.flow.record.byte_count == 58
    assert item.flow.record.ack_count == 1 and item.flow.record.state == TcpState.NEW
    assert item.flow.established is None and item.flow.client is item.flow.server is None
    exported = json.loads(json.dumps(item.to_dict(), allow_nan=False))
    assert base64.b64decode(exported["buffers"]["payload"]["base64"]) == b"A\xff\x00B"
    item.flow.record.packet_count = 999
    item.event.normalized["network"]["src_ip"] = "changed"
    assert tracker.snapshot_for(saved).record.packet_count == 1
    assert saved.normalized["network"]["src_ip"] == "10.0.0.2"


def test_handshake_roles_state_counters_and_establishment_survive_closing_then_end():
    tracker = FlowTracker()
    inputs = []
    for index, (reverse, flags) in enumerate([
        (False, ("SYN",)), (True, ("SYN", "ACK")), (False, ("ACK",)),
        (False, ("FIN", "ACK")), (True, ("ACK",)), (True, ("FIN", "ACK")), (False, ("ACK",)),
    ], 1):
        _, item = tracked(tracker, event(index, reverse=reverse, flags=flags, seconds=index / 10))
        inputs.append(item)
    assert [item.flow.established for item in inputs] == [False, False, True, True, True, True, False]
    assert [item.flow.record.state for item in inputs] == [TcpState.HANDSHAKE, TcpState.HANDSHAKE, TcpState.ESTABLISHED,
                                                        TcpState.CLOSING, TcpState.CLOSING, TcpState.CLOSING, TcpState.CLOSED]
    assert [item.flow.record.packet_count for item in inputs] == list(range(1, 8))
    assert inputs[-1].flow.record.byte_count == 378 and inputs[-1].flow.record.fin_count == 2
    assert inputs[0].flow.record.packet_count == 1  # Old snapshot did not become the final summary.
    assert inputs[0].flow.client.port == 51000 and inputs[0].flow.server.port == 8080


@pytest.mark.parametrize("app,kind,protocol,flags,reason", [
    ("UNKNOWN", None, "TCP", ("SYN", "ACK"), "tcp_syn_ack"),
    ("HTTP", "response", "TCP", ("ACK",), "http_response"),
    ("DNS", "response", "UDP", (), "dns_response"),
    ("SMTP", "response", "TCP", ("ACK",), "smtp_response"),
])
def test_response_first_or_syn_ack_first_can_make_endpoint_a_the_server(app, kind, protocol, flags, reason):
    _, item = tracked(FlowTracker(), event(reverse=True, app=app, kind=kind, protocol=protocol, flags=flags))
    assert item.flow.direction == FlowDirection.FORWARD
    assert item.flow.server == item.flow.record.endpoint_a
    assert item.flow.client == item.flow.record.endpoint_b
    assert item.flow.role_reason == reason
    assert item.flow.established == (False if reason == "tcp_syn_ack" else None)


@pytest.mark.parametrize("app,kind,protocol", [("HTTP", "request", "TCP"), ("DNS", "query", "UDP"), ("SMTP", "command", "TCP")])
def test_application_request_provides_roles_without_claiming_tcp_handshake(app, kind, protocol):
    _, item = tracked(FlowTracker(), event(app=app, kind=kind, protocol=protocol))
    assert item.flow.client == item.flow.record.endpoint_a and item.flow.server == item.flow.record.endpoint_b
    assert item.flow.established is None


def test_generic_udp_and_midstream_tcp_fin_do_not_guess_roles_from_ports_or_claim_not_established():
    for observation in (event(protocol="UDP"), event(flags=("FIN", "ACK"))):
        _, item = tracked(FlowTracker(), observation)
        assert item.flow.client is item.flow.server is item.flow.established is None


def test_conflicting_role_evidence_is_unknown_until_new_lifetime():
    tracker = FlowTracker()
    tracked(tracker, event(flags=("SYN",)))
    saved = tracker.track(event(2, reverse=True, app="HTTP", kind="request"))
    result = adapt_event(saved, tracker)
    assert result.engine_input.flow.client is result.engine_input.flow.server is None
    assert result.engine_input.flow.role_reason == "conflicting_role_evidence"
    assert [issue.code for issue in result.issues] == ["flow_roles_conflict"]
    _, later = tracked(tracker, event(3, app="HTTP", kind="request"))
    assert later.flow.client is later.flow.server is None
    tracked(tracker, event(4, flags=("RST",)))
    _, reopened = tracked(tracker, event(5, reverse=True, flags=("SYN",)))
    assert reopened.flow.client == reopened.flow.record.endpoint_a
    assert reopened.flow.role_reason == "tcp_syn"
    assert reopened.flow.record.packet_count == 1


def test_reset_ends_establishment_but_does_not_change_previously_exported_context():
    tracker = FlowTracker()
    for number, reverse, flags in [(1, False, ("SYN",)), (2, True, ("SYN", "ACK")), (3, False, ("ACK",))]:
        _, before = tracked(tracker, event(number, reverse=reverse, flags=flags))
    _, reset = tracked(tracker, event(4, flags=("RST",)))
    assert reset.flow.record.state == TcpState.RESET and reset.flow.established is False
    assert before.flow.established is True and before.flow.record.state == TcpState.ESTABLISHED


def test_older_same_state_event_does_not_receive_later_flow_statistics():
    tracker = FlowTracker()
    old, old_input = tracked(tracker, event(1))
    newest, new_input = tracked(tracker, event(2, seconds=1))
    result = adapt_event(old, tracker)
    assert result.engine_input is not None and result.engine_input.flow is None
    assert result.issues[0].code == "flow_context_unavailable"
    assert old_input.flow.record.packet_count == 1 and new_input.flow.record.packet_count == 2
    assert tracker.snapshot_for(newest).record.packet_count == 2


@pytest.mark.parametrize("removal", ["expire", "finish", "remove", "capacity"])
def test_role_and_observation_evidence_are_cleaned_when_flow_leaves_the_table(removal):
    tracker = FlowTracker(TrackerConfig(tcp_idle_timeout=2, max_active_flows=1))
    saved, _ = tracked(tracker, event(flags=("SYN",)))
    if removal == "expire":
        tracker.expire(BASE + timedelta(seconds=2))
    elif removal == "finish":
        tracker.finish()
    elif removal == "remove":
        tracker.remove_flow(next(iter(tracker.active_flows)))
    else:
        tracker.track(event(2, port=51001))
    assert tracker.snapshot_for(saved) is None
    assert len(tracker._roles) == len(tracker._last_observations) == tracker.active_count


def test_expired_same_key_gets_fresh_roles_and_statistics():
    tracker = FlowTracker(TrackerConfig(udp_idle_timeout=2))
    old, _ = tracked(tracker, event(protocol="UDP", app="DNS", kind="query"))
    new, item = tracked(tracker, event(2, protocol="UDP", seconds=2))
    assert old.flow.flow_id != new.flow.flow_id
    assert item.flow.client is None and item.flow.record.packet_count == 1
    assert tracker.snapshot_for(old) is None


def test_skipped_event_does_not_poison_roles_or_change_latest_snapshot():
    tracker = FlowTracker()
    first, _ = tracked(tracker, event(flags=("SYN",)))
    skipped = event(2, reverse=True, app="HTTP", kind="request")
    skipped.processing_action = ProcessingAction.SKIP_TRACKING
    saved = tracker.track(skipped)
    result = adapt_event(saved, tracker)
    assert result.engine_input is not None and result.engine_input.flow is None
    snapshot = tracker.snapshot_for(first)
    assert snapshot.record.packet_count == 1 and snapshot.roles.client.port == 51000


def test_role_transition_failure_is_atomic_for_record_and_private_evidence(monkeypatch):
    tracker = FlowTracker()
    saved, _ = tracked(tracker, event(flags=("SYN",)))
    before = deepcopy((tracker.export_flows(), tracker._roles, tracker._last_observations))

    def fail(*args, **kwargs):
        raise ValueError("simulated role transition failure")

    monkeypatch.setattr("ids.flows.tracker.update_roles", fail)
    failed = tracker.track(event(2, reverse=True, flags=("SYN", "ACK")))
    assert failed.flow is None
    assert (tracker.export_flows(), tracker._roles, tracker._last_observations) == before
    assert tracker.snapshot_for(saved) is not None


@pytest.mark.parametrize("mutation", [
    lambda e: e.normalized["network"].update(src_ip="999.0.0.1"),
    lambda e: e.normalized["network"].update(src_ip="10.0.0.3"),
    lambda e: e.normalized["transport"].update(src_port=True),
    lambda e: e.normalized["transport"].update(src_port=51001),
    lambda e: e.normalized["transport"].update(protocol="UDP"),
    lambda e: e.normalized["transport"].update(flags=["SYN"]),
    lambda e: e.normalized.update(timestamp="2026-10-25T00:00:01Z"),
    lambda e: e.normalized.update(timestamp="2026-10-25T07:00:00+07:00"),
    lambda e: e.normalized.update(captured_length=True),
    lambda e: e.normalized.update(captured_length=999),
    lambda e: e.normalized.update(network=None),
    lambda e: setattr(e, "preprocess_status", None),
    lambda e: setattr(e.packet, "parse_status", "malformed"),
])
def test_unsafe_or_inconsistent_normalized_metadata_is_rejected_without_crashing(mutation):
    observation = event()
    mutation(observation)
    before = deepcopy(observation.to_dict())
    result = adapt_event(observation)
    assert result.engine_input is None and result.issues[0].code == "metadata_invalid"
    assert observation.to_dict() == before


@pytest.mark.parametrize("value,length,code", [
    (None, 1, "payload_unavailable"), ("%", 1, "payload_base64_invalid"),
    (False, 1, "payload_base64_invalid"), ("", 1, "payload_length_mismatch"),
    ("QQ==", 0, "payload_length_mismatch"), ("QQ==", -1, "payload_metadata_invalid"),
])
def test_payload_errors_keep_safe_header_input_but_remove_payload_capability(value, length, code):
    observation = event(payload=b"x")
    observation.packet.payload.base64 = value
    observation.packet.payload.length = length
    result = adapt_event(observation)
    assert result.engine_input is not None
    assert result.engine_input.buffers == {} and result.engine_input.event.normalized["payload_length"] is None
    assert result.issues[0].code == code


def test_missing_payload_metadata_is_unavailable_while_empty_payload_is_a_real_buffer():
    missing = event()
    missing.packet.payload = None
    assert adapt_event(missing).engine_input.buffers == {}
    empty = adapt_event(event()).engine_input
    assert empty.buffers == {"payload": b""} and empty.event.normalized["payload_length"] == 0


def test_payload_limit_is_enforced_before_base64_allocation(monkeypatch):
    observation = event(payload=b"ABCDE")
    encoded_oversized = event(payload=b"x")
    encoded_oversized.packet.payload.base64 = "QUFBQUFBQUFB"

    def fail(*args, **kwargs):
        raise AssertionError("Base64 must not be decoded")

    monkeypatch.setattr("ids.engine.adapter.base64.b64decode", fail)
    result = adapt_event(observation, max_payload_bytes=4)
    assert result.engine_input is not None and result.issues[0].code == "payload_limit_exceeded"
    result = adapt_event(encoded_oversized, max_payload_bytes=4)
    assert result.engine_input is not None and result.issues[0].code == "payload_limit_exceeded"


def test_missing_flags_remain_unknown_instead_of_matching_flags_zero():
    observation = event()
    observation.packet.transport.fields.pop("flags")
    observation.normalized["transport"]["flags"] = []
    result = adapt_event(observation)
    assert result.engine_input.event.normalized["transport"]["flags"] is None
    assert result.issues[0].code == "tcp_flags_unavailable"
    assert observation.normalized["transport"]["flags"] == []
    assert adapt_event(event(flags=())).engine_input.event.normalized["transport"]["flags"] == []


def test_flow_context_is_optional_and_unavailable_context_is_not_fabricated():
    observation = event()
    assert adapt_event(observation).engine_input.flow is None
    saved = FlowTracker().track(observation)
    result = adapt_event(saved)
    assert result.engine_input.flow is None and result.issues[0].code == "flow_context_unavailable"
    assert adapt_event(None).issues[0].code == "event_invalid"
    with pytest.raises(ValueError):
        adapt_event(observation, max_payload_bytes=True)


def test_adapter_import_does_not_load_scapy_or_pyshark():
    code = "import sys; from ids.engine.adapter import adapt_event; assert not any(n.split('.')[0] in ('scapy', 'pyshark') for n in sys.modules)"
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
