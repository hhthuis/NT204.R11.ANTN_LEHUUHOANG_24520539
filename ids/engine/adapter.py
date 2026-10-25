"""Prepare a Lab 2 event and current flow snapshot for Core Engine evaluation.

No packet libraries, role cache, matching or pipeline side effects. Payload and
flow failures degrade those capabilities; unsafe event metadata rejects input.
"""

import base64
import binascii
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import IPv4Address

from ids.engine.models import EngineInput, FlowContext, JsonModel
from ids.flows.roles import tcp_established
from ids.flows.tracker import FlowTracker
from ids.models import PacketEvent, PayloadInfo
from ids.preprocessors.validation import TCP_FLAGS, validate_packet
from ids.processing_models import PreprocessStatus, ProcessedEvent


@dataclass(frozen=True, slots=True)
class AdapterIssue(JsonModel):
    code: str
    message: str


@dataclass(frozen=True, slots=True)
class AdapterResult(JsonModel):
    engine_input: EngineInput | None
    issues: tuple[AdapterIssue, ...] = ()


def _timestamp(value: str) -> datetime:
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("Timestamp must be ISO text")
    stamp = datetime.fromisoformat(value.strip())
    if stamp.utcoffset() is None:
        raise ValueError("Timestamp must include a timezone")
    return stamp.astimezone(timezone.utc)


def _metadata(event: ProcessedEvent) -> bool:
    """Validate normalized values against safe parser metadata; return flags availability."""
    packet, normalized = event.packet, event.normalized
    if event.preprocess_status not in (PreprocessStatus.VALID, PreprocessStatus.PARTIAL):
        raise ValueError("Preprocessor must validate the event before adaptation")
    if not validate_packet(packet).tracking_eligible:
        raise ValueError("Raw network/transport metadata is unsafe or unsupported")
    network, transport = normalized["network"], normalized["transport"]
    if network["protocol"] != "IPv4" or transport["protocol"] not in ("TCP", "UDP"):
        raise ValueError("Only normalized IPv4 TCP/UDP metadata is supported")
    for name in ("src_ip", "dst_ip"):
        ip = network[name]
        if not isinstance(ip, str) or len(ip) > 15 or str(IPv4Address(ip)) != ip:
            raise ValueError("Normalized IP must be canonical IPv4")
        if IPv4Address(getattr(packet.network, name).strip()) != IPv4Address(ip):
            raise ValueError("Normalized IP does not match the packet")
    if packet.transport.protocol.strip().upper() != transport["protocol"]:
        raise ValueError("Normalized transport does not match the packet")
    for name in ("src_port", "dst_port"):
        port = transport[name]
        if type(port) is not int or not 0 <= port <= 65535 or port != getattr(packet.transport, name):
            raise ValueError("Normalized port is invalid or differs from the packet")
    if type(normalized["captured_length"]) is not int or normalized["captured_length"] != packet.captured_length:
        raise ValueError("Normalized captured length differs from the packet")
    if _timestamp(normalized["timestamp"]) != _timestamp(packet.timestamp):
        raise ValueError("Normalized timestamp differs from the packet")
    if datetime.fromisoformat(normalized["timestamp"]).utcoffset() != timezone.utc.utcoffset(None):
        raise ValueError("Normalized timestamp must be UTC")
    application = normalized.get("application")
    if application is not None:
        if not isinstance(application, dict) or not isinstance(application.get("protocol"), str) or not application["protocol"]:
            raise ValueError("Invalid normalized application protocol")
        if application.get("kind") is not None and not isinstance(application["kind"], str):
            raise ValueError("Application kind must be text or None")
        raw_application = packet.application
        if raw_application is None or (raw_application.protocol.strip().upper(), raw_application.kind) != (application["protocol"], application.get("kind")):
            raise ValueError("Normalized application identity differs from the packet")
    flags = transport.get("flags")
    if transport["protocol"] == "UDP":
        if flags is not None:
            raise ValueError("UDP has no TCP flags")
        return False
    if not isinstance(flags, list) or any(not isinstance(flag, str) or flag not in TCP_FLAGS for flag in flags) or len(set(flags)) != len(flags):
        raise ValueError("Normalized TCP flags must be unique supported flag names")
    raw_flags = packet.transport.fields.get("flags")
    if raw_flags is None:
        if flags:
            raise ValueError("Normalized flags cannot invent missing raw flags")
        return False
    if set(flags) != {flag.strip().upper() for flag in raw_flags}:
        raise ValueError("Normalized flags differ from the packet")
    return True


def _payload(event: ProcessedEvent, limit: int) -> tuple[bytes | None, AdapterIssue | None]:
    payload = event.packet.payload
    if not isinstance(payload, PayloadInfo) or type(payload.length) is not int or not 0 <= payload.length <= event.packet.captured_length:
        return None, AdapterIssue("payload_metadata_invalid", "Payload metadata is missing or its length is invalid")
    if payload.length > limit:
        return None, AdapterIssue("payload_limit_exceeded", "Payload exceeds the adapter byte limit")
    raw = payload.base64
    if raw is None:
        if payload.length == 0:
            return b"", None
        return None, AdapterIssue("payload_unavailable", "Nonempty payload has no full Base64 data")
    if not isinstance(raw, str):
        return None, AdapterIssue("payload_base64_invalid", "Payload Base64 must be text")
    if len(raw) > 4 * ((limit + 2) // 3):
        return None, AdapterIssue("payload_limit_exceeded", "Stored Base64 exceeds the adapter byte limit")
    try:
        result = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        return None, AdapterIssue("payload_base64_invalid", "Full payload contains invalid Base64")
    if len(result) != payload.length:
        return None, AdapterIssue("payload_length_mismatch", "Decoded payload length differs from metadata")
    return result, None


def adapt_event(event: ProcessedEvent, tracker: FlowTracker | None = None, *, max_payload_bytes: int = 1_048_576) -> AdapterResult:
    """Adapt immediately after tracker.track(); caller retains issues for logs.

    engine_input=None rejects unsafe metadata. Otherwise unavailable capabilities
    remain None/absent, so later matchers can skip only rules requiring them.
    max_payload_bytes is a parameter, not a new engine configuration subsystem.
    """
    if type(max_payload_bytes) is not int or max_payload_bytes <= 0:
        raise ValueError("max_payload_bytes must be a positive integer")
    if not isinstance(event, ProcessedEvent) or not isinstance(event.packet, PacketEvent):
        return AdapterResult(None, (AdapterIssue("event_invalid", "Adapter requires a ProcessedEvent with PacketEvent"),))
    try:
        flags_available = _metadata(event)
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError) as error:
        return AdapterResult(None, (AdapterIssue("metadata_invalid", str(error)),))
    issues = []
    payload, issue = _payload(event, max_payload_bytes)
    if issue is not None:
        issues.append(issue)
    context = None
    if event.flow is not None:
        snapshot = tracker.snapshot_for(event) if tracker is not None else None
        if snapshot is None:
            issues.append(AdapterIssue("flow_context_unavailable", "No matching current observation snapshot; final/stale context must not be used"))
        else:
            roles = snapshot.roles
            context = FlowContext(snapshot.record, event.flow.direction, tcp_established(snapshot),
                                  roles.client, roles.server, roles.reason)
            if roles.conflicted:
                issues.append(AdapterIssue("flow_roles_conflict", "Contradictory client/server evidence; roles are unknown for this lifetime"))
    prepared = deepcopy(event)
    prepared.normalized["payload_length"] = len(payload) if payload is not None else None
    if prepared.normalized["transport"]["protocol"] == "TCP" and not flags_available:
        prepared.normalized["transport"]["flags"] = None
        issues.append(AdapterIssue("tcp_flags_unavailable", "Missing raw flags are unknown, not flags:0"))
    buffers = {"payload": payload} if payload is not None else {}
    return AdapterResult(EngineInput(prepared, context, buffers), tuple(issues))
