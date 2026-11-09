"""Detection Event Generator: turn each MATCH into one DetectionEvent.

One event matching two rules yields two DetectionEvents. Endpoints are the
packet's real source/destination, even when a '<>' rule matched in reverse.
Nothing is printed here; writing alerts/logs belongs to the caller.
"""

from datetime import datetime

from ids.engine.evaluator import EvaluationResult, RuleMatch
from ids.engine.models import ContentMatch, DetectionEvent, EngineInput, MatchStatus
from ids.flows.models import Endpoint, FlowProtocol


SAFE = {byte for byte in range(0x20, 0x7F)} - {ord('"'), ord(";"), ord("\\"), ord("|")}


def snort_text(pattern: bytes) -> str:
    """Printable ASCII as text, everything else as |hex|, like Snort content syntax."""
    parts, binary = [], []
    for byte in pattern:
        if byte in SAFE:
            if binary:
                parts.append("|" + " ".join(f"{item:02X}" for item in binary) + "|")
                binary = []
            parts.append(chr(byte))
        else:
            binary.append(byte)
    if binary:
        parts.append("|" + " ".join(f"{item:02X}" for item in binary) + "|")
    return "".join(parts)


def _summary(contents: tuple[ContentMatch, ...], checks: tuple[str, ...]) -> tuple[str, ...]:
    found = [f'content:"{snort_text(item.pattern)}" {item.buffer}[{item.start}:{item.end}]' for item in contents]
    # "content:<n>" only counts contents already listed above.
    return tuple(found + [check for check in checks if not check.startswith("content:")])


def _application(normalized: dict) -> str:
    application = normalized.get("application") or {}
    protocol = application.get("protocol")
    return "unknown" if not protocol or protocol.upper() == "UNKNOWN" else protocol


def detection_for(engine_input: EngineInput, rule_match: RuleMatch) -> DetectionEvent:
    rule, result = rule_match.rule, rule_match.result
    if result.status is not MatchStatus.MATCH or (result.sid, result.rev) != (rule.sid, rule.rev):
        raise ValueError("A DetectionEvent needs the MATCH result of the same rule")
    event = engine_input.event
    network, transport = event.normalized["network"], event.normalized["transport"]
    return DetectionEvent(
        timestamp=datetime.fromisoformat(event.normalized["timestamp"]),  # UTC, validated by the adapter.
        sid=rule.sid, rev=rule.rev, msg=rule.msg,
        src=Endpoint(network["src_ip"], transport["src_port"]),
        dst=Endpoint(network["dst_ip"], transport["dst_port"]),
        protocol=FlowProtocol(transport["protocol"]),
        application_protocol=_application(event.normalized),
        flow_id=event.flow.flow_id if event.flow is not None else None,
        match=result,
        priority=rule.priority,  # Not derived from classtype (docs/BT3_SCOPE.md §11).
        classtype=rule.classtype,
        packet_id=event.packet.packet_id,
        match_summary=_summary(result.contents, result.checks),
    )


def detections_for(engine_input: EngineInput, evaluation: EvaluationResult) -> tuple[DetectionEvent, ...]:
    """One DetectionEvent per matching rule, in rule load order."""
    return tuple(detection_for(engine_input, rule_match) for rule_match in evaluation.matches)
