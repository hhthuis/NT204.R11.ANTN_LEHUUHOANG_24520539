"""Packet stage: TCP flags and dsize.

flags follows Snort 3 (ips_flags.cc): ignored flags are cleared from the packet
first; then no modifier = exactly these flags, + = all of them (others allowed),
* = any of them, ! = none of them. Only the 8 classic flag bits count, so the
Lab 2 'NS' flag is ignored. dsize uses the payload length verified by the
adapter, not the captured packet length.
"""

from ids.engine.matching.stage import StageResult
from ids.engine.models import EngineInput, FlagsCondition, Rule, SizeCondition


SNORT_FLAGS = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}


def _flags_fit(condition: FlagsCondition, flags: list[str]) -> bool:
    present = (set(flags) & SNORT_FLAGS) - set(condition.ignore)
    wanted = set(condition.flags)
    if condition.mode == "all":
        return wanted <= present
    if condition.mode == "any":
        return bool(wanted & present)
    if condition.mode == "none":
        return not wanted & present
    return present == wanted  # exact; flags:0 means no flag set


def _size_fits(condition: SizeCondition, size: int) -> bool:
    value, upper = condition.value, condition.upper
    return {
        "=": size == value, "!": size != value,
        "<": size < value, "<=": size <= value, ">": size > value, ">=": size >= value,
        "<>": upper is not None and value < size < upper,     # exclusive
        "<=>": upper is not None and value <= size <= upper,  # inclusive
    }[condition.operator]


def _flags_label(condition: FlagsCondition) -> str:
    prefix = {"exact": "", "all": "+", "any": "*", "none": "!"}[condition.mode]
    return f"flags:{prefix}{','.join(condition.flags) or '0'}"


def match_packet(rule: Rule, engine_input: EngineInput) -> StageResult:
    normalized = engine_input.event.normalized
    transport = normalized["transport"]
    failed, unknown, notes, checks = [], [], [], []
    if rule.flags is not None:
        flags = transport.get("flags")
        if transport["protocol"] != "TCP":
            failed.append("flags")
            notes.append(f"flags needs TCP, packet is {transport['protocol']}")
        elif flags is None:
            unknown.append("flags")
            notes.append("TCP flags unknown")
        elif _flags_fit(rule.flags, flags):
            checks.append(_flags_label(rule.flags))
        else:
            failed.append("flags")
            notes.append(f"packet flags {','.join(flags) or 'none'}")
    if rule.dsize is not None:
        size = normalized.get("payload_length")
        if size is None:
            unknown.append("dsize")
            notes.append("payload size unknown")
        elif _size_fits(rule.dsize, size):
            checks.append(f"dsize:{size}")
        else:
            failed.append("dsize")
            notes.append(f"payload size {size}")
    reason = "; ".join(notes) or None
    if failed:
        return StageResult("fail", code="packet_mismatch", failed=tuple(failed), reason=reason)
    if unknown:
        return StageResult("skip", code="packet_unknown", failed=tuple(unknown), reason=reason)
    return StageResult("pass", check=" ".join(checks))
