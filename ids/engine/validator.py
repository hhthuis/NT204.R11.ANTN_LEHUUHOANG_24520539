"""Rule Validator: check rule-level meaning and build the Internal Rule Object.

Input is the parsed header plus options in declaration order, already decoded
by parser.py. Checks: required/duplicate options, which content each modifier
belongs to, positional ranges and conflicts, flow categories. A rule object is
built only when no reason was found; nothing is silently dropped.
"""

from dataclasses import dataclass
from typing import Any

from ids.engine.config import LimitsConfig
from ids.engine.models import ContentCondition, FlowCondition, Rule, RuleHeader, RuleReason, RuleStatus


REQUIRED = ("msg", "sid", "rev")  # Project policy (docs/BT3_SCOPE.md §5); Snort defaults rev to 1.
SINGLE = ("msg", "sid", "rev", "flow", "flags", "dsize", "classtype", "priority")
MODIFIERS = ("nocase", "offset", "depth", "distance", "within")
MAX_POSITION = 65535

# Snort flow categories: at most one argument from each.
FLOW_CATEGORIES = {
    "to_server": "direction", "from_client": "direction", "to_client": "direction", "from_server": "direction",
    "established": "state", "not_established": "state", "stateless": "state",
    "no_stream": "reassembly", "only_stream": "reassembly",
    "no_frag": "frag", "only_frag": "frag",
}
FLOW_UNSUPPORTED = {"stateless", "no_stream", "only_stream", "no_frag", "only_frag"}
# Same descriptions in the Snort docs; treating them as aliases is the project's reading.
FLOW_DIRECTIONS = {"to_server": "to_server", "from_client": "to_server",
                   "to_client": "to_client", "from_server": "to_client"}


@dataclass(frozen=True, slots=True)
class ParsedOption:
    """One decoded option; inline content modifiers become their own entries."""
    keyword: str
    value: Any = None


def invalid(code: str, message: str, keyword: str | None = None) -> RuleReason:
    return RuleReason(RuleStatus.INVALID, code, message, keyword)


def unsupported(code: str, message: str, keyword: str | None = None) -> RuleReason:
    return RuleReason(RuleStatus.UNSUPPORTED, code, message, keyword)


def rule_status(reasons) -> RuleStatus:
    if not reasons:
        return RuleStatus.VALID
    if any(reason.status is RuleStatus.INVALID for reason in reasons):
        return RuleStatus.INVALID
    return RuleStatus.UNSUPPORTED


def _content(index: int, pattern: bytes, modifiers: dict[str, Any], limits: LimitsConfig,
             reasons: list[RuleReason]) -> ContentCondition | None:
    name = f"content #{index + 1}"
    start = len(reasons)
    if len(pattern) > limits.max_content_bytes:
        # Not a syntax error and not outside Snort; beyond this engine's configured capacity.
        reasons.append(unsupported("content_limit_exceeded",
                                   f"{name}: {len(pattern)} bytes exceeds max_content_bytes={limits.max_content_bytes}", "content"))
    offset, depth = modifiers.get("offset"), modifiers.get("depth")
    distance, within = modifiers.get("distance"), modifiers.get("within")
    if (offset is not None or depth is not None) and (distance is not None or within is not None):
        reasons.append(invalid("modifier_conflict",
                               f"{name}: offset/depth cannot be combined with distance/within", "content"))
    if offset is not None:
        if offset < 0:
            reasons.append(unsupported("negative_offset", f"{name}: negative offset is not supported", "offset"))
        elif offset > MAX_POSITION:
            reasons.append(invalid("modifier_range", f"{name}: offset must be at most {MAX_POSITION}", "offset"))
    if distance is not None and not -MAX_POSITION <= distance <= MAX_POSITION:
        reasons.append(invalid("modifier_range", f"{name}: distance must be -{MAX_POSITION}..{MAX_POSITION}", "distance"))
    for keyword, value in (("depth", depth), ("within", within)):
        if value is None:
            continue
        if not 1 <= value <= MAX_POSITION:
            reasons.append(invalid("modifier_range", f"{name}: {keyword} must be 1..{MAX_POSITION}", keyword))
        elif value < len(pattern):
            reasons.append(invalid("modifier_too_small",
                                   f"{name}: {keyword} {value} is shorter than the {len(pattern)}-byte pattern", keyword))
    if len(reasons) > start:
        return None
    return ContentCondition(pattern, "nocase" in modifiers, offset, depth, distance, within)


def _flow(words: tuple[str, ...], reasons: list[RuleReason]) -> FlowCondition | None:
    start = len(reasons)
    seen: dict[str, str] = {}
    for word in words:
        category = FLOW_CATEGORIES.get(word)
        if category is None:
            reasons.append(invalid("flow_invalid", f"Unknown flow argument '{word}'", "flow"))
            continue
        if category in seen:
            reasons.append(invalid("flow_conflict", f"flow: '{seen[category]}' and '{word}' are in the same category", "flow"))
            continue
        seen[category] = word
        if word in FLOW_UNSUPPORTED:
            reasons.append(unsupported("flow_unsupported", f"flow: '{word}' is not supported", "flow"))
    if len(reasons) > start:
        return None
    state = seen.get("state")
    return FlowCondition(FLOW_DIRECTIONS.get(seen.get("direction")),
                         None if state is None else state == "established")


def build_rule(header: RuleHeader | None, options: list[ParsedOption], present: set[str],
               limits: LimitsConfig, source_file: str | None = None,
               source_line: int | None = None) -> tuple[Rule | None, list[RuleReason]]:
    """present: keywords seen in the text, so a bad value is not also reported missing."""
    reasons: list[RuleReason] = []
    values: dict[str, Any] = {}
    contents: list[tuple[bytes, dict[str, Any]]] = []
    for option in options:
        keyword = option.keyword
        if keyword == "content":
            contents.append((option.value, {}))
        elif keyword in MODIFIERS:
            if not contents:
                reasons.append(invalid("modifier_without_content", f"'{keyword}' must follow a content option", keyword))
            elif keyword in contents[-1][1]:
                reasons.append(invalid("duplicate_modifier", f"'{keyword}' is set twice on content #{len(contents)}", keyword))
            else:
                contents[-1][1][keyword] = option.value
        elif keyword in values:
            reasons.append(invalid("duplicate_option", f"'{keyword}' may appear only once", keyword))
        else:
            values[keyword] = option.value
    for keyword in REQUIRED:
        if keyword not in present:
            reasons.append(invalid("missing_option", f"Required option '{keyword}' is missing", keyword))

    conditions = [_content(index, pattern, modifiers, limits, reasons)
                  for index, (pattern, modifiers) in enumerate(contents)]
    flow = _flow(values["flow"], reasons) if "flow" in values else None
    if "flags" in values and header is not None and header.protocol == "udp":
        reasons.append(invalid("flags_protocol", "flags tests TCP flags but the rule protocol is udp", "flags"))
    if reasons or header is None or any(keyword not in values for keyword in REQUIRED):
        return None, reasons
    return Rule(header, values["sid"], values["rev"], values["msg"], tuple(conditions), flow,
                values.get("flags"), values.get("dsize"), values.get("classtype"), values.get("priority"),
                source_file, source_line), reasons
