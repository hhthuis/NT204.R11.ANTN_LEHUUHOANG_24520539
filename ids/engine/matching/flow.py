"""Flow stage: flow:to_server/to_client/established/not_established.

Uses the Flow Tracker snapshot for this packet (FlowContext from the adapter).
to_server/to_client come from client/server roles, never from forward/backward
or ports. Unknown roles or establishment give skip, never a guessed answer.
"""

from ids.engine.matching.stage import StageResult
from ids.engine.models import EngineInput, FlowCondition, Rule
from ids.flows.models import Endpoint


def _label(condition: FlowCondition) -> str:
    parts = [condition.direction] if condition.direction else []
    if condition.established is not None:
        parts.append("established" if condition.established else "not_established")
    return "flow:" + ",".join(parts)


def match_flow(rule: Rule, engine_input: EngineInput) -> StageResult:
    condition, context = rule.flow, engine_input.flow
    failed, unknown, notes = [], [], []
    if condition.direction is not None:
        if context is None or context.client is None:
            unknown.append("direction")
            notes.append("client/server role unknown" if context else "no flow context")
        else:
            network, transport = engine_input.event.normalized["network"], engine_input.event.normalized["transport"]
            source = Endpoint(network["src_ip"], transport["src_port"])
            actual = {context.client: "to_server", context.server: "to_client"}.get(source)
            if actual is None:
                unknown.append("direction")
                notes.append("packet source is neither the known client nor server")
            elif actual != condition.direction:
                failed.append("direction")
                notes.append(f"packet goes {actual}")
    if condition.established is not None:
        known = None if context is None else context.established
        if known is None:
            unknown.append("established")
            notes.append("establishment unknown" if context else "no flow context")
        elif known != condition.established:
            failed.append("established")
            notes.append("connection is established" if known else "connection is not established")
    reason = "; ".join(notes) or None
    if failed:
        return StageResult("fail", code="flow_mismatch", failed=tuple(failed), reason=reason)
    if unknown:
        return StageResult("skip", code="flow_unknown", failed=tuple(unknown), reason=reason)
    return StageResult("pass", check=_label(condition))
