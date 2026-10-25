"""Conservative client/server evidence, owned by each tracker flow lifetime."""

from dataclasses import dataclass, replace

from ids.flows.models import Endpoint, FlowProtocol, FlowRecord, TcpState


@dataclass(frozen=True, slots=True)
class RoleEvidence:
    client: Endpoint | None = None
    server: Endpoint | None = None
    reason: str | None = None
    conflicted: bool = False
    established_seen: bool = False


@dataclass(frozen=True, slots=True)
class FlowSnapshot:
    """Detached record/evidence; caller uses it immediately for the current event."""
    record: FlowRecord
    roles: RoleEvidence


def update_roles(
    evidence: RoleEvidence, *, protocol: FlowProtocol, src: Endpoint, dst: Endpoint,
    flags: tuple[str, ...], application: str, kind: str | None, state: TcpState | None,
) -> RoleEvidence:
    """Return evidence without mutation; never infer roles from ports.

    Conflicting observations clear roles until a new flow lifetime. Establishment
    evidence is independent of role evidence and survives the first FIN.
    """
    if state == TcpState.ESTABLISHED:
        evidence = replace(evidence, established_seen=True)
    candidates = []
    present = set(flags)
    if protocol == FlowProtocol.TCP and "SYN" in present and not present & {"FIN", "RST"}:
        candidates.append((dst, src, "tcp_syn_ack") if "ACK" in present else (src, dst, "tcp_syn"))
    if application == "HTTP" and kind in ("request", "response"):
        candidates.append((src, dst, "http_request") if kind == "request" else (dst, src, "http_response"))
    elif application == "DNS" and kind in ("query", "response"):
        candidates.append((src, dst, "dns_query") if kind == "query" else (dst, src, "dns_response"))
    elif application == "SMTP" and kind in ("command", "response"):
        candidates.append((src, dst, "smtp_command") if kind == "command" else (dst, src, "smtp_response"))
    if evidence.conflicted:
        return evidence
    for client, server, reason in candidates:
        if client == server or (evidence.client is not None and (client, server) != (evidence.client, evidence.server)):
            return replace(evidence, client=None, server=None, reason="conflicting_role_evidence", conflicted=True)
        if evidence.client is None:
            evidence = replace(evidence, client=client, server=server, reason=reason)
    return evidence


def tcp_established(snapshot: FlowSnapshot) -> bool | None:
    """Unknown midstream ACK/FIN is not evidence of 'not_established'."""
    record = snapshot.record
    if record.protocol != FlowProtocol.TCP:
        return None
    if record.state in (TcpState.CLOSED, TcpState.RESET):
        return False
    if snapshot.roles.established_seen:
        return True
    if record.state == TcpState.HANDSHAKE:
        return False
    return None
