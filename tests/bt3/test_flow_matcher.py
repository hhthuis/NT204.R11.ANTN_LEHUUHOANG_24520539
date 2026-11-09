import pytest

from ids.config import TrackerConfig
from ids.engine.loader import RuleText
from ids.engine.matching.flow import match_flow
from ids.engine.matching.matcher import match_rule
from ids.engine.models import MatchStatus
from ids.engine.parser import parse_rule
from ids.flows.tracker import FlowTracker
from tests.bt3.engine_support import make_input


CLIENT, SERVER = ("10.0.0.2", 51000), ("10.0.0.1", 8080)


def flow_rule(value: str, header: str = "alert tcp any any <> any any", extra: str = ""):
    result = parse_rule(RuleText(f'{header} (msg:"m"; flow:{value}; {extra}sid:1; rev:1;)', "t.rules", 1))
    assert result.rule is not None, result.reasons
    return result.rule


def session(*steps):
    """steps: (from_client?, flags, http kind); returns EngineInputs with current snapshots."""
    tracker = FlowTracker(TrackerConfig())
    inputs = []
    for number, (from_client, flags, http) in enumerate(steps, 1):
        src, dst = (CLIENT, SERVER) if from_client else (SERVER, CLIENT)
        inputs.append(make_input("TCP", *src, *dst, flags=flags, number=number, http=http, tracker=tracker))
    return inputs


HANDSHAKE_AND_DATA = session(
    (True, ("SYN",), None),                 # 0 handshake, client known from SYN
    (False, ("SYN", "ACK"), None),          # 1 handshake
    (True, ("ACK",), None),                 # 2 established
    (True, ("PSH", "ACK"), "request"),      # 3 client → server data
    (False, ("PSH", "ACK"), "response"),    # 4 server → client data
    (True, ("FIN", "ACK"), None),           # 5 closing: still established
    (False, ("RST", "ACK"), None),          # 6 reset: no longer established
)


def outcome(value: str, engine_input):
    result = match_flow(flow_rule(value), engine_input)
    return result.outcome, result.check or result.code, result.failed


@pytest.mark.parametrize("index, value, expected", [
    (3, "to_server,established", ("pass", "flow:to_server,established", ())),
    (4, "to_server,established", ("fail", "flow_mismatch", ("direction",))),
    (4, "to_client,established", ("pass", "flow:to_client,established", ())),
    (3, "from_client", ("pass", "flow:to_server", ())),
    (4, "from_server", ("pass", "flow:to_client", ())),
    (0, "to_server,established", ("fail", "flow_mismatch", ("established",))),
    (0, "to_server,not_established", ("pass", "flow:to_server,not_established", ())),
    (1, "to_client,not_established", ("pass", "flow:to_client,not_established", ())),
    (2, "established", ("pass", "flow:established", ())),
    (5, "to_server,established", ("pass", "flow:to_server,established", ())),
    (6, "established", ("fail", "flow_mismatch", ("established",))),
    (6, "to_client,not_established", ("pass", "flow:to_client,not_established", ())),
    (4, "to_server,not_established", ("fail", "flow_mismatch", ("direction", "established"))),
])
def test_flow_with_full_tcp_session(index, value, expected):
    assert outcome(value, HANDSHAKE_AND_DATA[index]) == expected


def test_snapshot_is_per_packet_not_end_of_session():
    # Packet 0 is still judged by its own HANDSHAKE snapshot after the session reset.
    assert HANDSHAKE_AND_DATA[0].flow.established is False
    assert HANDSHAKE_AND_DATA[3].flow.established is True
    assert HANDSHAKE_AND_DATA[6].flow.established is False


MIDSTREAM = session(
    (True, ("PSH", "ACK"), "request"),   # role from HTTP request, establishment unknown
    (False, ("PSH", "ACK"), None),       # no new evidence
)


def test_midstream_capture_knows_direction_but_not_establishment():
    assert outcome("to_server", MIDSTREAM[0]) == ("pass", "flow:to_server", ())
    assert outcome("to_client", MIDSTREAM[1]) == ("pass", "flow:to_client", ())
    assert outcome("to_server,established", MIDSTREAM[0]) == ("skip", "flow_unknown", ("established",))
    assert outcome("not_established", MIDSTREAM[0]) == ("skip", "flow_unknown", ("established",))
    # Known wrong direction beats unknown establishment.
    assert outcome("to_client,established", MIDSTREAM[0]) == ("fail", "flow_mismatch", ("direction",))


def test_unknown_role_is_not_guessed_from_ports_or_forward_direction():
    unknown = session((True, ("PSH", "ACK"), None))[0]
    assert unknown.flow is not None and unknown.flow.client is None
    assert outcome("to_server", unknown) == ("skip", "flow_unknown", ("direction",))
    assert outcome("to_client", unknown) == ("skip", "flow_unknown", ("direction",))


def test_no_flow_context_skips():
    no_context = make_input("TCP", *CLIENT, *SERVER)
    assert no_context.flow is None
    assert outcome("to_server,established", no_context) == ("skip", "flow_unknown", ("direction", "established"))


def test_udp_has_roles_but_no_establishment():
    tracker = FlowTracker(TrackerConfig())
    query = make_input("UDP", "10.0.0.5", 5353, "8.8.8.8", 53, number=1, tracker=tracker)
    assert query.flow is not None and query.flow.established is None
    assert outcome("established", query) == ("skip", "flow_unknown", ("established",))


def test_matcher_runs_flow_after_header_and_combines_results():
    data = HANDSHAKE_AND_DATA[3]
    matched = match_rule(flow_rule("to_server,established"), data)
    assert (matched.status, matched.checks) == (MatchStatus.MATCH, ("header:forward", "flow:to_server,established"))

    wrong_way = match_rule(flow_rule("to_client"), data)
    assert (wrong_way.status, wrong_way.stage, wrong_way.code) == (MatchStatus.NO_MATCH, "flow", "flow_mismatch")

    unknown = match_rule(flow_rule("established"), MIDSTREAM[0])
    assert (unknown.status, unknown.stage, unknown.code) == (MatchStatus.SKIPPED, "flow", "flow_unknown")

    header_fail = match_rule(flow_rule("established", "alert tcp any any -> any 443"), data)
    assert (header_fail.status, header_fail.stage) == (MatchStatus.NO_MATCH, "header")


def test_flow_then_packet_stage_both_record_checks():
    result = match_rule(flow_rule("to_server,established", extra="dsize:0; "), HANDSHAKE_AND_DATA[3])
    assert result.status is MatchStatus.MATCH
    assert result.checks == ("header:forward", "flow:to_server,established", "dsize:0")


def test_unknown_flow_does_not_hide_a_packet_mismatch():
    result = match_rule(flow_rule("established", extra="dsize:>0; "), MIDSTREAM[1])
    assert (result.status, result.stage, result.code) == (MatchStatus.NO_MATCH, "packet", "packet_mismatch")
