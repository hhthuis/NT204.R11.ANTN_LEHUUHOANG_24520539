from collections import Counter

import pytest

from ids.engine.loader import RuleText
from ids.engine.matching.matcher import match_rule
from ids.engine.matching.packet import match_packet
from ids.engine.models import MatchStatus
from ids.engine.parser import parse_rule
from tests.bt3.engine_support import make_input


def rule(options: str, protocol: str = "tcp"):
    result = parse_rule(RuleText(f'alert {protocol} any any -> any any (msg:"m"; {options} sid:1; rev:1;)', "t.rules", 1))
    assert result.rule is not None, result.reasons
    return result.rule


def tcp(flags=("ACK",), payload=b""):
    return make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, flags=flags, payload=payload)


def outcome(options: str, engine_input, protocol: str = "tcp"):
    result = match_packet(rule(options, protocol), engine_input)
    return result.outcome if result.outcome != "pass" else result.check


# ---- flags (Snort 3 ips_flags.cc semantics) ------------------------------------------

@pytest.mark.parametrize("packet, expected", [
    (("SYN",), "flags:SYN"),
    (("SYN", "ACK"), "fail"),     # exact: ACK is not allowed
    (("ACK",), "fail"),
])
def test_exact_flags(packet, expected):
    assert outcome("flags:S;", tcp(packet)) == expected


@pytest.mark.parametrize("value, packet, expected", [
    ("SA", ("SYN", "ACK"), "pass"),
    ("SA", ("ACK", "SYN"), "pass"),           # order does not matter
    ("SA", ("SYN",), "fail"),
    ("SA", ("SYN", "ACK", "PSH"), "fail"),    # exact: extra flag
    ("+SA", ("SYN", "ACK", "PSH"), "pass"),   # all of them, others allowed
    ("+SA", ("SYN",), "fail"),
    ("*SA", ("SYN",), "pass"),                # any of them
    ("*SA", ("ACK", "PSH"), "pass"),
    ("*SA", ("FIN",), "fail"),
    ("!R", ("ACK",), "pass"),                 # none of them
    ("!R", ("RST", "ACK"), "fail"),
    ("!SF", ("SYN",), "fail"),                # one of the listed flags is enough to fail
    ("0", (), "pass"),                        # no flags at all
    ("0", ("ACK",), "fail"),
])
def test_flag_modes(value, packet, expected):
    result = outcome(f"flags:{value};", tcp(packet))
    assert (result if result == "fail" else "pass") == expected


def test_ignore_mask_is_cleared_before_comparing():
    assert outcome("flags:SF,CE;", tcp(("SYN", "FIN", "CWR", "ECE")))[:5] == "flags"
    assert outcome("flags:SF,CE;", tcp(("SYN", "FIN", "ECE")))[:5] == "flags"
    assert outcome("flags:SF,CE;", tcp(("SYN", "FIN", "PSH"))) == "fail"
    assert outcome("flags:0,A;", tcp(("ACK",)))[:5] == "flags"


def test_ns_flag_is_outside_snorts_flag_byte():
    assert outcome("flags:S;", tcp(("SYN", "NS")))[:5] == "flags"
    assert outcome("flags:0;", tcp(("NS",)))[:5] == "flags"


def test_flags_on_udp_packet_fails_and_unknown_flags_skip():
    udp = make_input("UDP", "10.0.0.5", 5353, "8.8.8.8", 53)
    assert outcome("flags:S;", udp, "ip") == "fail"   # Snort: no TCP header → no match
    unknown = tcp()
    unknown.event.normalized["transport"]["flags"] = None  # As the adapter marks missing raw flags.
    assert outcome("flags:S;", unknown) == "skip"
    assert outcome("flags:0;", unknown) == "skip"     # unknown is not "no flags"


# ---- dsize ------------------------------------------------------------------------------

@pytest.mark.parametrize("value, size, fits", [
    ("5", 5, True), ("5", 4, False), ("=5", 5, True),
    ("!5", 4, True), ("!5", 5, False),
    ("<5", 4, True), ("<5", 5, False),
    ("<=5", 5, True), ("<=5", 6, False),
    (">5", 6, True), (">5", 5, False),
    (">=5", 5, True), (">=5", 4, False),
    ("3<>6", 3, False), ("3<>6", 4, True), ("3<>6", 5, True), ("3<>6", 6, False),   # exclusive
    ("3<=>6", 2, False), ("3<=>6", 3, True), ("3<=>6", 6, True), ("3<=>6", 7, False),  # inclusive
    ("0", 0, True), ("0", 1, False),
])
def test_dsize_operators_and_boundaries(value, size, fits):
    result = outcome(f"dsize:{value};", tcp(("PSH", "ACK"), b"x" * size))
    assert (result == f"dsize:{size}") is fits and (result == "fail") is (not fits)


def test_dsize_uses_payload_length_not_packet_length():
    data = tcp(("PSH", "ACK"), b"abcde")
    assert data.event.normalized["captured_length"] == 59 and data.event.normalized["payload_length"] == 5
    assert outcome("dsize:5;", data) == "dsize:5"
    assert outcome("dsize:59;", data) == "fail"


def test_dsize_works_for_udp_and_unknown_size_skips():
    udp = make_input("UDP", "10.0.0.5", 5353, "8.8.8.8", 53, payload=b"query")
    assert outcome("dsize:5;", udp, "udp") == "dsize:5"
    no_buffer = tcp(("PSH", "ACK"), b"abc")
    no_buffer.event.normalized["payload_length"] = None  # As the adapter marks an unusable payload.
    assert outcome("dsize:3;", no_buffer) == "skip"


# ---- both conditions and the matcher ----------------------------------------------------------

def test_flags_and_dsize_together():
    assert outcome("flags:PA; dsize:>0;", tcp(("PSH", "ACK"), b"GET")) == "flags:PSH,ACK dsize:3"
    result = match_packet(rule("flags:PA; dsize:>10;"), tcp(("ACK",), b"GET"))
    assert (result.outcome, result.failed) == ("fail", ("flags", "dsize"))


def test_packet_stage_runs_before_content_and_a_miss_stops_it():
    calls = Counter()
    result = match_rule(rule('flags:S; content:"GET";'), tcp(("PSH", "ACK"), b"GET /"), calls)
    assert (result.status, result.stage) == (MatchStatus.NO_MATCH, "packet")
    assert calls["content"] == 0
    matched = match_rule(rule('flags:PA; dsize:5; content:"GET";'), tcp(("PSH", "ACK"), b"GET /"))
    assert matched.status is MatchStatus.MATCH
    assert matched.checks == ("header:forward", "flags:PSH,ACK dsize:5", "content:1")


def test_unknown_packet_data_does_not_hide_a_content_miss():
    data = tcp(("PSH", "ACK"), b"GET /")
    data.event.normalized["transport"]["flags"] = None
    assert match_rule(rule('flags:PA; content:"zzz";'), data).status is MatchStatus.NO_MATCH
    assert match_rule(rule('flags:PA; content:"GET";'), data).status is MatchStatus.SKIPPED
