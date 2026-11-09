from collections import Counter
from dataclasses import fields

import pytest

from ids.engine.loader import RuleText
from ids.engine.matching import matcher
from ids.engine.matching.header import match_header
from ids.engine.matching.matcher import match_rule
from ids.engine.matching.stage import StageResult
from ids.engine.models import MatchStatus, Rule
from ids.engine.parser import parse_rule
from tests.bt3.engine_support import make_input


def rule(header: str, extra: str = "", sid: int = 1):
    result = parse_rule(RuleText(f'{header} (msg:"m"; {extra}sid:{sid}; rev:1;)', "t.rules", 1))
    assert result.rule is not None, result.reasons
    return result.rule


def tcp(src: str, sport: int, dst: str, dport: int, protocol: str = "TCP"):
    return make_input(protocol, src, sport, dst, dport)


def outcome(header: str, event):
    result = match_header(rule(header), event)
    return result.outcome, result.check, result.failed


CLIENT = tcp("10.0.0.5", 52133, "192.168.1.20", 80)
SERVER = tcp("192.168.1.20", 80, "10.0.0.5", 52133)


# ---- direction ---------------------------------------------------------------

def test_one_way_rule_matches_only_its_direction():
    header = "alert tcp 10.0.0.5 any -> 192.168.1.20 80"
    assert outcome(header, CLIENT) == ("pass", "header:forward", ())
    assert outcome(header, SERVER) == ("fail", None, ("src_ip",))


def test_bidirectional_rule_matches_both_directions_and_records_orientation():
    header = "alert tcp 10.0.0.5 any <> 192.168.1.20 80"
    assert outcome(header, CLIENT) == ("pass", "header:forward", ())
    assert outcome(header, SERVER) == ("pass", "header:reverse", ())


@pytest.mark.parametrize("event, failed", [
    # IPs swapped but ports not: reverse needs port 80 on 192.168.1.20.
    (tcp("192.168.1.20", 52133, "10.0.0.5", 80), ("forward:src_ip", "reverse:dst_port")),
    # Ports swapped but IPs not.
    (tcp("10.0.0.5", 80, "192.168.1.20", 52133), ("forward:dst_port", "reverse:src_ip")),
])
def test_bidirectional_swaps_ip_and_port_together(event, failed):
    assert outcome("alert tcp 10.0.0.5 any <> 192.168.1.20 80", event) == ("fail", None, failed)


def test_when_both_orientations_fit_forward_is_recorded():
    assert outcome("alert tcp any any <> any any", SERVER)[1] == "header:forward"
    assert outcome("alert tcp any 80 <> any 80", tcp("10.0.0.1", 80, "10.0.0.2", 80))[1] == "header:forward"


# ---- protocol ------------------------------------------------------------------

def test_protocol():
    udp = tcp("10.0.0.5", 5353, "8.8.8.8", 53, "UDP")
    assert outcome("alert tcp any any -> any any", udp) == ("fail", None, ("protocol",))
    assert outcome("alert udp any any -> any any", CLIENT) == ("fail", None, ("protocol",))
    for protocol in ("ip", "any"):
        assert outcome(f"alert {protocol} any any -> any any", udp)[0] == "pass"
        assert outcome(f"alert {protocol} any any -> any any", CLIENT)[0] == "pass"


# ---- IP / CIDR -------------------------------------------------------------------

@pytest.mark.parametrize("address, fits", [
    ("10.0.0.0", True), ("10.0.0.1", True), ("10.0.0.200", True), ("10.0.0.255", True),
    ("9.255.255.255", False), ("10.0.1.0", False),
])
def test_cidr_boundaries(address, fits):
    assert (outcome("alert tcp 10.0.0.0/24 any -> any any", tcp(address, 1000, "1.1.1.1", 80))[0] == "pass") is fits


def test_host_bits_cleared_by_parser_still_cover_the_network():
    assert outcome("alert tcp 10.0.0.5/24 any -> any any", tcp("10.0.0.200", 1000, "1.1.1.1", 80))[0] == "pass"


@pytest.mark.parametrize("rule_ip, address, fits", [
    ("0.0.0.0/0", "203.0.113.9", True),
    ("10.0.0.5/32", "10.0.0.5", True), ("10.0.0.5/32", "10.0.0.6", False),
    ("10.0.0.5", "10.0.0.5", True), ("10.0.0.5", "10.0.0.4", False),
])
def test_zero_prefix_full_prefix_and_single_ip(rule_ip, address, fits):
    assert (outcome(f"alert tcp any any -> {rule_ip} any", tcp("1.1.1.1", 1000, address, 80))[0] == "pass") is fits


# ---- ports -------------------------------------------------------------------------

@pytest.mark.parametrize("port, fits", [(1023, False), (1024, True), (2048, True), (2049, False)])
def test_port_range_boundaries(port, fits):
    assert (outcome("alert tcp any any -> any 1024:2048", tcp("1.1.1.1", 1, "2.2.2.2", port))[0] == "pass") is fits


@pytest.mark.parametrize("header, failed", [
    ("alert tcp any 80 -> any any", ("src_port",)),
    ("alert tcp any any -> 10.9.9.9 any", ("dst_ip",)),
    ("alert tcp any any -> any 443", ("dst_port",)),
])
def test_failing_field_is_named(header, failed):
    assert outcome(header, CLIENT) == ("fail", None, failed)


# ---- matcher orchestration -------------------------------------------------------------

def test_header_only_rule_matches_with_checks():
    result = match_rule(rule("alert tcp 10.0.0.5 any <> 192.168.1.20 80"), SERVER)
    assert (result.status, result.checks, result.stage) == (MatchStatus.MATCH, ("header:reverse",), None)


def test_header_failure_stops_immediately_even_with_other_conditions():
    calls = Counter()
    result = match_rule(rule("alert tcp any any -> any 443", 'content:"GET"; flow:established; '), CLIENT, calls)

    assert (result.status, result.stage, result.code, result.failed) == (
        MatchStatus.NO_MATCH, "header", "header_mismatch", ("dst_port",))
    assert result.checks == () and result.contents == ()
    assert calls == Counter({"header": 1})


def test_every_rule_condition_has_a_matching_stage():
    """Guards against a new Rule condition being silently ignored by the matcher."""
    metadata = {"header", "sid", "rev", "msg", "classtype", "priority", "source_file", "source_line"}
    examples = {"contents": 'content:"x"; ', "flow": "flow:established; ", "flags": "flags:S; ", "dsize": "dsize:0; "}
    conditions = {item.name for item in fields(Rule)} - metadata
    assert conditions == set(examples)
    for condition, option in examples.items():
        with_condition = rule("alert tcp any any -> any 80", option)
        applying = [name for name, applies, _ in matcher.STAGES if name != "header" and applies(with_condition)]
        assert applying, condition
        assert not any(applies(rule("alert tcp any any -> any 80")) for name, applies, _ in matcher.STAGES
                       if name != "header")


def test_definite_failure_beats_unknown_and_skip_beats_match(monkeypatch):
    def stage(outcome, code):
        return lambda rule, engine_input: StageResult(outcome, check=f"{code}:ok" if outcome == "pass" else None,
                                                     code=None if outcome == "pass" else code)

    def run(*outcomes):
        stages = (matcher.STAGES[0],) + tuple(
            (f"s{index}", lambda rule: True, stage(item, f"s{index}")) for index, item in enumerate(outcomes))
        monkeypatch.setattr(matcher, "STAGES", stages)
        calls = Counter()
        result = match_rule(rule("alert tcp any any -> any any"), CLIENT, calls)
        return result.status, result.stage, sum(calls.values())

    assert run("skip", "fail") == (MatchStatus.NO_MATCH, "s1", 3)
    assert run("skip", "pass", "skip") == (MatchStatus.SKIPPED, "s0", 4)
    assert run("pass", "pass") == (MatchStatus.MATCH, None, 3)
    assert run("fail", "skip") == (MatchStatus.NO_MATCH, "s0", 2)  # A definite failure stops.


def test_stage_counter_only_counts_stages_that_apply(monkeypatch):
    never = ("never", lambda rule: False, lambda rule, engine_input: StageResult("fail"))
    monkeypatch.setattr(matcher, "STAGES", matcher.STAGES + (never,))
    calls = Counter()
    assert match_rule(rule("alert tcp any any -> any 80"), CLIENT, calls).status is MatchStatus.MATCH
    assert calls == Counter({"header": 1})


def test_match_result_exports_new_fields():
    data = match_rule(rule("alert tcp any any -> any 443"), CLIENT).to_dict()
    assert (data["status"], data["stage"], data["code"], data["failed"]) == ("NO_MATCH", "header", "header_mismatch",
                                                                            ["dst_port"])
