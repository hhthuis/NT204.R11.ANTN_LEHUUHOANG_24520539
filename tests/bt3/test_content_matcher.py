from collections import Counter

import pytest

from ids.engine.loader import RuleText
from ids.engine.matching.content import match_content
from ids.engine.matching.matcher import match_rule
from ids.engine.models import ContentMatch, EngineInput, MatchStatus
from ids.engine.parser import parse_rule
from tests.bt3.engine_support import make_input


def rule(options: str, header: str = "alert tcp any any -> any 80"):
    result = parse_rule(RuleText(f'{header} (msg:"m"; {options} sid:1; rev:1;)', "t.rules", 1))
    assert result.rule is not None, result.reasons
    return result.rule


def data(payload: bytes):
    return make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, payload=payload, flags=("PSH", "ACK"))


def spans(options: str, payload: bytes):
    result = match_content(rule(options), data(payload))
    return result.outcome, [(match.start, match.end) for match in result.contents], result.code


# ---- case sensitivity ------------------------------------------------------------

@pytest.mark.parametrize("payload, plain, nocase", [
    (b"GET /admin HTTP/1.1", "pass", "pass"),
    (b"GET /ADMIN HTTP/1.1", "fail", "pass"),
    (b"GET /AdMiN HTTP/1.1", "fail", "pass"),
    (b"GET /adm1n HTTP/1.1", "fail", "fail"),
])
def test_content_with_and_without_nocase(payload, plain, nocase):
    assert spans('content:"admin";', payload)[0] == plain
    assert spans('content:"admin"; nocase;', payload)[0] == nocase
    assert spans('content:"admin",nocase;', payload)[0] == nocase


def test_uppercase_pattern_with_nocase_matches_lowercase_payload():
    assert spans('content:"ADMIN"; nocase;', b"/admin") == ("pass", [(1, 6)], None)


def test_nocase_folds_ascii_letters_only():
    assert spans('content:"é"; nocase;', "É".encode())[0] == "fail"
    assert spans('content:"|C3 A9|x"; nocase;', b"\xc3\xa9X")[0] == "pass"
    assert spans('content:"a|FF|"; nocase;', b"A\xff")[0] == "pass"


# ---- positions and bytes -----------------------------------------------------------

def test_span_is_byte_offsets_of_first_occurrence():
    assert spans('content:"ab";', b"xxabyyab") == ("pass", [(2, 4)], None)
    assert spans('content:"é";', "aé".encode()) == ("pass", [(1, 3)], None)  # bytes, not characters


def test_binary_patterns_and_buffer_boundaries():
    assert spans('content:"|00 01|";', b"\x00\x01rest") == ("pass", [(0, 2)], None)
    assert spans('content:"|FF|";', b"abc\xff") == ("pass", [(3, 4)], None)
    assert spans('content:"abcd";', b"abc")[0] == "fail"
    assert spans('content:"abc";', b"abc") == ("pass", [(0, 3)], None)


def test_empty_payload_is_no_match_but_missing_buffer_is_unknown():
    assert spans('content:"a";', b"") == ("fail", [], "content_not_found")
    missing = data(b"abc")
    missing = EngineInput(missing.event, missing.flow, {})
    result = match_content(rule('content:"a";'), missing)
    assert (result.outcome, result.code, result.failed) == ("skip", "buffer_unavailable", ("payload",))


def test_preview_text_is_never_searched():
    engine_input = data(b"real payload")
    engine_input.event.packet.payload.preview = "fake preview admin"
    assert spans('content:"admin";', b"real payload")[0] == "fail"
    assert match_content(rule('content:"admin";'), engine_input).outcome == "fail"


# ---- several contents ----------------------------------------------------------------

def test_all_contents_must_be_found_each_from_the_buffer_start():
    assert spans('content:"GET"; content:"admin"; nocase;', b"GET /ADMIN") == ("pass", [(0, 3), (5, 10)], None)
    # Without relative modifiers order does not matter: both are searched from the start.
    assert spans('content:"admin"; content:"GET";', b"GET /admin") == ("pass", [(5, 10), (0, 3)], None)
    assert spans('content:"GET"; content:"POST";', b"GET /admin") == ("fail", [], "content_not_found")


def test_failing_content_is_named():
    result = match_content(rule('content:"GET"; content:"zzz";'), data(b"GET /"))
    assert result.failed == ("content #2",)


def test_relative_modifiers_are_evaluated_not_ignored():
    assert spans('content:"GET"; content:"admin",distance 1;', b"GET /admin") == ("pass", [(0, 3), (5, 10)], None)
    assert spans('content:"GET"; content:"admin",distance 3;', b"GET /admin")[0] == "fail"
    # A definite miss in another content still decides NO_MATCH.
    assert spans('content:"admin",distance 1; content:"zzz";', b"GET /admin")[0] == "fail"


# ---- through the matcher ------------------------------------------------------------------

def test_matcher_returns_content_evidence():
    result = match_rule(rule('content:"admin"; nocase;'), data(b"GET /Admin"))
    assert result.status is MatchStatus.MATCH
    assert result.contents == (ContentMatch(0, "payload", 5, 10, b"admin"),)
    assert result.checks == ("header:forward", "content:1")


def test_content_runs_only_after_header_passes():
    calls = Counter()
    missed = match_rule(rule('content:"admin";', "alert tcp any any -> any 443"), data(b"GET /admin"), calls)
    assert (missed.status, missed.stage) == (MatchStatus.NO_MATCH, "header") and calls["content"] == 0
    matched = match_rule(rule('content:"admin";'), data(b"GET /admin"), calls)
    assert matched.status is MatchStatus.MATCH and calls["content"] == 1
