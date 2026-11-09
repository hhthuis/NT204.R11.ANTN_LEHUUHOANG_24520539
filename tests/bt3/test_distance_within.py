import pytest

from ids.engine.loader import RuleText
from ids.engine.matching import content as content_stage
from ids.engine.matching.content import match_content
from ids.engine.parser import parse_rule
from tests.bt3.engine_support import make_input


def search(contents: str, payload: bytes):
    parsed = parse_rule(RuleText(f'alert tcp any any -> any any (msg:"m"; {contents} sid:1; rev:1;)', "t.rules", 1))
    assert parsed.rule is not None, parsed.reasons
    data = make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, payload=payload, flags=("PSH", "ACK"))
    result = match_content(parsed.rule, data)
    if result.outcome == "pass":
        return [(match.start, match.end) for match in result.contents]
    return result.outcome, result.code


# ---- Snort documentation examples ------------------------------------------------

@pytest.mark.parametrize("payload, expected", [
    (b"ABCxEFG", [(0, 3), (4, 7)]),       # EFG starts 1 byte after ABC: inside [4, 7)
    (b"ABCEFG", ("fail", "content_not_found")),    # too early: distance 1 skips byte 3
    (b"ABCxxEFG", ("fail", "content_not_found")),  # ends 1 byte past the window
])
def test_distance_1_within_3_counts_within_from_the_distance_point(payload, expected):
    # If within counted from the end of ABC, a 3-byte EFG could never fit after distance 1.
    assert search('content:"ABC"; content:"EFG",distance 1,within 3;', payload) == expected


@pytest.mark.parametrize("payload, expected", [
    (b"ABC1234567EFG", [(0, 3), (10, 13)]),   # EFG ends exactly 10 bytes after ABC
    (b"ABC12345678EFG", ("fail", "content_not_found")),
    (b"EFGABC", ("fail", "content_not_found")),  # relative content must come after
])
def test_within_10(payload, expected):
    assert search('content:"ABC"; content:"EFG",within 10;', payload) == expected


def test_distance_alone_sets_only_the_start():
    assert search('content:"ABC"; content:"EFG",distance 1;', b"ABC--------EFG") == [(0, 3), (11, 14)]
    assert search('content:"ABC"; content:"EFG",distance 1;', b"ABCEFG") == ("fail", "content_not_found")


def test_distance_0_starts_after_the_previous_match_and_never_reuses_it():
    assert search('content:"ABC"; content:"ABC",distance 0;', b"ABCABC") == [(0, 3), (3, 6)]
    assert search('content:"ABC"; content:"ABC",distance 0;', b"ABC") == ("fail", "content_not_found")


# ---- prev_end and the first content ----------------------------------------------------

def test_relative_after_absolute_content():
    assert search('content:"GET",depth 3; content:"admin",distance 1,within 6;', b"GET /admin") == [(0, 3), (5, 10)]
    assert search('content:"GET",depth 3; content:"admin",distance 1,within 6;', b"GET //admin") == (
        "fail", "content_not_found")


def test_relative_first_content_counts_from_position_0():
    assert search('content:"GET",within 3;', b"GET /") == [(0, 3)]
    assert search('content:"GET",within 3;', b" GET /") == ("fail", "content_not_found")
    assert search('content:"admin",distance 5;', b"GET /admin") == [(5, 10)]


# ---- negative distance (window clamped to the buffer: project choice) ---------------------

def test_negative_distance_can_overlap_the_previous_match():
    # "BCD" must start at most 2 bytes before the end of "ABCD": window [2, 6).
    assert search('content:"ABCD"; content:"CD",distance -2,within 4;', b"ABCDxx") == [(0, 4), (2, 4)]


def test_window_partly_before_byte_0_is_clamped():
    # distance -10 from prev_end 3 → start -7, within 10 → end 3; clamped to [0, 3).
    assert search('content:"ABC"; content:"AB",distance -10,within 10;', b"ABCxx") == [(0, 3), (0, 2)]


def test_window_entirely_before_byte_0_matches_nothing():
    # start 3-10 = -7, end -7+5 = -2: nothing left after clamping.
    assert search('content:"ABC"; content:"AB",distance -10,within 5;', b"ABCAB") == ("fail", "content_not_found")


# ---- backtracking over occurrences ----------------------------------------------------------

def test_later_occurrence_of_the_anchor_is_used_when_the_first_cannot_chain():
    # First "user" has no "pass" within 8 bytes; the second one does.
    payload = b"user=bob; ............... user=eve&pass=1"
    first, second = payload.index(b"user"), payload.rindex(b"user")
    assert search('content:"user"; content:"pass",within 12;', payload) == [
        (second, second + 4), (payload.index(b"pass"), payload.index(b"pass") + 4)]
    assert first != second


def test_later_occurrence_of_a_middle_content_is_used():
    # A at 0; first B at 2 leaves C unreachable (within 2); B at 6 reaches C at 7.
    payload = b"A_B___BCzzzzzC"
    assert search('content:"A"; content:"B",within 8; content:"C",within 2;', payload) == [(0, 1), (6, 7), (7, 8)]


def test_absolute_next_content_does_not_need_retries():
    assert search('content:"x"; content:"y",depth 1;', b"yx") == [(1, 2), (0, 1)]


def test_failed_chain_names_the_deepest_unreachable_content():
    result = match_content(
        parse_rule(RuleText('alert tcp any any -> any any (msg:"m"; content:"A"; content:"B",within 1; '
                            'content:"C",within 1; sid:1; rev:1;)', "t.rules", 1)).rule,
        make_input("TCP", "1.1.1.1", 1, "2.2.2.2", 2, payload=b"ABxC", flags=("ACK",)))
    assert (result.outcome, result.failed) == ("fail", ("content #3",))


# ---- cost control -------------------------------------------------------------------------------

def test_pathological_payload_stays_fast_thanks_to_memoization():
    payload = b"a" * 3000
    rule = 'content:"a"; content:"a",distance 0; content:"a",distance 0; content:"b",distance 0;'
    assert search(rule, payload) == ("fail", "content_not_found")  # pre-pass: no "b" at all
    rule = 'content:"a"; content:"a",distance 0; content:"a",distance 0; content:"aa",distance 0,within 2;'
    assert search(rule, b"a" * 3000) == [(0, 1), (1, 2), (2, 3), (3, 5)]


def test_search_limit_gives_skipped_not_a_guess(monkeypatch):
    monkeypatch.setattr(content_stage, "MAX_SEARCH_STEPS", 3)
    payload = b"A" + b"." * 20 + b"A" + b"." * 20 + b"AB"
    assert search('content:"A"; content:"B",within 1;', payload) == ("skip", "search_limit_exceeded")


def test_definite_miss_beats_search_limit(monkeypatch):
    monkeypatch.setattr(content_stage, "MAX_SEARCH_STEPS", 1)
    payload = b"A.A.A.AB"
    assert search('content:"A"; content:"B",within 1; content:"zzz";', payload) == ("fail", "content_not_found")


def test_nocase_with_relative_window():
    assert search('content:"get"; nocase; content:"ADMIN",nocase,distance 1,within 6;', b"GeT /AdMiN") == [
        (0, 3), (5, 10)]
