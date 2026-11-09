import pytest

from ids.engine.loader import RuleText
from ids.engine.matching.content import match_content
from ids.engine.parser import parse_rule
from tests.bt3.engine_support import make_input


def search(content: str, payload: bytes):
    parsed = parse_rule(RuleText(f'alert tcp any any -> any any (msg:"m"; {content} sid:1; rev:1;)', "t.rules", 1))
    assert parsed.rule is not None, parsed.reasons
    data = make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, payload=payload, flags=("PSH", "ACK"))
    result = match_content(parsed.rule, data)
    return [(match.start, match.end) for match in result.contents] if result.outcome == "pass" else result.outcome


# Payload index:   0123456789...
PAYLOAD = b"GET /admin HTTP/1.1"


@pytest.mark.parametrize("content, expected", [
    # offset: search starts at that byte.
    ('content:"admin",offset 5;', [(5, 10)]),
    ('content:"admin",offset 6;', "fail"),          # starts one byte after the match
    ('content:"admin",offset 0;', [(5, 10)]),
    ('content:"1.1",offset 16;', [(16, 19)]),        # ends exactly at buffer end
    ('content:"1.1",offset 17;', "fail"),
    ('content:"G",offset 19;', "fail"),              # offset == buffer length
    ('content:"G",offset 500;', "fail"),             # offset beyond buffer
    # depth alone: window [0, depth).
    ('content:"GET",depth 3;', [(0, 3)]),            # depth == pattern length
    ('content:"admin",depth 10;', [(5, 10)]),         # ends exactly at the window end
    ('content:"admin",depth 9;', "fail"),             # one byte over the window
    ('content:"HTTP",depth 1000;', [(11, 15)]),       # window larger than the buffer
    # offset + depth: window [offset, offset + depth).
    ('content:"admin",offset 5,depth 5;', [(5, 10)]),
    ('content:"admin",depth 5,offset 5;', [(5, 10)]),   # order of modifiers does not matter
    ('content:"admin",offset 4,depth 5;', "fail"),      # window [4,9) cuts the match
    ('content:"admin",offset 4,depth 6;', [(5, 10)]),
    ('content:"admin",offset 6,depth 10;', "fail"),
    ('content:"admin"; offset:5; depth:5;', [(5, 10)]),  # Snort 2 style modifiers
])
def test_window_boundaries(content, expected):
    assert search(content, PAYLOAD) == expected


def test_later_occurrence_inside_the_window_is_found():
    assert search('content:"admin",offset 1;', b"admin /admin") == [(7, 12)]
    assert search('content:"admin",offset 1,depth 11;', b"admin /admin") == [(7, 12)]
    assert search('content:"admin",offset 1,depth 10;', b"admin /admin") == "fail"


def test_snort_documentation_example():
    # content:"|FE|SMB",depth 4,offset 4 looks only at bytes 4..7.
    assert search('content:"|FE|SMB",depth 4,offset 4;', b"\x00\x00\x00\x00\xfeSMBrest") == [(4, 8)]
    assert search('content:"|FE|SMB",depth 4,offset 4;', b"\x00\x00\x00\x00\x00\xfeSMB") == "fail"
    assert search('content:"|FE|SMB",depth 4,offset 4;', b"\x00\x00\x00\xfeSMB\x00") == "fail"


def test_nocase_uses_the_same_window():
    assert search('content:"ADMIN",nocase,offset 5,depth 5;', b"GET /AdMiN") == [(5, 10)]
    assert search('content:"ADMIN",nocase,offset 6;', b"GET /AdMiN") == "fail"


def test_each_content_has_its_own_window():
    assert search('content:"GET",depth 3; content:"HTTP",offset 11,depth 4;', PAYLOAD) == [(0, 3), (11, 15)]
    assert search('content:"GET",depth 3; content:"HTTP",offset 12;', PAYLOAD) == "fail"


def test_empty_payload_with_window():
    assert search('content:"a",offset 0,depth 1;', b"") == "fail"
