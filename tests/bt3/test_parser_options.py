import pytest

from ids.engine.config import LimitsConfig
from ids.engine.loader import RuleText
from ids.engine.models import (
    ContentCondition, FlagsCondition, FlowCondition, PortRange, RuleHeader, RuleStatus, SizeCondition,
)
from ids.engine.parser import RuleError, parse_rule, split_options


VALID, INVALID, UNSUPPORTED = RuleStatus.VALID, RuleStatus.INVALID, RuleStatus.UNSUPPORTED
HEADER = "alert tcp any any -> any 80"
BASE = 'msg:"m"; sid:1000001; rev:1;'


def parse(options: str, header: str = HEADER, **limits):
    return parse_rule(RuleText(f"{header} ({options})", "t.rules", 7), LimitsConfig(**limits))


def codes(result):
    return [(reason.status, reason.code, reason.keyword) for reason in result.reasons]


def single(options: str, header: str = HEADER):
    result = parse(options, header)
    assert result.rule is None and len(result.reasons) == 1, codes(result)
    reason = result.reasons[0]
    return result.status, reason.code, reason.keyword


# ---- Tokenizer -------------------------------------------------------------

def test_split_options_respects_quotes_escapes_and_spaces():
    assert split_options(r'msg:"a;b\"c"; nocase; sid: 1000001 ;') == [
        ("msg", r'"a;b\"c"'), ("nocase", None), ("sid", " 1000001 ")]


@pytest.mark.parametrize("options, code", [
    ('msg:"m; sid:1; rev:1;', "unterminated_quote"),
    ('msg:"m"; sid:1; rev:1', "option_unterminated"),
    ('msg:"m";; sid:1; rev:1;', "option_syntax"),
    ('MSG:"m"; sid:1; rev:1;', "option_syntax"),
    ('msg "m"; sid:1; rev:1;', "option_syntax"),
])
def test_tokenizer_errors_report_only_one_reason(options, code):
    status, found, _ = single(options)
    assert (status, found) == (INVALID, code)
    with pytest.raises(RuleError):
        split_options(options)


# ---- Complete rules ----------------------------------------------------------

def test_full_rule_builds_the_internal_rule_object_with_source():
    result = parse('msg:"Directory traversal"; content:"../"; flow:to_server,established; '
                   'classtype:web-application-attack; priority:1; sid:100001; rev:2;',
                   "alert tcp 10.0.0.0/24 any -> 192.168.1.20 80")

    assert result.status is VALID and result.reasons == ()
    rule = result.rule
    assert rule.header == RuleHeader("tcp", "10.0.0.0/24", None, "->", "192.168.1.20", PortRange(80, 80))
    assert (rule.sid, rule.rev, rule.msg) == (100001, 2, "Directory traversal")  # sid < 1000000 stays valid.
    assert rule.contents == (ContentCondition(b"../"),)
    assert rule.flow == FlowCondition("to_server", True)
    assert (rule.classtype, rule.priority) == ("web-application-attack", 1)
    assert (rule.source_file, rule.source_line) == ("t.rules", 7)
    assert (result.sid, result.rev, result.source_line) == (100001, 2, 7)


def test_priority_is_not_derived_from_classtype():
    result = parse(BASE + " classtype:attempted-admin;")
    assert result.rule.classtype == "attempted-admin" and result.rule.priority is None


def test_msg_escapes_are_decoded():
    assert parse(r'msg:"say \"hi\"\; back\\slash"; sid:1; rev:1;').rule.msg == 'say "hi"; back\\slash'


# ---- content ----------------------------------------------------------------

@pytest.mark.parametrize("content, pattern", [
    ('"USER root"', b"USER root"),
    ('"PK|03 04|"', b"PK\x03\x04"),
    ('"|0304|"', b"\x03\x04"),
    ('"|FF|SMB|A0|"', b"\xffSMB\xa0"),
    ('"a\\"b\\;c\\\\d"', b'a"b;c\\d'),
    ('"|7C|"', b"|"),
    ('"Ünï"', "Ünï".encode()),
])
def test_content_ascii_escape_hex_and_mixed(content, pattern):
    assert parse(f"content:{content}; {BASE}").rule.contents == (ContentCondition(pattern),)


def test_inline_and_separate_modifiers_build_the_same_condition():
    inline = parse(f'content:"ABC",nocase,offset 2,depth 10; {BASE}').rule.contents
    separate = parse(f'content:"ABC"; nocase; offset:2; depth:10; {BASE}').rule.contents
    assert inline == separate == (ContentCondition(b"ABC", True, 2, 10),)


def test_contents_keep_order_and_modifiers_attach_to_the_previous_content():
    rule = parse(f'content:"GET"; depth:3; content:"admin",distance 1,within 20; nocase; {BASE}').rule
    assert rule.contents == (ContentCondition(b"GET", depth=3),
                             ContentCondition(b"admin", True, distance=1, within=20))


def test_relative_modifiers_on_first_content_and_negative_distance_are_accepted():
    rule = parse(f'content:"A",distance 0,within 4; content:"B",distance -3; {BASE}').rule
    assert rule.contents == (ContentCondition(b"A", distance=0, within=4), ContentCondition(b"B", distance=-3))


def test_depth_and_within_equal_to_pattern_length_are_valid():
    rule = parse(f'content:"ABCD",depth 4; content:"EF",within 2; {BASE}').rule
    assert [content.pattern for content in rule.contents] == [b"ABCD", b"EF"]


@pytest.mark.parametrize("options, code, keyword", [
    ('content:"DEF"; content:"GHI",offset 6,within 3;', "modifier_conflict", "content"),
    ('content:"ABCD",depth 3;', "modifier_too_small", "depth"),
    ('content:"AB"; content:"CD",within 1;', "modifier_too_small", "within"),
    ('content:"A",depth 0;', "modifier_range", "depth"),
    ('content:"A",depth 65536;', "modifier_range", "depth"),
    ('content:"A",offset 65536;', "modifier_range", "offset"),
    ('content:"A",distance -65536;', "modifier_range", "distance"),
    ('content:"A",nocase; nocase;', "duplicate_modifier", "nocase"),
    ('content:"A",depth 5; depth:6;', "duplicate_modifier", "depth"),
    ('nocase; content:"A";', "modifier_without_content", "nocase"),
    ('offset:2; content:"A";', "modifier_without_content", "offset"),
    ('content:"";', "value_syntax", "content"),
    ('content:"a;b";', "unescaped_character", "content"),
    ('content:"a\\nb";', "bad_escape", "content"),
    ('content:"a\\|b|";', "bad_escape", "content"),
    ('content:"|0|";', "content_hex", "content"),
    ('content:"|03 4|";', "content_hex", "content"),
    ('content:"|GG|";', "content_hex", "content"),
    ('content:"|03 04";', "content_hex", "content"),
    ('content:"||";', "content_hex", "content"),
    ('content:abc;', "value_syntax", "content"),
    ('content:"a" "b";', "value_syntax", "content"),
    ('content:"a",depth:5;', "value_syntax", "content"),
    ('content:"a",depth;', "value_syntax", "content"),
    ('content:"a",bogus;', "value_syntax", "content"),
    ('content:"a",depth five;', "value_syntax", "depth"),
    ('content:"a"; nocase:1;', "value_syntax", "nocase"),
])
def test_invalid_content_and_modifiers(options, code, keyword):
    assert single(f"{options} {BASE}") == (INVALID, code, keyword)


@pytest.mark.parametrize("options, code, keyword", [
    ('content:!"evil";', "negated_content", "content"),
    ('content:"A",offset -1;', "negative_offset", "offset"),
    ('content:"A",fast_pattern;', "content_modifier_unsupported", "fast_pattern"),
    ('content:"A",width 2;', "content_modifier_unsupported", "width"),
])
def test_unsupported_content_forms(options, code, keyword):
    assert single(f"{options} {BASE}") == (UNSUPPORTED, code, keyword)


def test_content_longer_than_the_limit_is_unsupported():
    result = parse(f'content:"{"A" * 9}"; {BASE}', max_content_bytes=8)
    assert result.status is UNSUPPORTED and codes(result) == [(UNSUPPORTED, "content_limit_exceeded", "content")]
    assert parse(f'content:"{"A" * 8}"; {BASE}', max_content_bytes=8).status is VALID


# ---- flow, flags, dsize ------------------------------------------------------

@pytest.mark.parametrize("value, expected", [
    ("to_server,established", FlowCondition("to_server", True)),
    ("established, to_client", FlowCondition("to_client", True)),
    ("from_client", FlowCondition("to_server")),
    ("from_server,not_established", FlowCondition("to_client", False)),
    ("established", FlowCondition(None, True)),
])
def test_flow_arguments(value, expected):
    assert parse(f"flow:{value}; {BASE}").rule.flow == expected


def test_udp_rule_may_require_established_flow():
    assert parse(f"flow:established; {BASE}", "alert udp any any -> any 53").status is VALID


@pytest.mark.parametrize("value, status, code", [
    ("to_server,to_client", INVALID, "flow_conflict"),
    ("to_server,from_client", INVALID, "flow_conflict"),
    ("established,not_established", INVALID, "flow_conflict"),
    ("to_srv", INVALID, "flow_invalid"),
    ("to_server,", INVALID, "flow_invalid"),
    ("stateless", UNSUPPORTED, "flow_unsupported"),
    ("to_server,only_stream", UNSUPPORTED, "flow_unsupported"),
    ("no_frag", UNSUPPORTED, "flow_unsupported"),
])
def test_bad_or_unsupported_flow(value, status, code):
    assert single(f"flow:{value}; {BASE}") == (status, code, "flow")


@pytest.mark.parametrize("value, expected", [
    ("S", FlagsCondition(("SYN",))),
    ("AS", FlagsCondition(("SYN", "ACK"))),
    ("+SA", FlagsCondition(("SYN", "ACK"), "all")),
    ("*SA", FlagsCondition(("SYN", "ACK"), "any")),
    ("!F", FlagsCondition(("FIN",), "none")),
    ("SF,CE", FlagsCondition(("FIN", "SYN"), ignore=("CWR", "ECE"))),
    ("0", FlagsCondition(())),
    ("FSRPAUCE", FlagsCondition(("FIN", "SYN", "RST", "PSH", "ACK", "URG", "CWR", "ECE"))),
])
def test_flags_syntax(value, expected):
    assert parse(f"flags:{value}; {BASE}").rule.flags == expected


@pytest.mark.parametrize("value", ["", "X", "SS", "s", "+0", "S,", "S,S", "S,0", "SA+", "1", "S A"])
def test_bad_flags(value):
    result = parse(f"flags:{value}; {BASE}")
    assert result.status is INVALID and result.rule is None


def test_flags_on_udp_rule_is_contradictory():
    assert single(f"flags:S; {BASE}", "alert udp any any -> any 53") == (INVALID, "flags_protocol", "flags")


@pytest.mark.parametrize("value, expected", [
    ("300<>400", SizeCondition("<>", 300, 400)),
    ("0<=>65535", SizeCondition("<=>", 0, 65535)),
    (">10000", SizeCondition(">", 10000)),
    ("<10", SizeCondition("<", 10)),
    ("<=10", SizeCondition("<=", 10)),
    (">=1", SizeCondition(">=", 1)),
    ("!0", SizeCondition("!", 0)),
    ("=5", SizeCondition("=", 5)),
    ("5", SizeCondition("=", 5)),
    (" 5 ", SizeCondition("=", 5)),
])
def test_dsize_syntax(value, expected):
    assert parse(f"dsize:{value}; {BASE}").rule.dsize == expected


@pytest.mark.parametrize("value, code", [
    ("70000", "dsize_range"), ("400<>300", "dsize_range"), ("5<>5", "dsize_range"), ("1<>70000", "dsize_range"),
    ("=>5", "dsize_syntax"), ("-1", "dsize_syntax"), ("5 <> 6", "dsize_syntax"), ("abc", "dsize_syntax"),
    ("<>5", "dsize_syntax"),
])
def test_bad_dsize(value, code):
    assert single(f"dsize:{value}; {BASE}") == (INVALID, code, "dsize")


# ---- identification and classification ----------------------------------------

@pytest.mark.parametrize("options, code, keyword", [
    ('sid:1; rev:1;', "missing_option", "msg"),
    ('msg:"m"; rev:1;', "missing_option", "sid"),
    ('msg:"m"; sid:1;', "missing_option", "rev"),
    ('msg:"m"; sid:abc; rev:1;', "value_syntax", "sid"),
    ('msg:"m"; sid:0; rev:1;', "value_range", "sid"),
    ('msg:"m"; sid:-1; rev:1;', "value_syntax", "sid"),
    ('msg:"m"; sid:1; rev:0;', "value_range", "rev"),
    ('msg:"m"; sid:1; sid:2; rev:1;', "duplicate_option", "sid"),
    ('msg:"m"; msg:"n"; sid:1; rev:1;', "duplicate_option", "msg"),
    ('msg:m; sid:1; rev:1;', "value_syntax", "msg"),
    ('msg:""; sid:1; rev:1;', "value_syntax", "msg"),
    ('msg:"a;b"; sid:1; rev:1;', "unescaped_character", "msg"),
    ('msg:"a\\tb"; sid:1; rev:1;', "bad_escape", "msg"),
    ('msg:"m" x; sid:1; rev:1;', "value_syntax", "msg"),
    ('msg; sid:1; rev:1;', "value_syntax", "msg"),
    (BASE + " priority:0;", "value_range", "priority"),
    (BASE + " priority:2147483648;", "value_range", "priority"),
    (BASE + " classtype:bad class;", "value_syntax", "classtype"),
    (BASE + " flow:established; flow:to_server;", "duplicate_option", "flow"),
])
def test_identification_errors(options, code, keyword):
    assert single(options) == (INVALID, code, keyword)


def test_bad_value_is_not_also_reported_missing():
    result = parse('msg:"m"; sid:abc; rev:x;')
    assert [code for _, code, _ in codes(result)] == ["value_syntax", "value_syntax"]
    assert result.sid is None and result.rev is None


def test_priority_upper_bound_is_valid():
    assert parse(BASE + " priority:2147483647;").rule.priority == 2147483647


# ---- unsupported keywords and mixed reasons ------------------------------------

@pytest.mark.parametrize("option, keyword", [
    ('pcre:"/a/i";', "pcre"),
    ("byte_test:4,>,1000,0;", "byte_test"),
    ("flowbits:set,x;", "flowbits"),
    ("http_uri;", "http_uri"),
    ("metadata:service http;", "metadata"),
    ("reference:url,example.com;", "reference"),
])
def test_out_of_scope_keywords_make_the_rule_unsupported_not_partially_valid(option, keyword):
    result = parse(f'content:"x"; {option} {BASE}')
    assert result.status is UNSUPPORTED and result.rule is None
    assert codes(result) == [(UNSUPPORTED, "keyword_unsupported", keyword)]
    assert result.sid == 1000001  # Still readable for reports and duplicate handling.


def test_invalid_header_and_unsupported_option_keep_both_reasons_in_order():
    result = parse(f'pcre:"/a/"; {BASE}', "alert tcp any 99999 -> any 80")
    assert result.status is INVALID
    assert codes(result) == [(INVALID, "port_invalid", "src_port"), (UNSUPPORTED, "keyword_unsupported", "pcre")]


def test_rule_format_error_reports_only_format():
    result = parse_rule(RuleText('alert tcp any any -> any 80 (msg:"m"; sid:1; rev:1;) # x', "t.rules", 1))
    assert codes(result) == [(INVALID, "rule_format", None)] and result.sid is None


def test_parse_result_exports_json():
    data = parse(f'content:"|00|A"; {BASE}').to_dict()
    assert data["status"] == "valid" and data["sid"] == 1000001
    assert data["rule"]["contents"][0]["pattern"] == {"base64": "AEE=", "length": 2}
    bad = parse('msg:"m"; sid:1;').to_dict()
    assert bad["rule"] is None and bad["reasons"][0]["code"] == "missing_option"
