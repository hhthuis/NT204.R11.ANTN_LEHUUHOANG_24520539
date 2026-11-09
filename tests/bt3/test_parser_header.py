import pytest

from ids.engine.models import PortRange, RuleHeader, RuleReason, RuleStatus
from ids.engine.parser import RuleError, parse_header, split_rule


def reasons(text):
    with pytest.raises(RuleError) as caught:
        parse_header(text)
    return caught.value.status, [(reason.status, reason.code, reason.keyword) for reason in caught.value.reasons]


INVALID, UNSUPPORTED = RuleStatus.INVALID, RuleStatus.UNSUPPORTED


def test_split_rule_returns_header_and_option_text():
    assert split_rule('  alert tcp any any -> any 80 (msg:"a (b)"; sid:1; rev:1;)  ') == (
        "alert tcp any any -> any 80", 'msg:"a (b)"; sid:1; rev:1;')
    assert split_rule("alert tcp any any -> any 80 ()") == ("alert tcp any any -> any 80", "")


@pytest.mark.parametrize("text", [
    "alert tcp any any -> any 80",
    'alert tcp any any -> any 80 (msg:"x"; sid:1; rev:1;) # note',
    'alert tcp any any -> any 80 (msg:"x"; sid:1; rev:1;',
])
def test_split_rule_rejects_missing_or_unterminated_option_block(text):
    with pytest.raises(RuleError) as caught:
        split_rule(text)
    assert caught.value.status is INVALID
    assert [reason.code for reason in caught.value.reasons] == ["rule_format"]


@pytest.mark.parametrize("text, expected", [
    ("alert tcp any any -> any any", RuleHeader("tcp")),
    ("alert tcp 10.0.0.5 52133 -> 192.168.1.20 80",
     RuleHeader("tcp", "10.0.0.5", PortRange(52133, 52133), "->", "192.168.1.20", PortRange(80, 80))),
    ("alert udp 10.0.0.0/24 1024:65535 <> 8.8.8.8 53",
     RuleHeader("udp", "10.0.0.0/24", PortRange(1024, 65535), "<>", "8.8.8.8", PortRange(53, 53))),
    ("alert tcp any :1023 -> any 1024:", RuleHeader("tcp", src_port=PortRange(0, 1023), dst_port=PortRange(1024, 65535))),
    ("alert tcp any 0 -> any 0:65535", RuleHeader("tcp", src_port=PortRange(0, 0), dst_port=PortRange(0, 65535))),
    ("alert tcp any 80:80 -> any 080", RuleHeader("tcp", src_port=PortRange(80, 80), dst_port=PortRange(80, 80))),
    ("alert tcp 0.0.0.0/0 any -> 10.0.0.1/32 any", RuleHeader("tcp", "0.0.0.0/0", dst_ip="10.0.0.1/32")),
    ("alert ip 10.0.0.0/8 any -> any any", RuleHeader("ip", "10.0.0.0/8")),
    ("alert any any any <> any any", RuleHeader("any", direction="<>")),
    ("  alert\ttcp  any any   -> any 80 ", RuleHeader("tcp", dst_port=PortRange(80, 80))),
])
def test_valid_headers_build_the_internal_object(text, expected):
    assert parse_header(text) == expected


def test_cidr_host_bits_are_cleared_and_bidirectional_is_only_recorded():
    header = parse_header("alert tcp 10.0.0.5/24 1000 <> 192.168.1.77/16 80")

    assert (header.src_ip, header.dst_ip) == ("10.0.0.0/24", "192.168.0.0/16")
    assert (header.src_port, header.dst_port) == (PortRange(1000, 1000), PortRange(80, 80))
    assert header.direction == "<>"
    assert header.to_dict() == {
        "protocol": "tcp", "src_ip": "10.0.0.0/24", "src_port": {"start": 1000, "end": 1000},
        "direction": "<>", "dst_ip": "192.168.0.0/16", "dst_port": {"start": 80, "end": 80}, "action": "alert",
    }


@pytest.mark.parametrize("port", ["65536", "99999", "123456", "2000:1000", ":", "1:2:3", "+80", "-1", "8_0", "²",
                                  "80,443", "0x50", "http", ":65536", "70000:"])
def test_bad_ports_are_invalid(port):
    assert reasons(f"alert tcp any {port} -> any 80") == (INVALID, [(INVALID, "port_invalid", "src_port")])


@pytest.mark.parametrize("address", ["10.0.0.256", "10.0.0", "010.0.0.1", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/+8",
                                     "10.0.0.0/8/8", "10.0.0.0/²", "host.example", "ANY", "1.2.3.4/024"])
def test_bad_addresses_are_invalid(address):
    assert reasons(f"alert tcp {address} any -> any 80") == (INVALID, [(INVALID, "address_invalid", "src_ip")])


@pytest.mark.parametrize("text, code, keyword", [
    ("alert tcp $HOME_NET any -> any 80", "address_unsupported", "src_ip"),
    ("alert tcp !10.0.0.0/8 any -> any 80", "address_unsupported", "src_ip"),
    ("alert tcp [10.0.0.1,10.0.0.2] any -> any 80", "address_unsupported", "src_ip"),
    ("alert tcp any any -> ::1 80", "address_unsupported", "dst_ip"),
    ("alert tcp any any -> any [80,443]", "port_unsupported", "dst_port"),
    ("alert tcp any any -> any !80", "port_unsupported", "dst_port"),
    ("alert tcp any $HTTP_PORTS -> any 80", "port_unsupported", "src_port"),
    ("drop tcp any any -> any 80", "action_unsupported", "action"),
    ("pass tcp any any -> any 80", "action_unsupported", "action"),
    ("alert icmp any any -> any any", "protocol_unsupported", "protocol"),
    ("alert http any any -> any any", "protocol_unsupported", "protocol"),
    ("alert ip any 80 -> any any", "port_with_ip_protocol", "protocol"),
    ("alert any any any -> any 1:1024", "port_with_ip_protocol", "protocol"),
    ("alert http", "service_rule_unsupported", "protocol"),
    ("alert file", "service_rule_unsupported", "protocol"),
])
def test_snort_syntax_outside_scope_is_unsupported(text, code, keyword):
    assert reasons(text) == (UNSUPPORTED, [(UNSUPPORTED, code, keyword)])


@pytest.mark.parametrize("text, code, keyword", [
    ("alert tcp any any <- any 80", "direction_invalid", "direction"),
    ("alert tcp any any => any 80", "direction_invalid", "direction"),
    ("alert tpc any any -> any 80", "protocol_invalid", "protocol"),
    ("ALERT tcp any any -> any 80", "action_invalid", "action"),
    ("alert TCP any any -> any 80", "protocol_invalid", "protocol"),
    ("alarm tcp any any -> any 80", "action_invalid", "action"),
])
def test_unknown_words_are_invalid(text, code, keyword):
    assert reasons(text) == (INVALID, [(INVALID, code, keyword)])


@pytest.mark.parametrize("text", ["", "alert", "alert tcp any any -> any", "alert tcp any any -> any 80 extra",
                                  "alert tcpp", "alert any"])
def test_wrong_field_count_is_invalid(text):
    assert reasons(text) == (INVALID, [(INVALID, "header_fields", None)])


def test_all_field_errors_are_kept_and_invalid_wins_over_unsupported():
    status, found = reasons("alert tcp $HOME_NET any -> 10.0.0.300 99999")

    assert status is INVALID
    assert found == [
        (UNSUPPORTED, "address_unsupported", "src_ip"),
        (INVALID, "address_invalid", "dst_ip"),
        (INVALID, "port_invalid", "dst_port"),
    ]


def test_only_unsupported_reasons_give_unsupported_status():
    status, found = reasons("drop icmp $HOME_NET any -> any any")

    assert status is UNSUPPORTED
    assert [code for _, code, _ in found] == ["action_unsupported", "protocol_unsupported", "address_unsupported"]


def test_reason_exports_like_other_engine_models():
    reason = RuleReason(INVALID, "port_invalid", "message", "dst_port")
    assert reason.to_dict() == {"status": "invalid", "code": "port_invalid", "message": "message", "keyword": "dst_port"}
