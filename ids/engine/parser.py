"""Rule Parser: split rule text and build the Internal Rule Object.

Task 04 covers the header. Every header field is checked and all reasons are
kept; the rule is invalid if any reason is invalid, otherwise unsupported.
The parser only records '<>'; swapping endpoints belongs to the matcher.
"""

from ipaddress import IPv4Address, IPv4Network

from ids.engine.models import PortRange, RuleHeader, RuleReason, RuleStatus


ACTIONS = {"alert"}
# Snort 3 actions plus Snort 2 sdrop; real Snort syntax outside this project.
UNSUPPORTED_ACTIONS = {"block", "drop", "log", "pass", "react", "reject", "rewrite", "sdrop"}
PROTOCOLS = {"tcp", "udp", "ip", "any"}  # 'any' is a project alias, see docs/BT3_SCOPE.md.
# Snort protocols/services accepted by Snort but outside this project's IPv4 TCP/UDP scope.
UNSUPPORTED_PROTOCOLS = {"icmp"}
SERVICES = {"http", "ftp", "smtp", "dns", "ssl", "ssh", "sip", "imap", "pop3", "smb",
            "telnet", "dcerpc", "file"}
DIRECTIONS = {"->", "<>"}
HEADER_FIELDS = ("action", "protocol", "src_ip", "src_port", "direction", "dst_ip", "dst_port")


class RuleError(Exception):
    """A rule that cannot become valid; carries every reason found."""

    def __init__(self, reasons: list[RuleReason] | tuple[RuleReason, ...]):
        self.reasons = tuple(reasons)
        super().__init__("; ".join(reason.message for reason in self.reasons))

    @property
    def status(self) -> RuleStatus:
        if any(reason.status is RuleStatus.INVALID for reason in self.reasons):
            return RuleStatus.INVALID
        return RuleStatus.UNSUPPORTED


def _invalid(code: str, message: str, keyword: str | None = None) -> RuleError:
    return RuleError([RuleReason(RuleStatus.INVALID, code, message, keyword)])


def _unsupported(code: str, message: str, keyword: str | None = None) -> RuleError:
    return RuleError([RuleReason(RuleStatus.UNSUPPORTED, code, message, keyword)])


def split_rule(text: str) -> tuple[str, str]:
    """Return (header, options) of 'header (options)'.

    Text after the closing ')' is invalid, including '# note': the loader only
    removes whole-line comments.
    """
    text = text.strip()
    start = text.find("(")
    if start < 0:
        raise _invalid("rule_format", "Rule has no option block '( ... )'")
    if not text.endswith(")"):
        raise _invalid("rule_format", "Rule must end with ')'; text after the option block is not allowed")
    return text[:start].strip(), text[start + 1:-1].strip()


def _digits(text: str, limit: int) -> int:
    """ASCII digits only: int() alone would accept ' 80', '8_0', '+80' or '²'."""
    if not text or len(text) > limit or not text.isascii() or not text.isdigit():
        raise ValueError(text)
    return int(text)


def _address(token: str, field: str) -> str:
    if token == "any":
        return "any"
    if token[:1] in ("!", "$", "["):
        raise _unsupported("address_unsupported", f"{field}: negation, variables and lists are not supported", field)
    if ":" in token:
        raise _unsupported("address_unsupported", f"{field}: IPv6 is not supported", field)
    try:
        if "/" not in token:
            return str(IPv4Address(token))
        address, _, prefix = token.partition("/")
        bits = _digits(prefix, 2)
        if bits > 32:
            raise ValueError(token)
        # Host bits are cleared (10.0.0.5/24 -> 10.0.0.0/24); a project choice.
        return str(IPv4Network(f"{IPv4Address(address)}/{bits}", strict=False))
    except ValueError:
        raise _invalid("address_invalid", f"{field}: '{token}' is not any, IPv4 or IPv4 CIDR", field) from None


def _port(token: str, field: str) -> PortRange | None:
    if token == "any":
        return None
    if token[:1] in ("!", "$", "["):
        raise _unsupported("port_unsupported", f"{field}: negation, variables and lists are not supported", field)
    try:
        if ":" in token:
            low, _, high = token.partition(":")
            if not low and not high:
                raise ValueError(token)
            start = _digits(low, 5) if low else 0
            end = _digits(high, 5) if high else 65535
        else:
            start = end = _digits(token, 5)
        if end > 65535 or start > end:
            raise ValueError(token)
    except ValueError:
        raise _invalid("port_invalid", f"{field}: '{token}' is not any, a port 0-65535 or a range low:high", field) from None
    return PortRange(start, end)


def _action(token: str, field: str) -> str:
    if token in ACTIONS:
        return token
    if token in UNSUPPORTED_ACTIONS:
        raise _unsupported("action_unsupported", f"Action '{token}' is not supported; only alert", field)
    raise _invalid("action_invalid", f"Unknown action '{token}'", field)


def _protocol(token: str, field: str) -> str:
    if token in PROTOCOLS:
        return token
    if token in UNSUPPORTED_PROTOCOLS or token in SERVICES:
        raise _unsupported("protocol_unsupported", f"Protocol '{token}' is not supported; use tcp, udp, ip or any", field)
    raise _invalid("protocol_invalid", f"Unknown protocol '{token}'", field)


def _direction(token: str, field: str) -> str:
    if token in DIRECTIONS:
        return token
    raise _invalid("direction_invalid", f"Direction must be -> or <>, found '{token}'", field)


def parse_header(text: str) -> RuleHeader:
    """Parse 'action protocol src_ip src_port direction dst_ip dst_port'."""
    tokens = text.split()
    if len(tokens) == 2 and tokens[0] in ACTIONS | UNSUPPORTED_ACTIONS and tokens[1] in SERVICES:
        raise _unsupported("service_rule_unsupported", f"Snort 3 '{tokens[0]} {tokens[1]}' service header is not supported", "protocol")
    if len(tokens) != 7:
        raise _invalid("header_fields", f"Header needs 7 fields, found {len(tokens)}")

    checks = (_action, _protocol, _address, _port, _direction, _address, _port)
    values = {}
    reasons = []
    for field, check, token in zip(HEADER_FIELDS, checks, tokens):
        try:
            values[field] = check(token, field)
        except RuleError as error:
            reasons.extend(error.reasons)
    if values.get("protocol") in ("ip", "any") and (values.get("src_port") or values.get("dst_port")):
        reasons.append(RuleReason(RuleStatus.UNSUPPORTED, "port_with_ip_protocol",
                                  "Specific ports need protocol tcp or udp; ip/any rules must use any ports", "protocol"))
    if reasons:
        raise RuleError(reasons)
    return RuleHeader(**values)
