"""Rule Parser: turn rule text into syntax-checked values.

The parser understands syntax: header fields, option tokens, quoted strings,
content hex/escapes, numbers, flags and dsize. Rule-level meaning (required
options, duplicates, modifier attachment, ranges, conflicts) belongs to
validator.py. Every reason is kept; any invalid reason makes the rule invalid,
otherwise unsupported. The parser only records '<>'; the matcher swaps endpoints.
"""

import re
from ipaddress import IPv4Address, IPv4Network
from string import hexdigits

from ids.engine.config import LimitsConfig
from ids.engine.loader import RuleText
from ids.engine.models import (
    FlagsCondition, PortRange, RuleHeader, RuleParseResult, RuleReason, RuleStatus, SizeCondition,
)
from ids.engine.validator import MODIFIERS, ParsedOption, build_rule, rule_status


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
        return rule_status(self.reasons)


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


# ---- Options -------------------------------------------------------------

KEYWORD = re.compile(r"[a-z][a-z0-9_]*")  # Lowercase like Snort's docs; 'MSG' is invalid.
CLASSTYPE = re.compile(r"[A-Za-z0-9_-]+")
DSIZE_SINGLE = re.compile(r"(<=|>=|<|>|=|!)?(\d{1,5})")
DSIZE_RANGE = re.compile(r"(\d{1,5})(<=>|<>)(\d{1,5})")
ESCAPABLE = '"\\;'  # Snort requires escaping these in msg/content.
FLAG_LETTERS = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", "A": "ACK", "U": "URG", "C": "CWR", "E": "ECE"}
FLAG_MODES = {"+": "all", "*": "any", "!": "none"}
POSITIONAL = ("offset", "depth", "distance", "within")
# Other Snort content modifiers; valid Snort, outside this project.
CONTENT_MODIFIERS_UNSUPPORTED = ("fast_pattern", "width", "endian")
SUPPORTED_KEYWORDS = ("msg", "sid", "rev", "content", "flow", "flags", "dsize", "classtype", "priority") + MODIFIERS


def split_options(text: str) -> list[tuple[str, str | None]]:
    """Split 'kw:value; kw;' into (keyword, value) pairs.

    ';' ends an option only outside double quotes; inside quotes '\\' escapes
    the next character. Every option, including the last, must end with ';'.
    A tokenizing error stops here: later text cannot be split reliably.
    """
    options = []
    index, length = 0, len(text)
    while index < length:
        while index < length and text[index].isspace():
            index += 1
        if index >= length:
            break
        start = index
        while index < length and text[index] not in ":;":
            index += 1
        keyword = text[start:index].strip()
        value = None
        if index < length and text[index] == ":":
            index += 1
            value_start, quoted = index, False
            while index < length and (quoted or text[index] != ";"):
                if quoted and text[index] == "\\":
                    index += 1
                elif text[index] == '"':
                    quoted = not quoted
                index += 1
            if quoted:
                raise _invalid("unterminated_quote", f"Option '{keyword}' has an unterminated quoted string", keyword or None)
            value = text[value_start:min(index, length)]
        if not keyword:
            raise _invalid("option_syntax", "Empty option between ';'")
        if not KEYWORD.fullmatch(keyword):
            raise _invalid("option_syntax", f"'{keyword}' is not a lowercase option keyword")
        if index >= length:
            raise _invalid("option_unterminated", f"Option '{keyword}' must end with ';'", keyword)
        options.append((keyword, value))
        index += 1
    return options


def _unescape(body: str, keyword: str) -> str:
    """Only \\" \\\\ \\; are escapes; anything else after '\\' is invalid (project choice)."""
    result, index = [], 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            if index + 1 >= len(body) or body[index + 1] not in ESCAPABLE:
                raise _invalid("bad_escape", f"{keyword}: only \\\" \\\\ and \\; are valid escapes", keyword)
            result.append(body[index + 1])
            index += 2
            continue
        if char in '";':
            raise _invalid("unescaped_character", f"{keyword}: '{char}' must be escaped with '\\'", keyword)
        result.append(char)
        index += 1
    return "".join(result)


def _quoted_body(text: str, keyword: str) -> tuple[str, str]:
    """Return (raw text between the first pair of quotes, rest after the closing quote)."""
    if not text.startswith('"'):
        raise _invalid("value_syntax", f"{keyword} value must be a double-quoted string", keyword)
    index = 1
    while index < len(text) and text[index] != '"':
        index += 2 if text[index] == "\\" else 1
    return text[1:index], text[index + 1:]


def _string(value: str, keyword: str) -> str:
    body, rest = _quoted_body(value.strip(), keyword)
    if rest.strip():
        raise _invalid("value_syntax", f"{keyword}: unexpected text after the closing quote", keyword)
    text = _unescape(body, keyword)
    if not text:
        raise _invalid("value_syntax", f"{keyword} must not be empty", keyword)
    return text


def _pattern(body: str) -> bytes:
    """ASCII/UTF-8 text with escapes, and hex bytes between '|' (pairs, spaces allowed)."""
    result, index = bytearray(), 0
    while index < len(body):
        if body[index] == "|":
            end = body.find("|", index + 1)
            if end < 0:
                raise _invalid("content_hex", "content: hex block is missing its closing '|'", "content")
            chunks = body[index + 1:end].split()
            if not chunks:
                raise _invalid("content_hex", "content: empty hex block '||'", "content")
            for chunk in chunks:
                if len(chunk) % 2 or any(char not in hexdigits for char in chunk):
                    raise _invalid("content_hex", f"content: '{chunk}' is not whole hex byte pairs", "content")
                result += bytes.fromhex(chunk)
            index = end + 1
            continue
        end = body.find("|", index)
        end = len(body) if end < 0 else end
        result += _unescape(body[index:end], "content").encode("utf-8")
        index = end
    return bytes(result)


def _integer(text: str, keyword: str, *, low: int, high: int, signed: bool = False) -> int:
    text = text.strip()
    negative = signed and text.startswith("-")
    try:
        number = _digits(text[1:] if negative else text, 10)
    except ValueError:
        raise _invalid("value_syntax", f"{keyword} must be an integer, found '{text}'", keyword) from None
    if negative:
        number = -number
    if not low <= number <= high:
        raise _invalid("value_range", f"{keyword} must be {low}..{high}", keyword)
    return number


def _positional(keyword: str, text: str) -> int:
    # Signed here; validator applies per-keyword ranges and pattern-length checks.
    return _integer(text, keyword, low=-10**9, high=10**9, signed=True)


def _content(value: str) -> list[ParsedOption]:
    """content:"..." or Snort 3 inline form content:"...",nocase,depth 5;"""
    text = value.strip()
    if text.startswith("!"):
        raise _unsupported("negated_content", "Negated content (content:!) is not supported", "content")
    body, rest = _quoted_body(text, "content")
    pattern = _pattern(body)
    if not pattern:
        raise _invalid("value_syntax", "content must not be empty", "content")
    options = [ParsedOption("content", pattern)]
    rest = rest.strip()
    if not rest:
        return options
    if not rest.startswith(","):
        raise _invalid("value_syntax", "content: modifiers must follow ',' after the string", "content")
    for item in rest[1:].split(","):
        parts = item.split()
        name = parts[0] if parts else ""
        if name == "nocase" and len(parts) == 1:
            options.append(ParsedOption("nocase"))
        elif name in POSITIONAL and len(parts) == 2:
            options.append(ParsedOption(name, _positional(name, parts[1])))
        elif name in CONTENT_MODIFIERS_UNSUPPORTED:
            raise _unsupported("content_modifier_unsupported", f"content modifier '{name}' is not supported", name)
        else:
            raise _invalid("value_syntax", f"content: bad inline modifier '{item.strip()}'", "content")
    return options


def _flags(value: str) -> FlagsCondition:
    text = value.strip()
    mode = FLAG_MODES.get(text[:1], "exact")
    if mode != "exact":
        text = text[1:]
    test, comma, mask = text.partition(",")

    def names(letters: str, part: str) -> tuple[str, ...]:
        if not letters or any(letter not in FLAG_LETTERS for letter in letters) or len(set(letters)) != len(letters):
            raise _invalid("flags_syntax", f"flags: {part} must be distinct letters from FSRPAUCE", "flags")
        return tuple(name for letter, name in FLAG_LETTERS.items() if letter in letters)

    if test == "0":
        if mode != "exact":
            raise _invalid("flags_syntax", "flags:0 cannot use + * or !", "flags")
        flags = ()
    else:
        flags = names(test, "test flags")
    ignore = names(mask, "ignore mask") if comma else ()
    if set(flags) & set(ignore):
        raise _invalid("flags_syntax", "flags: a flag cannot be both tested and ignored", "flags")
    return FlagsCondition(flags, mode, ignore)


def _dsize(value: str) -> SizeCondition:
    text = value.strip()
    if match := DSIZE_RANGE.fullmatch(text):
        low, operator, high = int(match[1]), match[2], int(match[3])
        if high > 65535 or low >= high:
            raise _invalid("dsize_range", "dsize: range needs 0 <= min < max <= 65535", "dsize")
        return SizeCondition(operator, low, high)
    if match := DSIZE_SINGLE.fullmatch(text):
        size = int(match[2])
        if size > 65535:
            raise _invalid("dsize_range", "dsize must be 0..65535", "dsize")
        return SizeCondition(match[1] or "=", size)
    raise _invalid("dsize_syntax", f"dsize: '{text}' is not [op]size or min<>max / min<=>max", "dsize")


def _flow_words(value: str) -> tuple[str, ...]:
    words = tuple(word.strip() for word in value.split(","))
    if any(not word for word in words):
        raise _invalid("flow_invalid", "flow needs comma-separated arguments", "flow")
    return words


def _decode(keyword: str, value: str | None) -> list[ParsedOption]:
    """Decode one option's value; raise RuleError for bad or unsupported syntax."""
    if keyword not in SUPPORTED_KEYWORDS:
        raise _unsupported("keyword_unsupported", f"Keyword '{keyword}' is outside the supported subset", keyword)
    if keyword == "nocase":
        if value is not None:
            raise _invalid("value_syntax", "nocase takes no value", keyword)
        return [ParsedOption(keyword)]
    if value is None or not value.strip():
        raise _invalid("value_syntax", f"'{keyword}' requires a value", keyword)
    if keyword == "msg":
        return [ParsedOption(keyword, _string(value, keyword))]
    if keyword == "content":
        return _content(value)
    if keyword in ("sid", "rev"):
        return [ParsedOption(keyword, _integer(value, keyword, low=1, high=4_294_967_295))]
    if keyword == "priority":
        return [ParsedOption(keyword, _integer(value, keyword, low=1, high=2_147_483_647))]
    if keyword == "classtype":
        if not CLASSTYPE.fullmatch(value.strip()):
            raise _invalid("value_syntax", "classtype must be a name of letters, digits, '-' or '_'", keyword)
        return [ParsedOption(keyword, value.strip())]
    if keyword in POSITIONAL:
        return [ParsedOption(keyword, _positional(keyword, value))]
    if keyword == "flow":
        return [ParsedOption(keyword, _flow_words(value))]
    if keyword == "flags":
        return [ParsedOption(keyword, _flags(value))]
    return [ParsedOption(keyword, _dsize(value))]


def parse_rule(rule: RuleText, limits: LimitsConfig | None = None) -> RuleParseResult:
    """Parse and validate one loaded rule; never raises for bad rule text."""
    limits = limits or LimitsConfig()
    reasons: list[RuleReason] = []
    options: list[ParsedOption] = []
    present: set[str] = set()
    header = None
    try:
        header_text, options_text = split_rule(rule.text)
        try:
            header = parse_header(header_text)
        except RuleError as error:
            reasons.extend(error.reasons)
        raw = split_options(options_text)
    except RuleError as error:
        # Format or tokenizer error: later text cannot be trusted, report only this.
        reasons = list(error.reasons)
        return RuleParseResult(rule_status(reasons), rule.text, rule.source_file, rule.source_line, reasons=tuple(reasons))
    for keyword, value in raw:
        present.add(keyword)
        try:
            options.extend(_decode(keyword, value))
        except RuleError as error:
            reasons.extend(error.reasons)
    built, rule_reasons = build_rule(header, options, present, limits, rule.source_file, rule.source_line)
    reasons.extend(rule_reasons)
    sid = next((option.value for option in options if option.keyword == "sid"), None)
    rev = next((option.value for option in options if option.keyword == "rev"), None)
    status = rule_status(reasons)
    return RuleParseResult(status, rule.text, rule.source_file, rule.source_line,
                           built if status is RuleStatus.VALID else None, tuple(reasons), sid, rev)
