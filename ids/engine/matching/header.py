"""Header stage: protocol, IP/CIDR, ports and direction.

Checked here even though the repository already filtered protocol/ports: the
repository ignores IPs, and '<>' must swap IP and port together.
"""

from functools import lru_cache
from ipaddress import IPv4Address, IPv4Network

from ids.engine.matching.stage import StageResult
from ids.engine.models import EngineInput, PortRange, Rule, RuleHeader


@lru_cache(maxsize=4096)
def _network(text: str) -> IPv4Network:
    return IPv4Network(text)  # Parser stores canonical IPv4 or network CIDR.


def _ip_fits(rule_ip: str, ip: str) -> bool:
    return rule_ip == "any" or IPv4Address(ip) in _network(rule_ip)


def _port_fits(ports: PortRange | None, port: int) -> bool:
    return ports is None or ports.start <= port <= ports.end


def _first_mismatch(header: RuleHeader, src: tuple[str, int], dst: tuple[str, int]) -> str | None:
    """Rule src side against src, rule dst side against dst; None when all fit."""
    if not _ip_fits(header.src_ip, src[0]):
        return "src_ip"
    if not _port_fits(header.src_port, src[1]):
        return "src_port"
    if not _ip_fits(header.dst_ip, dst[0]):
        return "dst_ip"
    if not _port_fits(header.dst_port, dst[1]):
        return "dst_port"
    return None


def match_header(rule: Rule, engine_input: EngineInput) -> StageResult:
    header = rule.header
    network, transport = engine_input.event.normalized["network"], engine_input.event.normalized["transport"]
    protocol = transport["protocol"]
    if header.protocol in ("tcp", "udp") and header.protocol.upper() != protocol:
        return StageResult("fail", code="header_mismatch", failed=("protocol",),
                           reason=f"rule protocol {header.protocol} does not apply to {protocol}")
    src = (network["src_ip"], transport["src_port"])
    dst = (network["dst_ip"], transport["dst_port"])
    forward = _first_mismatch(header, src, dst)
    if forward is None:
        return StageResult("pass", check="header:forward")  # Preferred when both orientations fit.
    if header.direction != "<>":
        return StageResult("fail", code="header_mismatch", failed=(forward,),
                           reason=f"{forward} does not fit the rule")
    # '<>': the event may travel the other way, so IP and port swap together.
    reverse = _first_mismatch(header, dst, src)
    if reverse is None:
        return StageResult("pass", check="header:reverse")
    return StageResult("fail", code="header_mismatch", failed=(f"forward:{forward}", f"reverse:{reverse}"),
                       reason=f"forward {forward} and reverse {reverse} do not fit the rule")
