"""Rule Repository / Indexer: keep active rules and pick candidates per event.

Only valid, enabled rules become active. Duplicate SIDs keep the highest rev;
an equal SID/rev keeps the first one. Candidates are exactly the rules whose
protocol and ports fit the event (never fewer); the header matcher (Task 07)
still checks IPs and direction.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field

from ids.engine.models import EngineInput, JsonModel, PortRange, Rule, RuleParseResult, RuleStatus


FULL_RANGE = PortRange(0, 65535)
# Event transport protocol → rule protocol buckets that can apply to it.
BUCKETS = {"TCP": ("tcp", "ip"), "UDP": ("udp", "ip")}


@dataclass(frozen=True, slots=True)
class RepositoryIssue(JsonModel):
    """Same shape as LoadIssue/RuleReason locations, plus the SID concerned."""
    code: str
    message: str
    sid: int | None = None
    source_file: str | None = None
    source_line: int | None = None


@dataclass(frozen=True, slots=True)
class RepositoryReport(JsonModel):
    total: int
    valid: int
    invalid: int
    unsupported: int
    disabled: int  # Valid rules whose SID is in disabled_sids.
    superseded: int  # Valid rules replaced by a higher rev of the same SID.
    duplicates: int  # Valid rules with the same SID/rev as an earlier rule.
    active: int
    issues: tuple[RepositoryIssue, ...] = ()


class _PortMap:
    """Rule ids by port: single ports in a dict, real ranges in a short list."""

    def __init__(self) -> None:
        self.exact: dict[int, list[int]] = {}
        self.ranges: list[tuple[int, int, int]] = []

    def add(self, ports: PortRange, rule_id: int) -> None:
        if ports.start == ports.end:
            self.exact.setdefault(ports.start, []).append(rule_id)
        else:
            self.ranges.append((ports.start, ports.end, rule_id))

    def find(self, port: int) -> list[int]:
        found = list(self.exact.get(port, ()))
        found.extend(rule_id for start, end, rule_id in self.ranges if start <= port <= end)
        return found


@dataclass
class _Bucket:
    """One rule protocol. 'dst'/'src' probe one event port; 'both' serves '<>' rules."""
    dst: _PortMap = field(default_factory=_PortMap)
    src: _PortMap = field(default_factory=_PortMap)
    both: _PortMap = field(default_factory=_PortMap)
    any: list[int] = field(default_factory=list)


def _specific(ports: PortRange | None) -> PortRange | None:
    """0:65535 means the same as any, so it must not hide in a port map."""
    return None if ports is None or ports == FULL_RANGE else ports


def _in(ports: PortRange | None, port: int) -> bool:
    return ports is None or ports.start <= port <= ports.end


def _ports_fit(rule: Rule, src_port: int, dst_port: int) -> bool:
    """Both rule ports, either orientation for '<>'; the bucket probe uses only one side."""
    header = rule.header
    if _in(header.src_port, src_port) and _in(header.dst_port, dst_port):
        return True
    return header.direction == "<>" and _in(header.src_port, dst_port) and _in(header.dst_port, src_port)


def _issue(code: str, message: str, result: RuleParseResult) -> RepositoryIssue:
    return RepositoryIssue(code, message, result.sid, result.source_file, result.source_line)


class RuleRepository:
    def __init__(self, results: Iterable[RuleParseResult], disabled_sids: Iterable[int] = ()):
        results = list(results)
        disabled_sids = frozenset(disabled_sids)
        issues: list[RepositoryIssue] = []
        counts = {status: sum(result.status is status for result in results) for status in RuleStatus}
        disabled = superseded = duplicates = 0
        kept: dict[int, tuple[int, RuleParseResult]] = {}  # sid → (load position, result)
        for position, result in enumerate(results):
            if result.status is not RuleStatus.VALID:
                continue
            if result.sid in disabled_sids:
                disabled += 1
                continue
            previous = kept.get(result.sid)
            if previous is None:
                kept[result.sid] = (position, result)
            elif result.rev > previous[1].rev:
                superseded += 1
                issues.append(_issue("superseded_revision",
                                     f"sid {result.sid} rev {previous[1].rev} replaced by rev {result.rev}", previous[1]))
                kept[result.sid] = (position, result)
            elif result.rev < previous[1].rev:
                superseded += 1
                issues.append(_issue("superseded_revision",
                                     f"sid {result.sid} rev {result.rev} ignored; rev {previous[1].rev} is active", result))
            else:
                duplicates += 1
                issues.append(_issue("duplicate_sid", f"sid {result.sid} rev {result.rev} already loaded; ignored", result))
        known = {result.sid for result in results if result.sid is not None}
        for sid in sorted(disabled_sids - known):
            issues.append(RepositoryIssue("disabled_sid_unknown", f"disabled sid {sid} matches no rule", sid))
        for result in results:
            active = kept.get(result.sid)
            if result.status is not RuleStatus.VALID and active is not None and result.rev and result.rev > active[1].rev:
                issues.append(_issue("inactive_newer_revision",
                                     f"sid {result.sid} rev {result.rev} is {result.status.value}; rev {active[1].rev} stays active",
                                     result))

        # Active rules keep their own load position; ids index into self.rules.
        self.rules: tuple[Rule, ...] = tuple(result.rule for _, result in sorted(kept.values(), key=lambda item: item[0]))
        self.report = RepositoryReport(len(results), counts[RuleStatus.VALID], counts[RuleStatus.INVALID],
                                       counts[RuleStatus.UNSUPPORTED], disabled, superseded, duplicates,
                                       len(self.rules), tuple(issues))
        self._buckets: dict[str, _Bucket] = {}
        for rule_id, rule in enumerate(self.rules):
            self._index(rule_id, rule)

    def _index(self, rule_id: int, rule: Rule) -> None:
        header = rule.header
        bucket = self._buckets.setdefault("ip" if header.protocol in ("ip", "any") else header.protocol, _Bucket())
        dst, src = _specific(header.dst_port), _specific(header.src_port)
        if dst is None and src is None:
            bucket.any.append(rule_id)
        elif header.direction == "<>":
            # Either event port may meet the specific side once endpoints are swapped.
            bucket.both.add(dst or src, rule_id)
        elif dst is not None:
            bucket.dst.add(dst, rule_id)
        else:
            bucket.src.add(src, rule_id)

    def candidates(self, protocol: str, src_port: int, dst_port: int) -> tuple[Rule, ...]:
        """Rules that may match a TCP/UDP event, in load order and without repeats."""
        found: set[int] = set()
        for name in BUCKETS.get(protocol.upper(), ()):
            bucket = self._buckets.get(name)
            if bucket is None:
                continue
            found.update(bucket.any)
            found.update(bucket.dst.find(dst_port))
            found.update(bucket.src.find(src_port))
            found.update(bucket.both.find(src_port))
            found.update(bucket.both.find(dst_port))
        rules = (self.rules[rule_id] for rule_id in sorted(found))
        return tuple(rule for rule in rules if _ports_fit(rule, src_port, dst_port))

    def candidates_for(self, engine_input: EngineInput) -> tuple[Rule, ...]:
        transport = engine_input.event.normalized["transport"]
        return self.candidates(transport["protocol"], transport["src_port"], transport["dst_port"])
