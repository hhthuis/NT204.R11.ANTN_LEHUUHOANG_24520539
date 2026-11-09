import itertools

import pytest

from ids.engine.loader import RuleText
from ids.engine.models import RuleStatus
from ids.engine.parser import parse_rule
from ids.engine.repository import RuleRepository
from tests.bt3.engine_support import make_input


def result(header: str, sid: int, rev: int = 1, extra: str = "", line: int | None = None):
    text = f'{header} (msg:"r{sid}"; {extra}sid:{sid}; rev:{rev};)'
    return parse_rule(RuleText(text, "t.rules", line or sid))


def sids(rules):
    return [rule.sid for rule in rules]


# ---- Activation policy -----------------------------------------------------------

def test_only_valid_enabled_rules_become_active_in_load_order():
    results = [
        result("alert tcp any any -> any 80", 3),
        result("alert tcp any any -> any 99999", 4),            # invalid
        result("alert tcp any any -> any 80", 5, extra='pcre:"/a/"; '),  # unsupported
        result("alert udp any any -> any 53", 1),
        result("alert tcp any any -> any 22", 2),               # disabled
    ]
    repository = RuleRepository(results, disabled_sids={2})

    assert sids(repository.rules) == [3, 1]
    report = repository.report
    assert (report.total, report.valid, report.invalid, report.unsupported) == (5, 3, 1, 1)
    assert (report.disabled, report.superseded, report.duplicates, report.active) == (1, 0, 0, 2)
    assert report.issues == ()


def test_higher_revision_later_replaces_earlier_and_takes_its_own_position():
    results = [result("alert tcp any any -> any 80", 7, rev=1, line=1),
               result("alert tcp any any -> any 81", 8, line=2),
               result("alert tcp any any -> any 82", 7, rev=3, line=3)]
    repository = RuleRepository(results)

    assert [(rule.sid, rule.rev) for rule in repository.rules] == [(8, 1), (7, 3)]
    assert [(issue.code, issue.sid, issue.source_line) for issue in repository.report.issues] == [
        ("superseded_revision", 7, 1)]


def test_lower_revision_later_is_ignored_and_same_revision_keeps_the_first():
    results = [result("alert tcp any any -> any 80", 7, rev=2, line=1),
               result("alert tcp any any -> any 81", 7, rev=1, line=2),
               result("alert tcp any any -> any 82", 7, rev=2, line=3)]
    repository = RuleRepository(results)

    assert [(rule.rev, rule.source_line) for rule in repository.rules] == [(2, 1)]
    assert [(issue.code, issue.source_line) for issue in repository.report.issues] == [
        ("superseded_revision", 2), ("duplicate_sid", 3)]
    assert (repository.report.superseded, repository.report.duplicates, repository.report.active) == (1, 1, 1)


def test_invalid_or_unsupported_rules_never_override_a_valid_sid():
    newer_invalid = result("alert tcp any any -> any 99999", 7, rev=5)
    repository = RuleRepository([result("alert tcp any any -> any 80", 7, rev=1), newer_invalid])

    assert [(rule.sid, rule.rev) for rule in repository.rules] == [(7, 1)]
    assert [issue.code for issue in repository.report.issues] == ["inactive_newer_revision"]


def test_disabled_sid_disables_every_revision_and_unknown_ids_are_reported():
    results = [result("alert tcp any any -> any 80", 7, rev=1), result("alert tcp any any -> any 80", 7, rev=2),
               result("alert tcp any any -> any 99999", 9)]  # invalid, but its sid is known
    repository = RuleRepository(results, disabled_sids={7, 9, 42})

    assert repository.rules == ()
    assert repository.report.disabled == 2
    assert [(issue.code, issue.sid) for issue in repository.report.issues] == [("disabled_sid_unknown", 42)]


@pytest.mark.parametrize("disabled", [set(), {1}, {1, 2, 3}])
def test_report_counts_are_consistent(disabled):
    results = [result("alert tcp any any -> any 80", 1), result("alert tcp any any -> any 80", 1),
               result("alert tcp any any -> any 80", 2, rev=1), result("alert tcp any any -> any 80", 2, rev=2),
               result("alert tcp any any -> any x", 3), result("alert icmp any any -> any any", 4)]
    report = RuleRepository(results, disabled).report

    assert report.valid + report.invalid + report.unsupported == report.total
    assert report.active == report.valid - report.disabled - report.superseded - report.duplicates


# ---- Index never misses a possible rule --------------------------------------------

RULE_HEADERS = [
    "alert tcp any any -> any any",
    "alert tcp any any -> any 80",
    "alert tcp any 80 -> any any",
    "alert tcp any 1024:2048 -> any 80",
    "alert tcp any any -> any 1024:65535",
    "alert tcp any any -> any 0:65535",
    "alert tcp any 0:65535 -> any 0",
    "alert tcp any 0 -> any 65535",
    "alert tcp any any <> any 21",
    "alert tcp any 21 <> any any",
    "alert tcp any 5000:6000 <> any 7000",
    "alert tcp any any -> any :1023",
    "alert udp any any -> any 53",
    "alert udp any 53 -> any any",
    "alert udp any any <> any 53",
    "alert udp any any -> any any",
    "alert ip any any -> any any",
    "alert any any any <> any any",
]


def _ports_match(rule_ports, port):
    return rule_ports is None or rule_ports.start <= port <= rule_ports.end


def reference(rules, protocol, src_port, dst_port):
    """Linear scan with protocol and port compatibility only (no IP)."""
    selected = []
    for rule in rules:
        header = rule.header
        if header.protocol not in (protocol.lower(), "ip", "any"):
            continue
        forward = _ports_match(header.src_port, src_port) and _ports_match(header.dst_port, dst_port)
        backward = header.direction == "<>" and _ports_match(header.src_port, dst_port) and _ports_match(header.dst_port, src_port)
        if forward or backward:
            selected.append(rule)
    return tuple(selected)


@pytest.fixture(scope="module")
def grid_repository():
    return RuleRepository(result(header, 100 + index) for index, header in enumerate(RULE_HEADERS))


PORTS = [0, 1, 20, 21, 22, 53, 79, 80, 81, 1023, 1024, 1025, 2047, 2048, 2049, 4999, 5000, 6000, 6001,
         7000, 8080, 65534, 65535]


@pytest.mark.parametrize("protocol", ["TCP", "UDP"])
def test_index_equals_linear_reference_on_every_port_pair(grid_repository, protocol):
    repository = grid_repository
    assert len(repository.rules) == len(RULE_HEADERS)
    for src_port, dst_port in itertools.product(PORTS, repeat=2):
        expected = reference(repository.rules, protocol, src_port, dst_port)
        assert repository.candidates(protocol, src_port, dst_port) == expected, (protocol, src_port, dst_port)


def test_index_actually_filters(grid_repository):
    assert len(grid_repository.candidates("TCP", 40000, 443)) < len(grid_repository.rules) / 2
    assert sids(grid_repository.candidates("UDP", 40000, 443)) == [115, 116, 117]


def test_bidirectional_rule_hit_on_both_ports_appears_once(grid_repository):
    found = sids(grid_repository.candidates("TCP", 21, 21))
    assert len(found) == len(set(found)) and found == sorted(found)


def test_candidates_for_engine_input_maps_uppercase_protocol():
    repository = RuleRepository([result("alert tcp any any -> any 80", 1), result("alert udp any any -> any 53", 2),
                                 result("alert ip any any -> any any", 3)])

    tcp = make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80)
    udp = make_input("UDP", "10.0.0.5", 5353, "8.8.8.8", 53)
    assert sids(repository.candidates_for(tcp)) == [1, 3]
    assert sids(repository.candidates_for(udp)) == [2, 3]


def test_empty_repository_and_unknown_protocol_return_nothing():
    assert RuleRepository([]).candidates("TCP", 1, 2) == ()
    assert RuleRepository([result("alert ip any any -> any any", 1)]).candidates("ICMP", 0, 0) == ()


def test_report_exports_json():
    data = RuleRepository([result("alert tcp any any -> any 80", 1)], {9}).report.to_dict()
    assert data["active"] == 1 and data["issues"][0] == {
        "code": "disabled_sid_unknown", "message": "disabled sid 9 matches no rule", "sid": 9,
        "source_file": None, "source_line": None}
    assert RuleStatus.VALID.value == "valid"
