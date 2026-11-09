from ids.config import TrackerConfig
from ids.engine.evaluator import EvaluationStats, Evaluator
from ids.engine.loader import RuleText
from ids.engine.models import MatchStatus
from ids.engine.parser import parse_rule
from ids.engine.repository import RuleRepository
from ids.flows.tracker import FlowTracker
from tests.bt3.engine_support import make_input


def repository(*rules: str, disabled=()):
    texts = [f'{header} (msg:"r{sid}"; {options}sid:{sid}; rev:1;)' for sid, (header, options) in enumerate(rules, 1)]
    return RuleRepository((parse_rule(RuleText(text, "t.rules", line)) for line, text in enumerate(texts, 1)), disabled)


def http(payload=b"GET /admin HTTP/1.1", number=1, tracker=None):
    return make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, payload=payload, flags=("PSH", "ACK"),
                      number=number, tracker=tracker)


RULES = [
    ("alert tcp any any -> any 80", 'content:"GET"; '),          # 1 match
    ("alert tcp any any -> any 80", 'content:"admin"; nocase; '),  # 2 match
    ("alert tcp any any -> any 80", 'content:"POST"; '),         # 3 candidate, no match
    ("alert tcp any any -> any 443", 'content:"GET"; '),         # 4 not a candidate (port)
    ("alert udp any any -> any 80", 'content:"GET"; '),          # 5 not a candidate (protocol)
    ("alert ip any any -> any any", "dsize:>5; "),               # 6 match (ip/any bucket)
    ("alert tcp any any -> any 80", "flow:established; "),      # 7 skipped: no flow context
]


def test_all_matching_rules_are_returned_not_just_the_first():
    evaluator = Evaluator(repository(*RULES))
    result = evaluator.evaluate(http())

    assert result.candidates == 5
    assert [match.rule.sid for match in result.matches] == [1, 2, 6]
    assert all(match.result.status is MatchStatus.MATCH for match in result.matches)
    assert [match.result.sid for match in result.matches] == [1, 2, 6]
    assert [item.sid for item in result.skipped] == [7] and result.no_matches == 1
    assert result.matches[1].result.contents[0].start == 5


def test_counters_after_several_events():
    evaluator = Evaluator(repository(*RULES))
    evaluator.evaluate(http())                                   # 3 matches
    evaluator.evaluate(http(b"POST /x", number=2))               # 3 (POST) + 6 (dsize 7)
    evaluator.evaluate(make_input("UDP", "10.0.0.5", 5353, "8.8.8.8", 53, payload=b"abc"))  # rule 6 only, no match

    stats = evaluator.stats
    assert (stats.events_evaluated, stats.events_matched, stats.events_without_candidates) == (3, 2, 0)
    assert stats.candidates == 5 + 5 + 1
    assert (stats.matches, stats.no_matches, stats.skipped) == (5, 4, 2)
    assert stats.matches + stats.no_matches + stats.skipped == stats.candidates
    assert stats.skip_reasons == {"flow_unknown": 2}
    assert stats.stage_runs["header"] == stats.candidates  # non-candidates are never matched
    assert stats.stage_runs["content"] == 6


def test_event_without_candidates_is_counted():
    evaluator = Evaluator(repository(("alert tcp any any -> any 443", 'content:"x"; ')))
    result = evaluator.evaluate(http())
    assert (result.candidates, result.matches) == (0, ())
    assert (evaluator.stats.events_evaluated, evaluator.stats.events_without_candidates) == (1, 1)
    assert evaluator.stats.stage_runs == {}


def test_disabled_rules_are_never_evaluated():
    evaluator = Evaluator(repository(*RULES, disabled={1, 2}))
    assert [match.rule.sid for match in evaluator.evaluate(http()).matches] == [6]


def test_flow_context_from_tracker_is_used():
    tracker = FlowTracker(TrackerConfig())
    request = make_input("TCP", "10.0.0.5", 52133, "192.168.1.20", 80, payload=b"GET /", flags=("PSH", "ACK"),
                         http="request", tracker=tracker)
    evaluator = Evaluator(repository(("alert tcp any any -> any 80", "flow:to_server; ")))
    assert [match.rule.sid for match in evaluator.evaluate(request).matches] == [1]


def test_stats_export_json():
    evaluator = Evaluator(repository(*RULES))
    evaluator.evaluate(http())
    data = evaluator.stats.to_dict()
    assert data["matches"] == 3 and data["stage_runs"]["header"] == 5
    assert EvaluationStats().to_dict()["events_evaluated"] == 0
    result = evaluator.evaluate(http(number=2)).to_dict()
    assert result["matches"][0]["rule"]["sid"] == 1 and result["matches"][0]["result"]["status"] == "MATCH"
