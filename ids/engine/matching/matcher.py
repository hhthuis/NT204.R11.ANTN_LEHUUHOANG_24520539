"""Run the matching stages for one rule and combine them into a MatchResult.

Order: header → flow → packet (flags/dsize) → content, cheapest first.
- Header failure stops at once; no later stage runs.
- Any later definite failure gives NO_MATCH, even if an earlier stage was
  skipped: a known mismatch beats unknown data.
- Otherwise a skipped stage gives SKIPPED with the first skip reason.
The matcher only returns results and evidence; it never prints alerts.
"""

from collections import Counter
from collections.abc import Callable

from ids.engine.matching.content import match_content
from ids.engine.matching.flow import match_flow
from ids.engine.matching.header import match_header
from ids.engine.matching.packet import match_packet
from ids.engine.matching.stage import StageResult
from ids.engine.models import EngineInput, MatchResult, MatchStatus, Rule


# (stage name, applies to rule?, stage function).
STAGES: tuple[tuple[str, Callable[[Rule], bool], Callable[[Rule, EngineInput], StageResult]], ...] = (
    ("header", lambda rule: True, match_header),
    ("flow", lambda rule: rule.flow is not None, match_flow),
    ("packet", lambda rule: rule.flags is not None or rule.dsize is not None, match_packet),
    ("content", lambda rule: bool(rule.contents), match_content),
)


def match_rule(rule: Rule, engine_input: EngineInput, calls: Counter | None = None, *,
               max_search_steps: int | None = None) -> MatchResult:
    """calls, if given, counts how often each stage actually ran (evidence/metrics).

    max_search_steps limits the content search (None → content.MAX_SEARCH_STEPS).
    """
    options = {"content": {"max_steps": max_search_steps}} if max_search_steps is not None else {}
    checks: list[str] = []
    contents = []
    skipped: tuple[str, StageResult] | None = None
    for name, applies, stage in STAGES:
        if not applies(rule):
            continue
        if calls is not None:
            calls[name] += 1
        result = stage(rule, engine_input, **options.get(name, {}))
        if result.outcome == "fail":
            return MatchResult(rule.sid, rule.rev, MatchStatus.NO_MATCH, checks=tuple(checks), reason=result.reason,
                               stage=name, code=result.code, failed=result.failed)
        if result.outcome == "skip":
            skipped = skipped or (name, result)
            continue
        if result.check:
            checks.append(result.check)
        contents.extend(result.contents)
    if skipped is not None:
        name, result = skipped
        return MatchResult(rule.sid, rule.rev, MatchStatus.SKIPPED, checks=tuple(checks), reason=result.reason,
                           stage=name, code=result.code, failed=result.failed)
    return MatchResult(rule.sid, rule.rev, MatchStatus.MATCH, tuple(contents), tuple(checks))
