"""Run the matching stages for one rule and combine them into a MatchResult.

Order: header → (flow → flags/dsize → content, added in Tasks 08–12).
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
from ids.engine.matching.stage import StageResult
from ids.engine.models import EngineInput, MatchResult, MatchStatus, Rule


# (stage name, applies to rule?, stage function). Later tasks append stages here.
STAGES: tuple[tuple[str, Callable[[Rule], bool], Callable[[Rule, EngineInput], StageResult]], ...] = (
    ("header", lambda rule: True, match_header),
    ("flow", lambda rule: rule.flow is not None, match_flow),
    ("content", lambda rule: bool(rule.contents), match_content),  # Task 12 inserts flags/dsize before it.
)
# Rule condition → stage that evaluates it.
CONDITION_STAGES = {"contents": "content", "flow": "flow", "flags": "packet", "dsize": "packet"}


def _pending(rule: Rule) -> list[str]:
    """Interim guard (removed in Task 12): conditions whose stage does not exist yet."""
    available = {name for name, _, _ in STAGES}
    return [condition for condition, stage in CONDITION_STAGES.items()
            if getattr(rule, condition) and stage not in available]


def match_rule(rule: Rule, engine_input: EngineInput, calls: Counter | None = None) -> MatchResult:
    """calls, if given, counts how often each stage actually ran (evidence/metrics)."""
    checks: list[str] = []
    contents = []
    skipped: tuple[str, StageResult] | None = None
    for name, applies, stage in STAGES:
        if not applies(rule):
            continue
        if calls is not None:
            calls[name] += 1
        result = stage(rule, engine_input)
        if result.outcome == "fail":
            return MatchResult(rule.sid, rule.rev, MatchStatus.NO_MATCH, checks=tuple(checks), reason=result.reason,
                               stage=name, code=result.code, failed=result.failed)
        if result.outcome == "skip":
            skipped = skipped or (name, result)
            continue
        if result.check:
            checks.append(result.check)
        contents.extend(result.contents)
    pending = _pending(rule)
    if skipped is None and pending:
        skipped = ("pending", StageResult("skip", code="stage_not_implemented", failed=tuple(pending),
                                          reason=f"no stage implemented yet for: {', '.join(pending)}"))
    if skipped is not None:
        name, result = skipped
        return MatchResult(rule.sid, rule.rev, MatchStatus.SKIPPED, checks=tuple(checks), reason=result.reason,
                           stage=name, code=result.code, failed=result.failed)
    return MatchResult(rule.sid, rule.rev, MatchStatus.MATCH, tuple(contents), tuple(checks))
