"""Rule Evaluation Engine: evaluate one event against its candidate rules.

For each EngineInput: ask the repository for candidates, run the matcher on
every candidate and keep **all** matches (no stop at the first one). Counters
make the work measurable. Nothing is printed or written here; Detection Events
are built from the returned matches by detection.py.
"""

from collections import Counter
from dataclasses import dataclass, field

from ids.engine.matching.matcher import match_rule
from ids.engine.models import EngineInput, JsonModel, MatchResult, MatchStatus, Rule
from ids.engine.repository import RuleRepository


@dataclass(frozen=True, slots=True)
class RuleMatch(JsonModel):
    rule: Rule
    result: MatchResult


@dataclass(frozen=True, slots=True)
class EvaluationResult(JsonModel):
    """Outcome for one event; matches and skipped keep candidate (load) order."""
    candidates: int
    matches: tuple[RuleMatch, ...] = ()
    skipped: tuple[MatchResult, ...] = ()  # Undecided rules, kept for diagnostics.
    no_matches: int = 0


@dataclass(slots=True)
class EvaluationStats(JsonModel):
    """Running totals over all evaluated events.

    events_evaluated  EngineInputs given to evaluate() (rejected adapter input never arrives here)
    events_matched    events with at least one MATCH
    candidates        sum over events of candidate rules checked (one rule counts once per event)
    matches           MATCH results = Detection Events to generate (one event may add several)
    stage_runs        how often each matcher stage actually ran
    skip_reasons      SKIPPED results by reason code
    """
    events_evaluated: int = 0
    events_without_candidates: int = 0
    events_matched: int = 0
    candidates: int = 0
    matches: int = 0
    no_matches: int = 0
    skipped: int = 0
    stage_runs: dict[str, int] = field(default_factory=dict)
    skip_reasons: dict[str, int] = field(default_factory=dict)


class Evaluator:
    def __init__(self, repository: RuleRepository, max_search_steps: int | None = None):
        self.repository = repository
        self.max_search_steps = max_search_steps
        self.stats = EvaluationStats()
        self._stage_runs: Counter = Counter()
        self._skip_reasons: Counter = Counter()

    def evaluate(self, engine_input: EngineInput) -> EvaluationResult:
        candidates = self.repository.candidates_for(engine_input)
        matches, skipped, no_matches = [], [], 0
        for rule in candidates:
            result = match_rule(rule, engine_input, self._stage_runs, max_search_steps=self.max_search_steps)
            if result.status is MatchStatus.MATCH:
                matches.append(RuleMatch(rule, result))
            elif result.status is MatchStatus.SKIPPED:
                skipped.append(result)
                self._skip_reasons[result.code] += 1
            else:
                no_matches += 1

        stats = self.stats
        stats.events_evaluated += 1
        stats.events_without_candidates += not candidates
        stats.events_matched += bool(matches)
        stats.candidates += len(candidates)
        stats.matches += len(matches)
        stats.no_matches += no_matches
        stats.skipped += len(skipped)
        stats.stage_runs = dict(self._stage_runs)
        stats.skip_reasons = dict(self._skip_reasons)
        return EvaluationResult(len(candidates), tuple(matches), tuple(skipped), no_matches)
