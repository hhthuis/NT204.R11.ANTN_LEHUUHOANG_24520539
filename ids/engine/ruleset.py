"""Prepare the rules for one detection run: config → loader → parser → repository.

Operational failures stop the run before any output is opened (scope §5):
no enabled rule file, a rule file that cannot be read, or a partial load at
max_rules. Problems with individual rules (invalid/unsupported, bad lines,
duplicate SIDs) are warnings: those rules are not activated, the rest run.
"""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path

from ids.engine.config import EngineConfig, RuleFile
from ids.engine.loader import LoadReport, load_rules
from ids.engine.models import RuleParseResult, RuleStatus
from ids.engine.parser import parse_rule
from ids.engine.repository import RuleRepository


FILE_FAILURES = {"file_unreadable", "file_too_large"}


class RuleSetError(ValueError):
    """The rule set cannot be trusted; detection must not start."""


@dataclass(frozen=True)
class RuleSet:
    config: EngineConfig
    load: LoadReport
    results: tuple[RuleParseResult, ...]
    repository: RuleRepository

    def warnings(self) -> Iterator[str]:
        """One line per load issue, rule not activated and repository issue."""
        for issue in self.load.issues:
            yield f"{issue.source_file}:{issue.source_line or '-'}: {issue.code}: {issue.message}"
        for result in self.results:
            if result.status is not RuleStatus.VALID:
                codes = ", ".join(f"{reason.code}({reason.keyword})" if reason.keyword else reason.code
                                  for reason in result.reasons)
                yield f"{result.source_file}:{result.source_line}: {result.status.value} sid={result.sid}: {codes}"
        for issue in self.repository.report.issues:
            yield f"{issue.source_file or '-'}:{issue.source_line or '-'}: {issue.code}: {issue.message}"

    def report_rows(self) -> Iterator[dict]:
        """JSON rows for --rules-report: every parsed rule, every issue and a summary."""
        for issue in self.load.issues:
            yield {"kind": "load_issue", **issue.to_dict()}
        for result in self.results:
            yield {"kind": "rule", "status": result.status.value, "sid": result.sid, "rev": result.rev,
                   "source_file": result.source_file, "source_line": result.source_line,
                   "reasons": [reason.to_dict() for reason in result.reasons]}
        for issue in self.repository.report.issues:
            yield {"kind": "repository_issue", **issue.to_dict()}
        yield {"kind": "summary", "files_loaded": list(self.load.files_loaded),
               "files_disabled": list(self.load.files_disabled),
               **{key: value for key, value in self.repository.report.to_dict().items() if key != "issues"}}


def build_ruleset(config: EngineConfig, extra_files: Iterable[str | Path] = ()) -> RuleSet:
    """extra_files (from --rules) are CWD-relative and loaded after the config's files."""
    files = list(config.rules.files) + [RuleFile(Path(path)) for path in extra_files]
    if not any(rule_file.enabled for rule_file in files):
        raise RuleSetError("No enabled rule file: give --rules or enable a file in the engine configuration")
    config = replace(config, rules=replace(config.rules, files=tuple(files)))
    load = load_rules(config.rules.files, config.limits)
    failed = [issue for issue in load.issues if issue.code in FILE_FAILURES]
    if failed:
        raise RuleSetError("; ".join(f"{issue.source_file}: {issue.message}" for issue in failed))
    if load.truncated:
        raise RuleSetError(f"Rule limit max_rules={config.limits.max_rules} reached; the rule set would be partial")
    results = tuple(parse_rule(rule, config.limits) for rule in load.rules)
    return RuleSet(config, load, results, RuleRepository(results, config.rules.disabled_sids))
