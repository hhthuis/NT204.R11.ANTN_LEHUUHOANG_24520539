"""Rule Loader: read .rules files into logical rule texts with their source.

No syntax checking here; the Parser & Validator decides valid, invalid or
unsupported. Only blank lines and whole-line '#' comments are dropped, so
lines such as include/var still reach the parser and get reported there.
Problems become issues and loading continues with the next line or file.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ids.engine.config import LimitsConfig, RuleFile
from ids.engine.models import JsonModel


@dataclass(frozen=True, slots=True)
class RuleText(JsonModel):
    text: str
    source_file: str
    source_line: int  # First physical line of a continued rule.


@dataclass(frozen=True, slots=True)
class LoadIssue(JsonModel):
    """Same shape as later parse/validate reasons so reports can be merged."""
    code: str
    message: str
    source_file: str | None = None
    source_line: int | None = None


@dataclass(frozen=True, slots=True)
class LoadReport(JsonModel):
    rules: tuple[RuleText, ...]  # Configured file order, then line order.
    issues: tuple[LoadIssue, ...]
    files_loaded: tuple[str, ...]
    files_disabled: tuple[str, ...]
    files_failed: tuple[str, ...]
    comment_lines: int
    blank_lines: int
    truncated: bool  # max_rules reached; later rules were not loaded.


class _FileTooLarge(Exception):
    pass


class _RuleLimitReached(Exception):
    pass


def _read(path: Path, limit: int) -> bytes:
    """Bound the read itself, not only a stat that may change before reading."""
    if not path.exists():
        raise FileNotFoundError("file not found")
    if not path.is_file():
        raise OSError("not a regular file")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise _FileTooLarge
    return data


class _Collector:
    def __init__(self, limits: LimitsConfig):
        self.limits = limits
        self.rules: list[RuleText] = []
        self.issues: list[LoadIssue] = []
        self.comment_lines = 0
        self.blank_lines = 0

    def issue(self, code: str, message: str, source: str | None = None, line: int | None = None) -> None:
        self.issues.append(LoadIssue(code, message, source, line))

    def emit(self, text: str, source: str, line: int) -> None:
        if len(text.encode("utf-8")) > self.limits.max_rule_bytes:
            self.issue("rule_too_long", f"Rule exceeds {self.limits.max_rule_bytes} bytes and was skipped", source, line)
            return
        if len(self.rules) >= self.limits.max_rules:
            self.issue("rule_limit_reached", f"Limit of {self.limits.max_rules} rules reached; later rules were not loaded", source, line)
            raise _RuleLimitReached
        self.rules.append(RuleText(text, source, line))

    def lines(self, data: bytes, source: str) -> None:
        """Comments are decided before continuation: '# ... \\' never absorbs a rule."""
        physical = data.split(b"\n")
        if physical and physical[-1] == b"":
            physical.pop()
        parts: list[str] | None = None
        start = 0
        for number, raw in enumerate(physical, start=1):
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                if parts is not None:
                    self.issue("unterminated_continuation", "Continued rule broken by an undecodable line", source, start)
                    parts = None
                self.issue("line_decode_error", "Line is not valid UTF-8 and was skipped", source, number)
                continue
            if number == 1:
                line = line.removeprefix("﻿")
            stripped = line.strip()  # Also removes the '\r' of CRLF files.
            if not stripped or stripped.startswith("#"):
                if parts is not None:
                    self.issue("unterminated_continuation", "Continued rule ends at a blank or comment line", source, start)
                    parts = None
                if stripped:
                    self.comment_lines += 1
                else:
                    self.blank_lines += 1
                continue
            if parts is None:
                parts, start = [], number
            if stripped.endswith("\\"):
                parts.append(stripped[:-1].strip())
                continue
            parts.append(stripped)
            self.emit(" ".join(part for part in parts if part), source, start)
            parts = None
        if parts is not None:
            self.issue("unterminated_continuation", "Continued rule ends at end of file", source, start)


def load_rules(files: Iterable[RuleFile], limits: LimitsConfig | None = None) -> LoadReport:
    """Load enabled files in order; one bad file or line does not stop the rest."""
    collector = _Collector(limits or LimitsConfig())
    loaded, disabled, failed = [], [], []
    seen = set()
    truncated = False
    for rule_file in files:
        source = str(rule_file.path)
        if not rule_file.enabled:
            disabled.append(source)
            continue
        try:
            key = rule_file.path.resolve()
        except (OSError, RuntimeError):
            key = rule_file.path.absolute()
        if key in seen:
            collector.issue("duplicate_file", "Rule file already loaded; duplicate entry skipped", source)
            continue
        seen.add(key)
        try:
            data = _read(rule_file.path, collector.limits.max_file_bytes)
        except _FileTooLarge:
            collector.issue("file_too_large", f"File exceeds {collector.limits.max_file_bytes} bytes and was skipped", source)
            failed.append(source)
            continue
        except OSError as error:
            collector.issue("file_unreadable", f"Cannot read rule file: {error.strerror or error}", source)
            failed.append(source)
            continue
        loaded.append(source)
        try:
            collector.lines(data, source)
        except _RuleLimitReached:
            truncated = True
            break
    return LoadReport(
        tuple(collector.rules), tuple(collector.issues), tuple(loaded), tuple(disabled),
        tuple(failed), collector.comment_lines, collector.blank_lines, truncated,
    )
