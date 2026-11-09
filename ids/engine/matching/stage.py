"""Result of one matching stage; the matcher combines them into a MatchResult."""

from dataclasses import dataclass
from typing import Literal

from ids.engine.models import ContentMatch


@dataclass(frozen=True, slots=True)
class StageResult:
    outcome: Literal["pass", "fail", "skip"]  # skip: required data unknown/unavailable.
    check: str | None = None  # Recorded on pass, e.g. "header:reverse".
    code: str | None = None
    failed: tuple[str, ...] = ()
    reason: str | None = None
    contents: tuple[ContentMatch, ...] = ()
