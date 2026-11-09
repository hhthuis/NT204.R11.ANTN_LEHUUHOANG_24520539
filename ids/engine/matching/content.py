"""Content stage: find each content pattern in its buffer, in declaration order.

Buffer 'payload' is the full payload bytes from the adapter (never the text
preview). A content without positional modifiers is searched from the start of
the buffer. nocase folds ASCII letters only; positions are byte offsets.
Evidence is the matched span [start, end) of every content.
"""

from ids.engine.matching.stage import StageResult
from ids.engine.models import ContentCondition, ContentMatch, EngineInput, Rule


POSITIONAL = ("offset", "depth", "distance", "within")


def _pending_modifiers(content: ContentCondition) -> list[str]:
    """Interim (Tasks 10–11): positional modifiers are not evaluated yet."""
    return [name for name in POSITIONAL if getattr(content, name) is not None]


def match_content(rule: Rule, engine_input: EngineInput) -> StageResult:
    matches: list[ContentMatch] = []
    pending: list[str] = []
    folded: dict[str, bytes] = {}  # Lower-cased buffers, computed once per call.
    for index, content in enumerate(rule.contents):
        buffer = engine_input.buffers.get(content.buffer)
        if buffer is None:
            return StageResult("skip", code="buffer_unavailable", failed=(content.buffer,),
                               reason=f"content #{index + 1}: buffer '{content.buffer}' is unavailable")
        modifiers = _pending_modifiers(content)
        if modifiers:
            pending.extend(f"content #{index + 1} {name}" for name in modifiers)
            continue
        if content.nocase:
            haystack = folded.setdefault(content.buffer, buffer.lower())
            start = haystack.find(content.pattern.lower())
        else:
            start = buffer.find(content.pattern)
        if start < 0:
            return StageResult("fail", code="content_not_found", failed=(f"content #{index + 1}",),
                               reason=f"content #{index + 1} not found in {content.buffer} ({len(buffer)} bytes)")
        matches.append(ContentMatch(index, content.buffer, start, start + len(content.pattern), content.pattern))
    if pending:
        return StageResult("skip", code="stage_not_implemented", failed=tuple(pending),
                           reason=f"positional modifiers not implemented yet: {', '.join(pending)}")
    return StageResult("pass", check=f"content:{len(matches)}", contents=tuple(matches))
