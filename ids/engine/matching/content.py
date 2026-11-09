"""Content stage: find each content pattern in its buffer, in declaration order.

Buffer 'payload' is the full payload bytes from the adapter (never the text
preview). An absolute content is searched in the window [offset, offset+depth)
counted from the start of the buffer (no offset → 0, no depth → buffer end);
the whole pattern must lie inside the window. nocase folds ASCII letters only;
positions are byte offsets. Evidence is the matched span [start, end).
"""

from ids.engine.matching.stage import StageResult
from ids.engine.models import ContentCondition, ContentMatch, EngineInput, Rule


RELATIVE = ("distance", "within")


def _pending_modifiers(content: ContentCondition) -> list[str]:
    """Interim (Task 11): relative modifiers are not evaluated yet."""
    return [name for name in RELATIVE if getattr(content, name) is not None]


def _window(content: ContentCondition, size: int) -> tuple[int, int]:
    """Absolute search window; depth counts from offset (Snort offset/depth)."""
    start = content.offset or 0
    end = size if content.depth is None else min(size, start + content.depth)
    return start, end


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
        low, high = _window(content, len(buffer))
        if content.nocase:
            haystack = folded.setdefault(content.buffer, buffer.lower())
            start = haystack.find(content.pattern.lower(), low, high)
        else:
            start = buffer.find(content.pattern, low, high)
        if start < 0:
            return StageResult("fail", code="content_not_found", failed=(f"content #{index + 1}",),
                               reason=f"content #{index + 1} not found in {content.buffer}[{low}:{high}] "
                                      f"({len(buffer)} bytes)")
        matches.append(ContentMatch(index, content.buffer, start, start + len(content.pattern), content.pattern))
    if pending:
        return StageResult("skip", code="stage_not_implemented", failed=tuple(pending),
                           reason=f"positional modifiers not implemented yet: {', '.join(pending)}")
    return StageResult("pass", check=f"content:{len(matches)}", contents=tuple(matches))
