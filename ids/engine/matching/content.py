"""Content stage: find every content pattern in its buffer, in declaration order.

Buffer 'payload' is the full payload bytes from the adapter (never the text
preview). nocase folds ASCII letters only; positions are byte offsets and the
whole pattern must lie inside its window:

- absolute content: [offset, offset+depth) from the buffer start;
- relative content (distance/within): [prev_end+distance, prev_end+distance+within)
  where prev_end is the end of the previous content's match (0 for the first).

A relative content may need a later occurrence of an earlier content, so the
search backtracks over occurrences. Failed (content, prev_end) states are
remembered, keeping the search near k·n finds; a step budget is a safety net.
Evidence is the span [start, end) of each content in the chain that succeeded.
"""

from ids.engine.matching.stage import StageResult
from ids.engine.models import ContentCondition, ContentMatch, EngineInput, Rule


MAX_SEARCH_STEPS = 10_000  # Default find() calls per rule evaluation (engine.toml limits.max_search_steps).


class _SearchLimit(Exception):
    pass


def _relative(content: ContentCondition) -> bool:
    return content.distance is not None or content.within is not None


def _window(content: ContentCondition, size: int, prev_end: int = 0) -> tuple[int, int]:
    if _relative(content):
        # Like offset/depth but from prev_end; within counts from the distance point.
        # Computed unclamped, then clamped to the buffer (negative distance: project choice).
        start = prev_end + (content.distance or 0)
        end = size if content.within is None else start + content.within
    else:
        start = content.offset or 0
        end = size if content.depth is None else start + content.depth
    # Both bounds clamped to [0, size]: a negative end would make find() count from the buffer end.
    return max(start, 0), max(min(end, size), 0)


def match_content(rule: Rule, engine_input: EngineInput, max_steps: int | None = None) -> StageResult:
    """max_steps None → MAX_SEARCH_STEPS; exceeding it gives SKIPPED, never a guess."""
    limit = MAX_SEARCH_STEPS if max_steps is None else max_steps
    contents = rule.contents
    haystacks: list[bytes] = []
    needles: list[bytes] = []
    folded: dict[str, bytes] = {}  # Lower-cased buffers, computed once per call.
    for index, content in enumerate(contents):
        buffer = engine_input.buffers.get(content.buffer)
        if buffer is None:
            return StageResult("skip", code="buffer_unavailable", failed=(content.buffer,),
                               reason=f"content #{index + 1}: buffer '{content.buffer}' is unavailable")
        haystacks.append(folded.setdefault(content.buffer, buffer.lower()) if content.nocase else buffer)
        needles.append(content.pattern.lower() if content.nocase else content.pattern)

    # Pre-pass: a definitely missing content decides NO_MATCH before any costly search.
    for index, content in enumerate(contents):
        low, high = (0, len(haystacks[index])) if _relative(content) else _window(content, len(haystacks[index]))
        if haystacks[index].find(needles[index], low, high) < 0:
            return StageResult("fail", code="content_not_found", failed=(f"content #{index + 1}",),
                               reason=f"content #{index + 1} not found in {content.buffer}[{low}:{high}]")

    failed_states: set[tuple[int, int | None]] = set()
    steps = 0
    deepest = 0

    def find(index: int, start: int, end: int) -> int:
        nonlocal steps
        steps += 1
        if steps > limit:
            raise _SearchLimit
        return haystacks[index].find(needles[index], start, end)

    def search(index: int, prev_end: int) -> list[ContentMatch] | None:
        nonlocal deepest
        if index == len(contents):
            return []
        content = contents[index]
        state = (index, prev_end if _relative(content) else None)  # Absolute windows ignore prev_end.
        if state in failed_states:
            return None
        low, high = _window(content, len(haystacks[index]), prev_end)
        retry = index + 1 < len(contents) and _relative(contents[index + 1])
        position = find(index, low, high)
        if position < 0:
            deepest = max(deepest, index)
        while position >= 0:
            end = position + len(needles[index])
            rest = search(index + 1, end)
            if rest is not None:
                return [ContentMatch(index, content.buffer, position, end, content.pattern), *rest]
            if not retry:
                break  # The next content does not depend on this position.
            position = find(index, position + 1, high)
        failed_states.add(state)
        return None

    try:
        chain = search(0, 0)
    except _SearchLimit:
        return StageResult("skip", code="search_limit_exceeded",
                           reason=f"content search exceeded {limit} steps")
    if chain is None:
        return StageResult("fail", code="content_not_found", failed=(f"content #{deepest + 1}",),
                           reason=f"no occurrence of content #{deepest + 1} fits its relative window")
    return StageResult("pass", check=f"content:{len(chain)}", contents=tuple(chain))
