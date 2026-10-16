from src.analysis.patterns.base import SecurityPattern
from src.analysis.patterns.pat_004a_initialization import (
    PAT004AInitializationPattern,
)


# Every pattern the scanner runs. Add new pattern instances here; see
# docs/ADDING_PATTERNS.md.
_PATTERNS: tuple[SecurityPattern, ...] = (
    PAT004AInitializationPattern(),
)


def get_security_patterns() -> list[SecurityPattern]:
    """Return all registered patterns, rejecting duplicate ids."""

    seen: set[str] = set()

    for pattern in _PATTERNS:
        if pattern.pattern_id in seen:
            raise ValueError(f"Duplicate pattern id: {pattern.pattern_id}")
        seen.add(pattern.pattern_id)

    return list(_PATTERNS)


def get_pattern(pattern_id: str) -> SecurityPattern:
    for pattern in get_security_patterns():
        if pattern.pattern_id == pattern_id:
            return pattern
    raise KeyError(f"Unknown pattern id: {pattern_id}")
