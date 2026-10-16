from src.analysis.patterns.base import SecurityPattern
from src.analysis.patterns.pat_004a_initialization import (
    PAT004AInitializationPattern,
)


def get_security_patterns() -> list[SecurityPattern]:
    """
    Return all currently registered security patterns.

    New patterns should be added here as they are implemented.
    """
    return [
        PAT004AInitializationPattern(),
    ]
