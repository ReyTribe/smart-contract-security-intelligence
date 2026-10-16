from dataclasses import dataclass, field
from typing import Any


@dataclass
class VerificationResult:
    pattern_id: str
    status: str
    test_name: str
    passed: bool
    evidence: list[dict[str, Any]] = field(default_factory=list)
    raw_output: str | None = None
    explanation: str = ""
