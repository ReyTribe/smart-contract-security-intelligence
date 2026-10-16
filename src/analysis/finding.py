from dataclasses import dataclass, field
from typing import Any


@dataclass
class FinalFinding:
    pattern_id: str
    pattern_name: str
    status: str
    severity: str | None = None
    confidence: float = 0.0
    static_evidence: list[dict[str, Any]] = field(default_factory=list)
    verification_evidence: list[dict[str, Any]] = field(default_factory=list)
    explanation: str = ""
