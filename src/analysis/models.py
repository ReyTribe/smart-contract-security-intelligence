from dataclasses import dataclass, field
from typing import Any


@dataclass
class DetectionResult:
    pattern_id: str
    pattern_name: str
    candidate: bool
    severity: str | None
    confidence: float
    signals: dict[str, Any] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    explanation: str = ""
    verification_strategy: str | None = None
