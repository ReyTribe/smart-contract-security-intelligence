from dataclasses import dataclass, field
from typing import Any


# Final statuses. Only CONFIRMED asserts that the vulnerability exists,
# and only when verification PROVED the specific claim for this contract.
CONFIRMED = "CONFIRMED"
REJECTED = "REJECTED"
UNVERIFIED = "UNVERIFIED"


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
    verification_outcome: str | None = None
