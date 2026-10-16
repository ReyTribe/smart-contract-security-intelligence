from abc import ABC, abstractmethod

from src.analysis.models import DetectionResult
from src.compilation.project_index import ContractInfo, ProjectIndex


class SecurityPattern(ABC):
    """
    Interface for static security patterns. See docs/ADDING_PATTERNS.md.

    A pattern:
    1. Receives one compiled contract plus the project index, which
       resolves inheritance and AST references across the build.
    2. Performs static analysis only and returns a DetectionResult.
    3. Never decides whether the issue is real. A candidate stays a
       hypothesis until verification proves the specific claim.
    """

    pattern_id: str
    pattern_name: str
    category: str
    default_severity: str | None
    description: str
    references: tuple[str, ...] = ()

    def applies_to(self, contract: ContractInfo) -> bool:
        """Cheap pre-filter; by default only deployable contracts."""
        return contract.deployable

    @abstractmethod
    def detect(
        self,
        contract: ContractInfo,
        index: ProjectIndex,
    ) -> DetectionResult:
        """Analyze one contract and return a detection result."""
        raise NotImplementedError

    def not_candidate(self, explanation: str, **signals) -> DetectionResult:
        return DetectionResult(
            pattern_id=self.pattern_id,
            pattern_name=self.pattern_name,
            candidate=False,
            severity=None,
            confidence=0.0,
            signals=signals,
            explanation=explanation,
        )
