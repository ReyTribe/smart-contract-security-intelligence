from abc import ABC, abstractmethod

from src.analysis.models import DetectionResult


class SecurityPattern(ABC):
    """
    Base interface for AST-based smart-contract security patterns.

    Each pattern:
    1. Receives a compiled Solidity contract AST.
    2. Performs static security analysis.
    3. Returns a DetectionResult.
    4. Does not perform dynamic verification itself.
    """

    pattern_id: str
    pattern_name: str

    @abstractmethod
    def detect(self, contract) -> DetectionResult:
        """
        Analyze one Solidity contract and return a detection result.
        """
        raise NotImplementedError
