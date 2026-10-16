from dataclasses import dataclass
from enum import Enum


class VerificationOutcome(str, Enum):
    """
    What a verification run established about one specific claim.

    PROVEN        The designated test ran and its assertions about the
                  claimed security property held.
    DISPROVEN     The designated test ran and failed with a revert that
                  the specification names as the protective behavior.
    INCONCLUSIVE  The designated test ran but failed for another reason.
    ERROR         The test could not be run or its result could not be
                  interpreted (missing forge, compile error, malformed
                  output, zero or unexpected tests, timeout).
    NOT_RUN       No verification test is bound to the flagged contract.
    """

    PROVEN = "PROVEN"
    DISPROVEN = "DISPROVEN"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"
    NOT_RUN = "NOT_RUN"


@dataclass
class VerificationResult:
    pattern_id: str
    outcome: VerificationOutcome
    reason: str
    test_id: str | None = None
    tests_run: int = 0
    failure_reason: str | None = None
    raw_output: str | None = None

    @property
    def proven(self) -> bool:
        return self.outcome is VerificationOutcome.PROVEN
