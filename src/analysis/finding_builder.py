from src.analysis.finding import (
    CONFIRMED,
    REJECTED,
    UNVERIFIED,
    FinalFinding,
)
from src.analysis.models import DetectionResult
from src.verification.models import (
    VerificationOutcome,
    VerificationResult,
)


def build_final_finding(
    detection: DetectionResult,
    verification: VerificationResult,
) -> FinalFinding:
    """
    Combine a static candidate with the verification of its claim.

    CONFIRMED  verification PROVED the claim for this exact contract.
    REJECTED   verification DISPROVED it (protective revert observed).
    UNVERIFIED everything else; the static candidate, its severity and
               confidence are kept so the uncertainty stays visible.
    """

    outcome = verification.outcome

    if outcome is VerificationOutcome.PROVEN:
        status = CONFIRMED
        severity = detection.severity
        explanation = (
            f"{detection.explanation} Verification proved the claim: "
            f"{verification.reason}"
        )

    elif outcome is VerificationOutcome.DISPROVEN:
        status = REJECTED
        severity = None
        explanation = (
            "Static analysis produced a candidate, but verification "
            f"disproved it: {verification.reason}"
        )

    else:
        status = UNVERIFIED
        severity = detection.severity
        explanation = (
            f"{detection.explanation} Not verified "
            f"({outcome.value}): {verification.reason}"
        )

    verification_evidence = [
        {"type": "outcome", "value": outcome.value},
        {"type": "reason", "value": verification.reason},
        {"type": "test", "value": verification.test_id},
        {"type": "tests_run", "value": verification.tests_run},
    ]

    if verification.failure_reason:
        verification_evidence.append(
            {"type": "failure_reason", "value": verification.failure_reason}
        )

    return FinalFinding(
        pattern_id=detection.pattern_id,
        pattern_name=detection.pattern_name,
        status=status,
        severity=severity,
        confidence=detection.confidence,
        static_evidence=detection.evidence,
        verification_evidence=verification_evidence,
        explanation=explanation,
        verification_outcome=outcome.value,
    )
