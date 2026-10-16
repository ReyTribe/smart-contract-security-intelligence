from src.analysis.finding import FinalFinding
from src.analysis.models import DetectionResult


def build_final_finding(
    detection: DetectionResult,
    verification: dict,
) -> FinalFinding:
    """
    Combine static detection and dynamic verification
    into one final security finding.
    """

    verification_status = verification.get(
        "status",
        "INCONCLUSIVE",
    )

    if verification_status == "CONFIRMED":
        final_status = "CONFIRMED"
        explanation = (
            f"{detection.explanation} "
            f"Dynamic verification confirmed the security issue: "
            f"{verification.get('explanation', '')}"
        )

    elif verification_status == "REJECTED":
        final_status = "REJECTED"
        explanation = (
            "Static analysis produced a candidate, but dynamic "
            "verification did not reproduce the expected attack."
        )

    else:
        final_status = "INCONCLUSIVE"
        explanation = (
            "Static analysis produced a candidate, but dynamic "
            "verification did not provide enough evidence to confirm "
            "or reject the issue."
        )

    verification_evidence = [
        {
            "type": "vulnerable_attack_proven",
            "value": verification.get(
                "vulnerable_attack_proven",
                False,
            ),
        },
        {
            "type": "safe_protection_proven",
            "value": verification.get(
                "safe_protection_proven",
                False,
            ),
        },
        {
            "type": "vulnerable_test",
            "value": verification.get(
                "vulnerable_test",
            ),
        },
        {
            "type": "safe_test",
            "value": verification.get(
                "safe_test",
            ),
        },
    ]

    return FinalFinding(
        pattern_id=detection.pattern_id,
        pattern_name=detection.pattern_name,
        status=final_status,
        severity=(
            detection.severity
            if final_status == "CONFIRMED"
            else None
        ),
        confidence=(
            detection.confidence
            if final_status == "CONFIRMED"
            else 0.0
        ),
        static_evidence=detection.evidence,
        verification_evidence=verification_evidence,
        explanation=explanation,
    )
