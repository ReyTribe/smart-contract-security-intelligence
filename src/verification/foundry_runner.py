from pathlib import Path
import subprocess

from src.verification.models import VerificationResult
from src.verification.specifications import VerificationSpecification


def run_foundry_test(
    project_path: str,
    test_name: str,
    pattern_id: str,
) -> VerificationResult:
    project = Path(project_path)

    command = [
        "forge",
        "test",
        "--match-test",
        test_name,
        "-vv",
    ]

    result = subprocess.run(
        command,
        cwd=project,
        capture_output=True,
        text=True,
    )

    output = result.stdout + result.stderr
    passed = result.returncode == 0

    if passed:
        status = "passed"
        explanation = (
            "The Foundry verification test completed successfully."
        )
    else:
        status = "failed"
        explanation = (
            "The Foundry verification test failed or encountered "
            "an execution error."
        )

    return VerificationResult(
        pattern_id=pattern_id,
        status=status,
        test_name=test_name,
        passed=passed,
        raw_output=output,
        explanation=explanation,
    )


def interpret_initialization_verification(
    vulnerable_result: VerificationResult,
    safe_result: VerificationResult,
) -> dict:
    vulnerable_attack_proven = vulnerable_result.passed
    safe_protection_proven = safe_result.passed

    if vulnerable_attack_proven and safe_protection_proven:
        status = "CONFIRMED"
        explanation = (
            "The vulnerable implementation allowed the attacker to "
            "initialize the implementation, while the safe implementation "
            "successfully blocked the same attack."
        )

    elif vulnerable_attack_proven and not safe_protection_proven:
        status = "INCONCLUSIVE"
        explanation = (
            "The vulnerable implementation allowed the attack, but the "
            "safe implementation did not successfully demonstrate the "
            "expected protection."
        )

    elif not vulnerable_attack_proven and safe_protection_proven:
        status = "REJECTED"
        explanation = (
            "The vulnerable implementation did not demonstrate the "
            "expected attack, while the safe implementation blocked it."
        )

    else:
        status = "INCONCLUSIVE"
        explanation = (
            "Neither side produced sufficient verification evidence."
        )

    return {
        "pattern_id": vulnerable_result.pattern_id,
        "status": status,
        "vulnerable_attack_proven": vulnerable_attack_proven,
        "safe_protection_proven": safe_protection_proven,
        "vulnerable_test": vulnerable_result.test_name,
        "safe_test": safe_result.test_name,
        "explanation": explanation,
    }


def verify_with_specification(
    project_path: str,
    specification: VerificationSpecification,
) -> dict:
    vulnerable_result = run_foundry_test(
        project_path,
        specification.vulnerable_test,
        specification.pattern_id,
    )

    safe_result = run_foundry_test(
        project_path,
        specification.safe_test,
        specification.pattern_id,
    )

    return interpret_initialization_verification(
        vulnerable_result,
        safe_result,
    )
