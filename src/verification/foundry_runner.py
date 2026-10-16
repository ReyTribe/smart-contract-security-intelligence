import json
import re
import subprocess
from pathlib import Path

from src.verification.models import (
    VerificationOutcome,
    VerificationResult,
)
from src.verification.specifications import VerificationSpecification


DEFAULT_TIMEOUT_SECONDS = 600
RAW_OUTPUT_LIMIT = 4000


def _trim(text: str | None) -> str | None:
    if text is None or len(text) <= RAW_OUTPUT_LIMIT:
        return text
    return text[:RAW_OUTPUT_LIMIT] + "\n... [truncated]"


def _error(
    specification: VerificationSpecification,
    reason: str,
    raw_output: str | None = None,
    tests_run: int = 0,
) -> VerificationResult:
    return VerificationResult(
        pattern_id=specification.pattern_id,
        outcome=VerificationOutcome.ERROR,
        reason=reason,
        test_id=specification.test_id,
        tests_run=tests_run,
        raw_output=_trim(raw_output),
    )


def build_command(
    project_path: str,
    specification: VerificationSpecification,
    build_dir: Path | None = None,
) -> list[str]:
    # Writing out/ and cache/ to build_dir keeps the target project clean.
    build_args = (
        ["--out", str(build_dir / "out"), "--cache-path", str(build_dir / "cache")]
        if build_dir is not None
        else []
    )

    # forge matches --match-test against the full signature, e.g.
    # "test_x()", so the anchor ends at the opening parenthesis.
    return [
        "forge",
        "test",
        "--root",
        str(Path(project_path)),
        "--match-path",
        specification.test_path,
        "--match-contract",
        f"^{re.escape(specification.test_contract)}$",
        "--match-test",
        f"^{re.escape(specification.test_name)}\\(",
        "--json",
        *build_args,
    ]


def interpret_forge_json(
    stdout: str,
    returncode: int,
    stderr: str,
    specification: VerificationSpecification,
) -> VerificationResult:
    """
    Turn forge's JSON report into an outcome for one specification.

    Anything other than exactly one result for exactly the designated
    test is an ERROR, never a pass.
    """

    raw_output = stdout + stderr

    try:
        report = json.loads(stdout)
    except json.JSONDecodeError:
        if returncode != 0:
            reason = (
                f"forge exited with code {returncode} without a JSON "
                "report (compilation or setup failure)."
            )
        else:
            reason = (
                "forge produced no JSON report; most likely no test "
                "matched the specification."
            )
        return _error(specification, reason, raw_output)

    if not isinstance(report, dict):
        return _error(specification, "forge JSON report is not an object.", raw_output)

    results = []

    for suite_name, suite in report.items():
        test_results = suite.get("test_results") if isinstance(suite, dict) else None

        if not isinstance(test_results, dict):
            return _error(
                specification,
                f"Suite {suite_name!r} has no test_results mapping.",
                raw_output,
            )

        for signature, result in test_results.items():
            results.append((suite_name, signature, result))

    if not results:
        return _error(specification, "The JSON report contains zero tests.", raw_output)

    if len(results) != 1:
        found = [f"{suite}::{signature}" for suite, signature, _ in results]
        return _error(
            specification,
            f"Expected exactly one test result, got {len(results)}: {found}",
            raw_output,
            tests_run=len(results),
        )

    suite_name, signature, result = results[0]
    expected_suite = f"{specification.test_path}:{specification.test_contract}"

    if (
        suite_name != expected_suite
        or not signature.startswith(f"{specification.test_name}(")
    ):
        return _error(
            specification,
            f"Unexpected test ran: {suite_name}::{signature}",
            raw_output,
            tests_run=1,
        )

    status = result.get("status") if isinstance(result, dict) else None
    failure_reason = result.get("reason") if isinstance(result, dict) else None

    if status == "Success":
        if returncode != 0:
            return _error(
                specification,
                f"Test reported Success but forge exited with code {returncode}.",
                raw_output,
                tests_run=1,
            )

        return VerificationResult(
            pattern_id=specification.pattern_id,
            outcome=VerificationOutcome.PROVEN,
            reason=f"Exploit test passed. Claim: {specification.claim}",
            test_id=specification.test_id,
            tests_run=1,
            raw_output=_trim(raw_output),
        )

    if status == "Failure":
        if failure_reason and any(
            marker in failure_reason
            for marker in specification.protective_reverts
        ):
            outcome = VerificationOutcome.DISPROVEN
            reason = (
                "Exploit test failed with a protective revert "
                f"({failure_reason}); the claim does not hold."
            )
        else:
            outcome = VerificationOutcome.INCONCLUSIVE
            reason = (
                "Exploit test failed for a reason the specification does "
                f"not recognise as protection: {failure_reason!r}"
            )

        return VerificationResult(
            pattern_id=specification.pattern_id,
            outcome=outcome,
            reason=reason,
            test_id=specification.test_id,
            tests_run=1,
            failure_reason=failure_reason,
            raw_output=_trim(raw_output),
        )

    return VerificationResult(
        pattern_id=specification.pattern_id,
        outcome=VerificationOutcome.INCONCLUSIVE,
        reason=f"Test finished with status {status!r}.",
        test_id=specification.test_id,
        tests_run=1,
        failure_reason=failure_reason,
        raw_output=_trim(raw_output),
    )


def run_specification(
    project_path: str,
    specification: VerificationSpecification,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    build_dir: Path | None = None,
) -> VerificationResult:
    command = build_command(project_path, specification, build_dir)

    try:
        completed = subprocess.run(
            command,
            cwd=Path(project_path),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        return _error(specification, "The forge executable was not found on PATH.")
    except subprocess.TimeoutExpired:
        return _error(specification, f"forge test timed out after {timeout} seconds.")
    except OSError as exc:
        return _error(specification, f"Could not start forge: {exc}")

    return interpret_forge_json(
        completed.stdout,
        completed.returncode,
        completed.stderr,
        specification,
    )


def not_run(pattern_id: str, reason: str) -> VerificationResult:
    return VerificationResult(
        pattern_id=pattern_id,
        outcome=VerificationOutcome.NOT_RUN,
        reason=reason,
    )
