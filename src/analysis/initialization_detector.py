from dataclasses import dataclass


@dataclass
class DetectionResult:
    pattern_id: str
    pattern_name: str
    severity: str
    confidence: float
    is_candidate: bool
    signals: list[str]
    explanation: str


def detect_unprotected_implementation_initialization(
    source: str,
) -> DetectionResult:
    """
    Detect a candidate for PAT-004A:
    Unprotected implementation initialization.

    This is intentionally a heuristic, not a definitive vulnerability
    declaration.

    Expected vulnerable shape:

        contract X is Initializable, UUPSUpgradeable {
            function initialize(...) external initializer {
                ...
            }
        }

    without:

        constructor() {
            _disableInitializers();
        }
    """

    signals: list[str] = []

    has_initializable = "Initializable" in source
    has_uups = "UUPSUpgradeable" in source
    has_initializer = "initializer" in source

    has_constructor = "constructor" in source
    has_disable_initializers = "_disableInitializers" in source

    if has_initializable:
        signals.append("Initializable inheritance detected")

    if has_uups:
        signals.append("UUPSUpgradeable inheritance detected")

    if has_initializer:
        signals.append("initializer modifier/function detected")

    if has_constructor:
        signals.append("constructor detected")
    else:
        signals.append("no constructor detected")

    if has_disable_initializers:
        signals.append("_disableInitializers() detected")
    else:
        signals.append("_disableInitializers() not detected")

    candidate = (
        has_initializable
        and has_uups
        and has_initializer
        and not has_disable_initializers
    )

    if candidate:
        return DetectionResult(
            pattern_id="PAT-004A",
            pattern_name="Unprotected implementation initialization",
            severity="L",
            confidence=0.90,
            is_candidate=True,
            signals=signals,
            explanation=(
                "The contract appears to be an upgradeable implementation "
                "using Initializable and UUPSUpgradeable, but no "
                "_disableInitializers() call was detected. The implementation "
                "may therefore remain directly initializable."
            ),
        )

    return DetectionResult(
        pattern_id="PAT-004A",
        pattern_name="Unprotected implementation initialization",
        severity="L",
        confidence=0.00,
        is_candidate=False,
        signals=signals,
        explanation=(
            "The heuristic did not find the required combination of "
            "upgradeable implementation signals and a missing "
            "_disableInitializers() call."
        ),
    )
