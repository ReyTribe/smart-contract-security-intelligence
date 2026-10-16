from pathlib import Path
import json

from src.analysis.models import DetectionResult
from src.analysis.semantic_analyzer import analyze_contract, get_contract, load_ast


PATTERN_ID = "PAT-004A"
PATTERN_NAME = "Unprotected implementation initialization"


def detect_pattern(contract) -> DetectionResult:
    """
    Detect PAT-004A using structured semantic information.

    Pattern:
        Upgradeable implementation contract can be initialized directly
        because the implementation is not locked with _disableInitializers().
    """

    semantic = analyze_contract(contract)

    inheritance = semantic.get("inheritance", [])
    security_properties = semantic.get("security_properties", {})
    functions = semantic.get("functions", [])

    initializable_inheritance = "Initializable" in inheritance
    uups_inheritance = "UUPSUpgradeable" in inheritance

    initializer_function = any(
        "initializer" in function.get("modifiers", [])
        for function in functions
    )

    constructor_present = security_properties.get(
        "constructor_present",
        False,
    )

    implementation_lock_present = security_properties.get(
        "implementation_lock_present",
        False,
    )

    candidate = (
        initializable_inheritance
        and uups_inheritance
        and initializer_function
        and not implementation_lock_present
    )

    signals = {
        "initializable_inheritance": initializable_inheritance,
        "uups_inheritance": uups_inheritance,
        "initializer_function": initializer_function,
        "constructor_present": constructor_present,
        "implementation_lock_present": implementation_lock_present,
    }

    evidence = [
        {
            "signal": "Initializable inheritance",
            "value": (
                "Initializable"
                if initializable_inheritance
                else "not detected"
            ),
        },
        {
            "signal": "UUPS inheritance",
            "value": (
                "UUPSUpgradeable"
                if uups_inheritance
                else "not detected"
            ),
        },
        {
            "signal": "Initializer function",
            "value": (
                "initializer modifier detected"
                if initializer_function
                else "not detected"
            ),
        },
        {
            "signal": "Constructor",
            "value": (
                "present"
                if constructor_present
                else "not present"
            ),
        },
        {
            "signal": "Implementation lock",
            "value": (
                "_disableInitializers() detected"
                if implementation_lock_present
                else "_disableInitializers() not detected"
            ),
        },
    ]

    if candidate:
        severity = "L"
        confidence = 0.90

        explanation = (
            "The contract appears to be an upgradeable implementation "
            "using Initializable and UUPSUpgradeable, but the semantic "
            "analysis did not detect an implementation-locking "
            "_disableInitializers() call. The implementation may "
            "therefore remain directly initializable."
        )

        verification_strategy = (
            "Deploy the implementation directly and test whether "
            "initialize() can be called successfully by an "
            "unauthorized account."
        )

    else:
        severity = None
        confidence = 0.0

        explanation = (
            "The required semantic signals for unprotected "
            "implementation initialization were not all detected."
        )

        verification_strategy = None

    return DetectionResult(
        pattern_id=PATTERN_ID,
        pattern_name=PATTERN_NAME,
        candidate=candidate,
        severity=severity,
        confidence=confidence,
        signals=signals,
        evidence=evidence,
        explanation=explanation,
        verification_strategy=verification_strategy,
    )


def main():
    ast = load_ast()
    contract = get_contract(ast)

    result = detect_pattern(contract)

    print("=" * 60)
    print("SECURITY REASONER")
    print("=" * 60)
    print(json.dumps(result.__dict__, indent=2))


if __name__ == "__main__":
    main()
