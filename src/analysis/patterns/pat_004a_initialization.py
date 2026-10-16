from src.analysis.models import DetectionResult
from src.analysis.patterns.base import SecurityPattern
from src.analysis.semantic_analyzer import analyze_contract


class PAT004AInitializationPattern(SecurityPattern):
    """
    PAT-004A:
    Unprotected implementation initialization.

    This is a static candidate detector.

    It identifies upgradeable implementations that:
    - inherit Initializable
    - inherit UUPSUpgradeable
    - contain an initializer function
    - do not appear to lock the implementation
      with _disableInitializers()

    Static detection does not prove exploitability.
    Foundry verification must confirm the attack.
    """

    pattern_id = "PAT-004A"
    pattern_name = "Unprotected implementation initialization"

    def detect(self, contract) -> DetectionResult:
        semantic = analyze_contract(contract)

        inheritance = semantic.get("inheritance", [])
        security_properties = semantic.get(
            "security_properties",
            {},
        )
        functions = semantic.get("functions", [])

        initializable_inheritance = (
            "Initializable" in inheritance
        )

        uups_inheritance = (
            "UUPSUpgradeable" in inheritance
        )

        initializer_function = any(
            "initializer" in function.get("modifiers", [])
            for function in functions
        )

        constructor_present = security_properties.get(
            "constructor_present",
            False,
        )

        implementation_lock_present = (
            security_properties.get(
                "implementation_lock_present",
                False,
            )
        )

        candidate = (
            initializable_inheritance
            and uups_inheritance
            and initializer_function
            and not implementation_lock_present
        )

        signals = {
            "initializable_inheritance": (
                initializable_inheritance
            ),
            "uups_inheritance": (
                uups_inheritance
            ),
            "initializer_function": (
                initializer_function
            ),
            "constructor_present": (
                constructor_present
            ),
            "implementation_lock_present": (
                implementation_lock_present
            ),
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
            return DetectionResult(
                pattern_id=self.pattern_id,
                pattern_name=self.pattern_name,
                candidate=True,
                severity="L",
                confidence=0.90,
                signals=signals,
                evidence=evidence,
                explanation=(
                    "The contract appears to be an upgradeable "
                    "implementation using Initializable and "
                    "UUPSUpgradeable, but the semantic analysis "
                    "did not detect an implementation-locking "
                    "_disableInitializers() call. The implementation "
                    "may therefore remain directly initializable."
                ),
                verification_strategy=(
                    "Deploy the implementation directly and test "
                    "whether initialize() can be called successfully "
                    "by an unauthorized account."
                ),
            )

        return DetectionResult(
            pattern_id=self.pattern_id,
            pattern_name=self.pattern_name,
            candidate=False,
            severity=None,
            confidence=0.0,
            signals=signals,
            evidence=evidence,
            explanation=(
                "The required semantic signals for unprotected "
                "implementation initialization were not all detected."
            ),
            verification_strategy=None,
        )
