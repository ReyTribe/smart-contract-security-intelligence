from dataclasses import dataclass


@dataclass(frozen=True)
class VerificationSpecification:
    pattern_id: str
    vulnerable_test: str
    safe_test: str


PAT_004A_INITIALIZATION = VerificationSpecification(
    pattern_id="PAT-004A",
    vulnerable_test=(
        "test_VulnerableImplementation_CanBeInitializedByAttacker"
    ),
    safe_test=(
        "test_SafeImplementation_CannotBeInitializedByAttacker"
    ),
)
