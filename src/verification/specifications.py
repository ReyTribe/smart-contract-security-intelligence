from dataclasses import dataclass


@dataclass(frozen=True)
class VerificationSpecification:
    """
    Binds one exploit test to one target contract.

    A specification is only used for the exact contract it names, so a
    passing test written for a different contract can never verify a
    candidate. `protective_reverts` lists revert reasons that show the
    contract defended itself, which turns a failing test into DISPROVEN
    rather than INCONCLUSIVE.
    """

    pattern_id: str
    target_source: str
    target_contract: str
    test_path: str
    test_contract: str
    test_name: str
    claim: str
    protective_reverts: tuple[str, ...] = ()

    @property
    def test_id(self) -> str:
        return f"{self.test_path}:{self.test_contract}::{self.test_name}"


# Hand-written specifications for the regression fixture. Generated,
# per-contract exploit tests replace these for arbitrary projects.
PAT_004A_FIXTURE_SPECIFICATIONS = (
    VerificationSpecification(
        pattern_id="PAT-004A",
        target_source="src/VulnerableUUPSImplementation.sol",
        target_contract="VulnerableUUPSImplementation",
        test_path="test/InitializationSecurity.t.sol",
        test_contract="InitializationSecurityTest",
        test_name="test_VulnerableImplementation_CanBeInitializedByAttacker",
        claim=(
            "An arbitrary account can call initialize() on the directly "
            "deployed implementation and become its owner."
        ),
        protective_reverts=("InvalidInitialization()",),
    ),
)


def find_specification(
    pattern_id: str,
    source_path: str,
    contract_name: str,
    specifications: tuple[VerificationSpecification, ...] = (
        PAT_004A_FIXTURE_SPECIFICATIONS
    ),
) -> VerificationSpecification | None:
    for specification in specifications:
        if (
            specification.pattern_id == pattern_id
            and specification.target_source == source_path
            and specification.target_contract == contract_name
        ):
            return specification

    return None
