from typing import Any

from src.analysis.callgraph import find_call_paths, modifier_names
from src.analysis.models import DetectionResult
from src.analysis.patterns.base import SecurityPattern
from src.compilation.project_index import ContractInfo, Node, ProjectIndex


INITIALIZER_MODIFIERS = {"initializer", "reinitializer"}
LOCK_FUNCTION = "_disableInitializers"


class PAT004AInitializationPattern(SecurityPattern):
    """
    PAT-004A: Unprotected implementation initialization.

    Flags deployable UUPS implementations (Initializable and
    UUPSUpgradeable anywhere in the linearized inheritance) that expose an
    external/public `initializer`/`reinitializer` function while no
    constructor in the inheritance chain locks the implementation.

    A lock is either a call to `_disableInitializers()` reachable from a
    constructor (directly, from a base constructor, or through internal
    helper calls) or a constructor carrying the `initializer` modifier
    (OpenZeppelin v4 style).

    Known limits: calls are resolved to their statically referenced
    declaration, so locks moved behind virtual overrides are not seen;
    a lock that only runs on some paths is reported as conditional and
    keeps the candidate open with lower confidence.
    """

    pattern_id = "PAT-004A"
    pattern_name = "Unprotected implementation initialization"
    category = "UPGRADE / INITIALIZATION"
    default_severity = "L"
    description = (
        "An upgradeable implementation can be initialized directly by any "
        "account because its constructor does not disable initializers."
    )
    references = (
        "https://docs.openzeppelin.com/contracts/5.x/api/proxy#Initializable-_disableInitializers--",
    )

    def detect(self, contract: ContractInfo, index: ProjectIndex) -> DetectionResult:
        bases = contract.linearized_bases()
        names = [base.get("name", "") for base in bases]

        initializable = "Initializable" in names
        uups = "UUPSUpgradeable" in names
        initializers = self._initializer_functions(bases)
        constructors = self._constructors(bases)

        modifier_locks = [
            (base, constructor)
            for base, constructor in constructors
            if INITIALIZER_MODIFIERS & set(modifier_names(constructor))
        ]

        lock_paths = [
            (base, path)
            for base, constructor in constructors
            for path in find_call_paths(contract.unit, constructor, LOCK_FUNCTION)
        ]

        unconditional_lock = bool(modifier_locks) or any(
            not path.conditional for _, path in lock_paths
        )

        signals = {
            "deployable": contract.deployable,
            "initializable_inheritance": initializable,
            "uups_inheritance": uups,
            "initializer_functions": [fn.get("name") for _, fn in initializers],
            "constructors": [base.get("name") for base, _ in constructors],
            "lock_paths": [
                {"from": base.get("name"), "path": path.describe(), "conditional": path.conditional}
                for base, path in lock_paths
            ],
            "constructor_initializer_modifier": bool(modifier_locks),
        }

        candidate = (
            contract.deployable
            and initializable
            and uups
            and bool(initializers)
            and not unconditional_lock
        )

        evidence = self._evidence(contract, bases, initializers, constructors, lock_paths, modifier_locks)

        if not candidate:
            return DetectionResult(
                pattern_id=self.pattern_id,
                pattern_name=self.pattern_name,
                candidate=False,
                severity=None,
                confidence=0.0,
                signals=signals,
                evidence=evidence,
                explanation=self._negative_explanation(
                    contract, initializable, uups, initializers, unconditional_lock
                ),
            )

        conditional_only = bool(lock_paths)

        return DetectionResult(
            pattern_id=self.pattern_id,
            pattern_name=self.pattern_name,
            candidate=True,
            severity=self.default_severity,
            confidence=0.5 if conditional_only else 0.9,
            signals=signals,
            evidence=evidence,
            explanation=(
                f"{contract.name} is a UUPS implementation (Initializable and "
                "UUPSUpgradeable in its inheritance chain) with an externally "
                "callable initializer, but "
                + (
                    "_disableInitializers() is only reached conditionally from "
                    "its constructors."
                    if conditional_only
                    else "no constructor in its inheritance chain locks the "
                    "implementation with _disableInitializers()."
                )
                + " The implementation may be directly initializable by any account."
            ),
            verification_strategy=(
                "Deploy the implementation directly, call the initializer from "
                "an arbitrary account, and check that the call succeeds and "
                "consumes the one-time initialization."
            ),
        )

    @staticmethod
    def _initializer_functions(bases: list[Node]) -> list[tuple[Node, Node]]:
        found: list[tuple[Node, Node]] = []
        seen: set[str] = set()

        for base in bases:
            for node in base.get("nodes", []):
                if node.get("nodeType") != "FunctionDefinition" or node.get("kind") != "function":
                    continue
                if node.get("visibility") not in {"public", "external"}:
                    continue
                if not INITIALIZER_MODIFIERS & set(modifier_names(node)):
                    continue
                if node.get("name") in seen:
                    continue
                seen.add(node.get("name"))
                found.append((base, node))

        return found

    @staticmethod
    def _constructors(bases: list[Node]) -> list[tuple[Node, Node]]:
        return [
            (base, node)
            for base in bases
            for node in base.get("nodes", [])
            if node.get("nodeType") == "FunctionDefinition"
            and node.get("kind") == "constructor"
        ]

    @staticmethod
    def _evidence(contract, bases, initializers, constructors, lock_paths, modifier_locks) -> list[dict[str, Any]]:
        def at(node):
            location = contract.location(node)
            return location.as_dict() if location else {}

        evidence: list[dict[str, Any]] = [
            {
                "signal": "Inheritance chain",
                "value": " -> ".join(base.get("name", "") for base in bases),
                **at(contract.node),
            }
        ]

        for base, function in initializers:
            evidence.append(
                {
                    "signal": "Initializer function",
                    "value": f"{base.get('name')}.{function.get('name')} "
                    f"({', '.join(modifier_names(function))})",
                    **at(function),
                }
            )

        if not constructors:
            evidence.append({"signal": "Constructor", "value": "none in inheritance chain"})

        for base, constructor in constructors:
            evidence.append({"signal": "Constructor", "value": f"{base.get('name')}", **at(constructor)})

        for base, path in lock_paths:
            evidence.append(
                {
                    "signal": "Implementation lock",
                    "value": f"{path.describe()}"
                    + (" (conditional)" if path.conditional else ""),
                    **at(path.call),
                }
            )

        for base, constructor in modifier_locks:
            evidence.append(
                {
                    "signal": "Implementation lock",
                    "value": f"{base.get('name')} constructor has initializer modifier",
                    **at(constructor),
                }
            )

        if not lock_paths and not modifier_locks:
            evidence.append({"signal": "Implementation lock", "value": "not found"})

        return evidence

    @staticmethod
    def _negative_explanation(contract, initializable, uups, initializers, locked) -> str:
        if not contract.deployable:
            return f"{contract.name} is not a deployable contract."
        if not (initializable and uups):
            return "Initializable and UUPSUpgradeable are not both in the inheritance chain."
        if not initializers:
            return "No external or public initializer function was found."
        if locked:
            return "A constructor in the inheritance chain locks the implementation."
        return "The pattern's conditions were not met."
