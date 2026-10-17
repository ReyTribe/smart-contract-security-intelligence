from dataclasses import dataclass
from typing import Any, Iterator

from src.compilation.project_index import CompilationUnit, Node


# Statements whose bodies may not execute on every path.
CONDITIONAL_NODE_TYPES = {
    "IfStatement",
    "Conditional",
    "ForStatement",
    "WhileStatement",
    "DoWhileStatement",
    "TryStatement",
}


@dataclass(frozen=True)
class CallPath:
    """A chain of internal calls from a function to a target callee."""

    functions: tuple[str, ...]
    conditional: bool
    call: Node

    def describe(self) -> str:
        return " -> ".join(self.functions)


def _calls(node: Any, conditional: bool) -> Iterator[tuple[Node, bool]]:
    if isinstance(node, dict):
        node_type = node.get("nodeType")

        if node_type == "FunctionCall":
            yield node, conditional

        nested = conditional or node_type in CONDITIONAL_NODE_TYPES

        for value in node.values():
            yield from _calls(value, nested)

    elif isinstance(node, list):
        for item in node:
            yield from _calls(item, conditional)


def callee_name(call: Node) -> str | None:
    expression = call.get("expression", {})
    return expression.get("name") or expression.get("memberName")


def find_call_paths(
    unit: CompilationUnit,
    function: Node,
    target_name: str,
    max_depth: int = 6,
) -> list[CallPath]:
    """
    Find calls to `target_name` reachable from `function`, following
    internal calls through their resolved declarations.

    Resolution uses the statically referenced declaration, so calls that
    are redirected by a virtual override elsewhere are not modelled.
    """

    paths: list[CallPath] = []
    start = function.get("name") or function.get("kind") or "<function>"

    def visit(current: Node, trail: tuple[str, ...], conditional: bool, visited: frozenset[int]):
        body = current.get("body")

        if not body:
            return

        for call, nested in _calls(body, False):
            name = callee_name(call)
            is_conditional = conditional or nested

            if name == target_name:
                paths.append(CallPath(trail + (name,), is_conditional, call))
                continue

            reference = call.get("expression", {}).get("referencedDeclaration")
            declaration = unit.node(reference)

            if (
                declaration is not None
                and declaration.get("nodeType") == "FunctionDefinition"
                and declaration.get("body")
                and reference not in visited
                and len(trail) < max_depth
            ):
                visit(
                    declaration,
                    trail + (declaration.get("name", "<function>"),),
                    is_conditional,
                    visited | {reference},
                )

    visit(function, (start,), False, frozenset({function.get("id", -1)}))
    return paths


def modifier_names(function: Node) -> list[str]:
    return [
        modifier.get("modifierName", {}).get("name", "")
        for modifier in function.get("modifiers", [])
    ]
