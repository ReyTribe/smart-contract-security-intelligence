import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator


Node = dict[str, Any]


@dataclass(frozen=True)
class SourceLocation:
    source_path: str
    line: int
    end_line: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {"source_path": self.source_path, "line": self.line, "end_line": self.end_line}


@dataclass
class CompilationUnit:
    """
    One build-info file. AST node ids are only unique within a unit, so
    every lookup goes through the unit that produced the node.
    """

    build_info_path: Path
    solc_version: str | None
    sources: dict[str, Node]
    contents: dict[str, bytes]
    paths_by_file_id: dict[int, str]
    nodes: dict[int, Node] = field(default_factory=dict)

    def node(self, node_id: int | None) -> Node | None:
        if node_id is None:
            return None
        return self.nodes.get(node_id)

    def location(self, node: Node) -> SourceLocation | None:
        src = node.get("src")

        if not src:
            return None

        try:
            start, length, file_id = (int(part) for part in src.split(":"))
        except ValueError:
            return None

        path = self.paths_by_file_id.get(file_id)

        if path is None:
            return None

        content = self.contents.get(path)
        line = content[:start].count(b"\n") + 1 if content is not None else 0
        end_line = line + content[start:start + length].count(b"\n") if content is not None else 0
        return SourceLocation(path, line, end_line)


@dataclass
class ContractInfo:
    name: str
    source_path: str
    kind: str
    abstract: bool
    node: Node
    unit: CompilationUnit

    @property
    def deployable(self) -> bool:
        return self.kind == "contract" and not self.abstract

    def linearized_bases(self) -> list[Node]:
        """This contract followed by every base, most derived first."""
        return [
            base
            for base_id in self.node.get("linearizedBaseContracts", [])
            if (base := self.unit.node(base_id)) is not None
        ]

    def base_names(self) -> list[str]:
        return [base.get("name", "") for base in self.linearized_bases()]

    def location(self, node: Node | None = None) -> SourceLocation | None:
        return self.unit.location(node or self.node)


def _walk(node: Any) -> Iterator[Node]:
    if isinstance(node, dict):
        if "nodeType" in node:
            yield node
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk(item)


def walk(node: Any) -> Iterator[Node]:
    """Every AST node beneath (and including) `node`."""
    return _walk(node)


def load_unit(build_info_path: Path) -> CompilationUnit:
    data = json.loads(Path(build_info_path).read_text(encoding="utf-8"))

    output_sources = data.get("output", {}).get("sources", {})
    input_sources = data.get("input", {}).get("sources", {})

    unit = CompilationUnit(
        build_info_path=Path(build_info_path),
        solc_version=data.get("solcVersion"),
        sources={},
        contents={},
        paths_by_file_id={},
    )

    for path, source in output_sources.items():
        ast = source.get("ast")

        if not ast:
            continue

        unit.sources[path] = ast
        unit.paths_by_file_id[int(source.get("id", ast.get("id", -1)))] = path

        content = input_sources.get(path, {}).get("content")

        if content is not None:
            unit.contents[path] = content.encode("utf-8")

        for node in walk(ast):
            if "id" in node:
                unit.nodes[node["id"]] = node

    return unit


@dataclass
class ProjectIndex:
    units: list[CompilationUnit]
    contracts: list[ContractInfo]

    @classmethod
    def from_build_info(cls, build_info_files: list[Path]) -> "ProjectIndex":
        units = [load_unit(path) for path in build_info_files]
        contracts: list[ContractInfo] = []
        seen: set[tuple[str, str]] = set()

        # The first unit wins when the same contract appears in several,
        # e.g. stale build-info or multi-compiler projects.
        for unit in units:
            for path, ast in unit.sources.items():
                for node in ast.get("nodes", []):
                    if node.get("nodeType") != "ContractDefinition":
                        continue

                    key = (path, node.get("name", ""))

                    if key in seen:
                        continue

                    seen.add(key)
                    contracts.append(
                        ContractInfo(
                            name=node.get("name", ""),
                            source_path=path,
                            kind=node.get("contractKind", ""),
                            abstract=bool(node.get("abstract", False)),
                            node=node,
                            unit=unit,
                        )
                    )

        return cls(units, contracts)

    def application_contracts(
        self,
        include_prefixes: tuple[str, ...] = ("src/",),
    ) -> list[ContractInfo]:
        return [
            contract
            for contract in self.contracts
            if contract.source_path.replace("\\", "/").startswith(include_prefixes)
            and contract.source_path.endswith(".sol")
        ]

    def contract(self, name: str, source_path: str | None = None) -> ContractInfo:
        for contract in self.contracts:
            if contract.name == name and (
                source_path is None or contract.source_path == source_path
            ):
                return contract
        raise KeyError(f"Contract not found: {name}")
