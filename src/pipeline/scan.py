"""
Scan pipeline: compile -> index -> detect -> verify -> report.

Each stage is a separate function so it can be tested and replaced on
its own. Detection never decides whether an issue is real; only the
verification stage can promote a candidate to CONFIRMED.
"""

import sqlite3
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from src.analysis.finding import FinalFinding
from src.analysis.finding_builder import build_final_finding
from src.analysis.models import DetectionResult
from src.analysis.patterns.base import SecurityPattern
from src.analysis.patterns.registry import get_security_patterns
from src.compilation.foundry_build import build_project, existing_build_info
from src.compilation.project_index import ContractInfo, ProjectIndex
from src.storage.security_findings import save_final_finding
from src.verification.foundry_runner import not_run, run_specification
from src.verification.models import VerificationResult
from src.verification.specifications import find_specification


@dataclass
class Candidate:
    contract: ContractInfo
    detection: DetectionResult


@dataclass
class ReportedFinding:
    contract: ContractInfo
    detection: DetectionResult
    verification: VerificationResult
    final: FinalFinding
    finding_id: int | None = None


@dataclass
class ScanReport:
    project_path: str
    build_info_files: list[Path]
    contracts: list[ContractInfo]
    findings: list[ReportedFinding] = field(default_factory=list)


def compile_and_index(
    project_path: str,
    work_dir: Path,
    use_existing_build: bool = False,
) -> tuple[ProjectIndex, Path | None]:
    if use_existing_build:
        build = existing_build_info(project_path)
        return ProjectIndex.from_build_info(build.build_info_files), None

    build = build_project(project_path, work_dir)
    return ProjectIndex.from_build_info(build.build_info_files), work_dir


def detect(
    contracts: list[ContractInfo],
    index: ProjectIndex,
    patterns: list[SecurityPattern],
) -> list[Candidate]:
    candidates = []

    for contract in contracts:
        for pattern in patterns:
            if not pattern.applies_to(contract):
                continue

            result = pattern.detect(contract, index)

            if result.candidate:
                candidates.append(Candidate(contract, result))

    return candidates


def verify(
    project_path: str,
    candidate: Candidate,
    build_dir: Path | None,
) -> VerificationResult:
    specification = find_specification(
        candidate.detection.pattern_id,
        candidate.contract.source_path,
        candidate.contract.name,
    )

    if specification is None:
        return not_run(
            candidate.detection.pattern_id,
            "No verification test is bound to this contract.",
        )

    return run_specification(project_path, specification, build_dir=build_dir)


def report(
    conn: sqlite3.Connection | None,
    project_path: str,
    candidate: Candidate,
    verification: VerificationResult,
) -> ReportedFinding:
    final = build_final_finding(candidate.detection, verification)
    finding_id = None

    if conn is not None:
        finding_id = save_final_finding(
            conn=conn,
            project_path=project_path,
            source_path=candidate.contract.source_path,
            contract_name=candidate.contract.name,
            finding=final,
        )

    return ReportedFinding(
        candidate.contract,
        candidate.detection,
        verification,
        final,
        finding_id,
    )


def scan_project(
    project_path: str,
    conn: sqlite3.Connection | None = None,
    use_existing_build: bool = False,
    include_prefixes: tuple[str, ...] = ("src/",),
    run_verification: bool = True,
    patterns: list[SecurityPattern] | None = None,
) -> ScanReport:
    patterns = patterns if patterns is not None else get_security_patterns()

    with tempfile.TemporaryDirectory(prefix="scsi-build-") as work:
        index, build_dir = compile_and_index(project_path, Path(work), use_existing_build)
        contracts = index.application_contracts(include_prefixes)
        scan = ScanReport(
            project_path=project_path,
            build_info_files=[unit.build_info_path for unit in index.units],
            contracts=contracts,
        )

        for candidate in detect(contracts, index, patterns):
            verification = (
                verify(project_path, candidate, build_dir)
                if run_verification
                else not_run(candidate.detection.pattern_id, "Verification disabled.")
            )
            scan.findings.append(report(conn, project_path, candidate, verification))

    return scan
