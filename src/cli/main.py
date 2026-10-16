import argparse
import json
from pathlib import Path

from src.storage.db import connect
from src.storage.security_findings import save_final_finding

from src.ingestion.sources.stubs import default_sources

from src.analysis.semantic_analyzer import (
    analyze_contract,
    get_contract,
)

from src.analysis.security_reasoner import (
    detect_pattern,
)

from src.analysis.finding_builder import (
    build_final_finding,
)

from src.verification.specifications import (
    find_specification,
)

from src.verification.foundry_runner import (
    not_run,
    run_specification,
)


def find_build_info(
    project_path: str,
) -> list[Path]:

    project = Path(
        project_path
    )

    if not project.exists():

        raise FileNotFoundError(
            f"Project path does not exist: {project}"
        )

    build_info_dir = (
        project
        / "out"
        / "build-info"
    )

    if not build_info_dir.exists():

        return []

    return sorted(
        build_info_dir.glob("*.json")
    )


def is_application_source(
    source_path: str,
) -> bool:

    normalized = source_path.replace(
        "\\",
        "/",
    )

    return (
        normalized.startswith("src/")
        and normalized.endswith(".sol")
    )


def load_build_info(
    build_info_path: Path,
) -> dict:

    with open(
        build_info_path,
        "r",
        encoding="utf-8",
    ) as f:

        return json.load(f)


def discover_contracts(
    build_info_path: Path,
) -> list[dict]:

    data = load_build_info(
        build_info_path
    )

    sources = (
        data
        .get("output", {})
        .get("sources", {})
    )

    contracts = []

    for source_path, source_data in sources.items():

        if not is_application_source(
            source_path
        ):

            continue

        ast = source_data.get(
            "ast"
        )

        if not ast:

            continue

        for node in ast.get(
            "nodes",
            [],
        ):

            if node.get(
                "nodeType"
            ) != "ContractDefinition":

                continue

            contracts.append({
                "source": source_path,
                "contract": node.get(
                    "name"
                ),
                "kind": node.get(
                    "contractKind"
                ),
                "ast": ast,
            })

    return contracts


def print_final_finding(
    contract_info: dict,
    finding,
):

    print()
    print("=" * 60)
    print("FINAL SECURITY FINDING")
    print("=" * 60)

    print(
        f"Contract: "
        f"{contract_info['contract']}"
    )

    print(
        f"Source:   "
        f"{contract_info['source']}"
    )

    print()

    print(
        f"Pattern:  "
        f"{finding.pattern_id}"
    )

    print(
        f"Name:     "
        f"{finding.pattern_name}"
    )

    print(
        f"Status:   "
        f"{finding.status}"
    )

    print(
        f"Severity: "
        f"{finding.severity}"
    )

    print(
        f"Confidence: "
        f"{finding.confidence}"
    )

    print()

    print("Static evidence:")

    for evidence in finding.static_evidence:

        print(
            f"  - {evidence}"
        )

    print()

    print("Verification evidence:")

    for evidence in finding.verification_evidence:

        print(
            f"  - {evidence}"
        )

    print()

    print("Explanation:")

    print(
        f"  {finding.explanation}"
    )


def analyze_project(
    project_path: str,
):

    build_infos = find_build_info(
        project_path
    )

    print("=" * 60)
    print("SMART CONTRACT SECURITY INTELLIGENCE")
    print("=" * 60)

    print(
        f"Project: {project_path}"
    )

    if not build_infos:

        print(
            "No build-info files found."
        )

        print(
            "Run forge build --build-info "
            "inside the Solidity project first."
        )

        return

    print(
        f"Build-info files found: "
        f"{len(build_infos)}"
    )

    application_contracts = []

    for build_info in build_infos:

        contracts = discover_contracts(
            build_info
        )

        application_contracts.extend(
            contracts
        )

    print()

    print(
        f"Application contracts: "
        f"{len(application_contracts)}"
    )

    for contract_info in application_contracts:

        print(
            f"  - {contract_info['contract']} "
            f"({contract_info['source']})"
        )

    conn = connect()

    try:

        for contract_info in application_contracts:

            contract = get_contract(
                contract_info["ast"],
                contract_info["contract"],
            )

            security_result = detect_pattern(
                contract
            )

            if not security_result.candidate:

                continue

            print()
            print(
                f"Candidate detected in "
                f"{contract_info['contract']}"
            )

            specification = find_specification(
                security_result.pattern_id,
                contract_info["source"],
                contract_info["contract"],
            )

            if specification is None:

                verification = not_run(
                    security_result.pattern_id,
                    "No verification test is bound to this contract.",
                )

            else:

                print(
                    f"Running Foundry verification: "
                    f"{specification.test_id}"
                )

                verification = run_specification(
                    project_path=project_path,
                    specification=specification,
                )

            final_finding = build_final_finding(
                detection=security_result,
                verification=verification,
            )

            print_final_finding(
                contract_info=contract_info,
                finding=final_finding,
            )

            finding_id = save_final_finding(
                conn=conn,
                project_path=project_path,
                source_path=contract_info["source"],
                contract_name=contract_info["contract"],
                finding=final_finding,
            )

            print()
            print(
                "DATABASE"
            )

            print(
                f"  Finding saved with ID: "
                f"{finding_id}"
            )

    finally:

        conn.close()


def main():

    parser = argparse.ArgumentParser(
        description=(
            "Smart Contract Security Intelligence"
        )
    )

    sub = parser.add_subparsers(
        dest="cmd",
        required=True,
    )

    sub.add_parser(
        "init-db"
    )

    sub.add_parser(
        "sources"
    )

    ing = sub.add_parser(
        "ingest"
    )

    ing.add_argument(
        "--dry-run",
        action="store_true",
    )

    analyze = sub.add_parser(
        "analyze"
    )

    analyze.add_argument(
        "project",
        help=(
            "Path to a Foundry Solidity project"
        ),
    )

    args = parser.parse_args()

    if args.cmd == "init-db":

        connect()

        print(
            "Database initialized: "
            "data/security_intelligence.db"
        )

    elif args.cmd == "sources":

        for source in default_sources():

            print(
                source.name
            )

    elif args.cmd == "ingest":

        for source in default_sources():

            items = list(
                source.discover()
            )

            print(
                f"{source.name}: "
                f"{len(items)} discovered"
                + (
                    " (dry run)"
                    if args.dry_run
                    else ""
                )
            )

    elif args.cmd == "analyze":

        analyze_project(
            args.project
        )


if __name__ == "__main__":

    main()
