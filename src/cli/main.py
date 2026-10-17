import argparse

from src.audit import cli as audit_cli
from src.compilation.foundry_build import BuildError
from src.config import db_path
from src.ingestion.sources.stubs import default_sources
from src.knowledge import cli as kb_cli
from src.pipeline.scan import ReportedFinding, scan_project
from src.storage.db import connect


def print_final_finding(reported: ReportedFinding) -> None:
    finding = reported.final

    print()
    print("=" * 60)
    print("SECURITY FINDING")
    print("=" * 60)
    print(f"Contract:     {reported.contract.name}")
    print(f"Source:       {reported.contract.source_path}")
    print()
    print(f"Pattern:      {finding.pattern_id}")
    print(f"Name:         {finding.pattern_name}")
    print(f"Status:       {finding.status}")
    print(f"Verification: {finding.verification_outcome}")
    print(f"Severity:     {finding.severity}")
    print(f"Confidence:   {finding.confidence}")
    print()
    print("Static evidence:")

    for evidence in finding.static_evidence:
        location = (
            f"  [{evidence['source_path']}:{evidence['line']}]"
            if evidence.get("source_path")
            else ""
        )
        print(f"  - {evidence.get('signal')}: {evidence.get('value')}{location}")

    print()
    print("Verification evidence:")

    for evidence in finding.verification_evidence:
        print(f"  - {evidence.get('type')}: {evidence.get('value')}")

    print()
    print("Explanation:")
    print(f"  {finding.explanation}")

    if reported.finding_id is not None:
        print()
        print(f"Saved as security finding #{reported.finding_id}")


def analyze_project(
    project_path: str,
    use_existing_build: bool = False,
    run_verification: bool = True,
) -> int:
    print("=" * 60)
    print("SMART CONTRACT SECURITY INTELLIGENCE")
    print("=" * 60)
    print(f"Project:  {project_path}")
    print(f"Database: {db_path()}")

    conn = connect()

    try:
        report = scan_project(
            project_path,
            conn=conn,
            use_existing_build=use_existing_build,
            run_verification=run_verification,
        )
    except BuildError as exc:
        print()
        print(f"Build failed: {exc}")
        return 1
    finally:
        conn.close()

    print(f"Build-info files: {len(report.build_info_files)}")
    print()
    print(f"Application contracts: {len(report.contracts)}")

    for contract in report.contracts:
        print(f"  - {contract.name} ({contract.source_path})")

    for reported in report.findings:
        print_final_finding(reported)

    print()
    print(f"Candidates: {len(report.findings)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Smart Contract Security Intelligence")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init-db")
    sub.add_parser("sources")

    ingest = sub.add_parser("ingest")
    ingest.add_argument("--dry-run", action="store_true")

    analyze = sub.add_parser("analyze")
    analyze.add_argument("project", help="Path to a Foundry Solidity project")
    analyze.add_argument(
        "--use-existing-build",
        action="store_true",
        help="Use the project's out/build-info instead of compiling into a temporary directory",
    )
    analyze.add_argument(
        "--no-verify",
        action="store_true",
        help="Report static candidates without running Foundry verification",
    )

    kb_cli.add_commands(sub)
    audit_cli.add_commands(sub)

    args = parser.parse_args()

    if args.cmd == "kb":
        return kb_cli.run(args)

    if args.cmd == "audit":
        return audit_cli.run(args)

    if args.cmd == "init-db":
        connect().close()
        print(f"Database initialized: {db_path()}")

    elif args.cmd == "sources":
        for source in default_sources():
            print(source.name)

    elif args.cmd == "ingest":
        for source in default_sources():
            items = list(source.discover())
            print(
                f"{source.name}: {len(items)} discovered"
                + (" (dry run)" if args.dry_run else "")
            )

    elif args.cmd == "analyze":
        return analyze_project(
            args.project,
            use_existing_build=args.use_existing_build,
            run_verification=not args.no_verify,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
