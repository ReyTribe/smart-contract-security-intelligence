from pathlib import Path

from src.audit.recon import recon, to_json, to_markdown


def add_commands(sub) -> None:
    audit = sub.add_parser("audit", help="Automated audit stages")
    audit_sub = audit.add_subparsers(dest="audit_cmd", required=True)

    recon_cmd = audit_sub.add_parser("recon", help="Map a codebase and choose specialist families")
    recon_cmd.add_argument("project", help="Path to the project (Foundry layout preferred)")
    recon_cmd.add_argument("--out", help="Directory for audit-map.md/json (default: <project>/.scsi-audit)")
    recon_cmd.add_argument("--no-compile", action="store_true", help="Text-only recon; skip forge build")


def run(args) -> int:
    if args.audit_cmd == "recon":
        audit_map = recon(args.project, compile_project=not args.no_compile)
        out = Path(args.out) if args.out else Path(args.project) / ".scsi-audit"
        out.mkdir(parents=True, exist_ok=True)
        (out / "audit-map.md").write_text(to_markdown(audit_map), encoding="utf-8")
        (out / "audit-map.json").write_text(to_json(audit_map), encoding="utf-8")
        print(f"{len(audit_map.sources)} source files, {audit_map.lines_of_code} LOC, "
              f"compiled={audit_map.compiled}, categories={audit_map.categories or ['unknown']}")
        print(f"specialists: {', '.join(plan.family for plan in audit_map.plan)}")
        print(f"wrote {out / 'audit-map.md'} and audit-map.json")
        return 0 if audit_map.compiled or args.no_compile else 1
    return 1
