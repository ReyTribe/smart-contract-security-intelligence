from pathlib import Path

import json
from dataclasses import asdict

from scsi.audit.hypotheses import load_hypotheses, merge
from scsi.audit.recon import recon, to_json, to_markdown


def add_commands(sub) -> None:
    audit = sub.add_parser("audit", help="Automated audit stages")
    audit_sub = audit.add_subparsers(dest="audit_cmd", required=True)

    fetch_cmd = audit_sub.add_parser("fetch", help="Bring a target into data/targets/: repo, address or zip")
    fetch_cmd.add_argument("source", help="GitHub URL, 0x address, or path to a .zip")
    fetch_cmd.add_argument("--ref", help="Branch, tag or commit (GitHub)")
    fetch_cmd.add_argument("--chain", default="mainnet", help="Chain for addresses (forge chain name)")
    fetch_cmd.add_argument("--no-proxy", action="store_true", help="Do not follow EIP-1967 proxies")

    recon_cmd = audit_sub.add_parser("recon", help="Map a codebase and choose specialist families")
    recon_cmd.add_argument("project", help="Path to the project (Foundry layout preferred)")
    recon_cmd.add_argument("--out", help="Directory for audit-map.md/json (default: <project>/.scsi-audit)")
    recon_cmd.add_argument("--no-compile", action="store_true", help="Text-only recon; skip forge build")

    merge_cmd = audit_sub.add_parser("merge", help="Validate hunter hypotheses and merge duplicates -> merged.json")
    merge_cmd.add_argument("audit_dir", help="The audit directory (contains hypotheses/)")

    gt_cmd = audit_sub.add_parser("groundtruth", help="Export a held-out contest's findings as ground truth")
    gt_cmd.add_argument("external_id", help="Document id, e.g. 2025-07-cap-judging")
    gt_cmd.add_argument("audit_dir")
    gt_cmd.add_argument("--source", default="sherlock")
    gt_cmd.add_argument("--project-subdir", default="", help="Repo subfolder that is the audited project root")

    score_cmd = audit_sub.add_parser("score", help="Write matching candidates, or score with judgments.json")
    score_cmd.add_argument("audit_dir")

    cov_cmd = audit_sub.add_parser("coverage", help="Entry points vs functions hunters examined")
    cov_cmd.add_argument("audit_dir")
    cov_cmd.add_argument("--scope", nargs="*", default=[], help="Path prefixes that are in scope")
    cov_cmd.add_argument("--min", type=int, default=2, help="Minimum hunters per entry point")

    analyze_cmd = audit_sub.add_parser("analyze", help="Run Aderyn/Slither on AUDIT/workspace -> static-signals.md")
    analyze_cmd.add_argument("audit_dir")
    analyze_cmd.add_argument("--scope", nargs="*", default=[], help="Path prefixes that are in scope")
    analyze_cmd.add_argument("--src", default=None, help="Source folder for Aderyn (e.g. contracts)")
    analyze_cmd.add_argument("--tools", nargs="*", default=None,
                             help="aderyn slither clippy go (default: whichever fit the workspace)")

    diff_cmd = audit_sub.add_parser("diff", help="Re-audit scope: functions changed between two commits -> diff.md")
    diff_cmd.add_argument("audit_dir")
    diff_cmd.add_argument("--base", required=True, help="Commit the previous audit covered")
    diff_cmd.add_argument("--head", default="HEAD")
    diff_cmd.add_argument("--scope", nargs="*", default=[], help="Path prefixes that are in scope")

    history_cmd = audit_sub.add_parser("history", help="Security fixes in the project's git history -> history.md "
                                                       "(variants, incomplete/gated fixes, known issues)")
    history_cmd.add_argument("audit_dir")
    history_cmd.add_argument("--since", default="6 months ago", help="git --since value (default: 6 months ago)")
    history_cmd.add_argument("--limit", type=int, default=300, help="Most fix commits to record")

    verify_cmd = audit_sub.add_parser("verify", help="Run Halmos/Echidna properties in AUDIT/workspace -> "
                                                     "formal/results.json")
    verify_cmd.add_argument("audit_dir")
    verify_cmd.add_argument("--tools", nargs="*", default=["halmos", "echidna"])
    verify_cmd.add_argument("--timeout", type=int, default=1800, help="Seconds per tool run")
    verify_cmd.add_argument("--test-limit", type=int, default=50000, help="Echidna calls per contract")

    impact_cmd = audit_sub.add_parser("impact", help="Funds at risk: on-chain holdings of the audited contracts "
                                                     "-> impact.json")
    impact_cmd.add_argument("audit_dir")
    impact_cmd.add_argument("--chain", default="mainnet")
    impact_cmd.add_argument("--address", action="append", required=True, help="Audited contract (repeatable)")

    usage_cmd = audit_sub.add_parser("usage", help="Record or summarise agent cost for a run (usage.json)")
    usage_cmd.add_argument("audit_dir")
    usage_cmd.add_argument("--add", nargs=4, metavar=("STAGE", "AGENT", "TOKENS", "DURATION_MS"),
                           help="Append one agent record")
    usage_cmd.add_argument("--status", default="completed", help="completed | failed | stopped")

    map_cmd = audit_sub.add_parser("map", help="Validate mapper notes + invariant ledger, write system-map.md")
    map_cmd.add_argument("audit_dir")
    map_cmd.add_argument("--scope", nargs="*", default=[], help="Path prefixes that are in scope")

    leads_cmd = audit_sub.add_parser("leads", help="Open leads hunters wrote to open-leads/: which no hypothesis "
                                                   "covers yet -> open-leads.md (input for the lead closer)")
    leads_cmd.add_argument("audit_dir")

    combine_cmd = audit_sub.add_parser("combine", help="Shared-state combiners: state variables two or more hunters "
                                                       "touched -> combine/C01.md briefs")
    combine_cmd.add_argument("audit_dir")
    combine_cmd.add_argument("--max", type=int, default=8, help="Combiner units to plan (default 8)")

    flows_cmd = audit_sub.add_parser("flows", help="Validate flow-mapper notes, rank attacker flows, write "
                                                   "flows.md and one path-hunter brief per batch (paths/P01.md)")
    flows_cmd.add_argument("audit_dir")
    flows_cmd.add_argument("--per-batch", type=int, default=3, help="Flows per path hunter (default 3)")
    flows_cmd.add_argument("--max-batches", type=int, default=12, help="Path hunters to plan (default 12)")

    repeat_cmd = audit_sub.add_parser("repeat", help="Repeat runs: brief a fresh agent with what a hunter already "
                                                     "found (repeats/<key>-rN.md), or --yield to measure rounds")
    repeat_cmd.add_argument("audit_dir")
    repeat_cmd.add_argument("key", nargs="?", help="Hunter key: a family (gap-economic) or a path batch (path-P01)")
    repeat_cmd.add_argument("--scope", nargs="*", default=[], help="Path prefixes that are in scope")
    repeat_cmd.add_argument("--yield", dest="show_yield", action="store_true",
                            help="Report new vs duplicate hypotheses per repeat round -> repeats/yield.json")

    replay_cmd = audit_sub.add_parser("replay", help="Exploit replay: audit a hacked contract blind to the hack, "
                                                     "then judge whether the report found the exploited bug")
    replay_cmd.add_argument("action", choices=["list", "show", "score", "judge"])
    replay_cmd.add_argument("subject", nargs="?", help="show: exploit uid; score/judge: the audit directory")
    replay_cmd.add_argument("verdict", nargs="?", choices=["found", "partial", "missed"])
    replay_cmd.add_argument("--chain", default="bsc", help="list: chain (default bsc)")
    replay_cmd.add_argument("--since", default="2026-07-01", help="list: incidents on or after this date")
    replay_cmd.add_argument("--note", default="")

    rules_cmd = audit_sub.add_parser("rules", help="Program rules (severity caps by attacker position, known issues, "
                                                   "PoC rule): install from knowledge/programs, validate, render")
    rules_cmd.add_argument("action", choices=["install", "validate", "render", "list"])
    rules_cmd.add_argument("audit_dir", nargs="?", help="The audit directory (not needed for list)")
    rules_cmd.add_argument("--program", help="install: knowledge/programs/<program>.json")

    release_cmd = audit_sub.add_parser("release", help="Is the commit a tagged release; does upstream have security "
                                                       "docs (KNOWN_ISSUES.md, SECURITY.md) the checkout lacks")
    release_cmd.add_argument("audit_dir")

    research_cmd = audit_sub.add_parser("research", help="External web research: whether this audit may search "
                                                         "(never for held-out contests), and research.json -> research.md")
    research_cmd.add_argument("action", choices=["status", "render"])
    research_cmd.add_argument("path", help="status: the project root; render: the audit directory")

    recheck_cmd = audit_sub.add_parser("recheck", help="Review lanes (submit / recheck / lead / rejected): list the "
                                                       "recheck queue, record a reviewer request or a finished round")
    recheck_cmd.add_argument("audit_dir")
    recheck_cmd.add_argument("--json", action="store_true", help="Print every finding's lane and reasons as JSON")
    recheck_cmd.add_argument("--request", metavar="ID", help="Ask for a recheck of one finding")
    recheck_cmd.add_argument("--note", default="", help="With --request: why")
    recheck_cmd.add_argument("--done", nargs="+", metavar="ID", help="Record that a recheck round covered these ids")

    report_cmd = audit_sub.add_parser("report", help="Apply verdicts and PoC results, write report.md")
    report_cmd.add_argument("audit_dir")
    report_cmd.add_argument("--project-name", default=None)
    report_cmd.add_argument("--pdf", action="store_true", help="Also write report.pdf (needs headless Chrome)")
    report_cmd.add_argument("--preview", action="store_true",
                            help="Print the tiers without writing report.md (mid-run check)")


def run(args) -> int:
    if args.audit_cmd == "fetch":
        from scsi.targets import ingest
        try:
            if args.source.startswith("0x"):
                target = ingest.from_chain(args.source, args.chain, follow_proxy=not args.no_proxy)
            elif args.source.endswith(".zip"):
                target = ingest.from_upload(args.source, Path(args.source).stem)
            else:
                target = ingest.from_github(args.source, args.ref)
        except ingest.TargetError as exc:
            print(f"fetch failed: {exc}")
            return 1
        print(f"target {target.id}: {target.kind} {target.origin} -> {target.root}")
        print(f"framework {target.framework}, build {'ok' if target.build_ok else 'FAILED'}")
        for note in target.notes:
            print(f"  - {note}")
        return 0 if target.build_ok else 1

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
    if args.audit_cmd == "merge":
        audit_dir = Path(args.audit_dir)
        hypotheses, errors = load_hypotheses(audit_dir)
        for error in errors:
            print(f"! {error}")
        merged = merge(hypotheses)
        (audit_dir / "merged.json").write_text(json.dumps([asdict(h) for h in merged], indent=1))
        print(f"{len(hypotheses)} valid hypotheses -> {len(merged)} after merging duplicates; "
              f"{len(errors)} invalid entries. Wrote {audit_dir / 'merged.json'}")
        return 1 if errors else 0

    if args.audit_cmd == "groundtruth":
        from scsi.audit.evaluate import groundtruth
        from scsi.knowledge.store import connect
        audit_dir = Path(args.audit_dir)
        audit_dir.mkdir(parents=True, exist_ok=True)
        gt = groundtruth(connect(), args.source, args.external_id, args.project_subdir)
        (audit_dir / "ground-truth.json").write_text(json.dumps(gt, indent=1))
        print(f"{len(gt)} ground-truth findings -> {audit_dir / 'ground-truth.json'}")
        return 0 if gt else 1

    if args.audit_cmd == "score":
        from scsi.audit.evaluate import candidates, load_for_scoring, score, trace_misses
        audit_dir = Path(args.audit_dir)
        gt, hypotheses = load_for_scoring(audit_dir)
        (audit_dir / "eval-candidates.md").write_text(candidates(gt, hypotheses))
        judgments_path = audit_dir / "judgments.json"
        if not judgments_path.exists():
            print(f"wrote {audit_dir / 'eval-candidates.md'}; judge it into judgments.json, then rerun")
            return 0
        judgments = json.loads(judgments_path.read_text())
        result = score(gt, hypotheses, judgments)
        result["miss_trace"] = trace_misses(audit_dir, gt, hypotheses, judgments)
        (audit_dir / "score.json").write_text(json.dumps(result, indent=1))
        print(json.dumps(result, indent=1))
        return 0

    if args.audit_cmd == "coverage":
        from scsi.audit.coverage import ledger, render
        table = ledger(Path(args.audit_dir), tuple(args.scope))
        print(render(table, args.min))
        return 0

    if args.audit_cmd == "usage":
        from scsi.audit import usage
        audit_dir = Path(args.audit_dir)
        if args.add:
            stage, agent, tokens, duration = args.add
            usage.add(audit_dir, stage, agent, int(tokens), int(duration), args.status)
        print(json.dumps(usage.summary(usage.load(audit_dir)), indent=1))
        return 0

    if args.audit_cmd == "analyze":
        from scsi.audit import static
        audit_dir = Path(args.audit_dir)
        signals, notes = static.analyze(audit_dir, tuple(args.scope), args.src,
                                        tuple(args.tools) if args.tools else None)
        (audit_dir / "static-signals.md").write_text(static.render(signals, notes), encoding="utf-8")
        for note in notes:
            print(note)
        print(f"wrote {audit_dir / 'static-signals.md'} ({len(signals)} signals)")
        return 0

    if args.audit_cmd == "diff":
        from scsi.audit import diff
        audit_dir = Path(args.audit_dir)
        scope = diff.compute(audit_dir.resolve().parent, audit_dir, args.base, args.head, tuple(args.scope))
        diff.write(audit_dir, scope)
        print(f"{len(scope.changed_functions)} changed functions, {len(scope.affected_entry_points)} entry points "
              f"to re-check, {len(scope.unmapped_changes)} changes outside functions; wrote {audit_dir / 'diff.md'}")
        return 0

    if args.audit_cmd == "replay":
        import sqlite3
        from scsi.audit import replay
        if args.action == "list":
            with sqlite3.connect(replay.DB) as conn:
                uids = [r[0] for r in conn.execute(
                    "SELECT uid FROM exploits WHERE incident_date >= ? ORDER BY incident_date", (args.since,))]
            for uid in uids:
                found = replay.incident(uid)
                if found["chain"] == args.chain:
                    victim = found["victims"][0]["address"] if found["victims"] else "victim not in PoC header"
                    print(f"{found['date']} {uid}  {victim}  {found['loss'] or ''}"[:160])
            return 0
        if args.action == "show":
            print(json.dumps(replay.incident(args.subject), indent=1)[:4000])
            return 0
        audit_dir = Path(args.subject)
        found = replay.find(audit_dir.resolve().parent)
        if found is None:
            print("not a replay target (no replay.json above it)")
            return 1
        if args.action == "score":
            (audit_dir / "replay-score.md").write_text(replay.score_sheet(audit_dir, found))
            print(f"wrote {audit_dir / 'replay-score.md'}")
            return 0
        if args.verdict is None:
            print("judge needs found|partial|missed")
            return 1
        folder = next(f for f in [audit_dir.resolve().parent, *audit_dir.resolve().parents] if (f / "replay.json").exists())
        found["judgment"] = {"verdict": args.verdict, "note": args.note}
        (folder / "replay.json").write_text(json.dumps(found, indent=1))
        print(f"{found['uid']}: {args.verdict}")
        return 0

    if args.audit_cmd == "rules":
        from scsi.audit import program_rules
        if args.action == "list":
            for path in sorted(program_rules.PROGRAMS_DIR.glob("*.json")):
                data = json.loads(path.read_text())
                print(f"{path.stem}: {data.get('program')} (applies to {', '.join(data.get('applies_to') or [])})")
            return 0
        if not args.audit_dir:
            print(f"scsi audit rules {args.action}: give the audit directory, e.g. PROJECT/.scsi-audit")
            return 2
        audit_dir = Path(args.audit_dir)
        if args.action == "install":
            print(f"wrote {program_rules.install(audit_dir, args.program)} and program-rules.md")
            return 0
        rules = program_rules.load(audit_dir)
        if rules is None:
            print(f"no program-rules.json in {audit_dir}")
            return 1
        errors = program_rules.validate(rules)
        if args.action == "render" and not errors:
            (audit_dir / "program-rules.md").write_text(program_rules.render(rules))
        print("\n".join(errors) or f"program rules valid: {len(rules.get('known_issues') or [])} known issues, "
                                   f"{len(rules.get('caps') or [])} caps")
        return 1 if errors else 0

    if args.audit_cmd == "release":
        from scsi.audit import release
        from scsi.audit.report import _target
        audit_dir = Path(args.audit_dir)
        result = release.check(audit_dir.resolve().parent, _target(audit_dir.resolve().parent).get("origin") or "")
        release.write(audit_dir, result)
        print(f"commit {str(result['commit'])[:12]} tag {result['tag'] or '-'} (nearest {result['nearest_tag'] or '-'})")
        print("\n".join(result["notes"]) or "tagged release; no upstream-only security docs")
        return 0

    if args.audit_cmd == "recheck":
        from scsi.audit import recheck
        from scsi.audit.hypotheses import apply_program_rules, apply_results
        audit_dir = Path(args.audit_dir)
        hypotheses, errors = load_hypotheses(audit_dir)
        merged = merge(hypotheses)
        errors += apply_results(audit_dir, merged)
        apply_program_rules(audit_dir, merged)
        known = {h.id for h in merged}
        if args.request:
            if args.request not in known:
                print(f"unknown finding id {args.request}")
                return 1
            recheck.request(audit_dir, args.request, args.note)
        if args.done:
            unknown = [hid for hid in args.done if hid not in known]
            if unknown:
                print("unknown finding ids: " + ", ".join(unknown))
                return 1
            recheck.finish_round(audit_dir, args.done)
            print(f"recorded a recheck round for {len(args.done)} findings")
        rows = recheck.classify(audit_dir, merged)
        if args.json:
            print(json.dumps(rows, indent=1))
            return 0
        pending = recheck.queue(rows)
        counts = ", ".join(f"{lane} {sum(r['lane'] == lane for r in rows)}" for lane in recheck.LANES)
        print(f"lanes: {counts}")
        print(f"recheck queue: {len(pending)}" + "".join(f"\n  {r['id']} ({r['severity']}, {r['tier']}): "
                                                        + "; ".join(r["reasons"]) for r in pending))
        for error in errors:
            print(f"  warning: {error}")
        return 0

    if args.audit_cmd == "research":
        from scsi.audit import research
        if args.action == "status":
            from scsi.web import settings
            state = research.status(Path(args.path), settings.load()["web_research"])
            print(f"web research: {'ALLOWED' if state.allowed else 'OFF'} ({state.reason})")
            if state.allowed:
                print("never fetch: " + ", ".join(f"{d} ({why})" for d, why in research.BLOCKED_DOMAINS.items()))
            return 0
        kept, problems = research.render(Path(args.path))
        print(f"{kept} leads -> {Path(args.path) / 'research.md'}" + "".join(f"\n  dropped: {p}" for p in problems))
        return 0

    if args.audit_cmd == "history":
        from scsi.audit import history
        audit_dir = Path(args.audit_dir)
        found = history.compute(audit_dir.resolve().parent, args.since, args.limit)
        history.write(audit_dir, found)
        print(f"{len(found.fixes)} fix commits of {found.commits_scanned} since {found.since}; "
              f"wrote {audit_dir / 'history.md'}")
        return 0

    if args.audit_cmd == "verify":
        from scsi.audit import verify
        results, notes = verify.analyze(Path(args.audit_dir), tuple(args.tools), args.timeout, args.test_limit)
        for note in notes:
            print(note)
        for result in results:
            print(f"  {result.tool:8} {result.status:15} {result.contract}.{result.property}"
                  + (f"  [{result.invariant}]" if result.invariant else ""))
        return 1 if any(r.status in {"counterexample", "broken"} for r in results) else 0

    if args.audit_cmd == "impact":
        from scsi.audit import impact
        result = impact.measure(args.chain, args.address)
        impact.write(Path(args.audit_dir), result)
        for error in result.errors:
            print(f"! {error}")
        print(f"funds at risk: {impact.usd(result.total_usd)} across {len(result.holdings)} holdings"
              + (f" (unpriced: {', '.join(result.unpriced)})" if result.unpriced else ""))
        return 0

    if args.audit_cmd == "map":
        from scsi.audit import system_map
        audit_dir = Path(args.audit_dir)
        errors, warnings, unexplained = system_map.check(audit_dir, tuple(args.scope))
        for message in errors + [f"(warning) {w}" for w in warnings]:
            print(f"! {message}")
        (audit_dir / "system-map.md").write_text(system_map.render(audit_dir), encoding="utf-8")
        print(f"wrote {audit_dir / 'system-map.md'}")
        if unexplained:
            print(f"{len(unexplained)} entry points not explained by any mapper:")
            print("\n".join(f"  {point}" for point in unexplained))
        return 1 if errors else 0

    if args.audit_cmd == "leads":
        from scsi.audit import leads
        result = leads.collect(Path(args.audit_dir))
        for message in result["errors"]:
            print(f"! {message}")
        print(f"{result['total']} leads, {len(result['open'])} open, {result['dismissed']} dismissed ideas logged "
              f"-> open-leads.md")
        for lead in result["open"]:
            print(f"  {lead['source']}/{lead['id']}: {lead['title']}")
        return 1 if result["errors"] else 0

    if args.audit_cmd == "combine":
        from scsi.audit import combine
        units = combine.plan(Path(args.audit_dir), max_units=args.max)
        print(f"{len(units)} combiner units -> combine/")
        for unit in units:
            print(f"  {unit['id']} {unit['variable']}: {', '.join(unit['owners'])} ({len(unit['items'])} mentions)")
        return 0

    if args.audit_cmd == "flows":
        from scsi.audit import flows
        result = flows.build(Path(args.audit_dir), args.per_batch, args.max_batches)
        for message in result["errors"]:
            print(f"! {message}")
        print(f"{result['flows']} flows ({result['distinct']} distinct); {len(result['batches'])} path batches written to paths/ "
              f"({len(result['not_hunted'])} flows not hunted, listed in flows.md)")
        for batch in result["batches"]:
            print(f"  {batch['batch']}: {', '.join(batch['flows'])} | {', '.join(batch['entries'])} | "
                  f"cards {', '.join(batch['cards']) or '-'}")
        if result["missing"]:
            print(f"{len(result['missing'])} reachable entry points have no flow (send back to the flow mapper):")
            print("\n".join(f"  {m}" for m in result["missing"]))
        return 1 if result["errors"] else 0

    if args.audit_cmd == "repeat":
        from scsi.audit import repeat
        audit_dir = Path(args.audit_dir)
        if args.show_yield:
            rows = repeat.yield_report(audit_dir)
            if not rows:
                print("no repeat rounds yet")
            for row in rows:
                print(f"{row['hunter']} r{row['round']}: {row['reported']} reported, {row['new']} new "
                      f"({row['new_medium_plus']} medium+), {len(row['duplicates'])} duplicates -> "
                      f"{'repeat again' if row['continue'] else 'stop'}")
            return 0
        if not args.key:
            print("give a hunter key, or --yield")
            return 2
        try:
            path, number, id_prefix = repeat.brief(audit_dir, args.key, tuple(args.scope))
        except ValueError as exc:
            print(f"! {exc}")
            return 1
        print(f"round {number} brief: {path}")
        print(f"ids {id_prefix}-H1..; write hypotheses/{args.key}-r{number}.json and coverage/{args.key}-r{number}.json")
        return 0

    if args.audit_cmd == "report":
        audit_dir = Path(args.audit_dir)
        name = args.project_name or audit_dir.resolve().parent.name
        from scsi.audit.report import full_report

        text, errors, merged, _ = full_report(audit_dir, name)
        for error in errors:
            print(f"! {error}")
        tiers = {}
        for h in merged:
            tiers[h.tier] = tiers.get(h.tier, 0) + 1
        if args.preview:
            print(f"report (preview, nothing written): {tiers}")
            return 1 if errors else 0
        (audit_dir / "report.md").write_text(text, encoding="utf-8")
        print(f"report: {tiers}. Wrote {audit_dir / 'report.md'}")
        if args.pdf:
            from scsi.audit import pdf
            try:
                (audit_dir / "report.pdf").write_bytes(pdf.to_pdf(pdf.to_html(text, name)))
                print(f"wrote {audit_dir / 'report.pdf'}")
            except pdf.PdfUnavailable as exc:
                print(f"! PDF not written: {exc}")
        return 1 if errors else 0
    return 1
