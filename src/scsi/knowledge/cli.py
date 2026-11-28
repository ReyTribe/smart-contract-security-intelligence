import argparse

from scsi.config import kb_path
from scsi.knowledge import query
from scsi.knowledge.sources import SOURCES
from scsi.knowledge.store import connect
from scsi.knowledge.dedup import deduplicate
from scsi.knowledge.sync import rebuild_search_index, sync


def add_commands(sub) -> None:
    kb = sub.add_parser("kb", help="Knowledge bank of past audit findings and exploits")
    kb_sub = kb.add_subparsers(dest="kb_cmd", required=True)

    sync_cmd = kb_sub.add_parser("sync", help="Fetch new/changed source documents and parse them")
    sync_cmd.add_argument("sources", nargs="*", metavar="SOURCE",
                          help=f"Default: all of {', '.join(SOURCES)}")
    sync_cmd.add_argument("--limit", type=int, help="Only the first N documents per source (for trying it out)")
    sync_cmd.add_argument("--reparse", action="store_true", help="Re-parse every cached document")
    sync_cmd.add_argument("--refetch", action="store_true", help="Download every document again")
    sync_cmd.add_argument("--offline", action="store_true", help="Parse the raw cache only; no network")

    kb_sub.add_parser("stats", help="Coverage and quality of the knowledge bank")
    kb_sub.add_parser("dedup", help="Re-run duplicate detection and rebuild the search index")

    cluster_cmd = kb_sub.add_parser("cluster", help="Group unique findings into recurring issue types (local, no API)")
    cluster_cmd.add_argument("-k", type=int, default=500, help="Number of clusters")

    dossier_cmd = kb_sub.add_parser("dossier", help="Write a family's reading pack to data/dossiers/")
    dossier_cmd.add_argument("family", help="Family id from knowledge/families/families.yaml, or 'all'")

    heur_cmd = kb_sub.add_parser("heuristics", help="Validate or browse heuristic cards (knowledge/heuristics)")
    heur_cmd.add_argument("action", choices=["validate", "list", "show", "apply-proposals"])
    heur_cmd.add_argument("target", nargs="?",
                          help="Family (validate/list), variant id (show) or proposal glob (apply-proposals)")

    clusters_cmd = kb_sub.add_parser("clusters", help="List clusters by priority, or show one cluster")
    clusters_cmd.add_argument("cluster", nargs="?", type=int, help="Show this cluster's findings")
    clusters_cmd.add_argument("--run", help="Cluster run (default: latest)")
    clusters_cmd.add_argument("-n", "--limit", type=int, default=40)
    clusters_cmd.add_argument("--sort", choices=["priority", "size", "protocols", "cohesion"], default="priority")

    search_cmd = kb_sub.add_parser("search", help="Ranked full-text search")
    search_cmd.add_argument("text")
    search_cmd.add_argument("--kind", action="append", choices=["finding", "exploit", "checklist"])
    search_cmd.add_argument("--severity", action="append",
                            choices=["critical", "high", "medium", "low", "info", "gas"])
    search_cmd.add_argument("--category", help="Protocol category, e.g. lending, dex, vault-yield")
    search_cmd.add_argument("--language", help="Report language, e.g. go, rust, solidity, vyper, c++")
    search_cmd.add_argument("--chain", help="Chain/ecosystem, e.g. ethereum, cosmos, solana, polkadot, bitcoin")
    search_cmd.add_argument("--firm", help="Audit firm or platform (partial match), e.g. sherlock, spearbit")
    search_cmd.add_argument("--protocol", help="Protocol name (partial match)")
    search_cmd.add_argument("--tag", help="Finding tag (partial match), e.g. reentrancy, oracle")
    search_cmd.add_argument("--before", help="Only reports dated before YYYY-MM-DD")
    search_cmd.add_argument("-n", "--limit", type=int, default=10)
    search_cmd.add_argument("--include-holdout", action="store_true",
                            help="Also return findings from evaluation hold-out contests")
    search_cmd.add_argument("--sort", choices=["relevance", "payout"], default="relevance")
    search_cmd.add_argument("--min-payout", type=float, help="Only findings with a contest payout of at least this")

    results_cmd = kb_sub.add_parser("import-results", help="Import contest results (payouts) copied from a "
                                                           "platform's web app")
    results_cmd.add_argument("file", help="Pasted results text, or - for stdin")
    results_cmd.add_argument("--contest", required=True, help="Contest slug, e.g. 2024-06-velocimeter")
    results_cmd.add_argument("--platform", default="sherlock", choices=["sherlock", "code4rena", "cantina"])
    results_cmd.add_argument("--dry-run", action="store_true", help="Parse and match only; store nothing")

    kb_sub.add_parser("exploits", help="Download runnable PoC code for exploits that lack it")
    refresh_cmd = kb_sub.add_parser("refresh", help="Scheduled update: sync all sources, download exploit "
                                                    "code, queue undistilled exploits")
    refresh_cmd.add_argument("--offline", action="store_true", help="Re-parse the raw cache only; no network")

    kb_sub.add_parser("mcp", help="MCP server (stdio) exposing the knowledge bank to Claude Code / Codex: "
                                  "claude mcp add --scope user onchain-guard-kb -- <repo>/.venv/bin/scsi kb mcp")
    show_cmd = kb_sub.add_parser("show", help="Print one finding or exploit (with PoC code) by uid")
    show_cmd.add_argument("uid")
    show_cmd.add_argument("--include-holdout", action="store_true")


def run(args) -> int:
    if args.kb_cmd == "mcp":
        from scsi.knowledge.mcp import serve
        return serve()
    conn = connect()
    try:
        if args.kb_cmd == "sync":
            unknown = set(args.sources) - set(SOURCES)
            if unknown:
                print(f"Unknown source(s): {', '.join(sorted(unknown))}. Choose from: {', '.join(SOURCES)}")
                return 2
            print(f"Knowledge bank: {kb_path()}")
            results = sync(conn, args.sources or None, limit=args.limit, reparse=args.reparse,
                           offline=args.offline, refetch=args.refetch)
            print()
            for r in results:
                print(f"{r.source:17} discovered {r.discovered:5}  fetched {r.fetched:5}  "
                      f"unchanged {r.unchanged:5}  missing {r.missing:4}  parsed {r.parsed:5}  "
                      f"findings {r.findings:6}  exploits {r.exploits:4}  checklist {r.checklist:4}")
                for failure in r.failed[:10]:
                    print(f"    ! {failure}")
                if len(r.failed) > 10:
                    print(f"    ! ... {len(r.failed) - 10} more failures")
            return 1 if any(r.failed for r in results) else 0

        if args.kb_cmd == "refresh":
            from scsi.knowledge.refresh import refresh
            for line in refresh(conn, offline=args.offline):
                print(line)
            return 0

        if args.kb_cmd == "exploits":
            from scsi.knowledge.http import Http
            from scsi.knowledge.sync import fetch_exploit_code
            http = Http()
            try:
                print(fetch_exploit_code(conn, http))
            finally:
                http.close()
            return 0

        # Every exploit source (DeFiHackLabs, Defimon alerts, DeFiLlama hacks) is shown from the
        # exploits table; Defimon and DeFiLlama rows have no PoC, only a narrative.
        if args.kb_cmd == "show" and args.uid.startswith(("defihacklabs:", "defimon:", "defillama:")):
            exploit = query.show_exploit(conn, args.uid)
            if exploit is None:
                print("Not found.")
                return 1
            print(f"[exploit {exploit['incident_date']}] {exploit['name']}  lost: {exploit['loss']}")
            print(f"{exploit['poc_url'] or '(no PoC link)'}\n\n{exploit['body'] or exploit['root_cause'] or ''}\n")
            if args.uid.startswith("defihacklabs:"):
                print(exploit["poc_code"] or "(PoC code not downloaded yet: run kb exploits)")
            else:
                print("(alert only: no PoC exists for this source)")
            return 0

        if args.kb_cmd == "show":
            finding = query.show(conn, args.uid, args.include_holdout)
            if finding is None:
                print("Not found (or held out for evaluation).")
                return 1
            print(f"[{finding['severity']}] {finding['title']}")
            print(f"{finding['firm']} / {finding['protocol']} / {finding['report_date']}  {finding['url']}")
            for r in finding["contest_results"]:
                paid = f"${r['payout']:,.0f}" if r["payout"] is not None else "no payout"
                print(f"contest result: {paid} to {r['finder']}  ({r['platform']} {r['contest']} #{r['issue_number']}, "
                      f"official {r['severity_label']}, matched by {r['match_method']})")
            print()
            print(finding["body"])
            return 0

        if args.kb_cmd == "import-results":
            return _import_results(conn, args)

        if args.kb_cmd == "dedup":
            result = deduplicate(conn)
            indexed = rebuild_search_index(conn)
            print(f"{result['findings']} findings: {result['duplicates']} duplicates in {result['clusters']} clusters "
                  f"({result['same_report']} within a report, {result['cross_report']} across reports); "
                  f"{indexed} search entries")
            return 0

        if args.kb_cmd == "cluster":
            from scsi.knowledge.cluster import cluster
            run = cluster(conn, k=args.k)
            print(f"cluster run: {run}")
            return 0

        if args.kb_cmd == "clusters":
            return _show_clusters(conn, args)

        if args.kb_cmd == "dossier":
            from scsi.knowledge import dossier
            families = [f for f in dossier.load_map()["families"] if f != "hygiene"] if args.family == "all" else [args.family]
            for family in families:
                path = dossier.write(conn, family)
                print(f"{family:32} {path.stat().st_size // 1024:5} KB  {path}")
            return 0

        if args.kb_cmd == "heuristics":
            return _heuristics(conn, args)

        if args.kb_cmd == "stats":
            s = query.stats(conn)
            print(f"Knowledge bank: {kb_path()}")
            print(f"documents {s['documents']}  reports {s['reports']}  findings {s['findings']} "
                  f"({s['findings'] - s['duplicates']} unique, {s['duplicates']} duplicates)")
            print(f"reports with category {s['reports_with_category']}  with date {s['reports_with_date']}")
            print(f"findings without any tag {s['untagged_findings']}")
            print(f"exploits {s['exploits']} ({s['exploits_with_poc']} with PoC)  checklist items {s['checklist']}")
            print()
            print(f"{'source':17}{'reports':>8}{'findings':>9}{'unique':>8}{'crit+high':>10}{'medium':>8}"
                  f"{'desc':>7}{'rec':>7}{'poc':>6}")
            for row in s["by_source"]:
                print(f"{row['source']:17}{row['reports']:>8}{row['findings']:>9}{row['canonical'] or 0:>8}"
                      f"{row['high_plus'] or 0:>10}"
                      f"{row['medium'] or 0:>8}{row['with_description'] or 0:>7}"
                      f"{row['with_recommendation'] or 0:>7}{row['with_poc'] or 0:>6}")
            print()
            print("protocol categories: " + ", ".join(f"{c['category']} {c['reports']}" for c in s["categories"]))
            print()
            print("top finding tags: " + ", ".join(f"{t['tag']} {t['findings']}" for t in s["tags"][:30]))
            return 0

        if args.kb_cmd == "search":
            hits = query.search(conn, args.text, kinds=tuple(args.kind or ("finding", "exploit", "checklist")),
                                severities=tuple(args.severity) if args.severity else None,
                                category=args.category, before=args.before, limit=args.limit,
                                include_holdout=args.include_holdout, min_payout=args.min_payout,
                                sort=args.sort,
                                language=args.language, chain=args.chain,
                                firm=args.firm, protocol=args.protocol, tag=args.tag)
            for hit in hits:
                where = " / ".join(filter(None, [hit.firm, hit.protocol, hit.report_date]))
                sev = f"[{hit.severity}] " if hit.severity else ""
                paid = f"(${hit.payout:,.0f}) " if hit.payout is not None else ""
                print(f"{hit.kind:9} {sev}{paid}{hit.title}")
                if hit.uid:
                    print(f"          uid: {hit.uid}")
                print(f"          {where}  tags={','.join(hit.tags or [])}")
                if hit.url:
                    print(f"          {hit.url}")
            if not hits:
                print("No matches.")
            return 0
    finally:
        conn.close()
    return 0


def _import_results(conn, args) -> int:
    from scsi.knowledge import results

    text = results.read_input(args.file)
    parsed = results.parse(text, args.platform)
    summary = results.import_results(conn, parsed, args.contest, text, dry_run=args.dry_run)
    facts = summary["facts"]
    print(f"{summary['platform']} {summary['contest']}: {facts['name'] or ''}  pot {facts['total_rewards'] or '?'} "
          f"{facts['currency'] or ''}  counts {facts['counts']}  nSLOC {facts['nsloc']}  "
          f"{facts['start']} .. {facts['end']}  commit {facts['commit']}")
    print(f"{summary['results']} results; bank has {summary['bank_findings']} findings in "
          f"{', '.join(summary['documents']) or 'no document'}")
    for m in sorted(summary["matched"], key=lambda m: -(m["payout"] or 0)):
        paid = f"${m['payout']:,.0f}" if m["payout"] is not None else "-"
        print(f"  {paid:>8} #{m['issue']:<5} {m['method']:18} {m['uid']}")
    for c in summary["created"]:
        print(f"  {'title-only':>8} #{c['issue']}  [{c['severity']}] {c['title'][:80]}"
              + (f"  -> {c['uid']}" if "uid" in c else " (would be created)"))
    for warning in summary["warnings"]:
        print(f"  ! {warning}")
    return 0


def _heuristics(conn, args) -> int:
    from scsi.knowledge import heuristics

    if args.action == "validate":
        families = [args.target] if args.target else heuristics.available()
        failed = 0
        for family in families:
            result = heuristics.validate(family, conn)
            status = "ok" if not result.errors else "FAIL"
            print(f"{family:32} {status:4} {result.variants:3} variants  "
                  f"{len(result.errors)} errors  {len(result.warnings)} warnings")
            for message in result.errors + [f"(warning) {w}" for w in result.warnings]:
                print(f"    {message}")
            failed += bool(result.errors)
        return 1 if failed else 0

    if args.action == "apply-proposals":
        import yaml
        from scsi.knowledge import proposals

        paths = sorted(proposals.PROPOSALS_DIR.glob(args.target or "exploits-*.yaml"))
        result = proposals.apply(paths)
        pending = proposals.PROPOSALS_DIR / "pending.yaml"
        pending.write_text(yaml.safe_dump({"unresolved_sharpen": result.unresolved, "new": result.new},
                                          sort_keys=False, allow_unicode=True, width=110), encoding="utf-8")
        print(f"{len(paths)} proposal files: {result.applied} applied, {result.already} already present, "
              f"{len(result.unresolved)} unresolved, {len(result.new)} new candidates -> {pending}")
        print("changed: " + ", ".join(sorted(result.changed_families)))
        return 0

    if args.action == "list":
        for family, variant in heuristics.iter_variants([args.target] if args.target else None):
            print(f"{variant['id']:8} {variant['severity']:8} {family:28} {variant['name']}")
        return 0

    for _family, variant in heuristics.iter_variants():
        if variant["id"] == args.target:
            import yaml
            print(yaml.safe_dump(variant, sort_keys=False, allow_unicode=True, width=110))
            return 0
    print(f"No variant {args.target}")
    return 1


def _show_clusters(conn, args) -> int:
    import json
    from scsi.knowledge.cluster import latest_run

    run = args.run or latest_run(conn)
    if run is None:
        print("No cluster run yet. Run: kb cluster")
        return 1

    if args.cluster is not None:
        c = conn.execute("SELECT * FROM clusters WHERE run = ? AND cluster = ?", (run, args.cluster)).fetchone()
        if c is None:
            print(f"No cluster {args.cluster} in {run}")
            return 1
        print(f"cluster {c['cluster']}  size {c['size']}  protocols {c['protocols']}  cohesion {c['cohesion']:.2f}  "
              f"C/H/M/L {c['critical']}/{c['high']}/{c['medium']}/{c['low']}  {c['first_date']}..{c['last_date']}")
        print(f"terms: {', '.join(json.loads(c['terms']))}")
        print(f"tags: {json.loads(c['tags'])}")
        print(f"categories: {json.loads(c['categories'])}")
        members = conn.execute(
            """
            SELECT fc.similarity, f.severity, f.title, r.firm, r.protocol
            FROM finding_clusters fc JOIN findings f ON f.uid = fc.finding_uid JOIN reports r ON r.id = f.report_id
            WHERE fc.run = ? AND fc.cluster = ? ORDER BY fc.similarity DESC LIMIT ?
            """,
            (run, args.cluster, args.limit),
        ).fetchall()
        for m in members:
            print(f"  {m['similarity']:.2f} [{m['severity']:8}] {m['title'][:90]}  ({m['firm']} / {(m['protocol'] or '')[:30]})")
        return 0

    order = {"priority": "priority", "size": "size", "protocols": "protocols", "cohesion": "cohesion"}[args.sort]
    rows = conn.execute(f"SELECT * FROM clusters WHERE run = ? ORDER BY {order} DESC LIMIT ?", (run, args.limit))
    print(f"run {run}")
    print(f"{'id':>4} {'prio':>6} {'size':>5} {'proto':>5} {'coh':>5} {'C/H/M/L':>15}  typical title / terms")
    for c in rows:
        sev = f"{c['critical']}/{c['high']}/{c['medium']}/{c['low']}"
        print(f"{c['cluster']:>4} {c['priority']:>6.1f} {c['size']:>5} {c['protocols']:>5} {c['cohesion']:>5.2f} {sev:>15}  "
              f"{json.loads(c['typical_titles'])[0][:70]}")
        print(f"{'':45}{', '.join(json.loads(c['terms'])[:6])}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Knowledge bank")
    add_commands(parser.add_subparsers(dest="cmd", required=True))
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
