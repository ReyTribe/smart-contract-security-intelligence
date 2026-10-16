import argparse

from src.config import kb_path
from src.knowledge import query
from src.knowledge.sources import SOURCES
from src.knowledge.store import connect
from src.knowledge.dedup import deduplicate
from src.knowledge.sync import rebuild_search_index, sync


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

    search_cmd = kb_sub.add_parser("search", help="Ranked full-text search")
    search_cmd.add_argument("text")
    search_cmd.add_argument("--kind", action="append", choices=["finding", "exploit", "checklist"])
    search_cmd.add_argument("--severity", action="append",
                            choices=["critical", "high", "medium", "low", "info", "gas"])
    search_cmd.add_argument("--category", help="Protocol category, e.g. lending, dex, vault-yield")
    search_cmd.add_argument("--before", help="Only reports dated before YYYY-MM-DD")
    search_cmd.add_argument("-n", "--limit", type=int, default=10)


def run(args) -> int:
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

        if args.kb_cmd == "dedup":
            result = deduplicate(conn)
            indexed = rebuild_search_index(conn)
            print(f"{result['findings']} findings: {result['duplicates']} duplicates in {result['clusters']} clusters "
                  f"({result['same_report']} within a report, {result['cross_report']} across reports); "
                  f"{indexed} search entries")
            return 0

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
                                category=args.category, before=args.before, limit=args.limit)
            for hit in hits:
                where = " / ".join(filter(None, [hit.firm, hit.protocol, hit.report_date]))
                sev = f"[{hit.severity}] " if hit.severity else ""
                print(f"{hit.kind:9} {sev}{hit.title}")
                print(f"          {where}  tags={','.join(hit.tags or [])}")
                if hit.url:
                    print(f"          {hit.url}")
            if not hits:
                print("No matches.")
            return 0
    finally:
        conn.close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Knowledge bank")
    add_commands(parser.add_subparsers(dest="cmd", required=True))
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
