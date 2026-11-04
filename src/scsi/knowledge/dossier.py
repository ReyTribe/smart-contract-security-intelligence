"""
Family dossiers: the reading pack a distillation agent works from.

For one vulnerability family, collect the representative findings of every
cluster mapped to it (all critical/high first, then the most typical
mediums and lows), plus critical/high findings elsewhere in the bank whose
tags say they belong to the family. Rendered as markdown with each
finding's uid, so heuristics can cite their evidence.
"""

import json
import sqlite3
from pathlib import Path

from scsi.config import PROJECT_ROOT
from scsi.knowledge.dedup import jaccard, normalize_title, trigrams


FAMILY_MAP = PROJECT_ROOT / "knowledge" / "families" / "cluster-map.json"
HOLDOUT = PROJECT_ROOT / "knowledge" / "families" / "holdout.json"
DOSSIER_DIR = PROJECT_ROOT / "data" / "dossiers"

# Keyword tags (taxonomy.FINDING_TAGS) that pull in out-of-cluster findings.
FAMILY_TAGS = {
    "signatures-and-proofs": ["signature-replay"],
    "reentrancy": ["reentrancy"],
    "oracle": ["oracle"],
    "price-manipulation-mev": ["price-manipulation", "front-running"],
    "slippage-swaps": ["slippage", "deadline"],
    "vault-share-accounting": ["share-inflation", "erc4626"],
    "liquidation": ["liquidation"],
    "cross-chain": ["cross-chain"],
    "initialization-upgradeability": ["upgradeability"],
    "governance": ["governance"],
    "token-integration": ["token-compatibility"],
    "arithmetic-precision": ["rounding-precision", "decimals", "integer-overflow"],
    "native-eth": ["native-eth"],
    "nft": ["nft-callbacks"],
    "gaming-randomness": ["timestamp-randomness"],
    "dos-griefing": ["dos"],
    "external-calls": ["unchecked-call"],
    "access-control": ["access-control"],
    "node-client-offchain": ["consensus", "p2p-networking", "node-crash", "vm-execution", "rpc-api"],
}

SEVERITY_ORDER = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"
# Largest contest payout on the finding (kb import-results): few duplicates => rare, valuable insight.
PAYOUT = "(SELECT max(cr.payout) FROM contest_results cr WHERE cr.finding_uid = f.uid) AS payout"
PAYOUT_ORDER = "payout IS NULL, payout DESC"


def load_map(path: Path | None = None) -> dict:
    return json.loads((path or FAMILY_MAP).read_text())


def holdout_documents(path: Path | None = None) -> list[str]:
    """`source:external_id` of evaluation contests that must never reach a dossier."""
    path = path or HOLDOUT
    if not path.exists():
        return []
    return [f"{d['source']}:{d['external_id']}" for d in json.loads(path.read_text())["documents"]]


def _not_holdout() -> str:
    held = holdout_documents()
    quoted = ",".join("'" + h.replace("'", "''") + "'" for h in held)
    return f"AND d.source || ':' || d.external_id NOT IN ({quoted})" if held else ""


def _clip(text: str | None, limit: int) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit].rstrip() + " …[truncated]"


def _render(row: sqlite3.Row, description_limit: int) -> str:
    where = " / ".join(filter(None, [row["firm"], row["protocol"], row["report_date"]]))
    parts = [
        f"#### [{row['severity']}] {row['title']}",
        f"uid: `{row['uid']}`  ",
        *([f"contest payout: ${row['payout']:,.0f} (high payout = few finders)  "] if row["payout"] else []),
        f"source: {where}",
        "",
        _clip(row["description"] or row["body"], description_limit),
    ]
    if row["recommendation"]:
        parts += ["", f"**Fix:** {_clip(row['recommendation'], 500)}"]
    return "\n".join(parts)


# Detailed write-ups (contest/firm markdown with code and attack paths) first.
SOURCE_RANK = "CASE d.source WHEN 'code4rena' THEN 0 WHEN 'code4rena-reports' THEN 0 WHEN 'sherlock' THEN 0 WHEN 'pashov' THEN 0 WHEN 'shieldify' THEN 1 ELSE 2 END"


def _diverse(rows: list[sqlite3.Row], cap: int, taken: list[frozenset]) -> list[sqlite3.Row]:
    """Greedy pick that skips findings whose title nearly repeats one already chosen."""
    chosen = []
    for row in rows:
        grams = trigrams(normalize_title(row["title"]))
        if any(jaccard(grams, other) >= 0.6 for other in taken):
            continue
        chosen.append(row)
        taken.append(grams)
        if len(chosen) == cap:
            break
    return chosen


def _cluster_findings(conn, run: str, cluster: int, severe_cap: int, other_cap: int) -> list[sqlite3.Row]:
    query = f"""
        SELECT f.uid, f.title, f.severity, f.description, f.body, f.recommendation, r.firm, r.protocol, r.report_date,
               {PAYOUT}
        FROM finding_clusters fc
        JOIN findings f ON f.uid = fc.finding_uid JOIN reports r ON r.id = f.report_id
        JOIN documents d ON d.id = r.document_id
        WHERE fc.run = ? AND fc.cluster = ? AND f.severity {{cond}} {_not_holdout()}
        ORDER BY {SEVERITY_ORDER}, {PAYOUT_ORDER}, {SOURCE_RANK}, fc.similarity DESC LIMIT ?
    """
    taken: list[frozenset] = []
    severe = conn.execute(query.format(cond="IN ('critical', 'high')"), (run, cluster, severe_cap * 6)).fetchall()
    other = conn.execute(query.format(cond="IN ('medium', 'low')"), (run, cluster, other_cap * 6)).fetchall()
    return _diverse(severe, severe_cap, taken) + _diverse(other, other_cap, taken)


def build(conn: sqlite3.Connection, family: str, budget_chars: int = 320_000,
          description_limit: int = 1400) -> str:
    mapping = load_map()
    run, clusters = mapping["run"], mapping["families"].get(family)
    if clusters is None:
        raise KeyError(f"unknown family {family!r}")

    profiles = {
        row["cluster"]: row
        for row in conn.execute(
            f"SELECT * FROM clusters WHERE run = ? AND cluster IN ({','.join('?' * len(clusters))})",
            (run, *clusters),
        )
    }
    ordered = sorted(clusters, key=lambda c: -profiles[c]["priority"])

    # Spend the budget evenly: shrink per-cluster caps until the pack fits.
    for severe_cap, other_cap in ((10, 5), (8, 4), (6, 3), (5, 2), (4, 1), (3, 1)):
        sections, seen = [], set()
        for cluster in ordered:
            p = profiles[cluster]
            rows = _cluster_findings(conn, run, cluster, severe_cap, other_cap)
            seen.update(row["uid"] for row in rows)
            sections.append("\n".join([
                f"## Cluster {cluster}: {json.loads(p['typical_titles'])[0]}",
                f"size {p['size']}, protocols {p['protocols']}, C/H/M/L {p['critical']}/{p['high']}/{p['medium']}/{p['low']}; "
                f"terms: {', '.join(json.loads(p['terms'])[:8])}",
                "",
                "\n\n".join(_render(row, description_limit) for row in rows),
            ]))
        extra = _tagged_outside_clusters(conn, run, family, clusters, seen, limit=max(10, severe_cap * 3))
        if extra:
            sections.append("## Other critical/high findings tagged for this family (outside its clusters)\n\n"
                            + "\n\n".join(_render(row, description_limit) for row in extra))
        text = "\n\n".join(sections)
        if len(text) <= budget_chars:
            break

    total = sum(profiles[c]["size"] for c in clusters)
    header = (f"# Dossier: {family}\n\ncluster run {run}; {len(clusters)} clusters covering {total} unique findings. "
              f"Shown: representative findings per cluster (all severe first, highest contest payout first, then most typical).\n")
    return header + "\n" + text


def _tagged_outside_clusters(conn, run, family, clusters, seen, limit) -> list[sqlite3.Row]:
    tags = FAMILY_TAGS.get(family)
    if not tags:
        return []
    tag_filter = " OR ".join("EXISTS (SELECT 1 FROM json_each(f.tags) WHERE value = ?)" for _ in tags)
    rows = conn.execute(
        f"""
        SELECT f.uid, f.title, f.severity, f.description, f.body, f.recommendation, r.firm, r.protocol, r.report_date,
               {PAYOUT}
        FROM findings f JOIN reports r ON r.id = f.report_id JOIN documents d ON d.id = r.document_id
        LEFT JOIN finding_clusters fc ON fc.finding_uid = f.uid AND fc.run = ?
        WHERE f.duplicate_of IS NULL AND f.severity IN ('critical', 'high') AND ({tag_filter}) {_not_holdout()}
          AND (fc.cluster IS NULL OR fc.cluster NOT IN ({','.join('?' * len(clusters))}))
        ORDER BY {SEVERITY_ORDER}, {PAYOUT_ORDER}, length(f.description) DESC
        LIMIT ?
        """,
        (run, *tags, *clusters, limit * 3),
    ).fetchall()
    return [row for row in rows if row["uid"] not in seen][:limit]


def write(conn: sqlite3.Connection, family: str, out_dir: Path = DOSSIER_DIR) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{family}.md"
    path.write_text(build(conn, family), encoding="utf-8")
    return path
