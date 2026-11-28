"""
MCP server (stdio) that puts the knowledge bank inside any Claude Code / Codex session, modelled on
claudit (github.com/marchev/claudit, MIT):

    claude mcp add --scope user onchain-guard-kb -- <repo>/.venv/bin/scsi kb mcp

Tools: search_findings, get_finding, get_filter_options over the local bank (findings, real
exploits with PoC code where one exists, Cyfrin checklist).

Hold-out evaluation contests and the exploit-replay cutoff (SCSI_KB_BEFORE) are enforced by
scsi.knowledge.query, exactly as for audits. JSON-RPC 2.0, one message per line; stdout carries
protocol messages only, diagnostics go to stderr.
"""

import json
import sys

from scsi.knowledge import query
from scsi.knowledge.store import connect

PROTOCOL_VERSION = "2025-06-18"
MAX_TEXT = 30_000
SEVERITIES = ["critical", "high", "medium", "low", "info", "gas"]


def _cap(text: str | None, limit: int = MAX_TEXT) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit] + f"\n\n… (truncated, {len(text) - limit:,} more characters)"


# ── local knowledge bank ────────────────────────────────────────────────────

SEARCH_SCHEMA = {
    "type": "object",
    "properties": {
        "query": {"type": "string", "description": "Words to search for in titles and text, e.g. 'oracle stale price liquidation'"},
        "kind": {"type": "array", "items": {"type": "string", "enum": ["finding", "exploit", "checklist"]},
                 "description": "What to search: audit findings, real exploits (DeFiHackLabs, with PoC code), Cyfrin checklist items. Default: finding and exploit"},
        "severity": {"type": "array", "items": {"type": "string", "enum": SEVERITIES}},
        "firm": {"type": "string", "description": "Audit firm or contest platform, partial match (sherlock, code4rena, spearbit, zellic, pashov, ...)"},
        "protocol": {"type": "string", "description": "Protocol name, partial match"},
        "tag": {"type": "string", "description": "Vulnerability tag, partial match (reentrancy, oracle, rounding, signature-replay, ...)"},
        "category": {"type": "string", "description": "Protocol category: lending, dex, vault-yield, bridge, staking, ..."},
        "language": {"type": "string", "description": "solidity, vyper, rust, go, cairo, move, ..."},
        "chain": {"type": "string", "description": "ethereum, solana, cosmos, ..."},
        "before": {"type": "string", "description": "Only reports dated before YYYY-MM-DD"},
        "sort": {"type": "string", "enum": ["relevance", "payout"], "description": "payout = largest contest payout first (rare, valuable findings)"},
        "min_payout": {"type": "number", "description": "Only findings paid at least this much in a contest (USD)"},
        "limit": {"type": "integer", "minimum": 1, "maximum": 50, "description": "Default 10"},
    },
    "required": ["query"],
}


def search_findings(conn, args: dict) -> str:
    severities = tuple(s.lower() for s in args.get("severity") or []) or None
    hits = query.search(
        conn, args["query"], kinds=tuple(args.get("kind") or ("finding", "exploit")), severities=severities,
        category=args.get("category"), before=args.get("before"), limit=min(int(args.get("limit") or 10), 50),
        min_payout=args.get("min_payout"), sort=args.get("sort") or "relevance", language=args.get("language"),
        chain=args.get("chain"), firm=args.get("firm"), protocol=args.get("protocol"), tag=args.get("tag"))
    if not hits:
        return "No matches. Try fewer words or drop a filter."
    out = [f"**{len(hits)} results** (open one with get_finding and its uid)\n"]
    for hit in hits:
        sev = f"[{hit.severity.upper()}] " if hit.severity else ""
        out.append(f"### {sev}{hit.title}")
        out.append(f"uid: `{hit.uid}` · {hit.kind}")
        meta = " | ".join(filter(None, [
            hit.firm and f"**Firm:** {hit.firm}", hit.protocol and f"**Protocol:** {hit.protocol}",
            hit.report_date and f"**Date:** {hit.report_date}",
            hit.payout is not None and f"**Paid:** ${hit.payout:,.0f}"]))
        if meta:
            out.append(meta)
        if hit.tags:
            out.append(f"**Tags:** {', '.join(hit.tags)}")
        if hit.url:
            out.append(hit.url)
        if hit.snippet:
            out.append(f"\n{hit.snippet}")
        out.append("\n---\n")
    return "\n".join(out)


def get_finding(conn, args: dict) -> str:
    uid = (args.get("uid") or "").strip().strip("`")
    finding = query.show(conn, uid)
    if finding:
        rows = [("Severity", finding["severity"]), ("Firm", finding["firm"]), ("Protocol", finding["protocol"]),
                ("Date", finding["report_date"]), ("Source", finding["document"]), ("Link", finding["url"]),
                ("Largest payout", finding["payout"] is not None and f"${finding['payout']:,.0f}")]
        table = "\n".join(f"| {k} | {str(v).replace('|', '/')} |" for k, v in rows if v)
        return f"# {finding['title']}\n\n| Field | Value |\n|---|---|\n{table}\n\n---\n\n{_cap(finding['body'])}"
    exploit = query.show_exploit(conn, uid)
    if exploit:
        parts = [f"# {exploit['name']} ({exploit['incident_date']})",
                 f"**Loss:** {exploit['loss'] or 'unknown'}", f"**Root cause:** {exploit['root_cause'] or 'see below'}"]
        if exploit["poc_url"]:
            parts.append(f"**PoC:** {exploit['poc_url']}")
        parts.append(_cap(exploit["body"], 8_000))
        if exploit["poc_code"]:
            parts.append(f"## PoC code\n```solidity\n{_cap(exploit['poc_code'], 20_000)}\n```")
        return "\n\n".join(parts)
    return f"No finding or exploit with uid {uid!r} (uids come from search_findings)."


def get_filter_options(conn, _args: dict) -> str:
    def counts(sql: str) -> list:
        return [tuple(row) for row in conn.execute(sql)]
    unique = "f.duplicate_of IS NULL"
    sections = {
        "Severities": counts(f"SELECT f.severity, count(*) FROM findings f WHERE {unique} AND f.severity IS NOT NULL "
                             "GROUP BY 1 ORDER BY 2 DESC"),
        "Firms / platforms (top 40)": counts(f"SELECT r.firm, count(*) FROM findings f JOIN reports r ON r.id = f.report_id "
                                             f"WHERE {unique} AND r.firm IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 40"),
        "Protocol categories": counts("SELECT value, count(*) FROM reports, json_each(reports.categories) GROUP BY 1 ORDER BY 2 DESC"),
        "Languages": counts("SELECT language, count(*) FROM reports WHERE language IS NOT NULL GROUP BY 1 ORDER BY 2 DESC"),
        "Chains": counts("SELECT value, count(*) FROM reports, json_each(reports.chains) GROUP BY 1 ORDER BY 2 DESC LIMIT 30"),
        "Tags (top 60)": counts(f"SELECT value, count(*) FROM findings f, json_each(f.tags) WHERE {unique} "
                                "GROUP BY 1 ORDER BY 2 DESC LIMIT 60"),
    }
    out = ["# Knowledge bank filter values (counts of unique findings, or reports for categories/languages/chains)"]
    for title, rows in sections.items():
        out.append(f"\n## {title}\n" + ", ".join(f"{name} ({n:,})" for name, n in rows))
    exploits = conn.execute("SELECT count(*), sum(poc_code IS NOT NULL) FROM exploits").fetchone()
    out.append(f"\n## Exploits\n{exploits[0]:,} DeFiHackLabs incidents ({exploits[1] or 0:,} with PoC code): kind=exploit")
    return "\n".join(out)


# ── JSON-RPC over stdio ─────────────────────────────────────────────────────

def tools() -> dict:
    table = {
        "search_findings": ("Search the local knowledge bank: ~89k audit findings (Sherlock, Code4rena, Pashov, Cyfrin, "
                            "Zellic, Trail of Bits, OtterSec, ChainSecurity, Spearbit via x23, ...) with contest payouts, "
                            "~2,400 real exploits (900+ with PoC code), and the Cyfrin checklist. Always show the link (or uid) for each result.",
                            SEARCH_SCHEMA, search_findings),
        "get_finding": ("Full text of one finding (with payouts) or exploit (with its PoC code) by the uid from search_findings.",
                        {"type": "object", "properties": {"uid": {"type": "string"}}, "required": ["uid"]}, get_finding),
        "get_filter_options": ("Valid filter values with counts: firms, categories, languages, chains, tags, severities.",
                               {"type": "object", "properties": {}}, get_filter_options),
    }
    return table


def handle(message: dict, conn, table: dict) -> dict | None:
    method, msg_id = message.get("method"), message.get("id")
    if msg_id is None:  # notification (notifications/initialized, cancelled): no reply
        return None
    if method == "initialize":
        version = (message.get("params") or {}).get("protocolVersion") or PROTOCOL_VERSION
        result = {"protocolVersion": version, "capabilities": {"tools": {}},
                  "serverInfo": {"name": "onchain-guard-kb", "version": "1.0"}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [{"name": name, "description": desc, "inputSchema": schema}
                            for name, (desc, schema, _) in table.items()]}
    elif method == "tools/call":
        params = message.get("params") or {}
        entry = table.get(params.get("name"))
        if entry is None:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": f"unknown tool {params.get('name')}"}}
        try:
            text, error = entry[2](conn, params.get("arguments") or {}), False
        except Exception as exc:  # a tool failure is a result the model can read, not a protocol error
            text, error = f"Error: {exc}", True
        result = {"content": [{"type": "text", "text": text}], "isError": error}
    else:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def serve(stdin=sys.stdin, stdout=sys.stdout) -> int:
    conn = connect()
    table = tools()
    print(f"onchain-guard-kb MCP server ready ({', '.join(table)})", file=sys.stderr)
    for line in stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            reply = handle(message, conn, table)
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()
    return 0
