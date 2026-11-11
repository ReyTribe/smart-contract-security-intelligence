import io
import json

from scsi.knowledge import mcp
from scsi.knowledge.store import connect
from scsi.knowledge.sync import rebuild_search_index


def _rpc(*messages, monkeypatch=None):
    out = io.StringIO()
    mcp.serve(io.StringIO("".join(json.dumps(m) + "\n" for m in messages) + "not json\n"), out)
    return [json.loads(line) for line in out.getvalue().splitlines()]


def _seed():
    conn = connect()
    doc = conn.execute("INSERT INTO documents (source, external_id, url, content_hash, raw_path, fetched_at) "
                       "VALUES ('sherlock', 'acme', 'u', 'h', 'p', 'now')").lastrowid
    report = conn.execute("INSERT INTO reports (document_id, firm, protocol, report_date, categories) "
                          "VALUES (?, 'Sherlock', 'Acme Lending', '2024-05-01', '[\"lending\"]')", (doc,)).lastrowid
    conn.execute("INSERT INTO findings (uid, report_id, title, severity, body, tags, url) VALUES "
                 "('s:acme:H-01', ?, 'Stale oracle price lets borrowers over-borrow', 'high', "
                 "'latestRoundData updatedAt is never checked', '[\"oracle\"]', 'https://github.com/x/y/issues/1')", (report,))
    conn.commit()
    rebuild_search_index(conn)


def test_mcp_lists_tools_searches_and_shows(monkeypatch):
    monkeypatch.delenv("SOLODIT_API_KEY", raising=False)
    _seed()
    replies = _rpc(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "search_findings", "arguments": {"query": "stale oracle", "firm": "sherl", "tag": "oracle"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_finding", "arguments": {"uid": "s:acme:H-01"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_filter_options", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "search_findings", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 7, "method": "nope"},
    )
    by_id = {r["id"]: r for r in replies}
    assert len(replies) == 8  # no reply to the notification; a parse error for the junk line
    assert by_id[1]["result"]["protocolVersion"] == "2025-03-26"
    assert [t["name"] for t in by_id[2]["result"]["tools"]] == ["search_findings", "get_finding", "get_filter_options"]
    text = by_id[3]["result"]["content"][0]["text"]
    assert "Stale oracle price" in text and "s:acme:H-01" in text and "https://github.com/x/y/issues/1" in text
    assert "latestRoundData" in by_id[4]["result"]["content"][0]["text"]
    assert "Sherlock (1)" in by_id[5]["result"]["content"][0]["text"]
    assert by_id[6]["result"]["isError"] is True  # missing query: a readable tool error, not a crash
    assert by_id[7]["error"]["code"] == -32601
    assert by_id[None]["error"]["code"] == -32700


def test_mcp_respects_replay_cutoff(monkeypatch):
    _seed()
    monkeypatch.setenv("SCSI_KB_BEFORE", "2024-01-01")
    replies = _rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "get_finding", "arguments": {"uid": "s:acme:H-01"}}})
    assert "No finding" in replies[0]["result"]["content"][0]["text"]


def test_solodit_tool_only_with_key_and_maps_claudit_filters(monkeypatch):
    assert "solodit_search" not in mcp.tools(None)
    assert "solodit_search" in mcp.tools(mcp.Solodit("k"))
    body = mcp.solodit_body({"keywords": "flash loan", "severity": ["high"], "firms": ["Sherlock"],
                             "sort_by": "Rarity", "max_finders": 1, "page_size": 500})
    assert body == {"page": 1, "pageSize": 100, "filters": {
        "keywords": "flash loan", "impact": ["HIGH"], "firms": [{"value": "Sherlock"}],
        "sortField": "Rarity", "sortDirection": "Desc", "maxFinders": "1"}}
