import pytest

from scsi.knowledge import query
from scsi.knowledge.dedup import deduplicate, normalize_title, protocol_key, title_id
from scsi.knowledge.store import connect
from scsi.knowledge.sync import rebuild_search_index


@pytest.mark.parametrize("title, expected_id, expected_title", [
    ("[M-02] Bank#claim - Silent failure", "M02", "bank claim silent failure"),
    ("F-2023-0413 - Data Consistency - High", "F20230413", "data consistency"),
    ("L-16. Use of uninitialized `x`", "L16", "use of uninitialized x"),
    ("QA-03: Missing events", "QA03", "missing events"),
    ("ERC20 tokens with fees break accounting", None, "erc20 tokens with fees break accounting"),
    ("ERC-20 approve race", None, "erc 20 approve race"),
    ("EIP-712 domain is missing chainId", None, "eip 712 domain is missing chainid"),
])
def test_title_normalization(title, expected_id, expected_title):
    assert title_id(title) == expected_id
    assert normalize_title(title) == expected_title


def test_protocol_key_drops_dates_and_boilerplate_but_keeps_versions():
    assert protocol_key("hashlock-tomcat-2023-07-tomcat-2", "x") == protocol_key("hashlock-tomcat-2023-07-tomcat", "x")
    assert protocol_key("Immutable Ratings v2 smart contract audit", "x") != protocol_key("Immutable Ratings", "x")
    assert protocol_key(None, "report-7") == "report-7"


def _add(conn, source, protocol, date, findings):
    doc = conn.execute(
        "INSERT INTO documents (source, external_id, url, content_hash, raw_path, fetched_at) "
        "VALUES (?, ?, 'u', 'h', 'p', 'now')", (source, f"{protocol}-{date}")
    ).lastrowid
    report = conn.execute(
        "INSERT INTO reports (document_id, protocol, report_date) VALUES (?, ?, ?)", (doc, protocol, date)
    ).lastrowid
    ids = []
    for title, description in findings:
        ids.append(conn.execute(
            "INSERT INTO findings (uid, report_id, title, severity, description, body) VALUES (?, ?, ?, 'high', ?, ?)",
            (f"{doc}:{title}", report, title, description, f"{title}\n{description}"),
        ).lastrowid)
    return ids


def test_dedup_merges_repeats_and_keeps_distinct_issues():
    conn = connect()
    stale = "Chainlink latestRoundData answer is used without checking updatedAt freshness"
    a = _add(conn, "x23", "acme-2024-01", "2024-01-01", [
        ("Missing stale price validation in Chainlink aggregator", stale),
        ("Missing stale price validation in chainlink's agreggator", stale),
        ("Wrong rounding direction in previewMint()", "rounds down instead of up"),
        ("Wrong rounding direction in previewWithdraw()", "rounds down instead of up"),
        ("F-2024-0001 - Data Consistency", "fee is not updated"),
        ("F-2024-0002 - Data Consistency", "owner can be zero"),
    ])
    # Fix-review of the same audit, published later by the same firm.
    b = _add(conn, "x23", "acme-2024-01-2", "2024-03-01", [
        ("Missing stale price validation in Chainlink aggregator", stale),
    ])
    other = _add(conn, "x23", "different-protocol", "2023-01-01", [
        ("Missing stale price validation in Chainlink aggregator", stale),
    ])

    result = deduplicate(conn)
    dup = {row["id"]: row["duplicate_of"] for row in conn.execute("SELECT id, duplicate_of FROM findings")}

    # One cluster; the canonical copy comes from the earlier report, and
    # within it the richer wording wins the tie.
    canonical = a[1]
    assert dup[canonical] is None
    assert dup[a[0]] == canonical and dup[b[0]] == canonical
    assert dup[a[2]] is None and dup[a[3]] is None  # different functions
    assert dup[a[4]] is None and dup[a[5]] is None  # different explicit ids
    assert dup[other[0]] is None                   # same bug, different protocol: not a duplicate
    assert result["duplicates"] == 2

    rebuild_search_index(conn)
    hits = query.search(conn, "stale price chainlink", kinds=("finding",), before="2024-02-01")
    assert {h.ref_id for h in hits} == {canonical, other[0]}

    # Re-running is idempotent.
    assert deduplicate(conn)["duplicates"] == 2


def test_dedup_links_findings_naming_the_same_judged_issue_across_protocol_names():
    conn = connect()
    judging = _add(conn, "sherlock", "tokemak", "2023-06-01", [("Maverick oracle can be manipulated", "spot price")])
    pdf = _add(conn, "sherlock-reports", "2023.08.29 - Final - Tokemak V2 Audit Report", "2023-08-29",
               [("Maverick oracle can be manipulated", "spot price"), ("H-02 Other issue", "x")])
    other = _add(conn, "sherlock", "elsewhere", "2023-06-01", [("Unrelated bug", "y")])
    issue = "https://github.com/sherlock-audit/2023-06-tokemak-judging/issues/635"
    conn.executemany("UPDATE findings SET url = ? WHERE id = ?",
                     [(issue, judging[0]), (issue + "#c", pdf[0]),
                      # a report-wide PDF link is shared by every finding: never a duplicate signal
                      ("https://github.com/sherlock-protocol/sherlock-reports/blob/main/a.pdf", pdf[1]),
                      ("https://github.com/sherlock-protocol/sherlock-reports/blob/main/a.pdf", other[0])])
    deduplicate(conn)
    dup = {row["id"]: (row["duplicate_of"], row["dedup_reason"])
           for row in conn.execute("SELECT id, duplicate_of, dedup_reason FROM findings")}
    assert dup[pdf[0]][0] == judging[0] and dup[pdf[0]][1].endswith("cross-report:issue-url")
    assert dup[judging[0]][0] is None and dup[pdf[1]][0] is None and dup[other[0]][0] is None

    rebuild_search_index(conn)
    # the search index holds canonical findings only, so the republished copy is not returned twice
    assert [h.ref_id for h in query.search(conn, "maverick oracle", kinds=("finding",))] == [judging[0]]
    assert query.search(conn, "maverick oracle", kinds=("finding",), firm="nobody") == []
