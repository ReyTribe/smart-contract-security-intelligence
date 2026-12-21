import json

from scsi.audit import flows, repeat


NOTE = {"function": "src/Pool.sol:swap", "contract": "Pool", "access": "anyone", "purpose": "Swaps",
        "reads": [], "writes": ["reserves"], "external_calls": ["token.transfer"], "value_flow": "tokens out",
        "assumptions": [], "invariants": []}


def _flow(entry="src/Pool.sol:swap", priority=3, sink_kind="value-out", **extra):
    return {"entry": entry, "actor": "anyone", "attacker_controls": ["amountIn", "minOut"],
            "trace": [f"{entry.split(':')[0]}:10 swap - reads reserves",
                      f"{entry.split(':')[0]}:30 _pay - transfers amountOut with slippage check on minOut"],
            "sink": "token.transfer(to, amountOut)", "sink_kind": sink_kind, "families": ["slippage-swaps"],
            "invariants": ["INV-01"], "risk": "output computed from reserves the caller can move first",
            "priority": priority, **extra}


def _audit(tmp_path, items):
    (tmp_path / "map").mkdir()
    notes = [NOTE, {**NOTE, "function": "src/Pool.sol:addLiquidity"},
             {**NOTE, "function": "src/Pool.sol:quote", "access": "anyone (view)"},
             {**NOTE, "function": "src/Pool.sol:_mint", "access": "internal"}]
    (tmp_path / "map" / "pool.json").write_text(json.dumps(notes))
    (tmp_path / "flows").mkdir()
    (tmp_path / "flows" / "pool.json").write_text(json.dumps(items))
    return tmp_path


def test_build_validates_ranks_batches_and_attaches_cards(tmp_path):
    audit = _audit(tmp_path, [_flow(), _flow(priority=1, sink_kind="other"),
                              {**_flow(), "trace": ["swap reads reserves"], "sink_kind": "nope"}])
    result = flows.build(audit, per_batch=3, max_batches=5)
    assert any("trace" in e for e in result["errors"]) and any("sink_kind" in e for e in result["errors"])
    assert result["flows"] == 2
    # addLiquidity changes state and is reachable but has no flow; view and internal functions are exempt.
    assert result["missing"] == ["src/Pool.sol:addLiquidity"]
    [batch] = result["batches"]
    assert batch["flows"] == ["F001", "F002"] and batch["cards"]
    assert all(card.startswith("SWP-") for card in batch["cards"][:1])
    brief = (audit / "paths" / "P01.md").read_text()
    assert "src/Pool.sol:30 _pay" in brief and "Questions:" in brief
    assert "not hunted" not in (audit / "flows.md").read_text()


def test_batches_cap_and_keep_entry_points_together(tmp_path):
    items = [_flow(entry=f"src/P{n}.sol:f", priority=1 + n % 3) for n in range(6)]
    audit = _audit(tmp_path, items)
    result = flows.build(audit, per_batch=1, max_batches=2)
    assert len(result["batches"]) == 2 and len(result["not_hunted"]) == 4
    assert "not hunted" in (audit / "flows.md").read_text()


def _hyp(hid, title, location, severity="medium", family="gap-economic"):
    return {"id": hid, "family": family, "variant": "novel", "title": title, "severity": severity,
            "confidence": "medium", "locations": [location], "description": f"{title} because of the math",
            "attack_path": ["call"], "preconditions": ["none"], "impact": "loss", "poc_plan": "test",
            "related_findings": []}


def test_repeat_brief_and_yield(tmp_path):
    (tmp_path / "hypotheses").mkdir()
    (tmp_path / "coverage").mkdir()
    (tmp_path / "audit-map.json").write_text(json.dumps({"contracts": [
        {"name": "Pool", "path": "src/Pool.sol", "kind": "contract", "abstract": False, "bases": [],
         "entry_points": ["swap", "addLiquidity"]}]}))
    first = [_hyp("GEC-H1", "Swap output ignores fee", "src/Pool.sol:30")]
    (tmp_path / "hypotheses" / "gap-economic.json").write_text(json.dumps(first))
    (tmp_path / "coverage" / "gap-economic.json").write_text(json.dumps(["src/Pool.sol:swap"]))

    path, number, id_prefix = repeat.brief(tmp_path, "gap-economic")
    text = path.read_text()
    assert number == 2 and id_prefix == "GEC-R2" and path.name == "gap-economic-r2.md"
    assert "GEC-H1" in text and "`src/Pool.sol:addLiquidity`" in text and "`src/Pool.sol:swap`" not in text

    second = [_hyp("GEC-R2-H1", "Swap output ignores fee", "src/Pool.sol:31"),
              _hyp("GEC-R2-H2", "First depositor inflates share price", "src/Pool.sol:80", severity="high")]
    (tmp_path / "hypotheses" / "gap-economic-r2.json").write_text(json.dumps(second))
    [row] = repeat.yield_report(tmp_path)
    assert row["new_ids"] == ["GEC-R2-H2"] and row["duplicates"] == {"GEC-R2-H1": "GEC-H1"}
    assert row["continue"] is True
    assert repeat.brief(tmp_path, "gap-economic")[1] == 3
    assert repeat.split("path-P01-r2") == ("path-P01", 2) and repeat.prefix("path-P01") == "PTH-P01"


def test_copies_merge_and_entry_points_take_turns(tmp_path):
    swaps = [_flow(), _flow(), _flow(sink_kind="accounting-write", sink="reserves update"),
             _flow(sink_kind="external-call", sink="hook call")]
    provide = _flow(entry="src/Pool.sol:addLiquidity", priority=1, sink_kind="value-in", sink="lp mint")
    audit = _audit(tmp_path, swaps + [provide])
    result = flows.build(audit, per_batch=1, max_batches=2)
    assert result["flows"] == 5 and result["distinct"] == 4  # the identical swap route counted once
    # swap has three distinct routes but addLiquidity still gets the second batch
    assert [b["entries"] for b in result["batches"]] == [["src/Pool.sol:swap"], ["src/Pool.sol:addLiquidity"]]
    assert result["missing"] == []
    assert "Same route drawn by another mapper: F002" in (audit / "paths" / "P01.md").read_text()


def test_routes_through_a_function_cover_it(tmp_path):
    flow = _flow()
    flow["trace"] = flow["trace"] + ["src/Pool.sol:55 addLiquidity - reached internally"]
    audit = _audit(tmp_path, [flow])
    assert flows.build(audit)["missing"] == []


def test_path_repeat_brief_stays_on_its_routes(tmp_path):
    swaps = [_flow(), _flow(sink_kind="accounting-write", sink="reserves update", priority=1),
             _flow(entry="src/Other.sol:g", sink="other payout")]
    audit = _audit(tmp_path, swaps)
    flows.build(audit, per_batch=1, max_batches=2)  # P01 = swap value-out, P02 = Other.g; F002 not hunted
    (audit / "hypotheses").mkdir()
    (audit / "hypotheses" / "path-P01.json").write_text(json.dumps(
        [_hyp("PTH-P01-H1", "Swap output ignores fee", "src/Pool.sol:30", family="path")]))
    path, number, id_prefix = repeat.brief(audit, "path-P01")
    text = path.read_text()
    assert id_prefix == "PTH-P01-R2" and "F002 `src/Pool.sol:swap`" in text
    assert "src/Other.sol" not in text and "epoch" not in text


def test_open_leads_feed_repeats_and_drop_once_covered(tmp_path):
    from scsi.audit import leads

    (tmp_path / "hypotheses").mkdir()
    (tmp_path / "hypotheses" / "gap-economic.json").write_text(json.dumps(
        [_hyp("GEC-H1", "Swap output ignores fee", "src/Pool.sol:30")]))
    (tmp_path / "open-leads").mkdir()
    (tmp_path / "open-leads" / "gap-economic.json").write_text(json.dumps([
        {"id": "L1", "title": "Reward denom admin can block every claim", "locations": ["src/Farm.sol:102"],
         "next_check": "does the chain's tokenfactory allow force transfer?"},
        {"id": "L2", "title": "Swap output ignores fee", "locations": ["src/Pool.sol:31"], "next_check": "x"},
        {"id": "L3", "title": "no location", "locations": ["somewhere"], "next_check": "x"}]))
    result = leads.collect(tmp_path)
    assert [lead["id"] for lead in result["open"]] == ["L1"] and len(result["errors"]) == 1
    assert "covered by GEC-H1" in (tmp_path / "open-leads.md").read_text()
    text = repeat.brief(tmp_path, "gap-economic")[0].read_text()
    assert "Your open leads" in text and "L1 Reward denom admin" in text and "L2 " not in text


def test_trust_dismissals_reopen_as_leads(tmp_path):
    from scsi.audit import leads

    (tmp_path / "dismissed").mkdir()
    (tmp_path / "dismissed" / "oracle.json").write_text(json.dumps([
        {"id": "D1", "title": "Beacon can report a stale index", "locations": ["src/Perp.sol:40"],
         "reason_class": "trust", "reason": "beacon is operated by the team"},
        {"id": "D2", "title": "Zero price", "locations": ["src/Perp.sol:44"], "reason_class": "guarded",
         "reason": "require at line 45"},
        {"id": "D3", "title": "bad class", "locations": ["src/Perp.sol:44"], "reason_class": "vibes", "reason": "x"}]))
    result = leads.collect(tmp_path)
    assert [lead["id"] for lead in result["open"]] == ["D1"] and result["dismissed"] == 2
    assert len(result["errors"]) == 1 and "skeptics judge" in result["open"][0]["next_check"]


def test_combiner_units_for_state_two_hunters_touch(tmp_path):
    from scsi.audit import combine

    (tmp_path / "map").mkdir()
    (tmp_path / "map" / "core.json").write_text(json.dumps([
        {"function": "src/Perp.sol:withdrawFees", "writes": ["totalMargin", "owner"]},
        {"function": "src/Perp.sol:liquidate", "writes": ["Perp.totalMargin (-=)", "badDebt"]}]))
    (tmp_path / "hypotheses").mkdir()
    (tmp_path / "hypotheses" / "fees.json").write_text(json.dumps(
        [_hyp("FEE-H1", "Fee withdrawal skips totalMargin haircut", "src/Perp.sol:30", family="fees")]))
    (tmp_path / "open-leads").mkdir()
    (tmp_path / "open-leads" / "liquidation.json").write_text(json.dumps([
        {"id": "L1", "title": "Socialisation divides by stale totalMargin", "locations": ["src/Perp.sol:90"],
         "next_check": "is totalMargin updated before badDebt is spread?"}]))
    units = combine.plan(tmp_path)
    assert [u["variable"] for u in units] == ["totalMargin"]
    assert units[0]["owners"] == ["fees", "liquidation"]
    text = (tmp_path / "combine" / "C01.md").read_text()
    assert "FEE-H1" in text and "liquidation/L1" in text and "withdrawFees" in text


def test_combiner_uses_declared_state_over_mapper_prose(tmp_path):
    """Mappers write prose ("all state touched by _effect"): with recon's declared variables only real
    state names become units, found anywhere in the entry, and constants are skipped (Rinero run)."""
    from scsi.audit import combine

    (tmp_path / "audit-map.json").write_text(json.dumps({"contracts": [{"state_variables": [
        "uint256 freezeGeneration", "mapping(bytes32 => Waiting) waiting", "uint8 MAX_WAITING"]}]}))
    (tmp_path / "map").mkdir()
    (tmp_path / "map" / "core.json").write_text(json.dumps([
        {"function": "src/W.sol:freeze", "writes": ["every pending item dropped, ++freezeGeneration"]},
        {"function": "src/W.sol:apply", "writes": ["all state touched by _effect", "MAX_WAITING slots"]}]))
    (tmp_path / "hypotheses").mkdir()
    (tmp_path / "hypotheses" / "a.json").write_text(json.dumps(
        [_hyp("A-H1", "Every freeze bumps freezeGeneration", "src/W.sol:3", family="a")]))
    (tmp_path / "hypotheses" / "b.json").write_text(json.dumps(
        [_hyp("B-H1", "All MAX_WAITING slots: freezeGeneration voids every signed change", "src/W.sol:9",
              family="b")]))
    units = combine.plan(tmp_path)
    assert [u["variable"] for u in units] == ["freezeGeneration"]
    assert units[0]["writers"] == ["src/W.sol:freeze"]


def test_miss_trace_finds_where_a_miss_was_lost(tmp_path):
    from scsi.audit.evaluate import trace_misses

    (tmp_path / "dismissed").mkdir()
    (tmp_path / "dismissed" / "oracle.json").write_text(json.dumps([
        {"id": "D1", "title": "Stale beacon price has no freshness check", "locations": ["src/Perp.sol:40"],
         "reason_class": "trust", "reason": "beacon is trusted"}]))
    (tmp_path / "coverage").mkdir()
    (tmp_path / "coverage" / "fees.json").write_text(json.dumps(["src/Fees.sol:withdraw"]))
    gt = [{"id": "H-10", "severity": "high", "title": "Stale beacon price has no freshness check",
           "locations": ["src/Perp.sol:42"], "summary": "beacon index used without freshness check"},
          {"id": "M-07", "severity": "medium", "title": "Fee withdrawal bypasses socialisation",
           "locations": ["src/Fees.sol:10"], "summary": "fees leave before bad debt"},
          {"id": "M-11", "severity": "medium", "title": "Blacklisted owner blocks liquidation",
           "locations": ["src/Liq.sol:10"], "summary": "usdc blacklist"}]
    result = trace_misses(tmp_path, gt, [], {})
    stages = {row["id"]: row["stage"] for row in result["misses"]}
    assert stages == {"H-10": "dismissed-by-hunter:trust", "M-07": "examined-not-raised",
                      "M-11": "never-examined"}
    assert result["mentioned_but_dismissed"] == 1
