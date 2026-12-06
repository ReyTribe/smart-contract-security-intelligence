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
