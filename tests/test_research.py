import json

from scsi.audit import research


def _target(tmp_path, origin):
    project = tmp_path / "target" / "src" / "repo"
    project.mkdir(parents=True)
    (tmp_path / "target" / "target.json").write_text(json.dumps({"origin": origin}))
    return project


def test_held_out_contests_and_eval_clones_get_no_web(tmp_path, monkeypatch):
    holdout = tmp_path / "holdout.json"
    holdout.write_text(json.dumps({"documents": [{"repo": "sherlock-audit/2026-07-tare"}]}))
    monkeypatch.setattr(research, "HOLDOUT_FILE", holdout)
    assert not research.status(_target(tmp_path / "a", "https://github.com/sherlock-audit/2026-07-tare")).allowed
    assert research.status(_target(tmp_path / "b", "https://github.com/acme/vault")).allowed
    assert not research.status(_target(tmp_path / "c", "https://github.com/acme/vault"), enabled=False).allowed
    monkeypatch.setattr(research, "PROJECT_ROOT", tmp_path / "d")
    clone = tmp_path / "d" / "data" / "eval" / "2025-11-x" / "repo"
    clone.mkdir(parents=True)
    assert "evaluation clone" in research.status(clone).reason


def test_leads_need_a_source_a_claim_and_an_allowed_site(tmp_path):
    (tmp_path / "research.json").write_text(json.dumps({"leads": [
        {"kind": "fork", "title": "Forked from Aave v3", "url": "https://github.com/aave/aave-v3-core",
         "claim": "Pool.sol is Aave v3.0.2 with the flash-loan fee removed", "relevance": ["Pool.sol:flashLoan"],
         "confidence": "high"},
        {"kind": "exploit", "url": "https://x.com/someone/status/1", "claim": "a thread"},
        {"kind": "spec", "url": "javascript:alert(1)", "claim": "x"},
        {"kind": "made-up", "url": "https://eips.ethereum.org/EIPS/eip-4626", "claim": "maxWithdraw MUST not revert"},
    ]}))
    kept, problems = research.render(tmp_path)
    assert kept == 2 and len(problems) == 2
    text = (tmp_path / "research.md").read_text()
    assert "R-01 [fork, high confidence]" in text and "R-02 [other, low confidence]" in text
    assert "x.com" not in text.split("## Dropped")[0]
    assert research.deny_rules() == [f"WebFetch(domain:{d})" for d in research.BLOCKED_DOMAINS]


def test_report_lists_the_sources_consulted(tmp_path):
    from scsi.audit import report

    assert report.research_section(tmp_path) == []
    (tmp_path / "research.json").write_text(json.dumps({"leads": [
        {"kind": "prior-audit", "title": "Spearbit review 2025", "url": "https://example.org/r.pdf", "claim": "M-3 acknowledged"}]}))
    research.render(tmp_path)
    assert "- [R-01] Spearbit review 2025 (prior-audit): https://example.org/r.pdf" in report.research_section(tmp_path)
