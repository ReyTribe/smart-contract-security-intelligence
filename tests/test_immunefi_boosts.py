from scsi.knowledge.sources import SOURCES, immunefi_boosts
from scsi.knowledge.sources.base import DocRef

NEW = """# #34712 \\[SC-Medium] Malicious users can block repay debt transactions with no cost

**Submitted on Aug 21st 2024 at 18:18:25 UTC by @brivan for** [**Audit Comp | Acre**](https://immunefi.com/audit-competition/boost-acre)

* **Report ID:** #34712
* **Report Type:** Smart Contract
* **Report severity:** Medium
* **Target:** <https://github.com/thesis/acre/blob/main/solidity/contracts/stBTC.sol>
* **Impacts:**
  * Block stuffing
  * Griefing (e.g. no profit motive for an attacker, but damage to the users or the protocol)

## Description

## Brief

The \\`repayDebt\\` function can be blocked by a donation.

## Vulnerability Details

Donating 2 wei moves the conversion rate.

### Scenario

Alice front-runs Bob.

## Impact Details

Debt repayments revert.

## Recommendation

Track debt in shares.

## Proof of Concept

```solidity
## not a heading inside code
function testBlock() public {}
```
"""

OLD = """# 31495 - \\[SC - Critical] Users cannot claim rewards from RevenueHandler ...

Submitted on May 20th 2024 at 13:55:07 UTC by @OxAnmol for [Boost | Alchemix](https://immunefi.com/bounty/alchemix-boost/)

Report ID: #31495

Report type: Smart Contract

Report severity: Critical

Target: <https://github.com/alchemix-finance/alchemix-v2-dao/blob/main/src/VotingEscrow.sol>

Impacts:

* Permanent freezing of unclaimed yield


## Description
## Bug Description
Rewards are lost.
## Proof of Concept
forge test
"""

EXPORT = """# Boost \\_ Firedancer v0.1 34290 - \\[Blockchain\\_DLT - Medium] bank tile overflow

Submitted on Thu Aug 08 2024 11:40:14 GMT-0400 (Atlantic Standard Time) by @gln for [Boost | Firedancer v0.1](https://immunefi.com/bounty/firedancer-boost/)

Report ID: #34290

Report type: Blockchain/DLT

Report severity: Medium

Impacts:

* Process to process RCE between sandboxed tiles

## Description
Overflow in the bank tile.
"""

SLUG = """# 56730 sc insight transmuter tokenuri is not eip 721 compliance

> **Submitted on Oct 19th 2025 at 23:38:25 UTC by @lirezarazavi for** [**Audit Comp | Alchemix V3**](https://immunefi.com/audit-competition/alchemix-v3-audit-competition)

* **Report ID:** #56730
* **Report severity:** Insight
* **Impacts:** Contract fails to deliver promised returns, but doesn't lose value

## Description
tokenURI reverts.
"""

FULL_TITLE = """# #36807 \\[SC-Critical] attackers can create dynamic loc with any credited amount with very small co...

## #36807 \\[SC-Critical] Attackers can create dynamic LOC with any credited amount

**Submitted on Nov 15th 2024 at 11:01:21 UTC by @perseverance for** [**Audit Comp | Anvil: Letters of Credit**](https://immunefi.com/audit-competition/x)

* **Report ID:** #36807
* **Report Type:** Smart Contract
* **Report severity:** Critical

### Description
Collateral is not checked.
"""

WEBSITE = """# #33692 \\[W\\&A-Low] Reflected XSS in validator gui

**Submitted on Jul 26th 2024 at 14:07:57 UTC by @neplox for** [**Audit Comp | Shardeum: Ancillaries**](https://immunefi.com/x)

* **Report ID:** #33692
* **Report Type:** Websites and Applications
* **Report severity:** Low

## Description
XSS.
"""


def test_registered_and_sequential():
    assert SOURCES["immunefi-boosts"] is immunefi_boosts.ImmunefiBoostsSource
    assert immunefi_boosts.ImmunefiBoostsSource.workers == 1
    assert immunefi_boosts.MIN_INTERVAL >= 0.5


def test_new_layout_heading_bullets_and_sections():
    report = immunefi_boosts.parse_report(NEW, "acre/34712-sc-medium-x.md")
    assert report["id"] == "34712"
    assert report["title"] == "Malicious users can block repay debt transactions with no cost"
    assert (report["severity"], report["type"], report["whitehat"]) == ("Medium", "Smart Contract", "brivan")
    assert report["protocol"] == "Acre" and str(report["submitted"]) == "2024-08-21"
    assert report["impacts"] == ["Block stuffing",
                                 "Griefing (e.g. no profit motive for an attacker, but damage to the users or the protocol)"]
    sections = report["sections"]
    assert "blocked by a donation" in sections["description"] and "Alice front-runs Bob" in sections["description"]
    assert sections["impact"] == "Debt repayments revert."
    assert sections["recommendation"] == "Track debt in shares."
    assert "not a heading inside code" in sections["poc"]


def test_older_layouts():
    old = immunefi_boosts.parse_report(OLD, "alchemix/31495-sc-critical-users.md")
    assert (old["id"], old["severity"], old["type"], old["whitehat"]) == ("31495", "Critical", "Smart Contract", "OxAnmol")
    assert old["title"] == "Users cannot claim rewards from RevenueHandler ..."
    assert old["protocol"] == "Alchemix" and old["impacts"] == ["Permanent freezing of unclaimed yield"]
    assert old["sections"]["description"] == "Rewards are lost." and old["sections"]["poc"] == "forge test"

    export = immunefi_boosts.parse_report(EXPORT, "firedancer-v0.1/boost-_-firedancer-v0.1-34290-blockchain_dlt-medium-x.md")
    assert (export["id"], export["severity"], export["type"]) == ("34290", "Medium", "Blockchain/DLT")
    assert export["title"] == "bank tile overflow" and str(export["submitted"]) == "2024-08-08"

    slug = immunefi_boosts.parse_report(SLUG, "alchemix-v3/56730-sc-insight-x.md")
    assert slug["title"] == "Transmuter tokenuri is not eip 721 compliance"
    assert (slug["severity"], slug["type"], slug["whitehat"]) == ("Insight", "Smart Contract", "lirezarazavi")
    assert slug["impacts"] == ["Contract fails to deliver promised returns, but doesn't lose value"]

    full = immunefi_boosts.parse_report(FULL_TITLE, "anvil-letters-of-credit/36807-sc-critical-x.md")
    assert full["title"] == "Attackers can create dynamic LOC with any credited amount"
    assert (full["severity"], full["whitehat"], full["protocol"]) == ("Critical", "perseverance", "Anvil: Letters of Credit")


def test_severity_and_type_mapping():
    assert immunefi_boosts.normalise_severity("SC - Critical") == "Critical"
    assert immunefi_boosts.normalise_severity("Insight") == "Insight"
    assert immunefi_boosts.normalise_severity("n/a") is None
    assert immunefi_boosts.report_type("SC") == "Smart Contract"
    assert immunefi_boosts.report_type("Blockchain_DLT") == "Blockchain/DLT"
    assert immunefi_boosts.report_type("W&A") == immunefi_boosts.report_type("Websites & Apps") == "Websites and Applications"
    assert immunefi_boosts.protocol_name("Audit Comp | Flare | FAssets") == "Flare FAssets"


def _content(*files):
    return "".join(f"{immunefi_boosts.FILE_MARK}{path} -->\n{text}\n" for path, text in files)


def test_parse_groups_one_report_per_competition_and_skips_websites():
    source = immunefi_boosts.ImmunefiBoostsSource()
    ref = DocRef(external_id="acre", fetch_url="", url="", title="Acre", version="v")
    content = _content(("acre/34712-sc-medium-x.md", NEW), ("acre/31495-sc-critical-y.md", OLD),
                       ("acre/33692-w-and-a-low-z.md", WEBSITE))
    parsed = source.parse(ref, content)
    assert len(parsed.reports) == 1
    report = parsed.reports[0]
    assert report.firm == "Immunefi" and report.protocol == "Acre" and report.validity == "valid"
    assert (report.report_date, report.date_method) == ("2024-05-01", "contest-month")
    assert [f.local_id for f in report.findings] == ["#34712", "#31495"]
    first = report.findings[0]
    assert first.finders == ["brivan"] and first.severity_original == "Medium"
    assert first.url == "https://reports.immunefi.com/acre/34712-sc-medium-x"
    assert "report-type:smart-contract" in first.source_tags and "immunefi-impact:Block stuffing" in first.source_tags
    assert source.parse(ref, _content(("acre/33692-w-and-a-low-z.md", WEBSITE))).reports == []
    assert source.parse(ref, f"{immunefi_boosts.SKIP_MARK}held out -->\n").reports == []


def test_discovery_groups_folders_with_stable_versions(monkeypatch):
    tree = [{"path": p, "sha": s, "type": "blob"} for p, s in [
        ("README.md", "r"), ("MIRROR.json", "m"), ("acre/README.md", "a0"), ("acre/1-sc-low-a.md", "a1"),
        ("acre/2-sc-high-b.md", "a2"), ("alchemix-v3/sub/3-sc-low-c.md", "c1"), ("alchemix-v3/4-sc-low-d.md", "c2"),
        ("tare-contest/5-sc-low-e.md", "t1")]]

    class FakeHttp:
        def github_tree(self, repo, branch):
            return tree

    monkeypatch.setattr(immunefi_boosts, "MIN_INTERVAL", 0)
    monkeypatch.setattr(immunefi_boosts, "held_out", lambda name: "tare" in name)
    source = immunefi_boosts.ImmunefiBoostsSource()
    refs = {ref.external_id: ref for ref in source.discover(FakeHttp())}
    assert sorted(refs) == ["acre", "alchemix-v3"]  # held-out folder skipped, root files ignored
    assert refs["acre"].extra["files"] == ["acre/1-sc-low-a.md", "acre/2-sc-high-b.md"]
    assert refs["alchemix-v3"].extra["files"] == ["alchemix-v3/4-sc-low-d.md", "alchemix-v3/sub/3-sc-low-c.md"]

    again = {ref.external_id: ref for ref in source.discover(FakeHttp())}
    assert again["acre"].version == refs["acre"].version
    tree[3]["sha"] = "a1-changed"
    changed = {ref.external_id: ref for ref in source.discover(FakeHttp())}
    assert changed["acre"].version != refs["acre"].version
    assert changed["alchemix-v3"].version == refs["alchemix-v3"].version


def test_fetch_reads_raw_github_only(monkeypatch):
    monkeypatch.setattr(immunefi_boosts, "MIN_INTERVAL", 0)
    monkeypatch.setattr(immunefi_boosts, "held_out_text", lambda text: False)
    seen = []

    class FakeHttp:
        def text(self, url, **kwargs):
            seen.append(url)
            return NEW if url.endswith("a.md") else None

    ref = DocRef(external_id="acre", fetch_url="", url="", title="Acre", version="v",
                 extra={"files": ["acre/1-sc-low-a.md", "acre/2-gone.md"]})
    content = immunefi_boosts.ImmunefiBoostsSource().fetch(FakeHttp(), ref)
    assert all(url.startswith("https://raw.githubusercontent.com/immunefi-team/") for url in seen)
    assert immunefi_boosts.split_files(content) == [("acre/1-sc-low-a.md", NEW + "\n")]
