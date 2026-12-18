"""Program scope import (pasted text / JSON / CSV), scope targets (several contracts, one fork harness)
and the bytecode decompiler wiring."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from scsi import bounty, scope_import
from scsi.targets import ingest, onchain
from scsi.web import api, jobs

A, B, C = "0x" + "1" * 40, "0x" + "2" * 40, "0x" + "3" * 40

# Copied from a program page: tabs, "Copy" buttons, explorer links, severities on their own lines.
PASTE = f"""Fence Finance
Primacy of Impact
PoC required

Assets in scope
Target\tType
https://snowtrace.io/address/{A}\tSmart Contract - FenceVault\tAdded on 12 Jan 2026
Copy
StrategyManager
{B}
Avalanche
https://github.com/fence-finance/contracts
https://app.fence.finance\tWebsites and Applications
{C}\tOracle (Base)

Impacts in Scope
Critical
Direct theft of any user funds, whether at-rest or in-motion, other than unclaimed yield
Permanent freezing of funds
High
Temporary freezing of funds
Medium
Oracle returns a stale price used by the vault

Rewards by threat level
Smart Contract
Critical
USD 10,000 - USD 100,000
High: USD $5,000

Out of scope & rules
Impacts caused by attacks requiring access to leaked keys/credentials
Third party oracle data errors
"""


def test_pasted_program_page_becomes_a_scope_proposal():
    result = scope_import.parse(PASTE)
    assets = {a["value"]: a for a in result["assets"]}
    assert assets[A]["chain"] == "avalanche" and assets[A]["label"] == "FenceVault"     # chain from the explorer link
    assert assets[B]["chain"] == "avalanche" and assets[B]["label"] == "StrategyManager"  # name and chain on nearby lines
    assert assets[C]["chain"] == "base"
    assert assets["https://github.com/fence-finance/contracts"]["kind"] == "github"
    assert assets["https://app.fence.finance"]["include"] is False                      # websites are offered, not ticked
    impacts = {i["impact"]: i for i in result["impacts"]}
    assert impacts["Permanent freezing of funds"]["severity"] == "critical"
    assert impacts["Temporary freezing of funds"]["known"] is True
    assert impacts["Oracle returns a stale price used by the vault"] == {
        "severity": "medium", "impact": "Oracle returns a stale price used by the vault", "known": False}
    assert result["rewards"] == [{"severity": "critical", "reward": "USD 10,000 - USD 100,000"},
                                 {"severity": "high", "reward": "USD $5,000"}]
    # "Impacts caused by ..." is an out-of-scope rule, not the start of an impacts section
    assert result["out_of_scope"] == ["Impacts caused by attacks requiring access to leaked keys/credentials",
                                      "Third party oracle data errors"]
    assert result["poc_required"] is True and result["primacy"] == "impact"
    assert any("2 chains" in w for w in result["warnings"])
    assert "Critical: USD 10,000 - USD 100,000" in scope_import.rewards_text(result["rewards"])


def test_scope_from_json_and_csv_files():
    data = {"name": "Demo", "assets": [{"address": A, "chain": "43114", "name": "Vault"}, B, "not-an-address"],
            "impacts": ["Protocol insolvency", {"impact": "Custom thing", "severity": "high"}],
            "rewards": {"critical": "$50k"}, "out_of_scope": ["admin keys"], "poc_required": False}
    result = scope_import.parse(json.dumps(data), "scope.json", default_chain="mainnet")
    assert [(a["value"], a["chain"], a["label"]) for a in result["assets"]] == [(A, "avalanche", "Vault"), (B, "mainnet", "")]
    assert result["impacts"][0] == {"severity": "critical", "impact": "Protocol insolvency", "known": True}
    assert result["rewards"] == [{"severity": "critical", "reward": "$50k"}] and result["poc_required"] is False
    assert any("not-an-address" in w for w in result["warnings"])

    csv_text = f"Name,Address,Network\nVault,{A},Avalanche C-Chain\nRouter,{B},polygon\nToken,{C},zksync\n"
    rows = scope_import.parse(csv_text, "scope.csv")["assets"]
    assert [(a["label"], a["chain"], a["include"]) for a in rows] == [("Vault", "avalanche", True), ("Router", "polygon", True),
                                                                      ("Token", None, False)]
    assert "chain not found" in rows[2]["problem"]


def test_impact_matching_tolerates_truncation_and_punctuation():
    assert scope_import.match_impact("Direct theft of any user funds, whether at-rest or in-motion")[1].endswith("unclaimed yield")
    assert scope_import.match_impact("  griefing (e.g. no profit motive for an attacker, but damage to the users or the protocol)")[0] == "medium"
    assert scope_import.match_impact("Critical") is None


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "SCSI_HOME", tmp_path / "home")
    monkeypatch.setattr(ingest, "TARGETS_ROOT", tmp_path / "targets")
    monkeypatch.setattr(ingest, "LEGACY_TARGETS_ROOT", tmp_path / "legacy-targets")
    monkeypatch.setattr(jobs, "JOBS_ROOT", tmp_path / "jobs")
    return TestClient(api.app, base_url="http://127.0.0.1")


def _program(client, platform="immunefi"):
    return client.post("/api/programs", json={"name": "Fence", "platform": platform, "authorized": True,
                                              "authorization_note": "public bounty"}).json()


def test_scope_import_is_reviewed_then_saved(client):
    program = _program(client)
    pid = program["id"]
    client.post(f"/api/programs/{pid}/assets", json={"kind": "address", "value": B, "chain": "avalanche"})
    proposal = client.post(f"/api/programs/{pid}/scope/parse", json={"text": PASTE}).json()
    assert len(client.get(f"/api/programs/{pid}").json()["assets"]) == 1                 # parsing saves nothing
    already = next(a for a in proposal["assets"] if a["value"] == B)
    assert already["include"] is False and already["problem"] == "already in scope"
    proposal["assets"] = [a | {"include": a["include"] and a["value"] != C} for a in proposal["assets"]]  # user unticks C
    saved = client.post(f"/api/programs/{pid}/scope/import", json={
        "assets": proposal["assets"], "impacts": proposal["impacts"], "out_of_scope": proposal["out_of_scope"],
        "rewards": proposal["rewards_text"], "poc_required": True, "primacy": "impact"}).json()
    values = [a["value"] for a in saved["program"]["assets"]]
    assert values == [B, A, "https://github.com/fence-finance/contracts"]
    assert saved["program"]["assets"][1]["notes"] == "FenceVault - Smart Contract"
    assert saved["program"]["poc_required"] is True and len(saved["program"]["impacts"]) == 4
    bad = [{"kind": "address", "value": A.replace("1", "z"), "chain": "avalanche", "include": True}]
    assert client.post(f"/api/programs/{pid}/scope/import", json={"assets": bad}).status_code == 400


def test_program_rules_feed_submission_readiness():
    program = bounty.Program(id="prg-0123456789", name="P", platform="hackenproof", url="", status="active",
                             authorized=True, authorization_note="x", created_at="", poc_required=True,
                             impacts=[{"severity": "critical", "impact": "Protocol insolvency"}])
    submission = bounty.Submission(id="s", run_id="r", finding_id="f", title="t", severity="low", status="draft",
                                   created_at="", snapshot={"poc": {"status": "failed"}}, impact="Theft of gas")
    blockers = bounty.readiness(program, submission)
    assert "this program requires a PoC and none has passed yet" in blockers
    assert any("not among the program's in-scope impacts" in b for b in blockers)


def test_programs_saved_by_a_newer_version_still_load(client):
    program = _program(client)
    path = bounty._path(program["id"])
    data = json.loads(path.read_text()) | {"field_from_the_future": 1}
    data["assets"] = [{"id": "ast-1", "kind": "address", "value": A, "chain": "mainnet", "new": True}]
    path.write_text(json.dumps(data))
    assert bounty.load(program["id"]).assets[0].value == A


def test_scope_target_job_fetches_one_chain_and_links_every_asset(client, monkeypatch):
    pid = _program(client)["id"]
    ids = [client.post(f"/api/programs/{pid}/assets", json={"kind": "address", "value": v, "chain": c, "notes": n}).json()["id"]
           for v, c, n in ((A, "avalanche", "Vault - Smart Contract"), (B, "avalanche", ""), (C, "base", ""))]
    seen = {}

    def fake_from_scope(contracts, chain, name, follow_proxy, context):
        seen.update(contracts=contracts, chain=chain, context=context)
        target = ingest.Target(id="scope-fence-1", kind="chain", origin=",".join(a for a, _ in contracts),
                               root="/nowhere", created_at="", chain=chain, build_ok=True)
        return target

    monkeypatch.setattr(ingest, "from_scope", fake_from_scope)
    client.patch(f"/api/programs/{pid}", json={"out_of_scope": ["admin keys"]})
    started = client.post(f"/api/programs/{pid}/scope-target", json={}).json()
    assert started["chain"] == "avalanche" and started["skipped"] == [C]                  # the chain most assets are on
    deadline = time.time() + 30
    while client.get(f"/api/jobs/{started['job_id']}").json()["status"] in {"queued", "running"}:
        assert time.time() < deadline
        time.sleep(0.1)
    assert seen["contracts"] == [(A, "Vault"), (B, "")] and "admin keys" in seen["context"]
    assets = client.get(f"/api/programs/{pid}").json()["assets"]
    assert [a["runs"] for a in assets] == [["scope-fence-1"], ["scope-fence-1"], []]
    assert client.post(f"/api/programs/{pid}/scope-target", json={"asset_ids": [ids[2]], "chain": "mainnet"}).status_code == 400


def test_scope_constants_and_context_remappings(tmp_path):
    used: set[str] = set()
    names = []
    for label in ("LendingPool", "Smart Contract - Vault", "lendingPool", "1inch router", "", "chain"):
        names.append(onchain.constant_name(label, used))
        used.add(names[-1])
    assert names == ["LENDING_POOL", "SMART_CONTRACT_VAULT", "LENDING_POOL_2", "C_1INCH_ROUTER", "CONTRACT", "CHAIN_2"]
    assert onchain.pascal_name("LENDING_POOL_2") == "LendingPool2"

    clone = tmp_path / "clone"
    (clone / "src" / "contracts").mkdir(parents=True)
    (clone / "src" / "contracts" / "Vault.sol").write_text("contract Vault {}")
    (clone / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\ncontracts/=src/contracts/\n")
    (clone / ".clone.meta").write_text(json.dumps({"targetContract": "Vault"}))
    lines = onchain.merge_clone(clone, tmp_path / "harness", "Vault")
    assert lines == ["src/Vault/:contracts/=src/Vault/contracts/"]                     # two clones never share a prefix
    assert (tmp_path / "harness" / "src" / "Vault" / "contracts" / "Vault.sol").exists()
    assert onchain.clone_contract_name(clone) == "Vault"

    # Verified layout: libraries sit under src/lib/ but the remapping still says lib/ (Derive v3 clones).
    verified = tmp_path / "verified"
    (verified / "src" / "lib" / "oz" / "contracts").mkdir(parents=True)
    (verified / "lib" / "forge-std").mkdir(parents=True)
    (verified / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\nopenzeppelin-contracts/=lib/oz/contracts/\n")
    assert onchain.merge_clone(verified, tmp_path / "harness", "App") == [
        "src/App/:openzeppelin-contracts/=src/App/lib/oz/contracts/"]

    readme = onchain.scope_readme("Fence", "avalanche", [
        {"constant": "VAULT", "address": A, "implementation": None, "source": "verified", "contract": "Vault",
         "sources": "src/Vault/", "interface": "src/interfaces/IVault.sol"},
        {"constant": "ROUTER", "address": B, "implementation": C, "source": "bytecode", "bytecode": f"bytecode/{C}/",
         "decompiled": True, "interface": "src/interfaces/IRouter.sol"}], "Out of scope: admin keys")
    assert "`ROUTER_IMPL`" in readme and "decompiled, approximate" in readme and "admin keys" in readme


def test_explorer_answers_become_source_files():
    standard = json.dumps({"language": "Solidity", "sources": {"src/A.sol": {"content": "contract A {}"},
                                                               "@oz/B.sol": {"content": "contract B {}"}}})
    assert ingest.explorer_sources("{" + standard + "}", "A") == {"src/A.sol": "contract A {}", "@oz/B.sol": "contract B {}"}
    assert ingest.explorer_sources(json.dumps({"X.sol": {"content": "x"}}), "X") == {"X.sol": "x"}
    assert ingest.explorer_sources("contract Flat {}", "Flat") == {"Flat.sol": "contract Flat {}"}
    assert ingest.explorer_sources("contract Flat {}", "../evil") == {"Contract.sol": "contract Flat {}"}
    assert ingest._safe_relative("../../etc/passwd") is None and str(ingest._safe_relative("/abs/x.sol")) == "abs/x.sol"
    assert str(ingest._safe_relative("contracts/./A.sol")) == "contracts/A.sol"


def test_decompile_without_heimdall_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(onchain, "heimdall_binary", lambda: None)
    result = onchain.decompile(tmp_path)
    assert result == {"decompiled": False, "cfg": False, "error": "heimdall not installed"}
    readme = onchain.bytecode_readme(A, "avalanche", [], result)
    assert "Not decompiled: heimdall not installed" in readme
    assert "APPROXIMATE" in onchain.bytecode_readme(A, "avalanche", [], {"decompiled": True, "cfg": True})
    assert "heimdall" in TestClient(api.app, base_url="http://127.0.0.1").get("/api/health").json()


@pytest.mark.skipif(onchain.heimdall_binary() is None, reason="heimdall-rs not installed")
def test_heimdall_decompiles_in_the_sandbox(tmp_path):
    # A tiny contract: returns 42 for any call. No network needed for the bytecode itself.
    (tmp_path / "runtime.hex").write_text("0x602a60005260206000f3\n")
    result = onchain.decompile(tmp_path, timeout=120)
    assert result["decompiled"], result["error"]
    assert (tmp_path / "decompiled" / "decompiled.sol").exists() and (tmp_path / "decompiled" / "abi.json").exists()
    assert result["cfg"] and (tmp_path / "cfg" / "cfg.dot").exists()
    assert not (tmp_path / ".bifrost").exists()                                         # its config went to a throwaway home


def test_harness_adopts_via_ir_and_newest_evm_from_verified_builds(tmp_path):
    harness, a, b = tmp_path / "h", tmp_path / "a", tmp_path / "b"
    for folder in (harness, a, b):
        folder.mkdir()
    (harness / "foundry.toml").write_text(onchain.FOUNDRY_TOML)
    (a / "foundry.toml").write_text('[profile.default]\nvia_ir = true\nevm_version = "prague"\n')
    (b / "foundry.toml").write_text('[profile.default]\nevm_version = "shanghai"\n')
    assert onchain.adopt_compiler_settings(harness, [a, b]) == ["via_ir = true, optimizer = true", "evm_version = prague"]
    text = (harness / "foundry.toml").read_text()
    assert "via_ir = true" in text and 'evm_version = "prague"' in text and "cancun" not in text
    assert onchain.adopt_compiler_settings(harness, [a, b]) == []   # idempotent
    harness2 = tmp_path / "h2"
    harness2.mkdir()
    (harness2 / "foundry.toml").write_text(onchain.FOUNDRY_TOML)
    (a / "foundry.toml").write_text('[profile.default]\nvia_ir = true\noptimizer = false\n')
    assert onchain.adopt_compiler_settings(harness2, [a]) == ["via_ir = true, optimizer = false"]
