from scsi.audit import recon


def _touch(path, text="contract A {}"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_foundry_src_wins_over_a_typescript_src_folder(tmp_path):
    _touch(tmp_path / "foundry.toml", '[profile.default]\nsrc = "contracts"\n')
    _touch(tmp_path / "src" / "index.ts", "export {}")
    _touch(tmp_path / "contracts" / "Pool.sol")
    assert recon.application_sources(tmp_path) == [tmp_path / "contracts" / "Pool.sol"]


def test_without_config_the_folder_holding_contracts_is_used(tmp_path):
    _touch(tmp_path / "src" / "cli.ts", "export {}")
    _touch(tmp_path / "contracts" / "Vault.sol")
    assert recon.application_sources(tmp_path) == [tmp_path / "contracts" / "Vault.sol"]
    _touch(tmp_path / "src" / "Token.sol")
    assert recon.application_sources(tmp_path) == [tmp_path / "src" / "Token.sol"]


def test_slash_separated_trigger_alternatives_each_match(monkeypatch):
    monkeypatch.setattr(recon.heuristics, "available", lambda: ["auctions-orders"])
    monkeypatch.setattr(recon.heuristics, "load",
                        lambda family: {"triggers": ["bid( / placeBid / highestBid", "x / y", "settleAuction"]})
    hits = recon._trigger_hits("auctions-orders", {"A.sol": "function placeBid() {}\nuint highestBid;\n"})
    assert [(h.trigger, h.locations) for h in hits] == [("placeBid", ["A.sol:1"]), ("highestBid", ["A.sol:2"])]


def test_via_ir_projects_are_detected_for_a_longer_build(tmp_path):
    assert not recon._via_ir(tmp_path)
    _touch(tmp_path / "foundry.toml", "[profile.default]\nsrc = \"contracts\"\n\n[profile.ci]\nvia_ir = true\n")
    assert recon._via_ir(tmp_path)
