from scsi.audit.recon import recon


def _project(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return tmp_path


def _entries(audit_map):
    return {c.path: sorted(f.name for f in c.entry_points) for c in audit_map.contracts}


ANCHOR = """use anchor_lang::prelude::*;

#[program]
pub mod vault {
    use super::*;
    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        helper(amount)
    }
    pub fn withdraw<'info>(ctx: Context<'_, '_, '_, 'info, Withdraw<'info>>, amount: u64) -> Result<()> { Ok(()) }
}

fn helper(amount: u64) -> Result<()> { Ok(()) }
"""


def test_anchor_program_instructions_are_entry_points(tmp_path):
    project = _project(tmp_path, {"Anchor.toml": "[programs.localnet]\n", "programs/vault/src/lib.rs": ANCHOR,
                                  "programs/vault/tests/t.rs": "pub fn not_scanned() {}"})
    m = recon(project, compile_project=False)
    assert m.ecosystem == "solana-anchor" and m.test_command == "anchor test" and not m.compiled
    assert _entries(m) == {"programs/vault/src/lib.rs": ["deposit", "withdraw"]}
    assert any(p.family == "access-control" and "relevant to solana-anchor code" in p.reasons for p in m.plan)


def test_cosmwasm_cosmos_move_and_cairo_entry_points(tmp_path):
    cases = {
        "cosmwasm": ({"Cargo.toml": '[dependencies]\ncosmwasm-std = "2"\n', "src/contract.rs":
                      "#[cfg_attr(not(feature = \"library\"), entry_point)]\npub fn execute(deps: DepsMut) {}\n"
                      "#[entry_point]\npub fn query(deps: Deps) {}\npub fn util() {}\n"},
                     {"src/contract.rs": ["execute", "query"]}),
        "cosmos-sdk": ({"go.mod": "require github.com/cosmos/cosmos-sdk v0.50.0\n", "x/bank/keeper/msg_server.go":
                        "package keeper\nfunc (k msgServer) Send(ctx context.Context) error { return nil }\n"
                        "func (k Keeper) internalThing() {}\nfunc EndBlocker(ctx sdk.Context) {}\n",
                        "x/bank/keeper/msg_server_test.go": "func TestX() {}"},
                       {"x/bank/keeper/msg_server.go": ["EndBlocker", "Send"]}),
        "sui-move": ({"Move.toml": "[dependencies]\nSui = { git = \"x\" }\n", "sources/pool.move":
                      "module p::pool {\n    public entry fun swap(x: u64) {}\n    public fun price(): u64 { 1 }\n"
                      "    fun inner() {}\n}\n"},
                     {"sources/pool.move": ["swap"]}),
        "cairo": ({"Scarb.toml": "[package]\n", "src/token.cairo":
                   "#[abi(embed_v0)]\nimpl TokenImpl of IToken<ContractState> {\n    fn transfer(ref self: ContractState) {}\n"
                   "    fn approve(ref self: ContractState) {}\n}\n#[external(v0)]\nfn mint(ref self: ContractState) {}\n"
                   "fn internal_helper() {}\n"},
                  {"src/token.cairo": ["approve", "mint", "transfer"]}),
    }
    for ecosystem, (files, expected) in cases.items():
        project = _project(tmp_path / ecosystem, files)
        m = recon(project, compile_project=False)
        assert m.ecosystem == ecosystem, ecosystem
        assert _entries(m) == expected, ecosystem


def test_cosmos_targets_get_the_cosmos_specialist(tmp_path):
    files = {"Cargo.toml": '[dependencies]\ncosmwasm-std = "2"\n', "src/contract.rs":
             "#[entry_point]\npub fn execute(deps: DepsMut, info: MessageInfo) {\n    let paid = info.funds;\n}\n"}
    m = recon(_project(tmp_path, files), compile_project=False)
    plan = {p.family: p for p in m.plan}
    assert "cosmos-cosmwasm" in plan and plan["cosmos-cosmwasm"].has_heuristics
    assert "relevant to cosmwasm code" in plan["cosmos-cosmwasm"].reasons


SOROBAN = """#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct Pool;

#[contractimpl]
impl Pool {
    pub fn supply(env: Env, from: Address, amount: i128) {}
    fn internal_helper(env: Env) {}
}

#[contractimpl]
impl Token for Pool {
    fn transfer(env: Env, from: Address, to: Address, amount: i128) {}
}

pub fn free_helper() {}
"""


def test_soroban_contractimpl_functions_are_entry_points(tmp_path):
    files = {"Cargo.toml": '[workspace.dependencies]\nsoroban-sdk = "22"\n', "contracts/pool/src/lib.rs": SOROBAN}
    m = recon(_project(tmp_path, files), compile_project=False)
    assert m.ecosystem == "soroban" and m.test_command == "cargo test"
    assert _entries(m) == {"contracts/pool/src/lib.rs": ["supply", "transfer"]}
    assert any(p.family == "external-calls" and "relevant to soroban code" in p.reasons for p in m.plan)


def test_bitcoin_protocol_code_gets_the_bitcoin_specialist(tmp_path):
    from scsi.audit.native import detect

    rgb = _project(tmp_path / "rgb", {"Cargo.toml": '[dependencies]\nrgb-consensus = "0.11"\nstrict_encoding = "2"\n',
                                      "src/validation.rs": "pub fn validate(consignment: &Consignment) -> Status {}\n"})
    assert detect(rgb) == ("bitcoin-rust", "cargo test")
    plan = {p.family: p for p in recon(rgb, compile_project=False).plan}
    assert "relevant to bitcoin-rust code" in plan["bitcoin-utxo"].reasons
    tapd = _project(tmp_path / "tapd", {"go.mod": "module x\nrequire github.com/btcsuite/btcd v0.24.0\n",
                                        "proof/verify.go": "package proof\nfunc Verify() {}\n"})
    assert detect(tapd) == ("bitcoin-go", "go test ./...")
    plain = _project(tmp_path / "plain", {"Cargo.toml": '[dependencies]\nserde = "1"\n', "src/lib.rs": "pub fn f() {}\n"})
    assert detect(plain) == ("rust", "cargo test")
