# Chain-specific execution models: what EVM intuition gets wrong

Read by every hunter (and the mappers) when recon reports a non-EVM ecosystem
(`cosmwasm`, `cosmos-sdk`, `sui-move`, `aptos-move`, `move`, `solana`,
`solana-anchor`, `cairo`, `soroban`). Each section lists how the platform really behaves
and the questions that follow from it. Pattern cards for the platform:
`heuristics/cosmos-cosmwasm.yaml` (COS-*), `heuristics/solana-programs.yaml`
(SOL-*), `heuristics/cairo-starknet.yaml` (CAI-*), `heuristics/move-sui-aptos.yaml`
(MOV-*); Soroban has no card of its own (section 6 points to the
generic cards each lesson sharpened); chain-level Go/Rust (block
production, consensus, non-determinism) is `heuristics/node-client-offchain.yaml`
(NODE-*). Protocol math (AMMs, vaults, lending) is unchanged by the chain:
compare it with `defi-reference.md` as usual, but use the integer widths and
panic rules of the platform below.

The one question to ask on every platform: **which balances and state can
change without this program running, and which code runs without a user
transaction paying for it?** Most chain-specific findings are an answer to
one of those two.

---

## 1. CosmWasm contracts

### Execution model
- Entry points: `instantiate`, `execute` (one `ExecuteMsg` enum; every variant
  is an external function), `query` (read-only, but can call other contracts'
  queries), `migrate` (only via the chain's `MsgMigrateContract`, sent by the
  contract's wasmd admin), `sudo` (called by chain modules only, never by
  users), `reply` (result of a submessage), and `ibc_*` handlers for IBC-enabled
  contracts. Map every variant of every message enum; recon may miss some.
- No reentrancy in the EVM sense: a contract's returned messages run after its
  `execute` returns. But state is already committed at that point, so the
  "checks-effects-interactions" question becomes "what does my stored state
  claim if a later message fails?" (COS-04).
- Atomicity: a failing plain `CosmosMsg` reverts the whole transaction,
  including the contract's own writes. A `SubMsg` with `ReplyOn::Error` or
  `Always` catches the failure, reverts only that submessage's effects and
  calls `reply`; `ReplyOn::Success` replies only on success (a failure then
  reverts everything). Out-of-gas inside a submessage without its own
  `gas_limit` aborts the entire transaction regardless of `ReplyOn`.
- Queries to other contracts see committed state and can run arbitrary code of
  that contract (read-only); a malicious or upgradable queried contract can
  return anything, including values that make the caller's math panic.

### Funds and balances
- Native coins arrive in `info.funds: Vec<Coin>` with the message. Nothing
  checks them unless the contract does: denom, amount, number of coins, and
  funds sent to variants that should not take any (COS-01). `cw_utils::must_pay`,
  `one_coin`, `nonpayable` are the usual helpers.
- A contract's bank balance changes without the contract running: anyone can
  bank-send to it (no receive hook exists for native coins), IBC transfers can
  credit it, staking modules pay unbonded coins and rewards into it, and a
  tokenfactory denom's admin may be able to move or burn coins from it (below).
  `deps.querier.query_balance(contract, denom)` is therefore not the contract's
  accounting; prices, share values and reward rates must come from tracked
  totals (COS-02).
- CW20 tokens are separate contracts: they arrive through `Receive(Cw20ReceiveMsg)`
  where `info.sender` is the CW20 contract and `msg.sender` is the user. Check
  that the CW20 contract is the expected one; anyone can deploy a CW20 and call
  `Send` with any payload.

### Denoms
- A denom is a string, and its origin decides what it is: a native staking or
  fee denom (`uatom`, `uom`), an IBC voucher `ibc/<sha256(path/base_denom)>`
  (the same asset over a different channel path is a different denom; the hash
  does not say which chain issued it), or a tokenfactory denom
  `factory/<creator>/<subdenom>` minted at will by its creator. Allow-list
  denoms; never infer trust or price from prefixes (COS-03).
- Store the denom with every deposit, bid or position and settle in that
  denom; a config change must not change what an outstanding amount is paid in.

### Tokenfactory
- Any account can create `factory/<creator>/<subdenom>` (paying a creation fee)
  and becomes its admin: it mints, burns from its own balance, sets metadata,
  and can hand the admin role over.
- Depending on the capabilities the chain enables in its tokenfactory module
  (`EnableForceTransfer`, `EnableBurnFrom`, `EnableSetMetadata` in the widely
  forked CosmWasm token-factory module; check the chain's own fork), the admin can
  also **force-transfer** coins between any two accounts (`MsgForceTransfer`)
  and **burn from any account** (`MsgBurn` with `burn_from_address`). Some
  chains also attach bank send hooks (`MsgSetBeforeSendHook`) that run a
  contract on every transfer of the denom and can make transfers fail.
- Consequences for any contract that escrows user-chosen denoms (pools,
  farms, reward distributors, auctions, lending): the denom's admin can pull
  the escrowed coins out (or burn them), leaving the contract owing more than
  it holds, or block transfers of the denom so withdrawals revert. Questions:
  who can choose the denom; is it allow-listed; does the chain enable force
  transfer / burn-from / before-send hooks; what happens to other users' claims
  if the balance drops without the contract running?

### Addresses
- Validate every address from user input with `deps.api.addr_validate` and
  store `Addr`; compare `Addr` values, never strings (bech32 allows an all
  uppercase spelling and has a chain prefix). `Addr::unchecked` belongs in
  tests (COS-06).
- `instantiate2` gives predictable addresses; whoever controls the salt and
  code can pre-compute and front-run. Accounts can also be created at an
  address by sending it coins or by chain modules (vesting), which can block a
  later contract instantiation there (COS-07).

### Arithmetic, storage and gas
- `Uint128`/`Uint256` operators panic on overflow (`+`, `-`, `*`), `checked_*`
  return errors; `Decimal` is 18-decimal fixed point in `u128` and overflows at
  about 3.4e20 whole units, `Decimal256` is wider. A panic reverts the
  transaction: a reachable overflow on a mandatory path (claim, withdraw,
  emergency exit) is a DoS (MTH-13, MTH-15). Release builds with
  `overflow-checks = false` wrap raw `u128` arithmetic silently.
- Porting 256-bit EVM math to `u128` shrinks headroom by 2^128: recheck every
  product that the reference forms in `uint256` (StableSwap `D_P`, price
  squares, `mulDiv`).
- Gas is metered per byte read and written; `range` over a `Map` with no limit
  is unbounded. A list anyone can grow (positions, farms, denoms, queue
  entries) iterated in a mandatory path is a DoS.

### Lifecycle
- `migrate` must check the stored cw2 contract name and that the stored version
  is older (`ensure_from_older_version`), migrate every changed storage item,
  and set the new version.
- The wasmd admin (set at instantiation, changeable with `MsgUpdateAdmin`,
  removable with `MsgClearAdmin`) can replace the code. Compare who holds it
  with what the docs promise (immutable, DAO, multisig).

### Chain-invoked code
- `sudo` messages come from modules (IBC callbacks, cron/clock modules,
  hooks, governance). They have no `info.sender`; check every caller that can
  reach each `SudoMsg` variant and what happens if the callback never arrives
  or arrives twice (COS-10).

## 2. Cosmos SDK modules (Go)

### Messages and validation
- Each module exposes a `MsgServer`; handlers must do all validation
  themselves. `ValidateBasic` is deprecated since v0.50 and not guaranteed to
  run on every path. Check amounts (`sdkmath.Int` can be negative),
  `sdk.Coins` (`Validate()`: sorted, positive, no duplicates), addresses, and
  string lengths (COS-11).
- Privileged messages (`MsgUpdateParams`, ...) must compare the signer with
  the module authority (usually the gov module account). Unregistered msg or
  query servers make advertised features dead.
- `GetSigners` / the `cosmos.msg.v1.signer` option decide who must sign; a
  field used for authorization that is not the signer field is unauthenticated.

### Transaction pipeline and wrappers
- The AnteHandler (decorators) runs on a transaction's top-level messages:
  fees, signatures, nonces, custom restrictions. Messages can also reach a
  msg server through authz `MsgExec`, ICA host execution, CosmWasm contract
  dispatch (`Stargate`/`Any`, custom bindings), gov proposals and other
  modules. A restriction or fee that lives only in a decorator is bypassable
  (COS-05).

### Block hooks and determinism
- `PreBlocker`, `BeginBlocker`, `EndBlocker` run every block outside any user's
  gas meter. Unbounded loops over user-growable state, panics on user-supplied
  values, and contract calls without a gas limit halt the chain (NODE-03,
  NODE-04, COS-10). Errors handled with `continue` must not leave half-applied
  writes: use a cached context per item.
- Non-determinism (Go map iteration, `time.Now`, floats, goroutines, randomness
  outside consensus) splits consensus (NODE-05).

### Bank, module accounts, supply
- Module accounts hold coins for their module; fund-holding module accounts
  should be in the bank blocked-address list. Registered invariants that
  assert balance equality can be broken by a donation (COS-12).
- `SendCoins` to an address creates the account if it does not exist; bank
  send restrictions / hooks can make sends fail.
- `GetAllBalances` iterates every denom an address holds; anyone can add
  denoms to any address by sending dust.

### Staking and distribution
- Undelegation creates an unbonding entry (max entries per pair, default 7)
  that can be slashed before maturity; coins arrive at maturity with no
  message to the delegator. Redelegations are also capped and slashable.
- A validator that is jailed or leaves the active set has its delegations
  unbonded automatically. Tombstoned validators cannot return.
- Pending rewards are withdrawn automatically to the withdraw address whenever
  a delegation changes (delegate, undelegate, redelegate); the withdraw-address
  feature can be disabled by a parameter (`withdraw_addr_enabled`) (COS-08).

### IBC
- ICS-20: the source chain escrows (native denoms) or burns (vouchers); on an
  error ack or timeout it must refund exactly that, once. Receivers mint
  vouchers named by path hash.
- Applications and middleware must authenticate packets by port, channel and
  counterparty, not by a sender string in the payload. ORDERED channels close on
  a timeout; user-triggered traffic on them is a DoS lever. Packet-forward and
  memo-driven execution (IBC hooks) act with a derived or relayer identity:
  check whose authority the downstream action uses (COS-09).

## 3. Move: Sui

- Everything is an object with an owner: address-owned, shared (anyone can
  pass it to any `public`/`entry` function that takes it), immutable, or
  wrapped/dynamic-field children. Authorization is possession of an object
  (capabilities such as `AdminCap`, `TreasuryCap`): check that every privileged
  function takes the capability by reference, that capabilities are not `store`
  + transferable when they should not be, and that no function returns or
  shares one.
- Shared objects: every function that takes `&mut` of a shared object is
  callable by anyone with any arguments; validate all of them (pool, config,
  vault), including that the passed object is the expected instance (ids
  compared with stored ids) and not a look-alike of the same type.
- `public fun` is callable from any package and composable in programmable
  transaction blocks (PTBs): a user can call several functions in one
  transaction, pass results between them, and skip steps a front end would
  enforce. Invariants must hold at every public function boundary, not only
  across the intended sequence. `public(package)` limits callers to the package.
- Hot-potato structs (no `drop`, no `store`) enforce that a flash loan or
  receipt is consumed in the same transaction; check the repayment function
  verifies amount and pool identity from the potato.
- `Coin<T>`/`Balance<T>`: amounts are `u64`; arithmetic aborts on overflow, but
  bit shifts do not, and custom overflow-check helpers for shifts or wide
  multiplications must be exact (an off-by-one bound in such a helper drained
  a large Sui DEX in 2025). Casts from `u128`/`u256` to `u64` abort.
- Package upgrades keep old versions callable; shared objects need a version
  field checked by every function so old package versions cannot bypass new
  checks.
- Events are not authenticated by type alone: an off-chain consumer must check
  the emitting package id.
- `sui::clock::Clock` is the time source; epoch-based logic uses `ctx.epoch()`.

## 4. Move: Aptos

- `signer` is the authority; a function that takes `&signer` acts as that
  account. Resource accounts and objects hold a `SignerCapability` / `ExtendRef`
  that can generate their signer: anyone who can reach code that produces it
  controls everything the account owns.
- Objects (`Object<T>`): ownership is transferable unless `TransferRef` is
  used to disable ungated transfer; check who holds `TransferRef`,
  `DeleteRef`, `ExtendRef`, `MintRef`, `BurnRef`.
- Fungible assets: the newer FA standard allows dispatchable hooks
  (withdraw/deposit/balance can run custom code) and store freezing; a
  protocol that holds arbitrary FAs must handle hooks that fail or report
  different amounts, and frozen stores. Coin-to-FA migration means one asset
  can appear in both forms.
- `entry` vs `public`: `public` functions are callable by other modules; `entry`
  only from transactions. `#[randomness]` entry functions must be private
  entry (not public) so a caller cannot test-and-abort on the outcome.
- `friend`/`package` visibility restricts callers; check that privileged
  internals are not `public`.

## 5. Solana and Cairo

- Solana: see `heuristics/solana-programs.yaml` (account ownership/signer
  checks, PDAs, CPI, account lifecycle, lamport donations, Token-2022
  extensions including permanent delegate, which is Solana's equivalent of a
  force transfer, compute limits). Lamports and token balances can be sent to
  any account without the program running (SOL-09).
- Cairo/Starknet: see `heuristics/cairo-starknet.yaml` (felt arithmetic,
  storage address collisions, `get_caller_address` of 0, account
  `__validate__`, L1<->L2 messages).

## 6. Stellar / Soroban

Soroban contracts are Rust compiled to Wasm (`soroban-sdk`). Entry points are
the `pub fn`s of `#[contractimpl]` blocks (every fn of a `#[contractimpl]`
trait impl). Protocol math is the same as on EVM; the evidence in the bank is
the Code4rena K2 contest (an Aave-style lending fork, 2026-04), Blend v2 and a
few OtterSec and Halborn reports. K2 findings below are cited by local id
(`code4rena-reports:2026-04-k2:0:N:<ID>`).

### Resource budget, not gas
- Every transaction has a hard CPU and memory budget (K2 M-40 quotes the
  normal 100,000,000 CPU instruction limit). Exceeding it aborts the whole
  top-level call with `HostError: Error(Budget, ExceededLimit)`; it is not a
  contract error, so `try_invoke_contract` around an optional side effect does
  not contain it (M-40: up to 20 reward checkpoints per token, touched several
  times by one receive-aToken liquidation, cost about 104M CPU and blocked
  that liquidation mode).
- Every cross-contract call and every storage entry read costs budget. A
  health check that calls `balance_of` on every reserve flagged in the user's
  bitmap scales with the number of flags, including flags with zero balance
  (H-12: a borrower who flags 24 empty reserves makes `liquidation_call`
  exceed the budget). Ask: what is the worst-case cost of liquidating the most
  fragmented position a user can build, including incentive hooks, and does
  it fit with margin? Who controls the inputs to that cost (LIQ-08, EXT-10)?
- A vector kept in one storage entry is read and rewritten whole on every
  append; per-user histories grow until the entry cannot be processed (M-27,
  DOS-01).

### Storage types and TTL
- Three storage types: `temporary` (cheap, gone for good once its TTL
  expires), `persistent` (archived on expiry, restorable) and `instance`
  (shares the contract instance's TTL and is loaded on every call). Every
  entry has a time to live in ledgers that someone must extend
  (`extend_ttl`).
- Data the logic needs later must outlive every window that reads it.
  OtterSec found governance checkpoints in temporary storage with an 8 day
  TTL while vote period plus grace period can reach 10 days
  (`audit-archive:reports/ottersec/view-pdf_4eed61fe.pdf:0:2:OS-SGR-ADV-02`).
- Extending TTL is a write, and anyone who can reach the code that extends
  it controls the entry's lifetime. K2 M-12: a public `get_last_price`
  getter extended the TTL of the circuit-breaker baseline, so anyone could
  keep a stale baseline alive and make the next real price fail the
  max-change check (LOG-22).
- Ask for each entry: which storage type, who extends it and when, what
  happens when it is missing (a missing value read as "first use" or zero is
  a reset), and can a public read path extend it?

### Cross-contract calls are not type checked
- Typed clients generated from the callee's interface check arguments at
  compile time; raw `invoke_contract` / `try_invoke_contract` with a symbol
  and a `Vec<Val>` do not. A mismatch fails at run time during argument or
  return conversion.
- K2 M-20: configurator setters passed an extra leading `caller` argument to
  router functions taking `(asset, value)`, so supply cap, borrow cap and
  debt ceiling changes always failed. K2 M-09: incentives read
  `scaled_total_supply()` as `u128` while the tokens return `i128`; the
  conversion error fell into a `_ => 0` branch and reward checkpointing ran
  with zero supply. Test mocks that copied the wrong signature hid M-20.
- Ask: for every raw invocation, do the symbol, argument count, argument
  types and return type match the callee exactly (SEP-41 amounts are
  `i128`)? Which branch runs when the call or the conversion fails (EXT-17)?

### require_auth and actor forwarding
- `addr.require_auth()` authorises `addr` for the current invocation. A
  contract address is authorised for the calls it makes directly; a check
  deeper in the call tree does not see it unless that sub-invocation is
  authorised too.
- K2 M-34: the configurator checked the admin, then passed the admin address
  as `caller` to a router entry point that only accepts the configurator
  contract (`env.current_contract_address()`), so token upgrades always
  failed. K2 M-33: tokens stored the configurator as upgrade admin, but the
  upgrade ran as a nested router to token call that the configurator never
  authorised. Ask, for every privileged hop: which address does the callee
  authorise, does the caller pass exactly that address, and is a nested
  sub-call that requires auth actually authorised (ACL-16)?
- Calling back into a contract that is already executing does not behave like
  a top-level call. K2 M-38: the aToken's transfer asked the router to
  validate health, the router called `balance_of_with_index` back on the
  token contracts and the call failed with `TokenCallFailed`, although the
  same validation succeeds as a top-level router call. Soroban does not allow
  re-entry into a contract already on the call stack; map every hook that
  calls back into its caller.

### Tokens (SEP-41 and the Stellar Asset Contract)
- Reserve tokens implement the SEP-41 interface (`i128` amounts). Classic
  Stellar assets appear through their Stellar Asset Contract; any other
  SEP-41 token is arbitrary Wasm and may be upgradeable or under-deliver.
  K2 H-15 minted collateral for the requested amount after only checking
  that `transfer` succeeded (TKI-06); K2 H-08 forwarded the `amount_out` a
  pool reported instead of measuring the adapter's balance (EXT-06). The bank
  has no finding yet on Stellar Asset Contract specific behaviour; check
  issuer controls on any classic asset a protocol lists.
- Protocol receipt tokens (aTokens) are separate contracts with their own
  public `transfer`. A pause, blacklist or position cap enforced only in the
  router is bypassed through the token (K2 M-23), and a transfer hook that
  sets a collateral bit on the recipient lets anyone fill a victim's
  per-user slot cap with dust (M-07, DOS-11).

### Bounded structures
- Aave-style user configuration is a `u128` with two bits per reserve, so 64
  reserve ids at most. Ids from a monotonic counter that `drop_reserve` never
  recycles brick `init_reserve` after 64 cumulative listings (K2 M-04,
  DOS-15).
- A protocol constant reused as a loop bound for an unrelated list silently
  ignores entries past it: ACL and blacklist checks stopped at
  `MAX_RESERVES` = 64 (M-17, ACL-13); an asset list that grew past 64 was
  truncated on removal (M-28).
- Per-user caps (`MAX_USER_RESERVES` = 15) bound the health loop only if
  every path that sets a bit enforces them: K2 H-03 (collateral swap), H-12
  (collateral opt-in), M-07 (incoming transfer) and M-32 (wrong active-slot
  predicate) each break it (LOG-16).

### Integers, panics and the SDK
- Amounts are `i128`, fixed-point math is often `u128`/`U256`; conversions
  and narrowing panic or wrap. K2 M-37: a health factor computed in `U256`
  and narrowed to `u128` panicked for an account with one unit of debt;
  M-22: an AMM quote overflowed `i128` for 18-decimal reserves; OtterSec
  truncated a `u32` asset index to `u8`
  (`audit-archive:reports/ottersec/view-pdf_9818a01f.pdf:0:0:OS-REF-ADV-00`).
- Check `overflow-checks = true` in the release profile: without it Rust
  arithmetic wraps silently, and `soroban-sdk` up to 25.0.1 had overflow in
  `Bytes::slice`, `Vec::slice` and `gen_range` (`osv:GHSA-96xm-fv9w-pf3f:0:0:GHSA-96xm-fv9w-pf3f`).
  Signed `soroban-fixed-point-math` rounded in the wrong direction when the
  product and the divisor were both negative
  (`osv:GHSA-x5m4-43jf-hh65:0:0:GHSA-x5m4-43jf-hh65`).
- `#[contractimpl]` on a trait impl once exported the inherent fn instead of
  the trait fn when both had the same name
  (`osv:GHSA-4chv-4c6w-w254:0:0:GHSA-4chv-4c6w-w254`): check the SDK version
  and name collisions between inherent and trait functions.

### Lending lessons from K2 that are not chain specific
Liquidation that worsens health (H-01, LIQ-04); one exhausted collateral
asset treated as portfolio exhaustion, and the `==` boundary missed (H-04,
H-16, LIQ-18); self-liquidation through a `from == to` transfer (H-13,
TKN-05); flash liquidation repaid with the reserve's own funds (H-05,
LIQ-20); zero-scaled repay entering a dust-cleanup branch (H-11, LND-06);
cached oracle prices served before current configuration and freshness
checks (H-09, H-10, M-16, M-25, ORC-22); written-off deficit left out of
liquidity, rate and cap math (H-07, M-41, LND-24).
