# Chain-specific execution models: what EVM intuition gets wrong

Read by every hunter (and the mappers) when recon reports a non-EVM ecosystem
(`cosmwasm`, `cosmos-sdk`, `sui-move`, `aptos-move`, `move`, `solana`,
`solana-anchor`, `cairo`). Each section lists how the platform really behaves
and the questions that follow from it. Pattern cards for the platform:
`heuristics/cosmos-cosmwasm.yaml` (COS-*), `heuristics/solana-programs.yaml`
(SOL-*), `heuristics/cairo-starknet.yaml` (CAI-*), `heuristics/move-sui-aptos.yaml`
(MOV-*); chain-level Go/Rust (block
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
