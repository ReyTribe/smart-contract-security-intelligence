# Spec and reference conformance checklist

Used by the `gap-spec` hunter. A conformance bug is code that does something
other than what it promises: its own interface comments, the README, a standard
it claims to implement, or the reference implementation it ports. Pattern cards
rarely catch these, because nothing looks wrong locally: the function is
internally consistent, it just answers a different question than its caller
or the standard asks. Two misses in held-out contests were exactly this
(Sequence M-03: a signer function returns a constant where its interface says
"its own image hash"; M-04: a 4337 factory reverts where the standard says
return the address), and most of the Mantra DEX misses were StableSwap code
that drifted from Curve.

## How to work

1. **Collect the promises.** For every in-scope contract list:
   - the interfaces it implements, including interface files the mappers skipped
     (`interfaces/`, `I*.sol`): read their NatSpec, it is the contract;
   - every standard it claims (README, NatSpec, `supportsInterface`, names such
     as `validateUserOp`, `isValidSignature`, `convertToShares`, `onFlashLoan`);
   - every security property the README or docs state ("signatures cannot be
     replayed on another wallet", "withdrawals are always possible",
     "the fee never exceeds 1%");
   - every reference implementation the code ports (comments like "adapted from
     Curve", function names like `get_D`, `get_y`, `getAmountOut`).
2. **Check every branch against each promise.** Return value on every path,
   revert vs failure value, units and rounding direction, who `msg.sender` is
   at the check (external self-calls change it), events, idempotence
   (calling twice), behaviour at zero and at the maximum.
3. **Ask who relies on the promise.** A parent wallet folding a return value
   into a hash, a bundler simulating a factory, an integrator calling
   `previewRedeem`, a router that expects `transferFrom` to return true. The
   impact is what that consumer does with the wrong answer.
4. **Report** one hypothesis per broken promise, quoting the promise (file:line
   of the interface comment, README line, or the standard's clause) next to the
   code that breaks it.

Severity: a supported feature or advertised mode that can never work, or an
integration the project claims that fails on every call, is Medium. A broken
README security property that lets someone move funds or act without
authorisation is High. A deviation with no consumer that observes it is Low.

## Standards: what implementations get wrong

### ERC-20 / EIP-2612
- `transfer`/`transferFrom` return `true`; failures revert (or return false
  consistently); `Transfer` is emitted for zero-value transfers too.
- `approve` overwrite semantics; infinite allowance (`type(uint256).max`) not
  decreased if the project says so.
- `permit`: nonce consumed once, `deadline` enforced, domain separator rebuilt
  when `block.chainid` changes, `ecrecover` result checked against `address(0)`.

### EIP-712
- Domain includes the fields the project promises (`chainId`,
  `verifyingContract`); the type string matches the struct exactly (names,
  order, types); dynamic fields (`bytes`, `string`) are hashed; arrays are the
  hash of the concatenated encodings; nested structs are hashed with their own
  type hash and the type string lists referenced types alphabetically.
- What the signature binds: every field a third party could change to reuse
  it (wallet address, chain, nonce, the whole batch, not just one item).

### ERC-1271
- Valid signature returns exactly `0x1626ba7e`; invalid returns anything else
  (conventionally `0xffffffff`) and should not revert, because callers often
  treat a revert as a hard failure of the whole flow.
- `view`: no state changes. Watch for the payload being modified (appending
  the caller, re-encoding) before a stored or pre-approved signature is looked up.

### ERC-4337 (EntryPoint v0.6/v0.7) and ERC-7562
- `validateUserOp`: requires `msg.sender == entryPoint`; on a signature
  mismatch returns `SIG_VALIDATION_FAILED` (1) instead of reverting; time
  windows are returned as packed `validUntil`/`validAfter`, not enforced with
  `block.timestamp` (banned in validation); pays `missingAccountFunds` to the EntryPoint.
- Every signature mode the account supports must also pass through
  `validateUserOp`. An external self-call (`this.isValidSignature`) makes
  `msg.sender` the account itself inside the check.
- Factory: if it uses CREATE2 it must return the account address even when
  the account already exists (bundlers and `getSenderAddress` rely on this);
  a revert also lets anyone front-run the deployment to fail the user's op.
- ERC-7562 validation rules: no banned opcodes (`TIMESTAMP`, `NUMBER`,
  `BLOCKHASH`, `GASPRICE`, `ORIGIN`, `BALANCE`/`SELFBALANCE`, `COINBASE`,
  `CREATE` outside the factory, ...), storage access only to the account's
  associated slots.
- Paymaster: `validatePaymasterUserOp` context and `postOp` modes; deposit
  accounting cannot be drained by ops that revert in execution.

### ERC-4626
- Rounding always favours the vault: `convertToShares`/`previewDeposit`/
  `previewRedeem` round down; `previewMint`/`previewWithdraw` round up.
- `preview*` return what the action would do in the same transaction
  (deposit: no more shares than minted; mint: no fewer assets than pulled;
  withdraw: no fewer shares burned; redeem: no more assets than paid).
- `max*` return 0 (not revert) when the action is disabled or paused, and
  never more than what would succeed.
- `totalAssets` includes everything the vault manages; first-depositor and
  donation behaviour.

### ERC-7540 (async vaults)
- `requestDeposit`/`requestRedeem` move assets/shares into a pending state for
  a `controller`; claimable amounts are fixed at fulfilment; `preview*` revert
  for async flows; operators approved per controller.
- Who bears value changes between request, fulfilment and claim must be
  stated and implemented consistently (a loss after fulfilment cannot fall only
  on the last claimants).

### ERC-721 / ERC-1155 / ERC-165 / ERC-2981
- Safe transfers and mints call the receiver hook and check its return value;
  approvals cleared on transfer; batch hooks for 1155.
- `supportsInterface(0x01ffc9a7)` true and `0xffffffff` false; advertised ids
  match the functions actually implemented.
- `royaltyInfo(salePrice)` scales with the sale price.

### ERC-3156 flash loans
- Borrower returns `keccak256("ERC3156FlashBorrower.onFlashLoan")`; the
  lender checks it and pulls `amount + fee`; the borrower checks `initiator`
  and `msg.sender`.

### Proxies: ERC-1967, UUPS, ERC-7201, EIP-7702
- Implementation/admin slots per ERC-1967; `upgradeToAndCall` only via proxy
  (`onlyProxy`), `_authorizeUpgrade` access-controlled, implementation
  constructors call `_disableInitializers()`.
- ERC-7201 slot = `keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(uint256(0xff))`.
- EIP-7702 delegates: initialisation cannot be front-run, storage layout does
  not collide with the delegate used before.

### Oracles (Chainlink, Pyth)
- `latestRoundData`: staleness against the feed's heartbeat, `answer > 0`,
  feed decimals, L2 sequencer uptime feed and grace period.
- Pyth: `getPriceNoOlderThan`, exponent handling, confidence interval,
  caller-supplied updates can choose between two valid prices.

## Reference implementations: compare line by line

The detailed walk-through of each reference (formulas, rounding direction, where forks go
wrong) is in `defi-reference.md`; the lists below are the short version.

### Curve StableSwap
- Balances are normalised to a common precision (rate multipliers per coin)
  before every invariant computation; decimals come from the token, not from a
  caller-supplied parameter.
- `get_D`: Newton iteration over **all** n balances with `Ann = A * n^n`
  (`A_PRECISION` handled), stops when `|D - D_prev| <= 1`, and reverts if it
  does not converge within 255 iterations.
- `get_y` / `get_y_D`: solve for one balance given D and all the others.
- `A` changes only through ramping (`ramp_A` with a minimum duration and a
  bounded change factor), never by an instant jump.
- Fees: imbalanced deposits and withdrawals pay the `fee * n / (4 * (n - 1))`
  imbalance fee; the swap fee is applied to `dy` before slippage is checked.
- Slippage: `add_liquidity(min_mint_amount)`, `remove_liquidity(min_amounts per coin)`,
  `remove_liquidity_one_coin(min_amount)`, `exchange(min_dy)`; every
  user-facing path that moves value has one.
- Intermediate products use a width that cannot overflow for supported
  balances (D^(n+1) style terms).
- Prices come from stored balances, not the live token balance; when killed,
  only the proportional exit stays open.
- Fill in the function-by-function comparison sheet in `defi-reference.md`
  section 1 for every StableSwap function the port has; the matching cards are
  SWP-22 to SWP-25 in `heuristics/slippage-swaps.yaml`.

### Uniswap V2 constant product
- `getAmountOut` rounds down with the fee applied to the input
  (`amountIn * 997 * reserveOut / (reserveIn * 1000 + amountIn * 997)`);
  `getAmountIn` rounds up (`+ 1`).
- The pool checks `balance0Adjusted * balance1Adjusted >= k * 1000^2` after
  the swap; first mint is `sqrt(x*y) - MINIMUM_LIQUIDITY` with
  `MINIMUM_LIQUIDITY` locked.
- Multi-asset pools cannot reuse two-token formulas without generalising them.

### Spread, fees and quotes
- Spread/price impact is computed on the amount the user actually receives
  (after fees), consistently between the quote (simulation) and the execution
  path; reverse quotes round against the user.
