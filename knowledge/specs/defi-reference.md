# DeFi reference implementations: line-by-line checklist

Companion to `conformance.md`, used by the `gap-spec` hunter. When code ports
or claims to follow a well-known implementation (function names such as
`get_D`, `get_y`, `getAmountOut`, `_mintFee`, `rewardPerToken`,
`convertToShares`, comments like "adapted from Curve/Uniswap/Compound"),
compare it with the reference below one line at a time. Each component has:

- **How the reference works**: formulas, rounding direction, invariants.
- **Where forks go wrong**: checks to run against the port. A "no" answer is a
  hypothesis; confirm impact (who loses, how much, who can trigger it).

General rules that apply everywhere:

- Rounding always favours the protocol/pool: amounts the user pays round up,
  amounts the user receives round down, shares minted round down, shares burned
  round up. A port that rounds the other way in any one path is a candidate
  bug, and in a loop or with small balances it can be repeated for profit.
- A quote (view/simulation) and the execution path must use the same math in
  the same order. Divergence means users and integrators sign off on numbers
  the pool will not honour.
- Every user path that moves value has a user-chosen bound (min out, max in,
  min shares, deadline). A bound checked on an intermediate quantity (D,
  pre-fee amount) instead of the amount actually delivered is not a bound.
- When a reference relies on a language property (Vyper/Solidity <0.8 silent
  wraparound, `uint256` width, 512-bit `mulDiv`), the port must reproduce it
  explicitly (`unchecked`, wider integers, `checked_mul` in Rust).

---

## 1. Curve StableSwap

### How the reference works

**Normalisation (rates / precisions).**
- Each coin `i` has a rate `rates[i]` so that `xp[i] = balances[i] * rates[i] / PRECISION`
  (PRECISION = 1e18) puts every balance in 18-decimal units. For plain
  tokens the rate is `10**(36 - decimals)` (equivalently a precision
  multiplier `10**(18 - decimals)` applied directly); for lending tokens,
  metapools and StableSwap-NG oracle/ERC-4626 coins the rate is read from the
  token or oracle at call time.
- Decimals are fixed at deployment from the token itself. All invariant math
  (`get_D`, `get_y`, `get_y_D`) runs on `xp`, never on raw balances.
- Outputs are converted back with `* PRECISION / rates[j]` (or `/ precisions[j]`),
  which rounds down (against the user receiving).

**Invariant.** For n coins with sum S and product P:
`A * n^n * S + D = A * n^n * D + D^(n+1) / (n^n * P)`.
At balance, `D = S`; D is "the total value if the pool were balanced".

**A representation.** Code stores `A * n^(n-1)` (so `Ann = A_stored * n` equals
`A * n^n`). Newer pools additionally scale A by `A_PRECISION = 100`, so every
place A appears is divided back by `A_PRECISION` (e.g. `Ann * S / A_PRECISION`,
`(Ann - A_PRECISION) * D / A_PRECISION`, `D * A_PRECISION / Ann`).

**`get_D(xp, amp)` Newton iteration.**
- `S = sum(xp)`; if `S == 0` return 0. Start `D = S`; `Ann = amp * n`.
- Each iteration: `D_P = D`, then for every coin `D_P = D_P * D / (x_k * n)`
  (this builds `D^(n+1) / (n^n * P)` without forming P). Then
  `D_next = (Ann * S / A_PREC + D_P * n) * D / ((Ann - A_PREC) * D / A_PREC + (n + 1) * D_P)`.
- Converged when `|D_next - D| <= 1`. The loop is bounded at 255 iterations;
  current Curve code (StableSwap-NG) reverts if it does not converge rather than
  returning the last iterate.
- All n balances enter both S and the D_P product. A zero balance makes the
  D_P step divide by zero (revert), which is the intended outcome for an
  emptied pool.

**`get_y(i, j, x, xp)`: new balance of coin j after coin i becomes x, D fixed.**
- `D = get_D(xp, amp)` on the pre-trade balances. `c = D`, `S' = 0`.
- For every coin k except j: use `x` for k == i, `xp[k]` otherwise; `S' += x_k`;
  `c = c * D / (x_k * n)`.
- `c = c * D * A_PREC / (Ann * n)`; `b = S' + D * A_PREC / Ann`.
- Iterate `y = (y^2 + c) / (2y + b - D)` from `y = D`, converge on `|dy| <= 1`,
  revert after 255 iterations. Requires `i != j`, both in range.

**`get_y_D(A, i, xp, D)`**: same quadratic but D is supplied (not recomputed)
and the excluded coin is i. Used by `remove_liquidity_one_coin` and
`calc_withdraw_one_coin`, where D is reduced by the burned share.

**`exchange(i, j, dx, min_dy)`.**
1. `xp = balances * rates`; `x = xp[i] + dx * rates[i] / PRECISION`.
2. `y = get_y(i, j, x, xp)`; `dy = xp[j] - y - 1` (the `-1` rounds against the trader).
3. `dy_fee = dy * fee / FEE_DENOMINATOR` (FEE_DENOMINATOR = 1e10);
   `dy = (dy - dy_fee) * PRECISION / rates[j]`.
4. `assert dy >= min_dy` on the **post-fee, de-normalised** amount.
5. Admin share `dy_fee * admin_fee / FEE_DENOMINATOR` is removed from the
   pool's accounted `balances[j]` (it stays in the contract but no longer
   backs LP tokens).
- StableSwap-NG adds a dynamic fee that grows when the two coins are
  imbalanced (`offpeg_fee_multiplier`); the fee used for a swap is computed on
  the average of pre- and post-trade normalised balances.
- `get_dy` must replicate `exchange` exactly. Reverse quotes (`get_dx`)
  gross the desired output up by the fee (`dy * FEE_DEN / (FEE_DEN - fee)`)
  and round the required input **up**.

**Fees on imbalance (`add_liquidity`, `remove_liquidity_imbalance`).**
- `D0 = get_D(old)`, `D1 = get_D(new)`, require `D1 > D0` (deposit) .
- Per-coin fee `_fee = fee * n / (4 * (n - 1))` (for n = 2 this equals the swap fee / 2).
- `ideal_i = D1 * old_i / D0`; `difference_i = |ideal_i - new_i|`;
  `fee_i = _fee * difference_i / FEE_DEN`; stored balance subtracts only the
  admin part; the "new" balances used for D2 subtract the full fee_i.
- `D2 = get_D(new - fees)`; minted LP = `supply * (D2 - D0) / D0` (round down).
  First deposit mints `D1` and requires every coin to be non-zero.
- `remove_liquidity_imbalance` burns `(D0 - D2) * supply / D0 + 1` (round
  up) and checks `burn <= max_burn_amount`.
- The fee is charged on the *deviation from proportional*, so a balanced
  deposit pays ~0 and a one-sided deposit pays roughly a swap fee on half.

**`remove_liquidity` (proportional).** `amount_i = balances_i * burn / supply`
(round down), no fee, `amount_i >= min_amounts[i]` for each coin. Must remain
available even when the pool is killed/paused: it is the exit of last resort.

**`remove_liquidity_one_coin(burn, i, min_amount)`.**
- `D0 = get_D(xp)`, `D1 = D0 - burn * D0 / supply`, `new_y = get_y_D(A, i, xp, D1)`.
- Expected per-coin change with D going D0 -> D1:
  for `k == i`: `xp_k * D1 / D0 - new_y`; otherwise `xp_k - xp_k * D1 / D0`.
  Subtract `_fee * expected_k / FEE_DEN` from each coin in a reduced copy.
- `dy = xp_reduced[i] - get_y_D(A, i, xp_reduced, D1)`, then `(dy - 1) / precision`
  (round down); fee = no-fee amount minus dy. Check `dy >= min_amount`.
- So a single-sided withdrawal is priced as a proportional withdrawal plus a
  swap of the other coins into coin i, and pays the imbalance fee.

**Virtual price.** `get_virtual_price = get_D(xp, A) * PRECISION / totalSupply`.
Fees accrue to LPs, so it is non-decreasing under normal operation (A ramps
can move it slightly). It is widely used as an LP-token oracle and as the rate
of metapool base-LP coins; it is wrong mid-call in pools that send ETH before
updating state (the read-only reentrancy class).

**A ramping.**
- `ramp_A(future_A, future_time)`: owner only; at least `MIN_RAMP_TIME`
  (1 day) since the last ramp started; `future_time >= now + MIN_RAMP_TIME`;
  `0 < future_A < MAX_A` (1e6 before precision); change bounded by
  `MAX_A_CHANGE` = 10x in either direction.
- `_A()` linearly interpolates between `initial_A` at `initial_A_time` and
  `future_A` at `future_A_time`, then stays at `future_A`.
- `stop_ramp_A` freezes A at its current interpolated value.
- Every function reads A once via `_A()` and uses that value for all D/y
  computations within the call.

**Slippage parameters.** `exchange(min_dy)`, `add_liquidity(min_mint_amount)`,
`remove_liquidity(min_amounts[])`, `remove_liquidity_imbalance(max_burn_amount)`,
`remove_liquidity_one_coin(min_amount)`. Each bound is on the final token
amount the user gets or gives.

**Overflow.** `D_P` and `c` reach magnitudes like `D^(n+1) / n^n / P`. In
Vyper uint256 with 18-decimal balances this is fine for n <= 4 and realistic
balances; the order "multiply by D, divide by x*n" each step keeps terms small.
Ports to narrower types (u128 in Rust/CosmWasm, `Uint128`) or that form
`D^(n+1)` or `P` directly overflow long before Curve does.

**`calc_token_amount(amounts, is_deposit)`.** Preview of LP minted or burned
for a deposit or imbalanced withdrawal: `D0`, `D1` on the new balances,
`supply * |D1 - D0| / D0`. In the classic pools it ignores the imbalance fee
(documented as approximate), so it is meant for off-chain slippage estimates,
not as the on-chain bound; StableSwap-NG includes the fee. An on-chain caller
that derives `min_mint_amount` from it in the same transaction has no bound at
all (SWP-02).

**Stored balances vs real balances.** The pool tracks `balances[i]` in storage
and never reads `balanceOf` for pricing; donations do not move the price, and
`admin_balances` / `withdraw_admin_fees` is `balanceOf - balances`. StableSwap-NG
asset types: 0 plain, 1 oracle rate (`rate_oracle` called each time), 2
rebasing (uses `balanceOf` deltas and can only be used with care), 3 ERC-4626
(`convertToAssets` as the rate). A port that prices from the contract's live
token balance lets anyone shift the price by sending tokens, and on chains
where balances can change without a call into the contract (Cosmos bank sends,
tokenfactory admin force-transfer or burn, slashing; see `chains.md`) the pool
can be skewed or drained with no swap at all.

**Kill / pause.** `kill_me` blocks `exchange`, `add_liquidity`,
`remove_liquidity_imbalance` and `remove_liquidity_one_coin`; only the
proportional `remove_liquidity` stays open (it cannot change the price). A
port that leaves imbalanced or one-coin exits open while "killed" still lets
users trade against the frozen pool.

**Function-by-function comparison sheet.** For each function the port has,
write the reference function next to it and tick each column:

| Port function | Reference | Balances in | A used | Rounding | Fee | User bound |
|---|---|---|---|---|---|---|
| invariant / compute_d | `get_D` | all n, normalised | `_A()` once | n/a | none | n/a |
| swap / exchange | `exchange` | pre-trade xp, new x for coin i | same | `dy - 1`, payout down | on `dy`, before bound | `min_dy` post-fee, token units |
| simulate swap | `get_dy` | same as exchange | same | same | same | n/a |
| reverse simulate | `get_dx` (NG) | same | same | input **up** | grossed up | n/a |
| provide liquidity | `add_liquidity` | old and new xp | same | mint down | imbalance fee per coin | `min_mint_amount` |
| withdraw (proportional) | `remove_liquidity` | stored balances | none | payout down | none | `min_amounts[i]` per coin |
| withdraw imbalanced | `remove_liquidity_imbalance` | old and new xp | same | burn **up** | imbalance fee | `max_burn_amount` |
| withdraw one coin | `remove_liquidity_one_coin` / `calc_withdraw_one_coin` | xp, D reduced by share | same | payout down | reduced-xp fee | `min_amount` |
| LP price | `get_virtual_price` | stored balances | same | down | n/a | n/a |
| amp update | `ramp_A` / `stop_ramp_A` / `_A()` | n/a | interpolated | n/a | n/a | min time, max 10x |

A missing row (no one-coin withdraw, no proportional exit) is a finding only
if the project promises it or users can be stuck; a row present but differing
in a column is a hypothesis.

**Testing a port.** Differential tests beat reading: implement the reference
formulas above in the test (or vendor Curve's Vyper/Python reference math) and
fuzz the port against them over random balances (1 wei to the maximum the pool
accepts, 2 to n coins, mixed decimals), A across its permitted range, and every
operation. Properties that must hold: `D` within 1 of the reference; `get_dy`
equals `exchange`; a swap and its reverse never profit; deposit then
one-coin withdraw never beats a direct swap; virtual price does not decrease
across swaps and balanced deposits; no panic at balances the pool accepted.

### Where forks go wrong

- Are decimals/rates read from the token (or fixed at instantiation), or does
  the caller/admin pass them per call? A caller-chosen precision lets one coin
  be valued at 10^k times its real amount.
- Does every path normalise before the invariant (swap, both quotes, add,
  remove-imbalance, one-coin withdraw, virtual price)? Mixed raw/normalised
  balances in one formula is the commonest drift.
- `get_D`: does the loop include **all** n balances in both S and D_P? Is
  `Ann` built as `A * n^n` consistently with how A is stored (watch A stored as
  `A`, used as if it were `A * n^(n-1)`, or A_PRECISION applied in one term but
  not the other)? Is the denominator `(Ann - 1) * D + (n + 1) * D_P` (with
  precision), not `(Ann - 1) * D + n * D_P`?
- Convergence: is the stop condition `|D_next - D| <= 1` in both directions
  (not only when D increases)? Does the function revert after the iteration
  cap, or silently return a non-converged value (or 0) that later mints/pays
  against a wrong D? Is the cap reachable with extreme but permitted balances
  or A values?
- `get_y`: is D computed from the **pre-trade** balances? Is the coin being
  solved for excluded from S' and the product, and the new input included?
  Is the `-1` (or equivalent round-down) applied to `dy` before the fee?
- Fee order: is the swap fee taken from `dy` (output) after the invariant
  solve, and is `min_dy` checked **after** the fee and after converting back
  to token decimals? Is the spread / price-impact limit computed on the
  post-fee amount the user receives (the reference has no separate spread
  check; ports that add one often compute it before fees)?
- Reverse quotes (`get_dx`, "simulate reverse swap", `ask_amount`): do they
  round the required input **up** and gross up for the fee? Floor rounding
  here quotes less input than the forward path needs, so the trade then
  delivers less than quoted or reverts.
- Imbalance fee: is `fee * n / (4 * (n - 1))` applied on deposits and
  imbalanced withdrawals, on the deviation from the ideal (proportional)
  balance, with D2 computed after subtracting fees? A port that skips it lets
  users swap fee-free by depositing one coin and withdrawing another.
- First deposit: does it require all coins non-zero, and does it mint `D1`?
  Can the first depositor choose an arbitrary ratio that the pool then treats
  as balanced?
- Slippage on liquidity: is the bound on minted LP / received tokens, in both
  directions? Checking only `D1 > D0`, or only one side of a D change, or
  allowing `min_mint_amount = None/0` by default from internal callers, is
  one-sided protection.
- `remove_liquidity_one_coin`: is D reduced by `burn * D0 / supply` (not by
  the raw burn amount), does the fee follow the reduced-xp scheme, and does
  it round the payout down? Does the preview (`calc_withdraw_one_coin`) equal
  execution?
- Proportional `remove_liquidity`: still callable when paused/killed? Uses
  accounted balances (excluding admin fees), rounds down, has per-coin minimums?
- A: is there ramping with minimum duration and a bounded factor, or does the
  owner set A instantly? An instant A change moves D and the virtual price at
  once and can be sandwiched. Is `_A()` interpolation correct when A
  decreases (separate branch to avoid unsigned underflow)?
- Admin fees: are they excluded from `balances` used in D? Counting them
  inflates D and LP value; double-subtracting them deflates it.
- Intermediate overflow: in Rust/CosmWasm ports, are D_P, c and the Newton
  numerators computed in `Uint256`/`Decimal256` or with checked ops? Does the
  port form `P = prod(x)` or `D^(n+1)` directly? Does an overflow panic make a
  pool unusable at large but legal balances (DoS), or does a wrapping op
  silently produce a wrong D?
- Virtual price / LP oracle: can it be read mid-callback (ETH send, ERC-777
  hook, native token transfer) while balances and supply disagree?
- n-coin generalisation: if the pool supports 3+ coins, do the two-coin
  shortcuts (`fee / 2`, hard-coded `n = 2`, `x * y` product) remain?
- Swap with only the two traded balances: does `exchange` (or its quote) call
  the D solver with `[x_i, x_j]` instead of all n balances? In a 3- or 4-coin
  pool that prices every swap on a different, smaller curve.
- Pricing source: does the pool price from stored balances or from the
  contract's live token balance? Can a direct transfer, donation, rebase or a
  chain-level balance change (force transfer, burn, slashing) move the price
  or the LP value without going through the pool?
- Kill semantics: when the pool is killed or paused, are the
  composition-changing exits (imbalance, one coin) blocked while the
  proportional exit stays open?
- Quote used as bound: is `calc_token_amount`, `get_dy` or a simulation query
  called on-chain to derive the user's minimum in the same transaction?

---

## 2. Uniswap V2

### How the reference works

**Library quotes.**
- `getAmountOut(in, rIn, rOut)`: `inFee = in * 997`;
  `out = inFee * rOut / (rIn * 1000 + inFee)`; rounds down. Requires `in > 0`
  and both reserves > 0. The 0.3% fee is applied to the input.
- `getAmountIn(out, rIn, rOut)`: `in = rIn * out * 1000 / ((rOut - out) * 997) + 1`;
  the `+1` rounds up. Requires `out < rOut`.
- `quote(a, rA, rB) = a * rB / rA`: fee-free proportional amount, used only
  for adding liquidity, never for swaps.
- `getAmountsOut` walks the path forward; `getAmountsIn` walks it backward
  from the last hop.

**Pair `swap(amount0Out, amount1Out, to, data)`.**
- Under a reentrancy `lock`. Requires one output > 0, outputs < reserves,
  `to` not one of the pair tokens.
- Transfers out optimistically, calls `uniswapV2Call` if `data` is non-empty
  (flash swap), then measures `amountIn = balance - (reserve - amountOut)`
  (0 if not positive) and requires some input.
- Fee-adjusted k check: `adj = balance * 1000 - amountIn * 3` per token;
  require `adj0 * adj1 >= reserve0 * reserve1 * 1000^2`. The fee is charged on
  the input only, and k may only grow.
- Reserves are `uint112` and `_update` reverts if balances exceed that.

**`mint(to)`.**
- `amount = balance - reserve` per token (tokens sent first by the router).
- `_mintFee` runs before supply is read.
- Empty pool: `liquidity = sqrt(amount0 * amount1) - MINIMUM_LIQUIDITY`
  (1000), with MINIMUM_LIQUIDITY minted to `address(0)` and locked forever.
- Otherwise `liquidity = min(amount0 * supply / r0, amount1 * supply / r1)`:
  the depositor is credited for the scarcer side; excess is donated.
- Requires `liquidity > 0`; then `_update`; `kLast = r0 * r1` if fee on.

**`burn(to)`.** Burns the LP tokens sitting in the pair; pays
`liquidity * balance / supply` of each token (balance, not reserve, so
donations go to burners); requires both > 0; `_update`; refresh `kLast`.

**`skim` / `sync`.** `skim` sends `balance - reserve` to an address; `sync`
sets reserves to balances.

**`_mintFee` (protocol fee).**
- On when the factory's `feeTo != 0`. If `kLast != 0`:
  `rootK = sqrt(r0 * r1)`, `rootKLast = sqrt(kLast)`; if `rootK > rootKLast`,
  mint `supply * (rootK - rootKLast) / (5 * rootK + rootKLast)` LP to `feeTo`.
  This gives the protocol 1/6 of the growth in sqrt(k) since the last
  liquidity event (0.05% of the 0.30%).
- If the fee is off and `kLast != 0`, set `kLast = 0`.
- `kLast` is refreshed only at the end of `mint`/`burn` (not on swap), so
  growth from swaps accumulates between liquidity events.

**TWAP accumulators.**
- `_update` runs on mint, burn, swap and sync. Before writing new reserves it
  adds `(reserve1 / reserve0) * timeElapsed` to `price0CumulativeLast` (and
  the inverse to `price1`), using the **old** reserves, as UQ112x112
  (`reserve << 112 / otherReserve`), only if `timeElapsed > 0` and both
  reserves non-zero. The first trade of a block therefore records the price
  that held during the previous interval.
- Timestamp is `uint32(block.timestamp % 2^32)`; elapsed time and the
  accumulators are meant to overflow. Consumers compute
  `(cumNow - cumThen) / (tNow - tThen)` with wrapping subtraction, which is
  correct as long as the window is shorter than one wrap.
- Two accumulators are kept because the mean of 1/p is not 1/(mean p).
- Consumers snapshot at the window start; to read "now", they extrapolate
  from current reserves if no update happened this block (the periphery
  `currentCumulativePrices` does this).
- Manipulation cost scales with window length and pool depth: the attacker
  must hold the distorted price across blocks. Short windows on thin pools are
  cheap to move.

**Router.**
- `ensure(deadline)` on every entry point (`deadline >= block.timestamp`).
- Swaps: `amountOutMin` (exact-in) or `amountInMax` (exact-out) on the final hop.
- `addLiquidity` computes optimal amounts via `quote` against reserves and
  enforces `amountAMin` / `amountBMin`; `removeLiquidity` enforces both mins.
- Fee-on-transfer variants measure received amounts by balance difference.
- ETH variants wrap/unwrap WETH and refund unused ETH.

### Where forks go wrong

- Fee changed (e.g. 0.25%): are the 997/1000 constants changed consistently
  in `getAmountOut`, `getAmountIn` and the pair's `* 3` / `1000^2` k check?
  A pair that checks k with a smaller fee than the library charges leaks value;
  the reverse makes valid swaps revert.
- Does `getAmountIn` round up? Does `getAmountOut` round down? Swapped
  rounding is a one-wei-per-trade drain that compounds through loops.
- Is the k check done on balances **after** the callback, with fee adjustment
  on the measured input only? Any path that updates reserves without the k
  check (custom `sync`, admin rebalance) breaks the invariant.
- First mint: is MINIMUM_LIQUIDITY burned/locked (forks using OpenZeppelin
  ERC20 cannot mint to `address(0)` and must use a dead address)? Without it
  the first LP can inflate the LP token's value and make small deposits mint 0.
- Subsequent mints take the `min` of both ratios? Using only one side, or
  the average, lets depositors mint against the side they under-supplied.
- `_mintFee`: called before supply is read in both mint and burn? `kLast`
  updated after `_update` in both? Formula uses `5 * rootK + rootKLast` (for a
  different protocol share the constant changes as `(1/phi - 1)`)? Is `kLast`
  reset when the fee is turned off, so turning it back on does not charge for
  growth during the off period?
- TWAP: is the accumulator updated **before** reserves change, using old
  reserves, in every path (including custom ones)? In Solidity >= 0.8, is the
  accumulation and the consumer's subtraction in `unchecked` (otherwise the
  pair or oracle bricks at overflow)? Is UQ112x112 kept (or an equivalent
  width) so `reserve << 112` fits?
- Oracle consumers: spot `getReserves()` or `balanceOf` used as a price?
  Window length vs pool depth? Is the snapshot refreshed so an old snapshot
  plus an old timestamp does not yield a stale average?
- Router: deadline enforced (not `block.timestamp` passed from inside the
  contract)? `amountOutMin` computed by the caller off-chain, not derived
  on-chain from the same spot price it protects against? Intermediate-hop
  amounts not checked in isolation (only the final output matters)?
- Fee-on-transfer and rebasing tokens: does the fork's pair/route assume
  `amount sent == amount received`?
- Multi-asset or weighted pools reusing two-token `x * y` formulas, or
  integer `sqrt` on a product that overflows for large balances.

---

## 3. Uniswap V3

### How the reference works

**Price encoding.** `sqrtPriceX96 = sqrt(token1 / token0) * 2^96` as `uint160`
(Q64.96), price in raw units (no decimal adjustment). Human price =
`(sqrtPriceX96 / 2^96)^2 * 10^(dec0 - dec1)`. Squaring a uint160 can exceed
256 bits; correct code uses `mulDiv` (e.g. `mulDiv(sqrtP, sqrtP, 2^192)` only
when it fits, or splits the computation).

**Ticks.** `price = 1.0001^tick`, `sqrtPrice = 1.0001^(tick / 2)`.
`MIN_TICK = -887272`, `MAX_TICK = 887272`; `MIN_SQRT_RATIO = 4295128739`,
`MAX_SQRT_RATIO = 1461446703485210103287273052203988822378723970342`.
`getSqrtRatioAtTick` is exact-to-rounding (rounds up its final shift);
`getTickAtSqrtRatio` returns the greatest tick whose ratio is <= the input
and requires `MIN_SQRT_RATIO <= p < MAX_SQRT_RATIO`.

**Tick spacing.** Set per fee tier by the factory (1 bp -> 1, 5 bp -> 10,
30 bp -> 60, 100 bp -> 200). Position bounds must be multiples of the spacing;
usable extremes are `MIN_TICK` / `MAX_TICK` rounded toward zero to a multiple
of the spacing. `maxLiquidityPerTick = type(uint128).max / numberOfUsableTicks`
bounds liquidity so a full-range sum cannot overflow uint128.

**Liquidity and amount deltas** (for a range [sqrtA, sqrtB], sqrtA < sqrtB):
- `amount0 = L * 2^96 * (sqrtB - sqrtA) / (sqrtB * sqrtA)` (done as two
  `mulDiv` steps);
- `amount1 = L * (sqrtB - sqrtA) / 2^96`.
- `roundUp` is true when the user pays the pool (mint, swap input) and false
  when the pool pays (burn, swap output). The signed overloads round up for
  positive liquidity deltas and down for negative ones.
- Position amounts by current price P: P <= lower -> all token0
  (`amount0` over [lower, upper]); P >= upper -> all token1; inside ->
  token0 over [P, upper] plus token1 over [lower, P].
- Swap step price movement: `getNextSqrtPriceFromInput` rounds so the price
  moves no further than the input pays for (amount0 in: round price up;
  amount1 in: round price down); from output the rounding is the reverse.

**Real vs virtual reserves.** Within a range, the curve behaves like
`x_virtual * y_virtual = L^2` with `x_v = L / sqrtP`, `y_v = L * sqrtP`.
Real reserves are virtual minus the parts outside the range:
`(x + L / sqrt(p_upper)) * (y + L * sqrt(p_lower)) = L^2`. The pool holds only
the real amounts; a range is exhausted when one real reserve reaches 0.

**Swap loop.** Requires `amountSpecified != 0` and a price limit strictly
between the current price and the global bound in the direction of travel
(zeroForOne: `MIN_SQRT_RATIO < limit < current`). Each step goes to the next
initialized tick or the limit; fee is taken from the input; on crossing,
`liquidity += liquidityNet` going up (subtracted going down) and the tick's
`feeGrowthOutside` flips to `global - outside`. The callback must pay the
input; the pool checks its balance increased by at least the owed amount.

**Fee growth and positions.**
- Global: `feeGrowthGlobalX128 += feeAmount * 2^128 / liquidity` per step
  (only if liquidity > 0; the protocol fee share is taken first).
- Tick init convention: `feeGrowthOutside = global` if the tick is at or
  below the current tick when first initialized, else 0.
- `inside = global - below(lower) - above(upper)`; these subtractions are
  intended to wrap (Solidity 0.7 unchecked semantics).
- Position: `tokensOwed += (inside - insideLast) * liquidity / 2^128`, also
  with intended wrap; then `insideLast = inside`. Fees are collected via
  `collect`, separately from principal returned by `burn`.

**Oracle.** Observations store `tickCumulative` and seconds-per-liquidity;
TWAP tick = `(tickCumNow - tickCumThen) / dt`, rounded toward negative
infinity when negative (the periphery decrements the tick if the delta is
negative and not exact). Observation cardinality must be grown to support long
windows.

**`noDelegateCall`.** Pools compare `address(this)` to an immutable copy of
their own address so they cannot be run through a delegating proxy.

### Where forks go wrong

- Price math: is `sqrtPriceX96^2` computed in a way that cannot overflow? Are
  decimals applied, and in the right direction (token0 vs token1 ordering is by
  address, not by "base/quote")?
- Ticks: are position ticks validated as `lower < upper`, in
  `[MIN_TICK, MAX_TICK]`, and multiples of spacing? Does a fork with custom
  spacing recompute `maxLiquidityPerTick`?
- Rounding: mint amounts rounded up, burn/collect rounded down, swap input
  rounded up / output down? A port that uses one `roundUp` flag for both
  directions gives away wei per operation.
- Solidity 0.8 ports: are fee-growth subtractions (`inside`, tokensOwed delta)
  and tick-cumulative arithmetic inside `unchecked`? Checked arithmetic makes
  positions revert once growth wraps, freezing fees or the whole position.
- Swap: is the price limit checked against both the current price and the
  global bound? Is `liquidityNet` sign handled per direction?
- Using `slot0.sqrtPriceX96` or `slot0.tick` as an oracle (spot, flash-loan
  manipulable) instead of a TWAP over a window with sufficient cardinality?
- TWAP: negative tick averages rounded toward -infinity? Window long enough
  for the pool's liquidity?
- Integrations computing "amount for liquidity" off-chain or with a different
  rounding than the pool, then requiring exact equality.
- Position managers: fees snapshotted (`insideLast`) before liquidity changes,
  as with any accumulator?

---

## 4. Compound v2 and Aave: interest rate models

### How the reference works

**Compound v2.**
- `utilization = borrows / (cash + borrows - reserves)`, 0 when borrows == 0.
- WhitePaper model: `borrowRate = base + util * multiplier`.
- JumpRateModel: below the kink `base + util * multiplier`; above it
  `base + kink * multiplier + (util - kink) * jumpMultiplier`. Rates are
  per block (later versions per second), scaled 1e18.
- `supplyRate = util * borrowRate * (1 - reserveFactor)`.
- `accrueInterest()` (runs once per block, at the start of every market action):
  `factor = borrowRate * blocksElapsed` (simple interest per period);
  `interest = factor * totalBorrows`; `totalBorrows += interest`;
  `totalReserves += interest * reserveFactor`; `borrowIndex += factor * borrowIndex`.
  Reverts if the borrow rate exceeds `borrowRateMaxMantissa`.
- Account debt = `principal * borrowIndex / accountInterestIndex`.
- `exchangeRate = (cash + totalBorrows - totalReserves) / totalSupply`, or
  the initial rate when supply is 0. `cash` is the token balance, so
  donations raise the exchange rate.
- Actions require the market to be "fresh" (`accrualBlockNumber == now`).

**Compound v2 liquidation.** Allowed when the account's shortfall > 0
(collateral * collateralFactor < debt). Liquidator repays at most
`closeFactor` of the borrow (e.g. 50%); seized cTokens =
`repay * liquidationIncentive * priceBorrowed / (priceCollateral * exchangeRate)`;
a `protocolSeizeShare` of seized tokens goes to reserves. Both markets
accrue first; liquidator != borrower.

**Aave (v2/v3 default strategy).**
- If `U <= U_opt`: `rate = base + slope1 * U / U_opt`.
- Else: `rate = base + slope1 + slope2 * (U - U_opt) / (1 - U_opt)`.
- `liquidityRate = borrowRate * U * (1 - reserveFactor)` (v2 blends stable
  and variable borrow rates into an overall rate first).
- Indexes in ray (1e27): the liquidity index grows with linear interest,
  the variable borrow index with compounded interest (a truncated binomial
  approximation). WadRayMath rounds half up.
- Health factor = `sum(collateral * liquidationThreshold) / debt`; liquidatable
  when HF < 1; close factor 50%, raised to 100% in v3 when HF is low enough;
  liquidator receives a bonus on seized collateral.

### Where forks go wrong

- Is interest accrued (index updated) before **every** read or write of a
  balance, debt, exchange rate or utilization, including views used by
  other contracts and liquidation of both markets?
- Utilization: denominator `cash + borrows - reserves`, guarded for zero and
  for reserves > cash + borrows? Can a donation push utilization above 100%
  or change rates in a way the model did not anticipate?
- Kink model: piecewise branches continuous at the kink? `(1 - U_opt)` cannot
  be zero? Units consistent (per block vs per second vs per year)?
- Supply rate includes the reserve factor and utilization; reserve factor
  bounded below 100%?
- Empty-market exchange rate: can the first minter mint a tiny supply and
  donate to inflate the exchange rate so later deposits round to 0 cTokens
  (the Hundred/Sonne pattern)? Redeem rounds against the redeemer?
- Liquidation: seize computed with the collateral's exchange rate, close
  factor enforced, collateral market listed and same comptroller, incentive
  > 1 so liquidation is profitable but bounded, bad debt path defined?

---

## 5. Compound v3 (Comet)

### How the reference works

- Single borrowable base asset; principal is signed (positive = supply,
  negative = borrow). Present value uses `baseSupplyIndex` or
  `baseBorrowIndex`; indexes accrue per second in `accrueInternal`.
- Two collateral factors per asset: `borrowCollateralFactor` (max LTV for new
  borrows, checked by `isBorrowCollateralized`) is strictly below
  `liquidateCollateralFactor` (checked by `isLiquidatable`). Collateral from
  all assets is summed, each weighted by its factor, and compared with debt.
- `baseBorrowMin` stops dust borrows that are not worth liquidating.
- `absorb(absorber, accounts)`: all-or-nothing; seizes every collateral of
  each underwater account into the protocol, valued at
  `price * liquidationFactor`; that value pays the debt, any surplus is
  credited to the account as base supply, any shortfall is absorbed by
  reserves. The absorber is not paid directly (it earns tracking points).
- `Reserves = baseBalance + PV(totalBorrow) - PV(totalSupply)`; can go
  negative after bad absorbs.
- `buyCollateral(asset, minAmount, baseAmount, recipient)`: only while
  `reserves < targetReserves`; price from `quoteCollateral`, which discounts the
  oracle price by `storeFrontPriceFactor * (1 - liquidationFactor)`; buyer
  supplies base and has a `minAmount` slippage bound.
- Rewards: `trackingSupplyIndex` / `trackingBorrowIndex` grow by
  `speed * dt / totalBase` (only when the total is >= `baseMinForRewards`);
  each user's `baseTrackingAccrued` is settled from their principal whenever
  their principal changes; `CometRewards.claim` pays `accrued - rewardsClaimed`,
  with a scale factor bridging the 1e15 tracking scale and the reward token's
  decimals; `shouldAccrue` forces an accrual first.

### Where forks go wrong

- Is `borrowCollateralFactor < liquidateCollateralFactor` enforced for every
  asset (otherwise a fresh max borrow is instantly liquidatable)?
- Is `accrueInternal` called before every principal change, absorb, buy and
  rewards claim? Is tracking settled with the **old** principal?
- Absorb: does the fork pay out surplus correctly and handle negative reserves
  (bad debt) explicitly? Can absorb be called on a healthy account?
- `buyCollateral`: reserves-vs-target check, slippage bound, and price
  discount direction (buyer gets a discount, never a premium the protocol pays)?
- Rewards: claiming without `shouldAccrue` uses a stale accrued value; decimal
  scaling between tracking index and reward token; `baseMinForRewards` gating.

---

## 6. ERC-4626 vaults

### How the reference works

- `convertToShares(a) = a * supply / totalAssets` and
  `convertToAssets(s) = s * totalAssets / supply`, both rounding down; they
  are fee-free and slippage-free "ideal" conversions.
- Previews include fees and must match execution in the same transaction:
  `previewDeposit` and `previewRedeem` round down; `previewMint` and
  `previewWithdraw` round up. `deposit`/`mint`/`withdraw`/`redeem` use the
  same rounding as their previews.
- `max*` report the largest amount that would currently succeed for that
  owner/receiver (0 when disabled or paused, not a revert); they may differ
  per address.
- Inflation (donation) attack: when supply is tiny, an attacker front-runs the
  first real deposit by minting 1 share and donating assets to the vault, so
  the victim's `assets * supply / totalAssets` rounds to 0 (or few) shares
  and the attacker redeems the donation plus the victim's deposit.
- Defences: (a) OpenZeppelin virtual shares and assets,
  `shares = assets * (supply + 10^offset) / (totalAssets + 1)` and the mirror
  for assets, so the attacker must donate ~10^offset times more and still
  loses most of it; (b) seed/dead shares minted at deployment; (c) internal
  accounting of `totalAssets` that ignores direct transfers; (d) user-side
  slippage (minimum shares out, as in the ERC-4626 router pattern).

### Where forks go wrong

- Any rounding direction reversed among the eight functions? Particularly
  `previewWithdraw`/`withdraw` rounding shares down (lets users burn fewer
  shares than value removed).
- Preview vs execution: fees, caps or strategy losses applied in the action
  but not in the preview (or vice versa)?
- `totalAssets` read from `balanceOf(this)` with no virtual offset, seed, or
  internal accounting? First-deposit path unprotected?
- `max*` reverting when paused or returning amounts that would revert
  (supply caps, withdrawal queues, illiquid strategies)?
- `totalAssets` omitting assets deployed to strategies, or including
  unrealised gains that can be manipulated in the same transaction?
- Share price readable mid-operation (callbacks, hooks) while assets moved
  and shares not yet updated?

---

## 7. Chainlink price feeds

### How the reference works

- Consumers read through the feed's proxy (aggregator address can change
  with phases). `latestRoundData()` returns `(roundId, answer, startedAt,
  updatedAt, answeredInRound)`; `latestAnswer()` alone gives no timestamp.
- The feed updates on a heartbeat (e.g. 1 hour for ETH/USD) or when the
  price deviates beyond a threshold (e.g. 0.5%); both are per feed.
- `decimals()` varies per feed (USD pairs commonly 8, ETH pairs 18).
- Some aggregators carry `minAnswer`/`maxAnswer` bounds: outside them the
  feed reports the bound, not the real price.
- L2s publish a sequencer uptime feed (answer 0 = up, 1 = down;
  `startedAt` = last status change).

### Where forks go wrong

- Staleness: `block.timestamp - updatedAt` checked against **that feed's**
  heartbeat (not one constant for all feeds, not a value shorter than the
  heartbeat that makes the protocol revert during quiet periods)?
- `answer > 0` checked before casting to uint? `updatedAt != 0`?
- Decimals read from the feed, and combined correctly when two feeds are
  chained (e.g. TOKEN/ETH * ETH/USD) and when the token has non-18 decimals?
- L2: sequencer feed checked with a grace period after it comes back up?
- Revert handling: a reverting or deprecated feed bricks liquidations unless
  wrapped in `try/catch` with a fallback.
- Price at a min/max bound treated as real (the LUNA crash pattern)?
- Wrapped/bridged asset priced with the underlying's feed with no depeg check?

---

## 8. Staking rewards (reward-per-token accumulator)

### How the reference works (Synthetix StakingRewards / MasterChef)

- Global accumulator:
  `rewardPerToken = stored + (lastApplicable - lastUpdate) * rewardRate * 1e18 / totalSupply`
  (returns `stored` when totalSupply is 0); `lastApplicable = min(now, periodFinish)`.
- Per user: `earned = balance * (rewardPerToken - userPaid) / 1e18 + rewards[user]`.
- `updateReward(account)` runs **before** any balance or supply change (stake,
  withdraw, getReward, exit, and transfers if the stake is a token): store
  the accumulator, set `lastUpdate`, settle `rewards[user]`, set `userPaid`.
- MasterChef variant: `pending = balance * acc / PREC - rewardDebt`, and after
  the balance change `rewardDebt = newBalance * acc / PREC`.
- `notifyRewardAmount(r)`: settle the accumulator first; if mid-period,
  `rate = (r + remaining * rate) / duration`, else `r / duration`; require
  `rate * duration <= rewardBalance`; reset `lastUpdate` and `periodFinish`.

### Where forks go wrong

- Is the accumulator updated before every balance change, including token
  transfers, delegated/locked balances, slashing, and boosts? A late update
  lets a new staker earn for time before they joined.
- Is `userPaid` / `rewardDebt` set for a first-time staker (otherwise they
  claim the whole history)?
- Zero total supply: time with no stakers still advances `lastUpdate`; are
  those rewards stranded (often accepted) or recoverable?
- Precision: is the 1e18 (or larger) scale enough for low-decimal reward
  tokens and large total supply? `rewardRate = r / duration` truncation leaves
  dust; a tiny `rewardRate` can round to 0.
- `notifyRewardAmount`: who can call it? Can anyone extend the period with
  a dust amount, diluting the rate? Is the balance check present? Is the
  reward token allowed to equal the staking token (then staked principal is
  counted as rewards)?
- Changing duration or rate mid-period without settling first?

---

## 9. Fixed-point math

### How the reference works

- Multiply before dividing; keep one division at the end. Integer division
  truncates toward zero (for signed values that is *not* floor: -7 / 2 = -3).
- `mulDiv(a, b, d)` (OpenZeppelin, Solmate/Solady, Uniswap FullMath) computes
  `a * b / d` with a 512-bit intermediate and rounds down; `mulDivUp` /
  `Math.Rounding.Ceil` rounds up. Naive `a * b / d` overflows when `a * b`
  exceeds 256 bits even though the result fits.
- WAD (1e18) and RAY (1e27) libraries: `wmul(a, b) = a * b / WAD`,
  `wdiv(a, b) = a * WAD / b`; some round half up (Aave WadRayMath, DSMath),
  some down (Solmate `mulWadDown`) and offer an Up variant.
- Rounding direction is a security choice: round so the protocol never owes
  more than it holds and no user can extract value by splitting operations.

### Where forks go wrong

- Division before multiplication (`a / b * c`) losing precision, especially
  with small numerators or low-decimal tokens?
- Rounding direction chosen per call site, or a library default (down / half
  up) used everywhere including where the user pays?
- Unit mismatch: mixing WAD and RAY, per-second and per-year, or raw token
  decimals with 18-decimal internal units?
- Overflow of `a * b` where `mulDiv` was needed; unsafe downcasts (`uint128(x)`)
  without `SafeCast`; `unchecked` blocks around user-controlled values.
- Repeated rounding in loops (per-tick, per-epoch, per-user) that accumulates
  into a systematic drain or an insolvency of a few wei that blocks the last
  withdrawal?
- Signed division assumed to floor? Rounding toward zero on negative
  values flips the favourable direction.

---

## 10. Proxies, initialization and storage

### How the reference works

**ERC-1967 slots.** Implementation:
`0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`
(`keccak256("eip1967.proxy.implementation") - 1`); admin:
`0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103`;
beacon: `0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50`.

**Transparent proxy.** Calls from the admin go only to the proxy's upgrade
functions; calls from everyone else are always delegated. This removes
selector clashes between proxy admin functions and implementation functions.
The admin is a dedicated `ProxyAdmin` contract (in OZ v5 deployed by the proxy
and immutable). The admin cannot use the implementation through the proxy.

**UUPS.** The proxy only forwards; `upgradeToAndCall` lives in the
implementation, guarded by `onlyProxy` and the developer's `_authorizeUpgrade`.
Before switching, it calls `proxiableUUID()` on the new implementation, which
must return the implementation slot (that function is `notDelegated`). If an
upgrade installs an implementation without a working upgrade function, the
proxy can never be upgraded again.

**Beacon.** Many proxies read the implementation from one beacon
(`beacon.implementation()`); upgrading the beacon upgrades all of them at once.

**Diamond (EIP-2535).** A selector -> facet mapping; `diamondCut` adds,
replaces or removes selectors and may delegatecall an init contract with
calldata; loupe functions report facets. Facets share the diamond's storage
via namespaced structs ("diamond storage") or one `AppStorage` struct at slot 0.

**Minimal proxy (EIP-1167 clones).** A tiny runtime that delegatecalls a fixed
implementation; no constructor runs, so state is set by an `initialize` call
that must happen in the same transaction as the clone creation.
`cloneDeterministic(salt)` addresses are predictable from the salt.

**Initializable (OpenZeppelin).** `initializer` runs once (also allowed
during construction); `reinitializer(n)` for upgrades; `onlyInitializing`
for parent `__X_init` functions; `_disableInitializers()` in the
implementation constructor locks the implementation itself. v5 keeps the
flags in an ERC-7201 namespaced slot.

**Storage layout.** State variables occupy slots in declaration order,
following the inheritance linearisation (most base first); small types pack
right-to-left within a slot; mappings store values at
`keccak256(key . slot)`; dynamic arrays store length at the slot and data from
`keccak256(slot)`; structs and fixed arrays take consecutive slots.
Upgrades may only append variables (or consume a `__gap`).

**delegatecall.** Runs the callee's code on the caller's storage, balance,
`msg.sender` and `msg.value`. A delegatecall to an address with no code
succeeds and returns nothing. `nodelegatecall` guards compare
`address(this)` with an **immutable** copy of the original address.

### Where forks go wrong

- Implementation constructors call `_disableInitializers()`? Otherwise anyone
  can initialize the implementation and, in UUPS or with delegatecall
  functions, take control or destroy it.
- Is every `initialize` protected by `initializer`, and does it call each
  parent's init exactly once? Are values assigned at declaration or in a
  constructor (which do not run for the proxy) relied on?
- Clones / factory deployments: is `initialize` called atomically with
  creation? Is a deterministic salt bound to `msg.sender` so others cannot
  pre-deploy or front-run with different init data?
- UUPS: `_authorizeUpgrade` restricted? Does every future implementation keep
  UUPS (else bricked)? Is `upgradeToAndCall` callable on the implementation
  directly?
- Transparent: admin functions on the implementation clash with the proxy's?
  Admin EOA used for normal calls (they never reach the implementation)?
- Beacon: who owns the beacon, and does one compromised/buggy upgrade hit
  every instance?
- Diamond: selector clashes across facets, `diamondCut` access control, init
  delegatecall to an arbitrary address, facets that `selfdestruct` or write
  outside their namespace, removed facets leaving stale storage.
- Storage: new versions insert, reorder, retype or remove variables? Change
  the inheritance order? Shrink `__gap` by the wrong amount? Custom slots
  computed per ERC-7201 (`keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~0xff`)?
- delegatecall to a user-supplied target? `multicall` that delegatecalls
  itself with `payable` entry points reuses `msg.value` across calls?
  Missing code-length check before delegatecall? `nodelegatecall` guard
  using a storage variable instead of an immutable?

---

## 11. Signature verification and Merkle proofs

### How the reference works

- `ecrecover` returns `address(0)` for invalid input rather than reverting.
  OpenZeppelin `ECDSA.recover` reverts on invalid signatures, rejects
  `s > secp256k1n / 2` (malleability), accepts only 65-byte signatures in
  current versions (`tryRecover` returns an error code instead of reverting).
- `toEthSignedMessageHash` adds the `"\x19Ethereum Signed Message:\n32"`
  prefix for `personal_sign`; EIP-712 uses `"\x19\x01" || domainSeparator || structHash`.
- `SignatureChecker.isValidSignatureNow(signer, hash, sig)`: tries ECDSA
  recovery, and if that does not match it calls ERC-1271
  `isValidSignature` on the signer (for contract wallets).
- Merkle proofs (OpenZeppelin `MerkleProof`): internal nodes hash a
  **sorted** pair of 64 bytes, so proofs carry no left/right flags.
- Second preimage ("node as leaf") attack: an attacker drops the first proof
  element and submits the concatenation of two child hashes (64 bytes) as a
  leaf; the root still verifies. Defences: hash leaves differently from nodes
  (OpenZeppelin's standard tree double-hashes leaves:
  `keccak256(bytes.concat(keccak256(abi.encode(...))))`), or make leaf
  preimages a length other than 64 bytes.

### Where forks go wrong

- Recovered signer compared with `address(0)` (or an uninitialised signer
  variable that is zero)?
- Signature uniqueness used as a replay key (malleable `s`, 64 vs 65-byte
  encodings in old OZ versions) instead of a nonce or the message hash?
- Message binds chain id, verifying contract, nonce, deadline and the action
  type, so it cannot be replayed on another chain, contract, or function?
- `abi.encodePacked` with two or more dynamic types (collisions)?
- Contract signers: is ERC-1271 supported when the project promises
  smart-wallet support, and is a contract signer's answer re-checked at use
  time (it can change)?
- Merkle: leaves hashed differently from nodes (double hash or non-64-byte
  preimage)? Leaf encodes the claimant and amount (and index when a claim
  bitmap is used)? Claimed-state tracked per leaf so a proof is single-use?
  Sorted-pair trees do not bind position, so do not use the proof as an index.

---

## 12. Cross-cutting reentrancy reminders for ports

- Reference implementations rely on a lock (`lock` in Uniswap V2,
  `nonReentrant` in Curve) or on checks-effects-interactions. A port that
  removes the lock, or adds a token callback (ERC-777, native-token send,
  hook) before state is final, reintroduces reentrancy.
- Read-only reentrancy: views (`get_virtual_price`, `getReserves`,
  `totalAssets`, `exchangeRate`) read mid-callback return inconsistent values
  to other protocols even when the pool itself is protected.

---

## 13. Prediction markets and conditional tokens (Gnosis CTF, Polymarket-style order books)

Model: collateral C mints one complete set (one token of each outcome); a resolved winning token redeems
for its payout share of C. Check every item; each line is a past contest finding.

- **Complete-set backing.** Sum over outcomes of supply == locked collateral (in collateral units) per
  condition, after every mint, swap, merge and claim. Rounding in `amount * price / 10000` must not let a
  buyer receive tokens for 0 collateral (enforce a minimum fill or round the buyer's payment up).
- **Fee basis is route-independent (FEE-20).** Selling outcome A at p must cost the same fee as buying the
  complement at 1 - p and redeeming. A fee on collateral notional breaks this; charge on outcome volume.
- **Who pays.** The fee is charged to the party the docs name (taker or buyer), on top of their payment,
  never deducted from the counterparty's proceeds, in every settlement mode (swap, mint, against a maker).
- **Orders commit to the market instance.** Signed orders include the condition/epoch/round they are for,
  or expire before the next one opens; an expiry equal to the period end must not fill in the next period.
- **Trading stops at resolution.** No match, mint or swap on a condition whose outcome is known or posted.
- **Resolution covers the right period.** Emergency or fallback resolution resolves the period whose tokens
  exist (not the current one), and a resolution root/payout vector cannot pay more than the locked collateral.
- **Void path (WDR-18).** A cancelled, tied or never-reported event refunds collateral (void outcome, merge
  back, or a deadline exit); a single-winner-only resolver with no refund locks funds.
- **Oracle identity in ids.** If the oracle address is hashed into conditionId, rotating the oracle must not
  orphan open conditions.
- **Roles.** Matchers/operators only match; fee changes, pauses and resolution are owner/oracle-only as
  documented (CEN-10).
- **ERC-1155 metadata.** If `supportsInterface` advertises ERC1155Metadata_URI, `uri(id)` must return a URI
  to the metadata JSON (not an empty string).

## Sources

RareSkills articles read for this checklist (ideas restated in our own words;
formulas cross-checked against the canonical Curve, Uniswap, Compound, Aave,
OpenZeppelin and Synthetix code):

- https://rareskills.io/post/curve-get-d-get-y
- https://rareskills.io/post/uniswap-v2-mintfee
- https://rareskills.io/post/twap-uniswap-v2
- https://rareskills.io/post/uniswap-v3-getAmountDelta
- https://rareskills.io/post/uniswap-v3-tick-spacing
- https://rareskills.io/post/compound-finance-liquidation
- https://rareskills.io/post/compound-v3-rewards
- https://rareskills.io/post/aave-interest-rate-model
- https://rareskills.io/post/erc4626
- https://rareskills.io/post/chainlink-price-feed-contract
- https://rareskills.io/post/staking-algorithm
- https://rareskills.io/post/uups-proxy
- https://rareskills.io/post/nodelegatecall
- https://rareskills.io/post/openzeppelin-verify-signature
- https://rareskills.io/post/merkle-tree-second-preimage-attack

Further reading on the same topics (not re-read for this pass; the content
above for these areas comes from the canonical source code):

- https://rareskills.io/post/uniswap-v2-swap-function
- https://rareskills.io/post/uniswap-v2-library
- https://rareskills.io/post/uniswap-v2-mint-and-burn
- https://rareskills.io/post/uniswap-v2-price-impact
- https://rareskills.io/post/uniswap-v2-router
- https://rareskills.io/post/uniswap-v3-sqrtpricex96
- https://rareskills.io/post/uniswap-v3-ticks
- https://rareskills.io/post/uniswap-v3-min-max-tick
- https://rareskills.io/post/uniswap-v3-real-reserves
- https://rareskills.io/post/uniswap-v3-virtual-reserves
- https://rareskills.io/post/uniswap-v3-positions
- https://rareskills.io/post/compound-finance-interest-rate-model
- https://rareskills.io/post/solidity-fixed-point
- https://rareskills.io/post/transparent-upgradeable-proxy
- https://rareskills.io/post/beacon-proxy
- https://rareskills.io/post/diamond-proxy
- https://rareskills.io/post/eip-1167-minimal-proxy-standard-with-initialization-clone-pattern
- https://rareskills.io/post/initializable-solidity
- https://rareskills.io/post/delegatecall
- https://rareskills.io/post/evm-solidity-storage-layout
- https://rareskills.io/post/where-to-find-solidity-reentrancy-attacks
- https://rareskills.io/post/smart-contract-security
