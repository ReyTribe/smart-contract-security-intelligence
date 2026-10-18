# Auditor evaluations

Held-out contests (knowledge/families/holdout.json) are audited with the
`/scsi-audit` skill in evaluation mode and scored with `audit groundtruth` +
`audit score` against the contest's published valid findings. Their findings
were excluded from every family dossier, so no heuristic card was distilled
from them, and every knowledge-bank search ran with `--before` the contest.

## 2026-10-17: Sherlock 2025-07 Allbridge Core Yield (2 Mediums)

584 LOC (6 files), Hardhat project built with forge via an added foundry.toml.
14 hunters (12 family specialists + 2 gap hunters) -> 25 hypotheses -> 8 after
merge -> 2 skeptics -> 2 Foundry PoCs (both pass on unmodified protocol code).

| Metric | Value |
|---|---|
| Official findings found (any tier) | 2 / 2 |
| Official findings in reported tiers (confirmed + likely) | 1 / 2 as run; 2 / 2 after the disputed-severity rule |
| Precision of reported tiers | 0.5 as run; 0.67 after the rule (the extra item is a real, PoC-confirmed issue the contest did not list) |
| False positives (judge) | 0 |

- M-1 (first depositor steals deposits via donation + zero-share mint):
  found independently by 9 of 14 hunters; confirmed by PoC
  (`allbridge-pocs/MTH-H1.t.sol`: victim loses 5,000 USDT, attacker +5,000).
- M-2 (no slippage control on deposit): found by the slippage specialist and
  the economic gap hunter, but the skeptic graded it Low ("inherited pool
  behaviour"). Fixes: a valid hunter-Medium the skeptic only downgrades now
  stays reportable as "severity disputed", and the skeptic prompt has explicit
  Sherlock/C4 severity calibration. The second number above is a re-tiering
  of the same run with that rule, which was written after seeing the result:
  it must be validated on the other held-out contests before it counts.
- Unmatched reported item GBL-H2 (withdrawals blocked by a 0.001 USDT
  donation while the pool's deposits are stopped): PoC-confirmed
  (`allbridge-pocs/GBL-H2.t.sol`), judged a real issue that depends on a
  trusted pause, so likely below the contest's Medium bar.

Caveats:
- One small contest with 2 findings is an anecdote, not a benchmark.
- The orchestrator (not the hunters) had seen the two official titles while
  preparing grading; context building, hunting, skeptic review, PoCs and
  judging were all done by fresh agents without access to the ground truth.
  The gap-economic prompt listed "donating tokens to the contract" among
  generic attack ideas, but 7 specialists found M-1 from their cards alone.
- The contest predates the model's training cutoff, so model-level leakage
  cannot be ruled out.

## 2026-10-18: Sherlock 2025-07 Oku custom order types (1 Medium)

5 in-scope contracts (3,238 LOC in the repo). 14 hunters, including the two new
Grego-inspired gap hunters (consistency pairs, lifecycle) -> 59 hypotheses
(28 valid after format normalization) -> 16 after merge -> 2 skeptics -> PoCs.

| Metric | As run | After the contested rule + its PoC |
|---|---|---|
| Official finding found (any tier) | 1 / 1 | 1 / 1 |
| Official finding in reported tiers | 0 / 1 | 1 / 1 |
| Precision of reported tiers | 0 / 1 | 1 / 2 |

- M-1 (exchange rate truncated in 1e8 units -> min-out 0 for cheap/expensive
  pairs, filler takes the output): raised independently by 4 hunters
  (arithmetic, oracle, slippage, gap-consistency). The skeptic rejected it,
  judging the mildest example (~0.1%) and calling token listing a trusted
  choice. Under the new rule (>= 3 hunters at medium+ vs one skeptic =
  contested -> PoC) a PoC was written: PEPE-like token at $0.00001 vs WBTC at
  $100k, honest oracles, rate = 0, min-out = 0, user loses 100% of a $1,000
  order; control pair USDC/WETH reverts correctly (`oku-pocs/MTH-H1.t.sol`).
- Reported but unlisted: DOS-H1 (150-order cap filled by refundable spam blocks
  all new orders and StopLimit hand-offs), PoC-confirmed (`oku-pocs/DOS-H1.t.sol`);
  the judge rates it `unclear` because the README names this area and the
  previous Oku contest already had it.
- New gap hunters: gap-consistency independently found M-1 and the order-cap
  DoS; gap-lifecycle found an issue nobody else did (StopLimit direction flip
  on modify), which the skeptic rejected as intended design per the README.
- Process fixes from this run: hypothesis format normalization (31 entries
  were being discarded over capitalization/numeric confidence), evaluation
  leak closed (a raw sqlite query surfaced the held-out title; kb search/show
  now exclude holdouts and eval prompts forbid direct DB access), contested
  findings rule and skeptic guidance (worst realistic case; trust only refutes
  when the attack needs the trusted party to err).

Caveat: the contested rule was added after seeing that this finding was
rejected; like the Allbridge disputed-severity rule it needs confirmation on
the next held-out contest (Cap, 10 Mediums) before it counts.

## 2026-10-19: Sherlock 2025-07 Cap (10 Mediums)

Lending pool + cUSD/stcUSD vaults + Symbiotic restaking delegation + rate
oracles. 15 hunter files -> 59 hypotheses -> 37 after merge, plus 3 from the
coverage hunter -> 5 skeptic batches -> 10 PoCs (all confirmed) -> independent
judge (`cap-pocs/judge-notes.md`). This is the first held-out run after the
disputed/contested rules were added; nothing was tuned on Cap.

| Metric | Result |
|---|---|
| Official Mediums found (any tier) | 8 / 10 |
| Official Mediums in reported tiers (confirmed + likely) | 7 / 10 |
| Reported hypotheses | 14 (10 confirmed by PoC, 4 likely) |
| Precision of reported tiers (vs. the official list) | 7 / 14 |

- Confirmed and matched: M-2 (VaultAdapter multiplier floor, MTH-H2), M-3
  (zero-amount restaker reward reverts repay/liquidate, GLC-H1), M-4 (asset pause
  blocks repay/liquidate, GLC-H2), M-6 (multiplier starts at 0, GLC-H5), M-8
  (stranded restaker interest swept to another agent, LST-H2).
- Disputed-severity rule, first unbiased test: the skeptic downgraded 4 valid
  hypotheses to low; the rule kept them reported. 2 are official Mediums (M-1
  via LIQ-H1, M-10 via GCP-H5), 2 the judge calls invalid (GEC-H1, GLC-H4).
  Without the rule, reported recall would be 5/10. The contested rule never
  fired (no >= 3-hunter medium vs. skeptic rejection), so it is still unvalidated.
- M-7 (fee split evasion) was found as FEE-H2 but graded low/informational.
- Missed: M-5 (agent borrows ahead of slashTimestamp to evade the slash) and M-9
  (no slippage parameter on liquidate). Both appear only as a passing sentence
  inside LIQ-H3, a different bug the skeptic rejected. Lesson: a hypothesis
  that bundles side observations loses them when its main claim falls.
- Unmatched but reported: MTH-H1 (fractional-reserve divest underflow with
  unrealized yield) and ORC-H2 (spot Aave rate stored in DebtToken, mocked Aave)
  look like real unlisted bugs to the judge; LOG-H1 (pause burns the grace
  period) and LST-H3 (just-in-time Symbiotic deposit) are PoC-confirmed but
  judged out of scope (trusted pause / Symbiotic design); FEE-H1 overlaps a
  known Trail of Bits issue.
- Harness note: Cap's test deployer hard-codes a dead Sepolia RPC. PoCs use
  the project's mock backing network, or the same deploy with a public Tenderly
  RPC for real Symbiotic behavior (GLC-H1, LST-H3). The MTH-H2/GLC-H5 numbers use
  test-chosen VaultAdapter parameters (the deploy scripts wire the Aave adapter).
