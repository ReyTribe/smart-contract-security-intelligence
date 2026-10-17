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
