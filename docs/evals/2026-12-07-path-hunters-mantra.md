# Path hunters and repeat runs on Mantra DEX (2026-12-07)

Setup: baseline audit (family hunters) found 19 of 31 contest findings. The new work ran in
`repo/.scsi-audit-x1` with the baseline sealed away: 5 flow mappers (106 routes, 75 distinct),
12 path hunters (blind to the baseline), then 10 repeat rounds (6 path batches, 4 gap hunters).

| Measure | Result |
|---|---|
| Path hunters alone (12 agents, blind) | 13 of 31 contest findings (H-01, H-02, H-06, H-07, H-08, H-11, M-01, M-02, M-03, M-09, M-11, M-13, M-16) |
| Path round-1 hypotheses matching a contest finding | about 16 of 28 |
| Baseline misses recovered | 1 of 12: H-09 (tokenfactory reward denom), by the path-P03 repeat |
| Union recall | 20 of 31 (64.5%), up from 19 (61.3%) |
| Repeat rounds with a new medium+ result | 2 of 10 (path-P03: H-09; gap-consistency: StableSwap 1:1 spread, not in the contest list) |

Still missed (11): H-10, M-17, M-19 (StableSwap branch of assert_slippage_tolerance), M-04 (no min out on
withdraw, considered and dismissed), M-05, M-06, M-08, M-10, M-12, M-14, M-18.

Lessons, built in:
- Five contest findings first appeared as leads in replies (H-09, M-19, H-03, H-04, M-07): open-leads files,
  repeat briefs that start from them, and a lead closer before merge (effdcc7).
- Hunters held back H-09 because they could not see chain behaviour (tokenfactory force transfer): that is now
  a low-confidence hypothesis with the dependency in preconditions.
- Batching needed copies merged and entry points rotated (2474047); path repeats must stay on their routes (baed5bd).
- Repeats of gap hunters mostly rediscovered path findings (stop rule from --yield works).
- Containment gap: one repeat reproduced another batch's exact numbers, so hunters can read other files.

Not yet tested: gap-spec with the Curve reference sheet, which targets M-12, M-14 and M-18.
