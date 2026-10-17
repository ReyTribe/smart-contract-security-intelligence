# Lessons from Grego AI (riptide / grego.ai), researched 2026-10-17

Sources: grego.ai (home, how-it-works, about, reports), launch press (PR Newswire,
SiliconANGLE, 2026-05-12). riptide's X article and the CypherTalk podcast were not
readable. The $27.7M finding's protocol and mechanism are not public; model names,
costs and run times are not disclosed.

## Their stated pipeline

1. **Map**: index code, trace dependencies and call paths, group into domains and
   components ranked by criticality; an "unknowns ledger" of open questions.
2. **Tailor**: scope report with mapped failure modes; choose attack vectors,
   depth, iterations and budget with the client.
3. **Expand / route**: decompose into narrowly framed investigations; every scoped
   function gets explicit coverage by several agents; agents follow calls into
   dependencies beyond scope ("5, 6, 7+ layers").
4. **Investigate**: one agent per bounded question, own context, execution budget,
   evidence + explicit uncertainty; promising paths are expanded.
5. **Challenge**: isolated reviews: technical feasibility (missed guards),
   realistic prerequisites, meaningful/intended impact; PoCs in sandboxes iterated
   "until confirmed reproducible or discarded".
6. **Converge**: cluster overlapping candidates, combine the strongest compatible
   evidence; triage reachability, attacker control, likelihood, impact, severity.
7. **State**: resumable checkpoints; persistent memory of tested hypotheses
   (Security OS product).

## What their public criticals have in common

Nearly all are **semantic mismatches between two pieces of code handling the same
data or state**, often across components or languages:

| Report | Pair that disagrees |
|---|---|
| Safe + Zodiac Reality | on-chain proposal id vs off-chain question renderer (delimiter) |
| Zodiac Roles MultiSend | permission checker vs MultiSend executor (ABI padding) |
| Zodiac Roles ArraySome | `_arraySome` vs sibling `_arrayEvery` (loop bound) |
| Yearn yYB | cached locked amount vs actual, across operator rotation |
| Balancer LBP router | raw amounts vs Vault's scaled amounts (decimals) |
| Geth EIP-8024 | opcode handler PC advance vs interpreter loop; tests vs runtime |

## Adopt (ordered by expected value for us)

1. **Consistency-pair hunter**: enumerate pairs that encode/decode, check/execute,
   cache/source, scale/unscale, or are siblings; diff their assumptions.
2. **Lifecycle hunter**: role/operator rotation, migration, upgrade, pause/unpause:
   which cached values are not resynced on transition.
3. **Coverage ledger**: every in-scope external/public function must be examined by
   at least N hunters; uncovered functions get a dedicated agent.
4. **Component map with criticality** in recon (value moved, external calls,
   privileged state) to set depth per component.
5. **Follow dependencies explicitly**: recon lists external contracts/libraries
   the code calls; hunters may read them and tag boundary crossings.
6. **Split the skeptic** into isolated feasibility / prerequisites / impact checks
   plus a synthesizer.
7. **Hypothesis <-> PoC loop**: failed PoCs feed their reason back for one refinement.
8. **Evidence-combining merge** and explicit triage fields on every finding.
9. Later: diff mode, per-project memory of tested hypotheses, deployment-reality
   checks (e.g. scanning deployed configs), test-harness-fidelity checks.

Our differentiator they do not advertise: a knowledge bank of ~42k past findings
distilled into ~400 family heuristics with real cited examples.
