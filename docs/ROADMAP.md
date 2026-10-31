# Roadmap

Goal: an automated auditing system for smart contracts and blockchain code
that reasons like a senior auditor, driven by a knowledge bank of past audits
and real exploits, that anyone can point at a repo, an address or a zip and
get a PoC-backed report. Status as of 2026-10-25.

## Done

**Knowledge bank**
- [x] Sources: Code4rena, Sherlock, Pashov, Shieldify (markdown + PDF), x23, Cyfrin checklist, DeFiHackLabs (+ exploit PoCs); incremental sync with provenance
- [x] Dedup (non-destructive), embeddings + clustering into ~500 issue types, 31 vulnerability families
- [x] Heuristic cards for all 31 families (572 variants), each citing real findings/exploits; strict validator (uids exist, no held-out contests)
- [x] Exploit distillation: 748 incidents read (302 from 2025-26, 425 older with PoC code, 21 from the refresh queue); batch 11 (54) stopped by a safety classifier and excluded
- [x] Scheduled refresh: `scsi kb refresh` (sync + exploit code + distillation queue of undistilled exploits), cron line in README (2026-10-20)

**Auditor**
- [x] Recon (forge build + AST, entry points with line spans, structural signals, specialist plan)
- [x] Deterministic static analysis (Aderyn + Slither) as per-family evidence
- [x] System map, invariant ledger (incl. composition invariants), family hunters + gap hunters + coverage ledger
- [x] Merge, skeptics (worst-case grading, second reviewer on another model for high/critical, calibration rules from Merkl and Covenant), chaining, PoCs, tiered report
- [x] Verification depth: Foundry invariant fuzzing, Halmos symbolic checks and Echidna properties via `scsi audit verify`, linked to invariants in the report (2026-10-20)
- [x] Re-audit mode: `scsi audit diff` scopes a new commit to changed functions; fix review of earlier findings (2026-10-20)
- [x] Beyond Solidity (first step): recon for Solana/Anchor, CosmWasm, Cosmos SDK, Sui/Aptos Move, Cairo, Rust and Go with framework entry points and native test runners (2026-10-20)
- [x] Cost accounting per run (`scsi audit usage`), reported with every evaluation

**Product**
- [x] Target ingestion: GitHub (submodule repair at the pinned commit), on-chain (Sourcify/Etherscan, proxy following, remapping inference), zip; Hardhat projects made forge-buildable; non-EVM targets detected
- [x] FastAPI backend with background jobs; headless `claude -p /scsi-audit`
- [x] Next.js workbench: overview, audits (live updates over server-sent events), findings with triage (open / acknowledged / fixed / accepted risk / false positive), reports (Markdown, JSON, PDF), knowledge bank, evaluations, system, monitor
- [x] Live monitoring: `scsi monitor` + Monitor page (code, proxy, owner, pause and balance changes on deployed contracts)
- [x] Private GitHub repository, pushed as work lands

**Evaluation** (held-out contests, scored by a separate judge)
- [x] Sherlock 2025-07: Allbridge 2/2, Oku 1/1, Cap 8/10 found (7/10 reported)
- [x] Code4rena 2025-11 Megapot 10/11 found (8/11 reported); Merkl 2/3 found, 0/3 reported (led to calibration rules)
- [x] Code4rena 2025-10 Covenant (0 official H/M): false-positive test, 5 reported at Medium+, 4 PoC-confirmed (led to calibration rules)
- [x] Code4rena 2026-04 Monetrix: 1/1 found and reported, confirmed against live HyperCore testnet data; precision 1/10 (led to trusted-role and migration calibration)
- [x] Code4rena 2026-03 Intuition: 1/1 eligible found and reported (PoC); precision 1/3
- [x] Code4rena 2025-11 SukukFi: 3/4 found, 2/4 reported (High + Medium, both PoC-confirmed); precision 2/3 (the third is a real dust-level Low)
- [x] Code4rena 2025-10 Sequence (first run from the web app, zip upload): 4/6 found, 3/6 reported, 3/4 precision at Medium+, 6 PoCs pass; misses were spec-conformance bugs

## Next

1. **Validate the calibration rules**: Monetrix, Intuition and SukukFi done (precision
   1/10 -> 1/3 -> 2/3 after the trusted-role rule, with no false positives on SukukFi). The two SukukFi proposals
   (permissionless griefing that blocks an admin lifecycle function is Medium; who bears value
   changes between async steps) were encoded on 2026-10-26 after Megapot, SukukFi and Mantra all
   showed the same pattern (see item 8).
2. ~~Run Halmos and Echidna on a real audit~~: done 2026-10-21 on Monetrix (results in
   the report's invariant appendix; Halmos 0.1.13 with z3 is weak on nonlinear 256-bit math).
3. ~~Non-EVM end to end~~: done 2026-10-25 on Code4rena 2024-11 Mantra DEX (CosmWasm):
   19/31 found, 14/31 reported, 13/18 precision, 26 Rust PoCs pass. StableSwap heuristics done
   2026-10-31: cards SWP-22 (invariant solver vs Curve: all n balances, Ann/A_PRECISION,
   convergence, intermediate width), SWP-23 (normalisation, decimals and rates), SWP-24
   (liquidity paths: imbalance fee, two-sided slippage, first deposit, one-coin and proportional
   exits, kill semantics), SWP-25 (amplification ramping); SWP-05/08/20 sharpened (spread after
   fees, withdraw minimums, 3-4 asset pools on two-token math, reverse quotes round up);
   `defi-reference.md` section 1 gained calc_token_amount, stored vs live balances, kill
   semantics, a function-by-function comparison sheet and a differential-test recipe. Next:
   re-run a StableSwap port (not Mantra, which the cards were written to generalise from) to
   measure the effect.
4. ~~Monitoring depth~~: done 2026-10-21 (state checks, admin events, large ERC-20
   outflows, oracle deviation and staleness, webhook notifications).
5. ~~Funds at risk~~: done 2026-10-21 (`scsi audit impact`: on-chain holdings priced with
   Chainlink, shown in the report; automatic for audits started from an address).
6. ~~Distill the queued exploits~~: done 2026-10-21 (batch 18: 21 sharpen entries; the
   queue is empty apart from the safety-stopped batch 11, which stays excluded).

7. **Workbench redesign (Onchain Guard AI)**: done 2026-10-23: assessment, tokens and brand,
   address/zip-first new-audit flow with scope review and cost range, code evidence next to
   findings, reports with executive summary / provenance / limitations, settings (audit defaults
   enforced by the backend, integrations as set/not set, chains, tools, storage). No user
   accounts (local single-user tool). Bug-bounty programs done (scope, audits per asset,
   submissions with status history and exported write-ups) and frontend smoke tests
   (Playwright, `npm run test:e2e`) and sandboxing (macOS Seatbelt for every command that runs
   project code, including the agents' tools) done.

8. **Spec conformance and calibration (2026-10-26, post hoc)**: new `gap-spec` hunter with
   `knowledge/specs/conformance.md`; mappers record what each function is promised (`spec`);
   cards AA-17, AA-18, DOS-17; skeptic rules for README-stated properties, advertised modes,
   claimed standards, signed-intent integrity and permissionless blocking of admin/setup actions
   (the SukukFi and Mantra proposals are now encoded). Next: validate all of it on a contest
   published after the model's training cutoff, so model familiarity is ruled out too.
9. **Chain-specific knowledge** for non-EVM targets: done 2026-10-31 for Cosmos. New family
   `cosmos-cosmwasm` (COS-01..12: info.funds, balances that change without the contract running
   incl. tokenfactory force transfer/burn, denom identity, submessage/reply semantics, messages
   that bypass AnteHandler/authz, addresses, migrate/admin lifecycle, staking/distribution, IBC,
   chain-invoked code, msg server validation, module accounts), run by default for `cosmwasm`
   and `cosmos-sdk` targets; `knowledge/specs/chains.md` (CosmWasm, Cosmos SDK, Sui and Aptos
   Move, pointers for Solana/Cairo) read by every hunter and mapper on non-EVM targets. Next:
   Move pattern cards once the knowledge bank has enough Move findings (few today).

## Principles

- Execution beats opinion: only PoC-backed findings are "Confirmed".
- Discovery and validation are separate agents.
- Every evaluation is held out from the knowledge that the auditor learns from.
- Delete what is not used; keep the deterministic parts small and tested.
