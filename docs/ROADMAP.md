# Roadmap

Goal: an automated auditing system for smart contracts and blockchain code
that reasons like a senior auditor, driven by a knowledge bank of past audits
and real exploits, that anyone can point at a repo, an address or a zip and
get a PoC-backed report. Status as of 2026-10-19.

## Done

**Knowledge bank**
- [x] Sources: Code4rena, Sherlock, Pashov, Shieldify (markdown + PDF), x23, Cyfrin checklist, DeFiHackLabs (+ 727 exploit PoCs); incremental sync with provenance
- [x] Dedup (non-destructive), embeddings + clustering into ~500 issue types, 31 vulnerability families
- [x] Heuristic cards for all 31 families (569 variants), each citing real findings/exploits; strict validator (uids exist, no held-out contests)
- [x] Exploit distillation: 302 incidents (2025-26) sharpened 225 variants and added 9 new ones

**Auditor**
- [x] Deterministic static analysis (Aderyn + Slither) as per-family evidence (2026-10-20)
- [x] Recon (forge build + AST, entry points, structural signals, specialist plan)
- [x] Family hunters + gap hunters (business logic, economic, consistency, lifecycle) + coverage ledger
- [x] Merge, skeptics (worst-case grading, disputed/contested rules, secondary-claim split), PoCs, tiered report
- [x] System map (per-function mapper notes), invariant ledger, invariant fuzzing, chaining, double review for high/critical (2026-10-19; not yet exercised on a held-out contest)

**Product**
- [x] Target ingestion: GitHub (submodule repair), on-chain (Sourcify/Etherscan, proxy following, remapping inference), zip; Hardhat projects made forge-buildable
- [x] FastAPI backend with background jobs; headless `claude -p /scsi-audit`
- [x] Next.js frontend (landing, how it works, new audit, audits, knowledge, evaluations)
- [x] Standard layout: `src/scsi` package with a `scsi` command

**Evaluation** (held-out Sherlock 2025-07 contests)
- [x] Allbridge 2/2 found, Oku 1/1, Cap 8/10 found (7/10 reported, 10 PoCs confirmed)

## Next

1. **More held-out evaluations**: Megapot (Code4rena 2025-11, newer than the
   knowledge bank) ran the full pipeline: 10/11 found, 8/11 reported. Next:
   2-3 more post-2024-11 Code4rena contests (results on code4rena.com/reports),
   registered in `holdout.json` before any card work, to check the new
   admin-action severity rule and fuzzing on a fresh target.
2. **Exploit distillation, older incidents**: the 425 pre-2025 DeFiHackLabs
   incidents with PoC code, in 8 batches, defensive format, then curation (running).
3. **Report quality**: per-finding remediation (`recommendation` field, done) and
   economic-impact estimates; PDF export (done, headless Chrome); status tracking (open / acknowledged /
   fixed) in the web app, like a managed audit.
4. **Diff / re-audit mode**: audit only what changed between two commits,
   reusing the previous system map and invariants.
5. **Live progress in the web app**: stream phase changes (map, hunters,
   skeptics, PoCs) from the job log into the audit page.
6. **Beyond Solidity**: the node-client-offchain card covers Go/Rust chain
   code; recon and PoC phases need non-Foundry equivalents (go test, cargo
   test, simapp/ABCI harnesses) before such targets can be audited end to end.
7. **Verification depth**: Halmos symbolic checks for arithmetic and invariant
   properties next to the Foundry fuzzer; Echidna as a second fuzzer.
8. **Benchmark accounting**: record time, agent count and token usage per run
   next to recall/precision, so changes can be judged on cost as well as quality.
9. **Knowledge refresh**: scheduled `scsi kb sync` + exploit download, with
   new incidents queued for distillation automatically.

## Principles

- Execution beats opinion: only PoC-backed findings are "Confirmed".
- Discovery and validation are separate agents.
- Every evaluation is held out from the knowledge that the auditor learns from.
- Delete what is not used; keep the deterministic parts small and tested.
