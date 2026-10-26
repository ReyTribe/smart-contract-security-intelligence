# How an SCSI audit works

SCSI is not a scanner. It runs a team of AI agents the way a lead auditor
runs a team of reviewers: everyone first understands the system, then
specialists hunt for one class of bug each, separate reviewers try to
disprove what they found, and only executable proof counts as confirmed.
The orchestrator is Claude Code running the `/scsi-audit` skill; every
agent is a Claude subagent with one narrow job; everything that does not
need judgment (validation, coverage, merging, tiers, the report) is plain
Python in `src/scsi/audit`.

```
target ──> 1 recon ──> 2 system map ──> 3 context + invariants ──> 4 investigate ──> 5 merge
            (AST)       (mappers)          (orchestrator)            hunters + fuzzer
                                                                          │
     9 report <── 8 prove (PoCs) <── 7 converge (chainer) <── 6 falsify (skeptics x1-2)
```

## Why not "one agent per line" or "run every agent on every file"

Bugs that matter almost never live in one line. They live in the
relationship between components: a check in one function and the execution
in another, a cached value and its source, the encoder and the decoder, the
code path that updates an accumulator and the sibling path that forgets to.
An agent that reads one line or block at a time cannot see that, and
running every agent over every file multiplies cost without adding insight.
So SCSI splits the work along two axes instead:

1. **Understanding is exhaustive and per-function.** Mapper agents read
   every in-scope function line by line and write a factual note for each
   one: what it does, who can call it, what state it reads and writes, which
   external calls it makes, how value moves, what it assumes, which
   invariants it must preserve. `scsi audit map` refuses to move on while any
   in-scope entry point is unexplained. This is the "explain each block of
   code" step, and its output (`system-map.md`) is what every later agent
   starts from.
2. **Hunting is per vulnerability family, across the whole codebase.** A
   reentrancy specialist reads every function where reentrancy could
   matter, wherever it is; an oracle specialist follows every price from
   source to use. Each specialist carries a heuristic card distilled from
   past audits and real exploits: the variants of its bug class, the code
   shapes that signal them, the questions a senior auditor would ask, the
   false-positive guards, and how to prove it. Gap hunters cover what cards
   cannot: protocol-specific business logic, economic attacks, pairs of code
   that must agree, and lifecycle transitions.

A coverage ledger closes the loop: every hunter records which functions it
actually examined, and any entry point examined by fewer than two hunters
gets a dedicated agent.

## The stages

| # | Stage | Who | Output |
|---|---|---|---|
| 1 | Recon | `scsi audit recon` | Build + AST: contracts, entry points, modifiers, structural signals, suggested specialists (`audit-map.md`) |
| 2 | System map | 1 mapper per ~1k LOC module | Per-function notes (`map/*.json`) -> `system-map.md`; unexplained entry points are sent back |
| 3 | Context + invariant ledger | Orchestrator | `context.md` (purpose, actors and trust, flows, integrations, hot spots) and `invariants.json` (>= 10 properties, each tied to the functions that can break it) |
| 4 | Investigate | 10-16 family hunters + 5 gap hunters (incl. spec conformance) + invariant fuzzer, in parallel | `hypotheses/*.json`, `coverage/*.json`, `fuzz/results.json` |
| 4b | Coverage gap | `scsi audit coverage` + 1 hunter | Hypotheses for under-examined entry points |
| 5 | Merge | `scsi audit merge` | Validated, deduplicated `merged.json` (same root cause found by several agents = one finding, with consensus recorded) |
| 6 | Falsify | Skeptics (2 independent ones for high/critical) | `verdicts/*.json`: valid / needs-poc / invalid / duplicate with corrected severity; secondary claims split out instead of dying |
| 7 | Converge | Chainer | `hypotheses/chain.json`: combinations of surviving issues into stronger attacks |
| 8 | Prove | PoC writers | Foundry tests in a workspace copy that assert impact (and a control case); `pocs/*.json` |
| 9 | Report | `scsi audit report` | Tiers: Confirmed (PoC passes) / Likely / Informational / Rejected appendix, plus the invariant appendix |

## Static reasoning plus execution

Agents reason about code, and two stages execute it:

- **Invariant fuzzing** (stage 4) turns the ledger into Foundry invariant
  tests with a handler that includes an attacker (donations, permissionless
  calls). A real break becomes a deterministic test, a hypothesis and an
  already-proven finding.
- **Proofs of concept** (stage 8) settle every medium-or-higher finding and
  every contested one. A finding is "Confirmed" only when a test passes on
  unmodified protocol code and asserts the impact.

## Rules that keep it honest

- Discovery and validation are different agents; nothing certifies itself.
- Severity is judged on the worst realistic case, and a trust assumption only
  refutes a finding when the attack requires the trusted party to err.
- A finding a skeptic only downgrades stays reportable as "severity
  disputed"; one raised by >= 3 hunters but rejected by a skeptic is
  "contested" and goes to a PoC; a high/critical survives unless both of its
  skeptics refute it.
- Nothing is dropped silently: rejected hypotheses stay in the appendix.
- Every claim cites file:line; the knowledge bank is cited by uid.

## Where knowledge comes from

`scsi kb` maintains a SQLite knowledge bank of ~42k unique audit findings
(Code4rena, Sherlock, Pashov, Shieldify, ...), ~900 real exploits with their
Foundry PoCs (DeFiHackLabs) and audit checklists. Findings are embedded and
clustered into ~500 issue types mapped to 31 families (plus Solana, Cairo/Starknet and ZK circuit families written from audit findings and tutorials); per-family dossiers
are distilled by agents into heuristic cards (`knowledge/heuristics/*.yaml`,
569 variants), and real exploits sharpen the cards with the code shapes that
were actually exploited. Contests used for evaluation are held out of all of
this, and the validator rejects any card that cites them.

## Evaluation

Held-out Sherlock contests are audited in evaluation mode (no retrieval of
anything published on or after the contest) and scored against the official
findings by an independent judge agent. Results: `docs/evaluations/`.

## Mapping to a reference multi-agent auditor design

A common reference design for AI auditors ("ingestion -> recon -> system map ->
skill router -> specialist agents -> correlator -> red team -> Foundry /
Echidna / Halmos -> verification -> report", with skills, knowledge and tools
kept separate) maps onto SCSI like this:

| Reference component | SCSI implementation |
|---|---|
| Ingestion (GitHub, zip, address) | `src/scsi/targets/ingest.py` (clone + submodule repair, Sourcify/Etherscan + proxy following, safe zip), build preparation for Foundry/Hardhat |
| Recon engine, system map | `scsi audit recon` (forge AST: contracts, entry points, modifiers, structural signals) + mapper agents (`map/*.json` -> `system-map.md`, every entry point explained) |
| Deterministic static analysis | `scsi audit analyze`: Aderyn and Slither on the workspace copy -> `static-signals.md`, routed per family as evidence (never reported directly) |
| Skill router | recon's specialist plan (card triggers + structural signals + protocol category) adjusted by the orchestrator from context |
| Skills (how to investigate) | `knowledge/heuristics/<family>.yaml`: specialist brief, variants with code signals, questions, false-positive guards, PoC recipe (34 families, 617 variants); orchestration in `.claude/skills/scsi-audit/SKILL.md` |
| Knowledge (what is known) | `scsi kb`: SQLite bank of ~42k audit findings, ~900 exploits with PoC code, checklists; cards cite it by uid |
| Tools (what can be measured) | forge (build, AST, invariant fuzzing, PoCs), Aderyn, Slither, Halmos, Echidna (`scsi audit verify`) |
| Specialist agents | one hunter per family + gap hunters (business logic, economic, consistency, lifecycle, spec conformance, coverage) |
| Finding correlator | `scsi audit merge` (dedup, consensus) + chainer agent |
| Red team / attack | economic gap hunter, chainer, PoC writers |
| Verification | skeptics (two, on different models, for high/critical), invariant fuzzer, Halmos symbolic checks, Echidna, Foundry PoCs; tiers in `scsi audit report` |
| Report engine | `scsi audit report` (Markdown, JSON, PDF) |
| Benchmarks | held-out contests in `docs/evaluations` with discovery / reported recall and precision |
| Dashboard | Next.js workbench (`frontend/`, live updates over server-sent events), API in `src/scsi/web` |
| Monitoring | `scsi monitor` + Monitor page: code, proxy, owner, pause and balance changes on deployed contracts |
| Re-audit | `scsi audit diff`: changed functions between commits, fix review of earlier findings |

Deliberate differences: the repository uses one Python package (`src/scsi`)
plus `frontend/` instead of an `apps/` + `engine/` split (same separation of
concerns, less churn); SQLite and files instead of Postgres/Redis because the
system is local-first; no fine-tuning, matching the advice to prove the
architecture with skills + retrieval + evaluation first.

Not yet built: event-based monitoring and notifications; native static analyzers
for non-EVM code; economic-impact estimates. Non-EVM recon exists (Solana, CosmWasm,
Cosmos SDK, Move, Cairo) but no held-out non-EVM contest has been run yet.
