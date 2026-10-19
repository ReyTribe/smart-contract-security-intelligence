# Smart Contract Security Intelligence

An automated smart-contract auditor driven by a knowledge bank of past audit
findings. Not a pattern scanner: specialist agents reason over the code with
heuristics distilled from ~42k real findings, a skeptic tries to refute every
hypothesis, and only findings with a passing Foundry proof of concept are
reported as confirmed.

```
knowledge bank   56,188 findings (42,304 unique) from Pashov, Shieldify, Sherlock,
                 Code4rena, x23 (Hacken, Hashlock, Cantina/Spearbit, OpenZeppelin,
                 Trail of Bits, ...), 892 DeFiHackLabs exploits (727 with PoC code),
                 Cyfrin checklist
  -> dedup -> local clustering (500 issue types) -> 31 vulnerability families
  -> heuristic cards: knowledge/heuristics/<family>.yaml (569 variants: questions,
     false-positive guards, PoC recipes, cited real findings and exploits)

auditor (/scsi-audit skill)
  recon -> system map (every function explained) -> context + invariant ledger
  -> family specialists + gap hunters + invariant fuzzer -> coverage ledger
  -> merge -> skeptics (two for high/critical) -> chaining
  -> Foundry PoCs in a workspace copy -> tiered report
```

How and why: [docs/architecture.md](docs/architecture.md). What is next:
[docs/ROADMAP.md](docs/ROADMAP.md). Results on held-out contests:
[docs/evaluations](docs/evaluations/README.md).

## Layout

```
src/scsi/knowledge   knowledge bank: sources, sync, dedup, clustering, dossiers, cards, CLI
src/scsi/audit       deterministic audit stages: recon, system map, coverage, merge, report, scoring
src/scsi/targets     target ingestion (GitHub, on-chain, zip) and build preparation
src/scsi/web         FastAPI backend and background jobs
src/scsi/compilation forge build + AST index used by recon
knowledge/           families, cluster map, holdouts, heuristic cards (+ exploit proposals)
.claude/skills       the /scsi-audit orchestration skill (agent prompts per stage)
frontend/            Next.js web app
docs/                architecture, roadmap, design notes, evaluations
tests/               pytest suite (+ a Foundry fixture)
data/                local, not versioned: knowledge.db, raw cache, targets, jobs, eval clones
```

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,ml]"
scsi kb sync          # fetch/refresh the knowledge bank
```

Requires Foundry (`forge`) for recon and proofs of concept.

## Knowledge bank

```bash
scsi kb stats
scsi kb search "first depositor donation" --category vault-yield --severity high
scsi kb heuristics list oracle
scsi kb heuristics show VLT-01
```

Rebuilding the distilled layer: `kb dedup`, `kb cluster`, `kb dossier <family>`,
then cards are written per family (see knowledge/heuristics/README.md) and checked
with `kb heuristics validate` (examples must exist in the bank and must not come
from a held-out contest).

Real exploits feed the cards too: `kb sync` loads DeFiHackLabs incidents and
`kb exploits` downloads each one's Foundry PoC (`kb show defihacklabs:<date>:<name>`
prints both). Distiller agents turn batches of incidents into defensive proposals
(`knowledge/heuristics/proposals/exploits-NN.yaml`: sharpen an existing variant, or
propose a new one), `kb heuristics apply-proposals` merges the sharpen entries (the
incident becomes an example plus an `incidents` note), and a curator turns new
candidates into variants (`proposals/curation-log.md`). Current state: 31 families,
569 variants; 302 incidents from 2025-26 distilled.

## Web app

```bash
uvicorn scsi.web.api:app --port 8000          # API (knowledge bank, targets, jobs)
cd frontend && npm install && npm run dev    # UI at http://localhost:3000
```

New audit accepts a GitHub URL (+ branch/commit), a deployed address + chain
(verified source via Sourcify, or Etherscan v2 with ETHERSCAN_API_KEY; EIP-1967
proxies are followed), or a zip. Targets are made forge-buildable automatically.
Audits run headless Claude Code (`claude -p "/scsi-audit ..."`) with a restricted
tool allow-list, so the machine must have Claude Code installed and logged in.
CLI equivalent: `scsi audit fetch <url|0x…|file.zip> [--chain …]`.

## Auditing

In Claude Code: `/scsi-audit <path to project>`. The deterministic steps are also
CLI commands: `audit recon`, `audit map`, `audit merge`, `audit coverage`, `audit report`,
`audit groundtruth`, `audit score`.

## Evaluation

Held-out contests (knowledge/families/holdout.json) are excluded from card
distillation and scored against their published findings. Results:
docs/evaluations/. Design notes: docs/design/.
