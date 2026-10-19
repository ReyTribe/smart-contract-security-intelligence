# Smart Contract Security Intelligence

An automated smart-contract auditor driven by a knowledge bank of past audit
findings. Not a pattern scanner: specialist agents reason over the code with
heuristics distilled from ~42k real findings, a skeptic tries to refute every
hypothesis, and only findings with a passing Foundry proof of concept are
reported as confirmed.

```
knowledge bank   55,879 findings (42,113 unique) from Pashov, Shieldify, Sherlock,
                 Code4rena, x23 (Hacken, Hashlock, Cantina/Spearbit, OpenZeppelin,
                 Trail of Bits, ...), 892 DeFiHackLabs exploits, Cyfrin checklist
  -> dedup -> local clustering (500 issue types) -> 31 vulnerability families
  -> heuristic cards: knowledge/heuristics/<family>.yaml (variants, questions,
     false-positive guards, PoC recipes, cited real findings)

auditor (/scsi-audit skill)
  recon -> context -> family specialists + gap hunters (business logic, economic,
  consistency pairs, lifecycle) -> coverage ledger -> merge -> skeptics
  -> Foundry PoCs in a workspace copy -> tiered report
```

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,ml]"
python -m src.cli.main kb sync          # fetch/refresh the knowledge bank
```

Requires Foundry (`forge`) for recon and proofs of concept.

## Knowledge bank

```bash
python -m src.cli.main kb stats
python -m src.cli.main kb search "first depositor donation" --category vault-yield --severity high
python -m src.cli.main kb heuristics list oracle
python -m src.cli.main kb heuristics show VLT-01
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
uvicorn src.web.api:app --port 8000          # API (knowledge bank, targets, jobs)
cd frontend && npm install && npm run dev    # UI at http://localhost:3000
```

New audit accepts a GitHub URL (+ branch/commit), a deployed address + chain
(verified source via Sourcify, or Etherscan v2 with ETHERSCAN_API_KEY; EIP-1967
proxies are followed), or a zip. Targets are made forge-buildable automatically.
Audits run headless Claude Code (`claude -p "/scsi-audit ..."`) with a restricted
tool allow-list, so the machine must have Claude Code installed and logged in.
CLI equivalent: `python -m src.cli.main audit fetch <url|0x…|file.zip> [--chain …]`.

## Auditing

In Claude Code: `/scsi-audit <path to project>`. The deterministic steps are also
CLI commands: `audit recon`, `audit merge`, `audit coverage`, `audit report`,
`audit groundtruth`, `audit score`.

## Evaluation

Held-out contests (knowledge/families/holdout.json) are excluded from card
distillation and scored against their published findings. Results:
docs/evaluations/. Design notes: docs/design/.
