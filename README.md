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
  -> dedup -> local clustering (500 issue types) -> 34 vulnerability families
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

Search filters: `--severity`, `--category`, `--language`, `--chain`, `--firm`, `--protocol`,
`--tag` (partial matches), `--before`, `--sort payout`, `--min-payout`.

**Use the bank from any Claude Code / Codex session (MCP).** `scsi kb mcp` is a stdio MCP
server modelled on [claudit](https://github.com/marchev/claudit) (MIT), but over this bank
(all sources, payouts, DeFiHackLabs PoC code) instead of Solodit alone:

```bash
claude mcp add --scope user onchain-guard-kb -- "$PWD/.venv/bin/scsi" kb mcp
```

Tools: `search_findings`, `get_finding` (finding text with payouts, or exploit with PoC code),
`get_filter_options`, and `solodit_search` (Solodit's live API, only when `SOLODIT_API_KEY`
is set). Held-out contests and the exploit-replay cutoff apply exactly as in audits.

API keys (`ETHERSCAN_API_KEY`, `SOLODIT_API_KEY`, `SCSI_RPC_<CHAIN>`) go in
`~/.scsi/secrets.env`, which `scripts/start.sh` loads; sandboxed builds cannot read it.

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
candidates into variants (`proposals/curation-log.md`). Current state: 34 families
(incl. Solana programs, Cairo/Starknet and ZK circuits); 727 incidents distilled (302 from 2025-26, 425 older ones with PoC code).

Sources: audit findings from Pashov, Shieldify, Cyfrin (markdown), Zellic and Sherlock
report PDFs, Sherlock judging and Code4rena findings repos (Code4rena only up to 2024-11:
newer reports exist only on code4rena.com, whose terms forbid automated access and AI use),
the x23 dataset (CC-BY-4.0) and DeFiHackLabs incidents (Apache-2.0). Held-out evaluation
contests (`knowledge/families/holdout.json`) never enter the bank.

Keeping it current: `scsi kb refresh` syncs every source, downloads new exploit PoC
code and writes `knowledge/heuristics/proposals/queue.json`, the exploits with PoC
code that no distiller has read yet. `scripts/kb-cycle.sh` runs the whole loop: refresh,
a headless Claude run of the `scsi-distill` skill on the queue (defensive proposals only),
apply + validate, and commit/push of the cards when they validate (new-variant candidates
wait in `proposals/pending.yaml` for curation in a session). Install it every 2 days with
`scripts/install-kb-schedule.sh` (macOS launchd; `--remove` uninstalls; log in
`~/.scsi/kb-cycle.log`). In a session, `/scsi-distill` does the same with curation.

## Web app

```bash
scripts/start.sh    # API on :8000 and UI at http://localhost:3000; Ctrl-C stops both
```

It works from any folder and stops old servers on those ports first.

New audit accepts a GitHub URL (+ branch/commit), a deployed address + chain
(verified source via Sourcify, or Etherscan v2 with ETHERSCAN_API_KEY; EIP-1967
proxies are followed), or a zip. Targets are made forge-buildable automatically.
Audits run headless Claude Code (`claude -p "/scsi-audit ..."`) with a restricted
tool allow-list, so the machine must have Claude Code installed and logged in.
CLI equivalent: `scsi audit fetch <url|0x…|file.zip> [--chain …]`.
Fetched targets, settings and bounty programs live in `SCSI_HOME` (default `~/.scsi`).

Untrusted code is sandboxed: builds, npm installs, PoC and fuzz tests, Halmos, Echidna,
Slither, Aderyn, clippy and go vet run under macOS Seatbelt (`src/scsi/sandbox.py`). They may
only write inside the target's folder (plus temp space and toolchain caches), cannot read
credentials, browser profiles, Claude's config or sealed evaluation answers, and get an
environment without API keys or webhooks (RPC URLs stay for fork tests). In headless audits
the agents' `forge`, `cast`, `anvil`, `echidna`, `halmos`, ... are sandboxed wrappers on PATH.
Settings has a switch to keep project code offline; `SCSI_SANDBOX=off` disables the sandbox.
On Linux (no sandbox-exec) commands run unsandboxed and Settings says so.

Smoke tests (Playwright with the installed Chrome; they start the API and UI if
they are not running and use this machine's runs and findings):

```bash
cd frontend && npm run test:e2e
```

They sweep every page at desktop and phone widths (no console errors, failed
requests, sideways scroll or unnamed buttons) and exercise the palette, New audit
validation, run tabs, code evidence, settings and programs. Tests that change
settings or create a program restore or delete them afterwards.

## Auditing

In Claude Code: `/scsi-audit <path to project>`. The deterministic steps are also
CLI commands: `audit recon`, `audit analyze`, `audit map`, `audit merge`, `audit coverage`,
`audit verify`, `audit report`, `audit usage`, `audit groundtruth`, `audit score`.

Re-auditing a new commit (fix review, new release): keep the previous `.scsi-audit`,
re-run recon, then `scsi audit diff .scsi-audit --base <old commit>` writes `diff.md`
(changed functions, entry points to re-check, changes outside functions); the skill's
"Re-audit mode" scopes mappers and hunters to it and reviews every earlier finding.

## Monitoring deployed contracts

```bash
scsi monitor add 0x… --chain mainnet --label "Vault proxy"
scsi monitor check --every 300      # baseline first, then alerts on changes
scsi monitor alerts
```

Checks the runtime code, EIP-1967 / ZeppelinOS proxy slots, `owner()`, `paused()` and
the native balance over JSON-RPC (SCSI_RPC_<CHAIN> or a public node) and alerts on any
change, plus admin events emitted since the last check (upgrades, ownership and role
changes, pauses), large ERC-20 outflows, and price-feed jumps or staleness. Set SCSI_MONITOR_WEBHOOK to post alerts to Slack, Discord or any JSON webhook.
The same watchlist is on the Monitor page of the web app.

## Evaluation

Held-out contests (knowledge/families/holdout.json) are excluded from card
distillation and scored against their published findings. Results:
docs/evaluations/. Design notes: docs/design/.




