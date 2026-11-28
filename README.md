# Smart Contract Security Intelligence

An automated smart-contract auditor driven by a knowledge bank of past audit
findings and real exploits. Not a pattern scanner: specialist agents reason over
the code with heuristic cards distilled from the bank, a skeptic tries to refute
every hypothesis, and only findings with a passing Foundry proof of concept are
reported as confirmed.

```
knowledge bank   90k audit findings (73k unique) from 17 sources, 2,380 real exploits
                 (912 with runnable PoC code), the Cyfrin checklist
  -> dedup -> local clustering -> 37 vulnerability families
  -> heuristic cards: knowledge/heuristics/<family>.yaml (679 variants: questions,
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
src/scsi/knowledge   knowledge bank: sources, sync, dedup, clustering, dossiers, cards, CLI, MCP server
src/scsi/audit       deterministic audit stages: recon, system map, coverage, merge, report, scoring
src/scsi/targets     target ingestion (GitHub, on-chain, zip) and build preparation
src/scsi/web         FastAPI backend and background jobs
src/scsi/compilation forge build + AST index used by recon
knowledge/           families, holdouts, program rules, chain specs, heuristic cards (+ exploit proposals)
.claude/skills       /scsi-audit and /scsi-distill (agent prompts per stage)
frontend/            Next.js web app
scripts/             start.sh (web app), kb-cycle.sh and install-kb-schedule.sh (scheduled refresh)
docs/                architecture, roadmap, design notes, evaluations
tests/               pytest suite (+ a Foundry fixture)
data/                local, not versioned: knowledge.db, raw cache, dossiers
```

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,ml]"     # ml: clustering and triage; add ,analysis for Slither
scsi kb sync                   # fetch/refresh the knowledge bank
```

Requires Foundry (`forge`) for recon and proofs of concept, and Claude Code
(installed and logged in) for audits.

## Knowledge bank

```bash
scsi kb stats
scsi kb search "first depositor donation" --category vault-yield --severity high
scsi kb show <uid>                 # one finding, or an exploit with its PoC code
scsi kb heuristics list oracle
scsi kb heuristics show VLT-01
```

Search filters: `--severity`, `--category`, `--language`, `--chain`, `--firm`, `--protocol`,
`--tag` (partial matches), `--before`, `--sort payout`, `--min-payout`.

**Sources.**
- Audit reports: Pashov, Shieldify, Cyfrin, Zellic, Trail of Bits, Oak Security, Informal Systems.
- HackenProof portfolio: public PDF reports of curated audits and audit contests (pentests, API
  work, NDA rows and audit-program pages, which publish no findings, are skipped).
- Contests: Sherlock judging repos, reports and the contest API (newer contests publish their report
  only there), Code4rena findings repos and code4rena.com reports.
- Immunefi audit competitions (`immunefi-boosts`): read from Immunefi's GitHub mirror of
  reports.immunefi.com, with Immunefi's permission; the mirror is complete, so the site is never scraped.
- Datasets: x23 (CC-BY-4.0; Hacken, Hashlock, Cantina/Spearbit, OpenZeppelin, ...) and the
  Hugging Face audit-report archive. The archive covers PeckShield, ChainSecurity, OtterSec, Halborn,
  MixBytes, Cantina, OpenZeppelin, ABDK, Nethermind, Dedaub, Certora and Bailsec. Quantstamp, Runtime
  Verification and Omniscia stay disabled: their archived copies hold no findings lists.
- Move (Sui, Aptos): MoveBit's sampled PDF reports, and the Move Vulnerability Database (entries whose
  report already reaches the bank through another source are skipped).
- Advisories and writeups: OSV/GitHub advisories, and public bug-bounty writeups. Immunefi
  and Medium pages are never fetched automatically.
- Exploits: DeFiHackLabs incidents with PoC code (Apache-2.0), and Defimon and DeFiLlama
  incident alerts.

Held-out evaluation contests (`knowledge/families/holdout.json`) never enter the bank.

**Use the bank from any Claude Code / Codex session (MCP).** `scsi kb mcp` is a stdio MCP
server modelled on [claudit](https://github.com/marchev/claudit) (MIT), over this bank:

```bash
claude mcp add --scope user onchain-guard-kb -- "$PWD/.venv/bin/scsi" kb mcp
```

Tools: `search_findings`, `get_finding` (finding text with payouts, or exploit with PoC code)
and `get_filter_options`. Held-out contests and the exploit-replay cutoff apply exactly as in
audits.

API keys (`ETHERSCAN_API_KEY`, `GITHUB_TOKEN`, `SCSI_RPC_<CHAIN>`) go in
`~/.scsi/secrets.env`, which `scripts/start.sh` loads; sandboxed builds cannot read it.

**Cards.** Rebuild the distilled layer with `kb dedup`, `kb cluster` and `kb dossier <family>`,
then write cards per family (see knowledge/heuristics/README.md) and check them with
`kb heuristics validate`. Every example must exist in the bank and must not come from a
held-out contest. Families cover EVM protocols plus Solana programs, Move on Sui and Aptos,
Cairo/Starknet, CosmWasm and Cosmos SDK, ZK circuits and the Vyper compiler.

**Exploits.** `kb exploits` downloads each DeFiHackLabs incident's Foundry PoC. Distiller
agents turn batches of incidents into defensive proposals
(`knowledge/heuristics/proposals/exploits-NN.yaml`: sharpen an existing variant, or propose a
new one), `kb heuristics apply-proposals` merges the sharpen entries, and a curator turns new
candidates into variants (`proposals/curation-log.md`). 844 incidents have been distilled.

**Keeping it current.** `scsi kb refresh` syncs every source, downloads new exploit PoC code
and writes `proposals/queue.json` (incidents no distiller has read yet).
`scripts/kb-cycle.sh` runs the whole loop: refresh, a headless Claude run of `/scsi-distill`
on the queue, apply and validate, then commit and push the cards when they validate.
`scripts/install-kb-schedule.sh` installs it as a macOS launchd job every 2 days
(`--remove` uninstalls; log in `~/.scsi/kb-cycle.log`). In a session, `/scsi-distill` does
the same with curation.

## Web app

```bash
scripts/start.sh    # API on :8000 and UI at http://localhost:3000; Ctrl-C stops both
```

It works from any folder and stops old servers on those ports first.

New audit accepts a GitHub URL (+ branch/commit), a deployed address + chain (verified
source via Sourcify, or Etherscan v2 with `ETHERSCAN_API_KEY`; EIP-1967 proxies are
followed), or a zip. Targets are made forge-buildable automatically. Audits run headless
Claude Code (`claude -p "/scsi-audit ..."`) with a restricted tool allow-list.
CLI equivalent: `scsi audit fetch <url|0x…|file.zip> [--chain …]`. Fetched targets,
settings and bounty programs live in `SCSI_HOME` (default `~/.scsi`).

Untrusted code is sandboxed: builds, npm installs, PoC and fuzz tests, Halmos, Echidna,
Slither, Aderyn, clippy and go vet run under macOS Seatbelt (`src/scsi/sandbox.py`). They may
only write inside the target's folder (plus temp space and toolchain caches), cannot read
credentials, browser profiles, Claude's config or sealed evaluation answers, and get an
environment without API keys or webhooks (RPC URLs stay for fork tests). In headless audits
the agents' `forge`, `cast`, `anvil`, `echidna`, `halmos`, ... are sandboxed wrappers on PATH.
Settings has a switch to keep project code offline; `SCSI_SANDBOX=off` disables the sandbox.
On Linux (no sandbox-exec) commands run unsandboxed and Settings says so.

Smoke tests (Playwright with the installed Chrome; they start the API and UI if they are
not running):

```bash
cd frontend && npm run test:e2e
```

They sweep every page at desktop and phone widths (no console errors, failed requests,
sideways scroll or unnamed buttons) and exercise the palette, New audit validation, run
tabs, code evidence, settings and programs, restoring anything they change.

## Auditing

In Claude Code: `/scsi-audit <path to project>`. The deterministic steps are also CLI
commands: `audit recon`, `audit analyze`, `audit map`, `audit merge`, `audit coverage`,
`audit verify`, `audit report`, `audit usage`, `audit groundtruth`, `audit score`.

Nothing is dropped. Every finding gets a review lane:
- **Submit:** proven.
- **Recheck:** the signals disagree, or a reportable finding is not proven yet.
- **Lead:** low or informational, kept.
- **Rejected:** refuted, with the reason kept.

Recheck findings get one round with a fresh skeptic and a PoC attempt (`scsi audit recheck <audit dir>`, or
"Run recheck round" in the web app, where any finding can also be queued by hand). The signals combine:
- the skeptics and the PoCs;
- the triage ranker (`scsi learn score`);
- a noise filter trained on about 23k judged Sherlock submissions (`scsi learn judged collect|train|score`).
  It is advisory: it never drops or regrades a finding.

Contest or bounty rules (scope, known issues, severity caps) go in
`.scsi-audit/program-rules.json`: `scsi audit rules install|validate|render <audit dir>`,
and `scsi audit rules list` shows the bundled programs.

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

Checks the runtime code, EIP-1967 / ZeppelinOS proxy slots, `owner()`, `paused()` and the
native balance over JSON-RPC (`SCSI_RPC_<CHAIN>` or a public node) and alerts on any change,
plus admin events since the last check (upgrades, ownership and role changes, pauses), large
ERC-20 outflows, and price-feed jumps or staleness. Set `SCSI_MONITOR_WEBHOOK` to post alerts
to Slack, Discord or any JSON webhook. The same watchlist is on the Monitor page.

## Evaluation

Held-out contests (`knowledge/families/holdout.json`) are excluded from card distillation
and scored against their published findings. Results: [docs/evaluations](docs/evaluations/README.md).
Design notes: [docs/design](docs/design).
