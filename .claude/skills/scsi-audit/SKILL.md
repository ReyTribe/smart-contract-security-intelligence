---
name: scsi-audit
description: Audit a smart-contract codebase with the SCSI knowledge bank - recon, context building, one specialist hunter per vulnerability family (driven by heuristic cards distilled from ~42k past audit findings), skeptic review, Foundry proof-of-concept verification and a tiered report. Use when the user asks to audit, review or hunt bugs in a Solidity/Foundry project with this system.
---

# SCSI automated audit

You orchestrate. Specialists, skeptics and PoC writers run as parallel subagents
(Agent tool). Bookkeeping (validation, merging, tiers, report) is done by
deterministic commands; never hand-write the report.

All commands run from the SCSI repo root:
`/Users/ifureemmanueludo/Downloads/engineering excel /smart_contract_security_intelligence_v0`
(quote the path; it contains a space). Python is `.venv/bin/python`. Below,
`SCSI` means `.venv/bin/python -m src.cli.main`.

## Inputs

- `PROJECT`: absolute path of the codebase to audit (ask if not given).
- Optional `BEFORE=YYYY-MM-DD`: evaluation mode. Every `kb search` must pass
  `--before BEFORE` so the audit cannot retrieve the target's own published
  findings. Tell every subagent this value.
- `AUDIT` = `PROJECT/.scsi-audit` (created by recon). Tell the user it is
  safe to delete and that it should not be committed.

## Phase 0: preflight

1. `SCSI kb stats` must show findings > 0. `SCSI kb heuristics validate` lists
   which families have cards; families without cards still run, using their
   scope from `knowledge/families/families.yaml`.
2. Check `forge --version` works (needed for recon AST and PoCs).

## Phase 1: recon

`SCSI audit recon "PROJECT"` writes `AUDIT/audit-map.md` and `.json`. Read
`audit-map.md`. If the build failed, recon is text-only: try `forge build` in
PROJECT yourself (missing `forge install`/remappings are common) and rerun.

## Phase 2: context (you, not a subagent)

Read PROJECT's README/docs and every in-scope source file listed in the map
(skip interfaces, mocks, tests, `lib/`). Write `AUDIT/context.md` with:

- **Purpose**: what the protocol does, in 3-6 sentences.
- **Actors and trust**: every role (owner, admin, keeper, user, liquidator,
  external protocol) and whether it is trusted. Default: admin roles are
  trusted unless docs say otherwise; note any documented limits on them.
- **Assets and flows**: where tokens/ETH enter, sit and leave; which
  functions move them; accounting variables that must stay consistent.
- **External integrations**: oracles, DEXes, bridges, tokens (and which
  token behaviours are expected: fee-on-transfer? rebasing?).
- **Invariants**: at least 8 concrete, testable properties (e.g. "sum of
  user shares == totalSupply", "a user can always withdraw what they
  deposited minus fees").
- **Hot spots**: the 5-10 functions where value moves or state is most
  intricate, with file:line.

This context is the single most important input to the hunters.

## Phase 3: hunters (parallel subagents)

Pick families from the map's "Specialists to run" (all with score >= 1.5,
plus baseline ones; cap around 12 for small codebases and 16 for large).
Recon's category guess is keyword-based: add any family that your context
reading shows is relevant (e.g. the protocol mints shares for deposits ->
vault-share-accounting) and drop ones that clearly do not apply (e.g. oracle
when no price is ever read). List your final choice and why in context.md.
In evaluation mode, treat the contest README (scope, Q&A, trust assumptions)
as the protocol documentation; never open the contest's issues or reports.
Add two gap hunters:

- `gap-business-logic`: no heuristics. Attacks the invariants in
  context.md directly and looks for logic flaws specific to this protocol.
- `gap-economic`: no heuristics. Thinks like an attacker with a flash
  loan and arbitrary contracts: multi-step, multi-transaction and
  cross-contract sequences that extract value.
- `gap-consistency`: no heuristics. Enumerates pairs of code that must agree
  on the same data and diffs their assumptions: encoder vs decoder, check
  vs execute (e.g. checkUpkeep vs performUpkeep, validation vs use),
  cached vs source value, raw vs scaled amounts/decimals, and sibling
  functions or contracts that should behave alike. (Most public criticals
  found by Grego AI are such mismatches; see docs/design/grego-lessons.md.)
- `gap-lifecycle`: no heuristics. Walks every state transition (creation,
  fill/cancel, expiry, admin parameter changes, role rotation, pause,
  migration/upgrade) and asks which stored values are not resynced, which
  checks become stale, and what an in-flight object sees after the change.

Launch all hunters in one message (parallel Agent calls), each with this
prompt (fill the placeholders):

> You are the **{FAMILY}** specialist in an automated smart-contract audit.
> Repo root (for commands): `{SCSI_ROOT}`; run `.venv/bin/python -m src.cli.main ...` from there.
> Target codebase: `{PROJECT}`. Audit directory: `{AUDIT}`.
> {EVAL_NOTE: "Evaluation mode: every kb search must include --before {BEFORE}. Never run sqlite3 or open data/knowledge.db directly; use kb search (it prints uids) and kb show <uid>." or nothing}
>
> 1. Read `{AUDIT}/context.md` and `{AUDIT}/audit-map.md`.
> 2. Read your knowledge: `knowledge/heuristics/{FAMILY}.yaml` (variants, each with
>    code signals, questions, false-positive guards, PoC recipe). If it does not
>    exist, use the `{FAMILY}` scope in `knowledge/families/families.yaml` and your
>    own expertise. (Gap hunters: no file; use context.md invariants.)
> 3. Read every in-scope source file relevant to your family (start with the
>    trigger hits and hot spots, then follow calls). Read code, not summaries.
> 4. For each variant: decide whether its preconditions exist; if so, answer
>    every question against the code with file:line evidence; apply each
>    false-positive guard. Search for analogous past bugs when useful:
>    `.venv/bin/python -m src.cli.main kb search "<terms>" --kind finding -n 8`
>    and cite matching uids in related_findings (`kb search` prints them;
>    `kb show <uid>` prints a finding's full text).
> 5. Report a hypothesis only with a concrete attack path an attacker could
>    execute under realistic assumptions. Do not report: centralization risks
>    of trusted roles (unless docs promise limits), best-practice/gas items,
>    issues requiring a trusted admin to act maliciously, or anything you
>    could not tie to specific lines.
> 6. One root cause per hypothesis. If while analysing one bug you notice a
>    second, distinct problem (a missing slippage bound, a timestamp that lets
>    the user act first, ...), file it as its own hypothesis even if it seems
>    minor; never leave it as a side remark, because it is lost if the main
>    claim is rejected.
> 7. Write `{AUDIT}/hypotheses/{FAMILY}.json`: a JSON list (possibly empty) of objects
>    with exactly these fields:
>    `id` ("{PREFIX}-H1", "{PREFIX}-H2", ...), `family` ("{FAMILY}"), `variant` (card id
>    like "VLT-03", or "novel"), `title`, `severity` (critical|high|medium|low|info),
>    `confidence` (high|medium|low), `locations` (["src/Vault.sol:120-134", ...]
>    using paths relative to the target root), `description`, `attack_path`
>    (ordered list of steps), `preconditions` (list), `impact`, `poc_plan`
>    (how a Foundry test would prove it), `related_findings` (list of uids, may be empty).
> 8. Write `{AUDIT}/coverage/{FAMILY}.json`: a JSON list of "path:function" for
>    every in-scope function you actually examined.
> 9. Do not modify the target codebase. Reply with one line per hypothesis
>    (id, severity, title) and anything that blocked you.

Use family prefixes from `src/knowledge/heuristics.py` (`PREFIX`); gap hunters
use `GBL`, `GEC`, `GCP` (consistency) and `GLC` (lifecycle).

Every hunter also writes `{AUDIT}/coverage/{FAMILY}.json`: a JSON list of
"path:function" for each in-scope function it actually read and reasoned
about. After the hunters finish run
`SCSI audit coverage "AUDIT" --scope <in-scope path prefixes> --min 2` and send
one extra general hunter (prompt as above, family "gap-coverage", prefix GCV,
no heuristics, told to examine exactly the listed functions in depth and
everything they call) at the under-covered entry points.

## Phase 4: merge

`SCSI audit merge "AUDIT"` validates every file and merges duplicates
across specialists into `AUDIT/merged.json`. If it reports invalid entries,
send the specific errors back to that hunter (SendMessage) or fix the JSON
yourself if trivial, then rerun.

## Phase 5: skeptics (parallel subagents)

Split merged hypotheses into batches of about 6 (keep related ones
together). For each batch launch a skeptic with:

> You are a skeptical senior auditor. Your job is to DISPROVE these hypotheses
> from `{AUDIT}/merged.json`: ids {IDS}. Target: `{PROJECT}`; context in
> `{AUDIT}/context.md`. For each one: open every cited location and confirm
> the code says what the hypothesis claims; look for guards elsewhere
> (modifiers, callers, checks in other functions, invariants maintained by
> other code paths, initialization); check whether it needs a trusted role to
> misbehave or unrealistic conditions; check whether impact and severity are
> overstated. Verdict: `valid` (you could not refute it), `needs-poc` (plausible
> but only execution can settle it), `invalid` (refuted: say exactly which code
> prevents it), `duplicate` (same root cause as another id: name it).
> Judge each hypothesis on its WORST REALISTIC case, not on the mildest example
> the hunter gave (e.g. a rounding bug that reaches zero for some realistic
> token pair is a total loss, not a 0.1% nit). A trust assumption only refutes
> it if the attack REQUIRES the trusted party to make a mistake or act
> maliciously; ordinary configuration (listing normal tokens) is not a mistake.
> If you cannot refute it with specific code, say `needs-poc`, not `invalid`.
> Severity calibration (Sherlock/Code4rena norms): loss of user funds through a
> missing protection (e.g. no min-out/slippage bound on deposit, withdraw or
> swap) is Medium even when the integrated protocol behaves the same way;
> do not downgrade to Low just because the behaviour is "inherited". Grade on
> reachability, attacker control, likelihood and impact, and state each.
> If a hypothesis you reject (or grade down) contains a SECONDARY claim with a
> different root cause that you could not refute, do not let it die with the
> main claim: add it to `{AUDIT}/hypotheses/skeptic-{N}.json` as a new
> hypothesis (id "SKP{N}-H1", ..., same schema as the hunters, family
> "skeptic-split") so it gets merged and reviewed on its own.
> Write `{AUDIT}/verdicts/batch-{N}.json`: a list of
> `{"id", "verdict", "severity", "reason"}` (severity = your corrected severity).
> Do not modify the target codebase.

If any skeptic wrote `hypotheses/skeptic-*.json`, rerun `SCSI audit merge "AUDIT"`
and send one more skeptic for just those new ids (a different agent from the
one that split them).

## Phase 6: proof of concept (parallel subagents)

For every hypothesis whose verdict is `valid` or `needs-poc` and whose
corrected severity is medium or higher, and every **contested** one (rejected
by the skeptic but raised by >= 3 hunters at medium+; `audit report` marks
them), write a PoC: execution, not opinion, settles disagreements:

1. Once, make a working copy: `rsync -a --exclude .scsi-audit "PROJECT/" "AUDIT/workspace/"`
   and check `forge build` passes there.
2. Launch PoC writers (up to ~6 at a time), each with:

> Prove or refute hypothesis {ID} from `{AUDIT}/merged.json` (read it and
> `{AUDIT}/context.md`). Work ONLY in `{AUDIT}/workspace`. Write a Foundry test
> `test/scsi/{ID}.t.sol` that deploys/sets up the system realistically and
> executes the attack path, then asserts the IMPACT (attacker profit, victim
> loss, broken invariant, permanent DoS), not just that a call succeeds.
> Run `forge test --match-path test/scsi/{ID}.t.sol -vvv` from the workspace.
> Iterate on the TEST up to 6 times to fix compile errors or setup mistakes.
> Never modify files under src/ or the protocol's contracts: if the attack
> only works by changing protocol code, it is not proven. If the attack is
> blocked by a revert in protocol code, that is evidence against it.
> Write `{AUDIT}/pocs/{ID}.json`: `{"id", "status": confirmed|failed|error,
> "test": "test/scsi/{ID}.t.sol", "notes"}` (confirmed only if the test
> passes AND asserts the impact). Copy the test file to `{AUDIT}/pocs/{ID}.t.sol`.

## Phase 7: report

`SCSI audit report "AUDIT"` applies verdicts and PoC results and writes
`AUDIT/report.md` with tiers Confirmed / Likely / Informational /
Rejected (appendix). Fix any reported errors and rerun. Then give the user:
counts per tier, the confirmed and likely findings (severity, title,
location), where the report and PoC tests are, and what was not covered
(families skipped, build problems).

## Rules

- Never claim a finding is confirmed without a passing PoC that asserts impact.
- Never drop a hypothesis silently: rejected ones stay in the appendix.
- Never modify the target codebase; PoCs live in AUDIT/workspace.
- In evaluation mode, never look up the target's own reports or findings.
