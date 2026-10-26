---
name: scsi-distill
description: Distil new real-world exploits from the SCSI knowledge-bank queue (knowledge/heuristics/proposals/queue.json) into a proposal batch that sharpens existing heuristic cards or proposes new variants, then apply and validate it. Use when the user asks to update the knowledge vault with new hacks, or when the scheduled knowledge refresh runs.
---

# Distil new exploits into heuristic cards

Inputs: the queue written by `scsi kb refresh` (`knowledge/heuristics/proposals/queue.json`,
key `exploits`), each entry an exploit uid with runnable PoC code in the knowledge bank.
Output: one proposal batch `exploits-NN.yaml` (NN = next free number), applied to the cards.

Work defensively. A proposal describes the root cause, the code signals an auditor would see, the
questions that expose it and the fix. Never copy or adapt attack code, calldata, addresses or step-by-step
exploit instructions into the cards; the PoC stays in the knowledge bank as evidence only.

## Steps

1. `.venv/bin/scsi kb heuristics list` for the families and variant ids. Read the queue.
2. For each queued uid (at most 15 per batch, newest first): `.venv/bin/scsi kb show "<uid>"` and read the
   root cause and the PoC to understand the mechanism. Find the closest variant: read candidate
   variants with `.venv/bin/scsi kb heuristics show <ID>` (and `kb search "<terms>"` for related audit
   findings). Decide one of:
   - **sharpen**: it is an instance of an existing variant. Add at most 2 code signals, 2 questions
     (each ending in "?"), 1 false-positive guard, and a one-sentence `note` (what happened, the loss).
   - **new**: no variant covers the root cause. Write a full candidate (`family`, `uids` (this exploit
     plus related audit findings from `kb search`, at least 2 total), `name`, `severity`, `root_cause`,
     `preconditions`, `code_signals`, `questions` (>= 3), `invariant`, `false_positive_guards`,
     `exploit_scenario` (one defensive paragraph), `poc_recipe` (generic steps, no attack code), `fix`,
     `protocol_types`).
   - **skip**: a duplicate of an incident already cited, or no code-level root cause (key leak, phishing,
     off-chain compromise): give the reason.
3. Write the batch to the proposals directory you were given (default
   `knowledge/heuristics/proposals/exploits-NN.yaml`), schema:

   ```yaml
   batch: "NN"
   skip: [{uid, reason}]
   sharpen: [{family, variant, uid, add_code_signals: [], add_questions: [], add_false_positive_guards: [], note}]
   new: [{family, uids: [], name, severity, root_cause, preconditions: [], code_signals: [], questions: [],
          invariant, false_positive_guards: [], exploit_scenario, poc_recipe: [], fix, protocol_types: []}]
   ```

   Validate it parses: `python3 -c "import yaml,sys; yaml.safe_load(open(sys.argv[1]))" <file>`.
4. If you can write to `knowledge/heuristics/`: run
   `.venv/bin/scsi kb heuristics apply-proposals "exploits-NN.yaml"`, then curate each `new` candidate
   into the family card as the next variant id (merge into an existing variant instead when the root cause
   is the same), record the decision in `knowledge/heuristics/proposals/curation-log.md`, mark the batch
   `curated: true`, and run `.venv/bin/scsi kb heuristics validate` until it reports 0 errors.
   If you can only write to a staging directory (scheduled runs), stop after step 3: the scheduler
   applies and validates the batch.
5. Reply with one line per uid: sharpen <variant> / new <name> / skip <reason>.
