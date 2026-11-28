#!/usr/bin/env bash
# Scheduled knowledge refresh (launchd every 2 days, see scripts/install-kb-schedule.sh):
#   1. sync every source (new DeFiHackLabs incidents, firm reports) and queue undistilled exploits
#   2. a headless Claude run distils the queue into a proposal batch (scsi-distill skill), written to a
#      staging folder in SCSI_HOME (headless runs cannot write inside this repo's path)
#   3. apply + validate the batch here; commit and push only knowledge/heuristics, only when it validates
# New-variant candidates are left in proposals/pending.yaml for an in-session curation.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOME_DIR="${SCSI_HOME:-$HOME/.scsi}"
STAGING="$HOME_DIR/kb-staging"
LOG="$HOME_DIR/kb-cycle.log"
CLAUDE="${CLAUDE_BIN:-$(command -v claude || echo "$HOME/.local/bin/claude")}"
MAX_PER_RUN="${KB_MAX_PER_RUN:-15}"
mkdir -p "$STAGING"
exec >>"$LOG" 2>&1
cd "$ROOT" || exit 1
echo "=== $(date '+%Y-%m-%d %H:%M:%S') kb cycle"

notify() { osascript -e "display notification \"$1\" with title \"Onchain Guard AI knowledge\"" >/dev/null 2>&1 || true; }

# API keys (Etherscan for the BSC radar, GitHub token for sync) live outside the repo, as start.sh loads them.
[ -f "$HOME_DIR/secrets.env" ] && { set -a; . "$HOME_DIR/secrets.env"; set +a; }
.venv/bin/scsi kb refresh || { notify "Knowledge refresh failed: see $LOG"; exit 1; }
.venv/bin/scsi discover --refresh --scan 300 --top 5 || echo "discover refresh failed (non-fatal)"
.venv/bin/scsi leads --radar 40000 --classify 300 --top 5 || echo "BSC radar failed (non-fatal)"

queued=$(.venv/bin/python -c "import json; print(len(json.load(open('knowledge/heuristics/proposals/queue.json'))['exploits']))")
echo "queued exploits: $queued"
if [ "$queued" -eq 0 ]; then
  notify "Knowledge synced; no new exploits to distil."
  exit 0
fi

last=$(ls knowledge/heuristics/proposals/exploits-*.yaml | sed -E 's/.*exploits-([0-9]+)\.yaml/\1/' | sort -n | tail -1)
batch=$(printf "%02d" $((10#$last + 1)))
staged="$STAGING/exploits-$batch.yaml"
rm -f "$staged"

prompt="/scsi-distill
Scheduled run. Distil at most $MAX_PER_RUN queued exploits (newest first) into batch $batch.
Write the batch ONLY to $staged (you cannot write inside the repository); stop after step 3 of the skill."
"$CLAUDE" -p "$prompt" --permission-mode acceptEdits --add-dir "$STAGING" \
  --allowedTools Read Write Glob Grep "Bash(.venv/bin/scsi:*)" "Bash(python3 -c:*)" "Bash(cat:*)" \
                 "Bash(head:*)" "Bash(grep:*)" "Bash(ls:*)" \
  --output-format text | tail -40

if [ ! -s "$staged" ]; then
  notify "Knowledge synced; distillation of $queued exploits did not produce a batch (usage limit?)."
  exit 1
fi
if [ -n "$(git status --porcelain -- knowledge/heuristics ':!knowledge/heuristics/proposals/queue.json' ':!knowledge/heuristics/proposals/pending.yaml')" ]; then
  notify "Batch $batch staged in $STAGING but not applied: the cards have uncommitted edits."
  exit 0
fi
cp "$staged" "knowledge/heuristics/proposals/exploits-$batch.yaml"
.venv/bin/scsi kb heuristics apply-proposals "exploits-$batch.yaml"
if ! .venv/bin/scsi kb heuristics validate | tee /dev/stderr | grep -q " FAIL "; then
  branch=$(git rev-parse --abbrev-ref HEAD)
  if [ -z "$(git diff --cached --name-only)" ] && [ "$branch" = "knowledge-bank-v2" ]; then
    git add knowledge/heuristics
    git commit -q -m "Knowledge refresh: exploit batch $batch ($queued queued)

Distilled by the scheduled kb cycle (scripts/kb-cycle.sh); new-variant candidates await curation in
knowledge/heuristics/proposals/pending.yaml." && git branch -f main knowledge-bank-v2 \
      && git push -q origin main knowledge-bank-v2
    notify "Batch $batch applied ($queued exploits) and pushed."
  else
    notify "Batch $batch applied; not committed (branch $branch or staged changes present)."
  fi
else
  git checkout -- knowledge/heuristics   # safe: the cards were clean before this batch was applied
  rm -f "knowledge/heuristics/proposals/exploits-$batch.yaml"
  notify "Batch $batch failed validation and was reverted: see $LOG"
  exit 1
fi
