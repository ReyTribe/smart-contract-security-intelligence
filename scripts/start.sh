#!/usr/bin/env bash
# Start the API (:8000) and the web UI (:3000) from anywhere; Ctrl-C stops both.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Non-login shells (nohup, IDE tasks, launchd) often lack the user's tool dirs on PATH;
# audits need claude, forge and npm, so add the usual install locations.
for d in "$HOME/.local/bin" "$HOME/.foundry/bin" "$HOME/go/bin" "$HOME/.cargo/bin" /opt/homebrew/bin /usr/local/bin; do
  [ -d "$d" ] && case ":$PATH:" in *":$d:"*) ;; *) PATH="$PATH:$d" ;; esac
done
if ! command -v npm >/dev/null 2>&1; then
  for d in "$HOME"/.nvm/versions/node/*/bin; do
    [ -x "$d/npm" ] && { PATH="$d:$PATH"; break; }
  done
fi
export PATH
for t in npm claude forge; do
  command -v $t >/dev/null 2>&1 || { echo "$t not found on PATH: audits will fail" >&2; [ $t = npm ] && exit 1; }
done

# API keys (ETHERSCAN_API_KEY, SCSI_RPC_BSC, ...) live outside the repo in $SCSI_HOME/secrets.env,
# one KEY=value per line. Sandboxed builds cannot read that file, and their environment is scrubbed.
SECRETS="${SCSI_HOME:-$HOME/.scsi}/secrets.env"
if [ -f "$SECRETS" ]; then
  set -a; . "$SECRETS"; set +a
  echo "Loaded keys from $SECRETS"
fi

for port in 8000 3000; do
  pids=$(lsof -tiTCP:$port -sTCP:LISTEN 2>/dev/null || true)
  [ -n "$pids" ] && { echo "Stopping old server on :$port"; kill $pids 2>/dev/null || true; }
done

.venv/bin/uvicorn scsi.web.api:app --port 8000 &
API=$!
trap 'kill $API 2>/dev/null' EXIT

cd frontend
[ -d node_modules ] || npm install
echo "Onchain Guard AI: http://localhost:3000 (first page load takes a few seconds)"
npm run dev
