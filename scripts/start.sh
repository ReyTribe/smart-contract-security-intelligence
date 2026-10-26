#!/usr/bin/env bash
# Start the API (:8000) and the web UI (:3000) from anywhere; Ctrl-C stops both.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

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
