#!/usr/bin/env bash
# Restore the Foundry libraries for tests/fixtures/initialization at the revisions pinned in foundry.lock.
#   scripts/setup_fixtures.sh --check   compare installed versions with foundry.lock (no network, no changes)
#   scripts/setup_fixtures.sh           clone any missing library at its pinned tag and verify the commit
# forge install is deliberately not used: it would add submodules to the enclosing project repository.
set -euo pipefail
FIX="$(cd "$(dirname "$0")/.." && pwd)/tests/fixtures/initialization"
MODE="${1:-install}"

pinned() { python3 -c 'import json,sys; t=json.load(open(sys.argv[1]))[sys.argv[2]]["tag"]; print(t["name"], t["rev"])' "$FIX/foundry.lock" "$1"; }
version() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$FIX/$1/package.json"; }

status=0
for spec in "lib/forge-std https://github.com/foundry-rs/forge-std" \
            "lib/openzeppelin-contracts https://github.com/OpenZeppelin/openzeppelin-contracts"; do
  set -- $spec; path=$1; url=$2
  read -r tag rev < <(pinned "$path")
  if [ -f "$FIX/$path/package.json" ]; then
    have="v$(version "$path")"
    if [ "$have" = "$tag" ]; then echo "ok        $path $tag"; else echo "MISMATCH  $path: installed $have, pinned $tag"; status=1; fi
  elif [ "$MODE" = "--check" ]; then
    echo "MISSING   $path (pinned $tag)"; status=1
  else
    git clone --quiet --depth 1 --branch "$tag" "$url" "$FIX/$path"
    actual="$(git -C "$FIX/$path" rev-parse HEAD)"
    [ "$actual" = "$rev" ] || { echo "REV MISMATCH $path: got $actual, pinned $rev"; exit 1; }
    echo "installed $path $tag ($rev)"
  fi
done
exit $status
