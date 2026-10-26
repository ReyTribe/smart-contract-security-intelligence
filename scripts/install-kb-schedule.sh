#!/usr/bin/env bash
# Install (or with --remove, uninstall) a launchd job that runs scripts/kb-cycle.sh every 2 days.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LABEL="com.onchainguard.kb-cycle"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
if [ "${1:-}" = "--remove" ]; then
  rm -f "$PLIST"
  echo "removed $LABEL"
  exit 0
fi

mkdir -p "$HOME/Library/LaunchAgents" "${SCSI_HOME:-$HOME/.scsi}"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>/bin/bash</string><string>$ROOT/scripts/kb-cycle.sh</string></array>
  <key>StartInterval</key><integer>172800</integer>
  <key>EnvironmentVariables</key>
  <dict><key>PATH</key><string>$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string></dict>
  <key>StandardOutPath</key><string>${SCSI_HOME:-$HOME/.scsi}/kb-cycle.launchd.log</string>
  <key>StandardErrorPath</key><string>${SCSI_HOME:-$HOME/.scsi}/kb-cycle.launchd.log</string>
</dict>
</plist>
EOF
launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "installed $LABEL: runs scripts/kb-cycle.sh every 2 days; log in ${SCSI_HOME:-$HOME/.scsi}/kb-cycle.log"
echo "run now: launchctl kickstart gui/$(id -u)/$LABEL    remove: $0 --remove"
