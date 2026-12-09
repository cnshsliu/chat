#!/bin/bash
# Installs, updates or removes the chat server as a login service on this Mac.
#
#   itango/local/install-mac.sh            install or update: build, (re)start
#   itango/local/install-mac.sh status     is it running, on which port
#   itango/local/install-mac.sh stop       stop it; starts again at next login
#   itango/local/install-mac.sh uninstall  stop it and remove the service
#
# The service runs itango/local/run-chat.sh from this checkout with the
# development database (Docker container `itango-pg`) and the development
# configuration (itango/tinode.dev.conf): development keys, encryption on with
# the public development key. Client endpoint ws://localhost:6060.
set -eu
LABEL="ai.tknet.itango-chat"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG="$HOME/Library/Logs/itango-chat.log"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
RUN="$REPO/itango/local/run-chat.sh"
DOMAIN="gui/$(id -u)"

case "${1:-install}" in
  status)
    if launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; then
      echo "$LABEL: loaded"
      launchctl list | grep "$LABEL" || true
    else
      echo "$LABEL: not installed"
    fi
    lsof -nP -iTCP:6060 -sTCP:LISTEN 2>/dev/null | tail -n +2 || true
    exit 0
    ;;
  stop)
    launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
    echo "stopped; it starts again at the next login (use uninstall to remove it)"
    exit 0
    ;;
  uninstall)
    launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
    rm -f "$PLIST"
    echo "removed $PLIST"
    exit 0
    ;;
esac

[ -x "$RUN" ] || chmod +x "$RUN"
mkdir -p "$(dirname "$PLIST")" "$(dirname "$LOG")"
cat > "$PLIST" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$RUN</string>
  </array>
  <key>WorkingDirectory</key><string>$REPO/server</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
</dict>
</plist>
PL

# Build first, so that a broken checkout does not replace a running service.
(cd "$REPO" && go build -tags postgres -o server/tinode ./server)
launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
launchctl bootstrap "$DOMAIN" "$PLIST"
for i in $(seq 1 30); do
  if lsof -nP -iTCP:6060 -sTCP:LISTEN >/dev/null 2>&1; then
    echo "$LABEL: running, log $LOG"
    lsof -nP -iTCP:6060 -sTCP:LISTEN | tail -n +2
    exit 0
  fi
  sleep 1
done
echo "not listening on 6060 after 30 s; see $LOG" >&2
tail -n 20 "$LOG" >&2 || true
exit 1
