#!/bin/bash
# Runs the chat server on this Mac from the checkout; started by launchd
# (ai.tknet.itango-chat.plist, installed by install-mac.sh).
#
# The database is the development one: the Docker container `itango-pg`
# (PostgreSQL on localhost:55432, restart policy unless-stopped), so Docker
# Desktop has to be running. Until it is, the server exits and launchd starts
# it again.
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$REPO/server/tinode"
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"

# The binary is built from the current checkout (master); rebuild it when it is older than the sources.
if [ ! -x "$BIN" ] || [ -n "$(find "$REPO/server" "$REPO/go.mod" -newer "$BIN" \( -name '*.go' -o -name 'go.mod' -o -name '*.sql' \) -print -quit 2>/dev/null)" ]; then
  echo "$(date '+%Y/%m/%d %H:%M:%S') building the server from $REPO"
  (cd "$REPO" && go build -tags postgres -o "$BIN" ./server) || {
    echo "$(date '+%Y/%m/%d %H:%M:%S') build failed"; exit 1; }
fi

cd "$REPO/server"
exec "$BIN" -config=../itango/tinode.dev.conf -static_data=../itango/static \
  -listen=127.0.0.1:6060 -grpc_listen=127.0.0.1:16060
