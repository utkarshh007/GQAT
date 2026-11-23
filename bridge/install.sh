#!/bin/sh
# Installs the SpiderNetra Bridge for Firefox on macOS and Linux, for the current user.
#   Run:        sh install.sh
#   Uninstall:  sh install.sh --uninstall
set -e
NAME=spidernetra_bridge
EXT_ID=spidernetra@netras.io
HERE=$(cd "$(dirname "$0")" && pwd)
TARGET="$HOME/.spidernetra/bridge"
if [ "$(uname)" = "Darwin" ]; then HOSTS="$HOME/Library/Application Support/Mozilla/NativeMessagingHosts"; else HOSTS="$HOME/.mozilla/native-messaging-hosts"; fi

if [ "$1" = "--uninstall" ]; then
  rm -f "$HOSTS/$NAME.json"; rm -rf "$TARGET"; echo "SpiderNetra Bridge removed."; exit 0
fi

NODE=$(command -v node || true)
[ -n "$NODE" ] || { echo "Node.js 24 or newer is required: https://nodejs.org" >&2; exit 1; }
MAJOR=$("$NODE" --version | sed 's/^v//; s/\..*//')
[ "$MAJOR" -ge 24 ] || { echo "Node.js 24 or newer is required (found $("$NODE" --version))." >&2; exit 1; }

mkdir -p "$TARGET/src" "$HOSTS"
cp "$HERE"/src/*.ts "$TARGET/src/"
cp "$HERE/package.json" "$TARGET/"
cat > "$TARGET/spidernetra-bridge" <<EOF
#!/bin/sh
exec "$NODE" --no-warnings "$TARGET/src/main.ts" "\$@"
EOF
chmod +x "$TARGET/spidernetra-bridge"
cat > "$HOSTS/$NAME.json" <<EOF
{ "name": "$NAME", "description": "SpiderNetra Bridge: runs SpiderNetra scans in Firefox", "path": "$TARGET/spidernetra-bridge", "type": "stdio", "allowed_extensions": ["$EXT_ID"] }
EOF
echo "SpiderNetra Bridge installed in $TARGET (registered for $EXT_ID). Restart Firefox if it is open."
