#!/usr/bin/env bash
# Run on Mac Studio when the tunnel was created in the Cloudflare dashboard
# (Zero Trust / Networks / Tunnels → Configure → Docker/Linux → copy token).
#
# Dashboard public hostname (before running this):
#   testnet.lightwalletd.com → HTTP → http://127.0.0.1:9067
#   Enable "HTTP/2 origin" if the toggle exists.
#
# Usage:
#   CLOUDFLARE_TUNNEL_TOKEN='eyJ...' ./scripts/install-cloudflare-tunnel-token.sh
set -euo pipefail

TOKEN="${CLOUDFLARE_TUNNEL_TOKEN:-}"
if [[ -z "$TOKEN" ]]; then
  echo "Set CLOUDFLARE_TUNNEL_TOKEN to the connector token from the dashboard." >&2
  exit 1
fi

LOG_DIR="${LOG_DIR:-$HOME/Library/Logs/darkfi}"
PLIST_ID="${PLIST_ID:-com.cloudflare.lightwalletd}"
CF_BIN="$(command -v cloudflared)"
PLIST="$HOME/Library/LaunchAgents/${PLIST_ID}.plist"

mkdir -p "$LOG_DIR"
cat >"$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${PLIST_ID}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${CF_BIN}</string>
    <string>tunnel</string>
    <string>--no-autoupdate</string>
    <string>run</string>
    <string>--token</string>
    <string>${TOKEN}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${LOG_DIR}/cloudflared.out.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR}/cloudflared.err.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$(id -u)/${PLIST_ID}" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
launchctl kickstart -k "gui/$(id -u)/${PLIST_ID}"

sleep 2
pgrep -lf 'cloudflared tunnel' || true
echo "OK: cloudflared LaunchAgent ${PLIST_ID} started"
echo "Logs: ${LOG_DIR}/cloudflared.err.log"