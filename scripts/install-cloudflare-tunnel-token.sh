#!/usr/bin/env bash
# Run on Mac Studio when the tunnel was created in the Cloudflare dashboard
# (Zero Trust / Networks / Tunnels → Configure → Docker/Linux → copy token).
#
# Dashboard public hostname (before running this):
#   testnet.lightwalletd.com → HTTP → http://127.0.0.1:9067
#   Enable "HTTP/2 origin" if the toggle exists.
#
# Usage (read silently so the token is not recorded in shell history):
#   read -rs CLOUDFLARE_TUNNEL_TOKEN
#   CLOUDFLARE_TUNNEL_TOKEN="$CLOUDFLARE_TUNNEL_TOKEN" ./scripts/install-cloudflare-tunnel-token.sh
#   unset CLOUDFLARE_TUNNEL_TOKEN
#
# Security note: if this tunnel was previously installed with an older script
# that passed `--token` on the CLI / plist, rotate the tunnel connector token
# in the Cloudflare dashboard before re-running this script.
set -euo pipefail

TOKEN="${CLOUDFLARE_TUNNEL_TOKEN:-}"
if [[ -z "$TOKEN" ]]; then
  echo "Set CLOUDFLARE_TUNNEL_TOKEN to the connector token from the dashboard." >&2
  exit 1
fi

LOG_DIR="${LOG_DIR:-$HOME/Library/Logs/darkfi}"
CF_DIR="${CLOUDFLARED_DIR:-$HOME/.cloudflared}"
TOKEN_FILE="${TOKEN_FILE:-$CF_DIR/tunnel.token}"
PLIST_ID="${PLIST_ID:-com.cloudflare.lightwalletd}"
if ! CF_BIN="$(command -v cloudflared 2>/dev/null)"; then
  echo "install cloudflared first: brew install cloudflared" >&2
  exit 1
fi
PLIST="$HOME/Library/LaunchAgents/${PLIST_ID}.plist"

mkdir -p "$LOG_DIR" "$(dirname "$PLIST")"
(
  umask 077
  mkdir -p "$CF_DIR" "$(dirname "$TOKEN_FILE")"
  chmod 700 "$CF_DIR"
  tmp_token="${TOKEN_FILE}.tmp.$$"
  printf '%s' "$TOKEN" >"$tmp_token"
  chmod 600 "$tmp_token"
  mv -f "$tmp_token" "$TOKEN_FILE"
)

(
  umask 077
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
    <string>--token-file</string>
    <string>${TOKEN_FILE}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${LOG_DIR}/cloudflared.out.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR}/cloudflared.err.log</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>TUNNEL_TRANSPORT_PROTOCOL</key>
    <string>http2</string>
  </dict>
</dict>
</plist>
EOF
)
chmod 600 "$PLIST"

launchctl bootout "gui/$(id -u)/${PLIST_ID}" 2>/dev/null || true
unloaded=0
for _ in $(seq 1 60); do
  if ! launchctl print "gui/$(id -u)/${PLIST_ID}" >/dev/null 2>&1; then
    unloaded=1
    break
  fi
  sleep 0.5
done
if [[ "$unloaded" != 1 ]]; then
  echo "ERROR: ${PLIST_ID} did not unload within 30s; aborting before bootstrap" >&2
  exit 1
fi
launchctl bootstrap "gui/$(id -u)" "$PLIST"
launchctl kickstart -k "gui/$(id -u)/${PLIST_ID}"

sleep 2
pgrep -x cloudflared || true
echo "OK: cloudflared LaunchAgent ${PLIST_ID} started"
echo "Logs: ${LOG_DIR}/cloudflared.err.log"
