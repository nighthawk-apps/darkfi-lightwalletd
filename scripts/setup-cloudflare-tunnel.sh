#!/usr/bin/env bash
# Create / refresh a Cloudflare Tunnel for public testnet lightwalletd (Mac Studio).
# Run ON the Mac Studio as the user that runs org.darkfi.lightwalletd (usually hawk).
#
# Prerequisites:
#   1. lightwalletd listening on 127.0.0.1:9067 (launchd org.darkfi.lightwalletd)
#   2. cloudflared installed (brew install cloudflared)
#   3. cloudflared login: cloudflared tunnel login  (writes ~/.cloudflared/cert.pem)
#   4. Cloudflare dashboard: lightwalletd.com → Network → gRPC → On
#
# Usage:
#   LWD_PUBLIC_HOST=testnet.lightwalletd.com TUNNEL_NAME=nighthawk-lwd-testnet \
#     ./scripts/setup-cloudflare-tunnel.sh
#
# Optional origin TLS hop (required if plain http://9067 fails for gRPC):
#   LWD_ORIGIN_TLS_PORT=8443 ./scripts/setup-cloudflare-tunnel.sh --with-caddy
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LWD_PORT="${LWD_PORT:-9067}"
LWD_PUBLIC_HOST="${LWD_PUBLIC_HOST:-testnet.lightwalletd.com}"
TUNNEL_NAME="${TUNNEL_NAME:-nighthawk-lwd-testnet}"
CF_DIR="${CLOUDFLARED_DIR:-$HOME/.cloudflared}"
LOG_DIR="${LOG_DIR:-$HOME/Library/Logs/darkfi}"
PLIST_ID="${PLIST_ID:-com.cloudflare.lightwalletd}"
WITH_CADDY=0

usage() {
  sed -n '2,20p' "$0" | sed 's/^# \?//'
}

setup_caddy_origin() {
  local port="$1"
  if ! command -v caddy >/dev/null 2>&1; then
    echo "caddy not found; brew install caddy or omit --with-caddy" >&2
    exit 1
  fi
  local cert="${CF_DIR}/origin.pem"
  local key="${CF_DIR}/origin-key.pem"
  local ca_pool="${CF_ORIGIN_CA_POOL:-$CF_DIR/origin_ca_rsa_root.pem}"
  if [[ ! -f "$cert" || ! -f "$key" ]]; then
    cat >&2 <<'ORIGIN'
Missing Cloudflare Origin Certificate on the Studio.
Dashboard: SSL/TLS → Origin Server → Create Certificate (RSA, hostnames:
  testnet.lightwalletd.com, *.lightwalletd.com)
Save as:
  ~/.cloudflared/origin.pem
  ~/.cloudflared/origin-key.pem
ORIGIN
    exit 1
  fi
  if [[ ! -f "$ca_pool" ]]; then
    echo "Missing Cloudflare Origin CA root at $ca_pool (set CF_ORIGIN_CA_POOL to override)" >&2
    exit 1
  fi
  local caddyfile="$CF_DIR/Caddyfile-lwd"
  (
    umask 077
    cat >"$caddyfile" <<CADDY
{
  auto_https off
  admin off
  servers {
    # cloudflared connects from loopback. Without this Caddy drops its X-Forwarded-For,
    # and lightwalletd counts every wallet as one client.
    trusted_proxies static 127.0.0.1/32 ::1/128
    trusted_proxies_strict
  }
  # Caddy writes the address of every visitor whose stream breaks off. Keep no log at all.
  log {
    output discard
  }
}
https://127.0.0.1:${port}, https://${LWD_PUBLIC_HOST}:${port} {
  bind 127.0.0.1
  tls ${cert} ${key}
  reverse_proxy h2c://127.0.0.1:${LWD_PORT} {
    flush_interval -1
    transport http {
      versions h2c 2
    }
  }
}
CADDY
  )
  chmod 600 "$caddyfile"
  caddy validate --config "$caddyfile"
  echo "Caddy origin config: $caddyfile (start with: caddy run --config $caddyfile)"
  echo "Add a launchd agent for caddy if not already running."
}

for arg in "$@"; do
  case "$arg" in
    -h|--help) usage; exit 0 ;;
    --with-caddy) WITH_CADDY=1 ;;
    *) echo "unknown: $arg" >&2; usage >&2; exit 1 ;;
  esac
done

if ! command -v cloudflared >/dev/null 2>&1; then
  echo "install cloudflared first: brew install cloudflared" >&2
  exit 1
fi

if [[ ! -f "$CF_DIR/cert.pem" ]]; then
  echo "missing $CF_DIR/cert.pem — run: cloudflared tunnel login" >&2
  exit 1
fi

if ! lsof -nP -iTCP:"$LWD_PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "nothing listening on :$LWD_PORT — start org.darkfi.lightwalletd first" >&2
  exit 1
fi

mkdir -p "$CF_DIR" "$LOG_DIR" "$HOME/Library/LaunchAgents"

TUNNEL_LIST="$(cloudflared tunnel list 2>/dev/null || true)"
if ! awk -v n="$TUNNEL_NAME" 'NR>1 && $2 == n { found = 1; exit } END { exit !found }' <<<"$TUNNEL_LIST"; then
  echo "creating tunnel $TUNNEL_NAME"
  cloudflared tunnel create "$TUNNEL_NAME"
  TUNNEL_LIST="$(cloudflared tunnel list 2>/dev/null || true)"
else
  echo "tunnel $TUNNEL_NAME already exists"
fi

TUNNEL_ID="$(awk -v n="$TUNNEL_NAME" 'NR>1 && $2 == n { print $1; exit }' <<<"$TUNNEL_LIST")"
if [[ -z "$TUNNEL_ID" ]]; then
  echo "failed to resolve tunnel id for $TUNNEL_NAME" >&2
  exit 1
fi
CREDS="$CF_DIR/${TUNNEL_ID}.json"
if [[ ! -f "$CREDS" ]]; then
  echo "missing credentials $CREDS" >&2
  exit 1
fi

ORIGIN_URL="http://127.0.0.1:${LWD_PORT}"
ORIGIN_CA_POOL_LINE=""
if [[ "$WITH_CADDY" == 1 ]]; then
  ORIGIN_TLS_PORT="${LWD_ORIGIN_TLS_PORT:-8443}"
  ORIGIN_URL="https://127.0.0.1:${ORIGIN_TLS_PORT}"
  ORIGIN_CA_POOL_LINE="      caPool: ${CF_ORIGIN_CA_POOL:-$CF_DIR/origin_ca_rsa_root.pem}"
  setup_caddy_origin "$ORIGIN_TLS_PORT"
fi

cloudflared tunnel route dns --overwrite-dns "$TUNNEL_NAME" "$LWD_PUBLIC_HOST" 2>/dev/null \
  || cloudflared tunnel route dns "$TUNNEL_NAME" "$LWD_PUBLIC_HOST"

CONFIG="$CF_DIR/${TUNNEL_NAME}.yml"
# QUIC drops gRPC trailers on the edge↔connector hop; force HTTP/2 (cloudflared #491).
(
  umask 077
  cat >"$CONFIG" <<EOF
# Managed by darkfi-lightwalletd/scripts/setup-cloudflare-tunnel.sh
protocol: http2
tunnel: ${TUNNEL_ID}
credentials-file: ${CREDS}

ingress:
  - hostname: ${LWD_PUBLIC_HOST}
    service: ${ORIGIN_URL}
    originRequest:
      http2Origin: true
      originServerName: ${LWD_PUBLIC_HOST}
      httpHostHeader: ${LWD_PUBLIC_HOST}
      connectTimeout: 30s
      keepAliveTimeout: 90s
      keepAliveConnections: 100
EOF
  if [[ -n "$ORIGIN_CA_POOL_LINE" ]]; then
    printf '%s\n' "$ORIGIN_CA_POOL_LINE" >>"$CONFIG"
  fi
  printf '  - service: http_status:404\n' >>"$CONFIG"
)
chmod 600 "$CONFIG"

PLIST="$HOME/Library/LaunchAgents/${PLIST_ID}.plist"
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
    <string>$(command -v cloudflared)</string>
    <string>tunnel</string>
    <string>--config</string>
    <string>${CONFIG}</string>
    <string>run</string>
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
# As in deploy-studio-lwd.sh: bootstrap fails while the old agent is still going away,
# and the tunnel would then stay down.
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

echo ""
echo "Tunnel config: $CONFIG"
echo "Public hostname: https://${LWD_PUBLIC_HOST}"
echo "Origin: $ORIGIN_URL → lightwalletd :${LWD_PORT}"
echo ""
echo "Ensure lightwalletd.toml has:"
echo '  grpc_listen = "127.0.0.1:9067"'
echo '  trusted_proxies = ["127.0.0.1", "::1"]'
echo ""
echo "Pin the PUBLIC edge cert (what clients see):"
echo "  ${ROOT}/scripts/print_tls_pin.sh --host ${LWD_PUBLIC_HOST}:443"
echo ""
echo "Dashboard (required once per zone): Network → gRPC → On for lightwalletd.com"
echo ""
echo "Smoke test (after DNS propagates):"
echo "  grpcurl -import-path ${ROOT}/proto -proto lightwallet.proto \\"
echo "    ${LWD_PUBLIC_HOST}:443 darkfi.lightwallet.DarkFiLightWallet/GetLightInfo"
