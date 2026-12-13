#!/usr/bin/env bash
# Install latest darkfi-lightwalletd on a macOS host and (re)start launchd.
# Run on the Studio, or remotely with --remote (requires STUDIO_SSH_TARGET).
#
# Public exposure is Cloudflare Tunnel (see setup-cloudflare-tunnel.sh), not ngrok.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: deploy-studio-lwd.sh [--remote] [-h|--help]

Install darkfi-lightwalletd, write the launchd plist, restart org.darkfi.lightwalletd,
and verify loopback listen on LWD_PORT.

Environment:
  STUDIO_SSH_TARGET  SSH destination for --remote
  STUDIO_REPO_DIR    darkfi-lightwalletd checkout on target
  LWD_PUBLIC_HOST    Optional: testnet.lightwalletd.com (printed reminder)
  LWD_PORT           Loopback gRPC port (default: 9067)
  LISTEN_WAIT_S      Seconds to wait for the new process to listen (default: 60)
EOF
}

REMOTE=0
for arg in "$@"; do
  case "$arg" in
    -h|--help) usage; exit 0 ;;
    --remote) REMOTE=1 ;;
    *) echo "Unknown argument: $arg" >&2; usage >&2; exit 1 ;;
  esac
done

STUDIO_SSH_TARGET="${STUDIO_SSH_TARGET:-}"
STUDIO_REPO_DIR="${STUDIO_REPO_DIR:-${REPO:-$HOME/darkfi-lightwalletd}}"
LWD_PUBLIC_HOST="${LWD_PUBLIC_HOST:-testnet.lightwalletd.com}"
LWD_PORT="${LWD_PORT:-9067}"
LISTEN_WAIT_S="${LISTEN_WAIT_S:-60}"

if [[ "$REMOTE" == 1 ]]; then
  [[ -n "$STUDIO_SSH_TARGET" ]] || { echo "set STUDIO_SSH_TARGET" >&2; exit 1; }
  REMOTE_ENV=$(printf 'STUDIO_REPO_DIR=%q LWD_PUBLIC_HOST=%q LWD_PORT=%q LISTEN_WAIT_S=%q' \
    "$STUDIO_REPO_DIR" "$LWD_PUBLIC_HOST" "$LWD_PORT" "$LISTEN_WAIT_S")
  exec ssh "$STUDIO_SSH_TARGET" "env $REMOTE_ENV bash -s" < "${BASH_SOURCE[0]}"
fi

REPO="$STUDIO_REPO_DIR"
INSTALL_BIN="${INSTALL_BIN:-$HOME/bin/darkfi-lightwalletd}"
PLIST_ID="${PLIST_ID:-org.darkfi.lightwalletd}"
PLIST="$HOME/Library/LaunchAgents/${PLIST_ID}.plist"
CONFIG="${CONFIG:-$HOME/.config/darkfi/lightwalletd.toml}"
LOG_DIR="${LOG_DIR:-$HOME/Library/Logs/darkfi}"
LWD_BIN_SRC="${LWD_BIN_SRC:-}"

mkdir -p "$(dirname "$INSTALL_BIN")" "$LOG_DIR" "$(dirname "$CONFIG")"

# Check the config before anything is replaced or stopped: a bad config would
# otherwise take the running service down with nothing listening after it.
[[ -f "$CONFIG" ]] || { echo "missing $CONFIG" >&2; exit 1; }
listen_line=$(grep -E '^[[:space:]]*grpc_listen[[:space:]]*=' "$CONFIG" | tail -n 1 || true)
[[ -n "$listen_line" ]] || { echo "config $CONFIG is missing grpc_listen" >&2; exit 1; }
listen_addr=$(printf '%s\n' "$listen_line" | sed -E 's/^[^=]*=[[:space:]]*"?([^"#[:space:]]*)"?.*/\1/')
if [[ "$listen_addr" != "127.0.0.1:${LWD_PORT}" ]]; then
  echo "config grpc_listen is '${listen_addr}'; this deploy expects 127.0.0.1:${LWD_PORT}" >&2
  exit 1
fi

if [[ -z "$LWD_BIN_SRC" ]]; then
  if [[ -x "$REPO/target/release/darkfi-lightwalletd" ]]; then
    LWD_BIN_SRC="$REPO/target/release/darkfi-lightwalletd"
  else
    echo "missing binary in $REPO/target/release" >&2
    exit 1
  fi
fi

# Install through a new file. Overwriting a signed Mach-O in place leaves the
# kernel's cached signature stale, and macOS kills the binary when it starts.
tmp_bin=""
trap 'rm -f "${tmp_bin:-}"' EXIT
tmp_bin="$(mktemp "${INSTALL_BIN}.XXXXXX")"
cp "$LWD_BIN_SRC" "$tmp_bin"
chmod 755 "$tmp_bin"
if [[ "$(uname -s)" == Darwin ]]; then
  # The linker's ad-hoc signature usually survives the copy, so a failed
  # re-sign is not fatal; the --version run below catches a binary macOS
  # refuses to start.
  if ! codesign_out=$(codesign --force --sign - "$tmp_bin" 2>&1); then
    echo "warning: ad-hoc codesign of $tmp_bin failed: $codesign_out" >&2
  fi
fi
# Keep the running service if the new binary cannot start.
"$tmp_bin" --version || { echo "new binary failed to run" >&2; exit 1; }
mv -f "$tmp_bin" "$INSTALL_BIN"
tmp_bin=""

cat >"$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${PLIST_ID}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${INSTALL_BIN}</string>
    <string>--config</string>
    <string>${CONFIG}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${LOG_DIR}/lightwalletd.out.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR}/lightwalletd.err.log</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>RUST_LOG</key>
    <string>info</string>
  </dict>
</dict>
</plist>
EOF

service="gui/$(id -u)/${PLIST_ID}"
launchctl bootout "$service" 2>/dev/null || true
# bootstrap fails with an I/O error while the old service is still unloading.
unloaded=0
for _ in $(seq 1 60); do
  if ! launchctl print "$service" >/dev/null 2>&1; then
    unloaded=1
    break
  fi
  sleep 0.5
done
if [[ "$unloaded" != 1 ]]; then
  echo "old ${PLIST_ID} did not unload within 30s; not starting the new one" >&2
  exit 1
fi
launchctl bootstrap "gui/$(id -u)" "$PLIST"
launchctl kickstart -k "$service"

# The new process, not a leftover one, must own the loopback listener.
listening_pid=""
for _ in $(seq 1 "$LISTEN_WAIT_S"); do
  pid=$(launchctl print "$service" 2>/dev/null | awk '$1 == "pid" && $2 == "=" { print $3; exit }' || true)
  if [[ -n "$pid" ]] &&
    lsof -nP -a -p "$pid" -iTCP@127.0.0.1:"$LWD_PORT" -sTCP:LISTEN >/dev/null 2>&1; then
    listening_pid="$pid"
    break
  fi
  sleep 1
done
if [[ -z "$listening_pid" ]]; then
  echo "${PLIST_ID} is not listening on 127.0.0.1:${LWD_PORT} after ${LISTEN_WAIT_S}s" >&2
  tail -50 "$LOG_DIR/lightwalletd.err.log" 2>/dev/null || true
  exit 1
fi

echo "lightwalletd (pid ${listening_pid}) listening on 127.0.0.1:$LWD_PORT"
echo "public URL (via Cloudflare Tunnel): https://${LWD_PUBLIC_HOST}"
if ! grep -q com.cloudflare.lightwalletd <<<"$(launchctl list 2>/dev/null || true)"; then
  echo "hint: run ./scripts/setup-cloudflare-tunnel.sh if the tunnel is not installed" >&2
fi
echo "OK"