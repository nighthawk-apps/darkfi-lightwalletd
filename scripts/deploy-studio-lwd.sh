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
EXPLICIT_REPO_DIR="${STUDIO_REPO_DIR:-${REPO:-}}"
LWD_PUBLIC_HOST="${LWD_PUBLIC_HOST:-testnet.lightwalletd.com}"
LWD_PORT="${LWD_PORT:-9067}"
LISTEN_WAIT_S="${LISTEN_WAIT_S:-60}"

if [[ "$REMOTE" == 1 ]]; then
  [[ -n "$STUDIO_SSH_TARGET" ]] || { echo "set STUDIO_SSH_TARGET" >&2; exit 1; }
  REMOTE_ENV=$(printf 'LWD_PUBLIC_HOST=%q LWD_PORT=%q LISTEN_WAIT_S=%q' \
    "$LWD_PUBLIC_HOST" "$LWD_PORT" "$LISTEN_WAIT_S")
  # Do not expand the caller's $HOME into the remote STUDIO_REPO_DIR.
  if [[ -n "$EXPLICIT_REPO_DIR" ]]; then
    REMOTE_ENV+=" $(printf 'STUDIO_REPO_DIR=%q' "$EXPLICIT_REPO_DIR")"
  fi
  exec ssh "$STUDIO_SSH_TARGET" "env $REMOTE_ENV bash -s" < "${BASH_SOURCE[0]}"
fi

if [[ -n "$EXPLICIT_REPO_DIR" ]]; then
  REPO="$EXPLICIT_REPO_DIR"
elif [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
else
  REPO="$HOME/GitHub/darkfi-lightwalletd"
fi
INSTALL_BIN="${INSTALL_BIN:-$HOME/bin/darkfi-lightwalletd}"
PLIST_ID="${PLIST_ID:-org.darkfi.lightwalletd}"
PLIST="$HOME/Library/LaunchAgents/${PLIST_ID}.plist"
CONFIG="${CONFIG:-$HOME/.config/darkfi/lightwalletd.toml}"
LOG_DIR="${LOG_DIR:-$HOME/Library/Logs/darkfi}"
LWD_BIN_SRC="${LWD_BIN_SRC:-}"

# `--remote` runs in a non-interactive shell, which does not have Homebrew on PATH.
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
command -v grpcurl >/dev/null 2>&1 || {
  echo "grpcurl is needed to check the new service (brew install grpcurl)" >&2
  exit 1
}
[[ -f "$REPO/proto/lightwallet.proto" ]] || { echo "missing $REPO/proto/lightwallet.proto" >&2; exit 1; }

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
new_version=$("$tmp_bin" --version) || { echo "new binary failed to run" >&2; exit 1; }
echo "$new_version"
# Strict UnifOMR wallets cannot sync from a build without the feature. Refuse
# it here, while the running service is untouched.
if [[ "$new_version" != *" +unifomr" ]]; then
  echo "new binary was built without --features unifomr; not deploying it" >&2
  exit 1
fi
prev_bin="${INSTALL_BIN}.prev"
prev_plist="${PLIST}.prev"
rm -f "$prev_bin" "$prev_plist"
had_prev_bin=0
had_prev_plist=0
if [[ -f "$INSTALL_BIN" ]]; then
  cp -p "$INSTALL_BIN" "$prev_bin"
  had_prev_bin=1
fi
if [[ -f "$PLIST" ]]; then
  cp -p "$PLIST" "$prev_plist"
  had_prev_plist=1
fi
service="gui/$(id -u)/${PLIST_ID}"

# Stops the service and waits until it is unloaded: `launchctl bootstrap` fails with an
# I/O error while the old one is still going away.
stop_service() {
  launchctl bootout "$service" 2>/dev/null || true
  for _ in $(seq 1 60); do
    launchctl print "$service" >/dev/null 2>&1 || return 0
    sleep 0.5
  done
  return 1
}

rollback() {
  local reason="$1"
  echo "deploy failed (${reason}); rolling back" >&2
  if [[ "$had_prev_bin" == 1 && -f "$prev_bin" ]]; then
    mv -f "$prev_bin" "$INSTALL_BIN"
    if [[ "$had_prev_plist" == 1 && -f "$prev_plist" ]]; then
      mv -f "$prev_plist" "$PLIST"
    fi
    if ! stop_service; then
      echo "rollback failed: ${PLIST_ID} did not unload within 30s; run manually: launchctl bootout ${service} && launchctl bootstrap gui/$(id -u) ${PLIST} && launchctl kickstart -k ${service}" >&2
      return 1
    fi
    if ! launchctl bootstrap "gui/$(id -u)" "$PLIST"; then
      echo "rollback warning: launchctl bootstrap failed for ${PLIST_ID}" >&2
    fi
    if launchctl kickstart -k "$service"; then
      echo "restored the previous binary" >&2
    else
      echo "restored the previous binary, but ${PLIST_ID} is NOT running: start it by hand" >&2
      return 1
    fi
  else
    launchctl bootout "$service" 2>/dev/null || true
    rm -f "$PLIST" "$INSTALL_BIN" "$prev_bin" "$prev_plist"
    echo "stopped service and removed new install (no previous binary to restore)" >&2
  fi
}

mv -f "$tmp_bin" "$INSTALL_BIN"
tmp_bin=""

tmp_plist="$(mktemp "${PLIST}.tmp.XXXXXX")"
if ! (
  umask 077
  cat >"$tmp_plist" <<EOF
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
) || ! mv -f "$tmp_plist" "$PLIST"; then
  rm -f "$tmp_plist"
  rollback "failed to write ${PLIST}"
  exit 1
fi

if ! stop_service; then
  rollback "old ${PLIST_ID} did not unload within 30s"
  exit 1
fi
if ! launchctl bootstrap "gui/$(id -u)" "$PLIST"; then
  rollback "launchctl bootstrap failed"
  exit 1
fi
if ! launchctl kickstart -k "$service"; then
  rollback "launchctl kickstart failed"
  exit 1
fi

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
  tail -50 "$LOG_DIR/lightwalletd.err.log" 2>/dev/null || true
  rollback "${PLIST_ID} is not listening on 127.0.0.1:${LWD_PORT} after ${LISTEN_WAIT_S}s"
  exit 1
fi

echo "lightwalletd (pid ${listening_pid}) listening on 127.0.0.1:$LWD_PORT"

# A binary built without `--features unifomr` starts and listens, but no strict
# UnifOMR wallet can sync from it. Put the previous binary back then, or stop the
# service on a first install.
omr_ok=1
omr=$(grpcurl -plaintext -max-time 20 -import-path "$REPO/proto" -proto lightwallet.proto -d '{}' \
  "127.0.0.1:${LWD_PORT}" darkfi.lightwallet.DarkFiLightWallet/GetOmrCapabilities 2>&1) || omr_ok=0
if [[ "$omr_ok" != 1 ]] ||
  ! grep -Eq '"enabled"[[:space:]]*:[[:space:]]*true' <<<"$omr" ||
  ! grep -Eq '"scheme"[[:space:]]*:[[:space:]]*"unifomr-v2"' <<<"$omr"; then
  echo "GetOmrCapabilities answered:" >&2
  echo "$omr" >&2
  rollback "${PLIST_ID} failed UnifOMR capability check"
  exit 1
fi
rm -f "$prev_bin" "$prev_plist"
echo "public URL (via Cloudflare Tunnel): https://${LWD_PUBLIC_HOST}"
if ! grep -q com.cloudflare.lightwalletd <<<"$(launchctl list 2>/dev/null || true)"; then
  echo "hint: run ./scripts/setup-cloudflare-tunnel.sh if the tunnel is not installed" >&2
fi
echo "OK"