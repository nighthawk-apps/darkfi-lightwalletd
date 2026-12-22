#!/usr/bin/env bash
# Pull darkfi-lightwalletd main, release-build, install launchd on Mac Studio.
# From Void/Linux:  ./scripts/pull-build-deploy-studio-lwd.sh --remote
# On the Studio:    ./scripts/pull-build-deploy-studio-lwd.sh
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: pull-build-deploy-studio-lwd.sh [--remote] [-h|--help]

  --remote   SSH to STUDIO_SSH_TARGET and run pull + build + deploy there

STUDIO_REPO_DIR is the checkout on the Studio (default: ~/GitHub/darkfi-lightwalletd there).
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

STUDIO_SSH_TARGET="${STUDIO_SSH_TARGET:-mac-studio}"
LWD_PUBLIC_HOST="${LWD_PUBLIC_HOST:-testnet.lightwalletd.com}"
LWD_PORT="${LWD_PORT:-9067}"

# Runs on the Studio, so it must not depend on anything else in this script.
studio_deploy() {
  local repo_dir="${STUDIO_REPO_DIR:-$HOME/GitHub/darkfi-lightwalletd}"
  if [[ "$(uname -s)" != Darwin ]]; then
    echo "studio_deploy must run on macOS (use --remote from Linux)" >&2
    exit 1
  fi
  cd "$repo_dir"
  git fetch origin
  git pull --ff-only origin main
  echo "HEAD: $(git rev-parse --short HEAD) $(git log -1 --oneline)"
  RUSTUP_TOOLCHAIN=stable cargo build --release --locked --features unifomr
  STUDIO_REPO_DIR="$repo_dir" LWD_PUBLIC_HOST="$LWD_PUBLIC_HOST" LWD_PORT="$LWD_PORT" \
    ./scripts/deploy-studio-lwd.sh
  "$HOME/bin/darkfi-lightwalletd" --version
  launchctl list 2>/dev/null | grep -E 'org.darkfi.lightwalletd|com.cloudflare.lightwalletd|com.caddy.lightwalletd' || true
}

if [[ "$REMOTE" == 1 ]]; then
  # The Studio's home folder differs from ours: send a checkout path only if one was given.
  REMOTE_ENV=$(printf 'LWD_PUBLIC_HOST=%q LWD_PORT=%q' "$LWD_PUBLIC_HOST" "$LWD_PORT")
  if [[ -n "${STUDIO_REPO_DIR:-}" ]]; then
    REMOTE_ENV+=$(printf ' STUDIO_REPO_DIR=%q' "$STUDIO_REPO_DIR")
  fi
  { echo 'set -euo pipefail'; declare -f studio_deploy; echo studio_deploy; } |
    ssh -o BatchMode=yes "$STUDIO_SSH_TARGET" "env $REMOTE_ENV bash -s --"
else
  studio_deploy
fi

# Smoke test from the machine that invoked --remote (e.g. Void), when grpcurl + proto exist.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROTO_DIR="${LWD_PROTO_DIR:-$REPO_ROOT/proto}"
if command -v grpcurl >/dev/null 2>&1 && [[ -f "$PROTO_DIR/lightwallet.proto" ]]; then
  echo "Smoke: GetLightInfo https://${LWD_PUBLIC_HOST}:443"
  grpcurl -import-path "$PROTO_DIR" -proto lightwallet.proto \
    "${LWD_PUBLIC_HOST}:443" darkfi.lightwallet.DarkFiLightWallet/GetLightInfo
fi
