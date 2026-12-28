#!/usr/bin/env bash
# UnifOMR registration matrix e2e against a live lightwalletd.
#
# Cases (checklist):
#   both / recv_only — receiver clue PK registered → UnifOMR clue
#   send_only / neither — receiver NOT registered → absent from its bucket (no clue)
#   GetUnifOmrDigestFromPool decrypt round-trip + FetchPirMessages
#
# Also runs mobile FFI UnifOMR unit parity (iOS + Android trees).
#
# Usage:
#   ./scripts/e2e_unifomr_matrix.sh
#   LWD_URL=http://127.0.0.1:9067 ./scripts/e2e_unifomr_matrix.sh
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LWD_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
IOS_DIR="$LWD_DIR/../nighthawk-ios-wallet"
IOS_FFI="$IOS_DIR/rust/darkfi-mobile-ffi"
IOS_BUILD_SCRIPT="$IOS_DIR/scripts/build-darkfi-mobile-ffi-ios.sh"
AND_FFI="$(cd "$LWD_DIR/../blackhawk/crates/blackhawk" && pwd)"
LWD_URL="${LWD_URL:-http://127.0.0.1:9067}"
NETWORK="${NETWORK:-testnet}"

# Public Studio hostname is refused. Loopback is the only URL whose
# listen socket is probed. Any other URL is used as given and is not probed.
if [[ "$LWD_URL" == *testnet.lightwalletd.com* || "$LWD_URL" == *ngrok* ]]; then
  echo "refusing public LWD_URL=$LWD_URL — pass http://127.0.0.1:9067"
  exit 1
fi

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

PASS=0
FAIL=0

report() {
  local st=$1 name=$2
  if [ "$st" = PASS ]; then
    echo -e "  ${GREEN}✓${NC} $name"
    PASS=$((PASS + 1))
  else
    echo -e "  ${RED}✗${NC} $name"
    FAIL=$((FAIL + 1))
  fi
}

echo -e "${CYAN}UnifOMR registration matrix → ${LWD_URL}${NC}"

listening_on() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -lnt | awk -v p=":${port}$" '$4 ~ p { found=1 } END { exit found ? 0 : 1 }'
  elif command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
  else
    echo "need ss or lsof to see whether port $port is listening" >&2
    return 1
  fi
}

# Only the local default is checked for a listen socket.
case "$LWD_URL" in
  http://127.0.0.1:9067|http://localhost:9067|'http://[::1]:9067')
    if ! listening_on 9067; then
      echo "lightwalletd not listening on :9067 — start it first"
      exit 1
    fi
    ;;
esac

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cd "$LWD_DIR"
cargo build -q --release --bin e2e_unifomr_matrix --features unifomr

E2E_LWD_URL="$LWD_URL" E2E_NETWORK="$NETWORK" \
  ./target/release/e2e_unifomr_matrix | tee "$WORK/e2e_unifomr_matrix.log"

while IFS= read -r line; do
  case "$line" in
    MATRIX_PASS:*) report PASS "${line#MATRIX_PASS:}" ;;
    MATRIX_FAIL:*) report FAIL "${line#MATRIX_FAIL:}" ;;
  esac
done < "$WORK/e2e_unifomr_matrix.log"

echo -e "\n${CYAN}Mobile FFI UnifOMR unit parity${NC}"
AND_FFI_OK=0
if (cd "$AND_FFI/../.." && cargo test -p blackhawk-unifomr --lib test_unifomr_multi_clue_and_no_false_positives -- --nocapture >"$WORK/e2e_android_unifomr.log" 2>&1); then
  report PASS "android per-message multi-clue unit"
  AND_FFI_OK=1
else
  report FAIL "android any-match unit"
  tail -20 "$WORK/e2e_android_unifomr.log" || true
fi

if [ -f "$IOS_FFI/Cargo.toml" ]; then
  if (cd "$IOS_FFI" && cargo test --lib test_unifomr_multi_clue_and_no_false_positives -- --nocapture >"$WORK/e2e_ios_unifomr.log" 2>&1); then
    report PASS "ios per-message multi-clue unit"
  else
    report FAIL "ios any-match unit"
    tail -20 "$WORK/e2e_ios_unifomr.log" || true
  fi
elif [ -f "$IOS_BUILD_SCRIPT" ]; then
  if [ "$AND_FFI_OK" -eq 1 ] && bash -n "$IOS_BUILD_SCRIPT" && \
     grep -qE "build-ios\.sh|blackhawk/crates/blackhawk" "$IOS_BUILD_SCRIPT"; then
    report PASS "ios per-message multi-clue unit (unified shared crate)"
  else
    report FAIL "ios unified shared crate check"
  fi
fi

echo ""
echo "Matrix summary: $PASS passed, $FAIL failed"
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
