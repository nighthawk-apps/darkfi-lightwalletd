#!/usr/bin/env bash
# UnifOMR registration matrix e2e against a live lightwalletd.
#
# Cases:
#   registered: the directory snapshot holds the receiver's signed clue key,
#     which builds a clue
#   unregistered: absent from the snapshot, so the sender sends without a clue
#   session upload, published range counts and their windows
#   last window: digest and Round 2, with and without a match. A quiet chain
#     has no window. The server must then refuse a digest, and the rounds are
#     reported as skipped
#
# Also runs the release tests of the shared blackhawk-unifomr crate.
#
# Usage:
#   ./scripts/e2e_unifomr_matrix.sh
#   LWD_URL=http://127.0.0.1:9067 ./scripts/e2e_unifomr_matrix.sh
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LWD_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BLACKHAWK_DIR="$(cd "$LWD_DIR/../blackhawk" && pwd)"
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

echo -e "\n${CYAN}Shared crate tests (blackhawk-unifomr)${NC}"
if (cd "$BLACKHAWK_DIR" && cargo test --locked --release -p blackhawk-unifomr) >"$WORK/blackhawk_unifomr.log" 2>&1; then
  report PASS "blackhawk-unifomr release tests"
else
  report FAIL "blackhawk-unifomr release tests"
  tail -20 "$WORK/blackhawk_unifomr.log"
fi

echo ""
echo "Matrix summary: $PASS passed, $FAIL failed"
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
