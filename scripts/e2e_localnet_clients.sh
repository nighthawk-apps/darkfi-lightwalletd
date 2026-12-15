#!/usr/bin/env bash
# Localnet end-to-end: one darkfid, xmrig, UnifOMR lightwalletd, then
# 100 wallet transfers between each Nighthawk client send path.
#
# Clients:
#   moonshine          — Moonshine CLI
#   android-desktop    — Android FFI (desktop and both Android trees use this send path)
#   ios                — iOS FFI
#
# Usage:
#   COUNT=100 ./scripts/e2e_localnet_clients.sh
set -euo pipefail

# Wallet SQLCipher passphrase. The binary no longer writes a .pass file.
export MOONSHINE_WALLET_PASS="${MOONSHINE_WALLET_PASS:-e2e-localnet}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GH="$(cd "$ROOT/.." && pwd)"
PIN="$GH/darkfi-nighthawk-testnet"
LWD_DIR="$ROOT"
MOON_DIR="$GH/moonshine"
AND_FFI="$GH/blackhawk/crates/blackhawk"
IOS_DIR="$GH/nighthawk-ios-wallet"
IOS_FFI="$IOS_DIR/rust/darkfi-mobile-ffi"
IOS_BUILD_SCRIPT="$IOS_DIR/scripts/build-darkfi-mobile-ffi-ios.sh"
WORK="${WORK:-$HOME/.local/nighthawk-e2e/localnet}"
COUNT="${COUNT:-100}"
# Moonshine caches "clue key registered" per server URL in the wallet DB, and
# lightwalletd keeps its clue directory in $WORK/lwd/cache. Name the wallet
# after $WORK so a new work directory (empty directory) gets a new wallet
# instead of trusting a stale mark. Override with MOON_WALLET.
MOON_WALLET="${MOON_WALLET:-e2e_moon_$(printf '%s' "$WORK" | cksum | cut -d' ' -f1)}"
AMOUNT="${AMOUNT:-0.01}"
FEE="${FEE:-1000000}"
LWD_URL="${LWD_URL:-http://127.0.0.1:9067}"
TARGET="$PIN/target"
if [[ -z "${TRIPLE:-}" ]]; then
  TRIPLE="$(rustc -vV 2>/dev/null | awk '/^host:/{print $2}')"
fi
if [[ -z "${TRIPLE:-}" ]]; then
  case "$(uname -s):$(uname -m)" in
    Darwin:arm64|Darwin:aarch64) TRIPLE="aarch64-apple-darwin" ;;
    Darwin:x86_64) TRIPLE="x86_64-apple-darwin" ;;
    Linux:aarch64|Linux:arm64) TRIPLE="aarch64-unknown-linux-gnu" ;;
    *) TRIPLE="x86_64-unknown-linux-gnu" ;;
  esac
fi
LOG="$WORK/matrix.log"

iso_now() {
  date -Is 2>/dev/null || date -u +"%Y-%m-%dT%H:%M:%SZ"
}

mkdir -p "$WORK"/{darkfid,drk,lwd,wallets}
exec > >(tee -a "$LOG") 2>&1

echo "=== localnet UnifOMR client matrix $(iso_now) count=$COUNT ==="

bin_of() {
  local base="$1" name="$2"
  if [[ -x "$base/$name" ]]; then
    echo "$base/$name"
  elif [[ -x "$base/target/release/$name" ]]; then
    echo "$base/target/release/$name"
  elif [[ -x "$base/target/$TRIPLE/release/$name" ]]; then
    echo "$base/target/$TRIPLE/release/$name"
  elif [[ -x "$TARGET/$TRIPLE/release/$name" ]]; then
    echo "$TARGET/$TRIPLE/release/$name"
  else
    echo ""
  fi
}

resolve_xmrig() {
  if [[ -n "${XMRIG:-}" && -x "$XMRIG" ]]; then
    echo "$XMRIG"
    return 0
  fi
  local arch
  arch="$(uname -m)"
  local -a candidates=(
    "$GH/nighthawk-desktop/src-tauri/target/release/xmrig"
    "$GH/nighthawk-desktop/src-tauri/binaries/xmrig-${TRIPLE}"
    "$GH/nighthawk-desktop/src-tauri/binaries/xmrig-${arch}-apple-darwin"
    "/tmp/xmrig/build/xmrig"
  )
  local c
  for c in "${candidates[@]}"; do
    if [[ -x "$c" ]]; then
      echo "$c"
      return 0
    fi
  done
  command -v xmrig 2>/dev/null || true
}

DARKFID="$(bin_of "$PIN" darkfid)"
DRK="$(bin_of "$PIN" drk)"
LWD="$(bin_of "$LWD_DIR" darkfi-lightwalletd)"
MOON="$(bin_of "$MOON_DIR" moonshine)"
XMRIG="$(resolve_xmrig)"

if [[ -z "$DARKFID" || -z "$DRK" || -z "$LWD" || -z "$MOON" || ! -x "$XMRIG" ]]; then
  echo "missing binaries:"
  echo "  darkfid=$DARKFID"
  echo "  drk=$DRK"
  echo "  lightwalletd=$LWD"
  echo "  moonshine=$MOON"
  echo "  xmrig=$XMRIG"
  exit 1
fi

export CARGO_TARGET_DIR="$TARGET"
build_client() {
  local dir="$1"
  if [[ ! -x "$TARGET/$TRIPLE/release/localnet_tx" ]]; then
    :
  fi
  (cd "$dir" && cargo build --release --target "$TRIPLE" --bin localnet_tx)
}

# Build localnet_tx from the Blackhawk workspace.
build_named() {
  local dir="$1" out="$2"
  shift 2
  (cd "$dir" && cargo build --release --bin localnet_tx "$@")
  local built=""
  local -a search_paths=(
    "${CARGO_TARGET_DIR:-}/release/localnet_tx"
    "$dir/target/release/localnet_tx"
    "$dir/../target/release/localnet_tx"
    "$dir/../../target/release/localnet_tx"
  )
  local p
  for p in "${search_paths[@]}"; do
    if [[ -x "$p" ]]; then
      built="$p"
      break
    fi
  done
  if [[ -z "$built" ]]; then
    built="$(find "$dir" "$dir/../.." -maxdepth 4 -path '*/release/localnet_tx' -type f 2>/dev/null | head -n 1)"
  fi
  if [[ -z "$built" || ! -x "$built" ]]; then
    echo "localnet_tx binary was not produced under $dir" >&2
    exit 1
  fi
  cp -f "$built" "$out"
}

if [[ ! -x "$WORK/android-desktop-tx" ]]; then
  echo "building android/desktop localnet_tx"
  build_named "$AND_FFI" "$WORK/android-desktop-tx" --features localnet
fi
if [[ "${SKIP_IOS:-0}" != 1 && ! -x "$WORK/ios-tx" ]]; then
  if [[ -f "$IOS_FFI/Cargo.toml" ]]; then
    echo "building ios localnet_tx"
    build_named "$IOS_FFI" "$WORK/ios-tx" --features localnet
  elif [[ -f "$IOS_BUILD_SCRIPT" ]] && grep -qE "build-ios\.sh|blackhawk/crates/blackhawk" "$IOS_BUILD_SCRIPT"; then
    echo "ios uses unified blackhawk ($AND_FFI); reusing android-desktop-tx for ios-tx"
    cp -f "$WORK/android-desktop-tx" "$WORK/ios-tx"
  else
    echo "ios blackhawk build script missing; set SKIP_IOS=1 or restore FFI crate" >&2
    exit 1
  fi
fi

# lightwalletd rate-limits bursts. Retry a command while it reports that.
retry_rate_limited() {
  local out attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if out="$("$@" 2>&1)"; then
      printf '%s\n' "$out"
      return 0
    fi
    grep -qi 'rate limit' <<<"$out" || { printf '%s\n' "$out"; return 1; }
    echo "rate limited (attempt $attempt), retrying" >&2
    sleep 6
  done
  printf '%s\n' "$out"
  return 1
}

listening() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -lnt | awk -v p=":$port" '$4 ~ p"$" { found=1 } END { exit found ? 0 : 1 }'
  elif command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
  else
    echo "need ss or lsof to see whether port $port is listening" >&2
    return 1
  fi
}

cleanup() {
  local pidfile
  for pidfile in "$WORK/xmrig.pid" "$WORK/lwd.pid" "$WORK/darkfid.pid"; do
    if [[ -f "$pidfile" ]]; then
      kill "$(cat "$pidfile")" 2>/dev/null || true
      rm -f "$pidfile"
    fi
  done
}
trap cleanup EXIT

if ! listening 48345; then
  echo "starting darkfid"
  cp "$PIN/contrib/localnet/darkfid-single-node/darkfid.toml" "$WORK/darkfid.toml"
  # database path in the toml is relative to the process cwd
  cd "$WORK"
  "$DARKFID" -vv --config "$WORK/darkfid.toml" >"$WORK/darkfid.log" 2>&1 &
  echo $! >"$WORK/darkfid.pid"
  for _ in $(seq 1 60); do
    listening 48345 && break
    sleep 1
  done
  listening 48345 || { echo "darkfid failed"; tail -40 "$WORK/darkfid.log"; exit 1; }
fi

DRK_CFG="$WORK/drk.toml"
cat >"$DRK_CFG" <<EOF
network = "localnet"
[network_config."localnet"]
cache_path = "$WORK/drk/cache"
wallet_path = "$WORK/drk/wallet.db"
wallet_pass = "testing"
endpoint = "tcp://127.0.0.1:48345"
history_path = "$WORK/drk/history.txt"
EOF

if [[ ! -f "$WORK/drk/wallet.db" ]]; then
  "$DRK" --config "$DRK_CFG" wallet initialize
  "$DRK" --config "$DRK_CFG" wallet keygen
  "$DRK" --config "$DRK_CFG" wallet default-address 1
fi
FAUCET="$("$DRK" --config "$DRK_CFG" wallet address | awk 'NF{print $NF; exit}')"
echo "faucet=$FAUCET"

# Block rewards are the only faucet income. The miner has to be running
# before the balance wait, then it is stopped once the faucet is funded.
echo "starting xmrig for faucet rewards"
"$XMRIG" -r 1000 -R 20 -o 127.0.0.1:48347 -t 1 -u "$FAUCET" >"$WORK/xmrig.log" 2>&1 &
echo $! >"$WORK/xmrig.pid"

echo "waiting for faucet rewards"
for _ in $(seq 1 180); do
  "$DRK" --config "$DRK_CFG" scan >"$WORK/drk-scan.log" 2>&1 || true
  bal="$("$DRK" --config "$DRK_CFG" wallet balance 2>/dev/null || true)"
  echo "$bal" | tee "$WORK/faucet-balance.txt"
  # Epoch-1 reward is 20 DRK. Need >40 so a 40 DRK transfer still covers the fee.
  if echo "$bal" | awk 'NF && $NF+0 > 45 { found=1 } END { exit found ? 0 : 1 }'; then
    break
  fi
  sleep 5
done
if ! echo "$(cat "$WORK/faucet-balance.txt")" | awk 'NF && $NF+0 > 45 { found=1 } END { exit found ? 0 : 1 }'; then
  echo "faucet never received rewards"
  tail -30 "$WORK/xmrig.log" || true
  tail -30 "$WORK/darkfid.log" || true
  exit 1
fi

# Stop only the miner this script started. A broad pkill also stops the
# Studio testnet miner, which shares the xmrig binary.
if [[ -f "$WORK/xmrig.pid" ]]; then
  kill "$(cat "$WORK/xmrig.pid")" 2>/dev/null || true
  rm -f "$WORK/xmrig.pid"
fi

# 9067 on the Studio is the live testnet lightwalletd. Localnet clients must
# not sync that chain.
LWD_PORT="${LWD_PORT:-9067}"
if listening "$LWD_PORT"; then
  echo "port $LWD_PORT is already in use; localnet lightwalletd will use 19067"
  LWD_PORT=19067
fi
LWD_URL="http://127.0.0.1:${LWD_PORT}"
if ! listening "$LWD_PORT"; then
  echo "starting lightwalletd on $LWD_PORT"
  cat >"$WORK/lightwalletd.toml" <<EOF
darkfid_endpoint = "tcp://127.0.0.1:48345"
grpc_listen = "127.0.0.1:${LWD_PORT}"
cache_path = "$WORK/lwd/cache"
poll_interval = 2
chain_name = "darkfi-testnet"
network = "localnet"
# Every e2e client shares 127.0.0.1, so the per-IP defaults (120 RPC and
# 30 UnifOMR requests per minute) throttle the matrix. 0 disables them.
rpc_rate_limit_per_min = 0
omr_rate_limit_per_min = 0
EOF
  RUST_LOG=info "$LWD" --config "$WORK/lightwalletd.toml" >"$WORK/lightwalletd.log" 2>&1 &
  echo $! >"$WORK/lwd.pid"
  for _ in $(seq 1 30); do
    listening "$LWD_PORT" && break
    sleep 1
  done
  listening "$LWD_PORT" || { echo "lightwalletd failed"; tail -40 "$WORK/lightwalletd.log"; exit 1; }
fi

export E2E_LWD="$LWD_URL"
# Sender change notes are not in the recipient UnifOMR clue. The FFI
# runners trial-decrypt between sends when this is set.
export E2E_FORCE_TRIAL=1

init_ffi() {
  local name="$1" bin="$2"
  local dir="$WORK/wallets/$name"
  mkdir -p "$dir"
  E2E_WALLET_DIR="$dir" retry_rate_limited "$bin" init >"$dir/init.out"
  # E2E_FORCE_TRIAL skips UnifOMR, and only a strict sync registers the clue
  # key that UnifOMR senders look up. Register now, before any funds arrive.
  E2E_FORCE_TRIAL=0 E2E_STRICT=1 E2E_WALLET_DIR="$dir" retry_rate_limited "$bin" sync >"$dir/register.out" 2>&1 \
    || { echo "$name clue key registration failed" >&2; tail -5 "$dir/register.out" >&2; exit 1; }
  awk -F= '/^ADDRESS=/{print $2}' "$dir/init.out"
}

echo "init moonshine"
# wallet create prints the seed and refuses a non-TTY stderr. Without
# --birthday it would ask the configured (live) server for its tip, and a
# localnet chain never reaches that height.
if ! "$MOON" -w "$MOON_WALLET" address default >/dev/null 2>&1; then
  # script copies the typescript, including the seed, to stdout. The log
  # redirect at the top of this file would otherwise archive it.
  if [[ "$(uname -s)" == "Darwin" ]]; then
    script -q "$WORK/moon-create.log" "$MOON" wallet create "$MOON_WALLET" --birthday 0 >/dev/null 2>&1 || create_status=$?
  else
    script -qefc "$MOON wallet create $MOON_WALLET --birthday 0" "$WORK/moon-create.log" >/dev/null 2>&1 || create_status=$?
  fi
  # wallet create prints the seed into this typescript. Drop it even when create fails.
  rm -f "$WORK/moon-create.log"
  if [[ "${create_status:-0}" -ne 0 ]]; then
    echo "moonshine wallet create failed"
    exit "$create_status"
  fi
fi
MOON_ADDR="$("$MOON" -w "$MOON_WALLET" address default | awk '/Default address:/ {print $NF; exit} /^f/{print; exit}')"
echo "moonshine=$MOON_ADDR"
AND_ADDR="$(init_ffi android "$WORK/android-desktop-tx")"
DESK_ADDR="$(init_ffi desktop "$WORK/android-desktop-tx")"
echo "android=$AND_ADDR"
echo "desktop=$DESK_ADDR"
if [[ "${SKIP_IOS:-0}" != 1 ]]; then
  IOS_ADDR="$(init_ffi ios "$WORK/ios-tx")"
  echo "ios=$IOS_ADDR"
fi

# darkfid/drk encode localnet addresses with the mainnet prefix. Moonshine
# and the mobile wallets use the testnet prefix. The payment is to the public
# key, so rewrite only the prefix the faucet wallet will accept.
echo "fund moonshine from faucet"
if [[ ! -x "$WORK/reprefix" ]]; then
  echo "missing $WORK/reprefix (mainnet address prefix helper)"
  exit 1
fi
MOON_FOR_DRK="$("$WORK/reprefix" "$MOON_ADDR")"
echo "moonshine mainnet-prefix=$MOON_FOR_DRK"
tx="$("$DRK" --config "$DRK_CFG" transfer 40 DRK "$MOON_FOR_DRK")"
printf '%s\n' "$tx" | "$DRK" --config "$DRK_CFG" broadcast | tee "$WORK/fund-moon.log"
"$DRK" --config "$DRK_CFG" scan >"$WORK/drk-scan.log" 2>&1 || true

if [[ ! -f "$WORK/xmrig.pid" ]] || ! kill -0 "$(cat "$WORK/xmrig.pid")" 2>/dev/null; then
  echo "starting xmrig for confirmations"
  "$XMRIG" -r 1000 -R 20 -o 127.0.0.1:48347 -t 1 -u "$FAUCET" >"$WORK/xmrig.log" 2>&1 &
  echo $! >"$WORK/xmrig.pid"
fi

echo "moonshine trial-decrypt faucet funds and register UnifOMR"
for _ in $(seq 1 40); do
  "$MOON" -w "$MOON_WALLET" -s "$LWD_URL" sync --force-trial | tee "$WORK/moon-sync.log" | tail -5
  if "$MOON" -w "$MOON_WALLET" balance | awk '/Raw:/{ if ($2+0 > 1000000000) ok=1 } END { exit ok ? 0 : 1 }'; then
    break
  fi
  sleep 5
done
"$MOON" -w "$MOON_WALLET" balance | tee "$WORK/moon-balance.txt"
# --force-trial syncs never register. One strict sync publishes the clue key
# that UnifOMR senders (Android, desktop, iOS with E2E_UNIFOMR=1) look up.
"$MOON" -w "$MOON_WALLET" config --experimental-unifomr true >/dev/null
retry_rate_limited "$MOON" -w "$MOON_WALLET" -s "$LWD_URL" sync >"$WORK/moon-register.log" 2>&1 \
  || { echo "moonshine clue key registration failed"; tail -5 "$WORK/moon-register.log"; exit 1; }

echo "sync android and desktop wallets (clue keys were registered in init_ffi)"
E2E_WALLET_DIR="$WORK/wallets/android" "$WORK/android-desktop-tx" sync | tee "$WORK/wallets/android/sync.out"
E2E_WALLET_DIR="$WORK/wallets/desktop" "$WORK/android-desktop-tx" sync | tee "$WORK/wallets/desktop/sync.out"
if [[ "${SKIP_IOS:-0}" != 1 ]]; then
  E2E_WALLET_DIR="$WORK/wallets/ios" "$WORK/ios-tx" sync | tee "$WORK/wallets/ios/sync.out"
fi

fund_light() {
  local name="$1" addr="$2"
  echo "moonshine -> $name stake"
  local i
  for i in $(seq 1 20); do
    "$MOON" -w "$MOON_WALLET" config --experimental-unifomr true >/dev/null
    "$MOON" -w "$MOON_WALLET" -s "$LWD_URL" sync --force-trial >/dev/null 2>&1 || true
    "$MOON" -w "$MOON_WALLET" -s "$LWD_URL" tx send --to "$addr" --amount 8 --fee "$FEE" --memo "stake-$name" \
      >"$WORK/stake-$name.log" 2>&1 || true
    cat "$WORK/stake-$name.log"
    if grep -q "TX hash:" "$WORK/stake-$name.log"; then
      return 0
    fi
    echo "stake $name waiting for a confirmed input ($i)"
    sleep 5
  done
  echo "stake $name failed"
  return 1
}

fund_light android "$AND_ADDR"
fund_light desktop "$DESK_ADDR"
if [[ "${SKIP_IOS:-0}" != 1 ]]; then
  fund_light ios "$IOS_ADDR"
fi

echo "wait for stake confirms"
sleep 20
E2E_WALLET_DIR="$WORK/wallets/android" "$WORK/android-desktop-tx" sync | tee -a "$WORK/wallets/android/sync.out"
E2E_WALLET_DIR="$WORK/wallets/desktop" "$WORK/android-desktop-tx" sync | tee -a "$WORK/wallets/desktop/sync.out"
if [[ "${SKIP_IOS:-0}" != 1 ]]; then
  E2E_WALLET_DIR="$WORK/wallets/ios" "$WORK/ios-tx" sync | tee -a "$WORK/wallets/ios/sync.out"
fi
"$MOON" -w "$MOON_WALLET" -s "$LWD_URL" sync --force-trial | tee -a "$WORK/moon-sync.log" | tail -8

# One Moonshine send. The previous send's change stays unspendable until it
# is mined, so keep syncing for up to 90 s, like the FFI senders do.
# Prints the send output; returns non-zero if it never went through.
moon_send() {
  local out="" start=$SECONDS
  "$MOON" -w "$MOON_WALLET" config --experimental-unifomr true >/dev/null
  while (( SECONDS - start < 90 )); do
    "$MOON" -w "$MOON_WALLET" -s "$LWD_URL" sync --force-trial >/dev/null 2>&1 || true
    if out="$("$MOON" -w "$MOON_WALLET" -s "$LWD_URL" tx send "$@" 2>&1)"; then
      printf '%s\n' "$out"
      return 0
    fi
    if grep -qi 'rate limit\|ResourceExhausted' <<<"$out"; then
      sleep 6
      continue
    fi
    grep -q 'Insufficient funds' <<<"$out" || break
    sleep 3
  done
  printf '%s\n' "$out"
  return 1
}

send_pair() {
  local src="$1" dst="$2" dst_addr="$3"
  echo "=== $src -> $dst x$COUNT ==="
  case "$src" in
    moonshine)
      local ok=0 fail=0
      for ((i=0; i<COUNT; i++)); do
        # Own change notes are not addressed by the recipient clue, so strict
        # UnifOMR sync never credits them. Trial-decrypt keeps the next input.
        local sent=0 out=""
        if out="$(moon_send --to "$dst_addr" --amount "$AMOUNT" --fee "$FEE" --memo "e2e-$src-$dst-$i")"; then
          sent=1
        fi
        if (( sent )); then
          echo "$out" | awk '/TX hash:/{print}'
          ok=$((ok+1))
        else
          echo "$out" | tail -5
          fail=$((fail+1))
          if (( fail >= 5 )); then
            break
          fi
        fi
      done
      echo "PAIR $src->$dst ok=$ok fail=$fail"
      ;;
    android|desktop)
      E2E_UNIFOMR=1 E2E_WALLET_DIR="$WORK/wallets/$src" "$WORK/android-desktop-tx" send --to "$dst_addr" --count "$COUNT" --amount "$AMOUNT"
      ;;
    ios)
      E2E_UNIFOMR=1 E2E_WALLET_DIR="$WORK/wallets/ios" "$WORK/ios-tx" send --to "$dst_addr" --count "$COUNT" --amount "$AMOUNT"
      ;;
  esac
}

send_pair moonshine android "$AND_ADDR" || echo "PAIR_FAIL moonshine->android"
send_pair moonshine desktop "$DESK_ADDR" || echo "PAIR_FAIL moonshine->desktop"
send_pair android moonshine "$MOON_ADDR" || echo "PAIR_FAIL android->moonshine"
send_pair android desktop "$DESK_ADDR" || echo "PAIR_FAIL android->desktop"
send_pair desktop moonshine "$MOON_ADDR" || echo "PAIR_FAIL desktop->moonshine"
send_pair desktop android "$AND_ADDR" || echo "PAIR_FAIL desktop->android"
if [[ "${SKIP_IOS:-0}" != 1 ]]; then
  send_pair moonshine ios "$IOS_ADDR" || echo "PAIR_FAIL moonshine->ios"
  send_pair android ios "$IOS_ADDR" || echo "PAIR_FAIL android->ios"
  send_pair ios moonshine "$MOON_ADDR" || echo "PAIR_FAIL ios->moonshine"
  send_pair ios android "$AND_ADDR" || echo "PAIR_FAIL ios->android"
fi

# Notes with no UnifOMR clue are invisible to strict OMR. Moonshine --no-omr
# sends them; Android and desktop sync with strict_omr_only false.
FALLBACK_COUNT="${FALLBACK_COUNT:-10}"
echo "=== trial fallback --no-omr moonshine -> android, desktop x$FALLBACK_COUNT ==="
no_omr_send() {
  local dst="$1" dst_addr="$2"
  local ok=0 fail=0 i out
  for ((i=0; i<FALLBACK_COUNT; i++)); do
    if out="$(moon_send --no-omr --to "$dst_addr" --amount "$AMOUNT" --fee "$FEE" --memo "nomr-$dst-$i")"; then
      echo "$out" | awk '/TX hash:/{print}'
      ok=$((ok+1))
    else
      echo "$out" | tail -5
      fail=$((fail+1))
      if (( fail >= 5 )); then
        break
      fi
    fi
  done
  echo "NOOMR moonshine->$dst ok=$ok fail=$fail"
}
no_omr_send android "$AND_ADDR" || echo "NOOMR_FAIL android"
no_omr_send desktop "$DESK_ADDR" || echo "NOOMR_FAIL desktop"

echo "=== final sync and history $(iso_now) ==="
E2E_WALLET_DIR="$WORK/wallets/android" retry_rate_limited "$WORK/android-desktop-tx" sync | tee "$WORK/wallets/android/final-sync.out"
E2E_WALLET_DIR="$WORK/wallets/desktop" retry_rate_limited "$WORK/android-desktop-tx" sync | tee "$WORK/wallets/desktop/final-sync.out"
retry_rate_limited "$MOON" -w "$MOON_WALLET" -s "$LWD_URL" sync --force-trial | tee "$WORK/moon-final-sync.log" | tail -8
"$MOON" -w "$MOON_WALLET" balance | tee "$WORK/moon-final-balance.txt"
"$MOON" -w "$MOON_WALLET" tx list | tee "$WORK/moon-tx-list.txt" | tail -20

echo "=== done $(iso_now) log=$LOG ==="
