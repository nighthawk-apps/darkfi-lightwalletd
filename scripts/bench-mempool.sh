#!/usr/bin/env bash
# Hyperfine performance regression gate for darkfi-lightwalletd mempool lookup.
# Baseline: 409 ms (G-005 post-fix mempool lookup); fails if mean exceeds 2x (818 ms).
set -euo pipefail

BASELINE_MS="${PERF_BASELINE_MS:-409}"
MAX_MS="${PERF_MAX_MS:-818}"
RUNS="${PERF_RUNS:-5}"
WARMUP="${PERF_WARMUP:-2}"
TEST_NAME="${PERF_TEST_NAME:-server::tests::get_transaction_pending_hits_reuse_one_mempool_snapshot}"

if ! command -v hyperfine >/dev/null 2>&1; then
  echo "ERROR: hyperfine is not installed" >&2
  exit 1
fi

echo "[perf-gate] Building release test binary..."
TEST_BIN="$(cargo test --locked --release --no-run --message-format=json | python3 -c '
import json, sys
bins = []
for line in sys.stdin:
    try:
        msg = json.loads(line)
    except Exception:
        continue
    if msg.get("reason") == "compiler-artifact" and msg.get("profile", {}).get("test") and msg.get("executable"):
        if msg.get("target", {}).get("name") == "darkfi_lightwalletd":
            bins.append(msg["executable"])
print(bins[-1] if bins else "")
')"

if [ -z "$TEST_BIN" ] || [ ! -x "$TEST_BIN" ]; then
  echo "ERROR: could not locate release test binary for darkfi_lightwalletd" >&2
  exit 1
fi


PRE_OUT="$("$TEST_BIN" "$TEST_NAME" --exact 2>&1)"
echo "$PRE_OUT" | grep -q "1 passed" || {
  echo "ERROR: expected exactly 1 test to run for $TEST_NAME; output:" >&2
  echo "$PRE_OUT" >&2
  exit 1
}

OUT_JSON="$(mktemp -t lwd-hyperfine-XXXXXX.json)"
trap 'rm -f "$OUT_JSON"' EXIT

echo "[perf-gate] Benchmarking $TEST_NAME with hyperfine (baseline=${BASELINE_MS}ms, ceiling=${MAX_MS}ms)..."
hyperfine --warmup "$WARMUP" --runs "$RUNS" --export-json "$OUT_JSON" \
  "$TEST_BIN $TEST_NAME --exact --quiet"

python3 - "$OUT_JSON" "$BASELINE_MS" "$MAX_MS" <<'PYEOF'
import json, sys
path, base_ms, max_ms = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
data = json.loads(open(path, encoding="utf-8").read())
res = data["results"][0]
if "mean" in res:
    mean_ms = res["mean"] * 1000.0
    median_ms = res.get("median", res["mean"]) * 1000.0
elif "summary" in res and isinstance(res["summary"], dict):
    s = res["summary"]
    wt = s.get("time_wall_clock") or s.get("wall_time") or s
    mean_ms = wt["mean"] * 1000.0
    median_ms = wt.get("median", wt["mean"]) * 1000.0
else:
    raise AssertionError(f"unexpected hyperfine JSON keys: {list(res.keys())}")
ratio = mean_ms / base_ms if base_ms > 0 else 0.0
print(f"[perf-gate] mean={mean_ms:.2f}ms median={median_ms:.2f}ms baseline={base_ms:.0f}ms ceiling={max_ms:.0f}ms ({ratio:.2f}x baseline)")
if mean_ms > max_ms:
    print(f"ERROR: performance regression detected ({mean_ms:.2f}ms > {max_ms:.0f}ms ceiling)", file=sys.stderr)
    sys.exit(1)
print("[perf-gate] PASS")
PYEOF
