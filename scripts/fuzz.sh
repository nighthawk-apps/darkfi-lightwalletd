#!/usr/bin/env bash
# Build and run the fuzz targets in fuzz/ with libFuzzer.
#   scripts/fuzz.sh                 list targets
#   scripts/fuzz.sh <target> [secs] run one target (default 300 s)
#   scripts/fuzz.sh all [secs]      run every target
# FUZZ_JOBS=<n>        run up to n targets at the same time (default 1).
# FUZZ_MAX_LEN=<bytes> overrides the input cap (default 8192).
# Works on stable Rust: the coverage flags do not need nightly.
set -euo pipefail
cd "$(dirname "$0")/../fuzz"
TARGET_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
export RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares --cfg fuzzing"
mapfile -t TARGETS < <(sed -n 's/^name = "\(.*\)"/\1/p' Cargo.toml | tail -n +2)
if [ $# -eq 0 ]; then
  printf '%s\n' "${TARGETS[@]}"
  exit 0
fi
SECS="${2:-300}"
if [ "$1" != all ]; then
  if [[ " ${TARGETS[*]} " != *" $1 "* ]]; then
    echo "fuzz.sh: unknown target '$1'" >&2
    exit 2
  fi
  TARGETS=("$1")
fi

run_target() {
  local t=$1
  mkdir -p "corpus/$t" "artifacts/$t"
  "target/$TARGET_TRIPLE/release/$t" "corpus/$t" "seeds/$t" \
    -artifact_prefix="artifacts/$t/" -max_total_time="$SECS" \
    -max_len="${FUZZ_MAX_LEN:-8192}" -print_final_stats=1 2>&1 | sed "s/^/$t: /"
}

cargo build --locked --release --bins --target "$TARGET_TRIPLE"
failed=0
running=0
for t in "${TARGETS[@]}"; do
  if [ "$running" -ge "${FUZZ_JOBS:-1}" ]; then
    wait -n || failed=1
    running=$((running - 1))
  fi
  run_target "$t" &
  running=$((running + 1))
done
while [ "$running" -gt 0 ]; do
  wait -n || failed=1
  running=$((running - 1))
done
exit "$failed"
