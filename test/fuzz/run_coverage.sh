#!/usr/bin/env bash
# Build once with `make -C test/build fuzz`, then run this script.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD="$ROOT/test/fuzz/build"
RUNS="${1:-10000}"
[[ "$RUNS" =~ ^[0-9]+$ ]] && (( RUNS > 0 )) || { echo 'runs must be a positive integer' >&2; exit 2; }
for tool in llvm-profdata llvm-cov python3; do command -v "$tool" >/dev/null; done
[[ -x "$BUILD/ktag_fuzzer" ]] || { echo 'Run make -C test/build fuzz first' >&2; exit 2; }
SEEDS=$(find "$BUILD/assets/corpus" -maxdepth 1 -type f | wc -l)
(( RUNS >= SEEDS )) || { echo "runs must be >= $SEEDS to execute the entire seed corpus" >&2; exit 2; }
mkdir -p "$ROOT/test/fuzz/results"
RUN_DIR="$(mktemp -d "$ROOT/test/fuzz/results/public-api-${RUNS}-XXXXXX")"
mkdir -p "$RUN_DIR/profiles" "$RUN_DIR/corpus" "$RUN_DIR/artifacts"
cp "$BUILD/assets/corpus/"* "$RUN_DIR/corpus/"
printf '%s\n' "$RUN_DIR" > "$ROOT/test/fuzz/results/latest-public-api.txt"
echo "Results: $RUN_DIR"
export LD_LIBRARY_PATH="$ROOT/output:$ROOT/util/onnxruntime-linux-aarch64-1.22.0/lib:/usr/local/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
unset LLVM_PROFILE_FILE
set +e
(
    cd "$RUN_DIR/profiles" || exit 2
    exec "$BUILD/ktag_fuzzer" -runs="$RUNS" -max_total_time=0 -max_len=4096 \
        -print_final_stats=1 -artifact_prefix="$RUN_DIR/artifacts/" "$RUN_DIR/corpus"
) 2>&1 | tee "$RUN_DIR/fuzz.log"
STATUS=${PIPESTATUS[0]}
set -e
printf '%s\n' "$STATUS" > "$RUN_DIR/exit_code.txt"
if (( STATUS != 0 )); then
    echo "Fuzzer stopped early ($STATUS); inspect fuzz.log and artifacts. No passing report generated." >&2
    exit "$STATUS"
fi
llvm-profdata merge -sparse "$RUN_DIR"/profiles/*.profraw -o "$RUN_DIR/ktag.profdata"
OBJECTS=()
for name in capture feature inference appidlib; do OBJECTS+=(-object "$ROOT/output/libktag_${name}.so"); done
for name in traffic proxy; do OBJECTS+=(-object "$ROOT/output/plugins/libktag_${name}_features.so"); done
OPTIONS=(-instr-profile="$RUN_DIR/ktag.profdata" -ignore-filename-regex='(/usr/|/util/|/test/)')
llvm-cov report "$BUILD/ktag_fuzzer" "${OBJECTS[@]}" "${OPTIONS[@]}" | tee "$RUN_DIR/coverage-summary.txt"
llvm-cov show "$BUILD/ktag_fuzzer" "${OBJECTS[@]}" "${OPTIONS[@]}" \
    -format=html -show-branches=count -output-dir="$RUN_DIR/ktag-html"
llvm-cov export "$BUILD/ktag_fuzzer" "${OBJECTS[@]}" "${OPTIONS[@]}" \
    -summary-only > "$RUN_DIR/coverage.json"
tar -czf "$RUN_DIR/ktag-coverage.tar.gz" -C "$RUN_DIR" ktag-html
echo "HTML: $RUN_DIR/ktag-html/index.html"
echo "Download: $RUN_DIR/ktag-coverage.tar.gz"
python3 "$ROOT/test/fuzz/check_coverage.py" "$RUN_DIR/coverage.json" --minimum 80
