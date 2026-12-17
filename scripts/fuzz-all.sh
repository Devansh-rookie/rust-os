#!/bin/sh
# Builds every cargo-fuzz target and runs each from its checked-in corpus, one per CPU at a time.
# Needs a nightly toolchain and cargo-fuzz. New inputs go to a temporary directory; a crashing input is
# kept in fuzz/artifacts/<target>/.
#
# usage: sh scripts/fuzz-all.sh [seconds per target, default 30]
set -eu
cd "$(dirname "$0")/.."

if [ "${1:-}" = --one ]; then
  t=$2
  mkdir -p "$FUZZ_WORK/$t" "fuzz/corpus/$t" "fuzz/artifacts/$t"
  if "$FUZZ_BIN/$t" "$FUZZ_WORK/$t" "fuzz/corpus/$t" -max_total_time="$FUZZ_SECS" -max_len=16384 \
    -artifact_prefix="fuzz/artifacts/$t/" >"$FUZZ_WORK/$t.log" 2>&1; then
    echo "pass  $t"
  else
    echo "FAIL  $t"
    touch "$FUZZ_WORK/$t.failed"
  fi
  exit 0
fi

host=$(rustc +nightly -vV | sed -n 's/^host: //p')
cargo +nightly fuzz build --target "$host"
FUZZ_SECS=${1:-30}
FUZZ_BIN=fuzz/target/$host/release
FUZZ_WORK=$(mktemp -d)
export FUZZ_SECS FUZZ_BIN FUZZ_WORK
trap 'rm -rf "$FUZZ_WORK"' EXIT
ASAN_OPTIONS=detect_odr_violation=0
if [ "$(uname)" = Darwin ]; then
  # leak detection is off by default on macOS; with it on, libFuzzer's own helper thread is reported
  ASAN_OPTIONS=$ASAN_OPTIONS:detect_leaks=1
  printf 'leak:std::__1::thread::thread\n' >"$FUZZ_WORK/lsan.supp"
  LSAN_OPTIONS=suppressions=$FUZZ_WORK/lsan.supp
  export LSAN_OPTIONS
fi
export ASAN_OPTIONS

targets=$(cargo +nightly fuzz list)
printf '%s\n' $targets | xargs -P "$(getconf _NPROCESSORS_ONLN)" -I{} sh scripts/fuzz-all.sh --one {}

failed=0
for t in $targets; do
  [ -f "$FUZZ_WORK/$t.failed" ] || continue
  failed=1
  echo "======== $t: last 60 lines"
  tail -n 60 "$FUZZ_WORK/$t.log"
done
exit $failed
