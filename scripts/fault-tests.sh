#!/bin/sh
# Negative boot tests: each feature build breaks one kernel rule on purpose and must stop with the
# specific diagnostic and the expected semihosting exit status (QEMU exit status = kernel's). Each of
# these features turns on `selftest`: the kernels booted here run the boot self-tests first.
#
# Strict by design: a test passes only if
#   - boot got through every self-test first ("selftest: user mode OK" appears before the fault),
#     so the fault comes from the intended step and not from an earlier regression;
#   - the fatal event is exactly the expected kind and appears exactly once (one exception or one
#     panic, never both and never a second one), so an unrelated crash cannot hide behind it;
#   - the exit status and the diagnostic line match, and the "NOT DETECTED" lines never appear.
set -eu
cd "$(dirname "$0")/.."
target=aarch64-unknown-none-softfloat
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
pids=""

# The builds share one target directory and so run one after another, each keeping a copy of its kernel;
# the boots then run side by side.
# usage: expect <feature> <expected exit status> <exception|panic> <expected output line>
expect() {
  cargo build -p kernel --target $target --features "$1"
  cp target/$target/debug/kernel "$dir/$1"
  ( check "$@" ) >"$dir/$1.log" 2>&1 &
  pids="$pids $1:$!"
}

check() {
  feature=$1 want=$2 kind=$3 needle=$4
  status=0
  out=$(timeout 120 qemu-system-aarch64 -M virt,gic-version=3 -cpu max -m 512M -nographic -semihosting \
    -kernel "$dir/$feature" 2>&1) || status=$?
  echo "$out"
  fail() { echo "fault test $feature FAILED: $1"; exit 1; }
  [ "$status" -eq "$want" ] || fail "exit status $status, wanted $want (124 = timeout/hang)"
  echo "$out" | grep -q "$needle" || fail "missing '$needle'"
  ! echo "$out" | grep -q "NOT DETECTED\|NOT PROTECTED" || fail "the kernel reported the broken rule as undetected"
  exceptions=$(echo "$out" | grep -c '^\*\*\* EXCEPTION' || true)
  panics=$(echo "$out" | grep -c '^\*\*\* KERNEL PANIC' || true)
  case $kind in
    exception) [ "$exceptions" -eq 1 ] && [ "$panics" -eq 0 ] || fail "wanted exactly one exception and no panic, saw $exceptions exception(s) and $panics panic(s)" ;;
    panic) [ "$panics" -eq 1 ] && [ "$exceptions" -eq 0 ] || fail "wanted exactly one panic and no exception, saw $panics panic(s) and $exceptions exception(s)" ;;
    *) fail "bad test definition: kind '$kind'" ;;
  esac
  ok_line=$(echo "$out" | grep -n "selftest: user mode OK" | head -1 | cut -d: -f1)
  fatal_line=$(echo "$out" | grep -n '^\*\*\* \(EXCEPTION\|KERNEL PANIC\)' | head -1 | cut -d: -f1)
  [ -n "$ok_line" ] || fail "boot never finished its self-tests (no 'selftest: user mode OK')"
  [ "$ok_line" -lt "$fatal_line" ] || fail "the fatal event came before the self-tests finished"
  echo "fault test $feature passed"
}

expect fault-test 2 exception "EC=0x25"
expect stack-overflow-test 2 exception "kernel stack overflow in thread [0-9]* 'overflow-test'"
expect stack-overflow-test-boot 2 exception "kernel stack overflow in the boot stack (kmain)"
expect heap-exhaust-test 1 panic "^memory allocation of [0-9]* bytes failed"

failed=0
for p in $pids; do
  wait "${p#*:}" || failed=1
  cat "$dir/${p%:*}.log"
done
exit $failed
