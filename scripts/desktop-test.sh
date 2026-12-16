#!/bin/sh
# Boots the desktop headless (QEMU -display none, with a GPU, a keyboard and a tablet) and drives it
# over QMP, asserting on the lines the desktop prints to the serial console. The driver is
# scripts/desktop_test.py; arguments select scenarios (default: all of them).
set -eu
cd "$(dirname "$0")/.."
command -v python3 >/dev/null || { echo "desktop-test: python3 is required"; exit 1; }
cargo kbuild
cargo build -p kernel --target aarch64-unknown-none-softfloat --target-dir target/ktest-release-accounts
exec python3 -I scripts/desktop_test.py \
  target/aarch64-unknown-none-softfloat/debug/kernel \
  target/ktest-release-accounts/aarch64-unknown-none-softfloat/debug/kernel "$@"
