#!/bin/sh
# Kills QEMU while a file is being replaced, several times, and checks after each reboot that the
# filesystem is clean and the file is the old one or the new one. See scripts/powercut_test.py.
set -eu
cd "$(dirname "$0")/.."
command -v python3 >/dev/null || { echo "powercut-test: python3 is required"; exit 1; }
cargo kbuild --release
exec python3 -I scripts/powercut_test.py target/aarch64-unknown-none-softfloat/release/kernel
