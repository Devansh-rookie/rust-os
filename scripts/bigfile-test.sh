#!/bin/sh
# Opt-in: writes a file of over 1 GiB through the file service in QEMU, reads it back, kills the
# machine, boots the disk again and compares the contents. Takes a while under TCG, so it is not part
# of ktest.sh. An argument sets the size in MiB (default 1024); the disk image is sparse.
set -eu
cd "$(dirname "$0")/.."
command -v python3 >/dev/null || { echo "bigfile-test: python3 is required"; exit 1; }
cargo kbuild --release
exec python3 -I scripts/bigfile_test.py target/aarch64-unknown-none-softfloat/release/kernel "$@"
