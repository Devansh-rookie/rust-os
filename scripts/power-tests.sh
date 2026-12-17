#!/bin/sh
# Power tests: the kernel is booted with ferrite.power-test=off or =reset and must ask the firmware
# (PSCI SYSTEM_OFF / SYSTEM_RESET) to end the machine, and QEMU must report that very reason.
#
# QEMU's machine-control socket (QMP) reports why the guest stopped: a SHUTDOWN event with reason
# "guest-shutdown" for SYSTEM_OFF and "guest-reset" for SYSTEM_RESET (-no-reboot turns the reset
# into a stop instead of a reboot loop). The socket is a socketpair handed to QEMU, so there is
# nothing to wait for before connecting. A test passes only if
#   - boot got through every self-test first ("selftest: user mode OK" before the power request);
#   - the kernel printed its request and never printed "Hello Ferrite" or a FAILED line;
#   - there was no kernel exception or panic;
#   - QEMU sent exactly one SHUTDOWN event, with the expected reason, initiated by the guest.
set -eu
cd "$(dirname "$0")/.."
command -v python3 >/dev/null || { echo "power-tests: python3 is required"; exit 1; }
cargo kbuild-selftest
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cat >"$dir/qmp.py" <<'PYEOF'
import json, os, socket, subprocess, sys
mode, reason, log = sys.argv[1], sys.argv[2], sys.argv[3]
kernel = "target/aarch64-unknown-none-softfloat/debug/kernel"
mine, theirs = socket.socketpair()
args = ["qemu-system-aarch64", "-M", "virt,gic-version=3", "-cpu", "max", "-m", "512M", "-nographic",
        "-semihosting", "-no-reboot",
        "-chardev", "socket,id=qmp,fd=%d" % theirs.fileno(), "-mon", "chardev=qmp,mode=control",
        "-append", "ferrite.power-test=" + mode, "-kernel", kernel]
with open(log, "wb") as out:
    q = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                         pass_fds=[theirs.fileno()])
theirs.close()
f = mine.makefile("rw")
def send(cmd):
    f.write(json.dumps({"execute": cmd}) + "\n"); f.flush()
json.loads(f.readline())  # greeting
send("qmp_capabilities")
events = []
while True:
    line = f.readline()
    if not line:
        break
    msg = json.loads(line)
    if "event" in msg:
        events.append(msg)
try:
    status = q.wait(timeout=60)
except subprocess.TimeoutExpired:
    q.kill()
    print("power test %s FAILED: QEMU did not stop within 60 s" % mode)
    sys.exit(1)
shutdowns = [e for e in events if e["event"] == "SHUTDOWN"]
if len(shutdowns) != 1:
    print("power test %s FAILED: wanted one SHUTDOWN event, saw %d (events: %s)" % (mode, len(shutdowns), [e["event"] for e in events]))
    sys.exit(1)
data = shutdowns[0]["data"]
if data.get("guest") is not True or data.get("reason") != reason:
    print("power test %s FAILED: SHUTDOWN data %s, wanted guest=true reason=%s" % (mode, data, reason))
    sys.exit(1)
print("power test %s: QEMU reported %s" % (mode, data))
PYEOF
run() {
  mode=$1 reason=$2 asked=$3
  log=$dir/$mode.log
  status=0
  python3 "$dir/qmp.py" "$mode" "$reason" "$log" || status=$?
  cat "$log"
  fail() { echo "power test $mode FAILED: $1"; exit 1; }
  [ "$status" -eq 0 ] || fail "the QEMU check failed (see above)"
  ! grep -q '^\*\*\* \(EXCEPTION\|KERNEL PANIC\)' "$log" || fail "the kernel took an exception or panicked"
  ok_line=$(grep -n "selftest: user mode OK" "$log" | head -1 | cut -d: -f1)
  ask_line=$(grep -n "power-test: asking the firmware to $asked" "$log" | head -1 | cut -d: -f1)
  [ -n "$ok_line" ] || fail "boot never finished its self-tests"
  [ -n "$ask_line" ] || fail "the kernel never asked for $asked"
  [ "$ok_line" -lt "$ask_line" ] || fail "the request came before the self-tests finished"
  ! grep -q "power-test: FAILED\|Hello Ferrite" "$log" || fail "the kernel went on after the request"
  echo "power test $mode passed"
}
# the two boots share nothing but the kernel image, so they run side by side
( run off guest-shutdown Off ) >"$dir/off.out" 2>&1 &
off=$!
( run reset guest-reset Reset ) >"$dir/reset.out" 2>&1 &
reset=$!
failed=0
wait "$off" || failed=1
wait "$reset" || failed=1
cat "$dir/off.out" "$dir/reset.out"
exit $failed
