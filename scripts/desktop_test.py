"""Drives the desktop in QEMU over QMP. Run through scripts/desktop-test.sh.

usage: desktop_test.py DEV_KERNEL RELEASE_KERNEL [SCENARIO...]
"""
import json, os, shutil, socket, subprocess, sys, tempfile, threading, time


class Failed(Exception):
    pass


class Machine:
    def __init__(self, kernel, disk=None, readonly=False, append=""):
        # short: a unix socket path is limited to about 100 bytes on macOS
        self.dir = tempfile.mkdtemp(prefix="fdt-", dir="/tmp" if len(tempfile.gettempdir()) > 60 else None)
        sock = os.path.join(self.dir, "qmp")
        args = [
            "qemu-system-aarch64", "-M", "virt,gic-version=3", "-cpu", "max", "-m", "512M",
            "-smp", os.environ.get("KTEST_SMP", "1"),
            "-display", "none", "-serial", "stdio", "-monitor", "none", "-semihosting",
            "-device", "virtio-gpu-device", "-device", "virtio-keyboard-device",
            "-device", "virtio-tablet-device", "-device", "virtio-rng-device",
            "-qmp", "unix:%s,server=on,wait=off" % sock,
            "-kernel", kernel,
        ]
        if disk is not None:
            path = os.path.join(self.dir, "disk.img")
            with open(path, "wb") as f:
                f.write(disk)
            ro = ",readonly=on" if readonly else ""
            args += ["-drive", "if=none,id=d0,file=%s,format=raw%s" % (path, ro),
                     "-device", "virtio-blk-device,drive=d0"]
        if append:
            args += ["-append", append]
        self.log = bytearray()
        self.pos = 0
        self.cv = threading.Condition()
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.t = threading.Thread(target=self._read, daemon=True)
        self.t.start()
        self.qmp = None
        self.sockpath = sock

    def _read(self):
        while True:
            b = self.p.stdout.read1(4096)
            with self.cv:
                if not b:
                    self.cv.notify_all()
                    return
                self.log += b
                self.cv.notify_all()

    def text(self):
        with self.cv:
            return self.log.decode("utf-8", "replace")

    def expect(self, needle, secs=30):
        """Waits for the next occurrence of needle after the previous one."""
        n = needle.encode()
        end = time.monotonic() + secs
        with self.cv:
            while True:
                i = self.log.find(n, self.pos)
                if i >= 0:
                    self.pos = i + len(n)
                    return
                if b"*** KERNEL PANIC" in self.log or b"*** EXCEPTION" in self.log:
                    raise Failed("the kernel panicked while waiting for: " + needle)
                left = end - time.monotonic()
                if left <= 0:
                    raise Failed("timed out after %ss waiting for: %s" % (secs, needle))
                if self.p.poll() is not None and not self.t.is_alive():
                    raise Failed("QEMU ended (status %s) while waiting for: %s" % (self.p.returncode, needle))
                self.cv.wait(min(left, 0.5))

    def expect_anywhere(self, needle):
        if needle not in self.text():
            raise Failed("the serial log does not contain: " + needle)

    def never(self, needle):
        if needle in self.text():
            raise Failed("the serial log contains: " + needle)

    def command(self, name, **arguments):
        if self.qmp is None:
            s = socket.socket(socket.AF_UNIX)
            s.connect(self.sockpath)
            self.qmp = s.makefile("rwb")
            json.loads(self.qmp.readline())  # greeting
            self._call("qmp_capabilities", {})
        return self._call(name, arguments)

    def _call(self, name, arguments):
        self.qmp.write(json.dumps({"execute": name, "arguments": arguments}).encode() + b"\n")
        self.qmp.flush()
        while True:
            r = json.loads(self.qmp.readline())
            if "error" in r:
                raise Failed("QMP %s: %s" % (name, r["error"]))
            if "return" in r:
                return r["return"]

    def close(self):
        self.p.kill()
        self.p.wait()
        shutil.rmtree(self.dir, ignore_errors=True)


BOOT_SECS = 240
MIB = 1024 * 1024


def unusable(kernel, disk, readonly=False):
    """A machine with a disk the file service cannot use must not offer to choose a password."""
    m = Machine(kernel, disk=disk, readonly=readonly)
    try:
        m.expect("desktop: ", BOOT_SECS)
        end = time.monotonic() + 60
        while "desktop: the disk cannot be used" not in m.text():
            m.never("desktop: asking for the first password")
            m.never("desktop: ready for sign-in")
            if time.monotonic() > end:
                raise Failed("the desktop never said that the disk cannot be used")
            time.sleep(0.2)
        time.sleep(3)
        m.never("desktop: asking for the first password")
        m.never("desktop: ready for sign-in")
        m.never("files in memory only")
    except Failed:
        print(m.text()[-4000:])
        raise
    finally:
        m.close()


def disk_garbage(dev, release):
    unusable(release, os.urandom(8 * MIB))


def disk_readonly(dev, release):
    unusable(release, bytes(8 * MIB), readonly=True)


def disk_too_small(dev, release):
    unusable(release, bytes(4096))


def disk_unusable_dev(dev, release):
    """With the development accounts such a machine stays usable, in memory, and never asks for a password."""
    m = Machine(dev, disk=os.urandom(8 * MIB))
    try:
        m.expect("desktop: session daemon ready, files in memory only", BOOT_SECS)
        m.expect("desktop: ready for sign-in", 30)
        m.never("desktop: asking for the first password")
    except Failed:
        print(m.text()[-4000:])
        raise
    finally:
        m.close()


def console_login(dev, release):
    """With ferrite.login=1 there is one set of services, the console's, whatever the display shows."""
    m = Machine(release, disk=bytes(8 * MIB), append="ferrite.login=1")
    try:
        m.expect("desktop: ", BOOT_SECS)
        m.expect("This system has no password yet", 120)
        time.sleep(8)
        m.never("desktop: asking for the first password")
        m.never("desktop: session daemon ready")
        if m.text().split("Hello Ferrite", 1)[1].count("authd: serving") != 1:
            raise Failed("more than one login service was started")
        m.expect_anywhere("desktop: sign-in is on the serial console")
    except Failed:
        print(m.text()[-4000:])
        raise
    finally:
        m.close()


SCENARIOS = [disk_garbage, disk_readonly, disk_too_small, disk_unusable_dev, console_login]


def main():
    dev, release, wanted = sys.argv[1], sys.argv[2], sys.argv[3:]
    unknown = set(wanted) - {s.__name__ for s in SCENARIOS}
    if unknown:
        sys.exit("desktop-test: no such scenario: " + ", ".join(sorted(unknown)))
    failed = 0
    for s in SCENARIOS:
        if wanted and s.__name__ not in wanted:
            continue
        t0 = time.monotonic()
        try:
            s(dev, release)
            print("desktop-test: %s OK (%.0fs)" % (s.__name__, time.monotonic() - t0), flush=True)
        except Failed as e:
            failed += 1
            print("desktop-test: %s FAILED: %s" % (s.__name__, e), flush=True)
    if failed:
        sys.exit(1)
    print("desktop test passed")


if __name__ == "__main__":
    main()
