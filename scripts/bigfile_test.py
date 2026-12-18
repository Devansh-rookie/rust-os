"""Writes a file of over 1 GiB through the file service in QEMU, reads it back, reboots and reads it again.

usage: bigfile_test.py KERNEL [MIB]     (run through scripts/bigfile-test.sh)

The file is made in the guest by doubling: start with one line, then `cat a a tag > b; mv b a` with a
different tag each time, so no two blocks of the result are alike by accident. The CRC32C the guest's
cksum reports, before and after the reboot, is compared with the one computed here from the recipe.
"""
import os, subprocess, sys, tempfile, threading, time

kernel = sys.argv[1]
target = int(sys.argv[2]) * 1024 * 1024 if len(sys.argv) > 2 else 1 << 30

POLY = 0x82F63B78
TABLE = []
for i in range(256):
    c = i
    for _ in range(8):
        c = (c >> 1) ^ POLY if c & 1 else c >> 1
    TABLE.append(c)


def crc32c(data):
    c = 0xFFFFFFFF
    for b in data:
        c = (c >> 8) ^ TABLE[(c ^ b) & 0xFF]
    return c ^ 0xFFFFFFFF


def combine(crc1, crc2, len2):
    """The CRC32C of A + B from those of A and B and the length of B (as zlib's crc32_combine)."""
    def times(mat, vec):
        s, i = 0, 0
        while vec:
            if vec & 1:
                s ^= mat[i]
            vec >>= 1
            i += 1
        return s

    def square(mat):
        return [times(mat, mat[n]) for n in range(32)]

    if len2 == 0:
        return crc1
    odd = [POLY] + [1 << n for n in range(31)]
    even = square(odd)
    odd = square(even)
    while True:
        even = square(odd)
        if len2 & 1:
            crc1 = times(even, crc1)
        len2 >>= 1
        if not len2:
            break
        odd = square(even)
        if len2 & 1:
            crc1 = times(odd, crc1)
        len2 >>= 1
        if not len2:
            break
    return crc1 ^ crc2


class Machine:
    def __init__(self, disk):
        args = [
            "qemu-system-aarch64", "-M", "virt,gic-version=3", "-cpu", "max", "-m", "512M",
            "-display", "none", "-serial", "stdio", "-monitor", "none", "-semihosting",
            "-drive", "if=none,id=d0,file=%s,format=raw" % disk, "-device", "virtio-blk-device,drive=d0",
            "-device", "virtio-rng-device", "-append", "ferrite.login=1", "-kernel", kernel,
        ]
        self.log = bytearray()
        self.pos = 0
        self.cv = threading.Condition()
        self.p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        while True:
            b = self.p.stdout.read1(4096)
            with self.cv:
                if not b:
                    self.cv.notify_all()
                    return
                self.log += b
                self.cv.notify_all()

    def expect(self, needle, secs):
        n = needle.encode()
        end = time.monotonic() + secs
        with self.cv:
            while True:
                i = self.log.find(n, self.pos)
                if i >= 0:
                    seen = self.log[self.pos:i].decode("utf-8", "replace")
                    self.pos = i + len(n)
                    return seen
                left = end - time.monotonic()
                if left <= 0 or self.p.poll() is not None:
                    sys.exit("FAILED waiting for %r; the console said:\n%s"
                             % (needle, self.log[-3000:].decode("utf-8", "replace")))
                self.cv.wait(min(left, 0.5))

    def type(self, text):
        self.p.stdin.write(text.encode())
        self.p.stdin.flush()

    def run(self, command, secs=3600):
        self.type(command + "\n")
        return self.expect("# ", secs)

    def sign_in(self):
        self.expect("login: ", 600)
        self.type("root\n")
        self.expect("Password: ", 60)
        self.type("ferrite\n")
        self.expect("# ", 120)

    def close(self):
        self.p.kill()
        self.p.wait()


def guest_cksum(m):
    t0 = time.monotonic()
    out = m.run("cksum /root/a")
    for line in out.splitlines():
        words = line.split()
        if len(words) == 3 and words[2] == "/root/a":
            return words[0], int(words[1]), time.monotonic() - t0
    sys.exit("FAILED: cksum said:\n" + out)


with tempfile.TemporaryDirectory(prefix="ferrite-bigfile-") as d:
    disk = os.path.join(d, "disk.img")
    with open(disk, "wb") as f:
        f.truncate(max(64 << 20, target * 7 // 2))
    m = Machine(disk)
    try:
        t0 = time.monotonic()
        m.sign_in()
        print("first boot: formatted and signed in after %.0f s" % (time.monotonic() - t0), flush=True)
        # 64 bytes, so the doublings arrive just above a power of two
        line = "a large file on ferrite, doubled with a new line added at each step"[:63]
        seed = (line + "\n").encode()
        m.run("echo '%s' > /root/a" % line)
        crc, size, step = crc32c(seed), len(seed), 0
        t0 = time.monotonic()
        while size < target:
            step += 1
            tag = ("step-%d\n" % step).encode()
            m.run("echo step-%d > /root/t" % step)
            out = m.run("cat /root/a /root/a /root/t > /root/b")
            if "cat:" in out or "sh:" in out:
                sys.exit("FAILED at step %d:\n%s" % (step, out))
            out = m.run("mv /root/b /root/a")
            if "mv:" in out:
                sys.exit("FAILED at step %d:\n%s" % (step, out))
            crc = combine(combine(crc, crc, size), crc32c(tag), len(tag))
            size = 2 * size + len(tag)
            if size >= 1 << 20:
                print("  %8.1f MiB after %6.0f s" % (size / 2**20, time.monotonic() - t0), flush=True)
        wrote = time.monotonic() - t0
        print("written: %d bytes (%.0f s, including the smaller files it was doubled from)" % (size, wrote), flush=True)
        want = "%08x" % crc
        got, got_size, secs = guest_cksum(m)
        if (got, got_size) != (want, size):
            sys.exit("FAILED: read back %s %d, expected %s %d" % (got, got_size, want, size))
        print("read back: %s, %d bytes, as computed on the host (%.0f s)" % (got, got_size, secs), flush=True)
        t0 = time.monotonic()
        out = m.run("cp /root/a /root/c")
        if "cp:" in out:
            sys.exit("FAILED:\n" + out)
        out = m.run("cksum /root/c")
        if "%s %d /root/c" % (want, size) not in out:
            sys.exit("FAILED: the copy differs:\n" + out)
        print("copied with cp: identical (%.0f s with the checksum)" % (time.monotonic() - t0), flush=True)
    finally:
        m.close()
    # the machine was stopped without a word to it: what comes back is what was committed
    m = Machine(disk)
    try:
        m.sign_in()
        got, got_size, secs = guest_cksum(m)
        if (got, got_size) != (want, size):
            sys.exit("FAILED: after the reboot %s %d, expected %s %d" % (got, got_size, want, size))
        out = m.run("cksum /root/c")
        if "%s %d /root/c" % (want, size) not in out:
            sys.exit("FAILED: after the reboot the copy differs:\n" + out)
        print("after a reboot: %s, %d bytes, the file and its copy both identical (%.0f s)" % (got, got_size, secs))
    finally:
        m.close()
print("bigfile test passed")
