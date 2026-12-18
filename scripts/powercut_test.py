"""Cuts the power to QEMU in the middle of replacing a file, again and again, and checks what comes back.

usage: powercut_test.py KERNEL     (run through scripts/powercut-test.sh)

Two files of the same size and different contents are made in the guest. Each round starts
`cp /root/new /root/victim` on a victim that holds the old contents, kills QEMU part of the way through
(the points are spread over how long an undisturbed copy took), boots the same disk and requires that
  - the filesystem mounts and its check is clean, and
  - the victim is the old file or the new one, whole.
A last round kills the machine right after the shell prompt is back: then it must be the new one.

Killing QEMU loses everything the guest had not handed to the virtual disk. It does not lose writes the
disk acknowledged and had not flushed; the host tests in libs/ffs and libs/persist cover those.
"""
import os, subprocess, sys, tempfile, threading, time

kernel = sys.argv[1]
DOUBLINGS = 17  # 64 bytes doubled 17 times: 8 MiB
POINTS = [0.10, 0.25, 0.40, 0.55, 0.70, 0.85]


def fail(why):
    sys.exit("powercut test FAILED: " + why)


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
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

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
                    fail("waiting for %r; the console said:\n%s"
                         % (needle, self.log[-3000:].decode("utf-8", "replace")))
                self.cv.wait(min(left, 0.5))

    def type(self, text):
        self.p.stdin.write(text.encode())
        self.p.stdin.flush()

    def run(self, command, secs=600):
        self.type(command + "\n")
        return self.expect("# ", secs)

    def sign_in(self):
        self.expect("login: ", 600)
        self.type("root\n")
        self.expect("Password: ", 120)
        self.type("ferrite\n")
        self.expect("# ", 240)

    def kill(self):
        """Stops the machine at once. Returns what the console had said after the last expect."""
        self.p.kill()
        self.p.wait()
        self.reader.join(10)
        with self.cv:
            return self.log[self.pos:].decode("utf-8", "replace")

    def cksum(self, path):
        out = self.run("cksum " + path)
        for line in out.splitlines():
            words = line.split()
            if len(words) == 3 and words[2] == path:
                return words[0], int(words[1])
        fail("cksum %s said:\n%s" % (path, out))


def boot(disk):
    m = Machine(disk)
    try:
        m.sign_in()
    except BaseException:
        m.kill()
        raise
    console = m.log.decode("utf-8", "replace")
    if "vfsd: mounted the disk: filesystem check clean" not in console:
        m.kill()
        fail("the disk did not mount clean after a power cut:\n" + console[-3000:])
    return m


def make(m, path, line):
    m.run("echo '%s' > %s" % (line.ljust(63, "."), path))
    for _ in range(DOUBLINGS):
        out = m.run("cat %s %s > /root/b" % (path, path)) + m.run("mv /root/b " + path)
        if "cat:" in out or "mv:" in out or "sh:" in out:
            fail("making %s:\n%s" % (path, out))
    return m.cksum(path)


with tempfile.TemporaryDirectory(prefix="ferrite-powercut-") as d:
    disk = os.path.join(d, "disk.img")
    with open(disk, "wb") as f:
        f.truncate(512 << 20)
    m = Machine(disk)
    try:
        m.sign_in()
        old = make(m, "/root/old", "the file as it was before the power went")
        new = make(m, "/root/new", "what was being written when the power went")
        if old == new or old[1] != new[1]:
            fail("the two files should differ in contents only: %s %s" % (old, new))
        m.run("cp /root/old /root/victim")
        t0 = time.monotonic()
        m.run("cp /root/new /root/victim")
        took = time.monotonic() - t0
        if m.cksum("/root/victim") != new:
            fail("an undisturbed cp did not produce the new file")
        print("%d bytes; an undisturbed replacement takes %.2f s" % (new[1], took), flush=True)

        interrupted = 0
        for point in POINTS:
            out = m.run("cp /root/old /root/victim")
            if "cp:" in out or m.cksum("/root/victim") != old:
                fail("could not put the old file back:\n" + out)
            m.type("cp /root/new /root/victim\n")
            time.sleep(took * point)
            tail = m.kill()
            finished = "# " in tail
            m = boot(disk)
            got = m.cksum("/root/victim")
            if got == old:
                what = "the old file"
            elif got == new:
                what = "the new file"
            else:
                fail("cut at %d%%: the victim is neither file: %s (old %s, new %s)" % (point * 100, got, old, new))
            if finished and got != new:
                fail("cut at %d%%: cp had returned and its file is gone" % (point * 100))
            interrupted += not finished
            print("cut at %2d%% (%s): %s, whole" % (point * 100, "cp had returned" if finished else "cp running", what),
                  flush=True)
        if interrupted < 2:
            fail("only %d of %d cuts landed while cp was running: the test proved too little" % (interrupted, len(POINTS)))

        out = m.run("cp /root/old /root/victim") + m.run("cp /root/new /root/victim")
        if "cp:" in out:
            fail(out)
        m.kill()
        m = boot(disk)
        if m.cksum("/root/victim") != new:
            fail("cp had returned before the power went, and the new file is not there")
        print("cut right after cp returned: the new file, whole")
    finally:
        m.kill()
print("powercut test passed")
