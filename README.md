# Ferrite OS

A from-scratch, memory-safe operating system written in Rust for aarch64 (QEMU `virt`). Microkernel-style design: the kernel owns memory,
scheduling, IPC and capabilities; the file service, login, shell, networking logic and window manager are separate, host-tested `no_std` libraries
wrapped by thin programs. Every claim in this file is backed by a test named below; what is missing is listed under [Status](#status) and in
[docs/ROADMAP.md](docs/ROADMAP.md).

## Quick start

Requirements: a Rust toolchain (pinned by `rust-toolchain.toml`) and `qemu-system-aarch64`; the boot, product and power tests also need `python3`, and the
HTTPS part of the boot test needs `openssl` with Ed25519 (it is skipped with a message otherwise). On Apple Silicon QEMU uses the TCG emulator for the kernel tests.

| What | Command | What it proves |
|---|---|---|
| Host unit tests of all `no_std` libraries | `cargo hosttest`, or about 3x faster `cargo nextest run --workspace --exclude kernel` with [cargo-nextest](https://nexte.st) | parsers, filesystem, crypto-free logic, network stack, compositor, permissions |
| Full headless boot test | `sh scripts/ktest.sh` | boots the test kernel (features `selftest,dev-accounts`) in QEMU and checks 100+ output lines: MMU audit, scheduler, IPC, file service, shell session, **scripted login**, virtio-blk, virtio-net (DHCP + ping), compositor checksum; then boots the same disk again (files and accounts survive) and a kernel without the development accounts (first password, kept across a reboot) |
| Product boot test | `sh scripts/desktop-test.sh` | boots kernels built without the self-tests, headless: sign in, lock, unlock and log out at the desktop (driven over QMP), disks that cannot be used, the console login, and that no test code is in the images; needs `python3` |
| Same as the boot test, without devices | `KTEST_NO_DISK=1 sh scripts/ktest.sh`, `KTEST_NO_NET=1 sh scripts/ktest.sh`, `KTEST_NO_RNG=1 sh scripts/ktest.sh` | the explicit "device missing" paths (without virtio-rng TCP fails closed) |
| All boot-test configurations at once | `sh scripts/ktest-all.sh`, `sh scripts/ktest-all.sh release` | the boot test on 1, 2 and 4 CPUs and without disk, NIC and entropy device, several at a time; this is what CI runs. Logs in `target/ktest-logs/` |
| Fuzzing | `sh scripts/fuzz-all.sh` | every cargo-fuzz target for 30 s, in parallel; needs nightly and `cargo-fuzz` |
| Kernel fault tests | `sh scripts/fault-tests.sh` | W^X violation, kernel stack overflow (thread and boot stack), heap exhaustion each end in the expected diagnostic |
| Desktop in a window | `cargo krun` | virtio-gpu desktop with anti-aliased fonts, mouse and keyboard, dock, damage-region repaint, Terminal running the EL0 `sh`, Files, Text Editor, Calculator, Settings; with the development accounts and a disk kept in `target/disk.img`. The runner asks QEMU for a Cocoa window (macOS) |
| Build only | `cargo kbuild`, `cargo kbuild-selftest` | the product kernel with the development accounts; the test kernel |

Heavy commands are best run one at a time (`ktest-all.sh` and `fuzz-all.sh` do their own scheduling).

The kernel has two cargo features that matter here; the aliases in `.cargo/config.toml` set them. `dev-accounts` builds in the public accounts
listed below (`kbuild`, `krun` and `kbuild-selftest` enable it). `selftest` adds the boot self-tests, the scripted scenarios and the programs they
run, including the `init` demo supervisor (only `kbuild-selftest` and the fault-test features enable it). A build with neither is the product: it boots
straight to the desktop or the console login.

### Signing in

The desktop shows a login screen. `ferrite.login=1` (QEMU `-append`) starts the text login on the serial console instead. Both check the same
`/etc/shadow` through `authd`. With a virtio-blk disk the file service keeps its tree there (a blank disk is formatted on first boot, the accounts are
installed once); without one it is in memory and is gone at power off.

An image built without `dev-accounts` has one login account, root, and no built-in password. The login screen, or the console login, asks for root's
first password (at least 8 bytes) and stores it with a random salt, which needs `virtio-rng-device`. If a disk is attached but the file service cannot use
it, such an image refuses sign-in: it does not fall back to a fresh system in memory. An image with `dev-accounts` goes on in memory at the desktop; the
console login does not start on such a disk in either image.

**Development accounts (public, `dev-accounts` builds only; the salts are fixed):**

| user | password | uid:gid |
|---|---|---|
| root | `ferrite` | 0:0 |
| alice | `wonderland` | 1000:100 |
| bob | `builder` | 1001:100 |
| authd | none | 50:50 (service account) |

Passwords use Argon2id (4 MiB, 2 passes; below the 19 MiB recommendation because a user image window is 8 MiB). The 4th wrong attempt locks the
name for 3 s, then 6 s, 12 s, ...

### Running a release image

`sh scripts/release.sh` builds HEAD without any feature into `dist/`: `ferrite-<version>-kernel.bin`, a blank `ferrite-<version>-disk.img` and
`SHA256SUMS`. With the desktop in a window:

```sh
qemu-system-aarch64 -M virt,gic-version=3 -cpu max -m 512M -kernel <kernel> -drive if=none,id=d0,file=<disk>,format=raw -device virtio-blk-device,drive=d0 -device virtio-rng-device -device virtio-gpu-device -device virtio-keyboard-device -device virtio-tablet-device -serial stdio
```

or in a terminal, with the login on the serial console:

```sh
qemu-system-aarch64 -M virt,gic-version=3 -cpu max -m 512M -kernel <kernel> -drive if=none,id=d0,file=<disk>,format=raw -device virtio-blk-device,drive=d0 -device virtio-rng-device -nographic -append ferrite.login=1
```

## Status

Working and tested:
- **Boot and memory:** higher-half kernel (TTBR1), W^X, no identity map, per-page audit at boot, frame allocator, heap, kernel stack guard pages.
- **Processes:** EL0 programs from ELF, built in or read from the filesystem (`run /path args`; the execute bit is checked by the shell only, there is no `chmod` utility, and a normal boot puts nothing in `/bin`), preemptive scheduler on all CPUs, kill, wait, timeouts.
- **IPC and capabilities:** endpoints, badges, rights that only shrink, shared memory, bounded tables, leak checks at the end of the boot test. Console input is a capability (console output is not), `ps` shows a process only the processes of its own uid, and every process has a syscall filter that can only narrow.
- **Resource limits:** memory pages per job, processes per job, a kernel heap reserve (unprivileged processes get ENOMEM before the heap runs out) and filesystem space per user.
- **File service:** `vfsd` with sessions per badge, bounded handle tables, access modes, shared-buffer transfers, permissions checked per path component.
- **Users:** `authd` (Argon2id verified against RFC 9106 vectors), lockout, `login`, `sh`, uid/gid permission checks, home directories with mode 0700.
- **Storage:** a virtio-blk driver and `ffs` (checksummed, journaled, fsck-checked; crash-tested at every write). `vfsd` keeps its tree on the disk as one snapshot file in an `ffs` volume, saved before a change is answered; the tree is limited to 1 MiB.
- **Network:** virtio-net, ARP, IPv4, ICMP, UDP, DHCP, DNS, TCP (NewReno, window scaling, RFC 5961, randomised ISNs from virtio-rng) with capability-style sockets, loopback, and the `nc`, `wget` (http, and https with an explicit `--pin`, `--ca-ed25519` or `--insecure`) and `host` tools (host-tested, boot-tested against QEMU user networking). Without virtio-rng TCP and DNS are off. No UDP sockets, IPv6 or SACK; TLS 1.3 client only, Ed25519 certificates only.
- **GUI:** the desktop (`libs/deskui`, host-tested, anti-aliased fonts, native 2x rendering) boots to a graphical login (Argon2id, lockout, Shut down / Restart), then shows the session user in the top bar with a clock (RTC), power (QEMU: AC only), network and
  volume (no audio device: shown as such) tray, quick settings, minimise to the dock, Alt-Tab, and lock / log out (logging out of a locked session takes the password). The Terminal runs the EL0 `sh` on pipes as the signed-in user, and Files, Text Editor, Calculator and Settings work on the same file service through the session daemon `deskd`; files survive a reboot when there is a disk. If `vfsd`, `authd` or `deskd` dies, the desktop starts them again, up to five times in a row (not in an image without `dev-accounts` that has no disk, where the accounts die with them; the services of the `ferrite.login=1` console login are not supervised). The Editor saves a file in one step and never saves over a file that replaced the one it opened: it says so, and the next Ctrl+S writes the text as a copy in the home directory (also after the file service has been restarted). The names `.save~00` to `.save~99` in a home directory are reserved for saves in progress: at the first save of a session, empty ones are removed and ones with text in them (a save that was cut off) are renamed to a free `recovered-N.txt` in that directory.
  Limits: the compositor (`libs/wm`) and the desktop are not connected (the desktop is drawn by the kernel); the apps have no rename, copy or selection, and their settings are not saved; no audio driver, no battery on QEMU, no password change; the PSCI calls behind the power buttons are boot-tested, clicking the buttons is not.

Not done (see the roadmap for the plan): a root filesystem larger than the 1 MiB snapshot, a TLS server, per-CPU run queues and priority inheritance for the SMP scheduler, a graphical session on the new compositor, capability-only access to files and services for applications (docs/SANDBOXING.md), KASLR/PAC/BTI. Multi-CPU: the kernel starts the CPUs the device tree lists (PSCI) and schedules on all of them from one locked queue with three priority classes (docs/SMP.md); the classes are weak by design (short aging) and have no host-independent test of their effect.

## Layout
`kernel/` kernel; `libs/` host-testable `no_std` crates (vfs, ffs, fsproto, fsserver, authd, perm, manifest, net, wm, gfx, kvm, elf, fdt, virtq, ...; `fsh` is only the shell parser that `ush` uses);
`userland/` separate workspace of EL0 programs (vfsd, sh, login, installer, authd, ping, ...); `scripts/` boot and fault tests; `docs/` roadmap,
architecture, dependency policy; `fuzz/` cargo-fuzz targets.

## Contributing and quality rules
No unexplained fallbacks: errors are explicit and parsers strict. Every `unsafe` block has a `SAFETY` comment. Logic that can be tested on the
host lives in `forbid(unsafe_code)` crates with edge-case tests. Dependencies are vetted by `cargo-deny` and `cargo-vet` (`docs/DEPENDENCIES.md`).

## License
BSD 3-Clause, see [LICENSE](LICENSE).
