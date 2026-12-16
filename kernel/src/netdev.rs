//! Kernel glue for the network stack: owns the NIC and the `net::Stack`, pumps frames between
//! them, and exposes ping and interface information to the syscall layer.
//!
//! One lock (`NET`) guards both; it is always taken with interrupts masked (see `with_net`) because
//! the holder may otherwise be preempted by a thread that then spins on it with interrupts masked
//! inside a syscall. Nothing blocks or yields while holding it.
use crate::desktop::uptime_ms;
use crate::sched;
use crate::virtio_net::{InitError, Nic, NicError};
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::fmt;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use net::tcp::{self, MAX_SOCKETS, SockId, State};
use net::{Error, Ipv4, Stack, eth, stack::Completion};
use spin::Mutex;

pub const ENODEV: i64 = -19;
pub const ENETDOWN: i64 = -100;
pub const EHOSTUNREACH: i64 = -113;
pub const EBUSY: i64 = -16;
pub const EINVAL: i64 = -22;
pub const EIO: i64 = -5;
pub const ETIMEDOUT: i64 = -110;
pub const EINTR: i64 = -4;
pub const ENOENT: i64 = -2;
pub const EBADF: i64 = -9;
pub const EAGAIN: i64 = -11;
pub const EPIPE: i64 = -32;
pub const EBADFD: i64 = -77;
pub const EADDRINUSE: i64 = -98;
pub const ENOTSUP: i64 = -95;
pub const ECONNRESET: i64 = -104;
pub const ENOBUFS: i64 = -105;
pub const ENOTCONN: i64 = -107;
pub const ECONNREFUSED: i64 = -111;

/// Per-socket buffer size (the advertised receive window and the send queue).
const SOCK_BUF: usize = 16 * 1024;
/// Hardware address used when there is no NIC: locally administered, never put on a wire.
const NO_NIC_MAC: net::Mac = [0x02, 0, 0, 0, 0, 1];
/// Size of the buffer SYS_NET_INFO fills: ip, mask, gateway, dns (4 bytes each), mac (6), 2 zero.
pub const INFO_LEN: usize = 24;

pub struct Ip(pub Ipv4);
impl fmt::Display for Ip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}
struct Mac([u8; 6]);
impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

/// A kernel socket as seen by capabilities: only its identity. Dropping the last reference (a
/// capability closed, or its process gone for any reason) asks the network pump to close the
/// socket; nothing here takes the network lock, because a drop can happen while the scheduler lock
/// is held.
pub struct SockHandle {
    id: SockId,
}

static CLOSE_REQ: [AtomicU64; MAX_SOCKETS] = [const { AtomicU64::new(0) }; MAX_SOCKETS];
static LIVE_SOCKETS: AtomicUsize = AtomicUsize::new(0);

/// Socket capabilities alive right now (0 once every process that held one is gone).
pub fn live_sockets() -> usize {
    LIVE_SOCKETS.load(Ordering::Relaxed)
}

impl SockHandle {
    fn new(id: SockId) -> Arc<SockHandle> {
        LIVE_SOCKETS.fetch_add(1, Ordering::Relaxed);
        Arc::new(SockHandle { id })
    }
}

impl Drop for SockHandle {
    fn drop(&mut self) {
        // generation + 1, so that 0 means "no request"
        CLOSE_REQ[usize::from(self.id.slot)].store(u64::from(self.id.gen_) + 1, Ordering::Release);
        LIVE_SOCKETS.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Net {
    nic: Option<Nic>,
    stack: Box<Stack>,
    rx: Box<[u8; eth::MAX_FRAME]>,
    bad_rx: u32,
    tx_errors: u32,
}

/// Sends a frame, or drops it when there is no NIC (loopback traffic never reaches here).
fn xmit(nic: &mut Option<Nic>, tx_errors: &mut u32, f: &[u8]) {
    if let Some(nic) = nic
        && nic.send(f).is_err()
    {
        *tx_errors = tx_errors.wrapping_add(1);
    }
}

static NET: Mutex<Option<Net>> = Mutex::new(None);

fn with_net<R>(f: impl FnOnce(&mut Option<Net>) -> R) -> R {
    let d = sched::irq_save();
    let r = f(&mut NET.lock());
    sched::irq_restore(d);
    r
}

impl Net {
    /// Closes the sockets whose last capability went away since the last pump.
    fn process_closes(&mut self, now: u64) {
        for (slot, req) in CLOSE_REQ.iter().enumerate() {
            let v = req.swap(0, Ordering::Acquire);
            if v == 0 {
                continue;
            }
            let id = SockId {
                slot: slot as u8,
                gen_: (v - 1) as u32,
            };
            if let Ok(t) = self.stack.tcp() {
                // a stale identity (the engine already freed the slot) is the only expected error
                let _ = t.close(id, now);
            }
        }
    }

    /// Moves every pending received frame into the stack, runs its timers, sends what it produced
    /// and records the events.
    fn pump(&mut self) {
        let now = uptime_ms();
        self.process_closes(now);
        // bounded per call so a flood cannot keep the lock for ever
        for _ in 0..64 {
            let Some(nic) = self.nic.as_mut() else { break };
            match nic.recv_into(&mut self.rx) {
                Ok(Some(n)) => {
                    let Net {
                        nic,
                        stack,
                        rx,
                        tx_errors,
                        ..
                    } = &mut *self;
                    stack.rx(now, &rx[..n], &mut |f| xmit(nic, tx_errors, f));
                }
                Ok(None) => break,
                Err(NicError::BadFrame(_)) => self.bad_rx = self.bad_rx.wrapping_add(1),
                Err(_) => break, // device broken: nothing more can be received
            }
        }
        let Net {
            nic,
            stack,
            tx_errors,
            ..
        } = &mut *self;
        stack.poll(now, &mut |f| xmit(nic, tx_errors, f));
        while let Some(e) = self.stack.take_event() {
            match e {
                net::Event::Lease(l) => crate::println!(
                    "net: DHCP lease {} mask {} gateway {} dns {} server {} ({} s)",
                    Ip(l.ip),
                    Ip(l.mask),
                    l.router
                        .map_or_else(|| "none".into(), |r| alloc::format!("{}", Ip(r))),
                    l.dns
                        .map_or_else(|| "none".into(), |r| alloc::format!("{}", Ip(r))),
                    Ip(l.server),
                    l.lease_s
                ),
                net::Event::LeaseLost => crate::println!("net: DHCP lease lost"),
                net::Event::DhcpFailed => {
                    crate::println!("net: DHCP failed: no usable answer from any server")
                }
                // the stack keeps these for the request they belong to; its caller collects them
                net::Event::Ping { .. } | net::Event::Dns(_) => {}
            }
        }
    }
}

fn leak(n: usize) -> &'static mut [u8] {
    Box::leak(alloc::vec![0u8; n].into_boxed_slice())
}

/// Builds the stack around an optional NIC. Without a NIC only loopback works (interface queries
/// say ENODEV). TCP is switched on only with a seed from a real entropy source (virtio-rng);
/// without one it stays off and says so, and every socket call then fails with an explicit error.
fn start(nic: Option<Nic>) {
    let mac = nic.as_ref().map_or(NO_NIC_MAC, Nic::mac);
    let seed = (uptime_ms() as u32) ^ u32::from_le_bytes([mac[2], mac[3], mac[4], mac[5]]);
    let mut stack = Box::new(Stack::new(mac, seed));
    // DNS transaction ids and ports come from the CSPRNG; without it names are not resolved. DHCP
    // does not wait for it: its transaction ids are broadcast and are no secret.
    let mut s = [0u8; 32];
    match crate::entropy::fill(&mut s) {
        Ok(()) => {
            if let Err(e) = stack.seed_rng(s) {
                crate::println!("net: DNS disabled: stack refused its seed ({e:?})");
            }
            s.fill(0);
            core::hint::black_box(&s);
        }
        Err(e) => crate::println!(
            "net: DNS disabled: no entropy source ({e:?}); attach -device virtio-rng-device"
        ),
    }
    match crate::virtio_rng::seed() {
        Ok(mut s) => {
            let storage = tcp::Storage {
                rx: core::array::from_fn(|_| leak(SOCK_BUF)),
                tx: core::array::from_fn(|_| leak(SOCK_BUF)),
                lo: leak(tcp::LO_STORAGE),
            };
            // 2 s segment lifetime: a closed connection frees its slot after 4 s (the table is 8)
            let cfg = tcp::Config {
                msl_ms: 2000,
                ..tcp::Config::default()
            };
            match stack.enable_tcp(cfg, storage, s) {
                Ok(()) => crate::println!(
                    "net: TCP on ({MAX_SOCKETS} sockets, {} KiB buffers each way, seed from virtio-rng)",
                    SOCK_BUF / 1024
                ),
                Err(e) => crate::println!("net: TCP disabled: engine refused its seed ({e:?})"),
            }
            s.fill(0);
            core::hint::black_box(&s);
        }
        Err(e) => crate::println!(
            "net: TCP disabled: no entropy source ({e:?}); attach -device virtio-rng-device"
        ),
    }
    let n = Net {
        nic,
        stack,
        rx: Box::new([0; eth::MAX_FRAME]),
        bad_rx: 0,
        tx_errors: 0,
    };
    if n.nic.is_some() {
        crate::println!("net: virtio-net up, mac {}", Mac(mac));
    }
    with_net(|g| *g = Some(n));
}

fn pump() -> bool {
    with_net(|g| match g {
        Some(n) => {
            n.pump();
            true
        }
        None => false,
    })
}

/// What SYS_NET_INFO reports.
pub struct Info {
    pub ip: Ipv4,
    pub mask: Ipv4,
    pub gateway: Option<Ipv4>,
    pub dns: Option<Ipv4>,
    pub mac: [u8; 6],
}

impl Info {
    pub fn encode(&self) -> [u8; INFO_LEN] {
        let mut b = [0u8; INFO_LEN];
        b[0..4].copy_from_slice(&self.ip);
        b[4..8].copy_from_slice(&self.mask);
        b[8..12].copy_from_slice(&self.gateway.unwrap_or([0; 4]));
        b[12..16].copy_from_slice(&self.dns.unwrap_or([0; 4]));
        b[16..22].copy_from_slice(&self.mac);
        b
    }
}

/// Interface state: `ENODEV` without a NIC, `ENETDOWN` while there is no lease.
pub fn info() -> Result<Info, i64> {
    with_net(|g| {
        let n = g.as_ref().ok_or(ENODEV)?;
        if n.nic.is_none() {
            return Err(ENODEV);
        }
        if !n.stack.configured() {
            return Err(ENETDOWN);
        }
        Ok(Info {
            ip: n.stack.ip(),
            mask: n.stack.mask(),
            gateway: n.stack.gateway(),
            dns: n.stack.dns_server(),
            mac: n.stack.mac(),
        })
    })
}

fn errno(e: Error) -> i64 {
    match e {
        Error::Timeout => ETIMEDOUT,
        Error::ArpFailed | Error::NoRoute => EHOSTUNREACH,
        Error::NotConfigured => ENETDOWN,
        Error::Busy => EBUSY,
        Error::BadAddress | Error::BadName | Error::BadLength => EINVAL,
        Error::NxDomain | Error::NoAddress => ENOENT,
        Error::WouldBlock => EAGAIN,
        Error::ConnReset => ECONNRESET,
        Error::ConnRefused => ECONNREFUSED,
        Error::NotConnected => ENOTCONN,
        Error::AddrInUse => EADDRINUSE,
        Error::TooManySockets => ENOBUFS,
        Error::BadSocket => EBADF,
        Error::Closed => EPIPE,
        Error::InvalidState => EBADFD,
        Error::NoEntropy => ENOTSUP,
        _ => EIO,
    }
}

/// Sends one echo request and waits for the outcome: the round-trip time in milliseconds, or a
/// negative errno. Waits like the socket calls do (see `wait_net`); the stack times the request
/// out itself, the deadline here is a backstop. Gives up with EINTR if the calling process is
/// killed meanwhile.
pub fn ping(ip: Ipv4, timeout_ms: u64) -> Result<u64, i64> {
    let seq = with_net(|g| {
        let n = g.as_mut().ok_or(ENODEV)?;
        n.stack.ping(uptime_ms(), ip, timeout_ms).map_err(errno)
    })?;
    let deadline = Some(sched::deadline_after_ms(timeout_ms + 1000));
    let r = wait_net(deadline, |n| match n.stack.take_ping(seq) {
        Completion::Done(r) => r.map(|ok| Some(ok.rtt_ms)).map_err(errno),
        Completion::Pending => Ok(None),
        Completion::Gone => Err(EIO),
    });
    if r.is_err() {
        // timed out or killed: free the slot for the next caller
        with_net(|g| {
            if let Some(n) = g {
                n.stack.cancel_ping(seq);
            }
        });
    }
    r
}

/// Resolves a name (kernel self-test only): waits at most `cap_ms`.
fn resolve(name: &str, cap_ms: u64) -> Result<net::dns::Answer, Error> {
    let ticket = with_net(|g| match g {
        Some(n) => n.stack.resolve(uptime_ms(), name),
        None => Err(Error::NotConfigured),
    })?;
    let end = uptime_ms() + cap_ms;
    loop {
        let r = with_net(|g| {
            let n = g.as_mut()?;
            n.pump();
            Some(n.stack.take_dns(ticket))
        });
        if let Some(Completion::Done(r)) = r {
            return r;
        }
        if uptime_ms() >= end {
            with_net(|g| {
                if let Some(n) = g {
                    n.stack.cancel_resolve(ticket);
                }
            });
            return Err(Error::Timeout);
        }
        crate::irq::wait();
    }
}

// ---- sockets ----

/// Runs `f` against the network state (after a pump) until it produces a result, the caller is
/// killed (EINTR) or the deadline passes (ETIMEDOUT). `f` is always tried at least once, so a
/// zero timeout is a poll. Nothing blocks while the network lock is held.
fn wait_net<T>(
    deadline: Option<u64>,
    mut f: impl FnMut(&mut Net) -> Result<Option<T>, i64>,
) -> Result<T, i64> {
    let start = uptime_ms();
    loop {
        let r = with_net(|g| {
            let n = g.as_mut().ok_or(ENODEV)?;
            n.pump();
            f(n)
        });
        match r {
            Ok(Some(v)) => return Ok(v),
            Err(e) => return Err(e),
            Ok(None) => {}
        }
        if sched::killed_user() {
            return Err(EINTR);
        }
        if sched::deadline_passed(deadline) {
            return Err(ETIMEDOUT);
        }
        // spin (yielding) while traffic is likely, sleep a tick once nothing has moved for a while
        if uptime_ms() < start + 50 {
            // a syscall runs with interrupts masked, and a yield with nothing else ready comes
            // straight back: without this window the timer would not tick on this CPU. The kernel's
            // own callers have them unmasked, which without_irq puts back.
            sched::without_irq(sched::preempt_point);
            sched::yield_now();
        } else {
            sched::sleep_ms(1);
        }
    }
}

fn with_tcp<T>(f: impl FnOnce(&mut tcp::Tcp, u64) -> Result<T, Error>) -> Result<T, i64> {
    with_net(|g| {
        let n = g.as_mut().ok_or(ENODEV)?;
        let t = n.stack.tcp().map_err(errno)?;
        f(t, uptime_ms()).map_err(errno)
    })
}

/// Pumps `sock_open` makes when the table is full: a connection closed at both ends over loopback
/// needs a few exchanges of segments before its slots are free.
const CLOSE_ROUNDS: usize = 8;

/// A new unconnected socket.
pub fn sock_open() -> Result<Arc<SockHandle>, i64> {
    let id = with_net(|g| {
        let n = g.as_mut().ok_or(ENODEV)?;
        // a closed capability only leaves a request for the pump, and the caller may have closed
        // sockets just now
        n.pump();
        let mut r = n.stack.tcp().map_err(errno)?.open();
        for _ in 0..CLOSE_ROUNDS {
            if r != Err(Error::TooManySockets) {
                break;
            }
            n.pump();
            r = n.stack.tcp().map_err(errno)?.open();
        }
        r.map_err(errno)
    })?;
    Ok(SockHandle::new(id))
}

pub fn sock_bind(h: &SockHandle, ip: Ipv4, port: u16) -> Result<(), i64> {
    with_tcp(|t, _| t.bind(h.id, ip, port))
}

pub fn sock_listen(h: &SockHandle, backlog: usize) -> Result<(), i64> {
    with_tcp(|t, _| t.listen(h.id, backlog))
}

/// Starts the handshake and waits for it to finish. On a timeout or a kill the connection attempt
/// goes on in the background until the socket is closed (its capability dropped).
pub fn sock_connect(h: &SockHandle, remote: (Ipv4, u16), deadline: Option<u64>) -> Result<(), i64> {
    with_net(|g| {
        let n = g.as_mut().ok_or(ENODEV)?;
        n.stack
            .tcp_connect(h.id, uptime_ms(), remote)
            .map_err(errno)
    })?;
    wait_net(deadline, |n| {
        let st = n.stack.tcp().map_err(errno)?.status(h.id).map_err(errno)?;
        if let Some(e) = st.error {
            return Err(errno(e));
        }
        match st.state {
            State::Established | State::CloseWait => Ok(Some(())),
            State::Closed => Err(ECONNRESET),
            _ => Ok(None),
        }
    })
}

/// Waits for a finished connection on a listener.
pub fn sock_accept(
    h: &SockHandle,
    deadline: Option<u64>,
) -> Result<(Arc<SockHandle>, (Ipv4, u16)), i64> {
    wait_net(deadline, |n| {
        match n.stack.tcp().map_err(errno)?.accept(h.id) {
            Ok((id, peer)) => Ok(Some((SockHandle::new(id), peer))),
            Err(Error::WouldBlock) => Ok(None),
            Err(e) => Err(errno(e)),
        }
    })
}

/// Queues at least one byte (a partial write is normal) and returns how many were taken.
pub fn sock_send(h: &SockHandle, data: &[u8], deadline: Option<u64>) -> Result<usize, i64> {
    wait_net(deadline, |n| {
        match n.stack.tcp().map_err(errno)?.send(h.id, data) {
            Ok(k) => Ok(Some(k)),
            Err(Error::WouldBlock) => Ok(None),
            Err(e) => Err(errno(e)),
        }
    })
}

/// Reads at least one byte, or returns 0 at the end of the stream.
pub fn sock_recv(h: &SockHandle, out: &mut [u8], deadline: Option<u64>) -> Result<usize, i64> {
    wait_net(deadline, |n| {
        match n.stack.tcp().map_err(errno)?.recv(h.id, out) {
            Ok(k) => Ok(Some(k)),
            Err(Error::WouldBlock) => Ok(None),
            Err(e) => Err(errno(e)),
        }
    })
}

pub fn sock_shutdown(h: &SockHandle) -> Result<(), i64> {
    with_tcp(|t, _| t.shutdown_write(h.id))
}

/// Resolves a host name through the DHCP-provided DNS server.
pub fn sock_resolve(name: &str, deadline: Option<u64>) -> Result<Ipv4, i64> {
    // the answer is collected by ticket: another caller's query can neither supply nor cancel it
    let ticket = with_net(|g| {
        let n = g.as_mut().ok_or(ENODEV)?;
        if n.nic.is_none() {
            return Err(ENODEV);
        }
        n.stack.resolve(uptime_ms(), name).map_err(errno)
    })?;
    let r = wait_net(deadline, |n| match n.stack.take_dns(ticket) {
        Completion::Done(r) => r.map(|a| Some(a.addr)).map_err(errno),
        Completion::Pending => Ok(None),
        Completion::Gone => Err(EIO),
    });
    if r.is_err() {
        // timed out or killed: free the resolver for the next caller
        with_net(|g| {
            if let Some(n) = g {
                n.stack.cancel_resolve(ticket);
            }
        });
    }
    r
}

/// Runs embedded programs and waits until `exits` more of them (counting the children they spawn)
/// have exited with status 0 and none faulted.
fn run_programs(progs: &[(&str, &[&str])], exits: u32, within_ms: u64) {
    let ok = crate::syscall::EXITS_OK.load(Ordering::Relaxed);
    let faults = crate::syscall::USER_FAULTS.load(Ordering::Relaxed);
    for (name, args) in progs {
        crate::proc::spawn_program_args(name, args).unwrap_or_else(|e| panic!("spawn {name}: {e}"));
    }
    let t0 = uptime_ms();
    while uptime_ms() < t0 + within_ms
        && crate::syscall::EXITS_OK.load(Ordering::Relaxed) < ok + exits
    {
        crate::irq::wait();
    }
    assert_eq!(
        crate::syscall::EXITS_OK.load(Ordering::Relaxed),
        ok + exits,
        "{} did not finish successfully within {within_ms} ms",
        progs[0].0
    );
    assert_eq!(
        crate::syscall::USER_FAULTS.load(Ordering::Relaxed),
        faults,
        "a network program faulted"
    );
}

/// TCP boot tests that need no NIC (loopback): the EL0 tools nc and netcheck (socket API, errors,
/// rights, the net_ok ratchet) and kill-safety of a process blocked in accept.
fn tcp_selftest() {
    // waiting for the network with interrupts masked, as a syscall does, still takes timer ticks
    let ticks = crate::irq::ticks();
    let waited: Result<(), i64> = sched::without_irq(|| {
        let start = uptime_ms();
        wait_net(None, |_| Ok((uptime_ms() >= start + 45).then_some(())))
    });
    assert_eq!(waited, Ok(()));
    assert!(
        crate::irq::ticks() >= ticks + 2,
        "a wait for the network held off the timer interrupt"
    );
    let enabled = with_net(|g| g.as_ref().is_some_and(|n| n.stack.tcp_enabled()));
    if !enabled {
        // fail closed: the socket calls must refuse with an explicit error, not fall back
        run_programs(&[("netcheck", &["disabled"])], 1, 5000);
        crate::println!(
            "selftest: tcp SKIPPED: no entropy source (attach -device virtio-rng-device); sockets refuse with ENOTSUP"
        );
        return;
    }
    // nc as server and client over loopback, both started from EL0
    run_programs(
        &[
            ("nc", &["-l", "7001"]),
            ("nc", &["127.0.0.1", "7001", "hello", "tcp"]),
        ],
        2,
        15_000,
    );
    // the socket API, its error codes, capability rights and the net_ok ratchet (two children)
    run_programs(&[("netcheck", &["all"])], 3, 30_000);
    // the earlier processes release their sockets as they are reaped, just after their exit status
    let t = uptime_ms();
    while uptime_ms() < t + 2000 && live_sockets() != 0 {
        crate::irq::wait();
    }
    assert_eq!(
        live_sockets(),
        0,
        "socket capabilities leaked by the earlier tests"
    );
    // kill safety: a process blocked in accept is killed; its listener must be closed and freed
    crate::proc::spawn_program_args("netcheck", &["block-accept"]).expect("spawn netcheck");
    let t0 = uptime_ms();
    while uptime_ms() < t0 + 5000 && live_sockets() == 0 {
        crate::irq::wait();
    }
    assert_eq!(live_sockets(), 1, "block-accept never created its listener");
    let (id, ..) = sched::snapshot()
        .into_iter()
        .find(|(_, n, ..)| n == "netcheck")
        .expect("netcheck is running");
    crate::irq::wait();
    assert!(sched::kill(id), "kill netcheck");
    crate::wait_gone(id);
    let t1 = uptime_ms();
    while uptime_ms() < t1 + 2000 && live_sockets() != 0 {
        crate::irq::wait();
    }
    assert_eq!(live_sockets(), 0, "socket capability leaked after kill");
    let open = with_net(|g| g.as_ref().map_or(0, |n| n.in_use()));
    // connections of the earlier tests may still be in TIME-WAIT (4 s); a killed process must
    // leave nothing of its own: the listener was in Listen state, which frees at once
    crate::println!(
        "selftest: tcp OK (loopback nc, socket API, errors, rights, net_ok ratchet, kill-safe; {open} slot(s) still lingering)"
    );
}

impl Net {
    fn in_use(&self) -> usize {
        self.stack.tcp_in_use()
    }
}

/// Boot self-test: the loopback TCP tests (no NIC needed), then, with a NIC, DHCP, ARP, ICMP echo,
/// a DNS query (informational), the EL0 `ping` tool and an HTTP fetch from the host. Prints SKIPPED,
/// not OK, when no NIC is attached; ktest accepts that only with KTEST_NO_NET=1.
pub fn selftest() {
    let nic = match Nic::init() {
        Ok(n) => Some(n),
        Err(InitError::NoDevice) => {
            crate::println!(
                "selftest: virtio-net SKIPPED: no virtio-net device attached (use -device virtio-net-device)"
            );
            None
        }
        Err(e) => panic!("virtio-net: device present but init failed: {e:?}"),
    };
    let have_nic = nic.is_some();
    start(nic);
    sched::spawn("netd", netd, 0).expect("spawn netd");
    tcp_selftest();
    if !have_nic {
        crate::println!("selftest: net http SKIPPED: no NIC, no host to fetch from");
        return;
    }
    let t0 = uptime_ms();
    while uptime_ms() < t0 + 10_000 && info().is_err() {
        pump();
        crate::irq::wait();
    }
    let i = info().unwrap_or_else(|e| panic!("virtio-net: no DHCP lease after 10 s (errno {e})"));
    let gw = i.gateway.expect("DHCP lease without a gateway");
    crate::println!(
        "selftest: net DHCP OK (ip {} mask {} gateway {} dns {} mac {})",
        Ip(i.ip),
        Ip(i.mask),
        Ip(gw),
        i.dns
            .map_or_else(|| "none".into(), |d| alloc::format!("{}", Ip(d))),
        Mac(i.mac)
    );
    let rtt =
        ping(gw, 2000).unwrap_or_else(|e| panic!("virtio-net: ping {} failed (errno {e})", Ip(gw)));
    crate::println!(
        "selftest: net ICMP OK (kernel ping {} replied in {rtt} ms)",
        Ip(gw)
    );
    // a bad request must be refused, not sent
    assert_eq!(ping([0; 4], 100), Err(EINVAL));
    // DNS goes to the host's resolver through QEMU: the answer depends on the host, so it is reported, not asserted
    match resolve("example.com", 4000) {
        Ok(a) => crate::println!(
            "selftest: net DNS answered example.com = {} (ttl {} s)",
            Ip(a.addr),
            a.ttl
        ),
        Err(Error::NoEntropy) => crate::println!("selftest: net DNS disabled: no entropy source"),
        Err(e) => {
            crate::println!("selftest: net DNS no address for example.com: {e:?} (host resolver)")
        }
    }
    // the EL0 ping tool, through the syscalls
    run_programs(&[("ping", &[])], 1, 15_000);
    crate::println!("selftest: virtio-net OK (DHCP, ARP, ICMP echo from kernel and EL0)");
    http_selftest(gw);
}

/// Fetches a file from a server the test script started on the host (reachable through slirp at the
/// gateway address). The script passes the port through fw_cfg; without it the test says SKIPPED.
fn http_selftest(gw: Ipv4) {
    let mut port = [0u8; 8];
    let Some(n) = crate::fwcfg::read_file("opt/ferrite/http-port", &mut port) else {
        crate::println!(
            "selftest: net http SKIPPED: no host server announced (fw_cfg opt/ferrite/http-port)"
        );
        return;
    };
    let port = core::str::from_utf8(&port[..n])
        .ok()
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| panic!("fw_cfg opt/ferrite/http-port is not a port number"));
    let url = alloc::format!("http://{}:{port}/blob.bin", Ip(gw));
    run_programs(&[("wget", &[url.as_str()])], 1, 60_000);
    crate::println!("selftest: net http OK (wget through slirp)");
    https_selftest(gw);
}

/// Fetches a file over TLS 1.3 from the host's test server (an Ed25519 certificate, authenticated
/// by its SHA-256 pin, which the script passes through fw_cfg together with the port). The server
/// is reached by IP, so the TLS host name comes from --sni. Without both fw_cfg entries the test
/// says SKIPPED; a wrong pin, a failed handshake or a wrong byte count fail the boot (the script
/// compares the byte count and CRC-32 that wget prints).
fn https_selftest(gw: Ipv4) {
    let mut port = [0u8; 8];
    let mut pin = [0u8; 64];
    let (Some(np), Some(nh)) = (
        crate::fwcfg::read_file("opt/ferrite/https-port", &mut port),
        crate::fwcfg::read_file("opt/ferrite/https-pin", &mut pin),
    ) else {
        crate::println!(
            "selftest: net https SKIPPED: no host TLS server announced (fw_cfg opt/ferrite/https-port, https-pin)"
        );
        return;
    };
    let port = core::str::from_utf8(&port[..np])
        .ok()
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or_else(|| panic!("fw_cfg opt/ferrite/https-port is not a port number"));
    let pin = core::str::from_utf8(&pin[..nh])
        .ok()
        .map(str::trim)
        .filter(|p| p.len() == 64)
        .unwrap_or_else(|| panic!("fw_cfg opt/ferrite/https-pin is not 64 hex digits"));
    let url = alloc::format!("https://{}:{port}/blob.bin", Ip(gw));
    run_programs(
        &[(
            "wget",
            &["--pin", pin, "--sni", "ferrite.test", url.as_str()],
        )],
        1,
        120_000,
    );
    crate::println!("selftest: net https OK (wget --pin, TLS 1.3 through slirp)");
}

/// Background thread: answers ARP and echo requests, renews the lease, expires cache entries, runs
/// the TCP timers.
extern "C" fn netd(_: usize) {
    loop {
        pump();
        sched::sleep_ms(10);
    }
}
