//! The file service: receives requests on its bootstrap endpoint (handle 0), tells clients apart by
//! the badge of the capability they used, and answers over each client's reply endpoint.
//!
//! Who a client acts as is not up to the client: a badge acts as the user it was bound to over the
//! control channel, which is the unbadged send capability (badge 0) that only the creator of the
//! endpoint holds, and passes on to the login authority. A badge nobody bound gets EACCES from its
//! first request and nothing else; there is no default user. Binding, unbinding and the rules
//! around them are in fsserver (host-tested); this program only moves messages. All filesystem
//! logic is in fsproto::server (host-tested); this program only moves messages, capabilities and
//! shared memory.
//!
//! With `--disk` the tree is kept on the block device (see the `persist` crate): a blank disk is
//! formatted, a valid one is mounted and checked, anything else is a fatal error with the reason
//! printed, and every request that changes the tree is saved before it is answered. Without
//! `--disk` the tree lives in memory only. If `--disk` is given on a machine with no block device
//! the service says so and runs in memory.
#![no_std]
#![no_main]

extern crate alloc;

use core::ptr::{read_volatile, write_volatile};
use ffs::{BLOCK_SIZE, BlockDevice, IoError};
use fsproto::wire::*;
use fsserver::{BindPolicy, Buf, MAX_SESSIONS, Outbox, Sent, Server};
use linked_list_allocator::LockedHeap;
use persist::{OpenError, Origin, Store};
use userland::*;

/// The tree (up to FS_CAPACITY), a copy of it while it is encoded or decoded, and the filesystem's buffers.
const HEAP_SIZE: usize = 6 * 1024 * 1024;
const FS_CAPACITY: usize = 1024 * 1024;
/// Address-space spacing of the per-session shared buffers (BUF_SIZE rounded up generously).
const SLOT_STRIDE: u64 = 0x1_0000;
/// How long a client has to take a reply before it is treated as dead: as long as the client itself
/// waits for it, so one that is alive but slow to get to its receive is not dropped. Nobody waits
/// for a session's client in the meantime (see [Outbox]).
const REPLY_TIMEOUT_MS: u64 = CALL_TIMEOUT_MS;
/// Refusals of unbound badges that can be waiting to be taken at once; further ones are dropped.
const MAX_REFUSALS: usize = 4;

/// What the control channel (badge 0) may bind. Today vfsd has exactly one control channel, held by
/// whoever created the endpoint and passed on to authd and the installer, so it is unrestricted.
/// Narrower channels (appd: [BindPolicy::APP]; authd: [BindPolicy::SYSTEM]) need the kernel to hand
/// out more than one control badge; until then this constant is the single place that decides.
const CONTROL_POLICY: BindPolicy = BindPolicy::UNRESTRICTED;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

/// A client's transfer buffer in shared memory. Accessed with volatile reads and writes: the client
/// can modify it at any time, so it is never exposed as a Rust slice.
struct ShmBuf {
    base: *mut u8,
}

impl Buf for ShmBuf {
    fn len(&self) -> usize {
        BUF_SIZE
    }
    fn copy_out(&self, off: usize, dst: &mut [u8]) {
        assert!(off + dst.len() <= BUF_SIZE);
        for (i, d) in dst.iter_mut().enumerate() {
            // SAFETY: base..base+BUF_SIZE is the mapped buffer (checked above).
            *d = unsafe { read_volatile(self.base.add(off + i)) };
        }
    }
    fn copy_in(&mut self, off: usize, src: &[u8]) {
        assert!(off + src.len() <= BUF_SIZE);
        for (i, s) in src.iter().enumerate() {
            // SAFETY: as above; the shared object was mapped writable.
            unsafe { write_volatile(self.base.add(off + i), *s) };
        }
    }
}

/// The disk behind the block-device system calls, one 4 KiB filesystem block at a time.
struct KernelDisk {
    blocks: u64,
}

impl BlockDevice for KernelDisk {
    fn block_count(&self) -> u64 {
        self.blocks
    }
    fn read_block(&mut self, block: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), IoError> {
        if block >= self.blocks {
            return Err(IoError::OutOfRange);
        }
        match blk_read(block, buf) {
            0 => Ok(()),
            _ => Err(IoError::Device),
        }
    }
    fn write_block(&mut self, block: u64, buf: &[u8; BLOCK_SIZE]) -> Result<(), IoError> {
        if block >= self.blocks {
            return Err(IoError::OutOfRange);
        }
        match blk_write(block, buf) {
            0 => Ok(()),
            _ => Err(IoError::Device),
        }
    }
    fn flush(&mut self) -> Result<(), IoError> {
        match blk_flush() {
            0 => Ok(()),
            _ => Err(IoError::Device),
        }
    }
}

fn fatal(what: &str) -> ! {
    print(what);
    exit(1)
}

/// Brings the disk up as the policy in `persist` says. Returns None when the machine has no block
/// device (said out loud); every other problem is fatal and nothing is written to a disk that
/// failed verification.
fn open_disk(server: &mut Server) -> Option<Store<KernelDisk>> {
    let blocks = blk_open();
    if blocks == ENODEV {
        print("vfsd: no block device: files live in memory only and are lost at power off\n");
        return None;
    }
    if blocks <= 0 {
        fatal(&alloc::format!(
            "vfsd: cannot claim the disk (error {blocks})\n"
        ));
    }
    let disk = KernelDisk {
        blocks: blocks as u64,
    };
    match Store::open(disk, FS_CAPACITY) {
        Ok(o) => {
            match o.origin {
                Origin::Formatted => print(&alloc::format!(
                    "vfsd: formatted a blank disk ({blocks} blocks of 4096 bytes)\n"
                )),
                Origin::Mounted => print(&alloc::format!(
                    "vfsd: mounted the disk: journal replayed if needed, filesystem check clean, snapshot {} ({} bytes of files)\n",
                    o.store.generation(),
                    o.vfs.used_bytes()
                )),
            }
            if !o.found_snapshot && o.origin == Origin::Mounted {
                print("vfsd: the disk holds a filesystem but no saved tree: starting empty\n");
            }
            *server.vfs_mut() = o.vfs;
            Some(o.store)
        }
        Err(e) => {
            let why = match e {
                OpenError::NotBlank { block } => alloc::format!(
                    "block 0 is empty but block {block} is not: this disk holds data or is damaged, it is NOT being formatted"
                ),
                OpenError::Fsck { issues, first } => {
                    alloc::format!(
                        "the filesystem check found {issues} problem(s), the first is {first:?}"
                    )
                }
                other => alloc::format!("{other:?}"),
            };
            fatal(&alloc::format!(
                "vfsd: FATAL: the disk is not usable and was left untouched: {why}\n"
            ))
        }
    }
}

/// Saves the tree if it has changed (a request that was refused has not changed it); failing to
/// do so is fatal (stopping is better than telling clients that data is safe when it is not).
fn save(store: &mut Store<KernelDisk>, server: &Server) {
    if let Err(e) = store.commit_if_changed(server.vfs()) {
        print(&alloc::format!(
            "vfsd: FATAL: cannot save the tree to the disk: {e:?}\n"
        ));
        exit(3);
    }
}

#[derive(Clone, Copy)]
struct Link {
    /// Send capability for answering this client (-1 = none yet).
    reply: i64,
    base: Option<*mut u8>,
    /// The slot's address range holds a mapping (it is unmapped when the session ends, so the slot
    /// can be used again).
    mapped: bool,
}

/// An answer its client has not taken yet.
struct Owed {
    /// The capability to answer on. A session's belongs to its [Link]; a refusal's belongs to this.
    to: i64,
    reply: Reply,
    /// The capability handed over with the reply (Delegate), closed once the answer is settled.
    xfer: u64,
    badge: u64,
    /// The session this answer delegates, revoked if the answer is never taken.
    delegated: Option<u64>,
}

/// Answers on the control channel, waiting for the (trusted) client to take it.
fn send_reply(reply: i64, r: &Reply) -> bool {
    let mut m = [0u8; MAX_MSG];
    let Ok(n) = r.encode(&mut m) else {
        return false;
    };
    send_timeout(reply as u64, &m[..n], NO_CAP, REPLY_TIMEOUT_MS) == 0
}

/// One attempt to hand a client its answer, with the capability that goes with it. A timeout of 0
/// waits one clock tick at most.
fn try_reply(o: &Owed) -> Sent {
    let mut m = [0u8; MAX_MSG];
    let Ok(n) = o.reply.encode(&mut m) else {
        return Sent::Gone;
    };
    match send_timeout(o.to as u64, &m[..n], o.xfer, 0) {
        0 => Sent::Taken,
        ETIMEDOUT => Sent::Waiting,
        _ => Sent::Gone,
    }
}

/// What follows once an answer has been taken or given up on.
fn settle(
    server: &mut Server,
    links: &mut [Link; MAX_SESSIONS],
    outbox: &mut Outbox<Owed>,
    key: usize,
    o: Owed,
    // what the last attempt to hand the answer over came to; nothing is sent from here
    outcome: Sent,
) {
    if key >= MAX_SESSIONS {
        cap_close(o.to as u64); // a refusal: there is no session behind it
        return;
    }
    if outcome != Sent::Taken {
        // the client is gone or stuck: forget it and release what it held open
        print(if outcome == Sent::Gone {
            "vfsd: client exited before taking its answer, dropping session\n"
        } else {
            "vfsd: client unresponsive, dropping session\n"
        });
        if let Some(child) = o.delegated {
            let _ = server.revoke(o.badge, child);
        }
        release(server, links, outbox, key, o.badge);
    }
    if o.xfer != NO_CAP {
        cap_close(o.xfer);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.lock().init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE) };
    let want_disk = match args(ptr, len) {
        Ok(a) if a.is_empty() => false,
        Ok(a) if a.len() == 1 && a.get(0) == Some("--disk") => true,
        _ => {
            print("usage: vfsd [--disk]\n");
            exit(2)
        }
    };
    let mut server = Server::new(FS_CAPACITY);
    let mut store = if want_disk {
        open_disk(&mut server)
    } else {
        None
    };
    // what clients know files by (Ident) is not saved, and a client can outlive this process: the
    // numbers of this run start above anything an earlier run of this boot can have handed out
    server.vfs_mut().set_id_base((uptime_ms() + 1) << 32);
    let mut links = [Link {
        reply: -1,
        base: None,
        mapped: false,
    }; MAX_SESSIONS];
    print("vfsd: serving\n");
    // the control channel's reply endpoint (-1 = not attached)
    let mut ctl_reply: i64 = -1;
    let mut outbox: Outbox<Owed> = Outbox::new();
    let mut buf = [0u8; 256];
    loop {
        let mut outcome = Sent::Waiting;
        let settled = outbox.turn(uptime_ms(), |o| {
            outcome = try_reply(o);
            outcome
        });
        if let Some((key, o, _)) = settled {
            settle(&mut server, &mut links, &mut outbox, key, o, outcome);
        }
        // with answers still to deliver, only look for a request (one tick at most)
        let wait = if outbox.is_empty() { FOREVER } else { 0 };
        let (n, cap, badge) = recv_full(0, &mut buf, wait);
        if n == ETIMEDOUT {
            continue;
        }
        if n < 0 {
            print("vfsd: receive failed\n");
            exit(1);
        }
        let msg = &buf[..n as usize];
        if badge == 0 {
            control(
                &mut server,
                &mut links,
                &mut outbox,
                &mut ctl_reply,
                msg,
                cap,
            );
            continue;
        }
        let Ok(slot) = server.session_for(badge) else {
            // a badge nobody bound (or too many clients): no session. The only thing a client can
            // be told is the refusal of its attach request, which carries the capability to answer on.
            refuse(&mut outbox, msg, cap, badge);
            continue;
        };
        // long paths are in the session's buffer, if it has one yet
        let window = links[slot].base.map(|base| ShmBuf { base });
        let mut scratch = alloc::vec::Vec::new();
        let window = window.as_ref().map(|w| w as &dyn Buf);
        let req = match fsserver::decode_request(msg, window, &mut scratch) {
            Ok(r) => r,
            Err(_) => {
                if cap >= 0 {
                    cap_close(cap as u64);
                }
                if links[slot].reply >= 0 && outbox.free_key(slot..slot + 1).is_some() {
                    let o = Owed {
                        to: links[slot].reply,
                        reply: Reply::err(EPROTO),
                        xfer: NO_CAP,
                        badge,
                        delegated: None,
                    };
                    match try_reply(&o) {
                        Sent::Waiting => outbox.park(slot, uptime_ms() + REPLY_TIMEOUT_MS, o),
                        sent => settle(&mut server, &mut links, &mut outbox, slot, o, sent),
                    }
                }
                continue;
            }
        };
        if let Some(old) = outbox.take(slot) {
            // a client waits for each answer before it asks again. One that did not has given up
            // on the answer: attaching a new reply endpoint is fine, anything else ends the session.
            let reattach = matches!(req, Request::AttachReply);
            let outcome = if reattach { Sent::Taken } else { Sent::Waiting };
            settle(&mut server, &mut links, &mut outbox, slot, old, outcome);
            if !reattach {
                if cap >= 0 {
                    cap_close(cap as u64);
                }
                continue;
            }
        }
        // whatever this request changes is stamped with the time it was made
        server.vfs_mut().now = clock_secs();
        let mutates = req.mutates();
        let link = &mut links[slot];
        // the capability to hand over with the reply (Delegate), closed here once sent
        let mut xfer = NO_CAP;
        let mut delegated = None;
        let reply = match req {
            Request::Delegate => {
                if cap >= 0 {
                    cap_close(cap as u64);
                }
                if link.reply < 0 {
                    continue;
                }
                match server.delegate(badge) {
                    Ok(child) => {
                        // vfsd's own handle 0 is the unbadged endpoint: derive a send capability for the new badge
                        let c = cap_derive_badged(0, R_SEND | R_GRANT, child);
                        if c < 0 {
                            let _ = server.revoke(badge, child);
                            Reply::err(EMFILE)
                        } else {
                            xfer = c as u64;
                            delegated = Some(child);
                            Reply::new(OK, child, 0)
                        }
                    }
                    Err(e) => Reply::err(e),
                }
            }
            Request::Revoke { badge: child } => {
                if cap >= 0 {
                    cap_close(cap as u64);
                }
                if link.reply < 0 {
                    continue;
                }
                let child_slot = server.slot(child);
                match server.revoke(badge, child) {
                    Ok(()) => {
                        if let Some(s) = child_slot {
                            release_link(&mut links[s], &mut outbox, s);
                        }
                        Reply::new(OK, 0, 0)
                    }
                    Err(e) => Reply::err(e),
                }
            }
            Request::AttachReply => {
                if cap < 0 {
                    continue; // nothing to answer on
                }
                if link.reply >= 0 {
                    cap_close(link.reply as u64);
                }
                link.reply = cap;
                Reply::new(OK, 0, 0)
            }
            Request::AttachShm { pages } => {
                if cap < 0 || link.reply < 0 {
                    if cap >= 0 {
                        cap_close(cap as u64);
                    }
                    continue;
                }
                let va = SHM_BASE + slot as u64 * SLOT_STRIDE;
                let r = if pages as usize != BUF_PAGES {
                    Reply::err(EINVAL)
                } else if link.mapped {
                    Reply::err(EBUSY)
                } else if shm_map_exact(cap as u64, va, BUF_PAGES as u64, true) < 0 {
                    // `pages` is only what the client says: the kernel checks the size of the
                    // object and that the capability allows the replies to be written into it
                    Reply::err(EINVAL)
                } else {
                    link.mapped = true;
                    link.base = Some(va as *mut u8);
                    Reply::new(OK, 0, 0)
                };
                cap_close(cap as u64);
                r
            }
            other => {
                if cap >= 0 {
                    cap_close(cap as u64); // requests carry no capability: do not let clients fill our table
                }
                match (link.reply >= 0, link.base) {
                    (true, Some(base)) => {
                        let r = server.handle(slot, other, &mut ShmBuf { base });
                        match other {
                            Request::Lock { handle, exclusive }
                                if r.status == EAGAIN
                                    && release_dead_holders(
                                        &mut server,
                                        &mut links,
                                        &mut outbox,
                                        (slot, handle, exclusive),
                                    ) =>
                            {
                                server.handle(slot, other, &mut ShmBuf { base })
                            }
                            _ => r,
                        }
                    }
                    (true, None) => Reply::err(EPROTO), // not attached to shared memory yet
                    (false, _) => continue,
                }
            }
        };
        // what changed is on the disk before anyone is told it succeeded
        if mutates && let Some(st) = store.as_mut() {
            save(st, &server);
        }
        let o = Owed {
            to: links[slot].reply,
            reply,
            xfer,
            badge,
            delegated,
        };
        if o.to < 0 {
            if xfer != NO_CAP {
                cap_close(xfer);
            }
            continue;
        }
        match try_reply(&o) {
            Sent::Waiting => outbox.park(slot, uptime_ms() + REPLY_TIMEOUT_MS, o),
            sent => settle(&mut server, &mut links, &mut outbox, slot, o, sent),
        }
    }
}

/// Ends the session in this slot: closes its handles, its reply endpoint and unmaps its window.
fn release(
    server: &mut Server,
    links: &mut [Link; MAX_SESSIONS],
    outbox: &mut Outbox<Owed>,
    slot: usize,
    badge: u64,
) {
    server.close_session(badge);
    release_link(&mut links[slot], outbox, slot);
}

/// A lock was refused: of the sessions holding what is in the way, those whose client has died
/// are ended, which releases their locks. Nobody tells the service that a client was killed, so
/// this is where it is found out. True if a session was ended.
fn release_dead_holders(
    server: &mut Server,
    links: &mut [Link; MAX_SESSIONS],
    outbox: &mut Outbox<Owed>,
    (slot, handle, exclusive): (usize, u32, bool),
) -> bool {
    let mut released = false;
    for holder in server.lock_holders(slot, handle, exclusive) {
        let reply = links[holder].reply;
        if holder != slot && reply >= 0 && peer_dead(reply as u64) == 1 {
            let Some(badge) = server.badge_of(holder) else {
                continue;
            };
            release(server, links, outbox, holder, badge);
            released = true;
        }
    }
    released
}

/// Closes a session slot's reply endpoint and unmaps its shared buffer, so the slot can serve the
/// next client. An answer still owed to the session goes with it.
fn release_link(link: &mut Link, outbox: &mut Outbox<Owed>, slot: usize) {
    if let Some(o) = outbox.take(slot)
        && o.xfer != NO_CAP
    {
        cap_close(o.xfer);
    }
    if link.reply >= 0 {
        cap_close(link.reply as u64);
    }
    link.reply = -1;
    if let Some(base) = link.base.take()
        && shm_unmap(base as u64) < 0
    {
        print("vfsd: cannot unmap a session window\n");
        exit(2);
    }
    link.mapped = false;
}

/// Answers the refusal of an attach request from a badge without a session, and drops anything else.
fn refuse(outbox: &mut Outbox<Owed>, msg: &[u8], cap: i64, badge: u64) {
    if cap < 0 {
        return;
    }
    if matches!(Request::decode(msg), Ok(Request::AttachReply)) {
        let o = Owed {
            to: cap,
            reply: Reply::err(EACCES),
            xfer: NO_CAP,
            badge,
            delegated: None,
        };
        if try_reply(&o) == Sent::Waiting
            && let Some(key) = outbox.free_key(MAX_SESSIONS..MAX_SESSIONS + MAX_REFUSALS)
        {
            outbox.park(key, uptime_ms() + REPLY_TIMEOUT_MS, o);
            return;
        }
    }
    cap_close(cap as u64);
}

/// One message on the control channel (badge 0).
fn control(
    server: &mut Server,
    links: &mut [Link; MAX_SESSIONS],
    outbox: &mut Outbox<Owed>,
    ctl_reply: &mut i64,
    msg: &[u8],
    cap: i64,
) {
    let req = match Request::decode(msg) {
        Ok(r) => r,
        Err(_) => {
            if cap >= 0 {
                cap_close(cap as u64);
            }
            if *ctl_reply >= 0 {
                send_reply(*ctl_reply, &Reply::err(EPROTO));
            }
            return;
        }
    };
    if let Request::AttachReply = req {
        if cap < 0 {
            return;
        }
        if *ctl_reply >= 0 {
            cap_close(*ctl_reply as u64);
        }
        *ctl_reply = cap;
        send_reply(cap, &Reply::new(OK, 0, 0));
        return;
    }
    if cap >= 0 {
        cap_close(cap as u64);
    }
    if *ctl_reply < 0 {
        return; // nothing to answer on
    }
    // the sessions of a badge about to be unbound, and of the sessions it delegated, are released
    // here too (their reply endpoints, their windows)
    let mut ending = alloc::vec::Vec::new();
    if let Request::Unbind { badge } = req {
        ending.extend(server.slot(badge));
        for child in server.delegates_of(badge) {
            ending.extend(server.slot(child));
        }
    }
    let reply = server.control_with(&CONTROL_POLICY, req);
    if reply.status == OK {
        for slot in ending {
            release_link(&mut links[slot], outbox, slot);
        }
    }
    if !send_reply(*ctl_reply, &reply) {
        print("vfsd: control client unresponsive\n");
        cap_close(*ctl_reply as u64);
        *ctl_reply = -1;
    }
}
