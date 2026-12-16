//! Capabilities and synchronous message passing.
//!
//! A process can only touch kernel objects through handles in its own capability table. Handles are
//! small integers handed out by the kernel; rights can only be reduced when a capability is copied
//! (derived, passed in a message or given to a child at spawn).
//!
//! Lock order: an endpoint lock is always taken before the scheduler lock, never the reverse.
//! Waiting follows the usual condition-variable discipline: the waiter changes its state to Blocked
//! while still holding the endpoint lock, and after every wake-up it re-checks its condition under
//! the lock instead of assuming why it was woken.
//!
//! Peer death: an endpoint remembers the processes that have received on it. Once somebody has, and
//! all of them have exited, senders (waiting or new) get [IpcError::PeerDead] instead of blocking
//! forever. An endpoint nobody has received on yet is not dead (its server may still be starting),
//! and a new receiver (a restarted server) brings a dead one back. This does not depend on who still
//! holds a receive capability, because the creator of a service endpoint usually keeps one.
use crate::mm::uspace::Shm;
use crate::sched;
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};
use spin::Mutex;

pub const R_SEND: u8 = 1;
pub const R_RECV: u8 = 2;
pub const R_GRANT: u8 = 4;
pub const R_MAP: u8 = 8;
pub const R_WRITE: u8 = 16;
/// Socket capability: connect, bind and listen (a socket handed on without it can only move data).
pub const R_CONNECT: u8 = 32;

pub const MAX_MSG: usize = 256;
const MAX_CAPS: usize = 64;

static LIVE_ENDPOINTS: AtomicUsize = AtomicUsize::new(0);

/// Live kernel objects (endpoints, shared memory); both are 0 once every process is gone.
pub fn live_objects() -> (usize, usize) {
    (
        LIVE_ENDPOINTS.load(Ordering::Relaxed),
        crate::mm::uspace::live_shm(),
    )
}

struct Sender {
    id: u32,
    msg: Msg,
}

pub struct Endpoint {
    senders: VecDeque<Sender>,
    receivers: VecDeque<u32>,
    /// Live threads that have received on this endpoint.
    servers: Vec<u32>,
    /// Some thread has received on this endpoint at some time.
    served: bool,
}

impl Endpoint {
    fn peer_dead(&self) -> bool {
        self.served && self.servers.is_empty()
    }
}

/// Called by an exiting thread for every endpoint it received on.
pub fn receiver_gone(ep: &Arc<Mutex<Endpoint>>, id: u32) {
    let d = sched::irq_save();
    let waiting: Vec<u32> = {
        let mut e = ep.lock();
        e.servers.retain(|&s| s != id);
        e.receivers.retain(|&r| r != id);
        if e.peer_dead() {
            e.senders.iter().map(|s| s.id).collect()
        } else {
            Vec::new()
        }
    };
    for sender in waiting {
        sched::wake(sender);
    }
    sched::irq_restore(d);
}

impl Endpoint {
    fn new() -> Endpoint {
        LIVE_ENDPOINTS.fetch_add(1, Ordering::Relaxed);
        Endpoint {
            senders: VecDeque::new(),
            receivers: VecDeque::new(),
            servers: Vec::new(),
            served: false,
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        LIVE_ENDPOINTS.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub enum Obj {
    Endpoint(Arc<Mutex<Endpoint>>),
    Shm(Arc<Shm>),
    /// One end of a byte pipe (see [crate::pipe]).
    Pipe(Arc<crate::pipe::End>),
    /// Standard input or output of the console, as a capability (see [Console]).
    Console(Console),
    /// A TCP socket: dropping the last reference schedules its close (see netdev).
    Socket(Arc<crate::netdev::SockHandle>),
}

/// Which side of the console a capability gives access to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Console {
    /// Reading console input (needs R_RECV).
    In,
    /// Writing console output (needs R_SEND).
    Out,
}

#[derive(Clone)]
pub struct Cap {
    pub obj: Obj,
    pub rights: u8,
    /// Identity stamped by whoever minted this capability; a receiver sees the badge of the
    /// capability a message was sent through, so one endpoint can serve many distinguishable clients.
    pub badge: u64,
}

impl Cap {
    pub fn new_endpoint() -> Cap {
        Cap {
            obj: Obj::Endpoint(Arc::new(Mutex::new(Endpoint::new()))),
            rights: R_SEND | R_RECV | R_GRANT,
            badge: 0,
        }
    }
    /// A copy with at most the given rights (never more than this capability has).
    /// A copy with at most the given rights (never more than this capability has) and, if requested,
    /// a badge. A badge can be set only once: an already badged capability cannot be re-badged.
    pub fn derive(&self, mask: u8, badge: Option<u64>) -> Result<Cap, BadgeError> {
        let badge = match badge {
            None => self.badge,
            Some(_) if self.badge != 0 => return Err(BadgeError::AlreadyBadged),
            Some(0) => return Err(BadgeError::Zero),
            Some(b) => b,
        };
        Ok(Cap {
            obj: self.obj.clone(),
            rights: self.rights & mask,
            badge,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BadgeError {
    AlreadyBadged,
    /// Badge 0 means "unbadged" and cannot be assigned.
    Zero,
}

/// A message in flight: payload, an optional transferred capability and the sender's badge.
pub struct Msg {
    pub data: Vec<u8>,
    pub cap: Option<Cap>,
    pub badge: u64,
}

#[derive(Default)]
pub struct CapTable {
    slots: Vec<Option<Cap>>,
}

impl CapTable {
    pub fn has_free(&self) -> bool {
        self.slots.len() < MAX_CAPS || self.slots.iter().any(|s| s.is_none())
    }
    /// Stores a capability; a full table hands it back (it must not be dropped under the
    /// scheduler lock, see [crate::pipe]).
    pub fn insert(&mut self, cap: Cap) -> Result<usize, Cap> {
        if let Some(i) = self.slots.iter().position(|s| s.is_none()) {
            self.slots[i] = Some(cap);
            return Ok(i);
        }
        if self.slots.len() >= MAX_CAPS {
            return Err(cap);
        }
        self.slots.push(Some(cap));
        Ok(self.slots.len() - 1)
    }
    /// Removes `rights` from every socket capability in the table.
    pub fn strip_socket_rights(&mut self, rights: u8) {
        for c in self.slots.iter_mut().flatten() {
            if matches!(c.obj, Obj::Socket(_)) {
                c.rights &= !rights;
            }
        }
    }
    /// Free slots left.
    pub fn free_slots(&self) -> usize {
        MAX_CAPS - self.slots.iter().filter(|s| s.is_some()).count()
    }
    pub fn get(&self, h: u64) -> Option<&Cap> {
        self.slots.get(usize::try_from(h).ok()?)?.as_ref()
    }
    /// Takes a capability out of the table and gives it to the caller, who drops it outside any lock.
    pub fn remove(&mut self, h: u64) -> Option<Cap> {
        usize::try_from(h)
            .ok()
            .and_then(|i| self.slots.get_mut(i))
            .and_then(Option::take)
    }
}

/// Why a blocking IPC call did not complete.
#[derive(Debug, PartialEq, Eq)]
pub enum IpcError {
    /// The calling thread was killed while waiting; its message (if any) was not delivered.
    Killed,
    /// The deadline passed first; nothing was delivered or received.
    Timeout,
    /// Every process that received on the endpoint has exited; nothing was delivered.
    PeerDead,
}

/// Blocks until a receiver has taken the message (rendezvous).
pub fn send(
    ep: &Arc<Mutex<Endpoint>>,
    me: u32,
    msg: Msg,
    deadline: Option<u64>,
) -> Result<(), IpcError> {
    let d = sched::irq_save();
    let r = send_masked(ep, me, msg, deadline);
    sched::irq_restore(d);
    r
}

fn send_masked(
    ep: &Arc<Mutex<Endpoint>>,
    me: u32,
    mut msg: Msg,
    deadline: Option<u64>,
) -> Result<(), IpcError> {
    let mut e = ep.lock();
    // hand over directly if a receiver is already waiting (skipping receivers that are gone)
    while let Some(r) = e.receivers.pop_front() {
        match sched::deliver(r, msg) {
            Ok(()) => return Ok(()),
            Err(back) => msg = back,
        }
    }
    if e.peer_dead() {
        drop(e);
        drop(msg); // the transferred capability is dropped outside the endpoint lock
        return Err(IpcError::PeerDead);
    }
    e.senders.push_back(Sender { id: me, msg });
    loop {
        sched::set_blocked(deadline); // under the endpoint lock: no wake-up can be lost
        drop(e);
        sched::block();
        e = ep.lock();
        match e.senders.iter().position(|s| s.id == me) {
            None => return Ok(()), // a receiver took the message
            Some(i) if sched::killed_user() => {
                let undelivered = e.senders.remove(i);
                drop(e);
                drop(undelivered);
                return Err(IpcError::Killed);
            }
            Some(i) if e.peer_dead() => {
                let undelivered = e.senders.remove(i);
                drop(e);
                drop(undelivered);
                return Err(IpcError::PeerDead);
            }
            Some(i) if sched::deadline_passed(deadline) => {
                let undelivered = e.senders.remove(i);
                drop(e);
                drop(undelivered);
                return Err(IpcError::Timeout);
            }
            Some(_) => {} // spurious wake-up: wait again
        }
    }
}

/// Blocks until a message arrives. The caller must have checked that a capability slot is free.
pub fn recv(ep: &Arc<Mutex<Endpoint>>, me: u32, deadline: Option<u64>) -> Result<Msg, IpcError> {
    let d = sched::irq_save();
    let r = recv_masked(ep, me, deadline);
    sched::irq_restore(d);
    r
}

fn recv_masked(ep: &Arc<Mutex<Endpoint>>, me: u32, deadline: Option<u64>) -> Result<Msg, IpcError> {
    let mut e = ep.lock();
    if !e.servers.contains(&me) {
        e.servers.push(me);
        e.served = true;
        sched::note_serving(ep);
    }
    loop {
        if let Some(s) = e.senders.pop_front() {
            e.receivers.retain(|&r| r != me);
            drop(e);
            sched::wake(s.id);
            return Ok(s.msg);
        }
        // (Re-)register: a sender that found this thread awake because of an unrelated wake-up
        // (a child exiting, say) skipped it and removed it from the queue, then queued itself.
        if !e.receivers.contains(&me) {
            e.receivers.push_back(me);
        }
        sched::set_blocked(deadline);
        drop(e);
        sched::block();
        e = ep.lock();
        if let Some(m) = sched::take_mailbox() {
            // a sender may have delivered just before we were killed: keep the message
            e.receivers.retain(|&r| r != me);
            return Ok(m);
        }
        if sched::killed_user() {
            e.receivers.retain(|&r| r != me);
            return Err(IpcError::Killed);
        }
        if sched::deadline_passed(deadline) {
            e.receivers.retain(|&r| r != me);
            return Err(IpcError::Timeout);
        }
        // spurious wake-up: look for senders again and make sure we are queued
    }
}
