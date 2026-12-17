//! ARP packets and a bounded neighbour cache.
//!
//! Limits (all explicit): 8 entries; a resolved entry lives [`TTL_MS`]; an unresolved one sends
//! at most [`MAX_REQUESTS`] requests [`RETRY_MS`] apart and is then remembered as failed for
//! [`FAIL_MS`], so a dead address is not asked about in a loop; when the cache is full the
//! resolved entry closest to expiry is evicted, and if every slot holds an unresolved entry new
//! lookups fail with `CacheFull`. Entries are created only for addresses we want to talk to or
//! that ask us a question, never from unsolicited replies. Up to [`MAX_PINNED`] addresses can be
//! pinned (the gateway and the servers the lease names): their entries are never evicted for
//! another address, and they get a slot even when the cache is full of unresolved entries, so
//! forged traffic cannot cut them off. A resolved entry of a pinned address keeps its hardware
//! address until it expires, and after a pinned address has been resolved once a request that
//! claims it is not believed: only an answer to our own request is.
use crate::{Error, Ipv4, Mac};

pub const PACKET_LEN: usize = 28;
pub const OP_REQUEST: u16 = 1;
pub const OP_REPLY: u16 = 2;
pub const CACHE_SIZE: usize = 8;
pub const TTL_MS: u64 = 60_000;
pub const RETRY_MS: u64 = 500;
pub const MAX_REQUESTS: u8 = 3;
pub const FAIL_MS: u64 = 5_000;
pub const MAX_PINNED: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    pub op: u16,
    pub sha: Mac,
    pub spa: Ipv4,
    pub tha: Mac,
    pub tpa: Ipv4,
}

/// Parses an Ethernet/IPv4 ARP packet (extra trailing bytes, i.e. Ethernet padding, are ignored).
/// Hardware type must be 1, protocol type 0x0800, sizes 6 and 4, operation 1 or 2; the sender
/// hardware address must not be a group address and the sender protocol address must not be
/// multicast or broadcast.
pub fn parse(p: &[u8]) -> Result<Packet, Error> {
    if p.len() < PACKET_LEN {
        return Err(Error::Truncated);
    }
    if p[0..2] != [0, 1] || p[2..4] != [8, 0] || p[4] != 6 || p[5] != 4 {
        return Err(Error::Unsupported);
    }
    let op = u16::from_be_bytes([p[6], p[7]]);
    if op != OP_REQUEST && op != OP_REPLY {
        return Err(Error::Unsupported);
    }
    let pk = Packet {
        op,
        sha: [p[8], p[9], p[10], p[11], p[12], p[13]],
        spa: [p[14], p[15], p[16], p[17]],
        tha: [p[18], p[19], p[20], p[21], p[22], p[23]],
        tpa: [p[24], p[25], p[26], p[27]],
    };
    if pk.sha[0] & 1 != 0 || crate::ipv4::is_multicast(pk.spa) || pk.spa == crate::IP_BROADCAST {
        return Err(Error::BadAddress);
    }
    Ok(pk)
}

pub fn emit(buf: &mut [u8], p: &Packet) -> Result<usize, Error> {
    let b = buf.get_mut(..PACKET_LEN).ok_or(Error::NoSpace)?;
    b[0..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, (p.op >> 8) as u8, p.op as u8]);
    b[8..14].copy_from_slice(&p.sha);
    b[14..18].copy_from_slice(&p.spa);
    b[18..24].copy_from_slice(&p.tha);
    b[24..28].copy_from_slice(&p.tpa);
    Ok(PACKET_LEN)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Free,
    Incomplete { requests: u8, next_at: u64 },
    Resolved { mac: Mac, expires: u64 },
    Failed { until: u64 },
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    ip: Ipv4,
    slot: Slot,
}

/// Result of [`Cache::lookup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    Hit(Mac),
    /// A request is (or will be) outstanding; call again later.
    Pending,
    /// Resolution failed recently.
    Failed,
}

/// What [`Cache::poll`] wants done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Broadcast an ARP request for this address.
    Request(Ipv4),
    /// This address did not answer after [`MAX_REQUESTS`] requests.
    GaveUp(Ipv4),
}

pub struct Cache {
    e: [Entry; CACHE_SIZE],
    pinned: [Option<Ipv4>; MAX_PINNED],
    /// `known[i]`: `pinned[i]` has been resolved since it was pinned.
    known: [bool; MAX_PINNED],
}

impl Default for Cache {
    fn default() -> Self {
        Self::new()
    }
}

impl Cache {
    pub const fn new() -> Self {
        Cache {
            e: [Entry {
                ip: [0; 4],
                slot: Slot::Free,
            }; CACHE_SIZE],
            pinned: [None; MAX_PINNED],
            known: [false; MAX_PINNED],
        }
    }

    /// Sets the addresses whose entries are protected from eviction, replacing the previous set.
    pub fn pin(&mut self, addrs: [Option<Ipv4>; MAX_PINNED]) {
        let mut known = [false; MAX_PINNED];
        for (k, a) in known.iter_mut().zip(&addrs) {
            *k = a.is_some_and(|ip| self.is_known(ip));
        }
        self.pinned = addrs;
        self.known = known;
    }

    fn is_known(&self, ip: Ipv4) -> bool {
        self.pinned
            .iter()
            .zip(&self.known)
            .any(|(p, k)| *k && *p == Some(ip))
    }

    /// Whether `ip` is one of the pinned addresses.
    pub fn is_pinned(&self, ip: Ipv4) -> bool {
        self.pinned.contains(&Some(ip))
    }

    /// The resolved hardware address of `ip`, if there is one. Never creates an entry.
    pub fn peek(&self, ip: Ipv4, now: u64) -> Option<Mac> {
        match self.e[self.find(ip)?].slot {
            Slot::Resolved { mac, expires } if expires > now => Some(mac),
            _ => None,
        }
    }

    fn expire(&mut self, now: u64) {
        for e in &mut self.e {
            match e.slot {
                Slot::Resolved { expires, .. } if expires <= now => e.slot = Slot::Free,
                Slot::Failed { until } if until <= now => e.slot = Slot::Free,
                _ => {}
            }
        }
    }

    fn find(&self, ip: Ipv4) -> Option<usize> {
        self.e
            .iter()
            .position(|e| e.slot != Slot::Free && e.ip == ip)
    }

    /// Slot for a new entry for `ip`: a free one, or the resolved or failed entry closest to
    /// expiry that is not pinned. An unresolved entry is given up only for a pinned address.
    fn victim(&self, ip: Ipv4) -> Option<usize> {
        if let Some(i) = self.e.iter().position(|e| e.slot == Slot::Free) {
            return Some(i);
        }
        let others = || {
            self.e
                .iter()
                .enumerate()
                .filter(|(_, e)| !self.is_pinned(e.ip))
        };
        let settled = others()
            .filter_map(|(i, e)| match e.slot {
                Slot::Resolved { expires, .. } => Some((expires, i)),
                Slot::Failed { until } => Some((until, i)),
                _ => None,
            })
            .min()
            .map(|(_, i)| i);
        settled.or_else(|| {
            if !self.is_pinned(ip) {
                return None;
            }
            others().next().map(|(i, _)| i)
        })
    }

    pub fn lookup(&mut self, ip: Ipv4, now: u64) -> Result<Lookup, Error> {
        self.expire(now);
        if let Some(i) = self.find(ip) {
            return Ok(match self.e[i].slot {
                Slot::Resolved { mac, .. } => Lookup::Hit(mac),
                Slot::Failed { .. } => Lookup::Failed,
                _ => Lookup::Pending,
            });
        }
        let i = self.victim(ip).ok_or(Error::CacheFull)?;
        self.e[i] = Entry {
            ip,
            slot: Slot::Incomplete {
                requests: 0,
                next_at: now,
            },
        };
        Ok(Lookup::Pending)
    }

    /// Records a mapping learned from a reply to our request, or from a peer that asked about us
    /// (`create`). Without `create` only an existing entry is refreshed.
    pub fn learn(&mut self, ip: Ipv4, mac: Mac, now: u64, create: bool) {
        self.expire(now);
        let slot = Slot::Resolved {
            mac,
            expires: now + TTL_MS,
        };
        let stored = if let Some(i) = self.find(ip) {
            if let Slot::Resolved { mac: have, .. } = self.e[i].slot
                && have != mac
                && self.is_pinned(ip)
            {
                return;
            }
            self.e[i].slot = slot;
            true
        } else if create && let Some(i) = self.victim(ip) {
            self.e[i] = Entry { ip, slot };
            true
        } else {
            false
        };
        if stored {
            for (p, k) in self.pinned.iter().zip(&mut self.known) {
                *k |= *p == Some(ip);
            }
        }
    }

    /// Records what an ARP request says about its sender.
    pub fn learn_request(&mut self, ip: Ipv4, mac: Mac, now: u64, to_us: bool) {
        self.expire(now);
        let resolved = self
            .find(ip)
            .is_some_and(|i| matches!(self.e[i].slot, Slot::Resolved { .. }));
        if self.is_known(ip) && !resolved {
            return;
        }
        self.learn(ip, mac, now, to_us);
    }

    /// Next ARP work item, if any. Call repeatedly until it returns `None`.
    pub fn poll(&mut self, now: u64) -> Option<Due> {
        self.expire(now);
        for e in &mut self.e {
            if let Slot::Incomplete { requests, next_at } = e.slot
                && next_at <= now
            {
                if requests >= MAX_REQUESTS {
                    e.slot = Slot::Failed {
                        until: now + FAIL_MS,
                    };
                    return Some(Due::GaveUp(e.ip));
                }
                e.slot = Slot::Incomplete {
                    requests: requests + 1,
                    next_at: now + RETRY_MS,
                };
                return Some(Due::Request(e.ip));
            }
        }
        None
    }

    /// Forgets everything, pins included (the interface address changed).
    pub fn clear(&mut self) {
        *self = Self::new();
    }

    /// Number of non-free entries (for tests and diagnostics).
    pub fn len(&self) -> usize {
        self.e.iter().filter(|e| e.slot != Slot::Free).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
