#![allow(dead_code)]
//! A simulated link with a gateway on it (ARP, DHCP, ICMP echo, DNS), driving a [`Stack`].
use super::*;
use net::{Event, Stack, arp, dhcp, dns, eth, icmp, ipv4, udp};

/// What a server accepts: the strict parser, except that source 0.0.0.0 (a DHCP client) is fine.
fn server_side_ip(p: &[u8]) -> (ipv4::Header, &[u8]) {
    if p[12..16] == [0; 4] {
        let mut q = p.to_vec();
        q[12] = 1; // checksum is not rechecked below, so patch it too
        q[10] = 0;
        q[11] = 0;
        let c = net::checksum::checksum(&q[..20]);
        q[10..12].copy_from_slice(&c.to_be_bytes());
        ipv4::parse(&q).expect("the stack sent a malformed IPv4 packet");
        let total = usize::from(u16::from_be_bytes([p[2], p[3]]));
        let h = ipv4::Header {
            src: [0; 4],
            dst: [p[16], p[17], p[18], p[19]],
            proto: p[9],
            ttl: p[8],
            id: 0,
        };
        return (h, &p[20..total]);
    }
    ipv4::parse(p).expect("the stack sent a malformed IPv4 packet")
}

pub struct World {
    pub stack: Stack,
    pub now: u64,
    /// every frame the stack transmitted
    pub sent: Vec<Vec<u8>>,
    pub answer_arp: bool,
    pub answer_ping: bool,
    pub dhcp_server: bool,
    pub dns_answer: Option<[u8; 4]>,
    pub events: Vec<Event>,
    pub dhcp_lease_s: u32,
    /// A TCP peer behind the gateway (any address), when a test wants one.
    pub peer: Option<net::tcp::Tcp>,
}

impl World {
    pub fn new() -> Self {
        World {
            stack: {
                let mut s = Stack::new(US, 42);
                s.seed_rng(std::array::from_fn(|i| (i * 7) as u8)).unwrap();
                s
            },
            now: 0,
            sent: vec![],
            answer_arp: true,
            answer_ping: true,
            dhcp_server: true,
            dns_answer: Some([93, 184, 216, 34]),
            events: vec![],
            dhcp_lease_s: 86400,
            peer: None,
        }
    }

    fn tcp_frame(src: Ipv4, dst: Ipv4, seg: &[u8]) -> Vec<u8> {
        eth_frame(
            US,
            GW_MAC,
            eth::ETHERTYPE_IPV4,
            &ip_packet(src, dst, ipv4::PROTO_TCP, 64, seg),
        )
    }

    fn peer_rx(&mut self, ih: ipv4::Header, body: &[u8]) -> Vec<Vec<u8>> {
        let mut out = vec![];
        let now = self.now;
        let p = self.peer.as_mut().expect("unexpected TCP segment: no peer");
        let _ = p.rx_segment(now, ih.src, ih.dst, body, &mut |s, d, seg| {
            out.push(Self::tcp_frame(s, d, seg));
            Ok(())
        });
        out
    }

    fn poll_peer(&mut self) -> Vec<Vec<u8>> {
        let mut out = vec![];
        let now = self.now;
        if let Some(p) = self.peer.as_mut() {
            p.poll(now, &mut |s, d, seg| {
                out.push(Self::tcp_frame(s, d, seg));
                Ok(())
            });
        }
        out
    }

    fn collect(&mut self) -> Vec<Vec<u8>> {
        let mut out = vec![];
        let now = self.now;
        self.stack.poll(now, &mut |f| out.push(f.to_vec()));
        out
    }

    /// Delivers a frame to the stack and returns what it transmitted in response.
    pub fn deliver(&mut self, frame: &[u8]) -> Vec<Vec<u8>> {
        let mut out = vec![];
        let now = self.now;
        self.stack.rx(now, frame, &mut |f| out.push(f.to_vec()));
        out
    }

    pub fn drain_events(&mut self) {
        while let Some(e) = self.stack.take_event() {
            self.events.push(e);
        }
    }

    /// One tick: poll, let the gateway answer everything, repeat until quiet.
    pub fn step(&mut self) {
        let peer_frames = self.poll_peer();
        let mut pending = self.collect();
        for f in peer_frames {
            pending.extend(self.deliver(&f));
        }
        let mut rounds = 0;
        while !pending.is_empty() {
            rounds += 1;
            assert!(rounds < 20, "frames keep bouncing");
            let mut next = vec![];
            for f in pending {
                self.sent.push(f.clone());
                for r in self.gateway(&f) {
                    next.extend(self.deliver(&r));
                }
            }
            pending = next;
        }
        self.drain_events();
    }

    /// Runs `ms` of simulated time in 10 ms steps.
    pub fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.now < end {
            self.step();
            self.now += 10;
        }
    }

    pub fn gateway_for_test(&mut self, f: &[u8]) -> Vec<Vec<u8>> {
        self.gateway(f)
    }

    /// The peer: answers like QEMU's slirp would.
    fn gateway(&mut self, frame: &[u8]) -> Vec<Vec<u8>> {
        let (h, p) = eth::parse(frame).expect("the stack sent a malformed Ethernet frame");
        match h.ethertype {
            eth::ETHERTYPE_ARP => {
                let a = arp::parse(p).expect("the stack sent a malformed ARP packet");
                if a.op == arp::OP_REQUEST && self.answer_arp && (a.tpa == GW || a.tpa == DNS) {
                    return vec![arp_frame(arp::OP_REPLY, GW_MAC, a.tpa, a.sha, a.spa)];
                }
                vec![]
            }
            eth::ETHERTYPE_IPV4 => {
                let (ih, body) = server_side_ip(p);
                match ih.proto {
                    ipv4::PROTO_ICMP => {
                        let e = icmp::parse(body).expect("malformed ICMP");
                        if !e.reply && self.answer_ping {
                            return vec![icmp_echo_frame(
                                US, GW_MAC, ih.dst, ih.src, true, e.id, e.seq, e.data,
                            )];
                        }
                        vec![]
                    }
                    ipv4::PROTO_UDP => {
                        let (u, d) = udp::parse(body, ih.src, ih.dst).expect("malformed UDP");
                        if u.dst_port == dhcp::SERVER_PORT && self.dhcp_server {
                            return self.dhcp_reply(d);
                        }
                        if u.dst_port == dns::PORT {
                            return self.dns_reply(ih, u, d);
                        }
                        vec![]
                    }
                    ipv4::PROTO_TCP => self.peer_rx(ih, body),
                    p => panic!("unexpected protocol {p}"),
                }
            }
            t => panic!("unexpected ethertype {t:#x}"),
        }
    }

    fn dhcp_reply(&mut self, d: &[u8]) -> Vec<Vec<u8>> {
        let m = dhcp::parse(d).expect("the stack sent a malformed DHCP message");
        assert_eq!(m.chaddr, US);
        let ty = match m.msg_type {
            dhcp::DISCOVER => dhcp::OFFER,
            dhcp::REQUEST => dhcp::ACK,
            t => panic!("unexpected DHCP type {t}"),
        };
        let r = Reply::ack(m.xid)
            .set(53, &[ty])
            .set(51, &self.dhcp_lease_s.to_be_bytes());
        vec![Reply { ty, ..r }.frame()]
    }

    fn dns_reply(&mut self, ih: ipv4::Header, u: udp::Header, d: &[u8]) -> Vec<Vec<u8>> {
        let Some(addr) = self.dns_answer else {
            return vec![];
        };
        let id = u16::from_be_bytes([d[0], d[1]]);
        // recover the name from the question
        let mut name = String::new();
        let mut i = 12;
        while d[i] != 0 {
            let l = d[i] as usize;
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(std::str::from_utf8(&d[i + 1..i + 1 + l]).unwrap());
            i += 1 + l;
        }
        let resp = dns_response(id, 0x8180, &name, &[(PTR_Q, 1, addr.to_vec())]);
        vec![udp_frame(
            US,
            GW_MAC,
            ih.dst,
            ih.src,
            dns::PORT,
            u.src_port,
            &resp,
        )]
    }
}
