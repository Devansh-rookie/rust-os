//! Feeds arbitrary bytes to the TCP segment parser and, as segments, to a live engine with an open
//! listener and an established connection.
#![no_main]
use libfuzzer_sys::fuzz_target;
use net::tcp::{Config, LO_STORAGE, Storage, Tcp};

/// One set of buffers for the whole process (leaking a fresh set per input exhausts memory within
/// seconds and is a harness bug, not an engine one). Each input starts from zeroed buffers.
fn buf(slot: usize, n: usize) -> &'static mut [u8] {
    // A plain static, not a thread_local: thread-locals are destroyed before LeakSanitizer scans at
    // exit, and it would then report every one of these buffers as leaked.
    static POOL: std::sync::Mutex<Vec<(usize, usize)>> = std::sync::Mutex::new(Vec::new());
    let (addr, len) = {
        let mut p = POOL.lock().unwrap();
        while p.len() <= slot {
            let b = Box::leak(vec![0u8; n].into_boxed_slice());
            p.push((b.as_mut_ptr() as usize, n));
        }
        p[slot]
    };
    assert_eq!(len, n);
    // SAFETY: the allocation was leaked above, so it lives for the whole process; the fuzzer is
    // single-threaded and every borrow handed out for an earlier input died with that input's
    // `Tcp` (dropped at the end of the closure), so this is the only live reference.
    let s = unsafe { std::slice::from_raw_parts_mut(addr as *mut u8, len) };
    s.fill(0);
    s
}

fuzz_target!(|data: &[u8]| {
    let (a, b) = ([10, 0, 0, 1], [10, 0, 0, 2]);
    let _ = net::tcp_wire::parse(data, a, b);
    let st = Storage {
        rx: std::array::from_fn(|i| buf(i, 2048)),
        tx: std::array::from_fn(|i| buf(8 + i, 2048)),
        lo: buf(16, LO_STORAGE),
    };
    let seed: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
    let mut t = Tcp::new(Config::default(), st, seed).unwrap();
    t.set_local_ip(b);
    if let Ok(l) = t.open() {
        let _ = t.bind(l, [0; 4], 80);
        let _ = t.listen(l, 2);
    }
    let mut out = |s: net::Ipv4, d: net::Ipv4, seg: &[u8]| {
        assert!(net::tcp_wire::parse(seg, s, d).is_ok());
        Ok(())
    };
    // the input is a sequence of segments: a length byte (low 7 bits; bit 7 asks for a repaired
    // checksum, otherwise nearly every input dies in the checksum test), then that many bytes
    let mut rest = data;
    let mut now = 0;
    while let [ctl, tail @ ..] = rest {
        let n = usize::from(ctl & 0x7f).min(tail.len());
        let mut seg = [0u8; 128];
        seg[..n].copy_from_slice(&tail[..n]);
        let seg = &mut seg[..n];
        if ctl & 0x80 != 0 && n >= 18 {
            seg[16..18].fill(0);
            let acc = net::checksum::pseudo_header(a, b, 6, n as u16);
            let c = net::checksum::finish(net::checksum::add(acc, seg));
            seg[16..18].copy_from_slice(&c.to_be_bytes());
        }
        let _ = t.rx_segment(now, a, b, seg, &mut out);
        rest = &tail[n..];
        now += 100;
        t.poll(now, &mut out);
    }
});
