use kvm::bitmap::{Found, find_run};

/// The definition, bit by bit.
fn naive(bits: &[u64], from: usize, n: usize) -> Option<usize> {
    let total = bits.len() * 64;
    let clear = |i: usize| bits[i / 64] >> (i % 64) & 1 == 0;
    (from..total.saturating_sub(n - 1)).find(|&s| (s..s + n).all(clear))
}

#[test]
fn agrees_with_a_bit_by_bit_search() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..4000 {
        let mut bits = [0u64; 6];
        for w in bits.iter_mut() {
            *w = match next() % 5 {
                0 => 0,
                1 => !0,
                2 => next(),
                3 => next() | next() | next(),
                _ => next() & next() & next(),
            };
        }
        let from = next() as usize % (6 * 64 + 1);
        for n in [1, 2, 3, 4, 17, 63, 64, 65, 130] {
            let got = find_run(&bits, from, n);
            assert_eq!(
                got.run,
                naive(&bits, from, n),
                "round {round} from {from} n {n}"
            );
            let first = naive(&bits, from, 1).unwrap_or(6 * 64);
            if got.run.is_some() || first == 6 * 64 {
                assert_eq!(got.first_clear, first, "round {round} from {from} n {n}");
            }
        }
    }
}

#[test]
fn a_full_bitmap_has_nothing() {
    assert_eq!(
        find_run(&[!0; 4], 0, 1),
        Found {
            first_clear: 256,
            run: None
        }
    );
}

#[test]
fn runs_cross_word_boundaries() {
    let bits = [!0 >> 3, !0 << 5, 0];
    assert_eq!(find_run(&bits, 0, 8).run, Some(61));
    assert_eq!(find_run(&bits, 0, 9).run, Some(128));
}
