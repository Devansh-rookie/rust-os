//! Search in a frame bitmap (one bit per frame, 1 = used), a word at a time.

/// What [find_run] found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Found {
    /// Lowest clear bit at or after the starting index, or the number of bits if there is none:
    /// everything before it is used, so it is where the next search can start.
    pub first_clear: usize,
    /// First bit of the lowest run of the requested length, if there is one.
    pub run: Option<usize>,
}

/// Finds the lowest run of `n` (at least 1) clear bits of `bits` that starts at or after `from`.
/// Words that are entirely used are skipped with one comparison.
pub fn find_run(bits: &[u64], from: usize, n: usize) -> Found {
    let total = bits.len() * 64;
    let mut first_clear = None;
    let mut run = 0;
    let mut i = from.min(total);
    while i < total {
        let word = bits[i / 64];
        let shift = i % 64;
        // used bits from i to the end of the word
        let used = ((word >> shift).trailing_ones() as usize).min(64 - shift);
        if used > 0 {
            run = 0;
            i += used;
            continue;
        }
        first_clear.get_or_insert(i);
        let clear = ((word >> shift).trailing_zeros() as usize).min(64 - shift);
        if run + clear >= n {
            return Found {
                first_clear: first_clear.unwrap_or(i),
                run: Some(i - run),
            };
        }
        run += clear;
        i += clear;
    }
    Found {
        first_clear: first_clear.unwrap_or(total),
        run: None,
    }
}
