//! When a session daemon that ended is started again. The kernel's supervisor does the starting;
//! the decision is here, where host tests can run it.

/// The pause before the first, second, ... restart in a row. After the last, the daemon is left
/// stopped.
pub const DELAYS_MS: [u64; 5] = [500, 1000, 2000, 4000, 8000];
/// A daemon that served this long before it ended starts a new row. The time a daemon takes to
/// get ready does not count: one that hangs until it gives up has not been stable.
pub const STABLE_MS: u64 = 120_000;

#[derive(Debug, Default)]
pub struct Restarts {
    in_a_row: usize,
    /// When the running daemon said it was ready, if it has.
    ready_ms: Option<u64>,
}

impl Restarts {
    pub fn ready(&mut self, now_ms: u64) {
        self.ready_ms = Some(now_ms);
    }

    /// The daemon ended, or could not be started: how long to wait before the next try, or None to
    /// give up.
    pub fn failed(&mut self, now_ms: u64) -> Option<u64> {
        let ready = self.ready_ms.take();
        if ready.is_some_and(|t| now_ms.saturating_sub(t) >= STABLE_MS) {
            self.in_a_row = 0;
        }
        let delay = DELAYS_MS.get(self.in_a_row).copied();
        self.in_a_row = self.in_a_row.saturating_add(1);
        delay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pause_grows_and_then_it_gives_up() {
        let mut r = Restarts::default();
        let mut now = 0;
        for want in DELAYS_MS {
            r.ready(now);
            now += 50;
            assert_eq!(r.failed(now), Some(want));
            now += want;
        }
        r.ready(now);
        assert_eq!(r.failed(now + 50), None);
        assert_eq!(r.failed(now + 60), None);
    }

    #[test]
    fn a_daemon_that_served_for_a_while_starts_a_new_row() {
        let mut r = Restarts::default();
        r.ready(0);
        assert_eq!(r.failed(10), Some(500));
        r.ready(510);
        assert_eq!(r.failed(520), Some(1000));
        r.ready(1520);
        assert_eq!(r.failed(1520 + STABLE_MS), Some(500));
    }

    #[test]
    fn a_daemon_that_never_gets_ready_is_given_up_however_long_it_takes() {
        let mut r = Restarts::default();
        let mut now = 0;
        for want in DELAYS_MS {
            now += 2 * STABLE_MS;
            assert_eq!(r.failed(now), Some(want));
        }
        assert_eq!(r.failed(now + 2 * STABLE_MS), None);
    }

    #[test]
    fn failures_to_start_after_a_long_run_still_back_off() {
        let mut r = Restarts::default();
        r.ready(0);
        let now = 10 * STABLE_MS;
        for (n, want) in DELAYS_MS.into_iter().enumerate() {
            assert_eq!(r.failed(now + n as u64), Some(want));
        }
        assert_eq!(r.failed(now + 100), None);
    }
}
