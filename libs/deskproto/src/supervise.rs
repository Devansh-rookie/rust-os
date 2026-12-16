//! When a session daemon that ended is started again. The kernel's supervisor does the starting;
//! the decision is here, where host tests can run it.

/// The pause before the first, second, ... restart in a row. After the last, the daemon is left
/// stopped.
pub const DELAYS_MS: [u64; 5] = [500, 1000, 2000, 4000, 8000];
/// A daemon that ran this long before it ended starts a new row.
pub const STABLE_MS: u64 = 120_000;

#[derive(Debug, Default)]
pub struct Restarts {
    in_a_row: usize,
    started_ms: u64,
}

impl Restarts {
    pub fn started(&mut self, now_ms: u64) {
        self.started_ms = now_ms;
    }

    /// The daemon ended, or could not be started: how long to wait before the next try, or None to
    /// give up.
    pub fn failed(&mut self, now_ms: u64) -> Option<u64> {
        if now_ms.saturating_sub(self.started_ms) >= STABLE_MS {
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
            r.started(now);
            now += 50;
            assert_eq!(r.failed(now), Some(want));
            now += want;
        }
        r.started(now);
        assert_eq!(r.failed(now + 50), None);
        assert_eq!(r.failed(now + 60), None);
    }

    #[test]
    fn a_daemon_that_ran_for_a_while_starts_a_new_row() {
        let mut r = Restarts::default();
        r.started(0);
        assert_eq!(r.failed(10), Some(500));
        r.started(510);
        assert_eq!(r.failed(520), Some(1000));
        r.started(1520);
        assert_eq!(r.failed(1520 + STABLE_MS), Some(500));
    }
}
