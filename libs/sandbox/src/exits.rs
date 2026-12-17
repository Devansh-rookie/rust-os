//! Bound on the exit statuses the kernel keeps for parents that have not collected them yet.
//!
//! The bound is per parent: a parent that never calls wait() loses its own oldest records and can
//! never push out another parent's, so a supervisor always learns how its child ended.

/// Uncollected exit statuses kept for one parent.
pub const MAX_PER_PARENT: usize = 64;

/// Decides what to drop before an exit status for `parent` is recorded. `parents` yields the parent
/// of every record held, oldest first; the result is the index of the record to drop, or `None` if
/// there is room.
pub fn evict_for(parents: impl Iterator<Item = u32>, parent: u32) -> Option<usize> {
    let mut oldest = None;
    let mut held = 0;
    for (i, p) in parents.enumerate() {
        if p == parent {
            oldest = oldest.or(Some(i));
            held += 1;
        }
    }
    oldest.filter(|_| held >= MAX_PER_PARENT)
}
