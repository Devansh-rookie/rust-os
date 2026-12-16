use sandbox::exits::{MAX_PER_PARENT, evict_for};

/// Records an exit the way the kernel does.
fn record(table: &mut Vec<(u32, u32)>, parent: u32, child: u32) {
    if let Some(i) = evict_for(table.iter().map(|r| r.0), parent) {
        table.remove(i);
    }
    table.push((parent, child));
}

#[test]
fn a_full_table_never_costs_another_parent_its_status() {
    let mut t = Vec::new();
    record(&mut t, 1, 100);
    // many careless parents fill the table far past any single parent's bound
    for p in 10..20 {
        for c in 0..2 * MAX_PER_PARENT as u32 {
            record(&mut t, p, c);
        }
    }
    record(&mut t, 2, 200);
    assert!(t.contains(&(1, 100)));
    assert!(t.contains(&(2, 200)));
}

#[test]
fn a_parent_loses_its_own_oldest_record() {
    let mut t = vec![(7, 999)];
    for c in 0..MAX_PER_PARENT as u32 + 3 {
        record(&mut t, 3, c);
    }
    let kept: Vec<u32> = t.iter().filter(|r| r.0 == 3).map(|r| r.1).collect();
    assert_eq!(kept, (3..MAX_PER_PARENT as u32 + 3).collect::<Vec<_>>());
    assert!(t.contains(&(7, 999)));
}

#[test]
fn nothing_is_dropped_below_the_bound() {
    let mut t = Vec::new();
    for c in 0..MAX_PER_PARENT as u32 {
        assert_eq!(evict_for(t.iter().map(|r: &(u32, u32)| r.0), 5), None);
        record(&mut t, 5, c);
    }
    assert_eq!(evict_for(t.iter().map(|r| r.0), 5), Some(0));
}
