//! Power loss at every device write of a mixed workload: the volume that comes back is the state
//! before or after the transaction that was running, never anything else.
mod common;
use common::*;
use ffs::Volume;

/// The state after each transaction of the workload, and the number of device writes so far.
fn reference(base: &RamDisk) -> (Vec<Snapshot>, Vec<u64>) {
    let mut v = mount(base.clone());
    let mut states = vec![snapshot(&mut v).unwrap()];
    let mut writes = vec![0];
    for (i, op) in workload().iter().enumerate() {
        op(&mut v).unwrap();
        v.commit(i as u64).unwrap();
        v.idle();
        states.push(snapshot(&mut v).unwrap());
        writes.push(v.device_mut().writes);
    }
    (states, writes)
}

#[test]
fn power_loss_at_every_write() {
    let base = fresh(1024);
    let (states, writes) = reference(&base);
    let total = *writes.last().unwrap();
    assert!(total > 60);
    for at in 0..total {
        let done = writes.iter().filter(|&&w| w <= at).count() - 1;
        for torn in [None, Some(100), Some(512)] {
            let mut d = base.clone();
            d.crash_at = Some((at, torn));
            let mut v = mount(d);
            let mut failed = false;
            for (i, op) in workload().iter().enumerate() {
                if op(&mut v).and_then(|()| v.commit(i as u64)).is_err() {
                    assert_eq!(i, done, "write {at} belongs to transaction {done}");
                    failed = true;
                    break;
                }
                v.idle();
            }
            assert!(failed, "the cut at write {at} never happened");
            let crashed = v.into_device();
            let mut modes = vec![PowerLoss::KeepAll, PowerLoss::DropAll];
            modes.extend((1..=6).map(|s| PowerLoss::Random(s * 7919 + at)));
            for mode in modes {
                let mut after = Volume::mount(crashed.power_loss(mode), false, CACHE)
                    .unwrap_or_else(|e| panic!("write {at} {torn:?} {mode:?}: {e:?}"));
                let got = snapshot(&mut after)
                    .unwrap_or_else(|e| panic!("write {at} {torn:?} {mode:?}: {e:?}"));
                assert!(
                    got == states[done] || got == states[done + 1],
                    "write {at} {torn:?} {mode:?}: neither the old state nor the new one"
                );
            }
        }
    }
}

#[test]
fn power_loss_right_after_a_commit_keeps_it() {
    let base = fresh(1024);
    let (states, _) = reference(&base);
    let mut v = mount(base);
    for (i, op) in workload().iter().enumerate() {
        op(&mut v).unwrap();
        v.commit(i as u64).unwrap();
        v.idle();
        let cut = v.device_mut().power_loss(PowerLoss::DropAll);
        assert_eq!(snapshot(&mut mount(cut)).unwrap(), states[i + 1]);
    }
}

#[test]
fn a_volume_whose_commit_failed_refuses_further_use() {
    let mut d = fresh(256);
    d.crash_at = Some((0, None));
    let mut v = mount(d);
    create(&mut v, 1);
    v.write(1, 0, b"x").unwrap();
    assert!(v.commit(1).is_err());
    assert_eq!(v.commit(1), Err(ffs::Error::Poisoned));
    assert_eq!(v.write(1, 0, b"x"), Err(ffs::Error::Poisoned));
    assert_eq!(v.size(1), Err(ffs::Error::Poisoned));
}

#[test]
fn dropped_flushes_never_panic() {
    for seed in 1..200u64 {
        let mut d = fresh(1024);
        d.drop_flushes = true;
        let mut v = mount(d);
        for (i, op) in workload().iter().enumerate() {
            op(&mut v).unwrap();
            v.commit(i as u64).unwrap();
            v.idle();
            if let Ok(mut after) = Volume::mount(
                v.device_mut().power_loss(PowerLoss::Random(seed)),
                false,
                CACHE,
            ) {
                let _ = snapshot(&mut after);
            }
        }
    }
}
