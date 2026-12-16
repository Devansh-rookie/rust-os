//! tail runs in a 256 KiB heap on the real system. A host allocator has no such limit, so this test
//! binary counts what tail has live at once. The file and the streams here allocate nothing while
//! the utility runs: what is counted is the utility's own memory.
use fsproto::wire::StatInfo;
use psinfo::PsEntry;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use ush::{Res, Streams, Sys};
use utilspec::{ErrOut, In, Out, Stage};

struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn count(delta: isize) {
    let now = LIVE.get() + delta;
    LIVE.set(now);
    PEAK.set(PEAK.get().max(now));
}

// SAFETY: every call is forwarded unchanged to the system allocator; only counters are added.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // the kernel heap's smallest block is two words
        count(l.size().max(16) as isize);
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        count(-(l.size().max(16) as isize));
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// One read-only file.
struct OneFile<'a>(&'a [u8]);

impl Sys for OneFile<'_> {
    type File = ();
    fn open(&mut self, _: &str, _: u32) -> Res<()> {
        Ok(())
    }
    fn read(&mut self, _: &(), off: u64, buf: &mut [u8]) -> Res<usize> {
        let rest = &self.0[(off as usize).min(self.0.len())..];
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
    fn write(&mut self, _: &(), _: u64, _: &[u8]) -> Res<usize> {
        unreachable!()
    }
    fn close(&mut self, _: ()) -> Res<()> {
        Ok(())
    }
    fn stat(&mut self, _: &str) -> Res<StatInfo> {
        Ok(StatInfo {
            size: self.0.len() as u64,
            kind: b'-',
            mode: 0o644,
            nlink: 1,
        })
    }
    fn read_dir(&mut self, _: &str, _: u32) -> Res<Option<String>> {
        unreachable!()
    }
    fn mkdir(&mut self, _: &str) -> Res<()> {
        unreachable!()
    }
    fn unlink(&mut self, _: &str) -> Res<()> {
        unreachable!()
    }
    fn rmdir(&mut self, _: &str) -> Res<()> {
        unreachable!()
    }
    fn rename(&mut self, _: &str, _: &str) -> Res<()> {
        unreachable!()
    }
    fn chmod(&mut self, _: &str, _: u16) -> Res<()> {
        unreachable!()
    }
    fn owner(&mut self, _: &str) -> Res<(u32, u32)> {
        unreachable!()
    }
    fn chown(&mut self, _: &str, _: u32, _: u32) -> Res<()> {
        unreachable!()
    }
    fn kill(&mut self, _: u64) -> Res<()> {
        unreachable!()
    }
    fn ps(&mut self) -> Res<Vec<PsEntry>> {
        unreachable!()
    }
    fn uptime_ms(&mut self) -> u64 {
        0
    }
    fn sleep_ms(&mut self, _: u64) -> Res<()> {
        unreachable!()
    }
}

/// Compares standard output with what is expected as it arrives.
struct Expect<'a> {
    want: &'a [u8],
    pos: usize,
    same: bool,
}

impl Streams for Expect<'_> {
    fn read_in(&mut self, _: &mut [u8]) -> Res<usize> {
        Ok(0)
    }
    fn write_out(&mut self, data: &[u8]) -> Res<()> {
        self.same &= self.want.get(self.pos..self.pos + data.len()) == Some(data);
        self.pos += data.len();
        Ok(())
    }
    fn write_err(&mut self, _: &[u8]) {}
}

/// Runs `tail -n n` over data; returns (status, output was exactly want, peak bytes live).
fn tail(n: &str, data: &[u8], want: &[u8]) -> (i32, bool, isize) {
    let args = ["-n".to_string(), n.to_string(), "/f".to_string()];
    let stage = Stage {
        cwd: "/".into(),
        fs: true,
        stdin: In::Cap,
        stdout: Out::Cap,
        stderr: ErrOut::Cap,
    };
    let mut io = Expect {
        want,
        pos: 0,
        same: true,
    };
    let mut sys = OneFile(data);
    let before = LIVE.get();
    PEAK.set(before);
    let st = ush::run_util(&mut sys, &mut io, &stage, "tail", &args);
    let peak = PEAK.get() - before;
    (st, io.same && io.pos == want.len(), peak)
}

/// The heap is 256 KiB; the rest of it is left for fragmentation and the runtime.
const BUDGET: isize = 224 * 1024;

#[test]
fn many_short_lines_fit_the_heap() {
    for unit in ["\n", "x\n"] {
        let data = unit.repeat(120 * 1024 / unit.len());
        let (st, same, peak) = tail("100000", data.as_bytes(), {
            let lines = data.len() / unit.len();
            &data.as_bytes()[lines.saturating_sub(100_000) * unit.len()..]
        });
        assert_eq!((st, same), (0, true), "{unit:?}");
        assert!(peak < BUDGET, "{unit:?}: tail had {peak} bytes live");
    }
}

#[test]
fn long_lines_fit_the_heap() {
    let line = "y".repeat(50_000) + "\n";
    let data = line.repeat(8);
    let (st, same, peak) = tail("2", data.as_bytes(), &data.as_bytes()[6 * line.len()..]);
    assert_eq!((st, same), (0, true));
    assert!(peak < BUDGET, "tail had {peak} bytes live");
}

#[test]
fn lines_that_do_not_fit_are_still_refused() {
    let data = ("z".repeat(50_000) + "\n").repeat(4);
    let (st, same, peak) = tail("3", data.as_bytes(), b"");
    assert_eq!((st, same), (1, true));
    assert!(peak < BUDGET, "tail had {peak} bytes live");
}

#[test]
fn a_last_line_without_a_newline() {
    let (st, same, _) = tail("2", b"a\nb\nc", b"b\nc");
    assert_eq!((st, same), (0, true));
    let (st, same, _) = tail("0", b"a\nb\nc", b"");
    assert_eq!((st, same), (0, true));
}
