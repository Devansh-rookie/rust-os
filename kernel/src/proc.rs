//! User processes: building an address space, entering EL0 and the user-mode demo programs.
use crate::mm::uspace::{AddrSpace, MapError, PAGES_PER_CHECK, Perm, USER_BASE};
use crate::sched;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::arch::global_asm;
use sandbox::quota::{Charge, Meter};

/// 128 KiB: the filesystem (ffs) keeps several 4 KiB blocks on the stack at once.
pub const STACK_PAGES: usize = 32;
pub const STACK_TOP: usize = USER_BASE + 0x80_0000;

global_asm!(
    r#"
    .global enter_user
enter_user:
    // New threads start with IRQs unmasked. An interrupt taken between the writes to ELR/SPSR and
    // the eret would overwrite both with its own return state, so mask them first; the eret
    // unmasks them again (SPSR = 0).
    msr     daifset, #2
    msr     elr_el1, x0
    msr     sp_el0, x1
    msr     spsr_el1, xzr
    mov     sp, x2
    mov     x0, x3              // first two arguments of the entry point: argument block address, length
    mov     x1, x4
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    mov     x8, xzr
    mov     x9, xzr
    mov     x10, xzr
    mov     x11, xzr
    mov     x12, xzr
    mov     x13, xzr
    mov     x14, xzr
    mov     x15, xzr
    mov     x16, xzr
    mov     x17, xzr
    mov     x18, xzr
    mov     x19, xzr
    mov     x20, xzr
    mov     x21, xzr
    mov     x22, xzr
    mov     x23, xzr
    mov     x24, xzr
    mov     x25, xzr
    mov     x26, xzr
    mov     x27, xzr
    mov     x28, xzr
    mov     x29, xzr
    mov     x30, xzr
    eret

    .section .rodata.user, "a"
    .balign 16
    .global user_hello_start
    .global user_hello_end
user_hello_start:
    mov     x19, #3
1:  mov     x0, #1
    adr     x1, 2f
    mov     x2, #16
    mov     x8, #1
    svc     #0
    subs    x19, x19, #1
    b.ne    1b
    mov     x8, #4
    svc     #0
    mov     x8, #3
    svc     #0
    mov     x0, #0
    mov     x8, #2
    svc     #0
2:  .ascii  "hello from EL0!\n"
user_hello_end:

    .balign 16
    .global user_badread_start
    .global user_badread_end
user_badread_start:
    movz    x1, #0x4008, lsl #16        // kernel text at its higher-half address 0xffffff8040080000
    movk    x1, #0xff80, lsl #32
    movk    x1, #0xffff, lsl #48
    ldr     x0, [x1]
    mov     x8, #2
    svc     #0
user_badread_end:

    .balign 16
    .global user_badwrite_start
    .global user_badwrite_end
user_badwrite_start:
    adr     x1, .
    str     x0, [x1]
    mov     x8, #2
    svc     #0
user_badwrite_end:
    .text
"#
);

unsafe extern "C" {
    fn enter_user(entry: usize, user_sp: usize, kstack_top: usize, a0: usize, a1: usize) -> !;
    static user_hello_start: u8;
    static user_hello_end: u8;
    static user_badread_start: u8;
    static user_badread_end: u8;
    static user_badwrite_start: u8;
    static user_badwrite_end: u8;
}

/// Entry point of every user process's kernel thread: drops to EL0.
pub extern "C" fn user_main(_arg: usize) {
    let (entry, sp, ktop, (a0, a1)) =
        sched::with_current(|t| (t.user_entry, t.user_sp, t.kstack_top, t.user_args));
    // SAFETY: the address space is active (the scheduler switched TTBR0 before running this thread),
    // entry/sp are mapped user addresses, a0/a1 are an argument block inside the user stack (or 0, 0),
    // and ktop is this thread's kernel stack top.
    unsafe { enter_user(entry, sp, ktop & !15, a0, a1) }
}

#[derive(Debug)]
pub enum SpawnError {
    UnknownProgram,
    BadArguments,
    Elf(elf::Error),
    Map(crate::mm::uspace::MapError),
    NoMemory,
    TooManyProcesses,
    /// The sandbox policy refused the spawn.
    Denied(sandbox::Deny),
    /// The job's memory quota refused the process image.
    Quota(sandbox::quota::Refused),
    /// The spawning process was killed during the call.
    Killed,
}

impl core::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SpawnError::UnknownProgram => write!(f, "no such program"),
            SpawnError::BadArguments => write!(f, "invalid program arguments"),
            SpawnError::Elf(e) => write!(f, "invalid ELF: {e:?}"),
            SpawnError::Map(e) => write!(f, "cannot map memory: {e:?}"),
            SpawnError::NoMemory => write!(f, "out of memory"),
            SpawnError::TooManyProcesses => write!(f, "too many processes"),
            SpawnError::Denied(d) => write!(f, "refused by the sandbox policy: {d}"),
            SpawnError::Quota(r) => write!(f, "refused by the job memory quota: {r:?}"),
            SpawnError::Killed => write!(f, "the spawning process was killed"),
        }
    }
}

/// Builds an address space containing the code (RX at USER_BASE) and a stack, and starts it.
pub fn spawn_code(name: &str, code: &[u8]) -> Result<u32, SpawnError> {
    let mut space = Box::new(AddrSpace::new().ok_or(SpawnError::NoMemory)?);
    space
        .map_new(USER_BASE, code.len().max(1), Perm::ReadExec, code)
        .map_err(SpawnError::Map)?;
    space
        .map_new(
            STACK_TOP - STACK_PAGES * 4096,
            STACK_PAGES * 4096,
            Perm::ReadWrite,
            &[],
        )
        .map_err(SpawnError::Map)?;
    sched::spawn_user(
        name,
        space,
        sched::UserInit {
            entry: USER_BASE,
            sp: STACK_TOP,
            ..Default::default()
        },
        Vec::new(),
        sched::Origin::Kernel,
    )
    .map_err(spawn_fail)
}

fn spawn_fail(e: sched::SpawnFail) -> SpawnError {
    match e {
        sched::SpawnFail::Full => SpawnError::TooManyProcesses,
        sched::SpawnFail::NoMemory => SpawnError::NoMemory,
        sched::SpawnFail::Denied(d) => SpawnError::Denied(d),
        sched::SpawnFail::Quota(r) => SpawnError::Quota(r),
        sched::SpawnFail::Killed => SpawnError::Killed,
    }
}

/// Cleans the data cache and invalidates the instruction cache over freshly written code. `go_on`
/// is called every [PAGES_PER_CHECK] pages; false stops the work and is returned.
fn sync_icache(space: &AddrSpace, va: usize, len: usize, go_on: &mut dyn FnMut() -> bool) -> bool {
    let mut a = va & !63;
    let mut check_at = a + PAGES_PER_CHECK * 4096;
    while a < va + len {
        if a >= check_at {
            // SAFETY: a barrier only: what was cleaned so far is complete before this thread can
            // be moved to another CPU.
            unsafe { core::arch::asm!("dsb ish", options(nostack)) };
            if !go_on() {
                return false;
            }
            check_at = a + PAGES_PER_CHECK * 4096;
        }
        if let Some((pa, _)) = space.translate(a) {
            // SAFETY: cache maintenance by address on a mapped frame; no architectural side effects.
            unsafe {
                core::arch::asm!("dc cvau, {}", in(reg) crate::mm::phys_to_virt(pa), options(nostack))
            };
        }
        a += 64;
    }
    // SAFETY: barriers plus a full instruction-cache invalidate so the new code is fetched from memory.
    unsafe { core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack)) };
    true
}

/// Loads a validated ELF executable into a new address space and starts it.
pub fn spawn_elf(
    name: &str,
    data: &[u8],
    caps: Vec<crate::ipc::Cap>,
    args: &[u8],
    origin: sched::Origin,
    net_ok: bool,
) -> Result<u32, SpawnError> {
    let stack_bottom = STACK_TOP - STACK_PAGES * 4096;
    let elf = elf::parse(data, USER_BASE as u64, stack_bottom as u64).map_err(SpawnError::Elf)?;
    // the size of the image is the file's to say: a spawn the policy refuses must not build it first
    sched::spawn_precheck(name, origin).map_err(spawn_fail)?;
    // Building the image of a process's child is a long system call: interrupts get in on the way,
    // and a caller that is killed meanwhile stops, which frees what was built.
    let mut go_on = || {
        if origin == sched::Origin::Kernel {
            return true;
        }
        sched::preempt_point();
        !sched::killed_user()
    };
    let hold = hold_image(origin, elf.pages() as usize + STACK_PAGES)?;
    let mut space = Box::new(AddrSpace::new().ok_or(SpawnError::NoMemory)?);
    for seg in elf.segments() {
        let va = seg.vaddr as usize & !0xfff;
        let off = seg.vaddr as usize & 0xfff;
        let perm = if seg.executable() {
            Perm::ReadExec
        } else if seg.writable() {
            Perm::ReadWrite
        } else {
            Perm::ReadOnly
        };
        let len = off + seg.mem_size as usize;
        space
            .map_new_checked(va, len, perm, off, seg.file, &mut go_on)
            .map_err(|e| match e {
                MapError::Interrupted => SpawnError::Killed,
                e => SpawnError::Map(e),
            })?;
        if seg.executable() && !sync_icache(&space, va, len, &mut go_on) {
            return Err(SpawnError::Killed);
        }
    }
    space
        .map_new(stack_bottom, STACK_PAGES * 4096, Perm::ReadWrite, &[])
        .map_err(SpawnError::Map)?;
    // The argument block (already validated) sits at the very top of the stack; the initial stack
    // pointer is below it, 16-byte aligned.
    let (user_sp, user_args) = if args.is_empty() {
        (STACK_TOP, (0, 0))
    } else {
        let at = STACK_TOP - args.len().next_multiple_of(16);
        if !space.write(at, args) {
            return Err(SpawnError::NoMemory);
        }
        (at, (at, args.len()))
    };
    let image_pages = space.owned_pages();
    // the scheduler charges the exact size, page tables included, to the child's job
    drop(hold);
    sched::spawn_user(
        name,
        space,
        sched::UserInit {
            entry: elf.entry as usize,
            sp: user_sp,
            args: user_args,
            confined: utilspec::is_utility(name),
            net_ok,
            image_pages,
        },
        caps,
        origin,
    )
    .map_err(spawn_fail)
}

/// Charges an image to the calling process's job while it is being built. How large it is comes
/// from the file, which an unprivileged caller may have written, so its frames must not be taken
/// first and counted afterwards. A system process starts each child in a job of its own, which the
/// scheduler charges when it creates the child.
fn hold_image(
    origin: sched::Origin,
    pages: usize,
) -> Result<Option<Charge<Arc<Meter>>>, SpawnError> {
    if origin == sched::Origin::Kernel {
        return Ok(None);
    }
    let (class, meter) = sched::with_current(|t| (t.ident.class, t.meter.clone()));
    if class == sandbox::Class::System {
        return Ok(None);
    }
    Charge::new(meter, pages, crate::mm::frame::free_count(), true)
        .map(Some)
        .map_err(SpawnError::Quota)
}

/// ELF programs built from userland/ and embedded in the kernel image.
macro_rules! util_programs {
    ($($name:literal),* $(,)?) => {
        [$(($name, include_bytes!(concat!(env!("OUT_DIR"), "/", $name, ".elf")) as &[u8])),*]
    };
}

/// The utility programs (see [utilspec::UTILITIES], which must list the same names).
/// Checks that the embedded utility programs are exactly the ones `utilspec` names (the shell and the
/// kernel's confinement rule use that list).
pub fn assert_utilities() {
    for name in utilspec::UTILITIES {
        assert!(
            UTIL_PROGRAMS.iter().any(|(n, _)| n == name),
            "utility {name} is not embedded"
        );
    }
    for (name, _) in UTIL_PROGRAMS.iter() {
        assert!(
            utilspec::is_utility(name),
            "{name} is embedded but not in utilspec"
        );
    }
}

static UTIL_PROGRAMS: [(&str, &[u8]); 21] = util_programs!(
    "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "echo", "wc", "head", "tail", "grep",
    "ps", "kill", "pwd", "stat", "sleep", "uptime", "true", "false"
);

/// Looks a program up by name: the embedded set, then the utilities.
pub fn find_program(name: &str) -> Option<&'static [u8]> {
    PROGRAMS
        .iter()
        .chain(UTIL_PROGRAMS.iter())
        .find(|(n, _)| *n == name)
        .map(|(_, d)| *d)
}

pub static PROGRAMS: &[(&str, &[u8])] = &[
    (
        "hello",
        include_bytes!(concat!(env!("OUT_DIR"), "/hello.elf")),
    ),
    (
        "ptrcheck",
        include_bytes!(concat!(env!("OUT_DIR"), "/ptrcheck.elf")),
    ),
    (
        "init",
        include_bytes!(concat!(env!("OUT_DIR"), "/init.elf")),
    ),
    (
        "ipc-demo",
        include_bytes!(concat!(env!("OUT_DIR"), "/ipc-demo.elf")),
    ),
    (
        "crasher",
        include_bytes!(concat!(env!("OUT_DIR"), "/crasher.elf")),
    ),
    (
        "svc-ok",
        include_bytes!(concat!(env!("OUT_DIR"), "/svc-ok.elf")),
    ),
    (
        "svc-dep",
        include_bytes!(concat!(env!("OUT_DIR"), "/svc-dep.elf")),
    ),
    (
        "svc-late",
        include_bytes!(concat!(env!("OUT_DIR"), "/svc-late.elf")),
    ),
    (
        "svc-orphan",
        include_bytes!(concat!(env!("OUT_DIR"), "/svc-orphan.elf")),
    ),
    (
        "spin",
        include_bytes!(concat!(env!("OUT_DIR"), "/spin.elf")),
    ),
    (
        "timeouts",
        include_bytes!(concat!(env!("OUT_DIR"), "/timeouts.elf")),
    ),
    (
        "vfsd",
        include_bytes!(concat!(env!("OUT_DIR"), "/vfsd.elf")),
    ),
    ("sh", include_bytes!(concat!(env!("OUT_DIR"), "/sh.elf"))),
    (
        "sh-demo",
        include_bytes!(concat!(env!("OUT_DIR"), "/sh-demo.elf")),
    ),
    (
        "wmdemo",
        include_bytes!(concat!(env!("OUT_DIR"), "/wmdemo.elf")),
    ),
    (
        "vfs-demo",
        include_bytes!(concat!(env!("OUT_DIR"), "/vfs-demo.elf")),
    ),
    (
        "vfs-client",
        include_bytes!(concat!(env!("OUT_DIR"), "/vfs-client.elf")),
    ),
    (
        "vfs-client2",
        include_bytes!(concat!(env!("OUT_DIR"), "/vfs-client2.elf")),
    ),
    (
        "segv",
        include_bytes!(concat!(env!("OUT_DIR"), "/segv.elf")),
    ),
    (
        "stress",
        include_bytes!(concat!(env!("OUT_DIR"), "/stress.elf")),
    ),
    (
        "stress-worker",
        include_bytes!(concat!(env!("OUT_DIR"), "/stress-worker.elf")),
    ),
    (
        "blocker-recv",
        include_bytes!(concat!(env!("OUT_DIR"), "/blocker-recv.elf")),
    ),
    (
        "blocker-send",
        include_bytes!(concat!(env!("OUT_DIR"), "/blocker-send.elf")),
    ),
    (
        "capfill",
        include_bytes!(concat!(env!("OUT_DIR"), "/capfill.elf")),
    ),
    (
        "ping",
        include_bytes!(concat!(env!("OUT_DIR"), "/ping.elf")),
    ),
    (
        "contest",
        include_bytes!(concat!(env!("OUT_DIR"), "/contest.elf")),
    ),
    (
        "blocker-console",
        include_bytes!(concat!(env!("OUT_DIR"), "/blocker-console.elf")),
    ),
    (
        "argcheck",
        include_bytes!(concat!(env!("OUT_DIR"), "/argcheck.elf")),
    ),
    (
        "args-demo",
        include_bytes!(concat!(env!("OUT_DIR"), "/args-demo.elf")),
    ),
    (
        "exec-probe",
        include_bytes!(concat!(env!("OUT_DIR"), "/exec-probe.elf")),
    ),
    (
        "heap-probe",
        include_bytes!(concat!(env!("OUT_DIR"), "/heap-probe.elf")),
    ),
    (
        "installer",
        include_bytes!(concat!(env!("OUT_DIR"), "/installer.elf")),
    ),
    (
        "authd",
        include_bytes!(concat!(env!("OUT_DIR"), "/authd.elf")),
    ),
    (
        "login",
        include_bytes!(concat!(env!("OUT_DIR"), "/login.elf")),
    ),
    (
        "login-demo",
        include_bytes!(concat!(env!("OUT_DIR"), "/login-demo.elf")),
    ),
    (
        "deskd",
        include_bytes!(concat!(env!("OUT_DIR"), "/deskd.elf")),
    ),
    (
        "echo-server",
        include_bytes!(concat!(env!("OUT_DIR"), "/echo-server.elf")),
    ),
    (
        "echo-client",
        include_bytes!(concat!(env!("OUT_DIR"), "/echo-client.elf")),
    ),
    (
        "sandbox-probe",
        include_bytes!(concat!(env!("OUT_DIR"), "/sandbox-probe.elf")),
    ),
    (
        "escape",
        include_bytes!(concat!(env!("OUT_DIR"), "/escape.elf")),
    ),
    (
        "netcheck",
        include_bytes!(concat!(env!("OUT_DIR"), "/netcheck.elf")),
    ),
    ("nc", include_bytes!(concat!(env!("OUT_DIR"), "/nc.elf"))),
    (
        "host",
        include_bytes!(concat!(env!("OUT_DIR"), "/host.elf")),
    ),
    (
        "wget",
        include_bytes!(concat!(env!("OUT_DIR"), "/wget.elf")),
    ),
];

fn blob(start: *const u8, end: *const u8) -> &'static [u8] {
    // SAFETY: start/end delimit a block of code placed in .rodata by the assembler above.
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}

/// The capabilities a program starts with when the kernel itself starts it. Console input exists
/// nowhere else: the login scenario gets it to hand to `login` (which passes it on to the session's
/// shell), and the two boot tests of the console read get it to read with. A program of the same
/// name that a process starts gets nothing from here.
fn kernel_caps(which: &str) -> Vec<crate::ipc::Cap> {
    match which {
        "login-demo" | "contest" | "blocker-console" => alloc::vec![crate::ipc::Cap {
            obj: crate::ipc::Obj::Console(crate::ipc::Console::In),
            rights: crate::ipc::R_RECV | crate::ipc::R_GRANT,
            badge: 0,
        }],
        _ => Vec::new(),
    }
}

/// Starts an embedded ELF program with arguments.
pub fn spawn_program_args(which: &str, args: &[&str]) -> Result<u32, SpawnError> {
    let data = find_program(which).ok_or(SpawnError::UnknownProgram)?;
    let mut blob = [0u8; spawnargs::MAX_BYTES];
    let n = spawnargs::encode(args, &mut blob).map_err(|_| SpawnError::BadArguments)?;
    spawn_elf(
        which,
        data,
        kernel_caps(which),
        &blob[..n],
        sched::Origin::Kernel,
        true,
    )
}

/// Starts a built-in program by name: an embedded ELF, or one of the raw assembly demos.
pub fn spawn_demo(which: &str) -> Result<u32, SpawnError> {
    if let Some(data) = find_program(which) {
        return spawn_elf(
            which,
            data,
            kernel_caps(which),
            &[],
            sched::Origin::Kernel,
            true,
        );
    }
    let code = match which {
        "asm-hello" => blob(&raw const user_hello_start, &raw const user_hello_end),
        "badread" => blob(&raw const user_badread_start, &raw const user_badread_end),
        "badwrite" => blob(&raw const user_badwrite_start, &raw const user_badwrite_end),
        _ => return Err(SpawnError::UnknownProgram),
    };
    spawn_code(which, code)
}
