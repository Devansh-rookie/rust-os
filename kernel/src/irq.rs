//! GICv3 interrupt controller + the EL1 physical timer (100 Hz tick) + inter-processor interrupts.
//!
//! Every CPU has its own redistributor (found by matching its MPIDR affinity), CPU interface and
//! timer. The system tick count `ticks()` is advanced by CPU 0's timer only, so time runs at 100 Hz
//! however many CPUs there are; every CPU's timer still ends in `sched::tick()`, which preempts.
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::cpu::MAX_CPUS;

const GICD: usize = crate::mm::mmio(0x0800_0000);
/// Start of the redistributor region; one redistributor per CPU follows the other (see smp::gic).
const GICR: usize = crate::mm::mmio(0x080A_0000);
const TIMER_PPI: u32 = 30; // EL1 physical timer, non-secure
/// Software-generated interrupt used to ask a CPU to run the scheduler (a thread became ready, or a
/// thread running there was killed).
pub const IPI_RESCHEDULE: u32 = 1;
pub const HZ: u64 = 100;

static TICKS: AtomicU64 = AtomicU64::new(0);
static RELOAD: AtomicU64 = AtomicU64::new(0);
/// Timer interrupts taken by each CPU.
static CPU_TICKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Reschedule IPIs taken by each CPU.
static CPU_IPIS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Timer ticks since boot (incremented by CPU 0's timer interrupt).
pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

#[cfg(feature = "selftest")]
/// Timer interrupts CPU `cpu` has taken since it came up.
pub fn cpu_ticks(cpu: usize) -> u64 {
    CPU_TICKS[cpu].load(Ordering::Relaxed)
}

#[cfg(feature = "selftest")]
/// Reschedule IPIs CPU `cpu` has taken.
pub fn cpu_ipis(cpu: usize) -> u64 {
    CPU_IPIS[cpu].load(Ordering::Relaxed)
}

fn w32(addr: usize, v: u32) {
    // SAFETY: addr is a GICv3 MMIO register inside the kernel's mapped device region.
    unsafe { core::ptr::write_volatile(addr as *mut u32, v) }
}

fn r32(addr: usize) -> u32 {
    // SAFETY: addr is a GICv3 MMIO register inside the kernel's mapped device region.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

/// Brings up the distributor (once, on the boot CPU) and the boot CPU's own interface and timer.
pub fn init() {
    // Distributor: affinity routing + group 1 enable.
    w32(GICD, (1 << 4) | (1 << 1) | 1);
    init_cpu(0);
}

/// Brings up the calling CPU's redistributor, CPU interface and timer; `cpu` is its index.
pub fn init_cpu(cpu: usize) {
    let affinity = smp::gic::mpidr_affinity(crate::cpu::mpidr(cpu));
    let rd_off = smp::gic::find_redistributor(
        affinity,
        |off| {
            // GICR_TYPER is a 64-bit register at +8 of the RD frame.
            (off < (MAX_CPUS + 1) * 0x4_0000)
                .then(|| r32(GICR + off + 8) as u64 | (r32(GICR + off + 12) as u64) << 32)
        },
        MAX_CPUS + 1,
    )
    .unwrap_or_else(|e| {
        panic!("GICv3: no redistributor for CPU {cpu} (affinity {affinity:#x}): {e:?}")
    });
    let rd = GICR + rd_off;
    let sgi = rd + 0x1_0000; // SGI/PPI frame
    // Redistributor: wake the core.
    let waker = r32(rd + 0x14);
    w32(rd + 0x14, waker & !(1 << 1));
    let mut spins = 0u32;
    while r32(rd + 0x14) & (1 << 2) != 0 {
        spins += 1;
        assert!(
            spins < 10_000_000,
            "GICv3 redistributor of CPU {cpu} did not wake up (GICR_WAKER.ChildrenAsleep stuck)"
        );
    }
    // Timer PPI and reschedule SGI: group 1, priority, enable.
    let bits = (1 << TIMER_PPI) | (1 << IPI_RESCHEDULE);
    w32(sgi + 0x80, r32(sgi + 0x80) | bits);
    for id in [TIMER_PPI, IPI_RESCHEDULE] {
        // SAFETY: byte-wide write to the priority register of an interrupt in this CPU's SGI/PPI frame.
        unsafe { core::ptr::write_volatile((sgi + 0x400 + id as usize) as *mut u8, 0x80) };
    }
    w32(sgi + 0x100, bits);
    // CPU interface via system registers.
    // SAFETY: configures this CPU's GIC CPU interface (SRE, priority mask, group 1 enable) and timer.
    unsafe {
        asm!(
            "mrs {t}, icc_sre_el1",
            "orr {t}, {t}, #1",
            "msr icc_sre_el1, {t}",
            "isb",
            "mov {t}, #0xff",
            "msr icc_pmr_el1, {t}",
            "mov {t}, #1",
            "msr icc_igrpen1_el1, {t}",
            "isb",
            t = out(reg) _,
            options(nomem, nostack)
        );
        let frq: u64;
        asm!("mrs {}, cntfrq_el0", out(reg) frq, options(nomem, nostack));
        let reload = frq / HZ;
        RELOAD.store(reload, Ordering::Relaxed);
        asm!(
            "msr cntp_tval_el0, {r}",
            "mov {t}, #1",
            "msr cntp_ctl_el0, {t}",
            "isb",
            r = in(reg) reload,
            t = out(reg) _,
            options(nomem, nostack)
        );
    }
}

/// Raises the reschedule interrupt on CPU `cpu` (which must be online and must not be the caller;
/// an IPI to oneself would just be taken at the next unmask). Its handler runs the scheduler.
pub fn send_ipi(cpu: usize) {
    debug_assert!(crate::cpu::is_online(cpu));
    let target = smp::gic::mpidr_affinity(crate::cpu::mpidr(cpu));
    let v = smp::gic::sgi1r(target, IPI_RESCHEDULE as u8);
    // SAFETY: ICC_SGI1R_EL1 generates a group 1 SGI for the target list in `v`; the preceding dsb
    // makes the stores that made a thread ready visible to the target before it takes the interrupt.
    unsafe { asm!("dsb ishst", "msr icc_sgi1r_el1, {v}", "isb", v = in(reg) v, options(nostack)) };
}

/// Unmasks IRQs at the CPU.
pub fn enable() {
    // SAFETY: clears the I bit in DAIF; the vector table and handler are installed.
    unsafe { asm!("msr daifclr, #2", options(nomem, nostack)) };
}

/// Sleeps the core until the next interrupt.
pub fn wait() {
    // SAFETY: wfi just halts until an interrupt is pending.
    unsafe { asm!("wfi", options(nomem, nostack)) };
}

/// Called from the IRQ vector (interrupts masked).
#[unsafe(no_mangle)]
extern "C" fn irq_handler() {
    let intid: u64;
    // SAFETY: acknowledges the highest-priority pending interrupt.
    unsafe { asm!("mrs {}, icc_iar1_el1", out(reg) intid, options(nomem, nostack)) };
    let id = (intid & 0xffffff) as u32;
    let cpu = crate::cpu::cpu_id();
    if id == TIMER_PPI {
        // SAFETY: re-arms the one-shot countdown for the next tick.
        unsafe {
            asm!("msr cntp_tval_el0, {}", "isb", in(reg) RELOAD.load(Ordering::Relaxed), options(nomem, nostack))
        };
        CPU_TICKS[cpu].fetch_add(1, Ordering::Relaxed);
        if cpu == 0 {
            TICKS.fetch_add(1, Ordering::Relaxed);
        }
    }
    if id < 1020 {
        // SAFETY: signals end-of-interrupt for the INTID we acknowledged.
        unsafe { asm!("msr icc_eoir1_el1, {}", in(reg) intid, options(nomem, nostack)) };
    }
    // EOI first: the scheduler may switch away and not return here for a while.
    if id == TIMER_PPI {
        if cpu == 0 {
            crate::console::poll_rx(); // IRQs are masked on this CPU, so the ring lock is never held by it
        }
        crate::sched::tick();
    } else if id == IPI_RESCHEDULE {
        CPU_IPIS[cpu].fetch_add(1, Ordering::Relaxed);
        crate::sched::ipi();
    }
}
