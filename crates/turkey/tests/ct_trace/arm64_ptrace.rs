//! Native AArch64 `ptrace` hardware single-step tracer for Android/Linux ARM64 devices.
//!
//! Runs the test suite in a `fork()`ed child at full native speed outside marker traps.
//! Inside `turkey_ct_trace_begin` (`brk #1`) .. `turkey_ct_trace_end` (`brk #2`), the parent
//! steps every instruction with `PTRACE_SINGLESTEP`, decodes AArch64 load/store effective
//! addresses and variable-latency opcodes directly from `user_pt_regs`, and verifies exact
//! `(pc, ea)` trace equality across secret classes.

// Raw Linux `fork`/`ptrace`/`waitpid` FFI and `brk` marker traps for native ARM64 tracing.
#![allow(unsafe_code)]

use core::ffi::{c_int, c_long, c_uint, c_void};

use crate::{
    TRACE_FLAG_ACTIVE, TRACE_FLAG_LEN_DIVERGED, TRACE_FLAG_MEM_DIVERGED, TRACE_FLAG_PC_DIVERGED,
    TRACE_FLAG_VARLAT,
};

const PTRACE_TRACEME: c_int = 0;
const PTRACE_CONT: c_int = 7;
const PTRACE_SINGLESTEP: c_int = 9;
const PTRACE_GETREGSET: c_int = 0x4204;
const PTRACE_SETREGSET: c_int = 0x4205;
const NT_PRSTATUS: usize = 1;
const SIGTRAP: c_int = 5;

const BRK_BEGIN: u32 = 0xd420_0020; // brk #1
const BRK_END: u32 = 0xd420_0040; // brk #2
const BRK_QUERY: u32 = 0xd420_0060; // brk #3

const MAX_RECORDED_STEPS: usize = 2 * 1024 * 1024;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UserPtRegs {
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
}

#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

unsafe extern "C" {
    fn fork() -> c_int;
    fn ptrace(request: c_int, pid: c_int, addr: *mut c_void, data: *mut c_void) -> c_long;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn sched_setaffinity(pid: c_int, cpusetsize: usize, mask: *const usize) -> c_int;
    fn _exit(status: c_int) -> !;
}

fn pin_to_big_core() {
    let mut best_cpu = 0usize;
    let mut best_khz = 0u64;
    for cpu_id in 0..128usize {
        let path = format!("/sys/devices/system/cpu/cpu{cpu_id}/cpufreq/cpuinfo_max_freq");
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(khz) = raw.trim().parse::<u64>()
            && khz >= best_khz
        {
            best_khz = khz;
            best_cpu = cpu_id;
        }
    }
    let mut mask = [0usize; 16];
    let word = best_cpu / (usize::BITS as usize);
    let bit = best_cpu % (usize::BITS as usize);
    if word < mask.len() {
        mask[word] = 1usize << bit;
        // SAFETY: `pid = 0` pins the current thread; `mask` is valid for `size_of_val(&mask)` bytes.
        let _ = unsafe { sched_setaffinity(0, core::mem::size_of_val(&mask), mask.as_ptr()) };
    }
}

#[inline(always)]
pub fn emit_begin_trap(case_id: u64, class_id: u64) {
    // SAFETY: Only invoked when running inside the `ptrace` child spawned by `run_under_ptrace`;
    // the parent intercepts `brk #1`, reads `(x0, x1)`, and advances `pc` past the trap.
    unsafe {
        core::arch::asm!(
            "brk #1",
            in("x0") case_id,
            in("x1") class_id,
            options(nomem, nostack),
        );
    }
}

#[inline(always)]
pub fn emit_end_trap(case_id: u64, class_id: u64) {
    // SAFETY: Intercepted by parent `ptrace` loop (`brk #2`), which advances `pc` past the trap.
    unsafe {
        core::arch::asm!(
            "brk #2",
            in("x0") case_id,
            in("x1") class_id,
            options(nomem, nostack),
        );
    }
}

#[inline(always)]
pub fn emit_query_trap() -> u64 {
    let ret: u64;
    // SAFETY: Intercepted by parent `ptrace` loop (`brk #3`), which populates `x0` and advances `pc`.
    unsafe {
        core::arch::asm!(
            "brk #3",
            lateout("x0") ret,
            options(nomem, nostack),
        );
    }
    ret
}

fn get_regs(pid: c_int) -> Result<UserPtRegs, String> {
    let mut regs = UserPtRegs::default();
    let mut iov = IoVec {
        iov_base: (&raw mut regs).cast::<c_void>(),
        iov_len: core::mem::size_of::<UserPtRegs>(),
    };
    // SAFETY: `iov` points to a valid writable `UserPtRegs` for `NT_PRSTATUS`.
    let rc = unsafe {
        ptrace(
            PTRACE_GETREGSET,
            pid,
            NT_PRSTATUS as *mut c_void,
            (&raw mut iov).cast::<c_void>(),
        )
    };
    if rc < 0 {
        return Err(format!("PTRACE_GETREGSET failed: rc={rc}"));
    }
    Ok(regs)
}

fn set_regs(pid: c_int, regs: &UserPtRegs) -> Result<(), String> {
    let mut copy = *regs;
    let mut iov = IoVec {
        iov_base: (&raw mut copy).cast::<c_void>(),
        iov_len: core::mem::size_of::<UserPtRegs>(),
    };
    // SAFETY: `iov` points to a valid `UserPtRegs` buffer for `NT_PRSTATUS`.
    let rc = unsafe {
        ptrace(
            PTRACE_SETREGSET,
            pid,
            NT_PRSTATUS as *mut c_void,
            (&raw mut iov).cast::<c_void>(),
        )
    };
    if rc < 0 {
        return Err(format!("PTRACE_SETREGSET failed: rc={rc}"));
    }
    Ok(())
}

#[inline]
fn read_insn_local(pc: u64) -> u32 {
    // SAFETY: The child is a `fork()` of this process sharing the exact same immutable text pages.
    unsafe { *(pc as *const u32) }
}

#[inline]
fn sign_extend(val: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

#[inline]
fn reg_or_sp(regs: &UserPtRegs, idx: usize) -> u64 {
    if idx == 31 { regs.sp } else { regs.regs[idx] }
}

#[inline]
fn reg_or_zr(regs: &UserPtRegs, idx: usize) -> u64 {
    if idx == 31 { 0 } else { regs.regs[idx] }
}

#[inline]
fn is_varlat_arm64(insn: u32) -> bool {
    // UDIV / SDIV (32-bit and 64-bit)
    if (insn & 0x7fe0_fc00) == 0x1ac0_0800 {
        return true;
    }
    // Scalar FDIV / FSQRT
    if (insn & 0x5f20_fc00) == 0x1e20_1800 || (insn & 0x5f3f_fc00) == 0x1e21_c000 {
        return true;
    }
    // Vector FDIV / FSQRT
    if (insn & 0xbf20_fc00) == 0x2e20_fc00 || (insn & 0xbfbf_fc00) == 0x2ea1_f800 {
        return true;
    }
    false
}

/// Decodes effective memory address for AArch64 load/store instructions (scalar, NEON, SVE2).
/// Returns `None` for non-memory instructions.
#[inline]
fn decode_arm64_ea(insn: u32, regs: &UserPtRegs) -> Option<u64> {
    // AArch64 Loads and Stores group has op0[27]=1, op0[25]=0.
    if ((insn >> 25) & 0b0101) != 0b0100 {
        return None;
    }
    let rn = ((insn >> 5) & 31) as usize;
    let base = reg_or_sp(regs, rn);

    // Load register (literal): bits [29:27] = 011, [25:24] = 00
    if ((insn >> 24) & 0x3b) == 0x18 {
        let imm19 = u64::from((insn >> 5) & 0x7_ffff);
        let off = sign_extend(imm19 << 2, 21);
        return Some(regs.pc.wrapping_add_signed(off));
    }

    // Load/Store Register Pair (LDP/STP/LDNP/STNP): bits [29:27] = 101
    if ((insn >> 27) & 0b111) == 0b101 {
        let post_index = ((insn >> 23) & 0b11) == 0b01;
        if post_index {
            return Some(base);
        }
        let is_simd = ((insn >> 26) & 1) != 0;
        let opc = (insn >> 30) & 3;
        let shift = if is_simd { 2 + opc } else { 2 + (opc >> 1) };
        let imm7 = u64::from((insn >> 15) & 0x7f);
        let off = sign_extend(imm7, 7) << shift;
        return Some(base.wrapping_add_signed(off));
    }

    // Load/Store Register (unsigned immediate): bits [29:27] = 111, [25:24] = 01
    if ((insn >> 24) & 0x3b) == 0x39 {
        let size = (insn >> 30) & 3;
        let is_simd = ((insn >> 26) & 1) != 0;
        let opc = (insn >> 22) & 3;
        let scale = if is_simd && size == 0 && (opc & 2) != 0 {
            4
        } else {
            size
        };
        let imm12 = u64::from((insn >> 10) & 0xfff);
        return Some(base.wrapping_add(imm12 << scale));
    }

    // Load/Store Register (unscaled, pre/post-index, register-offset): bits [29:27] = 111, [25:24] = 00
    if ((insn >> 24) & 0x3b) == 0x38 {
        if ((insn >> 21) & 1) != 0 && ((insn >> 10) & 3) == 0b10 {
            // Register offset: [Xn, (W|X)m{, extend {#amount}}]
            let rm = ((insn >> 16) & 31) as usize;
            let opt = (insn >> 13) & 7;
            let s_bit = (insn >> 12) & 1;
            let size = (insn >> 30) & 3;
            let is_simd = ((insn >> 26) & 1) != 0;
            let opc = (insn >> 22) & 3;
            let scale = if is_simd && size == 0 && (opc & 2) != 0 {
                4
            } else {
                size
            };
            let raw_m = reg_or_zr(regs, rm);
            let ext_m: u64 = match opt {
                0b010 => u64::from(raw_m as u32),        // UXTW
                0b011 => raw_m,                          // LSL / UXTX
                0b110 => i64::from(raw_m as i32) as u64, // SXTW
                0b111 => raw_m,                          // SXTX
                _ => raw_m,
            };
            let shift = if s_bit != 0 { scale } else { 0 };
            return Some(base.wrapping_add(ext_m.wrapping_shl(shift)));
        }
        // Unscaled / pre-index / post-index immediate
        let mode = (insn >> 10) & 3;
        if mode == 0b01 {
            return Some(base);
        }
        let imm9 = u64::from((insn >> 12) & 0x1ff);
        return Some(base.wrapping_add_signed(sign_extend(imm9, 9)));
    }

    // Advanced SIMD LD1..4 / ST1..4, SVE contiguous LD1/ST1, atomics, exclusives -> base register.
    Some(base)
}

#[inline]
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn hash_step(h0: &mut u64, h1: &mut u64, pc: u64, ea: u64) {
    *h0 = mix64(*h0 ^ pc);
    *h1 = mix64(*h1 ^ ea.wrapping_add(*h0));
}

#[derive(Clone, Copy)]
struct StepEntry {
    pc: u64,
    ea: u64,
}

struct TraceSession {
    active: bool,
    case_id: u64,
    class_id: u64,
    ref_steps: Vec<StepEntry>,
    ref_count: usize,
    ref_h0: u64,
    ref_h1: u64,
    cur_count: usize,
    cur_h0: u64,
    cur_h1: u64,
    flags: u64,
    logged_pc: bool,
    logged_mem: bool,
    logged_varlat: bool,
}

impl TraceSession {
    fn new() -> Self {
        Self {
            active: false,
            case_id: 0,
            class_id: 0,
            ref_steps: Vec::with_capacity(65_536),
            ref_count: 0,
            ref_h0: 0,
            ref_h1: 0,
            cur_count: 0,
            cur_h0: 0,
            cur_h1: 0,
            flags: TRACE_FLAG_ACTIVE,
            logged_pc: false,
            logged_mem: false,
            logged_varlat: false,
        }
    }

    fn begin(&mut self, case_id: u64, class_id: u64) {
        if class_id == u64::MAX {
            self.active = false;
            return;
        }
        self.case_id = case_id;
        self.class_id = class_id;
        if class_id == 0 {
            self.ref_steps.clear();
            self.ref_count = 0;
            self.ref_h0 = 0x243f_6a88_85a3_08d3;
            self.ref_h1 = 0x1319_8a2e_0370_7344;
            self.flags = TRACE_FLAG_ACTIVE;
            self.logged_pc = false;
            self.logged_mem = false;
            self.logged_varlat = false;
        } else {
            self.cur_count = 0;
            self.cur_h0 = 0x243f_6a88_85a3_08d3;
            self.cur_h1 = 0x1319_8a2e_0370_7344;
        }
        self.active = true;
    }

    fn end(&mut self, case_id: u64, class_id: u64) {
        self.active = false;
        if class_id == u64::MAX || class_id == 0 {
            return;
        }
        if self.cur_count != self.ref_count {
            self.flags |= TRACE_FLAG_LEN_DIVERGED;
            eprintln!(
                "[ct-trace-arm64] length divergence: case={case_id} class={class_id} ref={} cur={}",
                self.ref_count, self.cur_count
            );
        } else if (self.cur_h0 != self.ref_h0 || self.cur_h1 != self.ref_h1)
            && (self.flags & (TRACE_FLAG_PC_DIVERGED | TRACE_FLAG_MEM_DIVERGED)) == 0
        {
            self.flags |= TRACE_FLAG_MEM_DIVERGED;
            eprintln!(
                "[ct-trace-arm64] tail hash divergence: case={case_id} class={class_id} steps={}",
                self.cur_count
            );
        }
    }

    fn on_step(&mut self, regs: &UserPtRegs, insn: u32) {
        if is_varlat_arm64(insn) {
            self.flags |= TRACE_FLAG_VARLAT;
            if !self.logged_varlat {
                self.logged_varlat = true;
                eprintln!(
                    "[ct-trace-arm64] variable-latency instruction: case={} class={} pc=0x{:x} insn=0x{:08x}",
                    self.case_id, self.class_id, regs.pc, insn
                );
            }
        }
        let ea = decode_arm64_ea(insn, regs).unwrap_or(0);
        if self.class_id == 0 {
            if self.ref_count < MAX_RECORDED_STEPS {
                self.ref_steps.push(StepEntry { pc: regs.pc, ea });
            }
            self.ref_count += 1;
            hash_step(&mut self.ref_h0, &mut self.ref_h1, regs.pc, ea);
            return;
        }

        let idx = self.cur_count;
        self.cur_count += 1;
        hash_step(&mut self.cur_h0, &mut self.cur_h1, regs.pc, ea);

        if let Some(ref_step) = self.ref_steps.get(idx) {
            if ref_step.pc != regs.pc {
                self.flags |= TRACE_FLAG_PC_DIVERGED;
                if !self.logged_pc {
                    self.logged_pc = true;
                    eprintln!(
                        "[ct-trace-arm64] PC divergence: case={} class={} step={} ref_pc=0x{:x} cur_pc=0x{:x}",
                        self.case_id, self.class_id, idx, ref_step.pc, regs.pc
                    );
                }
            } else if ref_step.ea != ea {
                self.flags |= TRACE_FLAG_MEM_DIVERGED;
                if !self.logged_mem {
                    self.logged_mem = true;
                    eprintln!(
                        "[ct-trace-arm64] MEM EA divergence: case={} class={} step={} pc=0x{:x} ref_ea=0x{:x} cur_ea=0x{:x}",
                        self.case_id, self.class_id, idx, regs.pc, ref_step.ea, ea
                    );
                }
            }
        }
    }
}

/// Runs `child_fn` inside a `fork()`ed child traced natively by hardware `PTRACE_SINGLESTEP`.
/// Panics if the child fails or exits non-zero.
pub fn run_under_ptrace(child_fn: impl FnOnce()) {
    pin_to_big_core();
    // SAFETY: Single-threaded test invocation (`--test-threads=1`); child exits via `_exit`.
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork() failed for ARM64 ptrace ct-trace");

    if pid == 0 {
        // SAFETY: Child requests tracing by its parent and stops immediately via `brk #0`?
        // Using `raise(SIGSTOP)` or `ptrace(PTRACE_TRACEME)` followed by `brk #0` synchronizes cleanly.
        let rc = unsafe {
            ptrace(
                PTRACE_TRACEME,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if rc < 0 {
            unsafe { _exit(97) };
        }
        // Signal readiness to parent with a `brk #0` trap; parent advances `pc += 4` and continues.
        unsafe {
            core::arch::asm!("brk #0", options(nomem, nostack));
        }
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(child_fn));
        let code = if res.is_ok() { 0 } else { 1 };
        unsafe { _exit(code) };
    }

    let mut status: c_int = 0;
    let mut session = TraceSession::new();

    // Wait for initial `brk #0` readiness stop.
    let w = unsafe { waitpid(pid, &raw mut status, 0) };
    assert_eq!(w, pid, "waitpid initial stop failed");
    let mut regs = get_regs(pid).expect("initial get_regs");
    regs.pc = regs.pc.wrapping_add(4);
    set_regs(pid, &regs).expect("initial set_regs");
    unsafe {
        ptrace(
            PTRACE_CONT,
            pid,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
    }

    loop {
        let w = unsafe { waitpid(pid, &raw mut status, 0) };
        assert_eq!(w, pid, "waitpid failed");

        let low7 = status & 0x7f;
        if low7 == 0 {
            let exit_code = (status >> 8) & 0xff;
            assert_eq!(
                exit_code, 0,
                "ARM64 ptrace ct-trace child exited with status {exit_code}"
            );
            return;
        }
        if low7 != 0x7f {
            panic!("ARM64 ptrace ct-trace child terminated by signal {low7}");
        }

        let sig = (status >> 8) & 0xff;
        if sig != SIGTRAP {
            let req = if session.active {
                PTRACE_SINGLESTEP
            } else {
                PTRACE_CONT
            };
            unsafe {
                ptrace(
                    req,
                    pid,
                    core::ptr::null_mut(),
                    (sig as c_uint) as usize as *mut c_void,
                );
            }
            continue;
        }

        let mut regs = get_regs(pid).expect("get_regs");
        let insn = read_insn_local(regs.pc);

        if insn == BRK_BEGIN {
            let case_id = regs.regs[0];
            let class_id = regs.regs[1];
            session.begin(case_id, class_id);
            regs.pc = regs.pc.wrapping_add(4);
            set_regs(pid, &regs).expect("set_regs begin");
            let req = if session.active {
                PTRACE_SINGLESTEP
            } else {
                PTRACE_CONT
            };
            unsafe {
                ptrace(req, pid, core::ptr::null_mut(), core::ptr::null_mut());
            }
        } else if insn == BRK_END {
            let case_id = regs.regs[0];
            let class_id = regs.regs[1];
            session.end(case_id, class_id);
            regs.pc = regs.pc.wrapping_add(4);
            set_regs(pid, &regs).expect("set_regs end");
            unsafe {
                ptrace(
                    PTRACE_CONT,
                    pid,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                );
            }
        } else if insn == BRK_QUERY {
            regs.regs[0] = session.flags | TRACE_FLAG_ACTIVE;
            regs.pc = regs.pc.wrapping_add(4);
            set_regs(pid, &regs).expect("set_regs query");
            let req = if session.active {
                PTRACE_SINGLESTEP
            } else {
                PTRACE_CONT
            };
            unsafe {
                ptrace(req, pid, core::ptr::null_mut(), core::ptr::null_mut());
            }
        } else {
            if session.active {
                session.on_step(&regs, insn);
            }
            let req = if session.active {
                PTRACE_SINGLESTEP
            } else {
                PTRACE_CONT
            };
            unsafe {
                ptrace(req, pid, core::ptr::null_mut(), core::ptr::null_mut());
            }
        }
    }
}
