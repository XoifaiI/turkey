// Stack-switching assembly trampoline requires unsafe.
#![allow(unsafe_code)]

use core::ffi::c_void;

// Win64 x86-64: updates NT_TIB StackBase (gs:[8]) and StackLimit (gs:[16]) for __chkstk/SEH,
// reserves the 32-byte Win64 shadow space, and preserves callee-saved rbx/r12/r13.
#[cfg(all(target_arch = "x86_64", windows))]
core::arch::global_asm!(
    ".globl turkey_mem_stack_trampoline",
    "turkey_mem_stack_trampoline:",
    "push rbx",
    "push r12",
    "push r13",
    "mov rbx, rsp",
    "mov r12, qword ptr gs:[8]",
    "mov r13, qword ptr gs:[16]",
    "mov qword ptr gs:[8], rcx",
    "mov qword ptr gs:[16], r9",
    "lea rsp, [rcx - 32]",
    "mov rcx, r8",
    "call rdx",
    "mov qword ptr gs:[8], r12",
    "mov qword ptr gs:[16], r13",
    "mov rsp, rbx",
    "pop r13",
    "pop r12",
    "pop rbx",
    "ret",
);

#[cfg(all(target_arch = "x86_64", target_os = "macos"))]
core::arch::global_asm!(
    ".globl _turkey_mem_stack_trampoline",
    ".private_extern _turkey_mem_stack_trampoline",
    "_turkey_mem_stack_trampoline:",
    "push rbx",
    "mov rbx, rsp",
    "mov rsp, rdi",
    "mov rdi, rdx",
    "call rsi",
    "mov rsp, rbx",
    "pop rbx",
    "ret",
);

#[cfg(all(target_arch = "x86_64", not(windows), not(target_os = "macos")))]
core::arch::global_asm!(
    ".globl turkey_mem_stack_trampoline",
    ".hidden turkey_mem_stack_trampoline",
    ".type turkey_mem_stack_trampoline, @function",
    "turkey_mem_stack_trampoline:",
    "push rbx",
    "mov rbx, rsp",
    "mov rsp, rdi",
    "mov rdi, rdx",
    "call rsi",
    "mov rsp, rbx",
    "pop rbx",
    "ret",
    ".size turkey_mem_stack_trampoline, .-turkey_mem_stack_trampoline",
);

// Win64 ARM64: x18 holds the TEB (StackBase at +8, StackLimit at +16); saves x19-x21 and LR.
#[cfg(all(target_arch = "aarch64", windows))]
core::arch::global_asm!(
    ".globl turkey_mem_stack_trampoline",
    "turkey_mem_stack_trampoline:",
    "stp x19, x30, [sp, #-16]!",
    "stp x20, x21, [sp, #-16]!",
    "mov x19, sp",
    "ldr x20, [x18, #8]",
    "ldr x21, [x18, #16]",
    "str x0, [x18, #8]",
    "str x3, [x18, #16]",
    "mov sp, x0",
    "mov x0, x2",
    "blr x1",
    "str x20, [x18, #8]",
    "str x21, [x18, #16]",
    "mov sp, x19",
    "ldp x20, x21, [sp], #16",
    "ldp x19, x30, [sp], #16",
    "ret",
);

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
core::arch::global_asm!(
    ".globl _turkey_mem_stack_trampoline",
    ".private_extern _turkey_mem_stack_trampoline",
    "_turkey_mem_stack_trampoline:",
    "stp x19, x30, [sp, #-16]!",
    "mov x19, sp",
    "mov sp, x0",
    "mov x0, x2",
    "blr x1",
    "mov sp, x19",
    "ldp x19, x30, [sp], #16",
    "ret",
);

#[cfg(all(target_arch = "aarch64", not(windows), not(target_os = "macos")))]
core::arch::global_asm!(
    ".globl turkey_mem_stack_trampoline",
    ".hidden turkey_mem_stack_trampoline",
    ".type turkey_mem_stack_trampoline, @function",
    "turkey_mem_stack_trampoline:",
    "stp x19, x30, [sp, #-16]!",
    "mov x19, sp",
    "mov sp, x0",
    "mov x0, x2",
    "blr x1",
    "mov sp, x19",
    "ldp x19, x30, [sp], #16",
    "ret",
    ".size turkey_mem_stack_trampoline, .-turkey_mem_stack_trampoline",
);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
unsafe extern "C" {
    fn turkey_mem_stack_trampoline(
        stack_top: usize,
        thunk: extern "C" fn(*mut c_void),
        ctx: *mut c_void,
        stack_bottom: usize,
    );
}

/// # Safety
/// - `[stack_bottom .. stack_top)` must be valid, uniquely owned, writable memory of at least 64 bytes.
/// - `stack_top` must be 16-byte aligned and greater than `stack_bottom`.
/// - `thunk` must not unwind across the FFI boundary.
#[inline(never)]
pub(crate) unsafe fn switch_and_call(
    stack_bottom: *mut u8,
    stack_top: *mut u8,
    thunk: extern "C" fn(*mut c_void),
    ctx: *mut c_void,
) -> Result<(), turkey::Error> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let top = stack_top.addr() & !15usize;
        let bottom = stack_bottom.addr();
        // SAFETY: Caller guarantees valid writable stack memory and non-unwinding `thunk`.
        unsafe {
            turkey_mem_stack_trampoline(top, thunk, ctx, bottom);
        }
        Ok(())
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (stack_bottom, stack_top, thunk, ctx);
        Err(turkey::Error::UnsupportedCpu)
    }
}
