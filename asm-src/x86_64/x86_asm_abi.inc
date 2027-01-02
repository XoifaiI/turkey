/*
 * x86_asm_abi.inc - Shared x86-64 ABI, CET (IBT + SHSTK), and assembler
 * directives for Linux (ELF), Windows (COFF), and macOS (Mach-O)
 * (MIT OR Apache-2.0).
 *
 * Apple's assembler mode expands $0..$9 and $n inside macros that have no parameters, so
 * immediates there are written $(1) instead of $1. It also needs commas between macro arguments.
 */

/* Intel CET IBT landing pad (decodes as multi-byte NOP on pre-CET CPUs). */
#define CET_ENDBR .byte 0xf3, 0x0f, 0x1e, 0xfa

#if defined(__APPLE__)
#define SYM(name) _##name
#define FUNC_BEGIN(name) \
    .text; \
    .p2align 5; \
    .globl SYM(name); \
    .private_extern SYM(name); \
SYM(name):; \
    .cfi_startproc; \
    CET_ENDBR
#define FUNC_END(name) .cfi_endproc
#define RODATA_SECTION .section __TEXT,__const
#define NOTE_GNU_STACK
#elif defined(_WIN32) || defined(__CYGWIN__)
#define SYM(name) name
#define FUNC_BEGIN(name) \
    .text; \
    .p2align 5; \
    .globl SYM(name); \
SYM(name):; \
    CET_ENDBR
#define FUNC_END(name)
#define RODATA_SECTION .section .rdata,"dr"
#define NOTE_GNU_STACK
#else
#define SYM(name) name
#define FUNC_BEGIN(name) \
    .text; \
    .p2align 5; \
    .globl SYM(name); \
    .hidden SYM(name); \
    .type SYM(name), @function; \
SYM(name):; \
    .cfi_startproc; \
    CET_ENDBR
#define FUNC_END(name) \
    .cfi_endproc; \
    .size SYM(name), .-SYM(name)
#define RODATA_SECTION .section .rodata
/* Non-executable stack + ELF GNU property note advertising CET IBT & SHSTK. */
#define NOTE_GNU_STACK \
    .section .note.GNU-stack,"",@progbits; \
    .section .note.gnu.property,"a"; \
    .p2align 3; \
    .long 1f - 0f; \
    .long 4f - 1f; \
    .long 5; \
0:; \
    .asciz "GNU"; \
1:; \
    .p2align 3; \
    .long 0xc0000002; \
    .long 3f - 2f; \
2:; \
    .long 0x00000003; \
3:; \
    .p2align 3; \
4:
#endif

#if defined(_WIN32) || defined(__CYGWIN__)
#define ABI_WIN64 1
#define ARG1 %rcx
#define ARG2 %rdx
#define ARG3 %r8
#define ARG4 %r9
#else
#define ABI_WIN64 0
#define ARG1 %rdi
#define ARG2 %rsi
#define ARG3 %rdx
#define ARG4 %rcx
#endif

/* Both branches push an even count (8 on Win64, 6 on SysV), leaving rsp == 8 mod 16. */
.macro SAVE_GPRS
    pushq   %rbx
    pushq   %rbp
    pushq   %r12
    pushq   %r13
    pushq   %r14
    pushq   %r15
#if ABI_WIN64
    pushq   %rdi
    pushq   %rsi
#endif
.endm

.macro RESTORE_GPRS
#if ABI_WIN64
    popq    %rsi
    popq    %rdi
#endif
    popq    %r15
    popq    %r14
    popq    %r13
    popq    %r12
    popq    %rbp
    popq    %rbx
.endm

/* Save/restore Win64 callee-saved xmm6..xmm15 at base_off(%rsp) (160 bytes). */
.macro SAVE_XMMS_WIN64 base_off
#if ABI_WIN64
    vmovdqu %xmm6,  (\base_off +   0)(%rsp)
    vmovdqu %xmm7,  (\base_off +  16)(%rsp)
    vmovdqu %xmm8,  (\base_off +  32)(%rsp)
    vmovdqu %xmm9,  (\base_off +  48)(%rsp)
    vmovdqu %xmm10, (\base_off +  64)(%rsp)
    vmovdqu %xmm11, (\base_off +  80)(%rsp)
    vmovdqu %xmm12, (\base_off +  96)(%rsp)
    vmovdqu %xmm13, (\base_off + 112)(%rsp)
    vmovdqu %xmm14, (\base_off + 128)(%rsp)
    vmovdqu %xmm15, (\base_off + 144)(%rsp)
#endif
.endm

.macro RESTORE_XMMS_WIN64 base_off
#if ABI_WIN64
    vmovdqu (\base_off +   0)(%rsp), %xmm6
    vmovdqu (\base_off +  16)(%rsp), %xmm7
    vmovdqu (\base_off +  32)(%rsp), %xmm8
    vmovdqu (\base_off +  48)(%rsp), %xmm9
    vmovdqu (\base_off +  64)(%rsp), %xmm10
    vmovdqu (\base_off +  80)(%rsp), %xmm11
    vmovdqu (\base_off +  96)(%rsp), %xmm12
    vmovdqu (\base_off + 112)(%rsp), %xmm13
    vmovdqu (\base_off + 128)(%rsp), %xmm14
    vmovdqu (\base_off + 144)(%rsp), %xmm15
#endif
.endm

/* Wipe the Win64 xmm6..xmm15 save area right after restoring it (no-op on SysV). */
.macro WIPE_XMMS_WIN64 base_off
#if ABI_WIN64
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqu %xmm0, (\base_off +   0)(%rsp)
    vmovdqu %xmm0, (\base_off +  16)(%rsp)
    vmovdqu %xmm0, (\base_off +  32)(%rsp)
    vmovdqu %xmm0, (\base_off +  48)(%rsp)
    vmovdqu %xmm0, (\base_off +  64)(%rsp)
    vmovdqu %xmm0, (\base_off +  80)(%rsp)
    vmovdqu %xmm0, (\base_off +  96)(%rsp)
    vmovdqu %xmm0, (\base_off + 112)(%rsp)
    vmovdqu %xmm0, (\base_off + 128)(%rsp)
    vmovdqu %xmm0, (\base_off + 144)(%rsp)
#endif
.endm
