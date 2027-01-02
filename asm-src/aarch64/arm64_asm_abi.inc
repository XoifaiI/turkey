/*
 * arm64_asm_abi.inc - Shared AArch64 assembly ABI, BTI/PAC, and symbol helpers
 * (MIT OR Apache-2.0).
 *
 * Rules for all AArch64 .S files:
 *  - Never read or write x18, the platform register (Android SCS, macOS, Win64).
 *  - Every global function starts with a BTI landing pad (hint #34 = bti c).
 *  - ELF objects carry GNU_PROPERTY_AARCH64_FEATURE_1_BTI | PAC, so linking with
 *    -mbranch-protection=standard keeps the BTI and PAC notes.
 *  - ELF objects carry a non-executable stack note.
 */

#ifndef TURKEY_ARM64_ASM_ABI_INC
#define TURKEY_ARM64_ASM_ABI_INC

#if defined(__APPLE__)
#define TURKEY_ASM_SYM(name) _##name
#define TURKEY_ASM_LOCAL(name) L_##name
#else
#define TURKEY_ASM_SYM(name) name
#define TURKEY_ASM_LOCAL(name) .L_##name
#endif

.macro TURKEY_ASM_RODATA
#if defined(__APPLE__)
    .section __TEXT,__const
#elif defined(_WIN32)
    .section .rdata,"dr"
#else
    .section .rodata
#endif
.endm

.macro TURKEY_ASM_FUNC name
    .text
    .p2align 4
#if defined(__APPLE__)
    .globl _\name
    .private_extern _\name
_\name:
#elif defined(_WIN32)
    .globl \name
\name:
#else
    .globl \name
    .hidden \name
    .type \name, %function
\name:
#endif
    hint #34
.endm

.macro TURKEY_ASM_END name
#if !defined(__APPLE__) && !defined(_WIN32)
    .size \name, . - \name
#endif
.endm

.macro TURKEY_ASM_ADR_LOCAL reg, sym
#if defined(__APPLE__)
    adrp \reg, \sym@PAGE
    add  \reg, \reg, \sym@PAGEOFF
#else
    adrp \reg, \sym
    add  \reg, \reg, :lo12:\sym
#endif
.endm

.macro TURKEY_ASM_NOTES
#if defined(__ELF__)
    .section .note.GNU-stack,"",%progbits
    .section .note.gnu.property,"a",%note
    .p2align 3
    .long 4
    .long 16
    .long 5
    .asciz "GNU"
    .long 0xc0000000
    .long 4
    .long 3
    .long 0
#endif
.endm

#endif /* TURKEY_ARM64_ASM_ABI_INC */
