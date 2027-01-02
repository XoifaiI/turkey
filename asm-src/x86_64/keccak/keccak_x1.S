/*
 * keccak_x1.S - scalar Keccak-f[1600] for x86-64 with BMI1 + BMI2 (MIT OR Apache-2.0).
 *
 * Two rounds per loop iteration, 200B of stack.
 *
 * Register map (inside the 2-round loop):
 *   %rdi                  : state pointer (uint64_t[25])
 *   %rsp                  : 200B second state e[25]; 144/192 hold D3/D4, 176 holds rc_ptr
 *   %r8..%r12             : column parities C0..C4 kept across rounds (computed in chi)
 *   %rsi, %rbp, %rdx      : carry a18 (Row3->Row0), a24 (Row4->Row0), a22 (Row4->Row1)
 *   %rax, %rbx, %rcx      : theta D0, D1, D2
 *   %rsi, %rbp, %r13..%r15: current plane rotated lanes B0..B4 (inside rows 0..3)
 */

#include "x86_asm_abi.inc"

/* One round: C0..C4 in r8..r12, a18 in rsi, a24 in rbp, a22 in rdx on entry and exit. */
.macro KECCAK_X1_ROUND src, dst, rc_off
    /* Theta: D0..D2 in rax, rbx, rcx; D3 in r14 (spilled 144), D4 in r15 (spilled 192). */
    rorxq   $63, %r9,  %rax
    rorxq   $63, %r10, %rbx
    rorxq   $63, %r11, %rcx
    rorxq   $63, %r12, %r14
    rorxq   $63, %r8,  %r15
    xorq    %r12, %rax
    xorq    %r8,  %rbx
    xorq    %r9,  %rcx
    xorq    %r10, %r14
    xorq    %r11, %r15
    movq    %r14, 144(%rsp)
    movq    %r15, 192(%rsp)

    /* Row 0: a0(0), a6(44), a12(43), a18(21, rsi), a24(14, rbp) + iota; rdx(a22) unchanged */
    xorq    %rsi, %r14
    rorxq   $43, %r14, %r14
    xorq    %rbp, %r15
    rorxq   $50, %r15, %r15
    movq    %rax, %rsi
    xorq      0(\src), %rsi
    movq    %rbx, %rbp
    xorq     48(\src), %rbp
    rorxq   $20, %rbp, %rbp
    movq    %rcx, %r13
    xorq     96(\src), %r13
    rorxq   $21, %r13, %r13

    andnq   %r13, %rbp, %r8
    andnq   %r14, %r13, %r9
    andnq   %r15, %r14, %r10
    andnq   %rsi, %r15, %r11
    andnq   %rbp, %rsi, %r12
    xorq    %rsi, %r8
    movq    176(%rsp), %rsi
    xorq    \rc_off(%rsi), %r8
    xorq    %rbp, %r9
    xorq    %r13, %r10
    xorq    %r14, %r11
    xorq    %r15, %r12
    movq    %r8,   0(\dst)
    movq    %r9,   8(\dst)
    movq    %r10, 16(\dst)
    movq    %r11, 24(\dst)
    movq    %r12, 32(\dst)

    /* Row 1: a3(28), a9(20), a10(3), a16(45), a22(61, in rdx) */
    movq     24(\src), %rsi
    xorq    144(%rsp), %rsi
    rorxq   $36, %rsi, %rsi
    movq     72(\src), %rbp
    xorq    192(%rsp), %rbp
    rorxq   $44, %rbp, %rbp
    movq    %rax, %r13
    xorq     80(\src), %r13
    rorxq   $61, %r13, %r13
    movq    %rbx, %r14
    xorq    128(\src), %r14
    rorxq   $19, %r14, %r14
    xorq    %rcx, %rdx
    rorxq   $3,  %rdx, %r15

    andnq   %r13, %rbp, %rdx
    xorq    %rsi, %rdx
    movq    %rdx, 40(\dst)
    xorq    %rdx, %r8
    andnq   %r14, %r13, %rdx
    xorq    %rbp, %rdx
    movq    %rdx, 48(\dst)
    xorq    %rdx, %r9
    andnq   %r15, %r14, %rdx
    xorq    %r13, %rdx
    movq    %rdx, 56(\dst)
    xorq    %rdx, %r10
    andnq   %rsi, %r15, %r13
    xorq    %r14, %r13
    movq    %r13, 64(\dst)
    xorq    %r13, %r11
    andnq   %rbp, %rsi, %r14
    xorq    %r15, %r14
    movq    %r14, 72(\dst)
    xorq    %r14, %r12

    /* Row 2: a1(1), a7(6), a13(25), a19(8), a20(18) */
    movq    %rbx, %rsi
    xorq      8(\src), %rsi
    rorxq   $63, %rsi, %rsi
    movq    %rcx, %rbp
    xorq     56(\src), %rbp
    rorxq   $58, %rbp, %rbp
    movq    104(\src), %r13
    xorq    144(%rsp), %r13
    rorxq   $39, %r13, %r13
    movq    152(\src), %r14
    xorq    192(%rsp), %r14
    rorxq   $56, %r14, %r14
    movq    %rax, %r15
    xorq    160(\src), %r15
    rorxq   $46, %r15, %r15

    andnq   %r13, %rbp, %rdx
    xorq    %rsi, %rdx
    movq    %rdx, 80(\dst)
    xorq    %rdx, %r8
    andnq   %r14, %r13, %rdx
    xorq    %rbp, %rdx
    movq    %rdx, 88(\dst)
    xorq    %rdx, %r9
    andnq   %r15, %r14, %rdx
    xorq    %r13, %rdx
    movq    %rdx, 96(\dst)
    xorq    %rdx, %r10
    andnq   %rsi, %r15, %r13
    xorq    %r14, %r13
    movq    %r13, 104(\dst)
    xorq    %r13, %r11
    andnq   %rbp, %rsi, %r14
    xorq    %r15, %r14
    movq    %r14, 112(\dst)
    xorq    %r14, %r12

    /* Row 3: a4(27), a5(36), a11(10), a17(15), a23(56); keep out18 (a18) in %rsi */
    movq     32(\src), %rsi
    xorq    192(%rsp), %rsi
    rorxq   $37, %rsi, %rsi
    movq    %rax, %rbp
    xorq     40(\src), %rbp
    rorxq   $28, %rbp, %rbp
    movq    %rbx, %r13
    xorq     88(\src), %r13
    rorxq   $54, %r13, %r13
    movq    %rcx, %r14
    xorq    136(\src), %r14
    rorxq   $49, %r14, %r14
    movq    184(\src), %r15
    xorq    144(%rsp), %r15
    rorxq   $8,  %r15, %r15

    andnq   %r13, %rbp, %rdx
    xorq    %rsi, %rdx
    movq    %rdx, 120(\dst)
    xorq    %rdx, %r8
    andnq   %r14, %r13, %rdx
    xorq    %rbp, %rdx
    movq    %rdx, 128(\dst)
    xorq    %rdx, %r9
    andnq   %r15, %r14, %rdx
    xorq    %r13, %rdx
    movq    %rdx, 136(\dst)
    xorq    %rdx, %r10
    andnq   %rbp, %rsi, %r13
    xorq    %r15, %r13
    movq    %r13, 152(\dst)
    xorq    %r13, %r12
    andnq   %rsi, %r15, %rsi
    xorq    %r14, %rsi
    xorq    %rsi, %r11

    /* Row 4: a2(62), a8(55), a14(39), a15(41), a21(2); keep rsi(a18), rdx(a22), rbp(a24) */
    xorq     16(\src), %rcx
    rorxq   $2,  %rcx, %rcx
    movq     64(\src), %rbp
    xorq    144(%rsp), %rbp
    rorxq   $9,  %rbp, %rbp
    movq    112(\src), %r13
    xorq    192(%rsp), %r13
    rorxq   $25, %r13, %r13
    xorq    120(\src), %rax
    rorxq   $23, %rax, %rax
    xorq    168(\src), %rbx
    rorxq   $62, %rbx, %rbx

    /* B0=rcx, B1=rbp, B2=r13, B3=rax, B4=rbx; out22->rdx, out24->rbp */
    andnq   %r13, %rbp, %r14
    andnq   %rax, %r13, %r15
    andnq   %rbx, %rax, %rdx
    xorq    %rcx, %r14
    xorq    %rbp, %r15
    xorq    %r13, %rdx
    movq    %r14, 160(\dst)
    xorq    %r14, %r8
    movq    %r15, 168(\dst)
    xorq    %r15, %r9
    xorq    %rdx, %r10
    andnq   %rcx, %rbx, %r14
    andnq   %rbp, %rcx, %rbp
    xorq    %rax, %r14
    xorq    %rbx, %rbp
    movq    %r14, 184(\dst)
    xorq    %r14, %r11
    xorq    %rbp, %r12
.endm

FUNC_BEGIN(turkey_keccak_x1_asm)
    SAVE_GPRS
#if ABI_WIN64
    movq    ARG1, %rdi
#endif
    /* 200B frame for e[25] (rsp becomes 16B aligned); 144/192=D3/D4, 176=rc_ptr. */
    subq    $200, %rsp
    leaq    SYM(turkey_keccak_rc)(%rip), %rax
    movq    %rax, 176(%rsp)

    /* Initial C0..C4 in r8..r12, plus a18->rsi, a22->rdx, a24->rbp */
    movq      0(%rdi), %r8
    movq      8(%rdi), %r9
    movq     16(%rdi), %r10
    movq     24(%rdi), %r11
    movq     32(%rdi), %r12
    xorq     40(%rdi), %r8
    xorq     48(%rdi), %r9
    xorq     56(%rdi), %r10
    xorq     64(%rdi), %r11
    xorq     72(%rdi), %r12
    xorq     80(%rdi), %r8
    xorq     88(%rdi), %r9
    xorq     96(%rdi), %r10
    xorq    104(%rdi), %r11
    xorq    112(%rdi), %r12
    xorq    120(%rdi), %r8
    xorq    128(%rdi), %r9
    xorq    136(%rdi), %r10
    movq    144(%rdi), %rsi
    xorq    %rsi, %r11
    xorq    152(%rdi), %r12
    xorq    160(%rdi), %r8
    xorq    168(%rdi), %r9
    movq    176(%rdi), %rdx
    xorq    %rdx, %r10
    xorq    184(%rdi), %r11
    movq    192(%rdi), %rbp
    xorq    %rbp, %r12

.p2align 5
.Lx1_loop:
    KECCAK_X1_ROUND %rdi, %rsp, 0
    KECCAK_X1_ROUND %rsp, %rdi, 8
    movq    176(%rsp), %rax
    addq    $16, %rax
    movq    %rax, 176(%rsp)
    leaq    SYM(turkey_keccak_rc)+192(%rip), %rbx
    cmpq    %rbx, %rax
    jne     .Lx1_loop

    /* Store final register-carried lanes a18, a22, a24 back to state. */
    movq    %rsi, 144(%rdi)
    movq    %rdx, 176(%rdi)
    movq    %rbp, 192(%rdi)

    /* Wipe all stack slots (e[0..24] + D3/D4/rc_ptr). */
    xorl    %eax, %eax
    movq    %rax,   0(%rsp)
    movq    %rax,   8(%rsp)
    movq    %rax,  16(%rsp)
    movq    %rax,  24(%rsp)
    movq    %rax,  32(%rsp)
    movq    %rax,  40(%rsp)
    movq    %rax,  48(%rsp)
    movq    %rax,  56(%rsp)
    movq    %rax,  64(%rsp)
    movq    %rax,  72(%rsp)
    movq    %rax,  80(%rsp)
    movq    %rax,  88(%rsp)
    movq    %rax,  96(%rsp)
    movq    %rax, 104(%rsp)
    movq    %rax, 112(%rsp)
    movq    %rax, 120(%rsp)
    movq    %rax, 128(%rsp)
    movq    %rax, 136(%rsp)
    movq    %rax, 144(%rsp)
    movq    %rax, 152(%rsp)
    movq    %rax, 160(%rsp)
    movq    %rax, 168(%rsp)
    movq    %rax, 176(%rsp)
    movq    %rax, 184(%rsp)
    movq    %rax, 192(%rsp)

    addq    $200, %rsp
    RESTORE_GPRS
    ret
FUNC_END(turkey_keccak_x1_asm)

NOTE_GNU_STACK
