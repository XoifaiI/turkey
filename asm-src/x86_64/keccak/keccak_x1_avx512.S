/*
 * keccak_x1_avx512.S - 1-way Keccak-f[1600] with AVX-512VL, register-resident
 * absorb and multi-block squeeze loops (MIT OR Apache-2.0).
 *
 *   void turkey_keccak_x1_avx512_asm(
 *       uint64_t state[25], const uint8_t *in, size_t rate_lanes, size_t nblocks
 *   );
 *   void turkey_keccak_x1_squeeze_avx512_asm(
 *       uint64_t state[25], uint8_t *out, size_t rate_lanes, size_t nblocks
 *   );
 * If in == NULL in x1_avx512_asm, runs nblocks permutations on state. Otherwise
 * absorbs nblocks blocks (rate_lanes in {9, 17, 21}). x1_squeeze_avx512_asm
 * permutes and writes nblocks full rate blocks to out without reloading state
 * or re-saving Win64 XMM registers between blocks.
 *
 * Register map:
 *   %rax           : state pointer (uint64_t[25])
 *   %r10           : input/output pointer
 *   %r8            : public rate in bytes (72, 136, or 168)
 *   %r9            : public block counter (nblocks -> 0)
 *   %r11           : base pointer to turkey_keccak_rc[24]
 *   %rcx           : round-constant cursor inside 24-round loop
 *   %edx           : unrolled round-group counter
 *   %xmm0..%xmm31  : 25 state lanes + 7 scratch registers (pi by renaming)
 */

#include "x86_asm_abi.inc"

/* One 1-way round. Theta/Rho of the next row runs before Chi of the current one. */
.macro KECCAK_X1_AVX512_ROUND a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, \
        a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, \
        a20, a21, a22, a23, a24, t0, t1, t2, t3, t4, t5, t6, rc_off
    vmovdqa64  \a0, \t0
    vmovdqa64  \a1, \t1
    vmovdqa64  \a2, \t2
    vmovdqa64  \a3, \t3
    vmovdqa64  \a4, \t4
    vpternlogq $(0x96), \a5,  \a10, \t0
    vpternlogq $(0x96), \a6,  \a11, \t1
    vpternlogq $(0x96), \a7,  \a12, \t2
    vpternlogq $(0x96), \a8,  \a13, \t3
    vpternlogq $(0x96), \a9,  \a14, \t4
    vpternlogq $(0x96), \a15, \a20, \t0
    vpternlogq $(0x96), \a16, \a21, \t1
    vpternlogq $(0x96), \a17, \a22, \t2
    vpternlogq $(0x96), \a18, \a23, \t3
    vpternlogq $(0x96), \a19, \a24, \t4

    vprolq     $(1), \t1, \t6
    vprolq     $(1), \t0, \t5
    vpxorq     \t4, \t6, \t6
    vprolq     $(1), \t4, \t4
    vpxorq     \t3, \t5, \t5
    vprolq     $(1), \t3, \t3
    vpxorq     \t2, \t4, \t4
    vprolq     $(1), \t2, \t2
    vpxorq     \t1, \t3, \t3
    vpxorq     \t0, \t2, \t2

    vpxorq     \t6, \a0,  \a0
    vpxorq     \t2, \a6,  \a6
    vpxorq     \t3, \a12, \a12
    vpxorq     \t4, \a18, \a18
    vpxorq     \t5, \a24, \a24
    vprolq     $(44), \a6,  \a6
    vprolq     $(43), \a12, \a12
    vprolq     $(21), \a18, \a18
    vprolq     $(14), \a24, \a24

    vpxorq     \t4, \a3,  \a3
    vpxorq     \t5, \a9,  \a9
    vpxorq     \t6, \a10, \a10
    vpxorq     \t2, \a16, \a16
    vpxorq     \t3, \a22, \a22
    vprolq     $(28), \a3,  \a3
    vprolq     $(20), \a9,  \a9
    vprolq     $(3),  \a10, \a10
    vprolq     $(45), \a16, \a16
    vprolq     $(61), \a22, \a22
    vmovdqa64  \a0, \t0
    vmovdqa64  \a6, \t1
    vpternlogq $(0xD2), \a12, \a6,  \t0
    vpternlogq $(0xD2), \a18, \a12, \t1
    vpternlogq $(0xD2), \a24, \a18, \a12
    vpternlogq $(0xD2), \a0,  \a24, \a18
    vpternlogq $(0xD2), \a6,  \a0,  \a24
    vpxorq     \rc_off(%rcx){1to2}, \t0, \t0

    vpxorq     \t2, \a1,  \a1
    vpxorq     \t3, \a7,  \a7
    vpxorq     \t4, \a13, \a13
    vpxorq     \t5, \a19, \a19
    vpxorq     \t6, \a20, \a20
    vprolq     $(1),  \a1,  \a1
    vprolq     $(6),  \a7,  \a7
    vprolq     $(25), \a13, \a13
    vprolq     $(8),  \a19, \a19
    vprolq     $(18), \a20, \a20
    vmovdqa64  \a3, \a0
    vmovdqa64  \a9, \a6
    vpternlogq $(0xD2), \a10, \a9,  \a0
    vpternlogq $(0xD2), \a16, \a10, \a6
    vpternlogq $(0xD2), \a22, \a16, \a10
    vpternlogq $(0xD2), \a3,  \a22, \a16
    vpternlogq $(0xD2), \a9,  \a3,  \a22

    vpxorq     \t5, \a4,  \a4
    vpxorq     \t6, \a5,  \a5
    vpxorq     \t2, \a11, \a11
    vpxorq     \t3, \a17, \a17
    vpxorq     \t4, \a23, \a23
    vprolq     $(27), \a4,  \a4
    vprolq     $(36), \a5,  \a5
    vprolq     $(10), \a11, \a11
    vprolq     $(15), \a17, \a17
    vprolq     $(56), \a23, \a23
    vmovdqa64  \a1, \a3
    vmovdqa64  \a7, \a9
    vpternlogq $(0xD2), \a13, \a7,  \a3
    vpternlogq $(0xD2), \a19, \a13, \a9
    vpternlogq $(0xD2), \a20, \a19, \a13
    vpternlogq $(0xD2), \a1,  \a20, \a19
    vpternlogq $(0xD2), \a7,  \a1,  \a20

    vpxorq     \t3, \a2,  \a2
    vpxorq     \t4, \a8,  \a8
    vpxorq     \t5, \a14, \a14
    vpxorq     \t6, \a15, \a15
    vpxorq     \t2, \a21, \a21
    vprolq     $(62), \a2,  \a2
    vprolq     $(55), \a8,  \a8
    vprolq     $(39), \a14, \a14
    vprolq     $(41), \a15, \a15
    vprolq     $(2),  \a21, \a21
    vmovdqa64  \a4, \a1
    vmovdqa64  \a5, \a7
    vpternlogq $(0xD2), \a11, \a5,  \a1
    vpternlogq $(0xD2), \a17, \a11, \a7
    vpternlogq $(0xD2), \a23, \a17, \a11
    vpternlogq $(0xD2), \a4,  \a23, \a17
    vpternlogq $(0xD2), \a5,  \a4,  \a23

    vmovdqa64  \a2, \a4
    vmovdqa64  \a8, \a5
    vpternlogq $(0xD2), \a14, \a8,  \a4
    vpternlogq $(0xD2), \a15, \a14, \a5
    vpternlogq $(0xD2), \a21, \a15, \a14
    vpternlogq $(0xD2), \a2,  \a21, \a15
    vpternlogq $(0xD2), \a8,  \a2,  \a21
.endm

/* Helper macro: run 24 rounds in xmm0..xmm24 using 6-round unrolled loop. */
.macro KECCAK_X1_PERMUTE_24 lbl_loop
    movq    %r11, %rcx
    movl    $(4), %edx
.p2align 5
\lbl_loop:
    KECCAK_X1_AVX512_ROUND %xmm0, %xmm1, %xmm2, %xmm3, %xmm4, %xmm5, %xmm6, %xmm7, %xmm8, %xmm9, %xmm10, %xmm11, %xmm12, %xmm13, %xmm14, %xmm15, %xmm16, %xmm17, %xmm18, %xmm19, %xmm20, %xmm21, %xmm22, %xmm23, %xmm24, %xmm25, %xmm26, %xmm27, %xmm28, %xmm29, %xmm30, %xmm31, 0
    KECCAK_X1_AVX512_ROUND %xmm25, %xmm26, %xmm12, %xmm18, %xmm24, %xmm0, %xmm6, %xmm10, %xmm16, %xmm22, %xmm3, %xmm9, %xmm13, %xmm19, %xmm20, %xmm1, %xmm7, %xmm11, %xmm17, %xmm23, %xmm4, %xmm5, %xmm14, %xmm15, %xmm21, %xmm2, %xmm8, %xmm27, %xmm28, %xmm29, %xmm30, %xmm31, 8
    KECCAK_X1_AVX512_ROUND %xmm2, %xmm8, %xmm13, %xmm17, %xmm21, %xmm25, %xmm6, %xmm3, %xmm7, %xmm14, %xmm18, %xmm22, %xmm19, %xmm23, %xmm4, %xmm26, %xmm10, %xmm9, %xmm11, %xmm15, %xmm24, %xmm0, %xmm20, %xmm1, %xmm5, %xmm12, %xmm16, %xmm27, %xmm28, %xmm29, %xmm30, %xmm31, 16
    KECCAK_X1_AVX512_ROUND %xmm12, %xmm16, %xmm19, %xmm11, %xmm5, %xmm2, %xmm6, %xmm18, %xmm10, %xmm20, %xmm17, %xmm14, %xmm23, %xmm15, %xmm24, %xmm8, %xmm3, %xmm22, %xmm9, %xmm1, %xmm21, %xmm25, %xmm4, %xmm26, %xmm0, %xmm13, %xmm7, %xmm27, %xmm28, %xmm29, %xmm30, %xmm31, 24
    KECCAK_X1_AVX512_ROUND %xmm13, %xmm7, %xmm23, %xmm9, %xmm0, %xmm12, %xmm6, %xmm17, %xmm3, %xmm4, %xmm11, %xmm20, %xmm15, %xmm1, %xmm21, %xmm16, %xmm18, %xmm14, %xmm22, %xmm26, %xmm5, %xmm2, %xmm24, %xmm8, %xmm25, %xmm19, %xmm10, %xmm27, %xmm28, %xmm29, %xmm30, %xmm31, 32
    KECCAK_X1_AVX512_ROUND %xmm19, %xmm10, %xmm15, %xmm22, %xmm25, %xmm13, %xmm6, %xmm11, %xmm18, %xmm24, %xmm9, %xmm4, %xmm1, %xmm26, %xmm5, %xmm7, %xmm17, %xmm20, %xmm14, %xmm8, %xmm0, %xmm12, %xmm21, %xmm16, %xmm2, %xmm23, %xmm3, %xmm27, %xmm28, %xmm29, %xmm30, %xmm31, 40
    vmovdqa64 %xmm10, %xmm15
    vmovdqa64 %xmm20, %xmm18
    vmovdqa64 %xmm25, %xmm20
    vmovdqa64 %xmm22, %xmm10
    vmovdqa64 %xmm5, %xmm22
    vmovdqa64 %xmm19, %xmm5
    vmovdqa64 %xmm16, %xmm19
    vmovdqa64 %xmm11, %xmm16
    vmovdqa64 %xmm24, %xmm11
    vmovdqa64 %xmm12, %xmm24
    vmovdqa64 %xmm26, %xmm12
    vmovdqa64 %xmm23, %xmm27
    vmovdqa64 %xmm7, %xmm23
    vmovdqa64 %xmm9, %xmm7
    vmovdqa64 %xmm21, %xmm9
    vmovdqa64 %xmm13, %xmm21
    vmovdqa64 %xmm8, %xmm13
    vmovdqa64 %xmm17, %xmm8
    vmovdqa64 %xmm4, %xmm17
    vmovdqa64 %xmm2, %xmm4
    vmovdqa64 %xmm1, %xmm2
    vmovdqa64 %xmm3, %xmm1
    vmovdqa64 %xmm14, %xmm3
    vmovdqa64 %xmm0, %xmm14
    vmovdqa64 %xmm27, %xmm0
    addq    $(48), %rcx
    decl    %edx
    jnz     \lbl_loop
.endm

FUNC_BEGIN(turkey_keccak_x1_avx512_asm)
#if ABI_WIN64
    movq    %rcx, %rax
    movq    %rdx, %r10
#else
    movq    %rdi, %rax
    movq    %rsi, %r10
    movq    %rdx, %r8
    movq    %rcx, %r9
#endif
    testq   %r9, %r9
    jz      .Lx1_avx512_ret
#if ABI_WIN64
    subq    $(160), %rsp
    SAVE_XMMS_WIN64 0
#endif
    shlq    $(3), %r8
    leaq    SYM(turkey_keccak_rc)(%rip), %r11
    vmovq   0(%rax), %xmm0
    vmovq   8(%rax), %xmm1
    vmovq   16(%rax), %xmm2
    vmovq   24(%rax), %xmm3
    vmovq   32(%rax), %xmm4
    vmovq   40(%rax), %xmm5
    vmovq   48(%rax), %xmm6
    vmovq   56(%rax), %xmm7
    vmovq   64(%rax), %xmm8
    vmovq   72(%rax), %xmm9
    vmovq   80(%rax), %xmm10
    vmovq   88(%rax), %xmm11
    vmovq   96(%rax), %xmm12
    vmovq   104(%rax), %xmm13
    vmovq   112(%rax), %xmm14
    vmovq   120(%rax), %xmm15
    vmovq   128(%rax), %xmm16
    vmovq   136(%rax), %xmm17
    vmovq   144(%rax), %xmm18
    vmovq   152(%rax), %xmm19
    vmovq   160(%rax), %xmm20
    vmovq   168(%rax), %xmm21
    vmovq   176(%rax), %xmm22
    vmovq   184(%rax), %xmm23
    vmovq   192(%rax), %xmm24
.Lx1_avx512_block:
    testq   %r10, %r10
    jz      .Lx1_avx512_perm
    vpxorq  0(%r10){1to2}, %xmm0, %xmm0
    vpxorq  8(%r10){1to2}, %xmm1, %xmm1
    vpxorq  16(%r10){1to2}, %xmm2, %xmm2
    vpxorq  24(%r10){1to2}, %xmm3, %xmm3
    vpxorq  32(%r10){1to2}, %xmm4, %xmm4
    vpxorq  40(%r10){1to2}, %xmm5, %xmm5
    vpxorq  48(%r10){1to2}, %xmm6, %xmm6
    vpxorq  56(%r10){1to2}, %xmm7, %xmm7
    vpxorq  64(%r10){1to2}, %xmm8, %xmm8
    cmpq    $(136), %r8
    jb      .Lx1_avx512_adv
    vpxorq  72(%r10){1to2}, %xmm9, %xmm9
    vpxorq  80(%r10){1to2}, %xmm10, %xmm10
    vpxorq  88(%r10){1to2}, %xmm11, %xmm11
    vpxorq  96(%r10){1to2}, %xmm12, %xmm12
    vpxorq  104(%r10){1to2}, %xmm13, %xmm13
    vpxorq  112(%r10){1to2}, %xmm14, %xmm14
    vpxorq  120(%r10){1to2}, %xmm15, %xmm15
    vpxorq  128(%r10){1to2}, %xmm16, %xmm16
    cmpq    $(168), %r8
    jb      .Lx1_avx512_adv
    vpxorq  136(%r10){1to2}, %xmm17, %xmm17
    vpxorq  144(%r10){1to2}, %xmm18, %xmm18
    vpxorq  152(%r10){1to2}, %xmm19, %xmm19
    vpxorq  160(%r10){1to2}, %xmm20, %xmm20
.Lx1_avx512_adv:
    addq    %r8, %r10
.Lx1_avx512_perm:
    KECCAK_X1_PERMUTE_24 .Lx1_avx512_loop
    decq    %r9
    jnz     .Lx1_avx512_block
    vmovq   %xmm0, 0(%rax)
    vmovq   %xmm1, 8(%rax)
    vmovq   %xmm2, 16(%rax)
    vmovq   %xmm3, 24(%rax)
    vmovq   %xmm4, 32(%rax)
    vmovq   %xmm5, 40(%rax)
    vmovq   %xmm6, 48(%rax)
    vmovq   %xmm7, 56(%rax)
    vmovq   %xmm8, 64(%rax)
    vmovq   %xmm9, 72(%rax)
    vmovq   %xmm10, 80(%rax)
    vmovq   %xmm11, 88(%rax)
    vmovq   %xmm12, 96(%rax)
    vmovq   %xmm13, 104(%rax)
    vmovq   %xmm14, 112(%rax)
    vmovq   %xmm15, 120(%rax)
    vmovq   %xmm16, 128(%rax)
    vmovq   %xmm17, 136(%rax)
    vmovq   %xmm18, 144(%rax)
    vmovq   %xmm19, 152(%rax)
    vmovq   %xmm20, 160(%rax)
    vmovq   %xmm21, 168(%rax)
    vmovq   %xmm22, 176(%rax)
    vmovq   %xmm23, 184(%rax)
    vmovq   %xmm24, 192(%rax)
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $(160), %rsp
#endif
.Lx1_avx512_ret:
    ret
FUNC_END(turkey_keccak_x1_avx512_asm)

/* Permute and write nblocks full rate blocks to out without reloading state. */
FUNC_BEGIN(turkey_keccak_x1_squeeze_avx512_asm)
#if ABI_WIN64
    movq    %rcx, %rax
    movq    %rdx, %r10
#else
    movq    %rdi, %rax
    movq    %rsi, %r10
    movq    %rdx, %r8
    movq    %rcx, %r9
#endif
    testq   %r9, %r9
    jz      .Lx1s_ret
#if ABI_WIN64
    subq    $(160), %rsp
    SAVE_XMMS_WIN64 0
#endif
    shlq    $(3), %r8
    leaq    SYM(turkey_keccak_rc)(%rip), %r11
    vmovq   0(%rax), %xmm0
    vmovq   8(%rax), %xmm1
    vmovq   16(%rax), %xmm2
    vmovq   24(%rax), %xmm3
    vmovq   32(%rax), %xmm4
    vmovq   40(%rax), %xmm5
    vmovq   48(%rax), %xmm6
    vmovq   56(%rax), %xmm7
    vmovq   64(%rax), %xmm8
    vmovq   72(%rax), %xmm9
    vmovq   80(%rax), %xmm10
    vmovq   88(%rax), %xmm11
    vmovq   96(%rax), %xmm12
    vmovq   104(%rax), %xmm13
    vmovq   112(%rax), %xmm14
    vmovq   120(%rax), %xmm15
    vmovq   128(%rax), %xmm16
    vmovq   136(%rax), %xmm17
    vmovq   144(%rax), %xmm18
    vmovq   152(%rax), %xmm19
    vmovq   160(%rax), %xmm20
    vmovq   168(%rax), %xmm21
    vmovq   176(%rax), %xmm22
    vmovq   184(%rax), %xmm23
    vmovq   192(%rax), %xmm24
.Lx1s_block:
    KECCAK_X1_PERMUTE_24 .Lx1s_loop
    vmovq   %xmm0, 0(%r10)
    vmovq   %xmm1, 8(%r10)
    vmovq   %xmm2, 16(%r10)
    vmovq   %xmm3, 24(%r10)
    vmovq   %xmm4, 32(%r10)
    vmovq   %xmm5, 40(%r10)
    vmovq   %xmm6, 48(%r10)
    vmovq   %xmm7, 56(%r10)
    vmovq   %xmm8, 64(%r10)
    cmpq    $(136), %r8
    jb      .Lx1s_adv
    vmovq   %xmm9, 72(%r10)
    vmovq   %xmm10, 80(%r10)
    vmovq   %xmm11, 88(%r10)
    vmovq   %xmm12, 96(%r10)
    vmovq   %xmm13, 104(%r10)
    vmovq   %xmm14, 112(%r10)
    vmovq   %xmm15, 120(%r10)
    vmovq   %xmm16, 128(%r10)
    cmpq    $(168), %r8
    jb      .Lx1s_adv
    vmovq   %xmm17, 136(%r10)
    vmovq   %xmm18, 144(%r10)
    vmovq   %xmm19, 152(%r10)
    vmovq   %xmm20, 160(%r10)
.Lx1s_adv:
    addq    %r8, %r10
    decq    %r9
    jnz     .Lx1s_block
    vmovq   %xmm0, 0(%rax)
    vmovq   %xmm1, 8(%rax)
    vmovq   %xmm2, 16(%rax)
    vmovq   %xmm3, 24(%rax)
    vmovq   %xmm4, 32(%rax)
    vmovq   %xmm5, 40(%rax)
    vmovq   %xmm6, 48(%rax)
    vmovq   %xmm7, 56(%rax)
    vmovq   %xmm8, 64(%rax)
    vmovq   %xmm9, 72(%rax)
    vmovq   %xmm10, 80(%rax)
    vmovq   %xmm11, 88(%rax)
    vmovq   %xmm12, 96(%rax)
    vmovq   %xmm13, 104(%rax)
    vmovq   %xmm14, 112(%rax)
    vmovq   %xmm15, 120(%rax)
    vmovq   %xmm16, 128(%rax)
    vmovq   %xmm17, 136(%rax)
    vmovq   %xmm18, 144(%rax)
    vmovq   %xmm19, 152(%rax)
    vmovq   %xmm20, 160(%rax)
    vmovq   %xmm21, 168(%rax)
    vmovq   %xmm22, 176(%rax)
    vmovq   %xmm23, 184(%rax)
    vmovq   %xmm24, 192(%rax)
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $(160), %rsp
#endif
.Lx1s_ret:
    ret
FUNC_END(turkey_keccak_x1_squeeze_avx512_asm)

NOTE_GNU_STACK
