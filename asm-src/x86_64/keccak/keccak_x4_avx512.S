/*
 * keccak_x4_avx512.S - 4-way Keccak-f[1600] with AVX-512VL (MIT OR Apache-2.0).
 *
 * Two rounds per loop iteration, all 25 lanes in registers. The stack holds only the Win64
 * xmm6..xmm15 saves (160B). Theta/Rho of the next row runs before Chi of the current one to
 * cover the 2-cycle latency of vprolq.
 *
 * Register map:
 *   %rax           : state pointer (uint64_t[100], 4-way lane-interleaved)
 *   %rcx           : pointer into turkey_keccak_rc[24]
 *   %edx           : 2-round loop counter (12 -> 0)
 *   %ymm0..%ymm31  : 25 state vectors + 7 scratch registers (pi is done by renaming)
 */

#include "x86_asm_abi.inc"

/* One 4-way round. */
.macro KECCAK_X4_AVX512_ROUND a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, \
        a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, \
        a20, a21, a22, a23, a24, t0, t1, t2, t3, t4, t5, t6, rc_off
    /* Theta C: t0..t4 = C0..C4 via 3-way XOR (vpternlogq $0x96). */
    vmovdqa64  \a0, \t0
    vmovdqa64  \a1, \t1
    vmovdqa64  \a2, \t2
    vmovdqa64  \a3, \t3
    vmovdqa64  \a4, \t4
    vpternlogq $0x96, \a5,  \a10, \t0
    vpternlogq $0x96, \a6,  \a11, \t1
    vpternlogq $0x96, \a7,  \a12, \t2
    vpternlogq $0x96, \a8,  \a13, \t3
    vpternlogq $0x96, \a9,  \a14, \t4
    vpternlogq $0x96, \a15, \a20, \t0
    vpternlogq $0x96, \a16, \a21, \t1
    vpternlogq $0x96, \a17, \a22, \t2
    vpternlogq $0x96, \a18, \a23, \t3
    vpternlogq $0x96, \a19, \a24, \t4

    /* Theta D: D0=t6, D1=t2, D2=t3, D3=t4, D4=t5; frees t0, t1. */
    vprolq     $1, \t1, \t6
    vprolq     $1, \t0, \t5
    vpxorq     \t4, \t6, \t6
    vprolq     $1, \t4, \t4
    vpxorq     \t3, \t5, \t5
    vprolq     $1, \t3, \t3
    vpxorq     \t2, \t4, \t4
    vprolq     $1, \t2, \t2
    vpxorq     \t1, \t3, \t3
    vpxorq     \t0, \t2, \t2

    /* Row 0 Theta-apply + Rho: a0(0), a6(44), a12(43), a18(21), a24(14). */
    vpxorq     \t6, \a0,  \a0
    vpxorq     \t2, \a6,  \a6
    vpxorq     \t3, \a12, \a12
    vpxorq     \t4, \a18, \a18
    vpxorq     \t5, \a24, \a24
    vprolq     $44, \a6,  \a6
    vprolq     $43, \a12, \a12
    vprolq     $21, \a18, \a18
    vprolq     $14, \a24, \a24

    /* Row 1 Theta-apply + Rho (runs while Row 0 vprolq completes) -> Row 0 Chi + Iota. */
    vpxorq     \t4, \a3,  \a3
    vpxorq     \t5, \a9,  \a9
    vpxorq     \t6, \a10, \a10
    vpxorq     \t2, \a16, \a16
    vpxorq     \t3, \a22, \a22
    vprolq     $28, \a3,  \a3
    vprolq     $20, \a9,  \a9
    vprolq     $3,  \a10, \a10
    vprolq     $45, \a16, \a16
    vprolq     $61, \a22, \a22
    vmovdqa64  \a0, \t0
    vmovdqa64  \a6, \t1
    vpternlogq $0xD2, \a12, \a6,  \t0
    vpternlogq $0xD2, \a18, \a12, \t1
    vpternlogq $0xD2, \a24, \a18, \a12
    vpternlogq $0xD2, \a0,  \a24, \a18
    vpternlogq $0xD2, \a6,  \a0,  \a24
    vpxorq     \rc_off(%rcx){1to4}, \t0, \t0

    /* Row 2 Theta-apply + Rho -> Row 1 Chi (outputs in a0, a6, a10, a16, a22). */
    vpxorq     \t2, \a1,  \a1
    vpxorq     \t3, \a7,  \a7
    vpxorq     \t4, \a13, \a13
    vpxorq     \t5, \a19, \a19
    vpxorq     \t6, \a20, \a20
    vprolq     $1,  \a1,  \a1
    vprolq     $6,  \a7,  \a7
    vprolq     $25, \a13, \a13
    vprolq     $8,  \a19, \a19
    vprolq     $18, \a20, \a20
    vmovdqa64  \a3, \a0
    vmovdqa64  \a9, \a6
    vpternlogq $0xD2, \a10, \a9,  \a0
    vpternlogq $0xD2, \a16, \a10, \a6
    vpternlogq $0xD2, \a22, \a16, \a10
    vpternlogq $0xD2, \a3,  \a22, \a16
    vpternlogq $0xD2, \a9,  \a3,  \a22

    /* Row 3 Theta-apply + Rho -> Row 2 Chi (outputs in a3, a9, a13, a19, a20). */
    vpxorq     \t5, \a4,  \a4
    vpxorq     \t6, \a5,  \a5
    vpxorq     \t2, \a11, \a11
    vpxorq     \t3, \a17, \a17
    vpxorq     \t4, \a23, \a23
    vprolq     $27, \a4,  \a4
    vprolq     $36, \a5,  \a5
    vprolq     $10, \a11, \a11
    vprolq     $15, \a17, \a17
    vprolq     $56, \a23, \a23
    vmovdqa64  \a1, \a3
    vmovdqa64  \a7, \a9
    vpternlogq $0xD2, \a13, \a7,  \a3
    vpternlogq $0xD2, \a19, \a13, \a9
    vpternlogq $0xD2, \a20, \a19, \a13
    vpternlogq $0xD2, \a1,  \a20, \a19
    vpternlogq $0xD2, \a7,  \a1,  \a20

    /* Row 4 Theta-apply + Rho -> Row 3 Chi (outputs in a1, a7, a11, a17, a23). */
    vpxorq     \t3, \a2,  \a2
    vpxorq     \t4, \a8,  \a8
    vpxorq     \t5, \a14, \a14
    vpxorq     \t6, \a15, \a15
    vpxorq     \t2, \a21, \a21
    vprolq     $62, \a2,  \a2
    vprolq     $55, \a8,  \a8
    vprolq     $39, \a14, \a14
    vprolq     $41, \a15, \a15
    vprolq     $2,  \a21, \a21
    vmovdqa64  \a4, \a1
    vmovdqa64  \a5, \a7
    vpternlogq $0xD2, \a11, \a5,  \a1
    vpternlogq $0xD2, \a17, \a11, \a7
    vpternlogq $0xD2, \a23, \a17, \a11
    vpternlogq $0xD2, \a4,  \a23, \a17
    vpternlogq $0xD2, \a5,  \a4,  \a23

    /* Row 4 Chi (outputs in a4, a5, a14, a15, a21; frees a2, a8). */
    vmovdqa64  \a2, \a4
    vmovdqa64  \a8, \a5
    vpternlogq $0xD2, \a14, \a8,  \a4
    vpternlogq $0xD2, \a15, \a14, \a5
    vpternlogq $0xD2, \a21, \a15, \a14
    vpternlogq $0xD2, \a2,  \a21, \a15
    vpternlogq $0xD2, \a8,  \a2,  \a21
.endm

FUNC_BEGIN(turkey_keccak_x4_avx512_asm)
#if ABI_WIN64
    subq    $160, %rsp
    SAVE_XMMS_WIN64 0
#endif
    movq    ARG1, %rax
    leaq    SYM(turkey_keccak_rc)(%rip), %rcx
    movl    $12, %edx

    vmovdqu64    0(%rax), %ymm0
    vmovdqu64   32(%rax), %ymm1
    vmovdqu64   64(%rax), %ymm2
    vmovdqu64   96(%rax), %ymm3
    vmovdqu64  128(%rax), %ymm4
    vmovdqu64  160(%rax), %ymm5
    vmovdqu64  192(%rax), %ymm6
    vmovdqu64  224(%rax), %ymm7
    vmovdqu64  256(%rax), %ymm8
    vmovdqu64  288(%rax), %ymm9
    vmovdqu64  320(%rax), %ymm10
    vmovdqu64  352(%rax), %ymm11
    vmovdqu64  384(%rax), %ymm12
    vmovdqu64  416(%rax), %ymm13
    vmovdqu64  448(%rax), %ymm14
    vmovdqu64  480(%rax), %ymm15
    vmovdqu64  512(%rax), %ymm16
    vmovdqu64  544(%rax), %ymm17
    vmovdqu64  576(%rax), %ymm18
    vmovdqu64  608(%rax), %ymm19
    vmovdqu64  640(%rax), %ymm20
    vmovdqu64  672(%rax), %ymm21
    vmovdqu64  704(%rax), %ymm22
    vmovdqu64  736(%rax), %ymm23
    vmovdqu64  768(%rax), %ymm24

.p2align 5
.Lx4_avx512_loop:
    KECCAK_X4_AVX512_ROUND %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, \
        %ymm8, %ymm9, %ymm10, %ymm11, %ymm12, %ymm13, %ymm14, %ymm15, \
        %ymm16, %ymm17, %ymm18, %ymm19, %ymm20, %ymm21, %ymm22, %ymm23, \
        %ymm24, %ymm25, %ymm26, %ymm27, %ymm28, %ymm29, %ymm30, %ymm31, 0
    KECCAK_X4_AVX512_ROUND %ymm25, %ymm26, %ymm12, %ymm18, %ymm24, %ymm0, %ymm6, %ymm10, \
        %ymm16, %ymm22, %ymm3, %ymm9, %ymm13, %ymm19, %ymm20, %ymm1, \
        %ymm7, %ymm11, %ymm17, %ymm23, %ymm4, %ymm5, %ymm14, %ymm15, \
        %ymm21, %ymm2, %ymm8, %ymm27, %ymm28, %ymm29, %ymm30, %ymm31, 8
    vmovdqa64 %ymm19, %ymm12
    vmovdqa64 %ymm10, %ymm16
    vmovdqa64 %ymm15, %ymm19
    vmovdqa64 %ymm18, %ymm10
    vmovdqa64 %ymm26, %ymm15
    vmovdqa64 %ymm11, %ymm18
    vmovdqa64 %ymm22, %ymm11
    vmovdqa64 %ymm20, %ymm22
    vmovdqa64 %ymm24, %ymm20
    vmovdqa64 %ymm5, %ymm24
    vmovdqa64 %ymm25, %ymm5
    vmovdqa64 %ymm2, %ymm25
    vmovdqa64 %ymm13, %ymm2
    vmovdqa64 %ymm23, %ymm13
    vmovdqa64 %ymm1, %ymm23
    vmovdqa64 %ymm8, %ymm1
    vmovdqa64 %ymm7, %ymm8
    vmovdqa64 %ymm3, %ymm7
    vmovdqa64 %ymm17, %ymm3
    vmovdqa64 %ymm9, %ymm17
    vmovdqa64 %ymm14, %ymm9
    vmovdqa64 %ymm4, %ymm14
    vmovdqa64 %ymm21, %ymm4
    vmovdqa64 %ymm0, %ymm21
    vmovdqa64 %ymm25, %ymm0
    addq    $16, %rcx
    decl    %edx
    jnz     .Lx4_avx512_loop

    vmovdqu64 %ymm0,    0(%rax)
    vmovdqu64 %ymm1,   32(%rax)
    vmovdqu64 %ymm2,   64(%rax)
    vmovdqu64 %ymm3,   96(%rax)
    vmovdqu64 %ymm4,  128(%rax)
    vmovdqu64 %ymm5,  160(%rax)
    vmovdqu64 %ymm6,  192(%rax)
    vmovdqu64 %ymm7,  224(%rax)
    vmovdqu64 %ymm8,  256(%rax)
    vmovdqu64 %ymm9,  288(%rax)
    vmovdqu64 %ymm10, 320(%rax)
    vmovdqu64 %ymm11, 352(%rax)
    vmovdqu64 %ymm12, 384(%rax)
    vmovdqu64 %ymm13, 416(%rax)
    vmovdqu64 %ymm14, 448(%rax)
    vmovdqu64 %ymm15, 480(%rax)
    vmovdqu64 %ymm16, 512(%rax)
    vmovdqu64 %ymm17, 544(%rax)
    vmovdqu64 %ymm18, 576(%rax)
    vmovdqu64 %ymm19, 608(%rax)
    vmovdqu64 %ymm20, 640(%rax)
    vmovdqu64 %ymm21, 672(%rax)
    vmovdqu64 %ymm22, 704(%rax)
    vmovdqu64 %ymm23, 736(%rax)
    vmovdqu64 %ymm24, 768(%rax)

    vzeroupper
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $160, %rsp
#endif
    ret
FUNC_END(turkey_keccak_x4_avx512_asm)

NOTE_GNU_STACK
