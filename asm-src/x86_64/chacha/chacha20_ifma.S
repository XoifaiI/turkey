/*
 * chacha20_ifma.S - Poly1305 in radix 2^44 with AVX-512 IFMA, and a seal that interleaves it with
 * 16-block ChaCha20 (MIT OR Apache-2.0).
 *
 * Exports:
 *   turkey_poly1305_ifma_blocks_asm(const turkey_ifma_poly_args_t *a)
 *   turkey_chacha20_poly1305_seal_ifma_asm(const turkey_ifma_seal_args_t *a)
 *
 * Lane order, from in-lane vpunpcklqdq/vpunpckhqdq:
 *   lanes [0..7] hold blocks [b0, b4, b1, b5, b2, b6, b3, b7], so rp_soa
 *   holds powers [r^8, r^4, r^7, r^3, r^6, r^2, r^5, r^1] per limb.
 *
 * Register maps:
 *   poly1305_ifma_blocks:
 *     zmm0..2 = ha0..2, zmm3..5 = hb0..2, zmm6..17 = lo/hi accumulators of ha and hb,
 *     zmm18..19 = load temps, zmm21..23 = rp[0..2], zmm24..26 = r8[0..2],
 *     zmm27..31 = r16[0..2], s16[1..2].
 *     The stack holds only the Win64 xmm6..xmm15 saves (160 B), wiped.
 *   seal_ifma:
 *     During ChaCha20: zmm0..15 state, zmm16..19 transpose temps, zmm20..31
 *       key/ctr/nonce, kept across chunks; ha/hb spilled at 0..383(%rsp).
 *     During Poly1305: zmm0..19 absorb 4x256 B; zmm20..31 are not used.
 *     All stack slots (384 B + Win64 160 B) are wiped before return.
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
.p2align 6
.L_sigma:
    .long 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
.L_16:
    .long 16
.L_mask44:
    .quad 0x00000fffffffffff
.L_mask42:
    .quad 0x000003ffffffffff
.L_hibit40:
    .quad 0x0000010000000000
.L_c5120:
    .quad 5120
.L_c256:
    .quad 256
.L_c5:
    .quad 5
.p2align 6
.L_seq16:
    .long 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
.p2align 6
.L_perm_rp:
    .quad 8, 0, 9, 1, 10, 2, 11, 3

/*
 * Load 8 x 16 B blocks at ptr into m0, m1, m2 (radix 2^44, hibit=2^40).
 * Lane order: [b0, b4, b1, b5, b2, b6, b3, b7]. Clobbers t0, t1, t2.
 */
.macro IFMA_LOAD8 ptr, m0, m1, m2, t0, t1, t2
    vmovdqu64   0(\ptr), %zmm\t0
    vmovdqu64  64(\ptr), %zmm\t1
    vpunpcklqdq %zmm\t1, %zmm\t0, %zmm\t2
    vpunpckhqdq %zmm\t1, %zmm\t0, %zmm\t1
    vpandq      .L_mask44(%rip){1to8}, %zmm\t2, %zmm\m0
    vpsrlq      $44, %zmm\t2, %zmm\m1
    vpsllq      $20, %zmm\t1, %zmm\t0
    vpternlogq  $0xa8, .L_mask44(%rip){1to8}, %zmm\t0, %zmm\m1
    vpsrlq      $24, %zmm\t1, %zmm\m2
    vporq       .L_hibit40(%rip){1to8}, %zmm\m2, %zmm\m2
.endm

/*
 * One 8-way step: (zmm0..2) = carry((zmm0..2) * r_ptr[0..4]) + m_add (optional).
 * Uses zmm6..11, zmm17..19. Does not use zmm3..5 or zmm20..31.
 */
.macro IFMA_MUL1_CARRY rptr
    vpxorq %zmm6,  %zmm6,  %zmm6;  vpxorq %zmm7,  %zmm7,  %zmm7
    vpxorq %zmm8,  %zmm8,  %zmm8;  vpxorq %zmm9,  %zmm9,  %zmm9
    vpxorq %zmm10, %zmm10, %zmm10; vpxorq %zmm11, %zmm11, %zmm11
    vpmadd52luq  0(\rptr){1to8}, %zmm0, %zmm6;  vpmadd52huq  0(\rptr){1to8}, %zmm0, %zmm7
    vpmadd52luq  8(\rptr){1to8}, %zmm0, %zmm8;  vpmadd52huq  8(\rptr){1to8}, %zmm0, %zmm9
    vpmadd52luq 16(\rptr){1to8}, %zmm0, %zmm10; vpmadd52huq 16(\rptr){1to8}, %zmm0, %zmm11
    vpmadd52luq 32(\rptr){1to8}, %zmm1, %zmm6;  vpmadd52huq 32(\rptr){1to8}, %zmm1, %zmm7
    vpmadd52luq  0(\rptr){1to8}, %zmm1, %zmm8;  vpmadd52huq  0(\rptr){1to8}, %zmm1, %zmm9
    vpmadd52luq  8(\rptr){1to8}, %zmm1, %zmm10; vpmadd52huq  8(\rptr){1to8}, %zmm1, %zmm11
    vpmadd52luq 24(\rptr){1to8}, %zmm2, %zmm6;  vpmadd52huq 24(\rptr){1to8}, %zmm2, %zmm7
    vpmadd52luq 32(\rptr){1to8}, %zmm2, %zmm8;  vpmadd52huq 32(\rptr){1to8}, %zmm2, %zmm9
    vpmadd52luq  0(\rptr){1to8}, %zmm2, %zmm10; vpmadd52huq  0(\rptr){1to8}, %zmm2, %zmm11
    vpmadd52luq .L_c5120(%rip){1to8}, %zmm11, %zmm6
    vpmadd52luq .L_c256(%rip){1to8},  %zmm7,  %zmm8
    vpmadd52luq .L_c256(%rip){1to8},  %zmm9,  %zmm10
    vpsrlq  $44, %zmm6,  %zmm7
    vpsrlq  $44, %zmm8,  %zmm9
    vpsrlq  $42, %zmm10, %zmm11
    vpandq  .L_mask44(%rip){1to8}, %zmm6,  %zmm0
    vpandq  .L_mask44(%rip){1to8}, %zmm8,  %zmm1
    vpandq  .L_mask42(%rip){1to8}, %zmm10, %zmm2
    vpmadd52luq .L_c5(%rip){1to8}, %zmm11, %zmm0
    vpaddq  %zmm7, %zmm1, %zmm1
    vpaddq  %zmm9, %zmm2, %zmm2
.endm

/*
 * 16-way (256 B) step: ha(0..2), hb(3..5) = carry(h*r16 + m_next).
 * Loads the next 256 B straight into the lo accumulators (zmm6,8,10 and zmm12,14,16).
 * Uses only zmm0..19 (zmm20..31 hold the ChaCha20 state of the seal).
 */
.macro IFMA_STEP256 ptr, rptr
    IFMA_LOAD8 \ptr, 6, 8, 10, 17, 18, 19
    leaq    128(\ptr), %rax
    IFMA_LOAD8 %rax, 12, 14, 16, 17, 18, 19
    vpxorq %zmm7,  %zmm7,  %zmm7;  vpxorq %zmm9,  %zmm9,  %zmm9;  vpxorq %zmm11, %zmm11, %zmm11
    vpxorq %zmm13, %zmm13, %zmm13; vpxorq %zmm15, %zmm15, %zmm15; vpxorq %zmm17, %zmm17, %zmm17

    vpmadd52luq  0(\rptr){1to8}, %zmm0, %zmm6;  vpmadd52huq  0(\rptr){1to8}, %zmm0, %zmm7
    vpmadd52luq  0(\rptr){1to8}, %zmm3, %zmm12; vpmadd52huq  0(\rptr){1to8}, %zmm3, %zmm13
    vpmadd52luq  8(\rptr){1to8}, %zmm0, %zmm8;  vpmadd52huq  8(\rptr){1to8}, %zmm0, %zmm9
    vpmadd52luq  8(\rptr){1to8}, %zmm3, %zmm14; vpmadd52huq  8(\rptr){1to8}, %zmm3, %zmm15
    vpmadd52luq 16(\rptr){1to8}, %zmm0, %zmm10; vpmadd52huq 16(\rptr){1to8}, %zmm0, %zmm11
    vpmadd52luq 16(\rptr){1to8}, %zmm3, %zmm16; vpmadd52huq 16(\rptr){1to8}, %zmm3, %zmm17

    vpmadd52luq 32(\rptr){1to8}, %zmm1, %zmm6;  vpmadd52huq 32(\rptr){1to8}, %zmm1, %zmm7
    vpmadd52luq 32(\rptr){1to8}, %zmm4, %zmm12; vpmadd52huq 32(\rptr){1to8}, %zmm4, %zmm13
    vpmadd52luq  0(\rptr){1to8}, %zmm1, %zmm8;  vpmadd52huq  0(\rptr){1to8}, %zmm1, %zmm9
    vpmadd52luq  0(\rptr){1to8}, %zmm4, %zmm14; vpmadd52huq  0(\rptr){1to8}, %zmm4, %zmm15
    vpmadd52luq  8(\rptr){1to8}, %zmm1, %zmm10; vpmadd52huq  8(\rptr){1to8}, %zmm1, %zmm11
    vpmadd52luq  8(\rptr){1to8}, %zmm4, %zmm16; vpmadd52huq  8(\rptr){1to8}, %zmm4, %zmm17

    vpmadd52luq 24(\rptr){1to8}, %zmm2, %zmm6;  vpmadd52huq 24(\rptr){1to8}, %zmm2, %zmm7
    vpmadd52luq 24(\rptr){1to8}, %zmm5, %zmm12; vpmadd52huq 24(\rptr){1to8}, %zmm5, %zmm13
    vpmadd52luq 32(\rptr){1to8}, %zmm2, %zmm8;  vpmadd52huq 32(\rptr){1to8}, %zmm2, %zmm9
    vpmadd52luq 32(\rptr){1to8}, %zmm5, %zmm14; vpmadd52huq 32(\rptr){1to8}, %zmm5, %zmm15
    vpmadd52luq  0(\rptr){1to8}, %zmm2, %zmm10; vpmadd52huq  0(\rptr){1to8}, %zmm2, %zmm11
    vpmadd52luq  0(\rptr){1to8}, %zmm5, %zmm16; vpmadd52huq  0(\rptr){1to8}, %zmm5, %zmm17

    vpmadd52luq .L_c5120(%rip){1to8}, %zmm11, %zmm6
    vpmadd52luq .L_c5120(%rip){1to8}, %zmm17, %zmm12
    vpmadd52luq .L_c256(%rip){1to8},  %zmm7,  %zmm8
    vpmadd52luq .L_c256(%rip){1to8},  %zmm13, %zmm14
    vpmadd52luq .L_c256(%rip){1to8},  %zmm9,  %zmm10
    vpmadd52luq .L_c256(%rip){1to8},  %zmm15, %zmm16

    vpsrlq  $44, %zmm6,  %zmm7;  vpsrlq  $44, %zmm12, %zmm13
    vpsrlq  $44, %zmm8,  %zmm9;  vpsrlq  $44, %zmm14, %zmm15
    vpsrlq  $42, %zmm10, %zmm11; vpsrlq  $42, %zmm16, %zmm17

    vpandq  .L_mask44(%rip){1to8}, %zmm6,  %zmm0
    vpandq  .L_mask44(%rip){1to8}, %zmm12, %zmm3
    vpandq  .L_mask44(%rip){1to8}, %zmm8,  %zmm1
    vpandq  .L_mask44(%rip){1to8}, %zmm14, %zmm4
    vpandq  .L_mask42(%rip){1to8}, %zmm10, %zmm2
    vpandq  .L_mask42(%rip){1to8}, %zmm16, %zmm5

    vpmadd52luq .L_c5(%rip){1to8}, %zmm11, %zmm0
    vpmadd52luq .L_c5(%rip){1to8}, %zmm17, %zmm3
    vpaddq  %zmm7,  %zmm1, %zmm1; vpaddq  %zmm13, %zmm4, %zmm4
    vpaddq  %zmm9,  %zmm2, %zmm2; vpaddq  %zmm15, %zmm5, %zmm5
.endm

/* Horizontal sum of 8 qwords in zmm\src -> 64-bit GPR \dst (clobbers ymm\tmp, xmm\tmp). */
.macro HSUM8_Z src, tmp, dst
    vextracti64x4 $1, %zmm\src, %ymm\tmp
    vpaddq  %ymm\tmp, %ymm\src, %ymm\tmp
    vextracti128 $1, %ymm\tmp, %xmm\src
    vpaddq  %xmm\src, %xmm\tmp, %xmm\tmp
    vpshufd $0xee, %xmm\tmp, %xmm\src
    vpaddq  %xmm\src, %xmm\tmp, %xmm\tmp
    vmovq   %xmm\tmp, \dst
.endm

/* Single 8-way step with register powers: (zmm0..2) = carry((zmm0..2) * (r0..2, s1..2)). */
.macro IFMA_MUL1_CARRY_REG r0, r1, r2, s1, s2
    vpxorq %zmm6,  %zmm6,  %zmm6;  vpxorq %zmm7,  %zmm7,  %zmm7
    vpxorq %zmm8,  %zmm8,  %zmm8;  vpxorq %zmm9,  %zmm9,  %zmm9
    vpxorq %zmm10, %zmm10, %zmm10; vpxorq %zmm11, %zmm11, %zmm11
    vpmadd52luq %zmm\r0, %zmm0, %zmm6;  vpmadd52huq %zmm\r0, %zmm0, %zmm7
    vpmadd52luq %zmm\r1, %zmm0, %zmm8;  vpmadd52huq %zmm\r1, %zmm0, %zmm9
    vpmadd52luq %zmm\r2, %zmm0, %zmm10; vpmadd52huq %zmm\r2, %zmm0, %zmm11
    vpmadd52luq %zmm\s2, %zmm1, %zmm6;  vpmadd52huq %zmm\s2, %zmm1, %zmm7
    vpmadd52luq %zmm\r0, %zmm1, %zmm8;  vpmadd52huq %zmm\r0, %zmm1, %zmm9
    vpmadd52luq %zmm\r1, %zmm1, %zmm10; vpmadd52huq %zmm\r1, %zmm1, %zmm11
    vpmadd52luq %zmm\s1, %zmm2, %zmm6;  vpmadd52huq %zmm\s1, %zmm2, %zmm7
    vpmadd52luq %zmm\s2, %zmm2, %zmm8;  vpmadd52huq %zmm\s2, %zmm2, %zmm9
    vpmadd52luq %zmm\r0, %zmm2, %zmm10; vpmadd52huq %zmm\r0, %zmm2, %zmm11
    vpmadd52luq .L_c5120(%rip){1to8}, %zmm11, %zmm6
    vpmadd52luq .L_c256(%rip){1to8},  %zmm7,  %zmm8
    vpmadd52luq .L_c256(%rip){1to8},  %zmm9,  %zmm10
    vpsrlq  $44, %zmm6,  %zmm7
    vpsrlq  $44, %zmm8,  %zmm9
    vpsrlq  $42, %zmm10, %zmm11
    vpandq  .L_mask44(%rip){1to8}, %zmm6,  %zmm0
    vpandq  .L_mask44(%rip){1to8}, %zmm8,  %zmm1
    vpandq  .L_mask42(%rip){1to8}, %zmm10, %zmm2
    vpmadd52luq .L_c5(%rip){1to8}, %zmm11, %zmm0
    vpaddq  %zmm7, %zmm1, %zmm1
    vpaddq  %zmm9, %zmm2, %zmm2
.endm

/* Dual 16-way (256 B) step using register powers zmm27..31 (r16_0..2, s16_1..2). */
.macro IFMA_STEP256_REG ptr
    IFMA_LOAD8 \ptr, 6, 8, 10, 17, 18, 19
    leaq    128(\ptr), %rax
    IFMA_LOAD8 %rax, 12, 14, 16, 17, 18, 19
    vpxorq %zmm7,  %zmm7,  %zmm7;  vpxorq %zmm9,  %zmm9,  %zmm9;  vpxorq %zmm11, %zmm11, %zmm11
    vpxorq %zmm13, %zmm13, %zmm13; vpxorq %zmm15, %zmm15, %zmm15; vpxorq %zmm17, %zmm17, %zmm17

    vpmadd52luq %zmm27, %zmm0, %zmm6;  vpmadd52huq %zmm27, %zmm0, %zmm7
    vpmadd52luq %zmm27, %zmm3, %zmm12; vpmadd52huq %zmm27, %zmm3, %zmm13
    vpmadd52luq %zmm28, %zmm0, %zmm8;  vpmadd52huq %zmm28, %zmm0, %zmm9
    vpmadd52luq %zmm28, %zmm3, %zmm14; vpmadd52huq %zmm28, %zmm3, %zmm15
    vpmadd52luq %zmm29, %zmm0, %zmm10; vpmadd52huq %zmm29, %zmm0, %zmm11
    vpmadd52luq %zmm29, %zmm3, %zmm16; vpmadd52huq %zmm29, %zmm3, %zmm17

    vpmadd52luq %zmm31, %zmm1, %zmm6;  vpmadd52huq %zmm31, %zmm1, %zmm7
    vpmadd52luq %zmm31, %zmm4, %zmm12; vpmadd52huq %zmm31, %zmm4, %zmm13
    vpmadd52luq %zmm27, %zmm1, %zmm8;  vpmadd52huq %zmm27, %zmm1, %zmm9
    vpmadd52luq %zmm27, %zmm4, %zmm14; vpmadd52huq %zmm27, %zmm4, %zmm15
    vpmadd52luq %zmm28, %zmm1, %zmm10; vpmadd52huq %zmm28, %zmm1, %zmm11
    vpmadd52luq %zmm28, %zmm4, %zmm16; vpmadd52huq %zmm28, %zmm4, %zmm17

    vpmadd52luq %zmm30, %zmm2, %zmm6;  vpmadd52huq %zmm30, %zmm2, %zmm7
    vpmadd52luq %zmm30, %zmm5, %zmm12; vpmadd52huq %zmm30, %zmm5, %zmm13
    vpmadd52luq %zmm31, %zmm2, %zmm8;  vpmadd52huq %zmm31, %zmm2, %zmm9
    vpmadd52luq %zmm31, %zmm5, %zmm14; vpmadd52huq %zmm31, %zmm5, %zmm15
    vpmadd52luq %zmm27, %zmm2, %zmm10; vpmadd52huq %zmm27, %zmm2, %zmm11
    vpmadd52luq %zmm27, %zmm5, %zmm16; vpmadd52huq %zmm27, %zmm5, %zmm17

    vpmadd52luq .L_c5120(%rip){1to8}, %zmm11, %zmm6
    vpmadd52luq .L_c5120(%rip){1to8}, %zmm17, %zmm12
    vpmadd52luq .L_c256(%rip){1to8},  %zmm7,  %zmm8
    vpmadd52luq .L_c256(%rip){1to8},  %zmm13, %zmm14
    vpmadd52luq .L_c256(%rip){1to8},  %zmm9,  %zmm10
    vpmadd52luq .L_c256(%rip){1to8},  %zmm15, %zmm16

    vpsrlq  $44, %zmm6,  %zmm7;  vpsrlq  $44, %zmm12, %zmm13
    vpsrlq  $44, %zmm8,  %zmm9;  vpsrlq  $44, %zmm14, %zmm15
    vpsrlq  $42, %zmm10, %zmm11; vpsrlq  $42, %zmm16, %zmm17

    vpandq  .L_mask44(%rip){1to8}, %zmm6,  %zmm0
    vpandq  .L_mask44(%rip){1to8}, %zmm12, %zmm3
    vpandq  .L_mask44(%rip){1to8}, %zmm8,  %zmm1
    vpandq  .L_mask44(%rip){1to8}, %zmm14, %zmm4
    vpandq  .L_mask42(%rip){1to8}, %zmm10, %zmm2
    vpandq  .L_mask42(%rip){1to8}, %zmm16, %zmm5

    vpmadd52luq .L_c5(%rip){1to8}, %zmm11, %zmm0
    vpmadd52luq .L_c5(%rip){1to8}, %zmm17, %zmm3
    vpaddq  %zmm7,  %zmm1, %zmm1; vpaddq  %zmm13, %zmm4, %zmm4
    vpaddq  %zmm9,  %zmm2, %zmm2; vpaddq  %zmm15, %zmm5, %zmm5
.endm

/* Fold 8 lanes of ha (zmm0..2) with powers in zmm(fr0..2) and store h[0..2] to hptr. */
.macro IFMA_FOLD8_STORE_Z hptr, fr0, fr1, fr2
    vpsllq  $2, %zmm\fr1, %zmm15; vpaddq %zmm\fr1, %zmm15, %zmm15; vpsllq $2, %zmm15, %zmm15
    vpsllq  $2, %zmm\fr2, %zmm16; vpaddq %zmm\fr2, %zmm16, %zmm16; vpsllq $2, %zmm16, %zmm16

    vpxorq %zmm6,  %zmm6,  %zmm6;  vpxorq %zmm7,  %zmm7,  %zmm7
    vpxorq %zmm8,  %zmm8,  %zmm8;  vpxorq %zmm9,  %zmm9,  %zmm9
    vpxorq %zmm10, %zmm10, %zmm10; vpxorq %zmm11, %zmm11, %zmm11

    vpmadd52luq %zmm\fr0, %zmm0, %zmm6;  vpmadd52huq %zmm\fr0, %zmm0, %zmm7
    vpmadd52luq %zmm\fr1, %zmm0, %zmm8;  vpmadd52huq %zmm\fr1, %zmm0, %zmm9
    vpmadd52luq %zmm\fr2, %zmm0, %zmm10; vpmadd52huq %zmm\fr2, %zmm0, %zmm11

    vpmadd52luq %zmm16,   %zmm1, %zmm6;  vpmadd52huq %zmm16,   %zmm1, %zmm7
    vpmadd52luq %zmm\fr0, %zmm1, %zmm8;  vpmadd52huq %zmm\fr0, %zmm1, %zmm9
    vpmadd52luq %zmm\fr1, %zmm1, %zmm10; vpmadd52huq %zmm\fr1, %zmm1, %zmm11

    vpmadd52luq %zmm15,   %zmm2, %zmm6;  vpmadd52huq %zmm15,   %zmm2, %zmm7
    vpmadd52luq %zmm16,   %zmm2, %zmm8;  vpmadd52huq %zmm16,   %zmm2, %zmm9
    vpmadd52luq %zmm\fr0, %zmm2, %zmm10; vpmadd52huq %zmm\fr0, %zmm2, %zmm11

    vpmadd52luq .L_c5120(%rip){1to8}, %zmm11, %zmm6
    vpmadd52luq .L_c256(%rip){1to8},  %zmm7,  %zmm8
    vpmadd52luq .L_c256(%rip){1to8},  %zmm9,  %zmm10

    HSUM8_Z 6,  7,  %rax
    HSUM8_Z 8,  9,  %rcx
    HSUM8_Z 10, 11, %rdx

    movq    .L_mask44(%rip), %r8
    movq    .L_mask42(%rip), %r9

    movq    %rax, %r10; shrq $44, %r10; andq %r8, %rax
    addq    %r10, %rcx
    movq    %rcx, %r10; shrq $44, %r10; andq %r8, %rcx
    addq    %r10, %rdx
    movq    %rdx, %r10; shrq $42, %r10; andq %r9, %rdx
    leaq    (%r10, %r10, 4), %r10
    addq    %r10, %rax
    movq    %rax, %r10; shrq $44, %r10; andq %r8, %rax
    addq    %r10, %rcx

    movq    %rax,  0(\hptr)
    movq    %rcx,  8(\hptr)
    movq    %rdx, 16(\hptr)
    xorl    %r10d, %r10d
.endm

/* Fold 8 lanes of ha (zmm0..2) with rp_soa from memory (used by seal_ifma). */
.macro IFMA_FOLD8_STORE hptr, rpp
    vmovdqu64   0(\rpp), %zmm12
    vmovdqu64  64(\rpp), %zmm13
    vmovdqu64 128(\rpp), %zmm14
    IFMA_FOLD8_STORE_Z \hptr, 12, 13, 14
.endm

/*
 * void turkey_poly1305_ifma_blocks_asm(const turkey_ifma_poly_args_t *a)
 * Struct offsets:
 *   +0: h[3], +8: data, +16: nchunks8 (>=0; total = nchunks8 + (first!=NULL)),
 *   +24: r4_arr (r[4][3] = {r1..r4}), +32: first_buf (or NULL),
 *   +40: hibit_mask (uint8_t), +41: h_lane_mask (uint8_t)
 */
FUNC_BEGIN(turkey_poly1305_ifma_blocks_asm)
    pushq   %rbx
    pushq   %r12
#if ABI_WIN64
    subq    $160, %rsp
    SAVE_XMMS_WIN64 0
#endif
    movq     0(ARG1), %rbx          /* h           */
    movq     8(ARG1), %r11          /* data        */
    movq    16(ARG1), %r12          /* nchunks8    */
    movq    24(ARG1), %r8           /* r4_arr      */
    movq    32(ARG1), %rax          /* first_buf   */
    movzbl  40(ARG1), %r9d          /* hibit_mask  */
    movzbl  41(ARG1), %r10d         /* h_lane_mask */

    /* Build p[0..2] = [r4, r3, r2, r1] in ymm21..23, multiply by r4 -> q[0..2] = [r8..r5]. */
    vmovq   72(%r8), %xmm21; vpinsrq $1, 48(%r8), %xmm21, %xmm21
    vmovq   24(%r8), %xmm6;  vpinsrq $1,  0(%r8), %xmm6,  %xmm6
    vinserti64x2 $1, %xmm6, %ymm21, %ymm21
    vmovq   80(%r8), %xmm22; vpinsrq $1, 56(%r8), %xmm22, %xmm22
    vmovq   32(%r8), %xmm6;  vpinsrq $1,  8(%r8), %xmm6,  %xmm6
    vinserti64x2 $1, %xmm6, %ymm22, %ymm22
    vmovq   88(%r8), %xmm23; vpinsrq $1, 64(%r8), %xmm23, %xmm23
    vmovq   40(%r8), %xmm6;  vpinsrq $1, 16(%r8), %xmm6,  %xmm6
    vinserti64x2 $1, %xmm6, %ymm23, %ymm23

    vpbroadcastq 72(%r8), %ymm24
    vpbroadcastq 80(%r8), %ymm25
    vpbroadcastq 88(%r8), %ymm26
    vpsllq  $2, %ymm25, %ymm27; vpaddq %ymm25, %ymm27, %ymm27; vpsllq $2, %ymm27, %ymm27
    vpsllq  $2, %ymm26, %ymm28; vpaddq %ymm26, %ymm28, %ymm28; vpsllq $2, %ymm28, %ymm28

    vpxorq  %ymm6,  %ymm6,  %ymm6;  vpxorq %ymm7,  %ymm7,  %ymm7
    vpxorq  %ymm8,  %ymm8,  %ymm8;  vpxorq %ymm9,  %ymm9,  %ymm9
    vpxorq  %ymm10, %ymm10, %ymm10; vpxorq %ymm11, %ymm11, %ymm11
    vpmadd52luq %ymm24, %ymm21, %ymm6;  vpmadd52huq %ymm24, %ymm21, %ymm7
    vpmadd52luq %ymm25, %ymm21, %ymm8;  vpmadd52huq %ymm25, %ymm21, %ymm9
    vpmadd52luq %ymm26, %ymm21, %ymm10; vpmadd52huq %ymm26, %ymm21, %ymm11
    vpmadd52luq %ymm28, %ymm22, %ymm6;  vpmadd52huq %ymm28, %ymm22, %ymm7
    vpmadd52luq %ymm24, %ymm22, %ymm8;  vpmadd52huq %ymm24, %ymm22, %ymm9
    vpmadd52luq %ymm25, %ymm22, %ymm10; vpmadd52huq %ymm25, %ymm22, %ymm11
    vpmadd52luq %ymm27, %ymm23, %ymm6;  vpmadd52huq %ymm27, %ymm23, %ymm7
    vpmadd52luq %ymm28, %ymm23, %ymm8;  vpmadd52huq %ymm28, %ymm23, %ymm9
    vpmadd52luq %ymm24, %ymm23, %ymm10; vpmadd52huq %ymm24, %ymm23, %ymm11
    vpmadd52luq .L_c5120(%rip){1to4}, %ymm11, %ymm6
    vpmadd52luq .L_c256(%rip){1to4},  %ymm7,  %ymm8
    vpmadd52luq .L_c256(%rip){1to4},  %ymm9,  %ymm10
    vpsrlq  $44, %ymm6, %ymm7;   vpandq .L_mask44(%rip){1to4}, %ymm6,  %ymm29
    vpaddq  %ymm7, %ymm8, %ymm8
    vpsrlq  $44, %ymm8, %ymm9;   vpandq .L_mask44(%rip){1to4}, %ymm8,  %ymm30
    vpaddq  %ymm9, %ymm10, %ymm10
    vpsrlq  $42, %ymm10, %ymm11; vpandq .L_mask42(%rip){1to4}, %ymm10, %ymm31
    vpmadd52luq .L_c5(%rip){1to4}, %ymm11, %ymm29
    vpsrlq  $44, %ymm29, %ymm7;  vpandq .L_mask44(%rip){1to4}, %ymm29, %ymm29
    vpaddq  %ymm7, %ymm30, %ymm30

    /* r8 broadcast into zmm24..26; interleave q,p -> rp[0..2] in zmm21..23. */
    vpbroadcastq %xmm29, %zmm24
    vpbroadcastq %xmm30, %zmm25
    vpbroadcastq %xmm31, %zmm26
    vmovdqa64 .L_perm_rp(%rip), %zmm6
    vpermt2q %zmm29, %zmm6, %zmm21
    vpermt2q %zmm30, %zmm6, %zmm22
    vpermt2q %zmm31, %zmm6, %zmm23

    testq   %rax, %rax
    jnz     .L_ifma_first_partial

    /* Normal path: full 8-block chunk 0 from data, h injected into lane 0. */
    IFMA_LOAD8 %r11, 0, 1, 2, 17, 18, 19
    vmovq    0(%rbx), %xmm17; vpaddq %zmm17, %zmm0, %zmm0
    vmovq    8(%rbx), %xmm18; vpaddq %zmm18, %zmm1, %zmm1
    vmovq   16(%rbx), %xmm19; vpaddq %zmm19, %zmm2, %zmm2
    addq    $128, %r11
    decq    %r12
    jmp     .L_ifma_after_first

.L_ifma_first_partial:
    /* Leading partial chunk (1..7 blocks padded left in first_buf): masked hibit & h. */
    kmovw   %r9d,  %k1              /* active lanes for hibit40 */
    kmovw   %r10d, %k2              /* single lane for h[0..2]  */
    vmovdqu64   0(%rax), %zmm17
    vmovdqu64  64(%rax), %zmm18
    vpunpcklqdq %zmm18, %zmm17, %zmm19
    vpunpckhqdq %zmm18, %zmm17, %zmm18
    vpandq      .L_mask44(%rip){1to8}, %zmm19, %zmm0
    vpsrlq      $44, %zmm19, %zmm1
    vpsllq      $20, %zmm18, %zmm17
    vpternlogq  $0xa8, .L_mask44(%rip){1to8}, %zmm17, %zmm1
    vpsrlq      $24, %zmm18, %zmm2
    vporq       .L_hibit40(%rip){1to8}, %zmm2, %zmm2{%k1}
    vpbroadcastq  0(%rbx), %zmm17; vpaddq %zmm17, %zmm0, %zmm0{%k2}
    vpbroadcastq  8(%rbx), %zmm18; vpaddq %zmm18, %zmm1, %zmm1{%k2}
    vpbroadcastq 16(%rbx), %zmm19; vpaddq %zmm19, %zmm2, %zmm2{%k2}

.L_ifma_after_first:
    testq   %r12, %r12
    jz      .L_ifma_fold

    /* total chunks >= 2: 16-way dual accumulator (ha=0..2, hb=3..5). */
    IFMA_LOAD8 %r11, 3, 4, 5, 17, 18, 19
    addq    $128, %r11
    decq    %r12
    cmpq    $2, %r12
    jb      .L_ifma_combine

    /* Compute r16 = carry(r8 * r8) in xmm and broadcast r16[0..2], s16[1..2] -> zmm27..31. */
    vpsllq  $2, %xmm25, %xmm27; vpaddq %xmm25, %xmm27, %xmm27; vpsllq $2, %xmm27, %xmm27
    vpsllq  $2, %xmm26, %xmm28; vpaddq %xmm26, %xmm28, %xmm28; vpsllq $2, %xmm28, %xmm28
    vpxorq  %xmm6,  %xmm6,  %xmm6;  vpxorq %xmm7,  %xmm7,  %xmm7
    vpxorq  %xmm8,  %xmm8,  %xmm8;  vpxorq %xmm9,  %xmm9,  %xmm9
    vpxorq  %xmm10, %xmm10, %xmm10; vpxorq %xmm11, %xmm11, %xmm11
    vpmadd52luq %xmm24, %xmm24, %xmm6;  vpmadd52huq %xmm24, %xmm24, %xmm7
    vpmadd52luq %xmm25, %xmm24, %xmm8;  vpmadd52huq %xmm25, %xmm24, %xmm9
    vpmadd52luq %xmm26, %xmm24, %xmm10; vpmadd52huq %xmm26, %xmm24, %xmm11
    vpmadd52luq %xmm28, %xmm25, %xmm6;  vpmadd52huq %xmm28, %xmm25, %xmm7
    vpmadd52luq %xmm24, %xmm25, %xmm8;  vpmadd52huq %xmm24, %xmm25, %xmm9
    vpmadd52luq %xmm25, %xmm25, %xmm10; vpmadd52huq %xmm25, %xmm25, %xmm11
    vpmadd52luq %xmm27, %xmm26, %xmm6;  vpmadd52huq %xmm27, %xmm26, %xmm7
    vpmadd52luq %xmm28, %xmm26, %xmm8;  vpmadd52huq %xmm28, %xmm26, %xmm9
    vpmadd52luq %xmm24, %xmm26, %xmm10; vpmadd52huq %xmm24, %xmm26, %xmm11
    vpmadd52luq .L_c5120(%rip){1to2}, %xmm11, %xmm6
    vpmadd52luq .L_c256(%rip){1to2},  %xmm7,  %xmm8
    vpmadd52luq .L_c256(%rip){1to2},  %xmm9,  %xmm10
    vpsrlq  $44, %xmm6, %xmm7;   vpandq .L_mask44(%rip){1to2}, %xmm6,  %xmm27
    vpaddq  %xmm7, %xmm8, %xmm8
    vpsrlq  $44, %xmm8, %xmm9;   vpandq .L_mask44(%rip){1to2}, %xmm8,  %xmm28
    vpaddq  %xmm9, %xmm10, %xmm10
    vpsrlq  $42, %xmm10, %xmm11; vpandq .L_mask42(%rip){1to2}, %xmm10, %xmm29
    vpmadd52luq .L_c5(%rip){1to2}, %xmm11, %xmm27
    vpsrlq  $44, %xmm27, %xmm7;  vpandq .L_mask44(%rip){1to2}, %xmm27, %xmm27
    vpaddq  %xmm7, %xmm28, %xmm28
    vpbroadcastq %xmm27, %zmm27
    vpbroadcastq %xmm28, %zmm28
    vpbroadcastq %xmm29, %zmm29
    vpsllq  $2, %zmm28, %zmm30; vpaddq %zmm28, %zmm30, %zmm30; vpsllq $2, %zmm30, %zmm30
    vpsllq  $2, %zmm29, %zmm31; vpaddq %zmm29, %zmm31, %zmm31; vpsllq $2, %zmm31, %zmm31

.p2align 5
.L_ifma_loop16:
    IFMA_STEP256_REG %r11
    addq    $256, %r11
    subq    $2, %r12
    cmpq    $2, %r12
    jae     .L_ifma_loop16

.L_ifma_combine:
    /* s8_1, s8_2 in zmm27..28; ha = carry(ha * r^8) + hb. */
    vpsllq  $2, %zmm25, %zmm27; vpaddq %zmm25, %zmm27, %zmm27; vpsllq $2, %zmm27, %zmm27
    vpsllq  $2, %zmm26, %zmm28; vpaddq %zmm26, %zmm28, %zmm28; vpsllq $2, %zmm28, %zmm28
    IFMA_MUL1_CARRY_REG 24, 25, 26, 27, 28
    vpaddq  %zmm3, %zmm0, %zmm0
    vpaddq  %zmm4, %zmm1, %zmm1
    vpaddq  %zmm5, %zmm2, %zmm2

    /* Optional odd trailing 8-block chunk. */
    testq   %r12, %r12
    jz      .L_ifma_fold
    IFMA_MUL1_CARRY_REG 24, 25, 26, 27, 28
    IFMA_LOAD8 %r11, 3, 4, 5, 17, 18, 19
    vpaddq  %zmm3, %zmm0, %zmm0
    vpaddq  %zmm4, %zmm1, %zmm1
    vpaddq  %zmm5, %zmm2, %zmm2

.L_ifma_fold:
    IFMA_FOLD8_STORE_Z %rbx, 21, 22, 23
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    vpxor   %ymm0, %ymm0, %ymm0
    vmovdqu %ymm0,   0(%rsp)
    vmovdqu %ymm0,  32(%rsp)
    vmovdqu %ymm0,  64(%rsp)
    vmovdqu %ymm0,  96(%rsp)
    vmovdqu %ymm0, 128(%rsp)
    addq    $160, %rsp
#endif
    vzeroupper
    popq    %r12
    popq    %rbx
    ret
FUNC_END(turkey_poly1305_ifma_blocks_asm)

/* ChaCha20 16-block macros for seal_ifma */
.macro QR4_Z a0,a1,a2,a3, b0,b1,b2,b3, c0,c1,c2,c3, d0,d1,d2,d3
    vpaddd  %zmm\b0, %zmm\a0, %zmm\a0; vpaddd  %zmm\b1, %zmm\a1, %zmm\a1
    vpaddd  %zmm\b2, %zmm\a2, %zmm\a2; vpaddd  %zmm\b3, %zmm\a3, %zmm\a3
    vpxord  %zmm\a0, %zmm\d0, %zmm\d0; vpxord  %zmm\a1, %zmm\d1, %zmm\d1
    vpxord  %zmm\a2, %zmm\d2, %zmm\d2; vpxord  %zmm\a3, %zmm\d3, %zmm\d3
    vprold  $16, %zmm\d0, %zmm\d0;     vprold  $16, %zmm\d1, %zmm\d1
    vprold  $16, %zmm\d2, %zmm\d2;     vprold  $16, %zmm\d3, %zmm\d3
    vpaddd  %zmm\d0, %zmm\c0, %zmm\c0; vpaddd  %zmm\d1, %zmm\c1, %zmm\c1
    vpaddd  %zmm\d2, %zmm\c2, %zmm\c2; vpaddd  %zmm\d3, %zmm\c3, %zmm\c3
    vpxord  %zmm\c0, %zmm\b0, %zmm\b0; vpxord  %zmm\c1, %zmm\b1, %zmm\b1
    vpxord  %zmm\c2, %zmm\b2, %zmm\b2; vpxord  %zmm\c3, %zmm\b3, %zmm\b3
    vprold  $12, %zmm\b0, %zmm\b0;     vprold  $12, %zmm\b1, %zmm\b1
    vprold  $12, %zmm\b2, %zmm\b2;     vprold  $12, %zmm\b3, %zmm\b3
    vpaddd  %zmm\b0, %zmm\a0, %zmm\a0; vpaddd  %zmm\b1, %zmm\a1, %zmm\a1
    vpaddd  %zmm\b2, %zmm\a2, %zmm\a2; vpaddd  %zmm\b3, %zmm\a3, %zmm\a3
    vpxord  %zmm\a0, %zmm\d0, %zmm\d0; vpxord  %zmm\a1, %zmm\d1, %zmm\d1
    vpxord  %zmm\a2, %zmm\d2, %zmm\d2; vpxord  %zmm\a3, %zmm\d3, %zmm\d3
    vprold  $8, %zmm\d0, %zmm\d0;      vprold  $8, %zmm\d1, %zmm\d1
    vprold  $8, %zmm\d2, %zmm\d2;      vprold  $8, %zmm\d3, %zmm\d3
    vpaddd  %zmm\d0, %zmm\c0, %zmm\c0; vpaddd  %zmm\d1, %zmm\c1, %zmm\c1
    vpaddd  %zmm\d2, %zmm\c2, %zmm\c2; vpaddd  %zmm\d3, %zmm\c3, %zmm\c3
    vpxord  %zmm\c0, %zmm\b0, %zmm\b0; vpxord  %zmm\c1, %zmm\b1, %zmm\b1
    vpxord  %zmm\c2, %zmm\b2, %zmm\b2; vpxord  %zmm\c3, %zmm\b3, %zmm\b3
    vprold  $7, %zmm\b0, %zmm\b0;      vprold  $7, %zmm\b1, %zmm\b1
    vprold  $7, %zmm\b2, %zmm\b2;      vprold  $7, %zmm\b3, %zmm\b3
.endm

.macro T4X4_Z a, b, c, d
    vpunpckldq  %zmm\b, %zmm\a, %zmm16; vpunpckhdq  %zmm\b, %zmm\a, %zmm17
    vpunpckldq  %zmm\d, %zmm\c, %zmm18; vpunpckhdq  %zmm\d, %zmm\c, %zmm19
    vpunpcklqdq %zmm18, %zmm16, %zmm\a; vpunpckhqdq %zmm18, %zmm16, %zmm\b
    vpunpcklqdq %zmm19, %zmm17, %zmm\c; vpunpckhqdq %zmm19, %zmm17, %zmm\d
.endm

.macro FULL_STORE_Z k, a, b, c, d, src, dst
    vshufi32x4 $0x44, %zmm\b, %zmm\a, %zmm16
    vshufi32x4 $0xee, %zmm\b, %zmm\a, %zmm17
    vshufi32x4 $0x44, %zmm\d, %zmm\c, %zmm18
    vshufi32x4 $0xee, %zmm\d, %zmm\c, %zmm19
    vshufi32x4 $0x88, %zmm18, %zmm16, %zmm\a
    vshufi32x4 $0xdd, %zmm18, %zmm16, %zmm\b
    vshufi32x4 $0x88, %zmm19, %zmm17, %zmm\c
    vshufi32x4 $0xdd, %zmm19, %zmm17, %zmm\d
    vpxord  ((\k +  0) * 64)(\src), %zmm\a, %zmm\a
    vmovdqu32 %zmm\a, ((\k +  0) * 64)(\dst)
    vpxord  ((\k +  4) * 64)(\src), %zmm\b, %zmm\b
    vmovdqu32 %zmm\b, ((\k +  4) * 64)(\dst)
    vpxord  ((\k +  8) * 64)(\src), %zmm\c, %zmm\c
    vmovdqu32 %zmm\c, ((\k +  8) * 64)(\dst)
    vpxord  ((\k + 12) * 64)(\src), %zmm\d, %zmm\d
    vmovdqu32 %zmm\d, ((\k + 12) * 64)(\dst)
.endm

/* Encrypt 1024 B from pt(%rsi) -> ct(%rdi) using the init state in zmm20..31. */
.macro SEAL_CHACHA16
    vpbroadcastd (.L_sigma + 0)(%rip),  %zmm0
    vpbroadcastd (.L_sigma + 4)(%rip),  %zmm1
    vpbroadcastd (.L_sigma + 8)(%rip),  %zmm2
    vpbroadcastd (.L_sigma + 12)(%rip), %zmm3
    vmovdqa32 %zmm20, %zmm4;  vmovdqa32 %zmm21, %zmm5
    vmovdqa32 %zmm22, %zmm6;  vmovdqa32 %zmm23, %zmm7
    vmovdqa32 %zmm24, %zmm8;  vmovdqa32 %zmm25, %zmm9
    vmovdqa32 %zmm26, %zmm10; vmovdqa32 %zmm27, %zmm11
    vmovdqa32 %zmm28, %zmm12; vmovdqa32 %zmm29, %zmm13
    vmovdqa32 %zmm30, %zmm14; vmovdqa32 %zmm31, %zmm15
    movl    $(10), %eax
.p2align 4
80:
    QR4_Z 0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15
    QR4_Z 0,1,2,3, 5,6,7,4, 10,11,8,9, 15,12,13,14
    decl    %eax
    jnz     80b
    vpaddd  (.L_sigma + 0)(%rip){1to16},  %zmm0, %zmm0
    vpaddd  (.L_sigma + 4)(%rip){1to16},  %zmm1, %zmm1
    vpaddd  (.L_sigma + 8)(%rip){1to16},  %zmm2, %zmm2
    vpaddd  (.L_sigma + 12)(%rip){1to16}, %zmm3, %zmm3
    vpaddd  %zmm20, %zmm4,  %zmm4;  vpaddd  %zmm21, %zmm5,  %zmm5
    vpaddd  %zmm22, %zmm6,  %zmm6;  vpaddd  %zmm23, %zmm7,  %zmm7
    vpaddd  %zmm24, %zmm8,  %zmm8;  vpaddd  %zmm25, %zmm9,  %zmm9
    vpaddd  %zmm26, %zmm10, %zmm10; vpaddd  %zmm27, %zmm11, %zmm11
    vpaddd  %zmm28, %zmm12, %zmm12; vpaddd  %zmm29, %zmm13, %zmm13
    vpaddd  %zmm30, %zmm14, %zmm14; vpaddd  %zmm31, %zmm15, %zmm15
    T4X4_Z  0, 1, 2, 3
    T4X4_Z  4, 5, 6, 7
    T4X4_Z  8, 9,10,11
    T4X4_Z 12,13,14,15
    FULL_STORE_Z 0, 0, 4,  8, 12, %rsi, %rdi
    FULL_STORE_Z 1, 1, 5,  9, 13, %rsi, %rdi
    FULL_STORE_Z 2, 2, 6, 10, 14, %rsi, %rdi
    FULL_STORE_Z 3, 3, 7, 11, 15, %rsi, %rdi
    vpaddd  .L_16(%rip){1to16}, %zmm28, %zmm28
.endm

/*
 * void turkey_chacha20_poly1305_seal_ifma_asm(const turkey_ifma_seal_args_t *a)
 * Struct offsets:
 *   +0: h[3], +8: ct, +16: pt, +24: n1024 (>=1), +32: key, +40: nonce,
 *   +48: rp_soa, +56: r16_5, +64: r8_5, +72: ctr (uint32_t)
 *
 * Poly1305 runs 1024 B behind ChaCha20 to avoid store-to-load forwarding stalls.
 */
FUNC_BEGIN(turkey_chacha20_poly1305_seal_ifma_asm)
    SAVE_GPRS
    movq    %rsp, %rbp
    andq    $-64, %rsp
#if ABI_WIN64
    subq    $576, %rsp              /* 0..383: ha/hb spill, 384..543: Win64 xmm6..15 */
    SAVE_XMMS_WIN64 384
#else
    subq    $384, %rsp              /* 0..383: ha/hb spill (6 ZMMs) */
#endif
    movq    ARG1, %r10
    movq     0(%r10), %rbx          /* h      */
    movq     8(%r10), %rdi          /* ct     */
    movq    16(%r10), %rsi          /* pt     */
    movq    24(%r10), %r12          /* n1024  */
    movq    32(%r10), %rcx          /* key    */
    movq    40(%r10), %rdx          /* nonce  */
    movq    48(%r10), %r13          /* rp_soa */
    movq    56(%r10), %r14          /* r16_5  */
    movq    64(%r10), %r15          /* r8_5   */
    movl    72(%r10), %eax          /* ctr    */

    /* Load key/ctr/nonce into zmm20..31, kept for all chunks. */
    vpbroadcastd  0(%rcx), %zmm20; vpbroadcastd  4(%rcx), %zmm21
    vpbroadcastd  8(%rcx), %zmm22; vpbroadcastd 12(%rcx), %zmm23
    vpbroadcastd 16(%rcx), %zmm24; vpbroadcastd 20(%rcx), %zmm25
    vpbroadcastd 24(%rcx), %zmm26; vpbroadcastd 28(%rcx), %zmm27
    vpbroadcastd %eax, %zmm28
    vpaddd       .L_seq16(%rip), %zmm28, %zmm28
    vpbroadcastd  0(%rdx), %zmm29
    vpbroadcastd  4(%rdx), %zmm30
    vpbroadcastd  8(%rdx), %zmm31

    /* Encrypt chunk 0 (1024 B). */
    SEAL_CHACHA16
    movq    %rdi, %r11              /* r11 = lagging ct pointer (chunk 0) */
    addq    $1024, %rsi
    addq    $1024, %rdi
    decq    %r12
    jz      .L_seal_single

    /* Encrypt chunk 1 before Poly1305 reads chunk 0 (no store-to-load forwarding stall). */
    SEAL_CHACHA16
    IFMA_LOAD8 %r11, 0, 1, 2, 17, 18, 19
    vmovq    0(%rbx), %xmm17; vpaddq %zmm17, %zmm0, %zmm0
    vmovq    8(%rbx), %xmm18; vpaddq %zmm18, %zmm1, %zmm1
    vmovq   16(%rbx), %xmm19; vpaddq %zmm19, %zmm2, %zmm2
    leaq    128(%r11), %rax
    IFMA_LOAD8 %rax, 3, 4, 5, 17, 18, 19
    addq    $256, %r11; IFMA_STEP256 %r11, %r14
    addq    $256, %r11; IFMA_STEP256 %r11, %r14
    addq    $256, %r11; IFMA_STEP256 %r11, %r14
    addq    $256, %r11              /* r11 now points at chunk 1 */
    addq    $1024, %rsi
    addq    $1024, %rdi
    decq    %r12
    jz      .L_seal_drain

.p2align 5
.L_seal_loop:
    vmovdqa64 %zmm0,   0(%rsp); vmovdqa64 %zmm1,  64(%rsp); vmovdqa64 %zmm2, 128(%rsp)
    vmovdqa64 %zmm3, 192(%rsp); vmovdqa64 %zmm4, 256(%rsp); vmovdqa64 %zmm5, 320(%rsp)
    SEAL_CHACHA16
    vmovdqa64   0(%rsp), %zmm0; vmovdqa64  64(%rsp), %zmm1; vmovdqa64 128(%rsp), %zmm2
    vmovdqa64 192(%rsp), %zmm3; vmovdqa64 256(%rsp), %zmm4; vmovdqa64 320(%rsp), %zmm5
    IFMA_STEP256 %r11, %r14; addq $256, %r11
    IFMA_STEP256 %r11, %r14; addq $256, %r11
    IFMA_STEP256 %r11, %r14; addq $256, %r11
    IFMA_STEP256 %r11, %r14; addq $256, %r11
    addq    $1024, %rsi
    addq    $1024, %rdi
    decq    %r12
    jnz     .L_seal_loop

.L_seal_drain:
    IFMA_STEP256 %r11, %r14; addq $256, %r11
    IFMA_STEP256 %r11, %r14; addq $256, %r11
    IFMA_STEP256 %r11, %r14; addq $256, %r11
    IFMA_STEP256 %r11, %r14
    jmp     .L_seal_finish

.L_seal_single:
    IFMA_LOAD8 %r11, 0, 1, 2, 17, 18, 19
    vmovq    0(%rbx), %xmm17; vpaddq %zmm17, %zmm0, %zmm0
    vmovq    8(%rbx), %xmm18; vpaddq %zmm18, %zmm1, %zmm1
    vmovq   16(%rbx), %xmm19; vpaddq %zmm19, %zmm2, %zmm2
    leaq    128(%r11), %rax
    IFMA_LOAD8 %rax, 3, 4, 5, 17, 18, 19
    addq    $256, %r11; IFMA_STEP256 %r11, %r14
    addq    $256, %r11; IFMA_STEP256 %r11, %r14
    addq    $256, %r11; IFMA_STEP256 %r11, %r14

.L_seal_finish:
    /* Combine ha = carry(ha * r^8) + hb, then fold 8 lanes -> h[0..2]. */
    IFMA_MUL1_CARRY %r15
    vpaddq  %zmm3, %zmm0, %zmm0
    vpaddq  %zmm4, %zmm1, %zmm1
    vpaddq  %zmm5, %zmm2, %zmm2
    IFMA_FOLD8_STORE %rbx, %r13

    /* Wipe the ha/hb spill slots (0..383) and the Win64 xmm save area (384..543). */
#if ABI_WIN64
    RESTORE_XMMS_WIN64 384
#endif
    vpxorq  %zmm0, %zmm0, %zmm0
    vmovdqa64 %zmm0,   0(%rsp); vmovdqa64 %zmm0,  64(%rsp); vmovdqa64 %zmm0, 128(%rsp)
    vmovdqa64 %zmm0, 192(%rsp); vmovdqa64 %zmm0, 256(%rsp); vmovdqa64 %zmm0, 320(%rsp)
#if ABI_WIN64
    vmovdqa64 %zmm0, 384(%rsp); vmovdqa64 %zmm0, 448(%rsp); vmovdqu %ymm0, 512(%rsp)
#endif
    vzeroupper
    movq    %rbp, %rsp
    RESTORE_GPRS
    ret
FUNC_END(turkey_chacha20_poly1305_seal_ifma_asm)

NOTE_GNU_STACK
