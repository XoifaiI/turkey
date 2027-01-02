/*
 * sha512_x8_avx512.S - 8-way SHA-512 block compression with AVX-512 (F/BW/DQ/VL)
 * (MIT OR Apache-2.0).
 *
 * Signature:
 *   void turkey_sha512_compress_x8_avx512(
 *       uint64_t *h_states,         // 8 * 8 uint64_t (lane j at h_states + 8*j)
 *       const uint8_t *const *in,   // 8 block-stream pointers
 *       size_t nblocks
 *   );
 *
 * Register map (0 message-schedule spills):
 *   %zmm0..%zmm7   : SHA-512 working state a..h (8 x u64 lanes, cyclically renamed)
 *   %zmm8..%zmm23  : sliding 16-word message schedule W[0..15] (8 x u64 lanes)
 *   %zmm24..%zmm30 : round & schedule temporaries
 *   %zmm31         : 64-bit big-endian byte-swap mask
 *   %r12           : h_states
 *   %r13           : in (pointer array)
 *   %r14           : nblocks counter
 *   %r15           : byte offset into each input stream (0, 128, 256, ...)
 *   %rbx           : pointer to K512[80]
 *   %rbp           : saved caller %rsp (frame is 64B-aligned)
 *
 * Stack frame (64B-aligned, all secret slots wiped before return):
 *   0..511(%rsp)   : saved SoA state h_saved[0..7] (8 x 64B)
 *   512..671(%rsp) : Win64 callee-saved xmm6..xmm15 (160B, wiped after restore)
 */

#include "x86_asm_abi.inc"

#if ABI_WIN64
#define FRAME_BYTES 704
#else
#define FRAME_BYTES 512
#endif

.macro SHA512_X8_RND a, b, c, d, e, f, g, h, w, k_off
    vpaddq      \k_off(%rbx){1to8}, \h, \h
    vmovdqa64   \e, %zmm24
    vprorq      $14, \e, %zmm25
    vpaddq      \w, \h, \h
    vpternlogq  $0xCA, \g, \f, %zmm24       /* Ch(e, f, g) */
    vprorq      $18, \e, %zmm26
    vprorq      $41, \e, %zmm27
    vpaddq      %zmm24, \h, \h
    vpternlogq  $0x96, %zmm27, %zmm26, %zmm25 /* Sigma1(e) */
    vmovdqa64   \a, %zmm28
    vprorq      $28, \a, %zmm29
    vpaddq      %zmm25, \h, \h              /* h = T1 */
    vpternlogq  $0xE8, \c, \b, %zmm28       /* Maj(a, b, c) */
    vprorq      $34, \a, %zmm30
    vprorq      $39, \a, %zmm24
    vpaddq      \h, \d, \d                  /* d += T1 */
    vpternlogq  $0x96, %zmm24, %zmm30, %zmm29 /* Sigma0(a) */
    vpaddq      %zmm28, \h, \h
    vpaddq      %zmm29, \h, \h
.endm

.macro SHA512_X8_SCHED_RND a, b, c, d, e, f, g, h, w0, w1, w9, w14, k_off
    vprorq      $1, \w1, %zmm24
    vprorq      $8, \w1, %zmm25
    vpsrlq      $7, \w1, %zmm26
    vprorq      $19, \w14, %zmm27
    vprorq      $61, \w14, %zmm28
    vpsrlq      $6, \w14, %zmm29
    vpternlogq  $0x96, %zmm26, %zmm25, %zmm24 /* s0(w1) */
    vpternlogq  $0x96, %zmm29, %zmm28, %zmm27 /* s1(w14) */
    vpaddq      \w9, \w0, \w0
    vpaddq      %zmm24, \w0, \w0
    vpaddq      %zmm27, \w0, \w0
    SHA512_X8_RND \a, \b, \c, \d, \e, \f, \g, \h, \w0, \k_off
.endm

/* In-place 8x8 u64 transpose on 8 ZMM registers (exact column order 0..7). */
.macro TRANSPOSE_8X8_U64 r0, r1, r2, r3, r4, r5, r6, r7, t0, t1, t2, t3
    vpunpcklqdq \r1, \r0, \t0
    vpunpckhqdq \r1, \r0, \r1
    vmovdqa64   \t0, \r0
    vpunpcklqdq \r3, \r2, \t1
    vpunpckhqdq \r3, \r2, \r3
    vmovdqa64   \t1, \r2
    vpunpcklqdq \r5, \r4, \t2
    vpunpckhqdq \r5, \r4, \r5
    vmovdqa64   \t2, \r4
    vpunpcklqdq \r7, \r6, \t3
    vpunpckhqdq \r7, \r6, \r7
    vmovdqa64   \t3, \r6

    vshufi64x2  $0x88, \r2, \r0, \t0
    vshufi64x2  $0xDD, \r2, \r0, \r2
    vmovdqa64   \t0, \r0
    vshufi64x2  $0x88, \r3, \r1, \t1
    vshufi64x2  $0xDD, \r3, \r1, \r3
    vmovdqa64   \t1, \r1
    vshufi64x2  $0x88, \r6, \r4, \t2
    vshufi64x2  $0xDD, \r6, \r4, \r6
    vmovdqa64   \t2, \r4
    vshufi64x2  $0x88, \r7, \r5, \t3
    vshufi64x2  $0xDD, \r7, \r5, \r7
    vmovdqa64   \t3, \r5

    vshufi64x2  $0x88, \r4, \r0, \t0
    vshufi64x2  $0xDD, \r4, \r0, \r4
    vmovdqa64   \t0, \r0
    vshufi64x2  $0x88, \r5, \r1, \t1
    vshufi64x2  $0xDD, \r5, \r1, \r5
    vmovdqa64   \t1, \r1
    vshufi64x2  $0x88, \r6, \r2, \t2
    vshufi64x2  $0xDD, \r6, \r2, \r6
    vmovdqa64   \t2, \r2
    vshufi64x2  $0x88, \r7, \r3, \t3
    vshufi64x2  $0xDD, \r7, \r3, \r7
    vmovdqa64   \t3, \r3
.endm

RODATA_SECTION
.p2align 6
.L_bswap64_x8:
    .byte 7, 6, 5, 4, 3, 2, 1, 0,  15, 14, 13, 12, 11, 10, 9, 8
    .byte 7, 6, 5, 4, 3, 2, 1, 0,  15, 14, 13, 12, 11, 10, 9, 8
    .byte 7, 6, 5, 4, 3, 2, 1, 0,  15, 14, 13, 12, 11, 10, 9, 8
    .byte 7, 6, 5, 4, 3, 2, 1, 0,  15, 14, 13, 12, 11, 10, 9, 8

FUNC_BEGIN(turkey_sha512_compress_x8_avx512)
    testq       ARG3, ARG3
    jz          .L_512x8_ret

    SAVE_GPRS
    movq        ARG1, %r12
    movq        ARG2, %r13
    movq        ARG3, %r14
    xorl        %r15d, %r15d
    leaq        SYM(turkey_sha512_k)(%rip), %rbx

    movq        %rsp, %rbp
    andq        $-64, %rsp
    subq        $FRAME_BYTES, %rsp
    SAVE_XMMS_WIN64 512

    vmovdqa64   .L_bswap64_x8(%rip), %zmm31

    /* Load 8 AoS states h_states[0..7][0..7] and transpose into SoA a..h in zmm0..zmm7. */
    vmovdqu64     0(%r12), %zmm0
    vmovdqu64    64(%r12), %zmm1
    vmovdqu64   128(%r12), %zmm2
    vmovdqu64   192(%r12), %zmm3
    vmovdqu64   256(%r12), %zmm4
    vmovdqu64   320(%r12), %zmm5
    vmovdqu64   384(%r12), %zmm6
    vmovdqu64   448(%r12), %zmm7

    TRANSPOSE_8X8_U64 %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm24, %zmm25, %zmm26, %zmm27

.p2align 5
.L_512x8_blk:
    vmovdqa64   %zmm0,   0(%rsp)
    vmovdqa64   %zmm1,  64(%rsp)
    vmovdqa64   %zmm2, 128(%rsp)
    vmovdqa64   %zmm3, 192(%rsp)
    vmovdqa64   %zmm4, 256(%rsp)
    vmovdqa64   %zmm5, 320(%rsp)
    vmovdqa64   %zmm6, 384(%rsp)
    vmovdqa64   %zmm7, 448(%rsp)

    movq         0(%r13), %rax
    movq         8(%r13), %rcx
    movq        16(%r13), %rdx
    movq        24(%r13), %r8
    movq        32(%r13), %r9
    movq        40(%r13), %r10
    movq        48(%r13), %r11
    movq        56(%r13), %rsi

    /* Load first 64B (W[0..7]) of each lane, byte-swap, transpose into zmm8..zmm15. */
    vmovdqu64   (%rax, %r15), %zmm8
    vmovdqu64   (%rcx, %r15), %zmm9
    vmovdqu64   (%rdx, %r15), %zmm10
    vmovdqu64   (%r8,  %r15), %zmm11
    vmovdqu64   (%r9,  %r15), %zmm12
    vmovdqu64   (%r10, %r15), %zmm13
    vmovdqu64   (%r11, %r15), %zmm14
    vmovdqu64   (%rsi, %r15), %zmm15
    vpshufb     %zmm31, %zmm8,  %zmm8
    vpshufb     %zmm31, %zmm9,  %zmm9
    vpshufb     %zmm31, %zmm10, %zmm10
    vpshufb     %zmm31, %zmm11, %zmm11
    vpshufb     %zmm31, %zmm12, %zmm12
    vpshufb     %zmm31, %zmm13, %zmm13
    vpshufb     %zmm31, %zmm14, %zmm14
    vpshufb     %zmm31, %zmm15, %zmm15
    TRANSPOSE_8X8_U64 %zmm8, %zmm9, %zmm10, %zmm11, %zmm12, %zmm13, %zmm14, %zmm15, %zmm24, %zmm25, %zmm26, %zmm27

    /* Load second 64B (W[8..15]) of each lane, byte-swap, transpose into zmm16..zmm23. */
    vmovdqu64   64(%rax, %r15), %zmm16
    vmovdqu64   64(%rcx, %r15), %zmm17
    vmovdqu64   64(%rdx, %r15), %zmm18
    vmovdqu64   64(%r8,  %r15), %zmm19
    vmovdqu64   64(%r9,  %r15), %zmm20
    vmovdqu64   64(%r10, %r15), %zmm21
    vmovdqu64   64(%r11, %r15), %zmm22
    vmovdqu64   64(%rsi, %r15), %zmm23
    vpshufb     %zmm31, %zmm16, %zmm16
    vpshufb     %zmm31, %zmm17, %zmm17
    vpshufb     %zmm31, %zmm18, %zmm18
    vpshufb     %zmm31, %zmm19, %zmm19
    vpshufb     %zmm31, %zmm20, %zmm20
    vpshufb     %zmm31, %zmm21, %zmm21
    vpshufb     %zmm31, %zmm22, %zmm22
    vpshufb     %zmm31, %zmm23, %zmm23
    TRANSPOSE_8X8_U64 %zmm16, %zmm17, %zmm18, %zmm19, %zmm20, %zmm21, %zmm22, %zmm23, %zmm24, %zmm25, %zmm26, %zmm27

    /* Rounds 0..15 */
    SHA512_X8_RND %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm8,    0
    SHA512_X8_RND %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm9,    8
    SHA512_X8_RND %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm10,  16
    SHA512_X8_RND %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm11,  24
    SHA512_X8_RND %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm12,  32
    SHA512_X8_RND %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm13,  40
    SHA512_X8_RND %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm14,  48
    SHA512_X8_RND %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm15,  56
    SHA512_X8_RND %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm16,  64
    SHA512_X8_RND %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm17,  72
    SHA512_X8_RND %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm18,  80
    SHA512_X8_RND %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm19,  88
    SHA512_X8_RND %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm20,  96
    SHA512_X8_RND %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm21, 104
    SHA512_X8_RND %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm22, 112
    SHA512_X8_RND %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm23, 120

    /* Rounds 16..79 (4 iterations of 16 rounds). */
    addq        $128, %rbx
    movl        $4, %ecx

.p2align 4
.L_512x8_rnd16:
    SHA512_X8_SCHED_RND %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm8,  %zmm9,  %zmm17, %zmm22,   0
    SHA512_X8_SCHED_RND %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm9,  %zmm10, %zmm18, %zmm23,   8
    SHA512_X8_SCHED_RND %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm10, %zmm11, %zmm19, %zmm8,   16
    SHA512_X8_SCHED_RND %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm11, %zmm12, %zmm20, %zmm9,   24
    SHA512_X8_SCHED_RND %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm12, %zmm13, %zmm21, %zmm10,  32
    SHA512_X8_SCHED_RND %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm13, %zmm14, %zmm22, %zmm11,  40
    SHA512_X8_SCHED_RND %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm14, %zmm15, %zmm23, %zmm12,  48
    SHA512_X8_SCHED_RND %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm15, %zmm16, %zmm8,  %zmm13,  56
    SHA512_X8_SCHED_RND %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm16, %zmm17, %zmm9,  %zmm14,  64
    SHA512_X8_SCHED_RND %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm17, %zmm18, %zmm10, %zmm15,  72
    SHA512_X8_SCHED_RND %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm18, %zmm19, %zmm11, %zmm16,  80
    SHA512_X8_SCHED_RND %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm19, %zmm20, %zmm12, %zmm17,  88
    SHA512_X8_SCHED_RND %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm20, %zmm21, %zmm13, %zmm18,  96
    SHA512_X8_SCHED_RND %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm21, %zmm22, %zmm14, %zmm19, 104
    SHA512_X8_SCHED_RND %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm22, %zmm23, %zmm15, %zmm20, 112
    SHA512_X8_SCHED_RND %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm23, %zmm8,  %zmm16, %zmm21, 120
    addq        $128, %rbx
    decl        %ecx
    jnz         .L_512x8_rnd16

    vpaddq        0(%rsp), %zmm0, %zmm0
    vpaddq       64(%rsp), %zmm1, %zmm1
    vpaddq      128(%rsp), %zmm2, %zmm2
    vpaddq      192(%rsp), %zmm3, %zmm3
    vpaddq      256(%rsp), %zmm4, %zmm4
    vpaddq      320(%rsp), %zmm5, %zmm5
    vpaddq      384(%rsp), %zmm6, %zmm6
    vpaddq      448(%rsp), %zmm7, %zmm7

    leaq        SYM(turkey_sha512_k)(%rip), %rbx
    addq        $128, %r15
    decq        %r14
    jnz         .L_512x8_blk

    /* Transpose SoA a..h back to AoS h_states[0..7][0..7]. */
    TRANSPOSE_8X8_U64 %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm24, %zmm25, %zmm26, %zmm27
    vmovdqu64   %zmm0,   0(%r12)
    vmovdqu64   %zmm1,  64(%r12)
    vmovdqu64   %zmm2, 128(%r12)
    vmovdqu64   %zmm3, 192(%r12)
    vmovdqu64   %zmm4, 256(%r12)
    vmovdqu64   %zmm5, 320(%r12)
    vmovdqu64   %zmm6, 384(%r12)
    vmovdqu64   %zmm7, 448(%r12)

    /* Wipe saved state on stack, caller-saved vector regs, and Win64 xmm save area. */
    vpxorq      %zmm0, %zmm0, %zmm0
    vmovdqa64   %zmm0,   0(%rsp)
    vmovdqa64   %zmm0,  64(%rsp)
    vmovdqa64   %zmm0, 128(%rsp)
    vmovdqa64   %zmm0, 192(%rsp)
    vmovdqa64   %zmm0, 256(%rsp)
    vmovdqa64   %zmm0, 320(%rsp)
    vmovdqa64   %zmm0, 384(%rsp)
    vmovdqa64   %zmm0, 448(%rsp)

    vpxor       %xmm1,  %xmm1,  %xmm1
    vpxor       %xmm2,  %xmm2,  %xmm2
    vpxor       %xmm3,  %xmm3,  %xmm3
    vpxor       %xmm4,  %xmm4,  %xmm4
    vpxor       %xmm5,  %xmm5,  %xmm5
#if !ABI_WIN64
    vpxor       %xmm6,  %xmm6,  %xmm6
    vpxor       %xmm7,  %xmm7,  %xmm7
    vpxor       %xmm8,  %xmm8,  %xmm8
    vpxor       %xmm9,  %xmm9,  %xmm9
    vpxor       %xmm10, %xmm10, %xmm10
    vpxor       %xmm11, %xmm11, %xmm11
    vpxor       %xmm12, %xmm12, %xmm12
    vpxor       %xmm13, %xmm13, %xmm13
    vpxor       %xmm14, %xmm14, %xmm14
    vpxor       %xmm15, %xmm15, %xmm15
#endif
    vpxord      %xmm16, %xmm16, %xmm16
    vpxord      %xmm17, %xmm17, %xmm17
    vpxord      %xmm18, %xmm18, %xmm18
    vpxord      %xmm19, %xmm19, %xmm19
    vpxord      %xmm20, %xmm20, %xmm20
    vpxord      %xmm21, %xmm21, %xmm21
    vpxord      %xmm22, %xmm22, %xmm22
    vpxord      %xmm23, %xmm23, %xmm23
    vpxord      %xmm24, %xmm24, %xmm24
    vpxord      %xmm25, %xmm25, %xmm25
    vpxord      %xmm26, %xmm26, %xmm26
    vpxord      %xmm27, %xmm27, %xmm27
    vpxord      %xmm28, %xmm28, %xmm28
    vpxord      %xmm29, %xmm29, %xmm29
    vpxord      %xmm30, %xmm30, %xmm30

    RESTORE_XMMS_WIN64 512
    WIPE_XMMS_WIN64    512
    vzeroupper

    movq        %rbp, %rsp
    RESTORE_GPRS

.L_512x8_ret:
    ret
FUNC_END(turkey_sha512_compress_x8_avx512)

NOTE_GNU_STACK
