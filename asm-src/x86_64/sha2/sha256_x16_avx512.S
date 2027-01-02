/*
 * sha256_x16_avx512.S - 16-way SHA-256 block compression with AVX-512 (F/BW/DQ/VL)
 * (MIT OR Apache-2.0).
 *
 * Signature:
 *   void turkey_sha256_compress_x16_avx512(
 *       uint32_t *h_states,         // 16 * 8 uint32_t (lane j at h_states + 8*j)
 *       const uint8_t *const *in,   // 16 block-stream pointers
 *       size_t nblocks
 *   );
 *
 * Register map (0 message-schedule spills):
 *   %zmm0..%zmm7   : SHA-256 working state a..h (16 x u32 lanes, cyclically renamed)
 *   %zmm8..%zmm23  : sliding 16-word message schedule W[0..15] (16 x u32 lanes)
 *   %zmm24..%zmm30 : round & schedule temporaries
 *   %zmm31         : 32-bit big-endian byte-swap mask
 *   %r12           : h_states
 *   %r13           : in (pointer array)
 *   %r14           : nblocks counter
 *   %r15           : byte offset into each input stream (0, 64, 128, ...)
 *   %rbx           : pointer to K256[64]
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

/*
 * Single SHA-256 round for 16 lanes (no message schedule update, rounds 0..15).
 * Inputs: a..h in ZMMs, w = W[r], k_off = 4*r.
 * Outputs: d += T1, h = T1 + Sigma0(a) + Maj(a,b,c) (becomes new 'a').
 */
.macro SHA256_X16_RND a, b, c, d, e, f, g, h, w, k_off
    vpaddd      \k_off(%rbx){1to16}, \h, \h
    vmovdqa32   \e, %zmm24
    vprord      $6, \e, %zmm25
    vpaddd      \w, \h, \h
    vpternlogd  $0xCA, \g, \f, %zmm24       /* Ch(e, f, g) */
    vprord      $11, \e, %zmm26
    vprord      $25, \e, %zmm27
    vpaddd      %zmm24, \h, \h
    vpternlogd  $0x96, %zmm27, %zmm26, %zmm25 /* Sigma1(e) */
    vmovdqa32   \a, %zmm28
    vprord      $2, \a, %zmm29
    vpaddd      %zmm25, \h, \h              /* h = T1 */
    vpternlogd  $0xE8, \c, \b, %zmm28       /* Maj(a, b, c) */
    vprord      $13, \a, %zmm30
    vprord      $22, \a, %zmm24
    vpaddd      \h, \d, \d                  /* d += T1 */
    vpternlogd  $0x96, %zmm24, %zmm30, %zmm29 /* Sigma0(a) */
    vpaddd      %zmm28, \h, \h
    vpaddd      %zmm29, \h, \h
.endm

/*
 * Message schedule update W[0] += s0(W[1]) + W[9] + s1(W[14]) followed by one
 * SHA-256 round using the newly computed W[0] (rounds 16..63).
 */
.macro SHA256_X16_SCHED_RND a, b, c, d, e, f, g, h, w0, w1, w9, w14, k_off
    vprord      $7, \w1, %zmm24
    vprord      $18, \w1, %zmm25
    vpsrld      $3, \w1, %zmm26
    vprord      $17, \w14, %zmm27
    vprord      $19, \w14, %zmm28
    vpsrld      $10, \w14, %zmm29
    vpternlogd  $0x96, %zmm26, %zmm25, %zmm24 /* s0(w1) */
    vpternlogd  $0x96, %zmm29, %zmm28, %zmm27 /* s1(w14) */
    vpaddd      \w9, \w0, \w0
    vpaddd      %zmm24, \w0, \w0
    vpaddd      %zmm27, \w0, \w0
    SHA256_X16_RND \a, \b, \c, \d, \e, \f, \g, \h, \w0, \k_off
.endm

/* 2x2 butterflies used by state and message transposes. */
.macro UNPCK_DQ_PAIR x, y, t
    vpunpckldq  \y, \x, \t
    vpunpckhdq  \y, \x, \y
    vmovdqa32   \t, \x
.endm

.macro UNPCK_QDQ_PAIR x, y, t
    vpunpcklqdq \y, \x, \t
    vpunpckhqdq \y, \x, \y
    vmovdqa32   \t, \x
.endm

.macro SHUF_32X4_PAIR x, y, t
    vshufi32x4  $0x88, \y, \x, \t
    vshufi32x4  $0xDD, \y, \x, \y
    vmovdqa32   \t, \x
.endm

RODATA_SECTION
.p2align 6
.L_bswap32_x16:
    .byte 3, 2, 1, 0,  7, 6, 5, 4,  11, 10, 9, 8,  15, 14, 13, 12
    .byte 3, 2, 1, 0,  7, 6, 5, 4,  11, 10, 9, 8,  15, 14, 13, 12
    .byte 3, 2, 1, 0,  7, 6, 5, 4,  11, 10, 9, 8,  15, 14, 13, 12
    .byte 3, 2, 1, 0,  7, 6, 5, 4,  11, 10, 9, 8,  15, 14, 13, 12

FUNC_BEGIN(turkey_sha256_compress_x16_avx512)
    testq       ARG3, ARG3
    jz          .L_x16_ret

    SAVE_GPRS
    movq        ARG1, %r12
    movq        ARG2, %r13
    movq        ARG3, %r14
    xorl        %r15d, %r15d
    leaq        SYM(turkey_sha256_k)(%rip), %rbx

    movq        %rsp, %rbp
    andq        $-64, %rsp
    subq        $FRAME_BYTES, %rsp
    SAVE_XMMS_WIN64 512

    vmovdqa32   .L_bswap32_x16(%rip), %zmm31

    /*
     * Load 16 AoS states h_states[0..15][0..7] into zmm0..zmm7:
     *   zmm_k = [lane k (0..7), lane k+8 (0..7)]
     * Transpose to SoA a..h in zmm0..zmm7 (col order after butterflies: 0,2,1,3,4,6,5,7).
     */
    vmovdqu32     0(%r12), %ymm0
    vinserti64x4 $1, 256(%r12), %zmm0, %zmm0
    vmovdqu32    32(%r12), %ymm1
    vinserti64x4 $1, 288(%r12), %zmm1, %zmm1
    vmovdqu32    64(%r12), %ymm2
    vinserti64x4 $1, 320(%r12), %zmm2, %zmm2
    vmovdqu32    96(%r12), %ymm3
    vinserti64x4 $1, 352(%r12), %zmm3, %zmm3
    vmovdqu32   128(%r12), %ymm4
    vinserti64x4 $1, 384(%r12), %zmm4, %zmm4
    vmovdqu32   160(%r12), %ymm5
    vinserti64x4 $1, 416(%r12), %zmm5, %zmm5
    vmovdqu32   192(%r12), %ymm6
    vinserti64x4 $1, 448(%r12), %zmm6, %zmm6
    vmovdqu32   224(%r12), %ymm7
    vinserti64x4 $1, 480(%r12), %zmm7, %zmm7

    UNPCK_DQ_PAIR  %zmm0, %zmm1, %zmm24
    UNPCK_DQ_PAIR  %zmm2, %zmm3, %zmm25
    UNPCK_DQ_PAIR  %zmm4, %zmm5, %zmm26
    UNPCK_DQ_PAIR  %zmm6, %zmm7, %zmm27

    UNPCK_QDQ_PAIR %zmm0, %zmm2, %zmm24
    UNPCK_QDQ_PAIR %zmm1, %zmm3, %zmm25
    UNPCK_QDQ_PAIR %zmm4, %zmm6, %zmm26
    UNPCK_QDQ_PAIR %zmm5, %zmm7, %zmm27

    SHUF_32X4_PAIR %zmm0, %zmm4, %zmm24
    SHUF_32X4_PAIR %zmm1, %zmm5, %zmm25
    SHUF_32X4_PAIR %zmm2, %zmm6, %zmm26
    SHUF_32X4_PAIR %zmm3, %zmm7, %zmm27

    /* Fix 128-bit lane order [0..3, 8..11, 4..7, 12..15] -> [0..15] and swap 1<->2, 5<->6. */
    vshufi32x4  $0xD8, %zmm0, %zmm0, %zmm0  /* a */
    vshufi32x4  $0xD8, %zmm2, %zmm2, %zmm24 /* b */
    vshufi32x4  $0xD8, %zmm1, %zmm1, %zmm2  /* c */
    vmovdqa32   %zmm24, %zmm1               /* b */
    vshufi32x4  $0xD8, %zmm3, %zmm3, %zmm3  /* d */
    vshufi32x4  $0xD8, %zmm4, %zmm4, %zmm4  /* e */
    vshufi32x4  $0xD8, %zmm6, %zmm6, %zmm25 /* f */
    vshufi32x4  $0xD8, %zmm5, %zmm5, %zmm6  /* g */
    vmovdqa32   %zmm25, %zmm5               /* f */
    vshufi32x4  $0xD8, %zmm7, %zmm7, %zmm7  /* h */

.p2align 5
.L_x16_blk:
    /* Save SoA state for end-of-block accumulation. */
    vmovdqa32   %zmm0,   0(%rsp)
    vmovdqa32   %zmm1,  64(%rsp)
    vmovdqa32   %zmm2, 128(%rsp)
    vmovdqa32   %zmm3, 192(%rsp)
    vmovdqa32   %zmm4, 256(%rsp)
    vmovdqa32   %zmm5, 320(%rsp)
    vmovdqa32   %zmm6, 384(%rsp)
    vmovdqa32   %zmm7, 448(%rsp)

    /* Load 16 blocks (64B each) and big-endian swap u32 words into zmm8..zmm23. */
    movq          0(%r13), %rax
    movq          8(%r13), %rcx
    movq         16(%r13), %rdx
    movq         24(%r13), %r8
    vmovdqu32   (%rax, %r15), %zmm8
    vmovdqu32   (%rcx, %r15), %zmm9
    vmovdqu32   (%rdx, %r15), %zmm10
    vmovdqu32   (%r8,  %r15), %zmm11
    vpshufb     %zmm31, %zmm8,  %zmm8
    vpshufb     %zmm31, %zmm9,  %zmm9
    vpshufb     %zmm31, %zmm10, %zmm10
    vpshufb     %zmm31, %zmm11, %zmm11

    movq         32(%r13), %rax
    movq         40(%r13), %rcx
    movq         48(%r13), %rdx
    movq         56(%r13), %r8
    vmovdqu32   (%rax, %r15), %zmm12
    vmovdqu32   (%rcx, %r15), %zmm13
    vmovdqu32   (%rdx, %r15), %zmm14
    vmovdqu32   (%r8,  %r15), %zmm15
    vpshufb     %zmm31, %zmm12, %zmm12
    vpshufb     %zmm31, %zmm13, %zmm13
    vpshufb     %zmm31, %zmm14, %zmm14
    vpshufb     %zmm31, %zmm15, %zmm15

    movq         64(%r13), %rax
    movq         72(%r13), %rcx
    movq         80(%r13), %rdx
    movq         88(%r13), %r8
    vmovdqu32   (%rax, %r15), %zmm16
    vmovdqu32   (%rcx, %r15), %zmm17
    vmovdqu32   (%rdx, %r15), %zmm18
    vmovdqu32   (%r8,  %r15), %zmm19
    vpshufb     %zmm31, %zmm16, %zmm16
    vpshufb     %zmm31, %zmm17, %zmm17
    vpshufb     %zmm31, %zmm18, %zmm18
    vpshufb     %zmm31, %zmm19, %zmm19

    movq         96(%r13), %rax
    movq        104(%r13), %rcx
    movq        112(%r13), %rdx
    movq        120(%r13), %r8
    vmovdqu32   (%rax, %r15), %zmm20
    vmovdqu32   (%rcx, %r15), %zmm21
    vmovdqu32   (%rdx, %r15), %zmm22
    vmovdqu32   (%r8,  %r15), %zmm23
    vpshufb     %zmm31, %zmm20, %zmm20
    vpshufb     %zmm31, %zmm21, %zmm21
    vpshufb     %zmm31, %zmm22, %zmm22
    vpshufb     %zmm31, %zmm23, %zmm23

    /* 16x16 u32 transpose (col map: 0,2,1,3, 4,6,5,7, 8,10,9,11, 12,14,13,15). */
    UNPCK_DQ_PAIR  %zmm8,  %zmm9,  %zmm24
    UNPCK_DQ_PAIR  %zmm10, %zmm11, %zmm25
    UNPCK_DQ_PAIR  %zmm12, %zmm13, %zmm26
    UNPCK_DQ_PAIR  %zmm14, %zmm15, %zmm27
    UNPCK_DQ_PAIR  %zmm16, %zmm17, %zmm28
    UNPCK_DQ_PAIR  %zmm18, %zmm19, %zmm29
    UNPCK_DQ_PAIR  %zmm20, %zmm21, %zmm30
    UNPCK_DQ_PAIR  %zmm22, %zmm23, %zmm24

    UNPCK_QDQ_PAIR %zmm8,  %zmm10, %zmm24
    UNPCK_QDQ_PAIR %zmm9,  %zmm11, %zmm25
    UNPCK_QDQ_PAIR %zmm12, %zmm14, %zmm26
    UNPCK_QDQ_PAIR %zmm13, %zmm15, %zmm27
    UNPCK_QDQ_PAIR %zmm16, %zmm18, %zmm28
    UNPCK_QDQ_PAIR %zmm17, %zmm19, %zmm29
    UNPCK_QDQ_PAIR %zmm20, %zmm22, %zmm30
    UNPCK_QDQ_PAIR %zmm21, %zmm23, %zmm24

    SHUF_32X4_PAIR %zmm8,  %zmm12, %zmm24
    SHUF_32X4_PAIR %zmm9,  %zmm13, %zmm25
    SHUF_32X4_PAIR %zmm10, %zmm14, %zmm26
    SHUF_32X4_PAIR %zmm11, %zmm15, %zmm27
    SHUF_32X4_PAIR %zmm16, %zmm20, %zmm28
    SHUF_32X4_PAIR %zmm17, %zmm21, %zmm29
    SHUF_32X4_PAIR %zmm18, %zmm22, %zmm30
    SHUF_32X4_PAIR %zmm19, %zmm23, %zmm24

    SHUF_32X4_PAIR %zmm8,  %zmm16, %zmm24
    SHUF_32X4_PAIR %zmm9,  %zmm17, %zmm25
    SHUF_32X4_PAIR %zmm10, %zmm18, %zmm26
    SHUF_32X4_PAIR %zmm11, %zmm19, %zmm27
    SHUF_32X4_PAIR %zmm12, %zmm20, %zmm28
    SHUF_32X4_PAIR %zmm13, %zmm21, %zmm29
    SHUF_32X4_PAIR %zmm14, %zmm22, %zmm30
    SHUF_32X4_PAIR %zmm15, %zmm23, %zmm24

    /*
     * Columns now live in (zmm8..zmm23) in order:
     *   W0=zmm8,  W1=zmm10, W2=zmm9,  W3=zmm11,
     *   W4=zmm12, W5=zmm14, W6=zmm13, W7=zmm15,
     *   W8=zmm16, W9=zmm18, W10=zmm17, W11=zmm19,
     *   W12=zmm20, W13=zmm22, W14=zmm21, W15=zmm23.
     * Reference them directly in that order to avoid 4 extra swap moves!
     */

    /* Rounds 0..15 */
    SHA256_X16_RND %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm8,   0
    SHA256_X16_RND %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm10,  4
    SHA256_X16_RND %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm9,   8
    SHA256_X16_RND %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm11, 12
    SHA256_X16_RND %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm12, 16
    SHA256_X16_RND %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm14, 20
    SHA256_X16_RND %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm13, 24
    SHA256_X16_RND %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm15, 28
    SHA256_X16_RND %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm16, 32
    SHA256_X16_RND %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm18, 36
    SHA256_X16_RND %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm17, 40
    SHA256_X16_RND %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm19, 44
    SHA256_X16_RND %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm20, 48
    SHA256_X16_RND %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm22, 52
    SHA256_X16_RND %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm21, 56
    SHA256_X16_RND %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm23, 60

    /* Rounds 16..63 (3 iterations of 16 rounds, K advanced by 64 bytes per iteration). */
    addq        $64, %rbx
    movl        $3, %ecx

.p2align 4
.L_x16_rnd16:
    SHA256_X16_SCHED_RND %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm8,  %zmm10, %zmm18, %zmm21,  0
    SHA256_X16_SCHED_RND %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm10, %zmm9,  %zmm17, %zmm23,  4
    SHA256_X16_SCHED_RND %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm9,  %zmm11, %zmm19, %zmm8,   8
    SHA256_X16_SCHED_RND %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm11, %zmm12, %zmm20, %zmm10, 12
    SHA256_X16_SCHED_RND %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm12, %zmm14, %zmm22, %zmm9,  16
    SHA256_X16_SCHED_RND %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm14, %zmm13, %zmm21, %zmm11, 20
    SHA256_X16_SCHED_RND %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm13, %zmm15, %zmm23, %zmm12, 24
    SHA256_X16_SCHED_RND %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm15, %zmm16, %zmm8,  %zmm14, 28
    SHA256_X16_SCHED_RND %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm16, %zmm18, %zmm10, %zmm13, 32
    SHA256_X16_SCHED_RND %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm18, %zmm17, %zmm9,  %zmm15, 36
    SHA256_X16_SCHED_RND %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm17, %zmm19, %zmm11, %zmm16, 40
    SHA256_X16_SCHED_RND %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm4, %zmm19, %zmm20, %zmm12, %zmm18, 44
    SHA256_X16_SCHED_RND %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm3, %zmm20, %zmm22, %zmm14, %zmm17, 48
    SHA256_X16_SCHED_RND %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm2, %zmm22, %zmm21, %zmm13, %zmm19, 52
    SHA256_X16_SCHED_RND %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm1, %zmm21, %zmm23, %zmm15, %zmm20, 56
    SHA256_X16_SCHED_RND %zmm1, %zmm2, %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm0, %zmm23, %zmm8,  %zmm16, %zmm22, 60
    addq        $64, %rbx
    decl        %ecx
    jnz         .L_x16_rnd16

    /* Accumulate state. */
    vpaddd        0(%rsp), %zmm0, %zmm0
    vpaddd       64(%rsp), %zmm1, %zmm1
    vpaddd      128(%rsp), %zmm2, %zmm2
    vpaddd      192(%rsp), %zmm3, %zmm3
    vpaddd      256(%rsp), %zmm4, %zmm4
    vpaddd      320(%rsp), %zmm5, %zmm5
    vpaddd      384(%rsp), %zmm6, %zmm6
    vpaddd      448(%rsp), %zmm7, %zmm7

    leaq        SYM(turkey_sha256_k)(%rip), %rbx
    addq        $64, %r15
    decq        %r14
    jnz         .L_x16_blk

    /*
     * Inverse transpose zmm0..zmm7 (SoA a..h, 16 lanes each) back to AoS h_states[0..15][0..7].
     * After UNPCK_DQ + UNPCK_QDQ:
     *   j=0: (0,4) and (8,12)
     *   j=1: (2,6) and (10,14)
     *   j=2: (1,5) and (9,13)
     *   j=3: (3,7) and (11,15)
     */
    UNPCK_DQ_PAIR  %zmm0, %zmm1, %zmm24
    UNPCK_DQ_PAIR  %zmm2, %zmm3, %zmm25
    UNPCK_DQ_PAIR  %zmm4, %zmm5, %zmm26
    UNPCK_DQ_PAIR  %zmm6, %zmm7, %zmm27

    UNPCK_QDQ_PAIR %zmm0, %zmm2, %zmm24
    UNPCK_QDQ_PAIR %zmm1, %zmm3, %zmm25
    UNPCK_QDQ_PAIR %zmm4, %zmm6, %zmm26
    UNPCK_QDQ_PAIR %zmm5, %zmm7, %zmm27

    /* j=0 -> rows (0,4) and (8,12) */
    vshufi32x4  $0x44, %zmm4, %zmm0, %zmm24
    vshufi32x4  $0xEE, %zmm4, %zmm0, %zmm25
    vshufi32x4  $0xD8, %zmm24, %zmm24, %zmm24
    vshufi32x4  $0xD8, %zmm25, %zmm25, %zmm25
    vmovdqu32   %ymm24,   0(%r12)
    vextracti64x4 $1, %zmm24, 128(%r12)
    vmovdqu32   %ymm25, 256(%r12)
    vextracti64x4 $1, %zmm25, 384(%r12)

    /* j=1 -> rows (2,6) and (10,14) */
    vshufi32x4  $0x44, %zmm5, %zmm1, %zmm24
    vshufi32x4  $0xEE, %zmm5, %zmm1, %zmm25
    vshufi32x4  $0xD8, %zmm24, %zmm24, %zmm24
    vshufi32x4  $0xD8, %zmm25, %zmm25, %zmm25
    vmovdqu32   %ymm24,  64(%r12)
    vextracti64x4 $1, %zmm24, 192(%r12)
    vmovdqu32   %ymm25, 320(%r12)
    vextracti64x4 $1, %zmm25, 448(%r12)

    /* j=2 -> rows (1,5) and (9,13) */
    vshufi32x4  $0x44, %zmm6, %zmm2, %zmm24
    vshufi32x4  $0xEE, %zmm6, %zmm2, %zmm25
    vshufi32x4  $0xD8, %zmm24, %zmm24, %zmm24
    vshufi32x4  $0xD8, %zmm25, %zmm25, %zmm25
    vmovdqu32   %ymm24,  32(%r12)
    vextracti64x4 $1, %zmm24, 160(%r12)
    vmovdqu32   %ymm25, 288(%r12)
    vextracti64x4 $1, %zmm25, 416(%r12)

    /* j=3 -> rows (3,7) and (11,15) */
    vshufi32x4  $0x44, %zmm7, %zmm3, %zmm24
    vshufi32x4  $0xEE, %zmm7, %zmm3, %zmm25
    vshufi32x4  $0xD8, %zmm24, %zmm24, %zmm24
    vshufi32x4  $0xD8, %zmm25, %zmm25, %zmm25
    vmovdqu32   %ymm24,  96(%r12)
    vextracti64x4 $1, %zmm24, 224(%r12)
    vmovdqu32   %ymm25, 352(%r12)
    vextracti64x4 $1, %zmm25, 480(%r12)

    /* Wipe saved state on stack, caller-saved vector regs, and Win64 xmm save area. */
    vpxord      %zmm0, %zmm0, %zmm0
    vmovdqa32   %zmm0,   0(%rsp)
    vmovdqa32   %zmm0,  64(%rsp)
    vmovdqa32   %zmm0, 128(%rsp)
    vmovdqa32   %zmm0, 192(%rsp)
    vmovdqa32   %zmm0, 256(%rsp)
    vmovdqa32   %zmm0, 320(%rsp)
    vmovdqa32   %zmm0, 384(%rsp)
    vmovdqa32   %zmm0, 448(%rsp)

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

.L_x16_ret:
    ret
FUNC_END(turkey_sha256_compress_x16_avx512)

NOTE_GNU_STACK
