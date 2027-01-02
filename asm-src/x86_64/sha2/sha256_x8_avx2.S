/*
 * sha256_x8_avx2.S - 8-way SHA-256 block compression with AVX2 (MIT OR Apache-2.0).
 *
 * Signature:
 *   void turkey_sha256_compress_x8_avx2(
 *       uint32_t *h_states,         // 8 * 8 uint32_t (lane j at h_states + 8*j)
 *       const uint8_t *const *in,   // 8 block-stream pointers
 *       size_t nblocks
 *   );
 *
 * Register map:
 *   %ymm0..%ymm7   : SHA-256 working state a..h (8 x u32 lanes, cyclically renamed)
 *   %ymm8..%ymm15  : round & schedule temporaries
 *   %r12           : h_states
 *   %r13           : in (pointer array)
 *   %r14           : nblocks counter
 *   %r15           : byte offset into each input stream (0, 64, 128, ...)
 *   %rbx           : pointer to K256[64]
 *   %rbp           : saved caller %rsp (frame is 32B-aligned)
 *
 * Stack frame (32B-aligned, all secret slots wiped before return):
 *   0..511(%rsp)   : W[0..15] message schedule ring (16 x 32B)
 *   512..767(%rsp) : saved SoA state h_saved[0..7] (8 x 32B)
 *   768..927(%rsp) : Win64 callee-saved xmm6..xmm15 (160B, wiped after restore)
 */

#include "x86_asm_abi.inc"

#if ABI_WIN64
#define FRAME_BYTES 960
#else
#define FRAME_BYTES 768
#endif

/*
 * Single SHA-256 round for 8 lanes; w_reg holds W[r] already loaded/computed.
 */
.macro SHA256_X8_RND a, b, c, d, e, f, g, h, w_reg, k_off
    vpbroadcastd \k_off(%rbx), %ymm9
    vpaddd      \w_reg, \h, \h
    vpaddd      %ymm9, \h, \h
    /* Ch(e, f, g) = ((f ^ g) & e) ^ g */
    vpxor       \g, \f, %ymm9
    vpand       \e, %ymm9, %ymm9
    vpxor       \g, %ymm9, %ymm9
    vpaddd      %ymm9, \h, \h
    /* Sigma1(e) = ROR(6) ^ ROR(11) ^ ROR(25) */
    vpsrld      $6, \e, %ymm10
    vpslld      $26, \e, %ymm11
    vpsrld      $11, \e, %ymm12
    vpslld      $21, \e, %ymm13
    vpsrld      $25, \e, %ymm14
    vpslld      $7, \e, %ymm15
    vpxor       %ymm11, %ymm10, %ymm10
    vpxor       %ymm13, %ymm12, %ymm12
    vpxor       %ymm15, %ymm14, %ymm14
    vpxor       %ymm12, %ymm10, %ymm10
    vpxor       %ymm14, %ymm10, %ymm10
    vpaddd      %ymm10, \h, \h              /* h = T1 */
    vpaddd      \h, \d, \d                  /* d += T1 */
    /* Maj(a, b, c) = (a & b) | ((a ^ b) & c) */
    vpand       \b, \a, %ymm9
    vpxor       \b, \a, %ymm10
    vpand       \c, %ymm10, %ymm10
    vpor        %ymm9, %ymm10, %ymm9
    vpaddd      %ymm9, \h, \h
    /* Sigma0(a) = ROR(2) ^ ROR(13) ^ ROR(22) */
    vpsrld      $2, \a, %ymm10
    vpslld      $30, \a, %ymm11
    vpsrld      $13, \a, %ymm12
    vpslld      $19, \a, %ymm13
    vpsrld      $22, \a, %ymm14
    vpslld      $10, \a, %ymm15
    vpxor       %ymm11, %ymm10, %ymm10
    vpxor       %ymm13, %ymm12, %ymm12
    vpxor       %ymm15, %ymm14, %ymm14
    vpxor       %ymm12, %ymm10, %ymm10
    vpxor       %ymm14, %ymm10, %ymm10
    vpaddd      %ymm10, \h, \h
.endm

/*
 * Message schedule update on stack ring W[s0] += s0(W[s1]) + W[s9] + s1(W[s14]),
 * then execute one SHA-256 round with the new word in %ymm8.
 */
.macro SHA256_X8_SCHED_RND a, b, c, d, e, f, g, h, s0, s1, s9, s14, k_off
    vmovdqa     \s1(%rsp), %ymm9
    vmovdqa     \s14(%rsp), %ymm10
    vmovdqa     \s0(%rsp), %ymm8
    /* s0(w1) = ROR(7) ^ ROR(18) ^ (>> 3) */
    vpsrld      $7, %ymm9, %ymm11
    vpslld      $25, %ymm9, %ymm12
    vpsrld      $18, %ymm9, %ymm13
    vpslld      $14, %ymm9, %ymm14
    vpsrld      $3, %ymm9, %ymm15
    vpxor       %ymm12, %ymm11, %ymm11
    vpxor       %ymm14, %ymm13, %ymm13
    vpxor       %ymm15, %ymm11, %ymm11
    vpxor       %ymm13, %ymm11, %ymm11
    vpaddd      \s9(%rsp), %ymm8, %ymm8
    vpaddd      %ymm11, %ymm8, %ymm8
    /* s1(w14) = ROR(17) ^ ROR(19) ^ (>> 10) */
    vpsrld      $17, %ymm10, %ymm11
    vpslld      $15, %ymm10, %ymm12
    vpsrld      $19, %ymm10, %ymm13
    vpslld      $13, %ymm10, %ymm14
    vpsrld      $10, %ymm10, %ymm15
    vpxor       %ymm12, %ymm11, %ymm11
    vpxor       %ymm14, %ymm13, %ymm13
    vpxor       %ymm15, %ymm11, %ymm11
    vpxor       %ymm13, %ymm11, %ymm11
    vpaddd      %ymm11, %ymm8, %ymm8
    vmovdqa     %ymm8, \s0(%rsp)
    SHA256_X8_RND \a, \b, \c, \d, \e, \f, \g, \h, %ymm8, \k_off
.endm

/* In-place 8x8 u32 transpose on 8 YMM registers (output col order: 0,2,1,3, 4,6,5,7). */
.macro TRANSPOSE_8X8_U32 r0, r1, r2, r3, r4, r5, r6, r7, t0, t1, t2, t3
    vpunpckldq  \r1, \r0, \t0
    vpunpckhdq  \r1, \r0, \r1
    vpunpckldq  \r3, \r2, \t1
    vpunpckhdq  \r3, \r2, \r3
    vpunpckldq  \r5, \r4, \t2
    vpunpckhdq  \r5, \r4, \r5
    vpunpckldq  \r7, \r6, \t3
    vpunpckhdq  \r7, \r6, \r7

    vpunpcklqdq \t1, \t0, \r0
    vpunpckhqdq \t1, \t0, \r2
    vpunpcklqdq \r3, \r1, \t0
    vpunpckhqdq \r3, \r1, \r3
    vmovdqa     \t0, \r1

    vpunpcklqdq \t3, \t2, \r4
    vpunpckhqdq \t3, \t2, \r6
    vpunpcklqdq \r7, \r5, \t2
    vpunpckhqdq \r7, \r5, \r7
    vmovdqa     \t2, \r5

    vperm2i128  $0x20, \r4, \r0, \t0
    vperm2i128  $0x31, \r4, \r0, \r4
    vmovdqa     \t0, \r0
    vperm2i128  $0x20, \r5, \r1, \t1
    vperm2i128  $0x31, \r5, \r1, \r5
    vmovdqa     \t1, \r1
    vperm2i128  $0x20, \r6, \r2, \t2
    vperm2i128  $0x31, \r6, \r2, \r6
    vmovdqa     \t2, \r2
    vperm2i128  $0x20, \r7, \r3, \t3
    vperm2i128  $0x31, \r7, \r3, \r7
    vmovdqa     \t3, \r3
.endm

RODATA_SECTION
.p2align 5
.L_bswap32_x8:
    .byte 3, 2, 1, 0,  7, 6, 5, 4,  11, 10, 9, 8,  15, 14, 13, 12
    .byte 3, 2, 1, 0,  7, 6, 5, 4,  11, 10, 9, 8,  15, 14, 13, 12

FUNC_BEGIN(turkey_sha256_compress_x8_avx2)
    testq       ARG3, ARG3
    jz          .L_x8_ret

    SAVE_GPRS
    movq        ARG1, %r12
    movq        ARG2, %r13
    movq        ARG3, %r14
    xorl        %r15d, %r15d

    movq        %rsp, %rbp
    andq        $-32, %rsp
    subq        $FRAME_BYTES, %rsp
    SAVE_XMMS_WIN64 768

    /* Load 8 AoS states h_states[0..7][0..7] and transpose into SoA a..h in ymm0..ymm7. */
    vmovdqu       0(%r12), %ymm0
    vmovdqu      32(%r12), %ymm1
    vmovdqu      64(%r12), %ymm2
    vmovdqu      96(%r12), %ymm3
    vmovdqu     128(%r12), %ymm4
    vmovdqu     160(%r12), %ymm5
    vmovdqu     192(%r12), %ymm6
    vmovdqu     224(%r12), %ymm7

    TRANSPOSE_8X8_U32 %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm8, %ymm9, %ymm10, %ymm11
    /* Fix col order 0,2,1,3, 4,6,5,7 -> a..h. */
    vmovdqa     %ymm1, %ymm8
    vmovdqa     %ymm2, %ymm1
    vmovdqa     %ymm8, %ymm2
    vmovdqa     %ymm5, %ymm9
    vmovdqa     %ymm6, %ymm5
    vmovdqa     %ymm9, %ymm6

.p2align 5
.L_x8_blk:
    /* Save SoA state for end-of-block accumulation (frees ymm0..ymm7 for block transpose). */
    vmovdqa     %ymm0, 512(%rsp)
    vmovdqa     %ymm1, 544(%rsp)
    vmovdqa     %ymm2, 576(%rsp)
    vmovdqa     %ymm3, 608(%rsp)
    vmovdqa     %ymm4, 640(%rsp)
    vmovdqa     %ymm5, 672(%rsp)
    vmovdqa     %ymm6, 704(%rsp)
    vmovdqa     %ymm7, 736(%rsp)

    vmovdqa     .L_bswap32_x8(%rip), %ymm12

    movq         0(%r13), %rax
    movq         8(%r13), %rcx
    movq        16(%r13), %rdx
    movq        24(%r13), %r8
    movq        32(%r13), %r9
    movq        40(%r13), %r10
    movq        48(%r13), %r11
    movq        56(%r13), %rbx

    /* First half: load W[0..7] for all 8 lanes, byte-swap, transpose, store to 0..255(%rsp). */
    vmovdqu     (%rax, %r15), %ymm0
    vmovdqu     (%rcx, %r15), %ymm1
    vmovdqu     (%rdx, %r15), %ymm2
    vmovdqu     (%r8,  %r15), %ymm3
    vmovdqu     (%r9,  %r15), %ymm4
    vmovdqu     (%r10, %r15), %ymm5
    vmovdqu     (%r11, %r15), %ymm6
    vmovdqu     (%rbx, %r15), %ymm7
    vpshufb     %ymm12, %ymm0, %ymm0
    vpshufb     %ymm12, %ymm1, %ymm1
    vpshufb     %ymm12, %ymm2, %ymm2
    vpshufb     %ymm12, %ymm3, %ymm3
    vpshufb     %ymm12, %ymm4, %ymm4
    vpshufb     %ymm12, %ymm5, %ymm5
    vpshufb     %ymm12, %ymm6, %ymm6
    vpshufb     %ymm12, %ymm7, %ymm7

    TRANSPOSE_8X8_U32 %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm8, %ymm9, %ymm10, %ymm11
    vmovdqa     %ymm0,   0(%rsp)    /* W0 */
    vmovdqa     %ymm2,  32(%rsp)    /* W1 */
    vmovdqa     %ymm1,  64(%rsp)    /* W2 */
    vmovdqa     %ymm3,  96(%rsp)    /* W3 */
    vmovdqa     %ymm4, 128(%rsp)    /* W4 */
    vmovdqa     %ymm6, 160(%rsp)    /* W5 */
    vmovdqa     %ymm5, 192(%rsp)    /* W6 */
    vmovdqa     %ymm7, 224(%rsp)    /* W7 */

    /* Second half: load W[8..15] (+32B), byte-swap, transpose, store to 256..511(%rsp). */
    vmovdqu     32(%rax, %r15), %ymm0
    vmovdqu     32(%rcx, %r15), %ymm1
    vmovdqu     32(%rdx, %r15), %ymm2
    vmovdqu     32(%r8,  %r15), %ymm3
    vmovdqu     32(%r9,  %r15), %ymm4
    vmovdqu     32(%r10, %r15), %ymm5
    vmovdqu     32(%r11, %r15), %ymm6
    vmovdqu     32(%rbx, %r15), %ymm7
    vpshufb     %ymm12, %ymm0, %ymm0
    vpshufb     %ymm12, %ymm1, %ymm1
    vpshufb     %ymm12, %ymm2, %ymm2
    vpshufb     %ymm12, %ymm3, %ymm3
    vpshufb     %ymm12, %ymm4, %ymm4
    vpshufb     %ymm12, %ymm5, %ymm5
    vpshufb     %ymm12, %ymm6, %ymm6
    vpshufb     %ymm12, %ymm7, %ymm7

    TRANSPOSE_8X8_U32 %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm8, %ymm9, %ymm10, %ymm11
    vmovdqa     %ymm0, 256(%rsp)    /* W8 */
    vmovdqa     %ymm2, 288(%rsp)    /* W9 */
    vmovdqa     %ymm1, 320(%rsp)    /* W10 */
    vmovdqa     %ymm3, 352(%rsp)    /* W11 */
    vmovdqa     %ymm4, 384(%rsp)    /* W12 */
    vmovdqa     %ymm6, 416(%rsp)    /* W13 */
    vmovdqa     %ymm5, 448(%rsp)    /* W14 */
    vmovdqa     %ymm7, 480(%rsp)    /* W15 */

    /* Restore working state a..h into ymm0..ymm7. */
    vmovdqa     512(%rsp), %ymm0
    vmovdqa     544(%rsp), %ymm1
    vmovdqa     576(%rsp), %ymm2
    vmovdqa     608(%rsp), %ymm3
    vmovdqa     640(%rsp), %ymm4
    vmovdqa     672(%rsp), %ymm5
    vmovdqa     704(%rsp), %ymm6
    vmovdqa     736(%rsp), %ymm7

    leaq        SYM(turkey_sha256_k)(%rip), %rbx

    /* Rounds 0..15 */
    vmovdqa       0(%rsp), %ymm8
    SHA256_X8_RND %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm8,  0
    vmovdqa      32(%rsp), %ymm8
    SHA256_X8_RND %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm8,  4
    vmovdqa      64(%rsp), %ymm8
    SHA256_X8_RND %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm8,  8
    vmovdqa      96(%rsp), %ymm8
    SHA256_X8_RND %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm8, 12
    vmovdqa     128(%rsp), %ymm8
    SHA256_X8_RND %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm8, 16
    vmovdqa     160(%rsp), %ymm8
    SHA256_X8_RND %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm8, 20
    vmovdqa     192(%rsp), %ymm8
    SHA256_X8_RND %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm8, 24
    vmovdqa     224(%rsp), %ymm8
    SHA256_X8_RND %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm8, 28
    vmovdqa     256(%rsp), %ymm8
    SHA256_X8_RND %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm8, 32
    vmovdqa     288(%rsp), %ymm8
    SHA256_X8_RND %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm8, 36
    vmovdqa     320(%rsp), %ymm8
    SHA256_X8_RND %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm8, 40
    vmovdqa     352(%rsp), %ymm8
    SHA256_X8_RND %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm8, 44
    vmovdqa     384(%rsp), %ymm8
    SHA256_X8_RND %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm8, 48
    vmovdqa     416(%rsp), %ymm8
    SHA256_X8_RND %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm8, 52
    vmovdqa     448(%rsp), %ymm8
    SHA256_X8_RND %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm8, 56
    vmovdqa     480(%rsp), %ymm8
    SHA256_X8_RND %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm8, 60

    /* Rounds 16..63 (3 iterations of 16 rounds). */
    addq        $64, %rbx
    movl        $3, %ecx

.p2align 4
.L_x8_rnd16:
    SHA256_X8_SCHED_RND %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7,   0,  32, 288, 448,  0
    SHA256_X8_SCHED_RND %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6,  32,  64, 320, 480,  4
    SHA256_X8_SCHED_RND %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5,  64,  96, 352,   0,  8
    SHA256_X8_SCHED_RND %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4,  96, 128, 384,  32, 12
    SHA256_X8_SCHED_RND %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, 128, 160, 416,  64, 16
    SHA256_X8_SCHED_RND %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, 160, 192, 448,  96, 20
    SHA256_X8_SCHED_RND %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, 192, 224, 480, 128, 24
    SHA256_X8_SCHED_RND %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, 224, 256,   0, 160, 28
    SHA256_X8_SCHED_RND %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, 256, 288,  32, 192, 32
    SHA256_X8_SCHED_RND %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, 288, 320,  64, 224, 36
    SHA256_X8_SCHED_RND %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, 320, 352,  96, 256, 40
    SHA256_X8_SCHED_RND %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, 352, 384, 128, 288, 44
    SHA256_X8_SCHED_RND %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, 384, 416, 160, 320, 48
    SHA256_X8_SCHED_RND %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, 416, 448, 192, 352, 52
    SHA256_X8_SCHED_RND %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, 448, 480, 224, 384, 56
    SHA256_X8_SCHED_RND %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, 480,   0, 256, 416, 60
    addq        $64, %rbx
    decl        %ecx
    jnz         .L_x8_rnd16

    vpaddd      512(%rsp), %ymm0, %ymm0
    vpaddd      544(%rsp), %ymm1, %ymm1
    vpaddd      576(%rsp), %ymm2, %ymm2
    vpaddd      608(%rsp), %ymm3, %ymm3
    vpaddd      640(%rsp), %ymm4, %ymm4
    vpaddd      672(%rsp), %ymm5, %ymm5
    vpaddd      704(%rsp), %ymm6, %ymm6
    vpaddd      736(%rsp), %ymm7, %ymm7

    addq        $64, %r15
    decq        %r14
    jnz         .L_x8_blk

    /* Transpose SoA a..h back to AoS h_states[0..7][0..7] (output rows: 0,2,1,3, 4,6,5,7). */
    TRANSPOSE_8X8_U32 %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm8, %ymm9, %ymm10, %ymm11
    vmovdqu     %ymm0,   0(%r12)
    vmovdqu     %ymm2,  32(%r12)
    vmovdqu     %ymm1,  64(%r12)
    vmovdqu     %ymm3,  96(%r12)
    vmovdqu     %ymm4, 128(%r12)
    vmovdqu     %ymm6, 160(%r12)
    vmovdqu     %ymm5, 192(%r12)
    vmovdqu     %ymm7, 224(%r12)

    /* Wipe W[0..15] (512B), h_saved[0..7] (256B), and caller-saved vector regs. */
    vpxor       %ymm0, %ymm0, %ymm0
    xorl        %ecx, %ecx
.L_x8_wipe:
    vmovdqa     %ymm0,   0(%rsp, %rcx)
    vmovdqa     %ymm0,  32(%rsp, %rcx)
    vmovdqa     %ymm0,  64(%rsp, %rcx)
    vmovdqa     %ymm0,  96(%rsp, %rcx)
    addq        $128, %rcx
    cmpq        $768, %rcx
    jb          .L_x8_wipe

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

    RESTORE_XMMS_WIN64 768
    WIPE_XMMS_WIN64    768
    vzeroupper

    movq        %rbp, %rsp
    RESTORE_GPRS

.L_x8_ret:
    ret
FUNC_END(turkey_sha256_compress_x8_avx2)

NOTE_GNU_STACK
