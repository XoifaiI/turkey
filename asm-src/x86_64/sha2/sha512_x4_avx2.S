/*
 * sha512_x4_avx2.S - 4-way SHA-512 block compression with AVX2 (MIT OR Apache-2.0).
 *
 * Signature:
 *   void turkey_sha512_compress_x4_avx2(
 *       uint64_t *h_states,         // 4 * 8 uint64_t (lane j at h_states + 8*j)
 *       const uint8_t *const *in,   // 4 block-stream pointers
 *       size_t nblocks
 *   );
 *
 * Register map:
 *   %ymm0..%ymm7   : SHA-512 working state a..h (4 x u64 lanes, cyclically renamed)
 *   %ymm8..%ymm15  : round & schedule temporaries
 *   %r12           : h_states
 *   %r13           : in (pointer array)
 *   %r14           : nblocks counter
 *   %r15           : byte offset into each input stream (0, 128, 256, ...)
 *   %rbx           : pointer to K512[80]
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

.macro SHA512_X4_RND a, b, c, d, e, f, g, h, w_reg, k_off
    vpbroadcastq \k_off(%rbx), %ymm9
    vpaddq      \w_reg, \h, \h
    vpaddq      %ymm9, \h, \h
    /* Ch(e, f, g) = ((f ^ g) & e) ^ g */
    vpxor       \g, \f, %ymm9
    vpand       \e, %ymm9, %ymm9
    vpxor       \g, %ymm9, %ymm9
    vpaddq      %ymm9, \h, \h
    /* Sigma1(e) = ROR(14) ^ ROR(18) ^ ROR(41) */
    vpsrlq      $14, \e, %ymm10
    vpsllq      $50, \e, %ymm11
    vpsrlq      $18, \e, %ymm12
    vpsllq      $46, \e, %ymm13
    vpsrlq      $41, \e, %ymm14
    vpsllq      $23, \e, %ymm15
    vpxor       %ymm11, %ymm10, %ymm10
    vpxor       %ymm13, %ymm12, %ymm12
    vpxor       %ymm15, %ymm14, %ymm14
    vpxor       %ymm12, %ymm10, %ymm10
    vpxor       %ymm14, %ymm10, %ymm10
    vpaddq      %ymm10, \h, \h              /* h = T1 */
    vpaddq      \h, \d, \d                  /* d += T1 */
    /* Maj(a, b, c) = (a & b) | ((a ^ b) & c) */
    vpand       \b, \a, %ymm9
    vpxor       \b, \a, %ymm10
    vpand       \c, %ymm10, %ymm10
    vpor        %ymm9, %ymm10, %ymm9
    vpaddq      %ymm9, \h, \h
    /* Sigma0(a) = ROR(28) ^ ROR(34) ^ ROR(39) */
    vpsrlq      $28, \a, %ymm10
    vpsllq      $36, \a, %ymm11
    vpsrlq      $34, \a, %ymm12
    vpsllq      $30, \a, %ymm13
    vpsrlq      $39, \a, %ymm14
    vpsllq      $25, \a, %ymm15
    vpxor       %ymm11, %ymm10, %ymm10
    vpxor       %ymm13, %ymm12, %ymm12
    vpxor       %ymm15, %ymm14, %ymm14
    vpxor       %ymm12, %ymm10, %ymm10
    vpxor       %ymm14, %ymm10, %ymm10
    vpaddq      %ymm10, \h, \h
.endm

.macro SHA512_X4_SCHED_RND a, b, c, d, e, f, g, h, s0, s1, s9, s14, k_off
    vmovdqa     \s1(%rsp), %ymm9
    vmovdqa     \s14(%rsp), %ymm10
    vmovdqa     \s0(%rsp), %ymm8
    /* s0(w1) = ROR(1) ^ ROR(8) ^ (>> 7) */
    vpsrlq      $1, %ymm9, %ymm11
    vpsllq      $63, %ymm9, %ymm12
    vpsrlq      $8, %ymm9, %ymm13
    vpsllq      $56, %ymm9, %ymm14
    vpsrlq      $7, %ymm9, %ymm15
    vpxor       %ymm12, %ymm11, %ymm11
    vpxor       %ymm14, %ymm13, %ymm13
    vpxor       %ymm15, %ymm11, %ymm11
    vpxor       %ymm13, %ymm11, %ymm11
    vpaddq      \s9(%rsp), %ymm8, %ymm8
    vpaddq      %ymm11, %ymm8, %ymm8
    /* s1(w14) = ROR(19) ^ ROR(61) ^ (>> 6) */
    vpsrlq      $19, %ymm10, %ymm11
    vpsllq      $45, %ymm10, %ymm12
    vpsrlq      $61, %ymm10, %ymm13
    vpsllq      $3, %ymm10, %ymm14
    vpsrlq      $6, %ymm10, %ymm15
    vpxor       %ymm12, %ymm11, %ymm11
    vpxor       %ymm14, %ymm13, %ymm13
    vpxor       %ymm15, %ymm11, %ymm11
    vpxor       %ymm13, %ymm11, %ymm11
    vpaddq      %ymm11, %ymm8, %ymm8
    vmovdqa     %ymm8, \s0(%rsp)
    SHA512_X4_RND \a, \b, \c, \d, \e, \f, \g, \h, %ymm8, \k_off
.endm

/* In-place 4x4 u64 transpose on 4 YMM registers (exact column order 0..3). */
.macro TRANSPOSE_4X4_U64 r0, r1, r2, r3, t0, t1, t2, t3
    vpunpcklqdq \r1, \r0, \t0
    vpunpckhqdq \r1, \r0, \t1
    vpunpcklqdq \r3, \r2, \t2
    vpunpckhqdq \r3, \r2, \t3
    vperm2i128  $0x20, \t2, \t0, \r0
    vperm2i128  $0x20, \t3, \t1, \r1
    vperm2i128  $0x31, \t2, \t0, \r2
    vperm2i128  $0x31, \t3, \t1, \r3
.endm

/* Load 32B at offset off from lanes 0..3, byte-swap u64, transpose, store to sp_off..sp_off+96. */
.macro LOAD_4X4_BSWAP off, sp_off
    vmovdqu     \off(%rax, %r15), %ymm8
    vmovdqu     \off(%rcx, %r15), %ymm9
    vmovdqu     \off(%rdx, %r15), %ymm10
    vmovdqu     \off(%r8,  %r15), %ymm11
    vpshufb     %ymm12, %ymm8,  %ymm8
    vpshufb     %ymm12, %ymm9,  %ymm9
    vpshufb     %ymm12, %ymm10, %ymm10
    vpshufb     %ymm12, %ymm11, %ymm11
    TRANSPOSE_4X4_U64 %ymm8, %ymm9, %ymm10, %ymm11, %ymm13, %ymm14, %ymm15, %ymm0
    vmovdqa     %ymm8,  (\sp_off +  0)(%rsp)
    vmovdqa     %ymm9,  (\sp_off + 32)(%rsp)
    vmovdqa     %ymm10, (\sp_off + 64)(%rsp)
    vmovdqa     %ymm11, (\sp_off + 96)(%rsp)
.endm

RODATA_SECTION
.p2align 5
.L_bswap64_x4:
    .byte 7, 6, 5, 4, 3, 2, 1, 0,  15, 14, 13, 12, 11, 10, 9, 8
    .byte 7, 6, 5, 4, 3, 2, 1, 0,  15, 14, 13, 12, 11, 10, 9, 8

FUNC_BEGIN(turkey_sha512_compress_x4_avx2)
    testq       ARG3, ARG3
    jz          .L_512x4_ret

    SAVE_GPRS
    movq        ARG1, %r12
    movq        ARG2, %r13
    movq        ARG3, %r14
    xorl        %r15d, %r15d

    movq        %rsp, %rbp
    andq        $-32, %rsp
    subq        $FRAME_BYTES, %rsp
    SAVE_XMMS_WIN64 768

    /* Load 4 AoS states h_states[0..3][0..7] -> SoA a..d (ymm0..3) and e..h (ymm4..7). */
    vmovdqu       0(%r12), %ymm0
    vmovdqu      64(%r12), %ymm1
    vmovdqu     128(%r12), %ymm2
    vmovdqu     192(%r12), %ymm3
    TRANSPOSE_4X4_U64 %ymm0, %ymm1, %ymm2, %ymm3, %ymm8, %ymm9, %ymm10, %ymm11

    vmovdqu      32(%r12), %ymm4
    vmovdqu      96(%r12), %ymm5
    vmovdqu     160(%r12), %ymm6
    vmovdqu     224(%r12), %ymm7
    TRANSPOSE_4X4_U64 %ymm4, %ymm5, %ymm6, %ymm7, %ymm8, %ymm9, %ymm10, %ymm11

.p2align 5
.L_512x4_blk:
    vmovdqa     %ymm0, 512(%rsp)
    vmovdqa     %ymm1, 544(%rsp)
    vmovdqa     %ymm2, 576(%rsp)
    vmovdqa     %ymm3, 608(%rsp)
    vmovdqa     %ymm4, 640(%rsp)
    vmovdqa     %ymm5, 672(%rsp)
    vmovdqa     %ymm6, 704(%rsp)
    vmovdqa     %ymm7, 736(%rsp)

    vmovdqa     .L_bswap64_x4(%rip), %ymm12
    movq         0(%r13), %rax
    movq         8(%r13), %rcx
    movq        16(%r13), %rdx
    movq        24(%r13), %r8

    LOAD_4X4_BSWAP  0,   0
    LOAD_4X4_BSWAP 32, 128
    LOAD_4X4_BSWAP 64, 256
    LOAD_4X4_BSWAP 96, 384

    /* Restore ymm0 (clobbered as temp in LOAD_4X4_BSWAP). */
    vmovdqa     512(%rsp), %ymm0

    leaq        SYM(turkey_sha512_k)(%rip), %rbx

    /* Rounds 0..15 */
    vmovdqa       0(%rsp), %ymm8
    SHA512_X4_RND %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm8,   0
    vmovdqa      32(%rsp), %ymm8
    SHA512_X4_RND %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm8,   8
    vmovdqa      64(%rsp), %ymm8
    SHA512_X4_RND %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm8,  16
    vmovdqa      96(%rsp), %ymm8
    SHA512_X4_RND %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm8,  24
    vmovdqa     128(%rsp), %ymm8
    SHA512_X4_RND %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm8,  32
    vmovdqa     160(%rsp), %ymm8
    SHA512_X4_RND %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm8,  40
    vmovdqa     192(%rsp), %ymm8
    SHA512_X4_RND %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm8,  48
    vmovdqa     224(%rsp), %ymm8
    SHA512_X4_RND %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm8,  56
    vmovdqa     256(%rsp), %ymm8
    SHA512_X4_RND %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm8,  64
    vmovdqa     288(%rsp), %ymm8
    SHA512_X4_RND %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm8,  72
    vmovdqa     320(%rsp), %ymm8
    SHA512_X4_RND %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm8,  80
    vmovdqa     352(%rsp), %ymm8
    SHA512_X4_RND %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm8,  88
    vmovdqa     384(%rsp), %ymm8
    SHA512_X4_RND %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm8,  96
    vmovdqa     416(%rsp), %ymm8
    SHA512_X4_RND %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm8, 104
    vmovdqa     448(%rsp), %ymm8
    SHA512_X4_RND %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm8, 112
    vmovdqa     480(%rsp), %ymm8
    SHA512_X4_RND %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm8, 120

    /* Rounds 16..79 (4 iterations of 16 rounds). */
    addq        $128, %rbx
    movl        $4, %ecx

.p2align 4
.L_512x4_rnd16:
    SHA512_X4_SCHED_RND %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7,   0,  32, 288, 448,   0
    SHA512_X4_SCHED_RND %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6,  32,  64, 320, 480,   8
    SHA512_X4_SCHED_RND %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5,  64,  96, 352,   0,  16
    SHA512_X4_SCHED_RND %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4,  96, 128, 384,  32,  24
    SHA512_X4_SCHED_RND %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, 128, 160, 416,  64,  32
    SHA512_X4_SCHED_RND %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, 160, 192, 448,  96,  40
    SHA512_X4_SCHED_RND %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, 192, 224, 480, 128,  48
    SHA512_X4_SCHED_RND %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, 224, 256,   0, 160,  56
    SHA512_X4_SCHED_RND %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, 256, 288,  32, 192,  64
    SHA512_X4_SCHED_RND %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, 288, 320,  64, 224,  72
    SHA512_X4_SCHED_RND %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, 320, 352,  96, 256,  80
    SHA512_X4_SCHED_RND %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, 352, 384, 128, 288,  88
    SHA512_X4_SCHED_RND %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, %ymm3, 384, 416, 160, 320,  96
    SHA512_X4_SCHED_RND %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, %ymm2, 416, 448, 192, 352, 104
    SHA512_X4_SCHED_RND %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, %ymm1, 448, 480, 224, 384, 112
    SHA512_X4_SCHED_RND %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm0, 480,   0, 256, 416, 120
    addq        $128, %rbx
    decl        %ecx
    jnz         .L_512x4_rnd16

    vpaddq      512(%rsp), %ymm0, %ymm0
    vpaddq      544(%rsp), %ymm1, %ymm1
    vpaddq      576(%rsp), %ymm2, %ymm2
    vpaddq      608(%rsp), %ymm3, %ymm3
    vpaddq      640(%rsp), %ymm4, %ymm4
    vpaddq      672(%rsp), %ymm5, %ymm5
    vpaddq      704(%rsp), %ymm6, %ymm6
    vpaddq      736(%rsp), %ymm7, %ymm7

    addq        $128, %r15
    decq        %r14
    jnz         .L_512x4_blk

    /* Transpose SoA a..d and e..h back to AoS h_states[0..3][0..7]. */
    TRANSPOSE_4X4_U64 %ymm0, %ymm1, %ymm2, %ymm3, %ymm8, %ymm9, %ymm10, %ymm11
    vmovdqu     %ymm0,   0(%r12)
    vmovdqu     %ymm1,  64(%r12)
    vmovdqu     %ymm2, 128(%r12)
    vmovdqu     %ymm3, 192(%r12)

    TRANSPOSE_4X4_U64 %ymm4, %ymm5, %ymm6, %ymm7, %ymm8, %ymm9, %ymm10, %ymm11
    vmovdqu     %ymm4,  32(%r12)
    vmovdqu     %ymm5,  96(%r12)
    vmovdqu     %ymm6, 160(%r12)
    vmovdqu     %ymm7, 224(%r12)

    /* Wipe W[0..15] (512B), h_saved[0..7] (256B), and caller-saved vector regs. */
    vpxor       %ymm0, %ymm0, %ymm0
    xorl        %ecx, %ecx
.L_512x4_wipe:
    vmovdqa     %ymm0,   0(%rsp, %rcx)
    vmovdqa     %ymm0,  32(%rsp, %rcx)
    vmovdqa     %ymm0,  64(%rsp, %rcx)
    vmovdqa     %ymm0,  96(%rsp, %rcx)
    addq        $128, %rcx
    cmpq        $768, %rcx
    jb          .L_512x4_wipe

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

.L_512x4_ret:
    ret
FUNC_END(turkey_sha512_compress_x4_avx2)

NOTE_GNU_STACK
