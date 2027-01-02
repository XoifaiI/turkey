/*
 * sha512_avx2.S - SHA-512 compression with AVX2 + BMI2 (MIT OR Apache-2.0).
 *
 * Path selection (public nblocks only):
 *   nblocks < 6 : 1-block XMM loop  (128B wk[16] ring on the stack; no vzeroupper)
 *   nblocks >= 6: 2-block YMM pairs (768B wk0[16]+wk1[80] on the stack) + 1-block tail
 * Both are wiped before return.
 *
 * Register map:
 *   %rdi             : uint64_t h[8] state pointer
 *   %rsi             : input/wk/K pointer (phase-dependent)
 *   %r8..%r15        : SHA-512 working state a..h, renamed each round
 *   %rdx             : carried b ^ c for Maj = ((a ^ b) & (b ^ c)) ^ b
 *   %rbp             : saved d_old (see SHA512_ROUND)
 *   %rax, %rbx, %rcx : round temporaries
 *   %ymm0..%ymm7     : sliding 16-word message schedule W[0..15] (2-blk or 1-blk)
 *   %ymm8..%ymm11    : vector schedule temporaries
 *   %ymm12           : 64-bit byte-swap shuffle mask
 *   %ymm13           : 64-bit rotr8 shuffle mask (xmm6..13 saved on Win64)
 */

#include "x86_asm_abi.inc"

/* Frame sizes are 8 mod 16; Win64 xmm6..13 sit at identical top-of-frame offsets. */
#if ABI_WIN64
#define FRAME_1BLK  296
#define FRAME_2BLK  936
#define XMM_OFF_1   160
#define XMM_OFF_2   800
#else
#define FRAME_1BLK  152
#define FRAME_2BLK  808
#endif

.macro SAVE_XMM6_13 base_off
#if ABI_WIN64
    vmovdqa %xmm6,  (\base_off +   0)(%rsp)
    vmovdqa %xmm7,  (\base_off +  16)(%rsp)
    vmovdqa %xmm8,  (\base_off +  32)(%rsp)
    vmovdqa %xmm9,  (\base_off +  48)(%rsp)
    vmovdqa %xmm10, (\base_off +  64)(%rsp)
    vmovdqa %xmm11, (\base_off +  80)(%rsp)
    vmovdqa %xmm12, (\base_off +  96)(%rsp)
    vmovdqa %xmm13, (\base_off + 112)(%rsp)
#endif
.endm

.macro RESTORE_XMM6_13 base_off
#if ABI_WIN64
    vmovdqa (\base_off +   0)(%rsp), %xmm6
    vmovdqa (\base_off +  16)(%rsp), %xmm7
    vmovdqa (\base_off +  32)(%rsp), %xmm8
    vmovdqa (\base_off +  48)(%rsp), %xmm9
    vmovdqa (\base_off +  64)(%rsp), %xmm10
    vmovdqa (\base_off +  80)(%rsp), %xmm11
    vmovdqa (\base_off +  96)(%rsp), %xmm12
    vmovdqa (\base_off + 112)(%rsp), %xmm13
    vmovdqa %xmm0, (\base_off +   0)(%rsp)
    vmovdqa %xmm0, (\base_off +  16)(%rsp)
    vmovdqa %xmm0, (\base_off +  32)(%rsp)
    vmovdqa %xmm0, (\base_off +  48)(%rsp)
    vmovdqa %xmm0, (\base_off +  64)(%rsp)
    vmovdqa %xmm0, (\base_off +  80)(%rsp)
    vmovdqa %xmm0, (\base_off +  96)(%rsp)
    vmovdqa %xmm0, (\base_off + 112)(%rsp)
#endif
.endm

/*
 * Single SHA-512 round (23 ALU ops, 4-cycle e-chain via e_new = d + T1,
 * a_new = (e_new + Maj) + (S0 - d_old)). %rdx enters as (b ^ c), exits as (a ^ b).
 */
.macro SHA512_ROUND a, b, c, d, e, f, g, h, wk_off, wk_base
    addq    \wk_off(\wk_base), \h
    movq    \d, %rbp
    addq    \d, \h
    movq    \f, %rcx
    xorq    \g, %rcx
    rorxq   $14, \e, %rax
    rorxq   $18, \e, %rbx
    andq    \e, %rcx
    xorq    %rbx, %rax
    rorxq   $41, \e, %rbx
    xorq    \g, %rcx
    addq    %rcx, \h
    xorq    %rbx, %rax
    addq    %rax, \h
    movq    \h, \d
    rorxq   $28, \a, %rax
    rorxq   $34, \a, %rbx
    xorq    %rbx, %rax
    rorxq   $39, \a, %rbx
    movq    \a, %rcx
    xorq    \b, %rcx
    andq    %rcx, %rdx
    xorq    %rbx, %rax
    xorq    \b, %rdx
    subq    %rbp, %rax
    addq    %rdx, \h
    movq    %rcx, %rdx
    addq    %rax, \h
.endm

/*
 * Two SHA-512 rounds reading slot..slot+8(%rsp) interleaved with one 2-word/lane
 * AVX2 schedule update (v0 += w7 + sigma0(w15) + sigma1(v7), 21 vec instructions).
 */
.macro SHA512_RND2_SCHED2_AVX2 a, b, c, d, e, f, g, h, slot, v0, v1, v4, v5, v7, t0, t1, t2, t3, r8
    /* Round 0 + w15, w7, sigma0(w15), v0 += w7 */
    addq    (\slot + 0)(%rsp), \h
    movq    \d, %rbp
    addq    \d, \h
    vpalignr $8, \v0, \v1, \t0
    movq    \f, %rcx
    xorq    \g, %rcx
    rorxq   $14, \e, %rax
    vpalignr $8, \v4, \v5, \t1
    rorxq   $18, \e, %rbx
    andq    \e, %rcx
    vpsrlq  $1, \t0, \t2
    xorq    %rbx, %rax
    rorxq   $41, \e, %rbx
    xorq    \g, %rcx
    vpsllq  $63, \t0, \t3
    addq    %rcx, \h
    xorq    %rbx, %rax
    addq    %rax, \h
    vpxor   \t3, \t2, \t2
    movq    \h, \d
    rorxq   $28, \a, %rax
    vpshufb \r8, \t0, \t3
    rorxq   $34, \a, %rbx
    xorq    %rbx, %rax
    rorxq   $39, \a, %rbx
    vpxor   \t3, \t2, \t2
    movq    \a, %rcx
    xorq    \b, %rcx
    andq    %rcx, %rdx
    vpsrlq  $7, \t0, \t0
    xorq    %rbx, %rax
    xorq    \b, %rdx
    vpxor   \t0, \t2, \t2
    subq    %rbp, %rax
    addq    %rdx, \h
    movq    %rcx, %rdx
    vpaddq  \t1, \v0, \v0
    addq    %rax, \h

    /* Round 1 + v0 += s0, sigma1(v7), v0 += s1 */
    addq    (\slot + 8)(%rsp), \g
    movq    \c, %rbp
    vpaddq  \t2, \v0, \v0
    addq    \c, \g
    movq    \e, %rcx
    vpsrlq  $19, \v7, \t0
    xorq    \f, %rcx
    rorxq   $14, \d, %rax
    rorxq   $18, \d, %rbx
    vpsllq  $45, \v7, \t1
    andq    \d, %rcx
    xorq    %rbx, %rax
    rorxq   $41, \d, %rbx
    vpxor   \t1, \t0, \t0
    xorq    \f, %rcx
    addq    %rcx, \g
    vpsrlq  $61, \v7, \t1
    xorq    %rbx, %rax
    addq    %rax, \g
    movq    \g, \c
    vpxor   \t1, \t0, \t0
    rorxq   $28, \h, %rax
    rorxq   $34, \h, %rbx
    xorq    %rbx, %rax
    vpsllq  $3, \v7, \t1
    rorxq   $39, \h, %rbx
    movq    \h, %rcx
    vpxor   \t1, \t0, \t0
    xorq    \a, %rcx
    andq    %rcx, %rdx
    xorq    %rbx, %rax
    vpsrlq  $6, \v7, \t1
    xorq    \a, %rdx
    subq    %rbp, %rax
    addq    %rdx, \g
    vpxor   \t1, \t0, \t0
    movq    %rcx, %rdx
    addq    %rax, \g
    vpaddq  \t0, \v0, \v0
.endm

/* Add working state %r8..%r15 back into h[0..7] and reload. */
.macro ACCUM_H
    addq     0(%rdi), %r8
    addq     8(%rdi), %r9
    addq    16(%rdi), %r10
    addq    24(%rdi), %r11
    addq    32(%rdi), %r12
    addq    40(%rdi), %r13
    addq    48(%rdi), %r14
    addq    56(%rdi), %r15
    movq    %r8,   0(%rdi)
    movq    %r9,   8(%rdi)
    movq    %r10, 16(%rdi)
    movq    %r11, 24(%rdi)
    movq    %r12, 32(%rdi)
    movq    %r13, 40(%rdi)
    movq    %r14, 48(%rdi)
    movq    %r15, 56(%rdi)
.endm

RODATA_SECTION
.p2align 6
/* Each 32-byte entry duplicates K[2k..2k+1] in both 128-bit lanes for 1-op vpaddq. */
.L_k_ymm2:
    .quad 0x428a2f98d728ae22, 0x7137449123ef65cd, 0x428a2f98d728ae22, 0x7137449123ef65cd
    .quad 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc
    .quad 0x3956c25bf348b538, 0x59f111f1b605d019, 0x3956c25bf348b538, 0x59f111f1b605d019
    .quad 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118
    .quad 0xd807aa98a3030242, 0x12835b0145706fbe, 0xd807aa98a3030242, 0x12835b0145706fbe
    .quad 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2
    .quad 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1
    .quad 0x9bdc06a725c71235, 0xc19bf174cf692694, 0x9bdc06a725c71235, 0xc19bf174cf692694
    .quad 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3
    .quad 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65
    .quad 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483
    .quad 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5
    .quad 0x983e5152ee66dfab, 0xa831c66d2db43210, 0x983e5152ee66dfab, 0xa831c66d2db43210
    .quad 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xb00327c898fb213f, 0xbf597fc7beef0ee4
    .quad 0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0xc6e00bf33da88fc2, 0xd5a79147930aa725
    .quad 0x06ca6351e003826f, 0x142929670a0e6e70, 0x06ca6351e003826f, 0x142929670a0e6e70
    .quad 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x27b70a8546d22ffc, 0x2e1b21385c26c926
    .quad 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df
    .quad 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x650a73548baf63de, 0x766a0abb3c77b2a8
    .quad 0x81c2c92e47edaee6, 0x92722c851482353b, 0x81c2c92e47edaee6, 0x92722c851482353b
    .quad 0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xa2bfe8a14cf10364, 0xa81a664bbc423001
    .quad 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xc24b8b70d0f89791, 0xc76c51a30654be30
    .quad 0xd192e819d6ef5218, 0xd69906245565a910, 0xd192e819d6ef5218, 0xd69906245565a910
    .quad 0xf40e35855771202a, 0x106aa07032bbd1b8, 0xf40e35855771202a, 0x106aa07032bbd1b8
    .quad 0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x19a4c116b8d2d0c8, 0x1e376c085141ab53
    .quad 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8
    .quad 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb
    .quad 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3
    .quad 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x748f82ee5defb2fc, 0x78a5636f43172f60
    .quad 0x84c87814a1f0ab72, 0x8cc702081a6439ec, 0x84c87814a1f0ab72, 0x8cc702081a6439ec
    .quad 0x90befffa23631e28, 0xa4506cebde82bde9, 0x90befffa23631e28, 0xa4506cebde82bde9
    .quad 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xbef9a3f7b2c67915, 0xc67178f2e372532b
    .quad 0xca273eceea26619c, 0xd186b8c721c0c207, 0xca273eceea26619c, 0xd186b8c721c0c207
    .quad 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178
    .quad 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x06f067aa72176fba, 0x0a637dc5a2c898a6
    .quad 0x113f9804bef90dae, 0x1b710b35131c471b, 0x113f9804bef90dae, 0x1b710b35131c471b
    .quad 0x28db77f523047d84, 0x32caab7b40c72493, 0x28db77f523047d84, 0x32caab7b40c72493
    .quad 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c
    .quad 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a
    .quad 0x5fcb6fab3ad6faec, 0x6c44198c4a475817, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
.p2align 5
.L_bswap_avx2:
    .byte 7, 6, 5, 4, 3, 2, 1, 0,  15, 14, 13, 12, 11, 10, 9, 8
    .byte 7, 6, 5, 4, 3, 2, 1, 0,  15, 14, 13, 12, 11, 10, 9, 8
.p2align 5
.L_rotr8_avx2:
    .byte 1, 2, 3, 4, 5, 6, 7, 0,  9, 10, 11, 12, 13, 14, 15, 8
    .byte 1, 2, 3, 4, 5, 6, 7, 0,  9, 10, 11, 12, 13, 14, 15, 8

/* void turkey_sha512_compress_avx2(uint64_t h[8], const uint8_t *blocks, size_t nblocks) */
FUNC_BEGIN(turkey_sha512_compress_avx2)
    testq       ARG3, ARG3
    jz          .L_avx2_ret

    SAVE_GPRS
#if ABI_WIN64
    movq        %rcx, %rdi
    movq        %rdx, %rsi
    movq        %r8,  %rdx
#endif

    movq         0(%rdi), %r8
    movq         8(%rdi), %r9
    movq        16(%rdi), %r10
    movq        24(%rdi), %r11
    movq        32(%rdi), %r12
    movq        40(%rdi), %r13
    movq        48(%rdi), %r14
    movq        56(%rdi), %r15

    cmpq        $6, %rdx
    jb          .L_1blk_only

    /* 6 or more blocks: YMM pair loop */
    subq        $FRAME_2BLK, %rsp
    SAVE_XMM6_13 XMM_OFF_2
    movq        %rdx, 768(%rsp)
    movq        %rsi, 776(%rsp)
    vmovdqa     .L_bswap_avx2(%rip), %ymm12
    vmovdqa     .L_rotr8_avx2(%rip), %ymm13

.p2align 5
.L_2blk_pair:
    movq        776(%rsp), %rsi

    /* Load blk0 (low 128b) and blk1 (high 128b), byte-swap, add K[0..15], store wk. */
    vmovdqu       0(%rsi), %xmm0
    vinserti128 $1, 128(%rsi), %ymm0, %ymm0
    vpshufb     %ymm12, %ymm0, %ymm0
    vpaddq      (.L_k_ymm2 +   0)(%rip), %ymm0, %ymm8
    vmovdqa     %xmm8,   0(%rsp)
    vextracti128 $1, %ymm8, 128(%rsp)

    vmovdqu      16(%rsi), %xmm1
    vinserti128 $1, 144(%rsi), %ymm1, %ymm1
    vpshufb     %ymm12, %ymm1, %ymm1
    vpaddq      (.L_k_ymm2 +  32)(%rip), %ymm1, %ymm8
    vmovdqa     %xmm8,  16(%rsp)
    vextracti128 $1, %ymm8, 144(%rsp)

    vmovdqu      32(%rsi), %xmm2
    vinserti128 $1, 160(%rsi), %ymm2, %ymm2
    vpshufb     %ymm12, %ymm2, %ymm2
    vpaddq      (.L_k_ymm2 +  64)(%rip), %ymm2, %ymm8
    vmovdqa     %xmm8,  32(%rsp)
    vextracti128 $1, %ymm8, 160(%rsp)

    vmovdqu      48(%rsi), %xmm3
    vinserti128 $1, 176(%rsi), %ymm3, %ymm3
    vpshufb     %ymm12, %ymm3, %ymm3
    vpaddq      (.L_k_ymm2 +  96)(%rip), %ymm3, %ymm8
    vmovdqa     %xmm8,  48(%rsp)
    vextracti128 $1, %ymm8, 176(%rsp)

    vmovdqu      64(%rsi), %xmm4
    vinserti128 $1, 192(%rsi), %ymm4, %ymm4
    vpshufb     %ymm12, %ymm4, %ymm4
    vpaddq      (.L_k_ymm2 + 128)(%rip), %ymm4, %ymm8
    vmovdqa     %xmm8,  64(%rsp)
    vextracti128 $1, %ymm8, 192(%rsp)

    vmovdqu      80(%rsi), %xmm5
    vinserti128 $1, 208(%rsi), %ymm5, %ymm5
    vpshufb     %ymm12, %ymm5, %ymm5
    vpaddq      (.L_k_ymm2 + 160)(%rip), %ymm5, %ymm8
    vmovdqa     %xmm8,  80(%rsp)
    vextracti128 $1, %ymm8, 208(%rsp)

    vmovdqu      96(%rsi), %xmm6
    vinserti128 $1, 224(%rsi), %ymm6, %ymm6
    vpshufb     %ymm12, %ymm6, %ymm6
    vpaddq      (.L_k_ymm2 + 192)(%rip), %ymm6, %ymm8
    vmovdqa     %xmm8,  96(%rsp)
    vextracti128 $1, %ymm8, 224(%rsp)

    vmovdqu     112(%rsi), %xmm7
    vinserti128 $1, 240(%rsi), %ymm7, %ymm7
    vpshufb     %ymm12, %ymm7, %ymm7
    vpaddq      (.L_k_ymm2 + 224)(%rip), %ymm7, %ymm8
    vmovdqa     %xmm8, 112(%rsp)
    vextracti128 $1, %ymm8, 240(%rsp)

    leaq        (.L_k_ymm2 + 256)(%rip), %rax
    movq        %rax, 784(%rsp)
    leaq        256(%rsp), %rsi
    leaq        768(%rsp), %rax
    movq        %rax, 792(%rsp)
    movq        %r9, %rdx
    xorq        %r10, %rdx

    /* Block 0 rounds 0..63 interleaved with YMM schedule for W[16..79] of both blocks. */
.p2align 5
.L_2blk_b0_16:
    SHA512_RND2_SCHED2_AVX2 %r8,%r9,%r10,%r11,%r12,%r13,%r14,%r15,   0, \
                            %ymm0,%ymm1,%ymm4,%ymm5,%ymm7, %ymm8,%ymm9,%ymm10,%ymm11, %ymm13
    movq        784(%rsp), %rax
    vpaddq        0(%rax), %ymm0, %ymm8
    vmovdqa     %xmm8,   0(%rsp)
    vextracti128 $1, %ymm8,   0(%rsi)

    SHA512_RND2_SCHED2_AVX2 %r14,%r15,%r8,%r9,%r10,%r11,%r12,%r13,  16, \
                            %ymm1,%ymm2,%ymm5,%ymm6,%ymm0, %ymm8,%ymm9,%ymm10,%ymm11, %ymm13
    movq        784(%rsp), %rax
    vpaddq       32(%rax), %ymm1, %ymm8
    vmovdqa     %xmm8,  16(%rsp)
    vextracti128 $1, %ymm8,  16(%rsi)

    SHA512_RND2_SCHED2_AVX2 %r12,%r13,%r14,%r15,%r8,%r9,%r10,%r11,  32, \
                            %ymm2,%ymm3,%ymm6,%ymm7,%ymm1, %ymm8,%ymm9,%ymm10,%ymm11, %ymm13
    movq        784(%rsp), %rax
    vpaddq       64(%rax), %ymm2, %ymm8
    vmovdqa     %xmm8,  32(%rsp)
    vextracti128 $1, %ymm8,  32(%rsi)

    SHA512_RND2_SCHED2_AVX2 %r10,%r11,%r12,%r13,%r14,%r15,%r8,%r9,  48, \
                            %ymm3,%ymm4,%ymm7,%ymm0,%ymm2, %ymm8,%ymm9,%ymm10,%ymm11, %ymm13
    movq        784(%rsp), %rax
    vpaddq       96(%rax), %ymm3, %ymm8
    vmovdqa     %xmm8,  48(%rsp)
    vextracti128 $1, %ymm8,  48(%rsi)

    SHA512_RND2_SCHED2_AVX2 %r8,%r9,%r10,%r11,%r12,%r13,%r14,%r15,  64, \
                            %ymm4,%ymm5,%ymm0,%ymm1,%ymm3, %ymm8,%ymm9,%ymm10,%ymm11, %ymm13
    movq        784(%rsp), %rax
    vpaddq      128(%rax), %ymm4, %ymm8
    vmovdqa     %xmm8,  64(%rsp)
    vextracti128 $1, %ymm8,  64(%rsi)

    SHA512_RND2_SCHED2_AVX2 %r14,%r15,%r8,%r9,%r10,%r11,%r12,%r13,  80, \
                            %ymm5,%ymm6,%ymm1,%ymm2,%ymm4, %ymm8,%ymm9,%ymm10,%ymm11, %ymm13
    movq        784(%rsp), %rax
    vpaddq      160(%rax), %ymm5, %ymm8
    vmovdqa     %xmm8,  80(%rsp)
    vextracti128 $1, %ymm8,  80(%rsi)

    SHA512_RND2_SCHED2_AVX2 %r12,%r13,%r14,%r15,%r8,%r9,%r10,%r11,  96, \
                            %ymm6,%ymm7,%ymm2,%ymm3,%ymm5, %ymm8,%ymm9,%ymm10,%ymm11, %ymm13
    movq        784(%rsp), %rax
    vpaddq      192(%rax), %ymm6, %ymm8
    vmovdqa     %xmm8,  96(%rsp)
    vextracti128 $1, %ymm8,  96(%rsi)

    SHA512_RND2_SCHED2_AVX2 %r10,%r11,%r12,%r13,%r14,%r15,%r8,%r9, 112, \
                            %ymm7,%ymm0,%ymm3,%ymm4,%ymm6, %ymm8,%ymm9,%ymm10,%ymm11, %ymm13
    movq        784(%rsp), %rax
    vpaddq      224(%rax), %ymm7, %ymm8
    vmovdqa     %xmm8, 112(%rsp)
    vextracti128 $1, %ymm8, 112(%rsi)

    addq        $256, 784(%rsp)
    addq        $128, %rsi
    cmpq        792(%rsp), %rsi
    jne         .L_2blk_b0_16

    /* Block 0 rounds 64..79 (1 iter of .L_2blk_r16), then Block 1 (5 iters). */
    movq        %rsp, %rsi
    leaq        128(%rsp), %rax
    movq        %rax, 792(%rsp)
    jmp         .L_2blk_r16

.p2align 5
.L_2blk_b1_start:
    leaq        128(%rsp), %rsi
    leaq        768(%rsp), %rax
    movq        %rax, 792(%rsp)
    movq        %r9, %rdx
    xorq        %r10, %rdx

.p2align 5
.L_2blk_r16:
    SHA512_ROUND %r8,  %r9,  %r10, %r11, %r12, %r13, %r14, %r15,   0, %rsi
    SHA512_ROUND %r15, %r8,  %r9,  %r10, %r11, %r12, %r13, %r14,   8, %rsi
    SHA512_ROUND %r14, %r15, %r8,  %r9,  %r10, %r11, %r12, %r13,  16, %rsi
    SHA512_ROUND %r13, %r14, %r15, %r8,  %r9,  %r10, %r11, %r12,  24, %rsi
    SHA512_ROUND %r12, %r13, %r14, %r15, %r8,  %r9,  %r10, %r11,  32, %rsi
    SHA512_ROUND %r11, %r12, %r13, %r14, %r15, %r8,  %r9,  %r10,  40, %rsi
    SHA512_ROUND %r10, %r11, %r12, %r13, %r14, %r15, %r8,  %r9,   48, %rsi
    SHA512_ROUND %r9,  %r10, %r11, %r12, %r13, %r14, %r15, %r8,   56, %rsi
    SHA512_ROUND %r8,  %r9,  %r10, %r11, %r12, %r13, %r14, %r15,  64, %rsi
    SHA512_ROUND %r15, %r8,  %r9,  %r10, %r11, %r12, %r13, %r14,  72, %rsi
    SHA512_ROUND %r14, %r15, %r8,  %r9,  %r10, %r11, %r12, %r13,  80, %rsi
    SHA512_ROUND %r13, %r14, %r15, %r8,  %r9,  %r10, %r11, %r12,  88, %rsi
    SHA512_ROUND %r12, %r13, %r14, %r15, %r8,  %r9,  %r10, %r11,  96, %rsi
    SHA512_ROUND %r11, %r12, %r13, %r14, %r15, %r8,  %r9,  %r10, 104, %rsi
    SHA512_ROUND %r10, %r11, %r12, %r13, %r14, %r15, %r8,  %r9,  112, %rsi
    SHA512_ROUND %r9,  %r10, %r11, %r12, %r13, %r14, %r15, %r8,  120, %rsi
    addq        $128, %rsi
    cmpq        792(%rsp), %rsi
    jne         .L_2blk_r16

    ACCUM_H
    leaq        128(%rsp), %rax
    cmpq        %rax, %rsi
    je          .L_2blk_b1_start

    addq        $256, 776(%rsp)
    subq        $2, 768(%rsp)
    cmpq        $2, 768(%rsp)
    jae         .L_2blk_pair

    /* Wipe wk0/wk1 (768B) before returning or shrinking to the 1-block frame. */
    movq        768(%rsp), %rdx
    movq        776(%rsp), %rsi
    vpxor       %ymm0, %ymm0, %ymm0
    movq        %rsp, %rax
    leaq        768(%rsp), %rbx
.L_2blk_wipe:
    vmovdqu     %ymm0,   0(%rax)
    vmovdqu     %ymm0,  32(%rax)
    vmovdqu     %ymm0,  64(%rax)
    vmovdqu     %ymm0,  96(%rax)
    addq        $128, %rax
    cmpq        %rbx, %rax
    jne         .L_2blk_wipe
    vzeroupper

    testq       %rdx, %rdx
    jnz         .L_odd_tail

    RESTORE_XMM6_13 XMM_OFF_2
    addq        $FRAME_2BLK, %rsp
    RESTORE_GPRS
    ret

.L_odd_tail:
    /* Shrink frame to FRAME_1BLK (preserves Win64 xmm6..13 at XMM_OFF_1). */
    addq        $(FRAME_2BLK - FRAME_1BLK), %rsp
    jmp         .L_1blk_init

    /* Fewer than 6 blocks, or an odd last one */
.p2align 5
.L_1blk_only:
    subq        $FRAME_1BLK, %rsp
    SAVE_XMM6_13 XMM_OFF_1

.L_1blk_init:
    movq        %rdx, 128(%rsp)
    movq        %rsi, 136(%rsp)
    vmovdqa     .L_bswap_avx2(%rip), %xmm12
    vmovdqa     .L_rotr8_avx2(%rip), %xmm13

.p2align 5
.L_1blk_loop:
    movq        136(%rsp), %rsi
    vmovdqu       0(%rsi), %xmm0
    vpshufb     %xmm12, %xmm0, %xmm0
    vpaddq      (.L_k_ymm2 +   0)(%rip), %xmm0, %xmm8
    vmovdqa     %xmm8,   0(%rsp)

    vmovdqu      16(%rsi), %xmm1
    vpshufb     %xmm12, %xmm1, %xmm1
    vpaddq      (.L_k_ymm2 +  32)(%rip), %xmm1, %xmm8
    vmovdqa     %xmm8,  16(%rsp)

    vmovdqu      32(%rsi), %xmm2
    vpshufb     %xmm12, %xmm2, %xmm2
    vpaddq      (.L_k_ymm2 +  64)(%rip), %xmm2, %xmm8
    vmovdqa     %xmm8,  32(%rsp)

    vmovdqu      48(%rsi), %xmm3
    vpshufb     %xmm12, %xmm3, %xmm3
    vpaddq      (.L_k_ymm2 +  96)(%rip), %xmm3, %xmm8
    vmovdqa     %xmm8,  48(%rsp)

    vmovdqu      64(%rsi), %xmm4
    vpshufb     %xmm12, %xmm4, %xmm4
    vpaddq      (.L_k_ymm2 + 128)(%rip), %xmm4, %xmm8
    vmovdqa     %xmm8,  64(%rsp)

    vmovdqu      80(%rsi), %xmm5
    vpshufb     %xmm12, %xmm5, %xmm5
    vpaddq      (.L_k_ymm2 + 160)(%rip), %xmm5, %xmm8
    vmovdqa     %xmm8,  80(%rsp)

    vmovdqu      96(%rsi), %xmm6
    vpshufb     %xmm12, %xmm6, %xmm6
    vpaddq      (.L_k_ymm2 + 192)(%rip), %xmm6, %xmm8
    vmovdqa     %xmm8,  96(%rsp)

    vmovdqu     112(%rsi), %xmm7
    vpshufb     %xmm12, %xmm7, %xmm7
    vpaddq      (.L_k_ymm2 + 224)(%rip), %xmm7, %xmm8
    vmovdqa     %xmm8, 112(%rsp)

    leaq        (.L_k_ymm2 + 256)(%rip), %rsi
    leaq        (.L_k_ymm2 + 1280)(%rip), %rax
    movq        %rax, 144(%rsp)
    movq        %r9, %rdx
    xorq        %r10, %rdx

.p2align 5
.L_1blk_16:
    SHA512_RND2_SCHED2_AVX2 %r8,%r9,%r10,%r11,%r12,%r13,%r14,%r15,   0, \
                            %xmm0,%xmm1,%xmm4,%xmm5,%xmm7, %xmm8,%xmm9,%xmm10,%xmm11, %xmm13
    vpaddq        0(%rsi), %xmm0, %xmm8
    vmovdqa     %xmm8,   0(%rsp)

    SHA512_RND2_SCHED2_AVX2 %r14,%r15,%r8,%r9,%r10,%r11,%r12,%r13,  16, \
                            %xmm1,%xmm2,%xmm5,%xmm6,%xmm0, %xmm8,%xmm9,%xmm10,%xmm11, %xmm13
    vpaddq       32(%rsi), %xmm1, %xmm8
    vmovdqa     %xmm8,  16(%rsp)

    SHA512_RND2_SCHED2_AVX2 %r12,%r13,%r14,%r15,%r8,%r9,%r10,%r11,  32, \
                            %xmm2,%xmm3,%xmm6,%xmm7,%xmm1, %xmm8,%xmm9,%xmm10,%xmm11, %xmm13
    vpaddq       64(%rsi), %xmm2, %xmm8
    vmovdqa     %xmm8,  32(%rsp)

    SHA512_RND2_SCHED2_AVX2 %r10,%r11,%r12,%r13,%r14,%r15,%r8,%r9,  48, \
                            %xmm3,%xmm4,%xmm7,%xmm0,%xmm2, %xmm8,%xmm9,%xmm10,%xmm11, %xmm13
    vpaddq       96(%rsi), %xmm3, %xmm8
    vmovdqa     %xmm8,  48(%rsp)

    SHA512_RND2_SCHED2_AVX2 %r8,%r9,%r10,%r11,%r12,%r13,%r14,%r15,  64, \
                            %xmm4,%xmm5,%xmm0,%xmm1,%xmm3, %xmm8,%xmm9,%xmm10,%xmm11, %xmm13
    vpaddq      128(%rsi), %xmm4, %xmm8
    vmovdqa     %xmm8,  64(%rsp)

    SHA512_RND2_SCHED2_AVX2 %r14,%r15,%r8,%r9,%r10,%r11,%r12,%r13,  80, \
                            %xmm5,%xmm6,%xmm1,%xmm2,%xmm4, %xmm8,%xmm9,%xmm10,%xmm11, %xmm13
    vpaddq      160(%rsi), %xmm5, %xmm8
    vmovdqa     %xmm8,  80(%rsp)

    SHA512_RND2_SCHED2_AVX2 %r12,%r13,%r14,%r15,%r8,%r9,%r10,%r11,  96, \
                            %xmm6,%xmm7,%xmm2,%xmm3,%xmm5, %xmm8,%xmm9,%xmm10,%xmm11, %xmm13
    vpaddq      192(%rsi), %xmm6, %xmm8
    vmovdqa     %xmm8,  96(%rsp)

    SHA512_RND2_SCHED2_AVX2 %r10,%r11,%r12,%r13,%r14,%r15,%r8,%r9, 112, \
                            %xmm7,%xmm0,%xmm3,%xmm4,%xmm6, %xmm8,%xmm9,%xmm10,%xmm11, %xmm13
    vpaddq      224(%rsi), %xmm7, %xmm8
    vmovdqa     %xmm8, 112(%rsp)

    addq        $256, %rsi
    cmpq        144(%rsp), %rsi
    jne         .L_1blk_16

    /* Final 16 rounds (64..79) from 0..127(%rsp). */
    SHA512_ROUND %r8,  %r9,  %r10, %r11, %r12, %r13, %r14, %r15,   0, %rsp
    SHA512_ROUND %r15, %r8,  %r9,  %r10, %r11, %r12, %r13, %r14,   8, %rsp
    SHA512_ROUND %r14, %r15, %r8,  %r9,  %r10, %r11, %r12, %r13,  16, %rsp
    SHA512_ROUND %r13, %r14, %r15, %r8,  %r9,  %r10, %r11, %r12,  24, %rsp
    SHA512_ROUND %r12, %r13, %r14, %r15, %r8,  %r9,  %r10, %r11,  32, %rsp
    SHA512_ROUND %r11, %r12, %r13, %r14, %r15, %r8,  %r9,  %r10,  40, %rsp
    SHA512_ROUND %r10, %r11, %r12, %r13, %r14, %r15, %r8,  %r9,   48, %rsp
    SHA512_ROUND %r9,  %r10, %r11, %r12, %r13, %r14, %r15, %r8,   56, %rsp
    SHA512_ROUND %r8,  %r9,  %r10, %r11, %r12, %r13, %r14, %r15,  64, %rsp
    SHA512_ROUND %r15, %r8,  %r9,  %r10, %r11, %r12, %r13, %r14,  72, %rsp
    SHA512_ROUND %r14, %r15, %r8,  %r9,  %r10, %r11, %r12, %r13,  80, %rsp
    SHA512_ROUND %r13, %r14, %r15, %r8,  %r9,  %r10, %r11, %r12,  88, %rsp
    SHA512_ROUND %r12, %r13, %r14, %r15, %r8,  %r9,  %r10, %r11,  96, %rsp
    SHA512_ROUND %r11, %r12, %r13, %r14, %r15, %r8,  %r9,  %r10, 104, %rsp
    SHA512_ROUND %r10, %r11, %r12, %r13, %r14, %r15, %r8,  %r9,  112, %rsp
    SHA512_ROUND %r9,  %r10, %r11, %r12, %r13, %r14, %r15, %r8,  120, %rsp

    ACCUM_H
    addq        $128, 136(%rsp)
    decq        128(%rsp)
    jnz         .L_1blk_loop

    /* Wipe the 128B wk[16] ring. */
    vpxor       %xmm0, %xmm0, %xmm0
    vmovdqa     %xmm0,   0(%rsp)
    vmovdqa     %xmm0,  16(%rsp)
    vmovdqa     %xmm0,  32(%rsp)
    vmovdqa     %xmm0,  48(%rsp)
    vmovdqa     %xmm0,  64(%rsp)
    vmovdqa     %xmm0,  80(%rsp)
    vmovdqa     %xmm0,  96(%rsp)
    vmovdqa     %xmm0, 112(%rsp)

    RESTORE_XMM6_13 XMM_OFF_1
    addq        $FRAME_1BLK, %rsp
    RESTORE_GPRS

.L_avx2_ret:
    ret
FUNC_END(turkey_sha512_compress_avx2)

NOTE_GNU_STACK
