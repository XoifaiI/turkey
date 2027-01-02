/*
 * sha256_avx2.S - SHA-256 compression with AVX2 + BMI2 (MIT OR Apache-2.0).
 *
 * Two or more blocks: the message schedules of two blocks are computed together in YMM,
 * interleaved with the scalar rounds. A single block (or an odd last one) uses XMM.
 *
 * Secrets on the stack, all wiped before return:
 *   nblocks == 1 :  64B wk[16] ring (+ 8B meta; + 48B Win64 xmm6..7)
 *   nblocks >= 2 : 320B wk0[16]+wk1[64] (+ 40B meta; + 32B Win64 xmm6..7)
 *
 * Register map:
 *   %rdi             : uint32_t h[8] state pointer
 *   %rsi             : input/wk/K pointer (phase-dependent)
 *   %r8d..%r15d      : SHA-256 working state a..h, renamed each round
 *   %edx             : carried b ^ c for Maj = ((a ^ b) & (b ^ c)) ^ b
 *   %ebp             : saved d_old (see SHA256_ROUND)
 *   %eax, %ebx, %ecx : round temporaries
 *   %ymm0..%ymm3     : sliding 16-word message schedule W[0..15] (2-blk or 1-blk)
 *   %ymm4..%ymm7     : vector schedule temporaries (only xmm6..7 saved on Win64)
 */

#include "x86_asm_abi.inc"

#if ABI_WIN64
#define FRAME_1BLK  120
#define FRAME_2BLK  392
#define XMM_OFF_1   80
#define XMM_OFF_2   352
#else
#define FRAME_1BLK  72
#define FRAME_2BLK  360
#endif

/*
 * Single SHA-256 round (23 ALU ops, 4-cycle e-chain via e_new = d + T1,
 * a_new = (e_new + Maj) + (S0 - d_old)). %edx enters as (b ^ c) and exits as (a ^ b).
 */
.macro SHA256_ROUND a, b, c, d, e, f, g, h, wk_off, wk_base
    addl    \wk_off(\wk_base), \h
    movl    \d, %ebp
    addl    \d, \h
    movl    \f, %ecx
    xorl    \g, %ecx
    rorxl   $6, \e, %eax
    rorxl   $11, \e, %ebx
    andl    \e, %ecx
    xorl    %ebx, %eax
    rorxl   $25, \e, %ebx
    xorl    \g, %ecx
    addl    %ecx, \h
    xorl    %ebx, %eax
    addl    %eax, \h
    movl    \h, \d
    rorxl   $2, \a, %eax
    rorxl   $13, \a, %ebx
    xorl    %ebx, %eax
    rorxl   $22, \a, %ebx
    movl    \a, %ecx
    xorl    \b, %ecx
    andl    %ecx, %edx
    xorl    %ebx, %eax
    xorl    \b, %edx
    subl    %ebp, %eax
    addl    %edx, \h
    movl    %ecx, %edx
    addl    %eax, \h
.endm

/*
 * Four SHA-256 rounds reading slot..slot+12(%rsp) interleaved with one 4-word
 * SIMD schedule update (x0 = sched4(x0, x1, x2, x3)) using 64-bit vpsrlq for sigma1.
 * Vector registers (v0..v3 = x0..x3, t0..t3 = scratch) are either %ymm* or %xmm*.
 */
.macro SHA256_RND4_SCHED4 a, b, c, d, e, f, g, h, slot, v0, v1, v2, v3, t0, t1, t2, t3
    /* Round 0 + w15, w7, start sigma0(w15) */
    addl    (\slot +  0)(%rsp), \h
    movl    \d, %ebp
    addl    \d, \h
    movl    \f, %ecx
    vpalignr $4, \v0, \v1, \t0
    xorl    \g, %ecx
    rorxl   $6, \e, %eax
    rorxl   $11, \e, %ebx
    vpalignr $4, \v2, \v3, \t1
    andl    \e, %ecx
    xorl    %ebx, %eax
    rorxl   $25, \e, %ebx
    vpsrld  $7, \t0, \t2
    xorl    \g, %ecx
    addl    %ecx, \h
    xorl    %ebx, %eax
    addl    %eax, \h
    vpslld  $25, \t0, \t3
    movl    \h, \d
    rorxl   $2, \a, %eax
    rorxl   $13, \a, %ebx
    vpxor   \t3, \t2, \t2
    xorl    %ebx, %eax
    rorxl   $22, \a, %ebx
    movl    \a, %ecx
    vpsrld  $18, \t0, \t3
    xorl    \b, %ecx
    andl    %ecx, %edx
    xorl    %ebx, %eax
    xorl    \b, %edx
    vpxor   \t3, \t2, \t2
    subl    %ebp, %eax
    addl    %edx, \h
    movl    %ecx, %edx
    addl    %eax, \h
    vpslld  $14, \t0, \t3

    /* Round 1 + finish sigma0(w15), base = x0 + w7 + s0, start sigma1_lo */
    addl    (\slot +  4)(%rsp), \g
    movl    \c, %ebp
    addl    \c, \g
    vpxor   \t3, \t2, \t2
    movl    \e, %ecx
    xorl    \f, %ecx
    rorxl   $6, \d, %eax
    rorxl   $11, \d, %ebx
    vpsrld  $3, \t0, \t0
    andl    \d, %ecx
    xorl    %ebx, %eax
    rorxl   $25, \d, %ebx
    vpxor   \t0, \t2, \t2
    xorl    \f, %ecx
    addl    %ecx, \g
    xorl    %ebx, %eax
    addl    %eax, \g
    vpaddd  \t1, \v0, \v0
    movl    \g, \c
    rorxl   $2, \h, %eax
    rorxl   $13, \h, %ebx
    vpaddd  \t2, \v0, \v0
    xorl    %ebx, %eax
    rorxl   $22, \h, %ebx
    movl    \h, %ecx
    vpshufd $0xfa, \v3, \t0
    xorl    \a, %ecx
    andl    %ecx, %edx
    xorl    %ebx, %eax
    vpsrlq  $17, \t0, \t1
    xorl    \a, %edx
    subl    %ebp, %eax
    addl    %edx, \g
    movl    %ecx, %edx
    addl    %eax, \g
    vpsrlq  $19, \t0, \t2

    /* Round 2 + finish sigma1_lo, x0 += s1_lo, start sigma1_hi */
    addl    (\slot +  8)(%rsp), \f
    movl    \b, %ebp
    addl    \b, \f
    vpsrld  $10, \t0, \t0
    movl    \d, %ecx
    xorl    \e, %ecx
    rorxl   $6, \c, %eax
    rorxl   $11, \c, %ebx
    vpxor   \t2, \t1, \t1
    andl    \c, %ecx
    xorl    %ebx, %eax
    rorxl   $25, \c, %ebx
    vpxor   \t0, \t1, \t1
    xorl    \e, %ecx
    addl    %ecx, \f
    xorl    %ebx, %eax
    vpshufd $0x88, \t1, \t1
    addl    %eax, \f
    movl    \f, \b
    rorxl   $2, \g, %eax
    rorxl   $13, \g, %ebx
    vpsrldq $8, \t1, \t1
    xorl    %ebx, %eax
    rorxl   $22, \g, %ebx
    movl    \g, %ecx
    vpaddd  \t1, \v0, \v0
    xorl    \h, %ecx
    andl    %ecx, %edx
    xorl    %ebx, %eax
    xorl    \h, %edx
    vpshufd $0x50, \v0, \t0
    subl    %ebp, %eax
    addl    %edx, \f
    movl    %ecx, %edx
    addl    %eax, \f
    vpsrlq  $17, \t0, \t1

    /* Round 3 + finish sigma1_hi, x0 += s1_hi */
    addl    (\slot + 12)(%rsp), \e
    movl    \a, %ebp
    addl    \a, \e
    movl    \c, %ecx
    vpsrlq  $19, \t0, \t2
    xorl    \d, %ecx
    rorxl   $6, \b, %eax
    rorxl   $11, \b, %ebx
    vpsrld  $10, \t0, \t0
    andl    \b, %ecx
    xorl    %ebx, %eax
    rorxl   $25, \b, %ebx
    vpxor   \t2, \t1, \t1
    xorl    \d, %ecx
    addl    %ecx, \e
    xorl    %ebx, %eax
    addl    %eax, \e
    vpxor   \t0, \t1, \t1
    movl    \e, \a
    rorxl   $2, \f, %eax
    rorxl   $13, \f, %ebx
    vpshufd $0x88, \t1, \t1
    xorl    %ebx, %eax
    rorxl   $22, \f, %ebx
    movl    \f, %ecx
    vpslldq $8, \t1, \t1
    xorl    \g, %ecx
    andl    %ecx, %edx
    xorl    %ebx, %eax
    xorl    \g, %edx
    subl    %ebp, %eax
    addl    %edx, \e
    movl    %ecx, %edx
    addl    %eax, \e
    vpaddd  \t1, \v0, \v0
.endm

/* Add running state r8d..r15d back into h[0..7] and reload into r8d..r15d. */
.macro ACCUM_H
    addl     0(%rdi), %r8d
    addl     4(%rdi), %r9d
    addl     8(%rdi), %r10d
    addl    12(%rdi), %r11d
    addl    16(%rdi), %r12d
    addl    20(%rdi), %r13d
    addl    24(%rdi), %r14d
    addl    28(%rdi), %r15d
    movl    %r8d,   0(%rdi)
    movl    %r9d,   4(%rdi)
    movl    %r10d,  8(%rdi)
    movl    %r11d, 12(%rdi)
    movl    %r12d, 16(%rdi)
    movl    %r13d, 20(%rdi)
    movl    %r14d, 24(%rdi)
    movl    %r15d, 28(%rdi)
.endm

RODATA_SECTION
.p2align 6
/* Each 32-byte entry duplicates K[t..t+3] in both 128-bit lanes for 1-op vpaddd. */
.L_k_ymm2:
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .long 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .long 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .long 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .long 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .long 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .long 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .long 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .long 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    .long 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
.p2align 5
.L_bswap_avx2:
    .byte 3, 2, 1, 0,  7, 6, 5, 4,  11, 10, 9, 8,  15, 14, 13, 12
    .byte 3, 2, 1, 0,  7, 6, 5, 4,  11, 10, 9, 8,  15, 14, 13, 12

/* void turkey_sha256_compress_avx2(uint32_t h[8], const uint8_t *blocks, size_t nblocks) */
FUNC_BEGIN(turkey_sha256_compress_avx2)
    testq       ARG3, ARG3
    jz          .L_avx2_ret

    SAVE_GPRS
#if ABI_WIN64
    movq        %rcx, %rdi
    movq        %rdx, %rsi
    movq        %r8,  %rdx
#endif

    movl         0(%rdi), %r8d
    movl         4(%rdi), %r9d
    movl         8(%rdi), %r10d
    movl        12(%rdi), %r11d
    movl        16(%rdi), %r12d
    movl        20(%rdi), %r13d
    movl        24(%rdi), %r14d
    movl        28(%rdi), %r15d

    cmpq        $2, %rdx
    jb          .L_1blk_only

    /* 2 or more blocks: YMM pair loop */
    subq        $FRAME_2BLK, %rsp
#if ABI_WIN64
    vmovdqa     %xmm6, (XMM_OFF_2 +  0)(%rsp)
    vmovdqa     %xmm7, (XMM_OFF_2 + 16)(%rsp)
#endif
    movq        %rdx, 320(%rsp)
    movq        %rsi, 328(%rsp)

.p2align 5
.L_2blk_pair:
    movq        328(%rsp), %rsi
    vmovdqa     .L_bswap_avx2(%rip), %ymm4

    /* Load blk0 (low 128b) and blk1 (high 128b), byte-swap, add K[0..15], store wk. */
    vmovdqu       0(%rsi), %xmm0
    vinserti128 $1,  64(%rsi), %ymm0, %ymm0
    vpshufb     %ymm4, %ymm0, %ymm0
    vpaddd      (.L_k_ymm2 +  0)(%rip), %ymm0, %ymm5
    vmovdqa     %xmm5,  0(%rsp)
    vextracti128 $1, %ymm5,  64(%rsp)

    vmovdqu      16(%rsi), %xmm1
    vinserti128 $1,  80(%rsi), %ymm1, %ymm1
    vpshufb     %ymm4, %ymm1, %ymm1
    vpaddd      (.L_k_ymm2 + 32)(%rip), %ymm1, %ymm5
    vmovdqa     %xmm5, 16(%rsp)
    vextracti128 $1, %ymm5,  80(%rsp)

    vmovdqu      32(%rsi), %xmm2
    vinserti128 $1,  96(%rsi), %ymm2, %ymm2
    vpshufb     %ymm4, %ymm2, %ymm2
    vpaddd      (.L_k_ymm2 + 64)(%rip), %ymm2, %ymm5
    vmovdqa     %xmm5, 32(%rsp)
    vextracti128 $1, %ymm5,  96(%rsp)

    vmovdqu      48(%rsi), %xmm3
    vinserti128 $1, 112(%rsi), %ymm3, %ymm3
    vpshufb     %ymm4, %ymm3, %ymm3
    vpaddd      (.L_k_ymm2 + 96)(%rip), %ymm3, %ymm5
    vmovdqa     %xmm5, 48(%rsp)
    vextracti128 $1, %ymm5, 112(%rsp)

    leaq        (.L_k_ymm2 + 128)(%rip), %rax
    movq        %rax, 336(%rsp)
    leaq        128(%rsp), %rsi
    leaq        320(%rsp), %rax
    movq        %rax, 344(%rsp)
    movl        %r9d, %edx
    xorl        %r10d, %edx

    /* Block 0 rounds 0..47 interleaved with YMM schedule for W[16..63] of both blocks. */
.p2align 5
.L_2blk_b0_16:
    SHA256_RND4_SCHED4 %r8d,%r9d,%r10d,%r11d,%r12d,%r13d,%r14d,%r15d,  0, \
                       %ymm0,%ymm1,%ymm2,%ymm3, %ymm4,%ymm5,%ymm6,%ymm7
    movq        336(%rsp), %rax
    vpaddd       0(%rax), %ymm0, %ymm4
    vmovdqa     %xmm4,  0(%rsp)
    vextracti128 $1, %ymm4,  0(%rsi)

    SHA256_RND4_SCHED4 %r12d,%r13d,%r14d,%r15d,%r8d,%r9d,%r10d,%r11d, 16, \
                       %ymm1,%ymm2,%ymm3,%ymm0, %ymm4,%ymm5,%ymm6,%ymm7
    movq        336(%rsp), %rax
    vpaddd      32(%rax), %ymm1, %ymm4
    vmovdqa     %xmm4, 16(%rsp)
    vextracti128 $1, %ymm4, 16(%rsi)

    SHA256_RND4_SCHED4 %r8d,%r9d,%r10d,%r11d,%r12d,%r13d,%r14d,%r15d, 32, \
                       %ymm2,%ymm3,%ymm0,%ymm1, %ymm4,%ymm5,%ymm6,%ymm7
    movq        336(%rsp), %rax
    vpaddd      64(%rax), %ymm2, %ymm4
    vmovdqa     %xmm4, 32(%rsp)
    vextracti128 $1, %ymm4, 32(%rsi)

    SHA256_RND4_SCHED4 %r12d,%r13d,%r14d,%r15d,%r8d,%r9d,%r10d,%r11d, 48, \
                       %ymm3,%ymm0,%ymm1,%ymm2, %ymm4,%ymm5,%ymm6,%ymm7
    movq        336(%rsp), %rax
    vpaddd      96(%rax), %ymm3, %ymm4
    vmovdqa     %xmm4, 48(%rsp)
    vextracti128 $1, %ymm4, 48(%rsi)

    addq        $128, 336(%rsp)
    addq        $64, %rsi
    cmpq        344(%rsp), %rsi
    jne         .L_2blk_b0_16

    /* Block 0 rounds 48..63 (1 iter of .L_2blk_r16), then Block 1 (4 iters). */
    movq        %rsp, %rsi
    leaq        64(%rsp), %rax
    movq        %rax, 344(%rsp)
    jmp         .L_2blk_r16

.p2align 5
.L_2blk_b1_start:
    leaq        64(%rsp), %rsi
    leaq        320(%rsp), %rax
    movq        %rax, 344(%rsp)
    movl        %r9d, %edx
    xorl        %r10d, %edx

.p2align 5
.L_2blk_r16:
    SHA256_ROUND %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d, %r15d,  0, %rsi
    SHA256_ROUND %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d,  4, %rsi
    SHA256_ROUND %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d,  8, %rsi
    SHA256_ROUND %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, 12, %rsi
    SHA256_ROUND %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, 16, %rsi
    SHA256_ROUND %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, 20, %rsi
    SHA256_ROUND %r10d, %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  24, %rsi
    SHA256_ROUND %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  28, %rsi
    SHA256_ROUND %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d, %r15d, 32, %rsi
    SHA256_ROUND %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d, 36, %rsi
    SHA256_ROUND %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d, 40, %rsi
    SHA256_ROUND %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, 44, %rsi
    SHA256_ROUND %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, 48, %rsi
    SHA256_ROUND %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, 52, %rsi
    SHA256_ROUND %r10d, %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  56, %rsi
    SHA256_ROUND %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  60, %rsi
    addq        $64, %rsi
    cmpq        344(%rsp), %rsi
    jne         .L_2blk_r16

    ACCUM_H
    leaq        64(%rsp), %rax
    cmpq        %rax, %rsi
    je          .L_2blk_b1_start

    addq        $128, 328(%rsp)
    subq        $2, 320(%rsp)
    cmpq        $2, 320(%rsp)
    jae         .L_2blk_pair

    /* Wipe wk0/wk1 (320B) before returning or shrinking to the 1-block frame. */
    movq        320(%rsp), %rdx
    movq        328(%rsp), %rsi
    vpxor       %ymm0, %ymm0, %ymm0
    vmovdqu     %ymm0,   0(%rsp)
    vmovdqu     %ymm0,  32(%rsp)
    vmovdqu     %ymm0,  64(%rsp)
    vmovdqu     %ymm0,  96(%rsp)
    vmovdqu     %ymm0, 128(%rsp)
    vmovdqu     %ymm0, 160(%rsp)
    vmovdqu     %ymm0, 192(%rsp)
    vmovdqu     %ymm0, 224(%rsp)
    vmovdqu     %ymm0, 256(%rsp)
    vmovdqu     %ymm0, 288(%rsp)
    vzeroupper

    testq       %rdx, %rdx
    jnz         .L_odd_tail

#if ABI_WIN64
    vmovdqa     (XMM_OFF_2 +  0)(%rsp), %xmm6
    vmovdqa     (XMM_OFF_2 + 16)(%rsp), %xmm7
    vmovdqa     %xmm0, (XMM_OFF_2 +  0)(%rsp)
    vmovdqa     %xmm0, (XMM_OFF_2 + 16)(%rsp)
#endif
    addq        $FRAME_2BLK, %rsp
    RESTORE_GPRS
    ret

.L_odd_tail:
    /* Shrink frame to FRAME_1BLK (preserves Win64 xmm6..7 at XMM_OFF_1). */
    addq        $(FRAME_2BLK - FRAME_1BLK), %rsp
    jmp         .L_1blk_body

    /* 1 block, or an odd last one */
.p2align 5
.L_1blk_only:
    subq        $FRAME_1BLK, %rsp
#if ABI_WIN64
    vmovdqa     %xmm6, (XMM_OFF_1 +  0)(%rsp)
    vmovdqa     %xmm7, (XMM_OFF_1 + 16)(%rsp)
#endif

.L_1blk_body:
    vmovdqa     .L_bswap_avx2(%rip), %xmm4
    vmovdqu      0(%rsi), %xmm0
    vmovdqu     16(%rsi), %xmm1
    vmovdqu     32(%rsi), %xmm2
    vmovdqu     48(%rsi), %xmm3
    vpshufb     %xmm4, %xmm0, %xmm0
    vpshufb     %xmm4, %xmm1, %xmm1
    vpshufb     %xmm4, %xmm2, %xmm2
    vpshufb     %xmm4, %xmm3, %xmm3
    vpaddd      (.L_k_ymm2 +  0)(%rip), %xmm0, %xmm5
    vpaddd      (.L_k_ymm2 + 32)(%rip), %xmm1, %xmm6
    vpaddd      (.L_k_ymm2 + 64)(%rip), %xmm2, %xmm7
    vpaddd      (.L_k_ymm2 + 96)(%rip), %xmm3, %xmm4
    vmovdqa     %xmm5,  0(%rsp)
    vmovdqa     %xmm6, 16(%rsp)
    vmovdqa     %xmm7, 32(%rsp)
    vmovdqa     %xmm4, 48(%rsp)

    leaq        (.L_k_ymm2 + 128)(%rip), %rsi
    leaq        (.L_k_ymm2 + 512)(%rip), %rax
    movq        %rax, 64(%rsp)
    movl        %r9d, %edx
    xorl        %r10d, %edx

.p2align 5
.L_1blk_16:
    SHA256_RND4_SCHED4 %r8d,%r9d,%r10d,%r11d,%r12d,%r13d,%r14d,%r15d,  0, \
                       %xmm0,%xmm1,%xmm2,%xmm3, %xmm4,%xmm5,%xmm6,%xmm7
    vpaddd       0(%rsi), %xmm0, %xmm4
    vmovdqa     %xmm4,  0(%rsp)

    SHA256_RND4_SCHED4 %r12d,%r13d,%r14d,%r15d,%r8d,%r9d,%r10d,%r11d, 16, \
                       %xmm1,%xmm2,%xmm3,%xmm0, %xmm4,%xmm5,%xmm6,%xmm7
    vpaddd      32(%rsi), %xmm1, %xmm4
    vmovdqa     %xmm4, 16(%rsp)

    SHA256_RND4_SCHED4 %r8d,%r9d,%r10d,%r11d,%r12d,%r13d,%r14d,%r15d, 32, \
                       %xmm2,%xmm3,%xmm0,%xmm1, %xmm4,%xmm5,%xmm6,%xmm7
    vpaddd      64(%rsi), %xmm2, %xmm4
    vmovdqa     %xmm4, 32(%rsp)

    SHA256_RND4_SCHED4 %r12d,%r13d,%r14d,%r15d,%r8d,%r9d,%r10d,%r11d, 48, \
                       %xmm3,%xmm0,%xmm1,%xmm2, %xmm4,%xmm5,%xmm6,%xmm7
    vpaddd      96(%rsi), %xmm3, %xmm4
    vmovdqa     %xmm4, 48(%rsp)

    addq        $128, %rsi
    cmpq        64(%rsp), %rsi
    jne         .L_1blk_16

    /* Final 16 rounds (48..63) from 0..63(%rsp). */
    SHA256_ROUND %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d, %r15d,  0, %rsp
    SHA256_ROUND %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d,  4, %rsp
    SHA256_ROUND %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d,  8, %rsp
    SHA256_ROUND %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, 12, %rsp
    SHA256_ROUND %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, 16, %rsp
    SHA256_ROUND %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, 20, %rsp
    SHA256_ROUND %r10d, %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  24, %rsp
    SHA256_ROUND %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  28, %rsp
    SHA256_ROUND %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d, %r15d, 32, %rsp
    SHA256_ROUND %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d, 36, %rsp
    SHA256_ROUND %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, %r13d, 40, %rsp
    SHA256_ROUND %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, %r12d, 44, %rsp
    SHA256_ROUND %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, %r11d, 48, %rsp
    SHA256_ROUND %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  %r10d, 52, %rsp
    SHA256_ROUND %r10d, %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  %r9d,  56, %rsp
    SHA256_ROUND %r9d,  %r10d, %r11d, %r12d, %r13d, %r14d, %r15d, %r8d,  60, %rsp

    ACCUM_H

    /* Wipe the 64B wk[16] ring. */
    vpxor       %xmm0, %xmm0, %xmm0
    vmovdqa     %xmm0,  0(%rsp)
    vmovdqa     %xmm0, 16(%rsp)
    vmovdqa     %xmm0, 32(%rsp)
    vmovdqa     %xmm0, 48(%rsp)

#if ABI_WIN64
    vmovdqa     (XMM_OFF_1 +  0)(%rsp), %xmm6
    vmovdqa     (XMM_OFF_1 + 16)(%rsp), %xmm7
    vmovdqa     %xmm0, (XMM_OFF_1 +  0)(%rsp)
    vmovdqa     %xmm0, (XMM_OFF_1 + 16)(%rsp)
#endif
    addq        $FRAME_1BLK, %rsp
    RESTORE_GPRS

.L_avx2_ret:
    ret
FUNC_END(turkey_sha256_compress_avx2)

NOTE_GNU_STACK
