/*
 * sha512_arm64.S - 1-way ARMv8.2 FEAT_SHA512 multi-block SHA-512 compression
 * (MIT OR Apache-2.0).
 *
 * Uses only caller-saved NEON registers (v0..v7, v16..v28) — zero stack frame,
 * zero callee-saved spills, and full register zeroization before return.
 *
 * Signature:
 *   void turkey_sha512_compress_arm64(uint64_t h[8], const uint8_t *blocks, size_t nblocks);
 */

.arch armv8.2-a+sha3
#include "arm64_asm_abi.inc"

.macro SHA512_1W_STEP2_MSG a0, a1, a2, a3, w0, w1, w4, w5, w7, k_off
    ldr         q24, [x9, #\k_off]
    add         v25.2d, v\w0\().2d, v24.2d
    ext         v25.16b, v25.16b, v25.16b, #8
    add         v25.2d, v\a3\().2d, v25.2d

    ext         v26.16b, v\a2\().16b, v\a3\().16b, #8
    ext         v27.16b, v\a1\().16b, v\a2\().16b, #8
    sha512su0   v\w0\().2d, v\w1\().2d
    sha512h     q25, q26, v27.2d

    ext         v26.16b, v\w4\().16b, v\w5\().16b, #8
    sha512su1   v\w0\().2d, v\w7\().2d, v26.2d

    mov         v\a3\().16b, v25.16b
    sha512h2    q\a3, q\a1, v\a0\().2d
    add         v\a1\().2d, v\a1\().2d, v25.2d
.endm

.macro SHA512_1W_STEP2_TAIL a0, a1, a2, a3, w0, k_off
    ldr         q24, [x9, #\k_off]
    add         v25.2d, v\w0\().2d, v24.2d
    ext         v25.16b, v25.16b, v25.16b, #8
    add         v25.2d, v\a3\().2d, v25.2d

    ext         v26.16b, v\a2\().16b, v\a3\().16b, #8
    ext         v27.16b, v\a1\().16b, v\a2\().16b, #8
    sha512h     q25, q26, v27.2d

    mov         v\a3\().16b, v25.16b
    sha512h2    q\a3, q\a1, v\a0\().2d
    add         v\a1\().2d, v\a1\().2d, v25.2d
.endm

.macro SHA512_1W_16ROUNDS_MSG k_base
    SHA512_1W_STEP2_MSG 0,1,2,3,  4, 5,16,17,19, (\k_base +   0)
    SHA512_1W_STEP2_MSG 3,0,1,2,  5, 6,17,18, 4, (\k_base +  16)
    SHA512_1W_STEP2_MSG 2,3,0,1,  6, 7,18,19, 5, (\k_base +  32)
    SHA512_1W_STEP2_MSG 1,2,3,0,  7,16,19, 4, 6, (\k_base +  48)
    SHA512_1W_STEP2_MSG 0,1,2,3, 16,17, 4, 5, 7, (\k_base +  64)
    SHA512_1W_STEP2_MSG 3,0,1,2, 17,18, 5, 6,16, (\k_base +  80)
    SHA512_1W_STEP2_MSG 2,3,0,1, 18,19, 6, 7,17, (\k_base +  96)
    SHA512_1W_STEP2_MSG 1,2,3,0, 19, 4, 7,16,18, (\k_base + 112)
.endm

TURKEY_ASM_FUNC turkey_sha512_compress_arm64
    cbz     x2, .L_512_1w_ret

    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_SYM(turkey_sha512_k)
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]

.L_512_1w_blk:
    mov     v20.16b, v0.16b
    mov     v21.16b, v1.16b
    mov     v22.16b, v2.16b
    mov     v23.16b, v3.16b

    ldp     q4,  q5,  [x1, #0]
    ldp     q6,  q7,  [x1, #32]
    ldp     q16, q17, [x1, #64]
    ldp     q18, q19, [x1, #96]
    add     x1, x1, #128

    rev64   v4.16b,  v4.16b
    rev64   v5.16b,  v5.16b
    rev64   v6.16b,  v6.16b
    rev64   v7.16b,  v7.16b
    rev64   v16.16b, v16.16b
    rev64   v17.16b, v17.16b
    rev64   v18.16b, v18.16b
    rev64   v19.16b, v19.16b

    SHA512_1W_16ROUNDS_MSG 0
    SHA512_1W_16ROUNDS_MSG 128
    SHA512_1W_16ROUNDS_MSG 256
    SHA512_1W_16ROUNDS_MSG 384

    SHA512_1W_STEP2_TAIL 0,1,2,3,  4, 512
    SHA512_1W_STEP2_TAIL 3,0,1,2,  5, 528
    SHA512_1W_STEP2_TAIL 2,3,0,1,  6, 544
    SHA512_1W_STEP2_TAIL 1,2,3,0,  7, 560
    SHA512_1W_STEP2_TAIL 0,1,2,3, 16, 576
    SHA512_1W_STEP2_TAIL 3,0,1,2, 17, 592
    SHA512_1W_STEP2_TAIL 2,3,0,1, 18, 608
    SHA512_1W_STEP2_TAIL 1,2,3,0, 19, 624

    add     v0.2d, v0.2d, v20.2d
    add     v1.2d, v1.2d, v21.2d
    add     v2.2d, v2.2d, v22.2d
    add     v3.2d, v3.2d, v23.2d

    subs    x2, x2, #1
    b.ne    .L_512_1w_blk

    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]

    movi    v0.16b,  #0
    movi    v1.16b,  #0
    movi    v2.16b,  #0
    movi    v3.16b,  #0
    movi    v4.16b,  #0
    movi    v5.16b,  #0
    movi    v6.16b,  #0
    movi    v7.16b,  #0
    movi    v16.16b, #0
    movi    v17.16b, #0
    movi    v18.16b, #0
    movi    v19.16b, #0
    movi    v20.16b, #0
    movi    v21.16b, #0
    movi    v22.16b, #0
    movi    v23.16b, #0
    movi    v24.16b, #0
    movi    v25.16b, #0
    movi    v26.16b, #0
    movi    v27.16b, #0

.L_512_1w_ret:
    ret
TURKEY_ASM_END turkey_sha512_compress_arm64

TURKEY_ASM_NOTES
