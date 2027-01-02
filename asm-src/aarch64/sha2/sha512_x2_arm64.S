/*
 * sha512_x2_arm64.S - 2-way interleaved SHA-512 block compression using ARMv8.2
 * FEAT_SHA512 instructions (MIT OR Apache-2.0).
 *
 * Interleaves two independent SHA-512 streams in v0..v23 with zero message
 * transpose and zero schedule spills, hiding sha512h/h2 dependency latency.
 *
 * Signature:
 *   void turkey_sha512_compress_x2_arm64(
 *       uint64_t *h_states,         // 2 * 8 uint64_t (lane 0 at +0, lane 1 at +64)
 *       const uint8_t *const *in,   // 2 block-stream pointers
 *       size_t nblocks
 *   );
 *
 * Register map:
 *   x0         : h_states
 *   x1         : in (pointer array)
 *   x2         : nblocks counter
 *   x9         : pointer to K512[80]
 *   x10, x11   : stream 0 and stream 1 current block pointers
 *   v0..v3     : lane 0 working state ab, cd, ef, gh (rotated cyclically)
 *   v4..v11    : lane 0 sliding message schedule w0..w7 (16 u64 words)
 *   v12..v15   : lane 1 working state ab, cd, ef, gh (rotated cyclically)
 *   v16..v23   : lane 1 sliding message schedule w0..w7 (16 u64 words)
 *   v24..v31   : round & schedule temporaries (k, wk, fg, de, t1, ext)
 *
 * Stack frame (64B): saves only callee-saved d8..d15; no secrets on stack.
 */

.arch armv8.2-a+sha3
#include "arm64_asm_abi.inc"

/* 2 rounds + schedule update on both streams (rounds 0..63). */
.macro SHA512_X2_STEP2_MSG \
    a0, a1, a2, a3, aw0, aw1, aw4, aw5, aw7, \
    b0, b1, b2, b3, bw0, bw1, bw4, bw5, bw7, k_off
    ldr         q24, [x9, #\k_off]

    add         v25.2d, v\aw0\().2d, v24.2d
    add         v26.2d, v\bw0\().2d, v24.2d
    ext         v25.16b, v25.16b, v25.16b, #8
    ext         v26.16b, v26.16b, v26.16b, #8
    add         v25.2d, v\a3\().2d, v25.2d
    add         v26.2d, v\b3\().2d, v26.2d

    ext         v27.16b, v\a2\().16b, v\a3\().16b, #8
    ext         v28.16b, v\a1\().16b, v\a2\().16b, #8
    sha512su0   v\aw0\().2d, v\aw1\().2d
    ext         v29.16b, v\b2\().16b, v\b3\().16b, #8
    ext         v30.16b, v\b1\().16b, v\b2\().16b, #8
    sha512su0   v\bw0\().2d, v\bw1\().2d

    sha512h     q25, q27, v28.2d
    sha512h     q26, q29, v30.2d

    ext         v27.16b, v\aw4\().16b, v\aw5\().16b, #8
    ext         v29.16b, v\bw4\().16b, v\bw5\().16b, #8
    sha512su1   v\aw0\().2d, v\aw7\().2d, v27.2d
    sha512su1   v\bw0\().2d, v\bw7\().2d, v29.2d

    mov         v\a3\().16b, v25.16b
    mov         v\b3\().16b, v26.16b
    sha512h2    q\a3, q\a1, v\a0\().2d
    sha512h2    q\b3, q\b1, v\b0\().2d
    add         v\a1\().2d, v\a1\().2d, v25.2d
    add         v\b1\().2d, v\b1\().2d, v26.2d
.endm

.macro SHA512_X2_STEP2_TAIL a0, a1, a2, a3, aw0, b0, b1, b2, b3, bw0, k_off
    ldr         q24, [x9, #\k_off]

    add         v25.2d, v\aw0\().2d, v24.2d
    add         v26.2d, v\bw0\().2d, v24.2d
    ext         v25.16b, v25.16b, v25.16b, #8
    ext         v26.16b, v26.16b, v26.16b, #8
    add         v25.2d, v\a3\().2d, v25.2d
    add         v26.2d, v\b3\().2d, v26.2d

    ext         v27.16b, v\a2\().16b, v\a3\().16b, #8
    ext         v28.16b, v\a1\().16b, v\a2\().16b, #8
    ext         v29.16b, v\b2\().16b, v\b3\().16b, #8
    ext         v30.16b, v\b1\().16b, v\b2\().16b, #8

    sha512h     q25, q27, v28.2d
    sha512h     q26, q29, v30.2d

    mov         v\a3\().16b, v25.16b
    mov         v\b3\().16b, v26.16b
    sha512h2    q\a3, q\a1, v\a0\().2d
    sha512h2    q\b3, q\b1, v\b0\().2d
    add         v\a1\().2d, v\a1\().2d, v25.2d
    add         v\b1\().2d, v\b1\().2d, v26.2d
.endm

.macro SHA512_X2_16ROUNDS k_base
    SHA512_X2_STEP2_MSG 0,1,2,3,  4,5,8,9,11,  12,13,14,15, 16,17,20,21,23, (\k_base +   0)
    SHA512_X2_STEP2_MSG 3,0,1,2,  5,6,9,10,4,  15,12,13,14, 17,18,21,22,16, (\k_base +  16)
    SHA512_X2_STEP2_MSG 2,3,0,1,  6,7,10,11,5, 14,15,12,13, 18,19,22,23,17, (\k_base +  32)
    SHA512_X2_STEP2_MSG 1,2,3,0,  7,8,11,4,6,  13,14,15,12, 19,20,23,16,18, (\k_base +  48)
    SHA512_X2_STEP2_MSG 0,1,2,3,  8,9,4,5,7,   12,13,14,15, 20,21,16,17,19, (\k_base +  64)
    SHA512_X2_STEP2_MSG 3,0,1,2,  9,10,5,6,8,  15,12,13,14, 21,22,17,18,20, (\k_base +  80)
    SHA512_X2_STEP2_MSG 2,3,0,1, 10,11,6,7,9,  14,15,12,13, 22,23,18,19,21, (\k_base +  96)
    SHA512_X2_STEP2_MSG 1,2,3,0, 11,4,7,8,10,  13,14,15,12, 23,16,19,20,22, (\k_base + 112)
.endm

.text
.p2align 6
TURKEY_ASM_FUNC turkey_sha512_compress_x2_arm64
    cbz     x2, .L_512x2_ret

    stp     d8,  d9,  [sp, #-64]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]

    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_SYM(turkey_sha512_k)
    ldp     x10, x11, [x1, #0]

    /* Load initial states for lane 0 (v0..v3) and lane 1 (v12..v15). */
    ldp     q0,  q1,  [x0, #0]
    ldp     q2,  q3,  [x0, #32]
    ldp     q12, q13, [x0, #64]
    ldp     q14, q15, [x0, #96]

.p2align 5
.L_512x2_blk:
    /* Load 128B blocks for both streams and byte-swap 64-bit words. */
    ldp     q4,  q5,  [x10, #0]
    ldp     q6,  q7,  [x10, #32]
    ldp     q8,  q9,  [x10, #64]
    ldp     q10, q11, [x10, #96]
    add     x10, x10, #128

    ldp     q16, q17, [x11, #0]
    ldp     q18, q19, [x11, #32]
    ldp     q20, q21, [x11, #64]
    ldp     q22, q23, [x11, #96]
    add     x11, x11, #128

    rev64   v4.16b,  v4.16b
    rev64   v5.16b,  v5.16b
    rev64   v6.16b,  v6.16b
    rev64   v7.16b,  v7.16b
    rev64   v8.16b,  v8.16b
    rev64   v9.16b,  v9.16b
    rev64   v10.16b, v10.16b
    rev64   v11.16b, v11.16b

    rev64   v16.16b, v16.16b
    rev64   v17.16b, v17.16b
    rev64   v18.16b, v18.16b
    rev64   v19.16b, v19.16b
    rev64   v20.16b, v20.16b
    rev64   v21.16b, v21.16b
    rev64   v22.16b, v22.16b
    rev64   v23.16b, v23.16b

    /* Rounds 0..63 */
    SHA512_X2_16ROUNDS   0
    SHA512_X2_16ROUNDS 128
    SHA512_X2_16ROUNDS 256
    SHA512_X2_16ROUNDS 384

    /* Rounds 64..79 */
    SHA512_X2_STEP2_TAIL 0,1,2,3,  4, 12,13,14,15, 16, 512
    SHA512_X2_STEP2_TAIL 3,0,1,2,  5, 15,12,13,14, 17, 528
    SHA512_X2_STEP2_TAIL 2,3,0,1,  6, 14,15,12,13, 18, 544
    SHA512_X2_STEP2_TAIL 1,2,3,0,  7, 13,14,15,12, 19, 560
    SHA512_X2_STEP2_TAIL 0,1,2,3,  8, 12,13,14,15, 20, 576
    SHA512_X2_STEP2_TAIL 3,0,1,2,  9, 15,12,13,14, 21, 592
    SHA512_X2_STEP2_TAIL 2,3,0,1, 10, 14,15,12,13, 22, 608
    SHA512_X2_STEP2_TAIL 1,2,3,0, 11, 13,14,15,12, 23, 624

    /* Accumulate against h_states in-place and write back. */
    ldp     q24, q25, [x0, #0]
    ldp     q26, q27, [x0, #32]
    ldp     q28, q29, [x0, #64]
    ldp     q30, q31, [x0, #96]
    add     v0.2d,  v0.2d,  v24.2d
    add     v1.2d,  v1.2d,  v25.2d
    add     v2.2d,  v2.2d,  v26.2d
    add     v3.2d,  v3.2d,  v27.2d
    add     v12.2d, v12.2d, v28.2d
    add     v13.2d, v13.2d, v29.2d
    add     v14.2d, v14.2d, v30.2d
    add     v15.2d, v15.2d, v31.2d
    stp     q0,  q1,  [x0, #0]
    stp     q2,  q3,  [x0, #32]
    stp     q12, q13, [x0, #64]
    stp     q14, q15, [x0, #96]

    subs    x2, x2, #1
    b.ne    .L_512x2_blk

    /* Zero caller-saved NEON regs (ldp d8..d15 below also clears upper 64b of v8..v15). */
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
    movi    v28.16b, #0
    movi    v29.16b, #0
    movi    v30.16b, #0
    movi    v31.16b, #0

    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp]
    add     sp,  sp,  #64

.L_512x2_ret:
    ret
TURKEY_ASM_END turkey_sha512_compress_x2_arm64

TURKEY_ASM_NOTES
