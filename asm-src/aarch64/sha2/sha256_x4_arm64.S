/*
 * sha256_x4_arm64.S - 4-way interleaved SHA-256 block compression using ARMv8
 * FEAT_SHA2 instructions (MIT OR Apache-2.0).
 *
 * Interleaves four independent SHA-256 streams in v0..v23 with zero message
 * transpose and zero message-schedule spills, sharing each K load across all
 * four streams and hiding sha256h/h2 dependency latency.
 *
 * Signature:
 *   void turkey_sha256_compress_x4_arm64(
 *       uint32_t *h_states,         // 4 * 8 uint32_t (lane j at h_states + 8*j)
 *       const uint8_t *const *in,   // 4 block-stream pointers
 *       size_t nblocks
 *   );
 *
 * Register map:
 *   x0         : h_states
 *   x1         : in (pointer array)
 *   x2         : nblocks counter
 *   x9         : pointer to K256[64]
 *   x10..x13   : stream 0..3 current block pointers
 *   v0,  v1    : lane 0 working state abcd, efgh
 *   v2..v5     : lane 0 message schedule m0..m3
 *   v6,  v7    : lane 1 working state abcd, efgh
 *   v8..v11    : lane 1 message schedule m0..m3
 *   v12, v13   : lane 2 working state abcd, efgh
 *   v14..v17   : lane 2 message schedule m0..m3
 *   v18, v19   : lane 3 working state abcd, efgh
 *   v20..v23   : lane 3 message schedule m0..m3
 *   v24        : current K[r..r+3] vector
 *   v25..v28   : W+K for lanes 0..3
 *   v29, v30   : saved abcd temporaries for sha256h2
 *   v31        : scratch for end-of-block state accumulation
 *
 * Stack frame (64B): saves only callee-saved d8..d15; no secrets on stack.
 */

.arch armv8-a+sha2
#include "arm64_asm_abi.inc"

/* 4 rounds + schedule update on all 4 streams (rounds 0..47). */
.macro SHA256_X4_STEP_MSG a0,a1,a2,a3, b0,b1,b2,b3, c0,c1,c2,c3, d0,d1,d2,d3, k_off
    ldr      q24, [x9, #\k_off]
    add      v25.4s, \a0\().4s, v24.4s
    add      v26.4s, \b0\().4s, v24.4s
    add      v27.4s, \c0\().4s, v24.4s
    add      v28.4s, \d0\().4s, v24.4s

    mov      v29.16b, v0.16b
    mov      v30.16b, v6.16b
    sha256su0 \a0\().4s, \a1\().4s
    sha256su0 \b0\().4s, \b1\().4s
    sha256h  q0,  q1,  v25.4s
    sha256h2 q1,  q29, v25.4s
    sha256h  q6,  q7,  v26.4s
    sha256h2 q7,  q30, v26.4s

    mov      v29.16b, v12.16b
    mov      v30.16b, v18.16b
    sha256su0 \c0\().4s, \c1\().4s
    sha256su0 \d0\().4s, \d1\().4s
    sha256h  q12, q13, v27.4s
    sha256h2 q13, q29, v27.4s
    sha256h  q18, q19, v28.4s
    sha256h2 q19, q30, v28.4s

    sha256su1 \a0\().4s, \a2\().4s, \a3\().4s
    sha256su1 \b0\().4s, \b2\().4s, \b3\().4s
    sha256su1 \c0\().4s, \c2\().4s, \c3\().4s
    sha256su1 \d0\().4s, \d2\().4s, \d3\().4s
.endm

/* 4 rounds without schedule update on all 4 streams (rounds 48..63). */
.macro SHA256_X4_STEP_TAIL a0, b0, c0, d0, k_off
    ldr      q24, [x9, #\k_off]
    add      v25.4s, \a0\().4s, v24.4s
    add      v26.4s, \b0\().4s, v24.4s
    add      v27.4s, \c0\().4s, v24.4s
    add      v28.4s, \d0\().4s, v24.4s

    mov      v29.16b, v0.16b
    mov      v30.16b, v6.16b
    sha256h  q0,  q1,  v25.4s
    sha256h2 q1,  q29, v25.4s
    sha256h  q6,  q7,  v26.4s
    sha256h2 q7,  q30, v26.4s

    mov      v29.16b, v12.16b
    mov      v30.16b, v18.16b
    sha256h  q12, q13, v27.4s
    sha256h2 q13, q29, v27.4s
    sha256h  q18, q19, v28.4s
    sha256h2 q19, q30, v28.4s
.endm

.text
.p2align 6
TURKEY_ASM_FUNC turkey_sha256_compress_x4_arm64
    cbz     x2, .L_x4_ret

    stp     d8,  d9,  [sp, #-64]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]

    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_SYM(turkey_sha256_k)
    ldp     x10, x11, [x1, #0]
    ldp     x12, x13, [x1, #16]

    /* Load initial states h_states[0..3]. */
    ldp     q0,  q1,  [x0, #0]
    ldp     q6,  q7,  [x0, #32]
    ldp     q12, q13, [x0, #64]
    ldp     q18, q19, [x0, #96]

.p2align 5
.L_x4_blk:
    /* Load 64B blocks for all 4 streams and byte-swap 32-bit words. */
    ldp     q2,  q3,  [x10, #0]
    ldp     q4,  q5,  [x10, #32]
    add     x10, x10, #64
    ldp     q8,  q9,  [x11, #0]
    ldp     q10, q11, [x11, #32]
    add     x11, x11, #64
    ldp     q14, q15, [x12, #0]
    ldp     q16, q17, [x12, #32]
    add     x12, x12, #64
    ldp     q20, q21, [x13, #0]
    ldp     q22, q23, [x13, #32]
    add     x13, x13, #64

    rev32   v2.16b,  v2.16b
    rev32   v3.16b,  v3.16b
    rev32   v4.16b,  v4.16b
    rev32   v5.16b,  v5.16b
    rev32   v8.16b,  v8.16b
    rev32   v9.16b,  v9.16b
    rev32   v10.16b, v10.16b
    rev32   v11.16b, v11.16b
    rev32   v14.16b, v14.16b
    rev32   v15.16b, v15.16b
    rev32   v16.16b, v16.16b
    rev32   v17.16b, v17.16b
    rev32   v20.16b, v20.16b
    rev32   v21.16b, v21.16b
    rev32   v22.16b, v22.16b
    rev32   v23.16b, v23.16b

    /* Rounds 0..47 (12 x 4-round steps with schedule updates). */
    SHA256_X4_STEP_MSG v2,v3,v4,v5, v8,v9,v10,v11, v14,v15,v16,v17, v20,v21,v22,v23,   0
    SHA256_X4_STEP_MSG v3,v4,v5,v2, v9,v10,v11,v8, v15,v16,v17,v14, v21,v22,v23,v20,  16
    SHA256_X4_STEP_MSG v4,v5,v2,v3, v10,v11,v8,v9, v16,v17,v14,v15, v22,v23,v20,v21,  32
    SHA256_X4_STEP_MSG v5,v2,v3,v4, v11,v8,v9,v10, v17,v14,v15,v16, v23,v20,v21,v22,  48

    SHA256_X4_STEP_MSG v2,v3,v4,v5, v8,v9,v10,v11, v14,v15,v16,v17, v20,v21,v22,v23,  64
    SHA256_X4_STEP_MSG v3,v4,v5,v2, v9,v10,v11,v8, v15,v16,v17,v14, v21,v22,v23,v20,  80
    SHA256_X4_STEP_MSG v4,v5,v2,v3, v10,v11,v8,v9, v16,v17,v14,v15, v22,v23,v20,v21,  96
    SHA256_X4_STEP_MSG v5,v2,v3,v4, v11,v8,v9,v10, v17,v14,v15,v16, v23,v20,v21,v22, 112

    SHA256_X4_STEP_MSG v2,v3,v4,v5, v8,v9,v10,v11, v14,v15,v16,v17, v20,v21,v22,v23, 128
    SHA256_X4_STEP_MSG v3,v4,v5,v2, v9,v10,v11,v8, v15,v16,v17,v14, v21,v22,v23,v20, 144
    SHA256_X4_STEP_MSG v4,v5,v2,v3, v10,v11,v8,v9, v16,v17,v14,v15, v22,v23,v20,v21, 160
    SHA256_X4_STEP_MSG v5,v2,v3,v4, v11,v8,v9,v10, v17,v14,v15,v16, v23,v20,v21,v22, 176

    /* Rounds 48..63 (4 x 4-round tail steps). */
    SHA256_X4_STEP_TAIL v2, v8,  v14, v20, 192
    SHA256_X4_STEP_TAIL v3, v9,  v15, v21, 208
    SHA256_X4_STEP_TAIL v4, v10, v16, v22, 224
    SHA256_X4_STEP_TAIL v5, v11, v17, v23, 240

    /* Accumulate against h_states in-place and write back. */
    ldp     q24, q25, [x0, #0]
    ldp     q26, q27, [x0, #32]
    ldp     q28, q29, [x0, #64]
    ldp     q30, q31, [x0, #96]
    add     v0.4s,  v0.4s,  v24.4s
    add     v1.4s,  v1.4s,  v25.4s
    add     v6.4s,  v6.4s,  v26.4s
    add     v7.4s,  v7.4s,  v27.4s
    add     v12.4s, v12.4s, v28.4s
    add     v13.4s, v13.4s, v29.4s
    add     v18.4s, v18.4s, v30.4s
    add     v19.4s, v19.4s, v31.4s
    stp     q0,  q1,  [x0, #0]
    stp     q6,  q7,  [x0, #32]
    stp     q12, q13, [x0, #64]
    stp     q18, q19, [x0, #96]

    subs    x2, x2, #1
    b.ne    .L_x4_blk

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

.L_x4_ret:
    ret
TURKEY_ASM_END turkey_sha256_compress_x4_arm64

TURKEY_ASM_NOTES
