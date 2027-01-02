/*
 * aegis128_sha3_arm64.S - AEGIS-128L, AEGIS-128X2 and AEGIS-128X4 (RFC 10032) for ARMv8.2-A with
 * AES and SHA3, using EOR3 (MIT OR Apache-2.0).
 *
 * Every aese+aesmc pair inside a loop starts on an 8-byte boundary, where Oryon fuses the pair
 * reliably. The instruction counts noted at the macros keep that alignment, so keep them even
 * when editing.
 * Secret stack scratch is wiped before return.
 *
 * Register maps:
 *   DX128 (AEGIS-128L, delayed XOR: s[i] = p[i] ^ q[i]):
 *     v0..v7   = p0..p7 (renamed at each step of the 8-step unrolled loops)
 *     v8..v15  = q0..q7 (even steps), v16..v23 = q0..q7 (odd steps)
 *     v24..v31 = loads, keystream and scratch
 *   2 lanes, 128X2 / 128X4 (2-step EOR3 absorb, interleaved encrypt/decrypt):
 *     v0..v7   = lane A s0..s7
 *     v8..v15  = lane B s0..s7
 *     v16..v30 = AES round temporaries, message/ciphertext and keystream
 *     v31      = zero
 */

#include "arm64_asm_abi.inc"

.arch armv8.2-a+aes+sha3

TURKEY_ASM_RODATA
.p2align 4
TURKEY_ASM_LOCAL(aegis_c0):
    .byte 0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d
    .byte 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62
TURKEY_ASM_LOCAL(aegis_c1):
    .byte 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1
    .byte 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd
TURKEY_ASM_LOCAL(ctx_d2):
    .byte 0, 1, 0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0
    .byte 1, 1, 0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0
TURKEY_ASM_LOCAL(ctx_d4):
    .byte 0, 3, 0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0
    .byte 1, 3, 0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0
    .byte 2, 3, 0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0
    .byte 3, 3, 0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0

.text

/* Shared macros */

.macro FUSED_AES r, k
    aese    \r\().16b, \k\().16b
    aesmc   \r\().16b, \r\().16b
.endm

.macro SAVE_D8_15
    stp     d8,  d9,  [sp, #-64]!
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
.endm

.macro RESTORE_D8_15
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp], #64
.endm

.macro COPY_LT32 dst, src, len, tx, tw
    tbz     \len, #4, 101f
    ldr     q24, [\src], #16
    str     q24, [\dst], #16
101:
    tbz     \len, #3, 102f
    ldr     \tx, [\src], #8
    str     \tx, [\dst], #8
102:
    tbz     \len, #2, 103f
    ldr     \tw, [\src], #4
    str     \tw, [\dst], #4
103:
    tbz     \len, #1, 104f
    ldrh    \tw, [\src], #2
    strh    \tw, [\dst], #2
104:
    tbz     \len, #0, 105f
    ldrb    \tw, [\src]
    strb    \tw, [\dst]
105:
.endm

.macro COPY_LT64 dst, src, len, tx, tw
    tbz     \len, #5, 100f
    ldp     q24, q25, [\src], #32
    stp     q24, q25, [\dst], #32
100:
    COPY_LT32 \dst, \src, \len, \tx, \tw
.endm

.macro COPY_LT128 dst, src, len, tx, tw
    tbz     \len, #6, 99f
    ldp     q24, q25, [\src, #0]
    ldp     q26, q27, [\src, #32]
    stp     q24, q25, [\dst, #0]
    stp     q26, q27, [\dst, #32]
    add     \src, \src, #64
    add     \dst, \dst, #64
99:
    COPY_LT64 \dst, \src, \len, \tx, \tw
.endm

.macro ZERO_LT128 dst, len
    tbz     \len, #6, 110f
    stp     q31, q31, [\dst, #0]
    stp     q31, q31, [\dst, #32]
    add     \dst, \dst, #64
110:
    tbz     \len, #5, 111f
    stp     q31, q31, [\dst], #32
111:
    tbz     \len, #4, 112f
    str     q31, [\dst], #16
112:
    tbz     \len, #3, 113f
    str     xzr, [\dst], #8
113:
    tbz     \len, #2, 114f
    str     wzr, [\dst], #4
114:
    tbz     \len, #1, 115f
    strh    wzr, [\dst], #2
115:
    tbz     \len, #0, 116f
    strb    wzr, [\dst]
116:
.endm

/* DX128 step macros with EOR3 (AEGIS-128L) */

.macro DX128_ZERO_Q
    movi    v8.16b,  #0; movi v9.16b,  #0; movi v10.16b, #0; movi v11.16b, #0
    movi    v12.16b, #0; movi v13.16b, #0; movi v14.16b, #0; movi v15.16b, #0
.endm

.macro DX128_COLLAPSE p0,p1,p2,p3,p4,p5,p6,p7, q0,q1,q2,q3,q4,q5,q6,q7
    eor     \p0\().16b, \p0\().16b, \q0\().16b
    eor     \p1\().16b, \p1\().16b, \q1\().16b
    eor     \p2\().16b, \p2\().16b, \q2\().16b
    eor     \p3\().16b, \p3\().16b, \q3\().16b
    eor     \p4\().16b, \p4\().16b, \q4\().16b
    eor     \p5\().16b, \p5\().16b, \q5\().16b
    eor     \p6\().16b, \p6\().16b, \q6\().16b
    eor     \p7\().16b, \p7\().16b, \q7\().16b
.endm

.macro DX128_ROTATE_BACK
    mov     v28.16b, v7.16b
    mov     v7.16b,  v6.16b; mov v6.16b, v5.16b; mov v5.16b, v4.16b
    mov     v4.16b,  v3.16b; mov v3.16b, v2.16b; mov v2.16b, v1.16b
    mov     v1.16b,  v0.16b; mov v0.16b, v28.16b
    mov     v8.16b,  v16.16b; mov v9.16b,  v17.16b; mov v10.16b, v18.16b; mov v11.16b, v19.16b
    mov     v12.16b, v20.16b; mov v13.16b, v21.16b; mov v14.16b, v22.16b; mov v15.16b, v23.16b
.endm

/* One DX128 step with message m0, m1 (24 instructions, even). */
.macro DX128_STEP_MSG_S3 p0,p1,p2,p3,p4,p5,p6,p7, q0,q1,q2,q3,q4,q5,q6,q7, \
                         t0,t1,t2,t3,t4,t5,t6,t7, m0,m1
.p2align 3
    eor     \t1\().16b, \p1\().16b, \q1\().16b
    eor     \t2\().16b, \p2\().16b, \q2\().16b
    FUSED_AES \p1, \q1
    FUSED_AES \p2, \q2
    eor     \t3\().16b, \p3\().16b, \q3\().16b
    eor     \t5\().16b, \p5\().16b, \q5\().16b
    FUSED_AES \p3, \q3
    FUSED_AES \p5, \q5
    eor     \t6\().16b, \p6\().16b, \q6\().16b
    eor     \t7\().16b, \p7\().16b, \q7\().16b
    FUSED_AES \p6, \q6
    FUSED_AES \p7, \q7
    eor3    \t0\().16b, \p0\().16b, \q0\().16b, \m0\().16b
    eor3    \t4\().16b, \p4\().16b, \q4\().16b, \m1\().16b
    FUSED_AES \p0, \q0
    FUSED_AES \p4, \q4
.endm

/* Two contiguous DX128 absorb steps (50 instructions, even). */
.macro DX128_ABS_PAIR16_S3 src, p0,p1,p2,p3,p4,p5,p6,p7
    ldp     q24, q25, [\src], #32
    ldp     q26, q27, [\src], #32
    DX128_STEP_MSG_S3 \p0,\p1,\p2,\p3,\p4,\p5,\p6,\p7, \
                      v8,v9,v10,v11,v12,v13,v14,v15, \
                      v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG_S3 \p7,\p0,\p1,\p2,\p3,\p4,\p5,\p6, \
                      v16,v17,v18,v19,v20,v21,v22,v23, \
                      v8,v9,v10,v11,v12,v13,v14,v15, v26, v27
.endm

.macro DX128_ABS_8X_S3 src
    DX128_ABS_PAIR16_S3 \src, v0,v1,v2,v3,v4,v5,v6,v7
    DX128_ABS_PAIR16_S3 \src, v6,v7,v0,v1,v2,v3,v4,v5
    DX128_ABS_PAIR16_S3 \src, v4,v5,v6,v7,v0,v1,v2,v3
    DX128_ABS_PAIR16_S3 \src, v2,v3,v4,v5,v6,v7,v0,v1
.endm

/* One contiguous DX128 encrypt step (32 instructions, even). */
.macro DX128_ENC_STEP16_S3 dst, src, p0,p1,p2,p3,p4,p5,p6,p7, \
                           q0,q1,q2,q3,q4,q5,q6,q7, t0,t1,t2,t3,t4,t5,t6,t7
.p2align 3
    ldp     q24, q25, [\src], #32
    eor     \t1\().16b, \p1\().16b, \q1\().16b
    FUSED_AES \p1, \q1
    eor     \t2\().16b, \p2\().16b, \q2\().16b
    eor     \t3\().16b, \p3\().16b, \q3\().16b
    FUSED_AES \p2, \q2
    FUSED_AES \p3, \q3
    eor     \t5\().16b, \p5\().16b, \q5\().16b
    eor     \t6\().16b, \p6\().16b, \q6\().16b
    FUSED_AES \p5, \q5
    FUSED_AES \p6, \q6
    eor     \t7\().16b, \p7\().16b, \q7\().16b
    and     v26.16b, \t2\().16b, \t3\().16b
    FUSED_AES \p7, \q7
    eor3    \t0\().16b, \p0\().16b, \q0\().16b, v24.16b
    eor3    \t4\().16b, \p4\().16b, \q4\().16b, v25.16b
    FUSED_AES \p0, \q0
    FUSED_AES \p4, \q4
    and     v27.16b, \t6\().16b, \t7\().16b
    eor3    v28.16b, v24.16b, \t1\().16b, \t6\().16b
    eor3    v29.16b, v25.16b, \t2\().16b, \t5\().16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    stp     q28, q29, [\dst], #32
.endm

/*
 * One contiguous DX128 decrypt step (32 instructions, even). The AES of p1 and p5 starts early
 * and t1 -> m -> t0 is kept short.
 */
.macro DX128_DEC_STEP16_S3 dst, src, p0,p1,p2,p3,p4,p5,p6,p7, \
                           q0,q1,q2,q3,q4,q5,q6,q7, t0,t1,t2,t3,t4,t5,t6,t7
.p2align 3
    ldp     q24, q25, [\src], #32
    eor     \t1\().16b, \p1\().16b, \q1\().16b
    FUSED_AES \p1, \q1
    eor     \t2\().16b, \p2\().16b, \q2\().16b
    eor     \t3\().16b, \p3\().16b, \q3\().16b
    FUSED_AES \p2, \q2
    FUSED_AES \p3, \q3
    eor     \t5\().16b, \p5\().16b, \q5\().16b
    eor     \t6\().16b, \p6\().16b, \q6\().16b
    FUSED_AES \p5, \q5
    FUSED_AES \p6, \q6
    eor     \t7\().16b, \p7\().16b, \q7\().16b
    and     v26.16b, \t2\().16b, \t3\().16b
    FUSED_AES \p7, \q7
    and     v27.16b, \t6\().16b, \t7\().16b
    eor3    v28.16b, v24.16b, \t6\().16b, v26.16b
    eor3    v29.16b, v25.16b, \t2\().16b, v27.16b
    eor     v28.16b, v28.16b, \t1\().16b
    eor     v29.16b, v29.16b, \t5\().16b
    eor3    \t0\().16b, \p0\().16b, \q0\().16b, v28.16b
    FUSED_AES \p0, \q0
    eor3    \t4\().16b, \p4\().16b, \q4\().16b, v29.16b
    stp     q28, q29, [\dst], #32
    FUSED_AES \p4, \q4
.endm

.macro DX128_ENC_8X_S3 dst, src
    DX128_ENC_STEP16_S3 \dst,\src, v0,v1,v2,v3,v4,v5,v6,v7, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ENC_STEP16_S3 \dst,\src, v7,v0,v1,v2,v3,v4,v5,v6, \
                        v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_ENC_STEP16_S3 \dst,\src, v6,v7,v0,v1,v2,v3,v4,v5, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ENC_STEP16_S3 \dst,\src, v5,v6,v7,v0,v1,v2,v3,v4, \
                        v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_ENC_STEP16_S3 \dst,\src, v4,v5,v6,v7,v0,v1,v2,v3, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ENC_STEP16_S3 \dst,\src, v3,v4,v5,v6,v7,v0,v1,v2, \
                        v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_ENC_STEP16_S3 \dst,\src, v2,v3,v4,v5,v6,v7,v0,v1, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ENC_STEP16_S3 \dst,\src, v1,v2,v3,v4,v5,v6,v7,v0, \
                        v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
.endm

.macro DX128_DEC_8X_S3 dst, src
    DX128_DEC_STEP16_S3 \dst,\src, v0,v1,v2,v3,v4,v5,v6,v7, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_DEC_STEP16_S3 \dst,\src, v7,v0,v1,v2,v3,v4,v5,v6, \
                        v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_DEC_STEP16_S3 \dst,\src, v6,v7,v0,v1,v2,v3,v4,v5, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_DEC_STEP16_S3 \dst,\src, v5,v6,v7,v0,v1,v2,v3,v4, \
                        v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_DEC_STEP16_S3 \dst,\src, v4,v5,v6,v7,v0,v1,v2,v3, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_DEC_STEP16_S3 \dst,\src, v3,v4,v5,v6,v7,v0,v1,v2, \
                        v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_DEC_STEP16_S3 \dst,\src, v2,v3,v4,v5,v6,v7,v0,v1, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_DEC_STEP16_S3 \dst,\src, v1,v2,v3,v4,v5,v6,v7,v0, \
                        v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
.endm

.macro DX128_STEP_ROTATE_BACK_S3 m0, m1
    DX128_STEP_MSG_S3 v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15, \
                      v16,v17,v18,v19,v20,v21,v22,v23, \m0, \m1
    DX128_ROTATE_BACK
.endm

.macro DX128_INIT_REGS_S3 xkey, xnonce, xtmp
    TURKEY_ASM_ADR_LOCAL \xtmp, TURKEY_ASM_LOCAL(aegis_c0)
    ldp     q26, q27, [\xtmp]
    ldr     q25, [\xkey]
    ldr     q24, [\xnonce]
    eor     v2.16b, v25.16b, v24.16b
    mov     v3.16b, v27.16b
    mov     v4.16b, v26.16b
    mov     v5.16b, v27.16b
    mov     v6.16b, v2.16b
    eor     v7.16b, v25.16b, v26.16b
    eor     v0.16b, v25.16b, v27.16b
    mov     v1.16b, v7.16b
    DX128_ZERO_Q
    DX128_STEP_MSG_S3 v2,v3,v4,v5,v6,v7,v0,v1, v8,v9,v10,v11,v12,v13,v14,v15, \
                      v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG_S3 v1,v2,v3,v4,v5,v6,v7,v0, v16,v17,v18,v19,v20,v21,v22,v23, \
                      v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
    DX128_STEP_MSG_S3 v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15, \
                      v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG_S3 v7,v0,v1,v2,v3,v4,v5,v6, v16,v17,v18,v19,v20,v21,v22,v23, \
                      v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
    DX128_STEP_MSG_S3 v6,v7,v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13,v14,v15, \
                      v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG_S3 v5,v6,v7,v0,v1,v2,v3,v4, v16,v17,v18,v19,v20,v21,v22,v23, \
                      v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
    DX128_STEP_MSG_S3 v4,v5,v6,v7,v0,v1,v2,v3, v8,v9,v10,v11,v12,v13,v14,v15, \
                      v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG_S3 v3,v4,v5,v6,v7,v0,v1,v2, v16,v17,v18,v19,v20,v21,v22,v23, \
                      v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
    DX128_STEP_MSG_S3 v2,v3,v4,v5,v6,v7,v0,v1, v8,v9,v10,v11,v12,v13,v14,v15, \
                      v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG_S3 v1,v2,v3,v4,v5,v6,v7,v0, v16,v17,v18,v19,v20,v21,v22,v23, \
                      v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
.endm

.macro DX128_FINALIZE_EMIT_S3 xtag, xtaglen, xadbits, xmsgbits
    fmov    d24, \xadbits
    ins     v24.d[1], \xmsgbits
    eor3    v24.16b, v24.16b, v2.16b, v10.16b
    DX128_STEP_MSG_S3 v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15, \
                      v16,v17,v18,v19,v20,v21,v22,v23, v24, v24
    DX128_STEP_MSG_S3 v7,v0,v1,v2,v3,v4,v5,v6, v16,v17,v18,v19,v20,v21,v22,v23, \
                      v8,v9,v10,v11,v12,v13,v14,v15, v24, v24
    DX128_STEP_MSG_S3 v6,v7,v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13,v14,v15, \
                      v16,v17,v18,v19,v20,v21,v22,v23, v24, v24
    DX128_STEP_MSG_S3 v5,v6,v7,v0,v1,v2,v3,v4, v16,v17,v18,v19,v20,v21,v22,v23, \
                      v8,v9,v10,v11,v12,v13,v14,v15, v24, v24
    DX128_STEP_MSG_S3 v4,v5,v6,v7,v0,v1,v2,v3, v8,v9,v10,v11,v12,v13,v14,v15, \
                      v16,v17,v18,v19,v20,v21,v22,v23, v24, v24
    DX128_STEP_MSG_S3 v3,v4,v5,v6,v7,v0,v1,v2, v16,v17,v18,v19,v20,v21,v22,v23, \
                      v8,v9,v10,v11,v12,v13,v14,v15, v24, v24
    DX128_STEP_MSG_S3 v2,v3,v4,v5,v6,v7,v0,v1, v8,v9,v10,v11,v12,v13,v14,v15, \
                      v16,v17,v18,v19,v20,v21,v22,v23, v24, v24
    DX128_COLLAPSE v1,v2,v3,v4,v5,v6,v7,v0, v16,v17,v18,v19,v20,v21,v22,v23
    eor3    v24.16b, v1.16b, v2.16b, v3.16b
    eor3    v26.16b, v5.16b, v6.16b, v7.16b
    eor     v24.16b, v24.16b, v4.16b    /* s0^s1^s2^s3 */
    cmp     \xtaglen, #16
    b.ne    120f
    eor     v24.16b, v24.16b, v26.16b   /* s0..s6 */
    str     q24, [\xtag]
    b       121f
120:
    eor     v26.16b, v26.16b, v0.16b    /* s4^s5^s6^s7 */
    stp     q24, q26, [\xtag]
121:
.endm

/*
 * 2-lane macros (128X2 and 128X4):
 *   - LANE128_2STEP_EOR3_EVEN: two absorb steps merged with EOR3 (58 instructions)
 *   - LANE128_EVEN_CRYPT_S3:   interleaved encrypt/decrypt
 *   - LANE128_STD_STEP_S3:     one update (tails, init, finalize)
 */

.macro LANE128_STD_STEP_S3 a0,a1,a2,a3,a4,a5,a6,a7, m0,m1
.p2align 3
    mov     v16.16b, \a7\().16b; mov v17.16b, \a0\().16b
    FUSED_AES v16, v31;          FUSED_AES v17, v31
    mov     v18.16b, \a1\().16b; mov v19.16b, \a2\().16b
    FUSED_AES v18, v31;          FUSED_AES v19, v31
    mov     v20.16b, \a3\().16b; mov v21.16b, \a4\().16b
    FUSED_AES v20, v31;          FUSED_AES v21, v31
    mov     v22.16b, \a5\().16b; mov v23.16b, \a6\().16b
    FUSED_AES v22, v31;          FUSED_AES v23, v31
    eor3    \a0\().16b, \a0\().16b, v16.16b, \m0\().16b
    eor3    \a4\().16b, \a4\().16b, v20.16b, \m1\().16b
    eor     \a1\().16b, \a1\().16b, v17.16b
    eor     \a2\().16b, \a2\().16b, v18.16b
    eor     \a3\().16b, \a3\().16b, v19.16b
    eor     \a5\().16b, \a5\().16b, v21.16b
    eor     \a6\().16b, \a6\().16b, v22.16b
    eor     \a7\().16b, \a7\().16b, v23.16b
.endm

/*
 * Two absorb steps on one lane, merged with EOR3 (58 instructions, even).
 * Absorbs (m0,m1), then (m2,m3).
 * Clobbers v16..v25, v28..v30 (preserves m2=v26, m3=v27, zero=v31).
 */
.macro LANE128_2STEP_EOR3_EVEN a0,a1,a2,a3,a4,a5,a6,a7, m0,m1,m2,m3
    mov     v16.16b, \a7\().16b; mov v17.16b, \a0\().16b
    FUSED_AES v16, v31;          FUSED_AES v17, v31
    mov     v18.16b, \a1\().16b; mov v19.16b, \a2\().16b
    FUSED_AES v18, v31;          FUSED_AES v19, v31
    mov     v20.16b, \a3\().16b; mov v21.16b, \a4\().16b
    FUSED_AES v20, v31;          FUSED_AES v21, v31
    mov     v22.16b, \a5\().16b; mov v23.16b, \a6\().16b
    FUSED_AES v22, v31;          FUSED_AES v23, v31
    eor3    \a0\().16b, v16.16b, \a0\().16b, \m0\().16b
    eor3    \a4\().16b, v20.16b, \a4\().16b, \m1\().16b
    mov     v16.16b, v23.16b;    mov v20.16b, \a0\().16b
    FUSED_AES v16, \a7;          FUSED_AES v20, v31
    mov     v24.16b, v17.16b;    mov v25.16b, v18.16b
    FUSED_AES v24, \a1;          FUSED_AES v25, \a2
    mov     v28.16b, v19.16b;    mov v29.16b, \a4\().16b
    FUSED_AES v28, \a3;          FUSED_AES v29, v31
    mov     v30.16b, v21.16b
    eor3    \a0\().16b, v16.16b, \a0\().16b, \m2\().16b
    FUSED_AES v30, \a5
    mov     v16.16b, v22.16b
    eor3    \a1\().16b, v20.16b, v17.16b, \a1\().16b
    FUSED_AES v16, \a6
    eor3    \a2\().16b, v24.16b, v18.16b, \a2\().16b
    eor3    \a3\().16b, v25.16b, v19.16b, \a3\().16b
    eor3    \a4\().16b, v28.16b, \a4\().16b, \m3\().16b
    eor3    \a5\().16b, v29.16b, v21.16b, \a5\().16b
    eor3    \a6\().16b, v30.16b, v22.16b, \a6\().16b
    eor3    \a7\().16b, v16.16b, v23.16b, \a7\().16b
.endm

/* Interleaved encrypt/decrypt step on one lane (38 instructions, even). */
.macro LANE128_EVEN_CRYPT_S3 is_dec, a0,a1,a2,a3,a4,a5,a6,a7, m0,m1, c0,c1
    and     v30.16b, \a2\().16b, \a3\().16b
    mov     v16.16b, \a7\().16b
    FUSED_AES v16, v31
    mov     v17.16b, \a0\().16b
    mov     v18.16b, \a1\().16b
    FUSED_AES v17, v31
    FUSED_AES v18, v31
    eor3    \c0\().16b, \m0\().16b, \a1\().16b, \a6\().16b
    mov     v19.16b, \a2\().16b
    FUSED_AES v19, v31
    eor     \c0\().16b, \c0\().16b, v30.16b
    and     v30.16b, \a6\().16b, \a7\().16b
    mov     v20.16b, \a3\().16b
    mov     v21.16b, \a4\().16b
    FUSED_AES v20, v31
    FUSED_AES v21, v31
    eor3    \c1\().16b, \m1\().16b, \a2\().16b, \a5\().16b
    mov     v22.16b, \a5\().16b
    FUSED_AES v22, v31
    eor     \c1\().16b, \c1\().16b, v30.16b
    mov     v23.16b, \a6\().16b
    FUSED_AES v23, v31
.if \is_dec
    eor3    \a0\().16b, \a0\().16b, v16.16b, \c0\().16b
    eor3    \a4\().16b, \a4\().16b, v20.16b, \c1\().16b
.else
    eor3    \a0\().16b, \a0\().16b, v16.16b, \m0\().16b
    eor3    \a4\().16b, \a4\().16b, v20.16b, \m1\().16b
.endif
    eor     \a1\().16b, \a1\().16b, v17.16b
    eor     \a2\().16b, \a2\().16b, v18.16b
    eor     \a3\().16b, \a3\().16b, v19.16b
    eor     \a5\().16b, \a5\().16b, v21.16b
    eor     \a6\().16b, \a6\().16b, v22.16b
    eor     \a7\().16b, \a7\().16b, v23.16b
.endm

/* 2-lane absorb loop (stride=32 for 128X2, stride=64 for 128X4; rate=2*stride). */
.macro PAIR128_ABS_LOOP_S3 stride, rate, xsrc, xcnt
    cmp     \xcnt, #2
    b.lo    155f
.p2align 6
154:
    ldr     q24, [\xsrc, #(0)]
    ldr     q25, [\xsrc, #(\stride)]
    ldr     q26, [\xsrc, #(\rate)]
    ldr     q27, [\xsrc, #(\rate + \stride)]
    LANE128_2STEP_EOR3_EVEN v0,v1,v2,v3,v4,v5,v6,v7, v24,v25,v26,v27
    ldr     q24, [\xsrc, #(16)]
    ldr     q25, [\xsrc, #(\stride + 16)]
    ldr     q26, [\xsrc, #(\rate + 16)]
    ldr     q27, [\xsrc, #(\rate + \stride + 16)]
    LANE128_2STEP_EOR3_EVEN v8,v9,v10,v11,v12,v13,v14,v15, v24,v25,v26,v27
    add     \xsrc, \xsrc, #(2 * \rate)
    sub     \xcnt, \xcnt, #2
    cmp     \xcnt, #2
    b.hs    154b
155:
    cbz     \xcnt, 156f
    ldp     q24, q25, [\xsrc, #0]
    ldp     q26, q27, [\xsrc, #\stride]
    add     \xsrc, \xsrc, #\rate
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
156:
.endm

/* 2-lane enc/dec loop (stride=32 for 128X2, stride=64 for 128X4; rate=2*stride). */
.macro PAIR128_CRYPT_LOOP_S3 is_dec, stride, rate, xdst, xsrc, xcnt
    cbz     \xcnt, 165f
.p2align 6
164:
    ldp     q26, q28, [\xsrc, #0]
    ldp     q27, q29, [\xsrc, #\stride]
    LANE128_EVEN_CRYPT_S3 \is_dec, v0,v1,v2,v3,v4,v5,v6,v7, v26,v27, v24,v25
    str     q24, [\xdst, #0]
    str     q25, [\xdst, #\stride]
    LANE128_EVEN_CRYPT_S3 \is_dec, v8,v9,v10,v11,v12,v13,v14,v15, v28,v29, v24,v25
    str     q24, [\xdst, #16]
    str     q25, [\xdst, #(\stride + 16)]
    add     \xsrc, \xsrc, #\rate
    add     \xdst, \xdst, #\rate
    subs    \xcnt, \xcnt, #1
    b.ne    164b
165:
.endm

.macro PAIR128_INIT_REGS_S3 xkey, xnonce, xctxptr, xtmp, wcnt
    TURKEY_ASM_ADR_LOCAL \xtmp, TURKEY_ASM_LOCAL(aegis_c0)
    ldp     q28, q29, [\xtmp]
    ldp     q26, q27, [\xctxptr]
    ldr     q25, [\xkey]
    ldr     q24, [\xnonce]
    movi    v31.16b, #0
    eor     v0.16b, v25.16b, v24.16b
    mov     v1.16b, v29.16b
    mov     v2.16b, v28.16b
    mov     v3.16b, v29.16b
    mov     v4.16b, v0.16b
    eor     v5.16b, v25.16b, v28.16b
    eor     v6.16b, v25.16b, v29.16b
    mov     v7.16b, v5.16b
    mov     v8.16b,  v0.16b; mov v9.16b,  v1.16b; mov v10.16b, v2.16b; mov v11.16b, v3.16b
    mov     v12.16b, v4.16b; mov v13.16b, v5.16b; mov v14.16b, v6.16b; mov v15.16b, v7.16b
    mov     \wcnt, #10
.p2align 4
130:
    eor     v3.16b,  v3.16b,  v26.16b
    eor     v7.16b,  v7.16b,  v26.16b
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
    eor     v11.16b, v11.16b, v27.16b
    eor     v15.16b, v15.16b, v27.16b
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
    subs    \wcnt, \wcnt, #1
    b.ne    130b
.endm

.macro PAIR128_FINAL7_REGS_S3 wcnt
    eor     v24.16b, v2.16b,  v28.16b
    eor     v25.16b, v10.16b, v28.16b
    mov     \wcnt, #7
.p2align 4
135:
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v24
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v25
    subs    \wcnt, \wcnt, #1
    b.ne    135b
.endm

.macro LANE128_SUBTAG_S3 s0,s1,s2,s3,s4,s5,s6,s7, xtaglen, out0, out1
    eor3    \out0\().16b, \s0\().16b, \s1\().16b, \s2\().16b
    eor3    \out1\().16b, \s4\().16b, \s5\().16b, \s6\().16b
    eor     \out0\().16b, \out0\().16b, \s3\().16b
    cmp     \xtaglen, #16
    b.ne    138f
    eor     \out0\().16b, \out0\().16b, \out1\().16b
    b       139f
138:
    eor     \out1\().16b, \out1\().16b, \s7\().16b
139:
.endm

/* AEGIS-128L functions */

TURKEY_ASM_FUNC turkey_aegis128l_init_arm64_sha3
    SAVE_D8_15
    DX128_INIT_REGS_S3 x1, x2, x9
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    stp     q6, q7, [x0, #96]
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128l_init_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128l_absorb_arm64_sha3
    cbz     x2, .L128ls3_abs_ret
    SAVE_D8_15
    ldp     q0, q1, [x0, #0];  ldp q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]; ldp q6, q7, [x0, #96]
    DX128_ZERO_Q
    cmp     x2, #8
    b.lo    .L128ls3_abs_tail
.p2align 6
.L128ls3_abs_8:
    DX128_ABS_8X_S3 x1
    sub     x2, x2, #8
    cmp     x2, #8
    b.hs    .L128ls3_abs_8
.L128ls3_abs_tail:
    cbz     x2, .L128ls3_abs_done
.L128ls3_abs_1:
    ldp     q24, q25, [x1], #32
    DX128_STEP_ROTATE_BACK_S3 v24, v25
    subs    x2, x2, #1
    b.ne    .L128ls3_abs_1
.L128ls3_abs_done:
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    stp     q0, q1, [x0, #0];  stp q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]; stp q6, q7, [x0, #96]
    RESTORE_D8_15
.L128ls3_abs_ret:
    ret
TURKEY_ASM_END turkey_aegis128l_absorb_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128l_enc_arm64_sha3
    cbz     x3, .L128ls3_enc_ret
    SAVE_D8_15
    ldp     q0, q1, [x0, #0];  ldp q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]; ldp q6, q7, [x0, #96]
    DX128_ZERO_Q
    cmp     x3, #8
    b.lo    .L128ls3_enc_tail
.p2align 6
.L128ls3_enc_8:
    DX128_ENC_8X_S3 x1, x2
    sub     x3, x3, #8
    cmp     x3, #8
    b.hs    .L128ls3_enc_8
.L128ls3_enc_tail:
    cbz     x3, .L128ls3_enc_done
.L128ls3_enc_1:
    DX128_ENC_STEP16_S3 x1, x2, v0,v1,v2,v3,v4,v5,v6,v7, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ROTATE_BACK
    subs    x3, x3, #1
    b.ne    .L128ls3_enc_1
.L128ls3_enc_done:
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    stp     q0, q1, [x0, #0];  stp q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]; stp q6, q7, [x0, #96]
    RESTORE_D8_15
.L128ls3_enc_ret:
    ret
TURKEY_ASM_END turkey_aegis128l_enc_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128l_dec_arm64_sha3
    cbz     x3, .L128ls3_dec_ret
    SAVE_D8_15
    ldp     q0, q1, [x0, #0];  ldp q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]; ldp q6, q7, [x0, #96]
    DX128_ZERO_Q
    cmp     x3, #8
    b.lo    .L128ls3_dec_tail
.p2align 6
.L128ls3_dec_8:
    DX128_DEC_8X_S3 x1, x2
    sub     x3, x3, #8
    cmp     x3, #8
    b.hs    .L128ls3_dec_8
.L128ls3_dec_tail:
    cbz     x3, .L128ls3_dec_done
.L128ls3_dec_1:
    DX128_DEC_STEP16_S3 x1, x2, v0,v1,v2,v3,v4,v5,v6,v7, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ROTATE_BACK
    subs    x3, x3, #1
    b.ne    .L128ls3_dec_1
.L128ls3_dec_done:
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    stp     q0, q1, [x0, #0];  stp q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]; stp q6, q7, [x0, #96]
    RESTORE_D8_15
.L128ls3_dec_ret:
    ret
TURKEY_ASM_END turkey_aegis128l_dec_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128l_dec_partial_arm64_sha3
    sub     sp, sp, #32
    movi    v31.16b, #0
    stp     q31, q31, [sp]
    ldp     q0, q1, [x0, #0];  ldp q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]; ldp q6, q7, [x0, #96]
    mov     x9, sp
    mov     x10, x2
    COPY_LT32 x9, x10, x3, x11, w11
    ldp     q24, q25, [sp]
    and     v26.16b, v2.16b, v3.16b
    and     v27.16b, v6.16b, v7.16b
    eor3    v28.16b, v24.16b, v1.16b, v6.16b
    eor3    v29.16b, v25.16b, v2.16b, v5.16b
    eor     v24.16b, v28.16b, v26.16b
    eor     v25.16b, v29.16b, v27.16b
    stp     q24, q25, [sp]
    mov     x9, x1
    mov     x10, sp
    COPY_LT32 x9, x10, x3, x11, w11
    add     x9, sp, x3
    mov     x10, #32
    sub     x10, x10, x3
    ZERO_LT128 x9, x10
    ldp     q24, q25, [sp]
    stp     q31, q31, [sp]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
    stp     q0, q1, [x0, #0];  stp q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]; stp q6, q7, [x0, #96]
    add     sp, sp, #32
    ret
TURKEY_ASM_END turkey_aegis128l_dec_partial_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128l_finalize_arm64_sha3
    SAVE_D8_15
    ldp     q0, q1, [x0, #0];  ldp q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]; ldp q6, q7, [x0, #96]
    DX128_ZERO_Q
    DX128_FINALIZE_EMIT_S3 x1, x2, x3, x4
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128l_finalize_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128l_finalize_mac_arm64_sha3
    lsl     x4, x2, #3
    b       TURKEY_ASM_SYM(turkey_aegis128l_finalize_arm64_sha3)
TURKEY_ASM_END turkey_aegis128l_finalize_mac_arm64_sha3

/* AEGIS-128L seal_oneshot and open_oneshot for all sizes, state in registers only. */
.macro DEFINE_128L_AEAD_ONESHOT_S3 name, is_dec
TURKEY_ASM_FUNC \name
    ldr     x9, [sp]
    sub     sp, sp, #96                 /* [sp+0..63]=d8..15, [sp+64..95]=32B pad */
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    DX128_INIT_REGS_S3 x3, x4, x10
    mov     x14, x6
    mov     x15, x9
    cmp     x6, #16
    b.ne    1f
    ldr     q24, [x5]
    movi    v25.16b, #0
    DX128_STEP_ROTATE_BACK_S3 v24, v25
    b       5f
1:
    lsr     x10, x6, #5
    cmp     x10, #8
    b.lo    3f
.p2align 6
2:
    DX128_ABS_8X_S3 x5
    sub     x10, x10, #8
    cmp     x10, #8
    b.hs    2b
3:
    cbz     x10, 4f
30:
    ldp     q24, q25, [x5], #32
    DX128_STEP_ROTATE_BACK_S3 v24, v25
    subs    x10, x10, #1
    b.ne    30b
4:
    and     x10, x6, #31
    cbz     x10, 5f
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
    add     x11, sp, #64
    COPY_LT32 x11, x5, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    stp     q31, q31, [sp, #64]
    DX128_STEP_ROTATE_BACK_S3 v24, v25
5:
    lsr     x10, x9, #5
    cmp     x10, #8
    b.lo    7f
.p2align 6
6:
  .if \is_dec
    DX128_DEC_8X_S3 x0, x7
  .else
    DX128_ENC_8X_S3 x0, x7
  .endif
    sub     x10, x10, #8
    cmp     x10, #8
    b.hs    6b
7:
    cbz     x10, 8f
70:
  .if \is_dec
    DX128_DEC_STEP16_S3 x0, x7, v0,v1,v2,v3,v4,v5,v6,v7, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
  .else
    DX128_ENC_STEP16_S3 x0, x7, v0,v1,v2,v3,v4,v5,v6,v7, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
  .endif
    DX128_ROTATE_BACK
    subs    x10, x10, #1
    b.ne    70b
8:
    and     x10, x9, #31
    cbz     x10, 9f
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
    add     x11, sp, #64
    mov     x12, x7
    COPY_LT32 x11, x12, x10, x13, w13
  .if \is_dec
    eor     v17.16b, v1.16b, v9.16b
    eor     v18.16b, v2.16b, v10.16b
    eor     v19.16b, v3.16b, v11.16b
    eor     v21.16b, v5.16b, v13.16b
    eor     v22.16b, v6.16b, v14.16b
    eor     v23.16b, v7.16b, v15.16b
    ldp     q24, q25, [sp, #64]
    and     v26.16b, v18.16b, v19.16b
    and     v27.16b, v22.16b, v23.16b
    eor3    v28.16b, v24.16b, v17.16b, v22.16b
    eor3    v29.16b, v25.16b, v18.16b, v21.16b
    eor     v24.16b, v28.16b, v26.16b
    eor     v25.16b, v29.16b, v27.16b
    stp     q24, q25, [sp, #64]
    add     x11, sp, #64
    COPY_LT32 x0, x11, x10, x13, w13
    add     x11, sp, #64
    add     x11, x11, x10
    mov     x12, #32
    sub     x12, x12, x10
    movi    v31.16b, #0
    ZERO_LT128 x11, x12
    ldp     q24, q25, [sp, #64]
    stp     q31, q31, [sp, #64]
    DX128_STEP_ROTATE_BACK_S3 v24, v25
  .else
    add     x11, sp, #64
    add     x12, sp, #64
    DX128_ENC_STEP16_S3 x11, x12, v0,v1,v2,v3,v4,v5,v6,v7, \
                        v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ROTATE_BACK
    add     x11, sp, #64
    COPY_LT32 x0, x11, x10, x13, w13
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
  .endif
9:
    lsl     x14, x14, #3
    lsl     x15, x15, #3
    DX128_FINALIZE_EMIT_S3 x1, x2, x14, x15
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #96
    ret
TURKEY_ASM_END \name
.endm

DEFINE_128L_AEAD_ONESHOT_S3 turkey_aegis128l_seal_oneshot_arm64_sha3, 0
DEFINE_128L_AEAD_ONESHOT_S3 turkey_aegis128l_open_oneshot_arm64_sha3, 1

TURKEY_ASM_FUNC turkey_aegis128l_mac_oneshot_arm64_sha3
    sub     sp, sp, #96
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    ldp     q0, q1, [x0, #0];  ldp q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]; ldp q6, q7, [x0, #96]
    DX128_ZERO_Q
    lsr     x10, x4, #5
    cmp     x10, #8
    b.lo    2f
.p2align 6
1:
    DX128_ABS_8X_S3 x3
    sub     x10, x10, #8
    cmp     x10, #8
    b.hs    1b
2:
    cbz     x10, 4f
3:
    ldp     q24, q25, [x3], #32
    DX128_STEP_ROTATE_BACK_S3 v24, v25
    subs    x10, x10, #1
    b.ne    3b
4:
    and     x10, x4, #31
    cbz     x10, 5f
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
    add     x11, sp, #64
    COPY_LT32 x11, x3, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    stp     q31, q31, [sp, #64]
    DX128_STEP_ROTATE_BACK_S3 v24, v25
5:
    lsl     x14, x4, #3
    lsl     x15, x2, #3
    DX128_FINALIZE_EMIT_S3 x1, x2, x14, x15
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #96
    ret
TURKEY_ASM_END turkey_aegis128l_mac_oneshot_arm64_sha3

/* AEGIS-128X2 functions; the state stays in registers for all sizes */

TURKEY_ASM_FUNC turkey_aegis128x2_init_arm64_sha3
    SAVE_D8_15
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(ctx_d2)
    PAIR128_INIT_REGS_S3 x1, x2, x9, x10, w11
    stp     q0, q8,  [x0, #0];   stp q1, q9,  [x0, #32]
    stp     q2, q10, [x0, #64];  stp q3, q11, [x0, #96]
    stp     q4, q12, [x0, #128]; stp q5, q13, [x0, #160]
    stp     q6, q14, [x0, #192]; stp q7, q15, [x0, #224]
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128x2_init_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128x2_absorb_arm64_sha3
    cbz     x2, 1f
    SAVE_D8_15
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #32]
    ldp     q2, q10, [x0, #64];  ldp q3, q11, [x0, #96]
    ldp     q4, q12, [x0, #128]; ldp q5, q13, [x0, #160]
    ldp     q6, q14, [x0, #192]; ldp q7, q15, [x0, #224]
    movi    v31.16b, #0
    PAIR128_ABS_LOOP_S3 32, 64, x1, x2
    stp     q0, q8,  [x0, #0];   stp q1, q9,  [x0, #32]
    stp     q2, q10, [x0, #64];  stp q3, q11, [x0, #96]
    stp     q4, q12, [x0, #128]; stp q5, q13, [x0, #160]
    stp     q6, q14, [x0, #192]; stp q7, q15, [x0, #224]
    RESTORE_D8_15
1:
    ret
TURKEY_ASM_END turkey_aegis128x2_absorb_arm64_sha3

.macro DEFINE_128X2_CRYPT_S3 name, is_dec
TURKEY_ASM_FUNC \name
    cbz     x3, 1f
    SAVE_D8_15
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #32]
    ldp     q2, q10, [x0, #64];  ldp q3, q11, [x0, #96]
    ldp     q4, q12, [x0, #128]; ldp q5, q13, [x0, #160]
    ldp     q6, q14, [x0, #192]; ldp q7, q15, [x0, #224]
    movi    v31.16b, #0
    PAIR128_CRYPT_LOOP_S3 \is_dec, 32, 64, x1, x2, x3
    stp     q0, q8,  [x0, #0];   stp q1, q9,  [x0, #32]
    stp     q2, q10, [x0, #64];  stp q3, q11, [x0, #96]
    stp     q4, q12, [x0, #128]; stp q5, q13, [x0, #160]
    stp     q6, q14, [x0, #192]; stp q7, q15, [x0, #224]
    RESTORE_D8_15
1:
    ret
TURKEY_ASM_END \name
.endm

DEFINE_128X2_CRYPT_S3 turkey_aegis128x2_enc_arm64_sha3, 0
DEFINE_128X2_CRYPT_S3 turkey_aegis128x2_dec_arm64_sha3, 1

TURKEY_ASM_FUNC turkey_aegis128x2_dec_partial_arm64_sha3
    sub     sp, sp, #128                /* [sp+0..63]=d8..15, [sp+64..127]=64B pad */
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    add     x9, sp, #64
    mov     x10, x2
    COPY_LT64 x9, x10, x3, x11, w11
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #32]
    ldp     q2, q10, [x0, #64];  ldp q3, q11, [x0, #96]
    ldp     q4, q12, [x0, #128]; ldp q5, q13, [x0, #160]
    ldp     q6, q14, [x0, #192]; ldp q7, q15, [x0, #224]
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    and     v28.16b, v2.16b, v3.16b
    and     v29.16b, v6.16b, v7.16b
    eor3    v24.16b, v24.16b, v1.16b, v6.16b
    eor3    v26.16b, v26.16b, v2.16b, v5.16b
    eor     v24.16b, v24.16b, v28.16b
    eor     v26.16b, v26.16b, v29.16b
    and     v28.16b, v10.16b, v11.16b
    and     v29.16b, v14.16b, v15.16b
    eor3    v25.16b, v25.16b, v9.16b,  v14.16b
    eor3    v27.16b, v27.16b, v10.16b, v13.16b
    eor     v25.16b, v25.16b, v28.16b
    eor     v27.16b, v27.16b, v29.16b
    stp     q24, q25, [sp, #64]
    stp     q26, q27, [sp, #96]
    mov     x9, x1
    add     x10, sp, #64
    COPY_LT64 x9, x10, x3, x11, w11
    add     x9, sp, #64
    add     x9, x9, x3
    mov     x10, #64
    sub     x10, x10, x3
    ZERO_LT128 x9, x10
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    stp     q0, q8,  [x0, #0];   stp q1, q9,  [x0, #32]
    stp     q2, q10, [x0, #64];  stp q3, q11, [x0, #96]
    stp     q4, q12, [x0, #128]; stp q5, q13, [x0, #160]
    stp     q6, q14, [x0, #192]; stp q7, q15, [x0, #224]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #128
    ret
TURKEY_ASM_END turkey_aegis128x2_dec_partial_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128x2_finalize_arm64_sha3
    SAVE_D8_15
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #32]
    ldp     q2, q10, [x0, #64];  ldp q3, q11, [x0, #96]
    ldp     q4, q12, [x0, #128]; ldp q5, q13, [x0, #160]
    ldp     q6, q14, [x0, #192]; ldp q7, q15, [x0, #224]
    movi    v31.16b, #0
    fmov    d28, x3
    ins     v28.d[1], x4
    PAIR128_FINAL7_REGS_S3 w9
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    eor     v24.16b, v24.16b, v26.16b
    cmp     x2, #16
    b.ne    1f
    str     q24, [x1]
    b       2f
1:
    eor     v25.16b, v25.16b, v27.16b
    stp     q24, q25, [x1]
2:
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128x2_finalize_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128x2_finalize_mac_arm64_sha3
    SAVE_D8_15
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #32]
    ldp     q2, q10, [x0, #64];  ldp q3, q11, [x0, #96]
    ldp     q4, q12, [x0, #128]; ldp q5, q13, [x0, #160]
    ldp     q6, q14, [x0, #192]; ldp q7, q15, [x0, #224]
    movi    v31.16b, #0
    lsl     x4, x2, #3
    fmov    d28, x3
    ins     v28.d[1], x4
    PAIR128_FINAL7_REGS_S3 w9
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    cmp     x2, #16
    b.ne    1f
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    b       2f
1:
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
2:
    mov     x5, #2
    DX128_ZERO_Q
    DX128_FINALIZE_EMIT_S3 x1, x2, x5, x4
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128x2_finalize_mac_arm64_sha3

/* 128X2 seal_oneshot and open_oneshot for all sizes, state in registers only. */
.macro DEFINE_128X2_AEAD_ONESHOT_S3 name, is_dec
TURKEY_ASM_FUNC \name
    ldr     x9, [sp]
    sub     sp, sp, #128                /* [sp+0..63]=d8..15, [sp+64..127]=64B pad */
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    TURKEY_ASM_ADR_LOCAL x10, TURKEY_ASM_LOCAL(ctx_d2)
    PAIR128_INIT_REGS_S3 x3, x4, x10, x11, w12
    mov     x14, x6
    mov     x15, x9
    cmp     x6, #16
    b.ne    1f
    ldr     q24, [x5]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v31
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v31, v31
    b       4f
1:
    lsr     x10, x6, #6
    PAIR128_ABS_LOOP_S3 32, 64, x5, x10
    and     x10, x6, #63
    cbz     x10, 4f
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    add     x11, sp, #64
    COPY_LT64 x11, x5, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
4:
    lsr     x10, x9, #6
    PAIR128_CRYPT_LOOP_S3 \is_dec, 32, 64, x0, x7, x10
    and     x10, x9, #63
    cbz     x10, 8f
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    add     x11, sp, #64
    COPY_LT64 x11, x7, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    and     v28.16b, v2.16b, v3.16b
    and     v29.16b, v6.16b, v7.16b
    eor3    v30.16b, v24.16b, v1.16b, v6.16b
    eor     v28.16b, v30.16b, v28.16b
    eor3    v30.16b, v26.16b, v2.16b, v5.16b
    eor     v29.16b, v30.16b, v29.16b
    str     q28, [sp, #64]
    str     q29, [sp, #96]
    and     v28.16b, v10.16b, v11.16b
    and     v29.16b, v14.16b, v15.16b
    eor3    v30.16b, v25.16b, v9.16b,  v14.16b
    eor     v28.16b, v30.16b, v28.16b
    eor3    v30.16b, v27.16b, v10.16b, v13.16b
    eor     v29.16b, v30.16b, v29.16b
    str     q28, [sp, #80]
    str     q29, [sp, #112]
  .if !\is_dec
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
  .endif
    add     x11, sp, #64
    COPY_LT64 x0, x11, x10, x12, w12
  .if \is_dec
    add     x11, sp, #64
    add     x11, x11, x10
    mov     x12, #64
    sub     x12, x12, x10
    ZERO_LT128 x11, x12
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
  .else
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
  .endif
8:
    lsl     x14, x14, #3
    lsl     x15, x15, #3
    fmov    d28, x14
    ins     v28.d[1], x15
    PAIR128_FINAL7_REGS_S3 w10
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    eor     v24.16b, v24.16b, v26.16b
    cmp     x2, #16
    b.ne    9f
    str     q24, [x1]
    b       10f
9:
    eor     v25.16b, v25.16b, v27.16b
    stp     q24, q25, [x1]
10:
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #128
    ret
TURKEY_ASM_END \name
.endm

DEFINE_128X2_AEAD_ONESHOT_S3 turkey_aegis128x2_seal_oneshot_arm64_sha3, 0
DEFINE_128X2_AEAD_ONESHOT_S3 turkey_aegis128x2_open_oneshot_arm64_sha3, 1

TURKEY_ASM_FUNC turkey_aegis128x2_mac_oneshot_arm64_sha3
    sub     sp, sp, #128                /* [sp+0..63]=d8..15, [sp+64..127]=64B pad */
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #32]
    ldp     q2, q10, [x0, #64];  ldp q3, q11, [x0, #96]
    ldp     q4, q12, [x0, #128]; ldp q5, q13, [x0, #160]
    ldp     q6, q14, [x0, #192]; ldp q7, q15, [x0, #224]
    movi    v31.16b, #0
    lsr     x10, x4, #6
    PAIR128_ABS_LOOP_S3 32, 64, x3, x10
    and     x10, x4, #63
    cbz     x10, 1f
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    add     x11, sp, #64
    COPY_LT64 x11, x3, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
1:
    lsl     x5, x4, #3
    lsl     x6, x2, #3
    fmov    d28, x5
    ins     v28.d[1], x6
    PAIR128_FINAL7_REGS_S3 w9
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    cmp     x2, #16
    b.ne    2f
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    b       3f
2:
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
3:
    mov     x5, #2
    DX128_ZERO_Q
    DX128_FINALIZE_EMIT_S3 x1, x2, x5, x6
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #128
    ret
TURKEY_ASM_END turkey_aegis128x2_mac_oneshot_arm64_sha3

/* AEGIS-128X4 functions, as two pairs of lanes */

TURKEY_ASM_FUNC turkey_aegis128x4_init_arm64_sha3
    SAVE_D8_15
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(ctx_d4)
    PAIR128_INIT_REGS_S3 x1, x2, x9, x10, w11
    stp     q0, q8,  [x0, #0];   stp q1, q9,  [x0, #64]
    stp     q2, q10, [x0, #128]; stp q3, q11, [x0, #192]
    stp     q4, q12, [x0, #256]; stp q5, q13, [x0, #320]
    stp     q6, q14, [x0, #384]; stp q7, q15, [x0, #448]
    add     x9, x9, #32
    PAIR128_INIT_REGS_S3 x1, x2, x9, x10, w11
    stp     q0, q8,  [x0, #32];  stp q1, q9,  [x0, #96]
    stp     q2, q10, [x0, #160]; stp q3, q11, [x0, #224]
    stp     q4, q12, [x0, #288]; stp q5, q13, [x0, #352]
    stp     q6, q14, [x0, #416]; stp q7, q15, [x0, #480]
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128x4_init_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128x4_absorb_arm64_sha3
    cbz     x2, 3f
    SAVE_D8_15
    movi    v31.16b, #0
    mov     x4, x0; mov x5, x1; mov x6, x2
1:
    mov     x7, #128
    cmp     x6, x7
    csel    x7, x6, x7, lo
    mov     x8, #0
2:
    add     x9,  x4, x8
    add     x10, x5, x8
    mov     x11, x7
    ldp     q0, q8,  [x9, #0];   ldp q1, q9,  [x9, #64]
    ldp     q2, q10, [x9, #128]; ldp q3, q11, [x9, #192]
    ldp     q4, q12, [x9, #256]; ldp q5, q13, [x9, #320]
    ldp     q6, q14, [x9, #384]; ldp q7, q15, [x9, #448]
    PAIR128_ABS_LOOP_S3 64, 128, x10, x11
    stp     q0, q8,  [x9, #0];   stp q1, q9,  [x9, #64]
    stp     q2, q10, [x9, #128]; stp q3, q11, [x9, #192]
    stp     q4, q12, [x9, #256]; stp q5, q13, [x9, #320]
    stp     q6, q14, [x9, #384]; stp q7, q15, [x9, #448]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    2b
    add     x5, x5, x7, lsl #7
    subs    x6, x6, x7
    b.ne    1b
    RESTORE_D8_15
3:
    ret
TURKEY_ASM_END turkey_aegis128x4_absorb_arm64_sha3

.macro DEFINE_128X4_CRYPT_S3 name, is_dec
TURKEY_ASM_FUNC \name
    cbz     x3, 3f
    SAVE_D8_15
    movi    v31.16b, #0
    mov     x4, x0; mov x5, x1; mov x6, x2; mov x7, x3
1:
    mov     x8, #128
    cmp     x7, x8
    csel    x8, x7, x8, lo
    mov     x9, #0
2:
    add     x10, x4, x9
    add     x11, x5, x9
    add     x12, x6, x9
    mov     x13, x8
    ldp     q0, q8,  [x10, #0];   ldp q1, q9,  [x10, #64]
    ldp     q2, q10, [x10, #128]; ldp q3, q11, [x10, #192]
    ldp     q4, q12, [x10, #256]; ldp q5, q13, [x10, #320]
    ldp     q6, q14, [x10, #384]; ldp q7, q15, [x10, #448]
    PAIR128_CRYPT_LOOP_S3 \is_dec, 64, 128, x11, x12, x13
    stp     q0, q8,  [x10, #0];   stp q1, q9,  [x10, #64]
    stp     q2, q10, [x10, #128]; stp q3, q11, [x10, #192]
    stp     q4, q12, [x10, #256]; stp q5, q13, [x10, #320]
    stp     q6, q14, [x10, #384]; stp q7, q15, [x10, #448]
    add     x9, x9, #32
    cmp     x9, #64
    b.lo    2b
    add     x5, x5, x8, lsl #7
    add     x6, x6, x8, lsl #7
    subs    x7, x7, x8
    b.ne    1b
    RESTORE_D8_15
3:
    ret
TURKEY_ASM_END \name
.endm

DEFINE_128X4_CRYPT_S3 turkey_aegis128x4_enc_arm64_sha3, 0
DEFINE_128X4_CRYPT_S3 turkey_aegis128x4_dec_arm64_sha3, 1

TURKEY_ASM_FUNC turkey_aegis128x4_dec_partial_arm64_sha3
    sub     sp, sp, #192                /* [sp+0..63]=d8..15, [sp+64..191]=128B pad */
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64];  stp q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]; stp q31, q31, [sp, #160]
    add     x9, sp, #64
    mov     x10, x2
    COPY_LT128 x9, x10, x3, x11, w11
    mov     x9, #0
1:
    add     x10, x0, x9
    add     x11, sp, #64
    add     x11, x11, x9
    ldr     q1, [x10, #64];  ldr q2, [x10, #128]; ldr q3, [x10, #192]
    ldr     q5, [x10, #320]; ldr q6, [x10, #384]; ldr q7, [x10, #448]
    ldr     q24, [x11, #0]
    ldr     q25, [x11, #64]
    and     v26.16b, v2.16b, v3.16b
    and     v27.16b, v6.16b, v7.16b
    eor3    v24.16b, v24.16b, v1.16b, v6.16b
    eor3    v25.16b, v25.16b, v2.16b, v5.16b
    eor     v24.16b, v24.16b, v26.16b
    eor     v25.16b, v25.16b, v27.16b
    str     q24, [x11, #0]
    str     q25, [x11, #64]
    add     x9, x9, #16
    cmp     x9, #64
    b.lo    1b
    mov     x9, x1
    add     x10, sp, #64
    COPY_LT128 x9, x10, x3, x11, w11
    add     x9, sp, #64
    add     x9, x9, x3
    mov     x10, #128
    sub     x10, x10, x3
    ZERO_LT128 x9, x10
    mov     x9, #0
2:
    add     x10, x0, x9
    add     x11, sp, #64
    add     x11, x11, x9
    ldp     q0, q8,  [x10, #0];   ldp q1, q9,  [x10, #64]
    ldp     q2, q10, [x10, #128]; ldp q3, q11, [x10, #192]
    ldp     q4, q12, [x10, #256]; ldp q5, q13, [x10, #320]
    ldp     q6, q14, [x10, #384]; ldp q7, q15, [x10, #448]
    ldp     q24, q25, [x11, #0]
    ldp     q26, q27, [x11, #64]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    stp     q0, q8,  [x10, #0];   stp q1, q9,  [x10, #64]
    stp     q2, q10, [x10, #128]; stp q3, q11, [x10, #192]
    stp     q4, q12, [x10, #256]; stp q5, q13, [x10, #320]
    stp     q6, q14, [x10, #384]; stp q7, q15, [x10, #448]
    add     x9, x9, #32
    cmp     x9, #64
    b.lo    2b
    stp     q31, q31, [sp, #64];  stp q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]; stp q31, q31, [sp, #160]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #192
    ret
TURKEY_ASM_END turkey_aegis128x4_dec_partial_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128x4_finalize_arm64_sha3
    SAVE_D8_15
    movi    v31.16b, #0
    fmov    d28, x3
    ins     v28.d[1], x4
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #64]
    ldp     q2, q10, [x0, #128]; ldp q3, q11, [x0, #192]
    ldp     q4, q12, [x0, #256]; ldp q5, q13, [x0, #320]
    ldp     q6, q14, [x0, #384]; ldp q7, q15, [x0, #448]
    PAIR128_FINAL7_REGS_S3 w9
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v29, v30
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    eor     v29.16b, v29.16b, v26.16b
    eor     v30.16b, v30.16b, v27.16b
    ldp     q0, q8,  [x0, #32];  ldp q1, q9,  [x0, #96]
    ldp     q2, q10, [x0, #160]; ldp q3, q11, [x0, #224]
    ldp     q4, q12, [x0, #288]; ldp q5, q13, [x0, #352]
    ldp     q6, q14, [x0, #416]; ldp q7, q15, [x0, #480]
    PAIR128_FINAL7_REGS_S3 w9
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    eor3    v29.16b, v29.16b, v24.16b, v26.16b
    cmp     x2, #16
    b.ne    1f
    str     q29, [x1]
    b       2f
1:
    eor3    v30.16b, v30.16b, v25.16b, v27.16b
    stp     q29, q30, [x1]
2:
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128x4_finalize_arm64_sha3

TURKEY_ASM_FUNC turkey_aegis128x4_finalize_mac_arm64_sha3
    sub     sp, sp, #128
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    movi    v31.16b, #0
    lsl     x4, x2, #3
    fmov    d28, x3
    ins     v28.d[1], x4
    ldp     q0, q8,  [x0, #32];  ldp q1, q9,  [x0, #96]
    ldp     q2, q10, [x0, #160]; ldp q3, q11, [x0, #224]
    ldp     q4, q12, [x0, #288]; ldp q5, q13, [x0, #352]
    ldp     q6, q14, [x0, #416]; ldp q7, q15, [x0, #480]
    PAIR128_FINAL7_REGS_S3 w9
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    stp     q24, q25, [sp, #64]
    stp     q26, q27, [sp, #96]
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #64]
    ldp     q2, q10, [x0, #128]; ldp q3, q11, [x0, #192]
    ldp     q4, q12, [x0, #256]; ldp q5, q13, [x0, #320]
    ldp     q6, q14, [x0, #384]; ldp q7, q15, [x0, #448]
    PAIR128_FINAL7_REGS_S3 w9
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    cmp     x2, #16
    b.ne    1f
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    ldr     q24, [sp, #64]
    ldr     q26, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    b       2f
1:
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
2:
    mov     x5, #4
    DX128_ZERO_Q
    DX128_FINALIZE_EMIT_S3 x1, x2, x5, x4
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #128
    ret
TURKEY_ASM_END turkey_aegis128x4_finalize_mac_arm64_sha3

/*
 * 128X4 seal_oneshot and open_oneshot:
 *  - up to 16 KB and no aad/out overlap: state in registers only;
 *  - otherwise: 128-block tiles with a 512B state on the stack, wiped afterwards.
 * Stack layout (752 B):
 *   [sp+0..63]    = d8..d15
 *   [sp+64..111]  = x19..x24
 *   [sp+112..239] = 128B msg_pad
 *   [sp+240..751] = 512B state on the tiled path; otherwise:
 *                   [sp+240..367] = 128B aad_pad
 *                   [sp+368..399] = 32B pair 0 tag accumulator
 *                   [sp+400..463] = 64B pair 1 ciphertext copy for decryption
 */
.macro DEFINE_128X4_AEAD_ONESHOT_S3 name, is_dec
TURKEY_ASM_FUNC \name
    ldr     x9, [sp]
    sub     sp, sp, #752
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    stp     x19, x20, [sp, #64]
    stp     x21, x22, [sp, #80]
    stp     x23, x24, [sp, #96]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x7
    mov     x23, x6
    mov     x24, x9
    orr     x10, x6, x9
    cmp     x10, #16384
    b.hi    30f
    cbz     x6, 1f
    cbz     x9, 1f
    add     x10, x5, x6
    add     x11, x0, x9
    cmp     x0, x10
    b.hs    1f
    cmp     x5, x11
    b.lo    30f
1:
    movi    v31.16b, #0
    cmp     x23, #16
    b.eq    19f
    and     x10, x23, #127
    cbz     x10, 19f
    stp     q31, q31, [sp, #240]; stp q31, q31, [sp, #272]
    stp     q31, q31, [sp, #304]; stp q31, q31, [sp, #336]
    and     x11, x23, #~127
    add     x12, x5, x11
    add     x11, sp, #240
    COPY_LT128 x11, x12, x10, x13, w13
19:
    mov     x14, #0
2:
    TURKEY_ASM_ADR_LOCAL x10, TURKEY_ASM_LOCAL(ctx_d4)
    add     x10, x10, x14
    PAIR128_INIT_REGS_S3 x3, x4, x10, x11, w12
    cmp     x23, #16
    b.ne    3f
    cbnz    x14, 29f
    ldr     q24, [x5]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v31
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v31, v31
    b       7f
29:
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v31, v31
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v31, v31
    b       7f
3:
    add     x15, x5, x14
    lsr     x10, x23, #7
    PAIR128_ABS_LOOP_S3 64, 128, x15, x10
    and     x10, x23, #127
    cbz     x10, 7f
    add     x11, sp, #240
    add     x11, x11, x14
    ldp     q24, q25, [x11, #0]
    ldp     q26, q27, [x11, #64]
    cbz     x14, 6f
    stp     q31, q31, [sp, #240]; stp q31, q31, [sp, #272]
    stp     q31, q31, [sp, #304]; stp q31, q31, [sp, #336]
6:
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
7:
    add     x0, x19, x14
    add     x7, x22, x14
    lsr     x10, x24, #7
    PAIR128_CRYPT_LOOP_S3 \is_dec, 64, 128, x0, x7, x10
    and     x10, x24, #127
    cbz     x10, 11f
    cbnz    x14, 10f
    stp     q31, q31, [sp, #112]; stp q31, q31, [sp, #144]
    stp     q31, q31, [sp, #176]; stp q31, q31, [sp, #208]
    add     x11, sp, #112
    COPY_LT128 x11, x7, x10, x12, w12
10:
    add     x11, sp, #112
    add     x11, x11, x14
    ldp     q24, q25, [x11, #0]
    ldp     q26, q27, [x11, #64]
    and     v28.16b, v2.16b, v3.16b
    and     v29.16b, v6.16b, v7.16b
    eor3    v30.16b, v24.16b, v1.16b, v6.16b
    eor     v28.16b, v30.16b, v28.16b
    eor3    v30.16b, v26.16b, v2.16b, v5.16b
    eor     v29.16b, v30.16b, v29.16b
    str     q28, [x11, #0]
    str     q29, [x11, #64]
    and     v28.16b, v10.16b, v11.16b
    and     v29.16b, v14.16b, v15.16b
    eor3    v30.16b, v25.16b, v9.16b,  v14.16b
    eor     v28.16b, v30.16b, v28.16b
    eor3    v30.16b, v27.16b, v10.16b, v13.16b
    eor     v29.16b, v30.16b, v29.16b
    str     q28, [x11, #16]
    str     q29, [x11, #80]
  .if \is_dec
    cbnz    x14, 105f
    ldp     q24, q25, [sp, #144]
    ldp     q26, q27, [sp, #208]
    stp     q24, q25, [sp, #400]
    stp     q26, q27, [sp, #432]
    add     x12, sp, #112
    add     x12, x12, x10
    mov     x13, #128
    sub     x13, x13, x10
    ZERO_LT128 x12, x13
    ldp     q24, q25, [sp, #112]
    ldp     q26, q27, [sp, #176]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    ldp     q24, q25, [sp, #400]
    ldp     q26, q27, [sp, #432]
    stp     q24, q25, [sp, #144]
    stp     q26, q27, [sp, #208]
    stp     q31, q31, [sp, #400]
    stp     q31, q31, [sp, #432]
    b       11f
105:
    add     x12, sp, #112
    add     x12, x12, x10
    mov     x13, #128
    sub     x13, x13, x10
    ZERO_LT128 x12, x13
    ldp     q24, q25, [sp, #144]
    ldp     q26, q27, [sp, #208]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    sub     x0, x0, x14
    add     x11, sp, #112
    COPY_LT128 x0, x11, x10, x12, w12
    stp     q31, q31, [sp, #112]; stp q31, q31, [sp, #144]
    stp     q31, q31, [sp, #176]; stp q31, q31, [sp, #208]
  .else
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    cbz     x14, 11f
    sub     x0, x0, x14
    add     x11, sp, #112
    COPY_LT128 x0, x11, x10, x12, w12
    stp     q31, q31, [sp, #112]; stp q31, q31, [sp, #144]
    stp     q31, q31, [sp, #176]; stp q31, q31, [sp, #208]
  .endif
11:
    lsl     x11, x23, #3
    lsl     x12, x24, #3
    fmov    d28, x11
    ins     v28.d[1], x12
    PAIR128_FINAL7_REGS_S3 w10
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x21, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x21, v26, v27
    eor     v24.16b, v24.16b, v26.16b
    eor     v25.16b, v25.16b, v27.16b
    cbnz    x14, 12f
    stp     q24, q25, [sp, #368]
    mov     x14, #32
    b       2b
12:
    ldp     q26, q27, [sp, #368]
    stp     q31, q31, [sp, #368]
    eor     v24.16b, v24.16b, v26.16b
    cmp     x21, #16
    b.ne    13f
    str     q24, [x20]
    b       14f
13:
    eor     v25.16b, v25.16b, v27.16b
    stp     q24, q25, [x20]
14:
    ldp     x23, x24, [sp, #96]
    ldp     x21, x22, [sp, #80]
    ldp     x19, x20, [sp, #64]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #752
    ret
    /* Tiled, two pairs (above 16 KB, or aad/out overlap) */
30:
    add     x15, sp, #240
    TURKEY_ASM_ADR_LOCAL x10, TURKEY_ASM_LOCAL(ctx_d4)
    PAIR128_INIT_REGS_S3 x3, x4, x10, x11, w12
    cmp     x23, #16
    b.ne    31f
    ldr     q24, [x5]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v31
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v31, v31
31:
    stp     q0, q8,  [x15, #0];   stp q1, q9,  [x15, #64]
    stp     q2, q10, [x15, #128]; stp q3, q11, [x15, #192]
    stp     q4, q12, [x15, #256]; stp q5, q13, [x15, #320]
    stp     q6, q14, [x15, #384]; stp q7, q15, [x15, #448]
    add     x10, x10, #32
    PAIR128_INIT_REGS_S3 x3, x4, x10, x11, w12
    cmp     x23, #16
    b.ne    32f
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v31, v31
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v31, v31
    mov     x6, #0
32:
    stp     q0, q8,  [x15, #32];  stp q1, q9,  [x15, #96]
    stp     q2, q10, [x15, #160]; stp q3, q11, [x15, #224]
    stp     q4, q12, [x15, #288]; stp q5, q13, [x15, #352]
    stp     q6, q14, [x15, #416]; stp q7, q15, [x15, #480]
    lsr     x3, x6, #7
    cbz     x3, 35f
33:
    mov     x7, #128
    cmp     x3, x7
    csel    x7, x3, x7, lo
    mov     x8, #0
34:
    add     x10, x15, x8
    add     x11, x5, x8
    mov     x12, x7
    ldp     q0, q8,  [x10, #0];   ldp q1, q9,  [x10, #64]
    ldp     q2, q10, [x10, #128]; ldp q3, q11, [x10, #192]
    ldp     q4, q12, [x10, #256]; ldp q5, q13, [x10, #320]
    ldp     q6, q14, [x10, #384]; ldp q7, q15, [x10, #448]
    PAIR128_ABS_LOOP_S3 64, 128, x11, x12
    stp     q0, q8,  [x10, #0];   stp q1, q9,  [x10, #64]
    stp     q2, q10, [x10, #128]; stp q3, q11, [x10, #192]
    stp     q4, q12, [x10, #256]; stp q5, q13, [x10, #320]
    stp     q6, q14, [x10, #384]; stp q7, q15, [x10, #448]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    34b
    add     x5, x5, x7, lsl #7
    subs    x3, x3, x7
    b.ne    33b
35:
    and     x10, x6, #127
    cbz     x10, 37f
    stp     q31, q31, [sp, #112]; stp q31, q31, [sp, #144]
    stp     q31, q31, [sp, #176]; stp q31, q31, [sp, #208]
    add     x11, sp, #112
    COPY_LT128 x11, x5, x10, x12, w12
    mov     x8, #0
36:
    add     x10, x15, x8
    add     x11, sp, #112
    add     x11, x11, x8
    ldp     q0, q8,  [x10, #0];   ldp q1, q9,  [x10, #64]
    ldp     q2, q10, [x10, #128]; ldp q3, q11, [x10, #192]
    ldp     q4, q12, [x10, #256]; ldp q5, q13, [x10, #320]
    ldp     q6, q14, [x10, #384]; ldp q7, q15, [x10, #448]
    ldp     q24, q25, [x11, #0]
    ldp     q26, q27, [x11, #64]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    stp     q0, q8,  [x10, #0];   stp q1, q9,  [x10, #64]
    stp     q2, q10, [x10, #128]; stp q3, q11, [x10, #192]
    stp     q4, q12, [x10, #256]; stp q5, q13, [x10, #320]
    stp     q6, q14, [x10, #384]; stp q7, q15, [x10, #448]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    36b
    stp     q31, q31, [sp, #112]; stp q31, q31, [sp, #144]
    stp     q31, q31, [sp, #176]; stp q31, q31, [sp, #208]
37:
    lsr     x3, x24, #7
    cbz     x3, 40f
38:
    mov     x7, #128
    cmp     x3, x7
    csel    x7, x3, x7, lo
    mov     x8, #0
39:
    add     x10, x15, x8
    add     x11, x19, x8
    add     x12, x22, x8
    mov     x13, x7
    ldp     q0, q8,  [x10, #0];   ldp q1, q9,  [x10, #64]
    ldp     q2, q10, [x10, #128]; ldp q3, q11, [x10, #192]
    ldp     q4, q12, [x10, #256]; ldp q5, q13, [x10, #320]
    ldp     q6, q14, [x10, #384]; ldp q7, q15, [x10, #448]
    PAIR128_CRYPT_LOOP_S3 \is_dec, 64, 128, x11, x12, x13
    stp     q0, q8,  [x10, #0];   stp q1, q9,  [x10, #64]
    stp     q2, q10, [x10, #128]; stp q3, q11, [x10, #192]
    stp     q4, q12, [x10, #256]; stp q5, q13, [x10, #320]
    stp     q6, q14, [x10, #384]; stp q7, q15, [x10, #448]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    39b
    add     x19, x19, x7, lsl #7
    add     x22, x22, x7, lsl #7
    subs    x3, x3, x7
    b.ne    38b
40:
    and     x10, x24, #127
    cbz     x10, 44f
    stp     q31, q31, [sp, #112]; stp q31, q31, [sp, #144]
    stp     q31, q31, [sp, #176]; stp q31, q31, [sp, #208]
    add     x11, sp, #112
    COPY_LT128 x11, x22, x10, x12, w12
    mov     x8, #0
41:
    add     x11, x15, x8
    add     x12, sp, #112
    add     x12, x12, x8
    ldr     q1, [x11, #64];  ldr q2, [x11, #128]; ldr q3, [x11, #192]
    ldr     q5, [x11, #320]; ldr q6, [x11, #384]; ldr q7, [x11, #448]
    ldr     q24, [x12, #0]
    ldr     q25, [x12, #64]
    and     v26.16b, v2.16b, v3.16b
    and     v27.16b, v6.16b, v7.16b
    eor3    v28.16b, v24.16b, v1.16b, v6.16b
    eor3    v29.16b, v25.16b, v2.16b, v5.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    str     q28, [x12, #0]
    str     q29, [x12, #64]
  .if !\is_dec
    ldr     q0, [x11, #0]
    ldr     q4, [x11, #256]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
    str     q0, [x11, #0];   str q1, [x11, #64];  str q2, [x11, #128]; str q3, [x11, #192]
    str     q4, [x11, #256]; str q5, [x11, #320]; str q6, [x11, #384]; str q7, [x11, #448]
  .endif
    add     x8, x8, #16
    cmp     x8, #64
    b.lo    41b
    add     x11, sp, #112
    COPY_LT128 x19, x11, x10, x12, w12
  .if \is_dec
    add     x11, sp, #112
    add     x11, x11, x10
    mov     x12, #128
    sub     x12, x12, x10
    ZERO_LT128 x11, x12
    mov     x8, #0
42:
    add     x11, x15, x8
    add     x12, sp, #112
    add     x12, x12, x8
    ldp     q0, q8,  [x11, #0];   ldp q1, q9,  [x11, #64]
    ldp     q2, q10, [x11, #128]; ldp q3, q11, [x11, #192]
    ldp     q4, q12, [x11, #256]; ldp q5, q13, [x11, #320]
    ldp     q6, q14, [x11, #384]; ldp q7, q15, [x11, #448]
    ldp     q24, q25, [x12, #0]
    ldp     q26, q27, [x12, #64]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    stp     q0, q8,  [x11, #0];   stp q1, q9,  [x11, #64]
    stp     q2, q10, [x11, #128]; stp q3, q11, [x11, #192]
    stp     q4, q12, [x11, #256]; stp q5, q13, [x11, #320]
    stp     q6, q14, [x11, #384]; stp q7, q15, [x11, #448]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    42b
  .endif
    stp     q31, q31, [sp, #112]; stp q31, q31, [sp, #144]
    stp     q31, q31, [sp, #176]; stp q31, q31, [sp, #208]
44:
    lsl     x11, x23, #3
    lsl     x12, x24, #3
    fmov    d28, x11
    ins     v28.d[1], x12
    ldp     q0, q8,  [x15, #0];   ldp q1, q9,  [x15, #64]
    ldp     q2, q10, [x15, #128]; ldp q3, q11, [x15, #192]
    ldp     q4, q12, [x15, #256]; ldp q5, q13, [x15, #320]
    ldp     q6, q14, [x15, #384]; ldp q7, q15, [x15, #448]
    PAIR128_FINAL7_REGS_S3 w10
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x21, v29, v30
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x21, v26, v27
    eor     v29.16b, v29.16b, v26.16b
    eor     v30.16b, v30.16b, v27.16b
    ldp     q0, q8,  [x15, #32];  ldp q1, q9,  [x15, #96]
    ldp     q2, q10, [x15, #160]; ldp q3, q11, [x15, #224]
    ldp     q4, q12, [x15, #288]; ldp q5, q13, [x15, #352]
    ldp     q6, q14, [x15, #416]; ldp q7, q15, [x15, #480]
    mov     x8, x15
    mov     w9, #16
45:
    stp     q31, q31, [x8], #32
    subs    w9, w9, #1
    b.ne    45b
    PAIR128_FINAL7_REGS_S3 w10
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x21, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x21, v26, v27
    eor3    v29.16b, v29.16b, v24.16b, v26.16b
    cmp     x21, #16
    b.ne    46f
    str     q29, [x20]
    b       14b
46:
    eor3    v30.16b, v30.16b, v25.16b, v27.16b
    stp     q29, q30, [x20]
    b       14b
TURKEY_ASM_END \name
.endm

DEFINE_128X4_AEAD_ONESHOT_S3 turkey_aegis128x4_seal_oneshot_arm64_sha3, 0
DEFINE_128X4_AEAD_ONESHOT_S3 turkey_aegis128x4_open_oneshot_arm64_sha3, 1

/* 128X4 mac_oneshot: state in registers up to 16 KB, tiled above. */
TURKEY_ASM_FUNC turkey_aegis128x4_mac_oneshot_arm64_sha3
    sub     sp, sp, #704
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    movi    v31.16b, #0
    cmp     x4, #16384
    b.hi    20f
    and     x10, x4, #127
    cbz     x10, 1f
    stp     q31, q31, [sp, #64];  stp q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]; stp q31, q31, [sp, #160]
    and     x11, x4, #~127
    add     x12, x3, x11
    add     x11, sp, #64
    COPY_LT128 x11, x12, x10, x13, w13
1:
    ldp     q0, q8,  [x0, #32];  ldp q1, q9,  [x0, #96]
    ldp     q2, q10, [x0, #160]; ldp q3, q11, [x0, #224]
    ldp     q4, q12, [x0, #288]; ldp q5, q13, [x0, #352]
    ldp     q6, q14, [x0, #416]; ldp q7, q15, [x0, #480]
    add     x11, x3, #32
    lsr     x12, x4, #7
    PAIR128_ABS_LOOP_S3 64, 128, x11, x12
    cbz     x10, 4f
    ldp     q24, q25, [sp, #96]
    ldp     q26, q27, [sp, #160]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
4:
    lsl     x5, x4, #3
    lsl     x6, x2, #3
    fmov    d28, x5
    ins     v28.d[1], x6
    PAIR128_FINAL7_REGS_S3 w9
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    stp     q24, q25, [sp, #192]
    stp     q26, q27, [sp, #224]
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #64]
    ldp     q2, q10, [x0, #128]; ldp q3, q11, [x0, #192]
    ldp     q4, q12, [x0, #256]; ldp q5, q13, [x0, #320]
    ldp     q6, q14, [x0, #384]; ldp q7, q15, [x0, #448]
    mov     x11, x3
    lsr     x12, x4, #7
    PAIR128_ABS_LOOP_S3 64, 128, x11, x12
    cbz     x10, 7f
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #128]
    stp     q31, q31, [sp, #64];  stp q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]; stp q31, q31, [sp, #160]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
7:
    fmov    d28, x5
    ins     v28.d[1], x6
    PAIR128_FINAL7_REGS_S3 w9
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    cmp     x2, #16
    b.ne    8f
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    ldr     q24, [sp, #192]
    ldr     q26, [sp, #224]
    stp     q31, q31, [sp, #192]
    stp     q31, q31, [sp, #224]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    b       9f
8:
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
    ldp     q24, q25, [sp, #192]
    ldp     q26, q27, [sp, #224]
    stp     q31, q31, [sp, #192]
    stp     q31, q31, [sp, #224]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
9:
    mov     x5, #4
    DX128_ZERO_Q
    DX128_FINALIZE_EMIT_S3 x1, x2, x5, x6
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #704
    ret
20:
    add     x5, sp, #192
    mov     x8, x0
    mov     x9, x5
    mov     w10, #16
21:
    ldp     q0, q1, [x8], #32
    stp     q0, q1, [x9], #32
    subs    w10, w10, #1
    b.ne    21b
    lsr     x6, x4, #7
22:
    mov     x7, #128
    cmp     x6, x7
    csel    x7, x6, x7, lo
    mov     x8, #0
23:
    add     x10, x5, x8
    add     x11, x3, x8
    mov     x12, x7
    ldp     q0, q8,  [x10, #0];   ldp q1, q9,  [x10, #64]
    ldp     q2, q10, [x10, #128]; ldp q3, q11, [x10, #192]
    ldp     q4, q12, [x10, #256]; ldp q5, q13, [x10, #320]
    ldp     q6, q14, [x10, #384]; ldp q7, q15, [x10, #448]
    PAIR128_ABS_LOOP_S3 64, 128, x11, x12
    stp     q0, q8,  [x10, #0];   stp q1, q9,  [x10, #64]
    stp     q2, q10, [x10, #128]; stp q3, q11, [x10, #192]
    stp     q4, q12, [x10, #256]; stp q5, q13, [x10, #320]
    stp     q6, q14, [x10, #384]; stp q7, q15, [x10, #448]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    23b
    add     x3, x3, x7, lsl #7
    subs    x6, x6, x7
    b.ne    22b
    and     x10, x4, #127
    cbz     x10, 25f
    stp     q31, q31, [sp, #64];  stp q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]; stp q31, q31, [sp, #160]
    add     x11, sp, #64
    COPY_LT128 x11, x3, x10, x12, w12
    mov     x8, #0
24:
    add     x11, x5, x8
    add     x12, sp, #64
    add     x12, x12, x8
    ldp     q0, q8,  [x11, #0];   ldp q1, q9,  [x11, #64]
    ldp     q2, q10, [x11, #128]; ldp q3, q11, [x11, #192]
    ldp     q4, q12, [x11, #256]; ldp q5, q13, [x11, #320]
    ldp     q6, q14, [x11, #384]; ldp q7, q15, [x11, #448]
    ldp     q24, q25, [x12, #0]
    ldp     q26, q27, [x12, #64]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP_S3 v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    stp     q0, q8,  [x11, #0];   stp q1, q9,  [x11, #64]
    stp     q2, q10, [x11, #128]; stp q3, q11, [x11, #192]
    stp     q4, q12, [x11, #256]; stp q5, q13, [x11, #320]
    stp     q6, q14, [x11, #384]; stp q7, q15, [x11, #448]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    24b
    stp     q31, q31, [sp, #64];  stp q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]; stp q31, q31, [sp, #160]
25:
    lsl     x14, x4, #3
    lsl     x6, x2, #3
    fmov    d28, x14
    ins     v28.d[1], x6
    ldp     q0, q8,  [x5, #32];  ldp q1, q9,  [x5, #96]
    ldp     q2, q10, [x5, #160]; ldp q3, q11, [x5, #224]
    ldp     q4, q12, [x5, #288]; ldp q5, q13, [x5, #352]
    ldp     q6, q14, [x5, #416]; ldp q7, q15, [x5, #480]
    PAIR128_FINAL7_REGS_S3 w9
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    stp     q24, q25, [sp, #64]
    stp     q26, q27, [sp, #96]
    ldp     q0, q8,  [x5, #0];   ldp q1, q9,  [x5, #64]
    ldp     q2, q10, [x5, #128]; ldp q3, q11, [x5, #192]
    ldp     q4, q12, [x5, #256]; ldp q5, q13, [x5, #320]
    ldp     q6, q14, [x5, #384]; ldp q7, q15, [x5, #448]
    mov     x8, x5
    mov     w9, #16
26:
    stp     q31, q31, [x8], #32
    subs    w9, w9, #1
    b.ne    26b
    fmov    d28, x14
    ins     v28.d[1], x6
    PAIR128_FINAL7_REGS_S3 w9
    LANE128_SUBTAG_S3 v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25
    LANE128_SUBTAG_S3 v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27
    cmp     x2, #16
    b.ne    27f
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    ldr     q24, [sp, #64]
    ldr     q26, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    b       9b
27:
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
    LANE128_STD_STEP_S3 v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
    b       9b
TURKEY_ASM_END turkey_aegis128x4_mac_oneshot_arm64_sha3

TURKEY_ASM_NOTES
