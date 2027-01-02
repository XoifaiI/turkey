/*
 * aegis128_arm64.S - AEGIS-128L, AEGIS-128X2 and AEGIS-128X4 (RFC 10032) for ARMv8-A with AES
 * (MIT OR Apache-2.0).
 *
 * Every aese+aesmc pair inside a loop starts on an 8-byte boundary: Oryon, Cortex-A76 and
 * Cortex-A55 only fuse the pair reliably there. The instruction counts noted at the macros
 * keep that alignment, so keep them even when editing.
 * Secret stack scratch is wiped before return.
 *
 * Register maps:
 *   DX128 (1 lane, delayed XOR: s[i] = p[i] ^ q[i]):
 *     v0..v7   = p0..p7 (renamed at each step of the 8-step unrolled loops)
 *     v8..v15  = q0..q7 (even steps), v16..v23 = q0..q7 (odd steps)
 *     v24..v31 = message/ciphertext loads, keystream and scratch
 *   2 lanes, plain state (128X2/128X4 init, finalize, small oneshot):
 *     v0..v7   = lane A s0..s7
 *     v8..v15  = lane B s0..s7
 *     v16..v23 = AES round temporaries
 *     v24..v30 = key/nonce/ctx/message/keystream temporaries
 *     v31      = zero
 */

#include "arm64_asm_abi.inc"

.arch armv8-a+aes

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

/* Copy 0 < len < 32 bytes from src to dst. Clobbers dst, src, tx, v24. */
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

/* Copy 0 < len < 64 bytes from src to dst. Clobbers dst, src, tx, v24..v25. */
.macro COPY_LT64 dst, src, len, tx, tw
    tbz     \len, #5, 100f
    ldp     q24, q25, [\src], #32
    stp     q24, q25, [\dst], #32
100:
    COPY_LT32 \dst, \src, \len, \tx, \tw
.endm

/* Copy 0 < len < 128 bytes from src to dst. Clobbers dst, src, tx, v24..v27. */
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

/* Zero 0 < len < 128 bytes at dst (v31 must be zero). Clobbers dst. */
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

/* DX128 step macros */

.macro DX128_ZERO_Q
    movi    v8.16b,  #0
    movi    v9.16b,  #0
    movi    v10.16b, #0
    movi    v11.16b, #0
    movi    v12.16b, #0
    movi    v13.16b, #0
    movi    v14.16b, #0
    movi    v15.16b, #0
.endm

/* Materialize s[i] = p[i] ^ q[i] into p0..p7. */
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

/* Rotate P=(v7,v0..v6) back to (v0..v7) and copy T=v16..v23 to Q=v8..v15. */
.macro DX128_ROTATE_BACK
    mov     v28.16b, v7.16b
    mov     v7.16b,  v6.16b
    mov     v6.16b,  v5.16b
    mov     v5.16b,  v4.16b
    mov     v4.16b,  v3.16b
    mov     v3.16b,  v2.16b
    mov     v2.16b,  v1.16b
    mov     v1.16b,  v0.16b
    mov     v0.16b,  v28.16b
    mov     v8.16b,  v16.16b
    mov     v9.16b,  v17.16b
    mov     v10.16b, v18.16b
    mov     v11.16b, v19.16b
    mov     v12.16b, v20.16b
    mov     v13.16b, v21.16b
    mov     v14.16b, v22.16b
    mov     v15.16b, v23.16b
.endm

/*
 * One DX128 update with message registers m0, m1 (26 instructions, even).
 * The m0/m1 XORs come last to leave time for the ldp that loads them.
 */
.macro DX128_STEP_MSG p0,p1,p2,p3,p4,p5,p6,p7, q0,q1,q2,q3,q4,q5,q6,q7, \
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
    eor     \t0\().16b, \p0\().16b, \q0\().16b
    eor     \t4\().16b, \p4\().16b, \q4\().16b
    FUSED_AES \p0, \q0
    FUSED_AES \p4, \q4
    eor     \t0\().16b, \t0\().16b, \m0\().16b
    eor     \t4\().16b, \t4\().16b, \m1\().16b
.endm

/* Two contiguous (stride 16) DX128 absorb steps from [src], #32 each. */
.macro DX128_ABS_PAIR16 src, p0,p1,p2,p3,p4,p5,p6,p7
    ldp     q24, q25, [\src], #32
    ldp     q26, q27, [\src], #32
    DX128_STEP_MSG \p0,\p1,\p2,\p3,\p4,\p5,\p6,\p7, \
                   v8,v9,v10,v11,v12,v13,v14,v15, \
                   v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG \p7,\p0,\p1,\p2,\p3,\p4,\p5,\p6, \
                   v16,v17,v18,v19,v20,v21,v22,v23, \
                   v8,v9,v10,v11,v12,v13,v14,v15, v26, v27
.endm

/* Eight contiguous DX128 absorb steps (returns P=v0..v7, Q=v8..v15). */
.macro DX128_ABS_8X src
    DX128_ABS_PAIR16 \src, v0,v1,v2,v3,v4,v5,v6,v7
    DX128_ABS_PAIR16 \src, v6,v7,v0,v1,v2,v3,v4,v5
    DX128_ABS_PAIR16 \src, v4,v5,v6,v7,v0,v1,v2,v3
    DX128_ABS_PAIR16 \src, v2,v3,v4,v5,v6,v7,v0,v1
.endm

/* One strided DX128 absorb step from [src+off0], [src+off1] (even instruction count). */
.macro DX128_ABS_STEP_OFF src, off0, off1, p0,p1,p2,p3,p4,p5,p6,p7, \
                          q0,q1,q2,q3,q4,q5,q6,q7, t0,t1,t2,t3,t4,t5,t6,t7
    ldr     q24, [\src, #\off0]
    ldr     q25, [\src, #\off1]
    DX128_STEP_MSG \p0,\p1,\p2,\p3,\p4,\p5,\p6,\p7, \
                   \q0,\q1,\q2,\q3,\q4,\q5,\q6,\q7, \
                   \t0,\t1,\t2,\t3,\t4,\t5,\t6,\t7, v24, v25
.endm

/* One contiguous (stride 16) DX128 encrypt step (36 instructions, even). */
.macro DX128_ENC_STEP16 dst, src, p0,p1,p2,p3,p4,p5,p6,p7, \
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
    eor     \t0\().16b, \p0\().16b, \q0\().16b
    eor     \t4\().16b, \p4\().16b, \q4\().16b
    FUSED_AES \p0, \q0
    FUSED_AES \p4, \q4
    eor     \t0\().16b, \t0\().16b, v24.16b
    eor     \t4\().16b, \t4\().16b, v25.16b
    and     v27.16b, \t6\().16b, \t7\().16b
    eor     v28.16b, \t1\().16b, \t6\().16b
    eor     v29.16b, \t2\().16b, \t5\().16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     v28.16b, v28.16b, v24.16b
    eor     v29.16b, v29.16b, v25.16b
    stp     q28, q29, [\dst], #32
.endm

/*
 * One contiguous (stride 16) DX128 decrypt step (36 instructions, even). The XORs form a
 * balanced tree and the AES of p1 and p5 starts early.
 */
.macro DX128_DEC_STEP16 dst, src, p0,p1,p2,p3,p4,p5,p6,p7, \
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
    eor     v30.16b, \p0\().16b, \q0\().16b
    FUSED_AES \p0, \q0
    eor     v31.16b, \p4\().16b, \q4\().16b
    eor     v26.16b, \t6\().16b, v26.16b
    FUSED_AES \p4, \q4
    eor     v27.16b, \t2\().16b, v27.16b
    eor     v28.16b, v24.16b, \t1\().16b
    eor     v29.16b, v25.16b, \t5\().16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     \t0\().16b, v30.16b, v28.16b
    eor     \t4\().16b, v31.16b, v29.16b
    stp     q28, q29, [\dst], #32
.endm

.macro DX128_ENC_8X dst, src
    DX128_ENC_STEP16 \dst,\src, v0,v1,v2,v3,v4,v5,v6,v7, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ENC_STEP16 \dst,\src, v7,v0,v1,v2,v3,v4,v5,v6, \
                     v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_ENC_STEP16 \dst,\src, v6,v7,v0,v1,v2,v3,v4,v5, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ENC_STEP16 \dst,\src, v5,v6,v7,v0,v1,v2,v3,v4, \
                     v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_ENC_STEP16 \dst,\src, v4,v5,v6,v7,v0,v1,v2,v3, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ENC_STEP16 \dst,\src, v3,v4,v5,v6,v7,v0,v1,v2, \
                     v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_ENC_STEP16 \dst,\src, v2,v3,v4,v5,v6,v7,v0,v1, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ENC_STEP16 \dst,\src, v1,v2,v3,v4,v5,v6,v7,v0, \
                     v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
.endm

.macro DX128_DEC_8X dst, src
    DX128_DEC_STEP16 \dst,\src, v0,v1,v2,v3,v4,v5,v6,v7, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_DEC_STEP16 \dst,\src, v7,v0,v1,v2,v3,v4,v5,v6, \
                     v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_DEC_STEP16 \dst,\src, v6,v7,v0,v1,v2,v3,v4,v5, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_DEC_STEP16 \dst,\src, v5,v6,v7,v0,v1,v2,v3,v4, \
                     v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_DEC_STEP16 \dst,\src, v4,v5,v6,v7,v0,v1,v2,v3, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_DEC_STEP16 \dst,\src, v3,v4,v5,v6,v7,v0,v1,v2, \
                     v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_DEC_STEP16 \dst,\src, v2,v3,v4,v5,v6,v7,v0,v1, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_DEC_STEP16 \dst,\src, v1,v2,v3,v4,v5,v6,v7,v0, \
                     v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
.endm

/* One strided DX128 encrypt/decrypt step at [off0], [off1] (38 instructions, even). */
.macro DX128_CRYPT_STEP_OFF is_dec, dst, src, off0, off1, p0,p1,p2,p3,p4,p5,p6,p7, \
                            q0,q1,q2,q3,q4,q5,q6,q7, t0,t1,t2,t3,t4,t5,t6,t7
.p2align 3
    ldr     q24, [\src, #\off0]
    ldr     q25, [\src, #\off1]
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
    eor     \t0\().16b, \p0\().16b, \q0\().16b
    eor     \t4\().16b, \p4\().16b, \q4\().16b
    FUSED_AES \p0, \q0
    FUSED_AES \p4, \q4
    and     v26.16b, \t2\().16b, \t3\().16b
    and     v27.16b, \t6\().16b, \t7\().16b
    eor     v26.16b, \t6\().16b, v26.16b
    eor     v27.16b, \t2\().16b, v27.16b
    eor     v28.16b, v24.16b, \t1\().16b
    eor     v29.16b, v25.16b, \t5\().16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
.if \is_dec
    eor     \t0\().16b, \t0\().16b, v28.16b
    eor     \t4\().16b, \t4\().16b, v29.16b
.else
    eor     \t0\().16b, \t0\().16b, v24.16b
    eor     \t4\().16b, \t4\().16b, v25.16b
.endif
    str     q28, [\dst, #\off0]
    str     q29, [\dst, #\off1]
.endm

/* Single DX128 step that leaves P in v0..v7 and Q in v8..v15 (for tails). */
.macro DX128_STEP_ROTATE_BACK m0, m1
    DX128_STEP_MSG v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15, \
                   v16,v17,v18,v19,v20,v21,v22,v23, \m0, \m1
    DX128_ROTATE_BACK
.endm

/* 10-round DX128 init from key=[xkey], nonce=[xnonce] -> P=v0..v7, Q=v8..v15. */
.macro DX128_INIT_REGS xkey, xnonce, xtmp
    TURKEY_ASM_ADR_LOCAL \xtmp, TURKEY_ASM_LOCAL(aegis_c0)
    ldp     q26, q27, [\xtmp]           /* v26=C0, v27=C1 */
    ldr     q25, [\xkey]                /* v25=k */
    ldr     q24, [\xnonce]              /* v24=n */
    /* Pre-shift P by +2 mod 8 so 10 steps land directly in v0..v7, Q=v8..v15. */
    eor     v2.16b, v25.16b, v24.16b    /* s0 = k^n */
    mov     v3.16b, v27.16b             /* s1 = C1 */
    mov     v4.16b, v26.16b             /* s2 = C0 */
    mov     v5.16b, v27.16b             /* s3 = C1 */
    mov     v6.16b, v2.16b              /* s4 = k^n */
    eor     v7.16b, v25.16b, v26.16b    /* s5 = k^C0 */
    eor     v0.16b, v25.16b, v27.16b    /* s6 = k^C1 */
    mov     v1.16b, v7.16b              /* s7 = k^C0 */
    DX128_ZERO_Q
    DX128_STEP_MSG v2,v3,v4,v5,v6,v7,v0,v1, v8,v9,v10,v11,v12,v13,v14,v15, \
                   v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG v1,v2,v3,v4,v5,v6,v7,v0, v16,v17,v18,v19,v20,v21,v22,v23, \
                   v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
    DX128_STEP_MSG v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15, \
                   v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG v7,v0,v1,v2,v3,v4,v5,v6, v16,v17,v18,v19,v20,v21,v22,v23, \
                   v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
    DX128_STEP_MSG v6,v7,v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13,v14,v15, \
                   v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG v5,v6,v7,v0,v1,v2,v3,v4, v16,v17,v18,v19,v20,v21,v22,v23, \
                   v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
    DX128_STEP_MSG v4,v5,v6,v7,v0,v1,v2,v3, v8,v9,v10,v11,v12,v13,v14,v15, \
                   v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG v3,v4,v5,v6,v7,v0,v1,v2, v16,v17,v18,v19,v20,v21,v22,v23, \
                   v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
    DX128_STEP_MSG v2,v3,v4,v5,v6,v7,v0,v1, v8,v9,v10,v11,v12,v13,v14,v15, \
                   v16,v17,v18,v19,v20,v21,v22,v23, v24, v25
    DX128_STEP_MSG v1,v2,v3,v4,v5,v6,v7,v0, v16,v17,v18,v19,v20,v21,v22,v23, \
                   v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
.endm

/* 7-round DX128 finalize from P=v0..v7, Q=v8..v15, emit 16B or 32B tag. */
.macro DX128_FINALIZE_EMIT xtag, xtaglen, xadbits, xmsgbits
    fmov    d24, \xadbits
    ins     v24.d[1], \xmsgbits
    eor     v25.16b, v2.16b, v10.16b
    eor     v24.16b, v24.16b, v25.16b
    DX128_STEP_MSG v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15, \
                   v16,v17,v18,v19,v20,v21,v22,v23, v24, v24
    DX128_STEP_MSG v7,v0,v1,v2,v3,v4,v5,v6, v16,v17,v18,v19,v20,v21,v22,v23, \
                   v8,v9,v10,v11,v12,v13,v14,v15, v24, v24
    DX128_STEP_MSG v6,v7,v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13,v14,v15, \
                   v16,v17,v18,v19,v20,v21,v22,v23, v24, v24
    DX128_STEP_MSG v5,v6,v7,v0,v1,v2,v3,v4, v16,v17,v18,v19,v20,v21,v22,v23, \
                   v8,v9,v10,v11,v12,v13,v14,v15, v24, v24
    DX128_STEP_MSG v4,v5,v6,v7,v0,v1,v2,v3, v8,v9,v10,v11,v12,v13,v14,v15, \
                   v16,v17,v18,v19,v20,v21,v22,v23, v24, v24
    DX128_STEP_MSG v3,v4,v5,v6,v7,v0,v1,v2, v16,v17,v18,v19,v20,v21,v22,v23, \
                   v8,v9,v10,v11,v12,v13,v14,v15, v24, v24
    DX128_STEP_MSG v2,v3,v4,v5,v6,v7,v0,v1, v8,v9,v10,v11,v12,v13,v14,v15, \
                   v16,v17,v18,v19,v20,v21,v22,v23, v24, v24
    /* Final state: P=(v1,v2,v3,v4,v5,v6,v7,v0), Q=(v16..v23) */
    DX128_COLLAPSE v1,v2,v3,v4,v5,v6,v7,v0, v16,v17,v18,v19,v20,v21,v22,v23
    eor     v24.16b, v1.16b, v2.16b
    eor     v25.16b, v3.16b, v4.16b
    eor     v26.16b, v5.16b, v6.16b
    eor     v24.16b, v24.16b, v25.16b   /* s0^s1^s2^s3 */
    cmp     \xtaglen, #16
    b.ne    120f
    eor     v26.16b, v26.16b, v7.16b    /* s4^s5^s6 */
    eor     v24.16b, v24.16b, v26.16b   /* s0..s6 */
    str     q24, [\xtag]
    b       121f
120:
    eor     v26.16b, v26.16b, v7.16b
    eor     v26.16b, v26.16b, v0.16b    /* s4^s5^s6^s7 */
    stp     q24, q26, [\xtag]
121:
.endm

/* 2-lane plain-state macros (128X2/128X4 init, finalize, finalize_mac, small oneshot) */

.macro LANE128_STD_STEP a0,a1,a2,a3,a4,a5,a6,a7, m0,m1
.p2align 3
    mov     v16.16b, \a7\().16b
    mov     v17.16b, \a0\().16b
    FUSED_AES v16, v31
    FUSED_AES v17, v31
    mov     v18.16b, \a1\().16b
    mov     v19.16b, \a2\().16b
    FUSED_AES v18, v31
    FUSED_AES v19, v31
    mov     v20.16b, \a3\().16b
    mov     v21.16b, \a4\().16b
    FUSED_AES v20, v31
    FUSED_AES v21, v31
    mov     v22.16b, \a5\().16b
    mov     v23.16b, \a6\().16b
    FUSED_AES v22, v31
    FUSED_AES v23, v31
    eor     \a0\().16b, \a0\().16b, \m0\().16b
    eor     \a4\().16b, \a4\().16b, \m1\().16b
    eor     \a0\().16b, \a0\().16b, v16.16b
    eor     \a1\().16b, \a1\().16b, v17.16b
    eor     \a2\().16b, \a2\().16b, v18.16b
    eor     \a3\().16b, \a3\().16b, v19.16b
    eor     \a4\().16b, \a4\().16b, v20.16b
    eor     \a5\().16b, \a5\().16b, v21.16b
    eor     \a6\().16b, \a6\().16b, v22.16b
    eor     \a7\().16b, \a7\().16b, v23.16b
.endm

/*
 * 2-lane 10-round init into A=v0..v7, B=v8..v15. Sets v31=zero.
 * Shares the 5 lane-invariant Round-0 AES ops (s0==s4, s1, s2, s5, s6).
 */
.macro PAIR128_INIT_REGS xkey, xnonce, xctxptr, xtmp, wcnt
    TURKEY_ASM_ADR_LOCAL \xtmp, TURKEY_ASM_LOCAL(aegis_c0)
    ldp     q28, q29, [\xtmp]           /* C0, C1 */
    ldp     q26, q27, [\xctxptr]        /* ctxA, ctxB */
    ldr     q25, [\xkey]                /* k */
    ldr     q24, [\xnonce]              /* n */
    movi    v31.16b, #0
    eor     v0.16b,  v25.16b, v24.16b   /* k^n */
    eor     v5.16b,  v25.16b, v28.16b   /* k^C0 */
    eor     v6.16b,  v25.16b, v29.16b   /* k^C1 */
    eor     v3.16b,  v29.16b, v26.16b   /* A.s3 = C1^ctxA */
    eor     v11.16b, v29.16b, v27.16b   /* B.s3 = C1^ctxB */
    eor     v7.16b,  v5.16b,  v26.16b   /* A.s7 = (k^C0)^ctxA */
    eor     v15.16b, v5.16b,  v27.16b   /* B.s7 = (k^C0)^ctxB */
.p2align 3
    mov     v17.16b, v0.16b;  mov v18.16b, v29.16b
    FUSED_AES v17, v31;       FUSED_AES v18, v31
    mov     v19.16b, v28.16b; mov v21.16b, v5.16b
    FUSED_AES v19, v31;       FUSED_AES v21, v31
    mov     v22.16b, v6.16b;  mov v16.16b, v7.16b
    FUSED_AES v22, v31;       FUSED_AES v16, v31
    mov     v20.16b, v3.16b;  mov v23.16b, v15.16b
    FUSED_AES v20, v31;       FUSED_AES v23, v31
    mov     v30.16b, v11.16b; eor v0.16b,  v25.16b, v16.16b
    FUSED_AES v30, v31
    eor     v1.16b,  v29.16b, v17.16b;  mov v9.16b,  v1.16b
    eor     v2.16b,  v28.16b, v18.16b;  mov v10.16b, v2.16b
    eor     v3.16b,  v3.16b,  v19.16b;  eor v11.16b, v11.16b, v19.16b
    eor     v4.16b,  v24.16b, v20.16b;  eor v12.16b, v24.16b, v30.16b
    eor     v5.16b,  v5.16b,  v17.16b;  mov v13.16b, v5.16b
    eor     v6.16b,  v6.16b,  v21.16b;  mov v14.16b, v6.16b
    eor     v7.16b,  v7.16b,  v22.16b;  eor v15.16b, v15.16b, v22.16b
    eor     v8.16b,  v25.16b, v23.16b
    mov     \wcnt, #9
.p2align 4
130:
    eor     v3.16b,  v3.16b,  v26.16b
    eor     v7.16b,  v7.16b,  v26.16b
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
    eor     v11.16b, v11.16b, v27.16b
    eor     v15.16b, v15.16b, v27.16b
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v24, v25
    subs    \wcnt, \wcnt, #1
    b.ne    130b
.endm

/* 2-lane 7-round finalize on A=v0..v7, B=v8..v15 with u in v28, v31=zero. */
.macro PAIR128_FINAL7_REGS wcnt
    eor     v24.16b, v2.16b,  v28.16b
    eor     v25.16b, v10.16b, v28.16b
    mov     \wcnt, #7
.p2align 4
135:
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v24
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v25
    subs    \wcnt, \wcnt, #1
    b.ne    135b
.endm

/* Compute 16B or 32B subtag from lane s0..s7 into (out0, out1). */
.macro LANE128_SUBTAG s0,s1,s2,s3,s4,s5,s6,s7, xtaglen, out0, out1, t0
    eor     \out0\().16b, \s0\().16b, \s1\().16b
    eor     \t0\().16b,   \s2\().16b, \s3\().16b
    eor     \out1\().16b, \s4\().16b, \s5\().16b
    eor     \out0\().16b, \out0\().16b, \t0\().16b
    eor     \out1\().16b, \out1\().16b, \s6\().16b
    cmp     \xtaglen, #16
    b.ne    138f
    eor     \out0\().16b, \out0\().16b, \out1\().16b
    b       139f
138:
    eor     \out1\().16b, \out1\().16b, \s7\().16b
139:
.endm

/* AEGIS-128L functions */

TURKEY_ASM_FUNC turkey_aegis128l_init_arm64
    SAVE_D8_15
    DX128_INIT_REGS x1, x2, x9
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    stp     q6, q7, [x0, #96]
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128l_init_arm64

TURKEY_ASM_FUNC turkey_aegis128l_absorb_arm64
    cbz     x2, .L128l_abs_ret
    SAVE_D8_15
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96]
    DX128_ZERO_Q
    cmp     x2, #8
    b.lo    .L128l_abs_tail
.p2align 6
.L128l_abs_8:
    DX128_ABS_8X x1
    sub     x2, x2, #8
    cmp     x2, #8
    b.hs    .L128l_abs_8
.L128l_abs_tail:
    cbz     x2, .L128l_abs_done
.L128l_abs_1:
    ldp     q24, q25, [x1], #32
    DX128_STEP_ROTATE_BACK v24, v25
    subs    x2, x2, #1
    b.ne    .L128l_abs_1
.L128l_abs_done:
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    stp     q6, q7, [x0, #96]
    RESTORE_D8_15
.L128l_abs_ret:
    ret
TURKEY_ASM_END turkey_aegis128l_absorb_arm64

TURKEY_ASM_FUNC turkey_aegis128l_enc_arm64
    cbz     x3, .L128l_enc_ret
    SAVE_D8_15
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96]
    DX128_ZERO_Q
    cmp     x3, #8
    b.lo    .L128l_enc_tail
.p2align 6
.L128l_enc_8:
    DX128_ENC_8X x1, x2
    sub     x3, x3, #8
    cmp     x3, #8
    b.hs    .L128l_enc_8
.L128l_enc_tail:
    cbz     x3, .L128l_enc_done
.L128l_enc_1:
    DX128_ENC_STEP16 x1, x2, v0,v1,v2,v3,v4,v5,v6,v7, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ROTATE_BACK
    subs    x3, x3, #1
    b.ne    .L128l_enc_1
.L128l_enc_done:
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    stp     q6, q7, [x0, #96]
    RESTORE_D8_15
.L128l_enc_ret:
    ret
TURKEY_ASM_END turkey_aegis128l_enc_arm64

TURKEY_ASM_FUNC turkey_aegis128l_dec_arm64
    cbz     x3, .L128l_dec_ret
    SAVE_D8_15
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96]
    DX128_ZERO_Q
    cmp     x3, #8
    b.lo    .L128l_dec_tail
.p2align 6
.L128l_dec_8:
    DX128_DEC_8X x1, x2
    sub     x3, x3, #8
    cmp     x3, #8
    b.hs    .L128l_dec_8
.L128l_dec_tail:
    cbz     x3, .L128l_dec_done
.L128l_dec_1:
    DX128_DEC_STEP16 x1, x2, v0,v1,v2,v3,v4,v5,v6,v7, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ROTATE_BACK
    subs    x3, x3, #1
    b.ne    .L128l_dec_1
.L128l_dec_done:
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    stp     q6, q7, [x0, #96]
    RESTORE_D8_15
.L128l_dec_ret:
    ret
TURKEY_ASM_END turkey_aegis128l_dec_arm64

/* turkey_aegis128l_dec_partial_arm64(st, pt, ct, len); does not use d8..d15. */
TURKEY_ASM_FUNC turkey_aegis128l_dec_partial_arm64
    sub     sp, sp, #32
    movi    v31.16b, #0
    stp     q31, q31, [sp]
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96]
    mov     x9, sp
    mov     x10, x2
    COPY_LT32 x9, x10, x3, x11, w11
    ldp     q24, q25, [sp]
    and     v26.16b, v2.16b, v3.16b
    and     v27.16b, v6.16b, v7.16b
    eor     v28.16b, v1.16b, v6.16b
    eor     v29.16b, v2.16b, v5.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     v24.16b, v24.16b, v28.16b
    eor     v25.16b, v25.16b, v29.16b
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
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    stp     q6, q7, [x0, #96]
    add     sp, sp, #32
    ret
TURKEY_ASM_END turkey_aegis128l_dec_partial_arm64

TURKEY_ASM_FUNC turkey_aegis128l_finalize_arm64
    SAVE_D8_15
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96]
    DX128_ZERO_Q
    DX128_FINALIZE_EMIT x1, x2, x3, x4
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128l_finalize_arm64

TURKEY_ASM_FUNC turkey_aegis128l_finalize_mac_arm64
    lsl     x4, x2, #3
    b       TURKEY_ASM_SYM(turkey_aegis128l_finalize_arm64)
TURKEY_ASM_END turkey_aegis128l_finalize_mac_arm64

/*
 * AEGIS-128L seal_oneshot for all sizes. The state stays in registers; the stack holds only a
 * 32 B pad.
 * Args: x0=ct, x1=tag, x2=tag_len, x3=key, x4=nonce, x5=aad, x6=aad_len,
 *       x7=pt, [sp]=pt_len
 */
TURKEY_ASM_FUNC turkey_aegis128l_seal_oneshot_arm64
    ldr     x9, [sp]
    sub     sp, sp, #96                 /* [sp+0..63]=d8..15, [sp+64..95]=32B pad */
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    DX128_INIT_REGS x3, x4, x10
    mov     x14, x6
    mov     x15, x9
    cmp     x6, #16
    b.ne    .L128ls_aad_gen
    ldr     q24, [x5]
    movi    v25.16b, #0
    DX128_STEP_ROTATE_BACK v24, v25
    b       .L128ls_msg
.L128ls_aad_gen:
    lsr     x10, x6, #5
    cmp     x10, #8
    b.lo    .L128ls_aad_1
.p2align 6
.L128ls_aad_8:
    DX128_ABS_8X x5
    sub     x10, x10, #8
    cmp     x10, #8
    b.hs    .L128ls_aad_8
.L128ls_aad_1:
    cbz     x10, .L128ls_aad_rem
.L128ls_aad_1lp:
    ldp     q24, q25, [x5], #32
    DX128_STEP_ROTATE_BACK v24, v25
    subs    x10, x10, #1
    b.ne    .L128ls_aad_1lp
.L128ls_aad_rem:
    and     x10, x6, #31
    cbz     x10, .L128ls_msg
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
    add     x11, sp, #64
    COPY_LT32 x11, x5, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    stp     q31, q31, [sp, #64]
    DX128_STEP_ROTATE_BACK v24, v25
.L128ls_msg:
    lsr     x10, x9, #5
    cmp     x10, #8
    b.lo    .L128ls_msg_1
.p2align 6
.L128ls_msg_8:
    DX128_ENC_8X x0, x7
    sub     x10, x10, #8
    cmp     x10, #8
    b.hs    .L128ls_msg_8
.L128ls_msg_1:
    cbz     x10, .L128ls_msg_rem
.L128ls_msg_1lp:
    DX128_ENC_STEP16 x0, x7, v0,v1,v2,v3,v4,v5,v6,v7, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ROTATE_BACK
    subs    x10, x10, #1
    b.ne    .L128ls_msg_1lp
.L128ls_msg_rem:
    and     x10, x9, #31
    cbz     x10, .L128ls_fin
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
    add     x11, sp, #64
    mov     x12, x7
    COPY_LT32 x11, x12, x10, x13, w13
    add     x11, sp, #64
    add     x12, sp, #64
    DX128_ENC_STEP16 x11, x12, v0,v1,v2,v3,v4,v5,v6,v7, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ROTATE_BACK
    add     x11, sp, #64
    COPY_LT32 x0, x11, x10, x13, w13
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
.L128ls_fin:
    lsl     x14, x14, #3
    lsl     x15, x15, #3
    DX128_FINALIZE_EMIT x1, x2, x14, x15
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #96
    ret
TURKEY_ASM_END turkey_aegis128l_seal_oneshot_arm64

TURKEY_ASM_FUNC turkey_aegis128l_open_oneshot_arm64
    ldr     x9, [sp]
    sub     sp, sp, #96
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    DX128_INIT_REGS x3, x4, x10
    mov     x14, x6
    mov     x15, x9
    cmp     x6, #16
    b.ne    .L128lo_aad_gen
    ldr     q24, [x5]
    movi    v25.16b, #0
    DX128_STEP_ROTATE_BACK v24, v25
    b       .L128lo_msg
.L128lo_aad_gen:
    lsr     x10, x6, #5
    cmp     x10, #8
    b.lo    .L128lo_aad_1
.p2align 6
.L128lo_aad_8:
    DX128_ABS_8X x5
    sub     x10, x10, #8
    cmp     x10, #8
    b.hs    .L128lo_aad_8
.L128lo_aad_1:
    cbz     x10, .L128lo_aad_rem
.L128lo_aad_1lp:
    ldp     q24, q25, [x5], #32
    DX128_STEP_ROTATE_BACK v24, v25
    subs    x10, x10, #1
    b.ne    .L128lo_aad_1lp
.L128lo_aad_rem:
    and     x10, x6, #31
    cbz     x10, .L128lo_msg
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
    add     x11, sp, #64
    COPY_LT32 x11, x5, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    stp     q31, q31, [sp, #64]
    DX128_STEP_ROTATE_BACK v24, v25
.L128lo_msg:
    lsr     x10, x9, #5
    cmp     x10, #8
    b.lo    .L128lo_msg_1
.p2align 6
.L128lo_msg_8:
    DX128_DEC_8X x0, x7
    sub     x10, x10, #8
    cmp     x10, #8
    b.hs    .L128lo_msg_8
.L128lo_msg_1:
    cbz     x10, .L128lo_msg_rem
.L128lo_msg_1lp:
    DX128_DEC_STEP16 x0, x7, v0,v1,v2,v3,v4,v5,v6,v7, \
                     v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ROTATE_BACK
    subs    x10, x10, #1
    b.ne    .L128lo_msg_1lp
.L128lo_msg_rem:
    and     x10, x9, #31
    cbz     x10, .L128lo_fin
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
    add     x11, sp, #64
    mov     x12, x7
    COPY_LT32 x11, x12, x10, x13, w13
    eor     v17.16b, v1.16b, v9.16b
    eor     v18.16b, v2.16b, v10.16b
    eor     v19.16b, v3.16b, v11.16b
    eor     v21.16b, v5.16b, v13.16b
    eor     v22.16b, v6.16b, v14.16b
    eor     v23.16b, v7.16b, v15.16b
    ldp     q24, q25, [sp, #64]
    and     v26.16b, v18.16b, v19.16b
    and     v27.16b, v22.16b, v23.16b
    eor     v28.16b, v17.16b, v22.16b
    eor     v29.16b, v18.16b, v21.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     v24.16b, v24.16b, v28.16b
    eor     v25.16b, v25.16b, v29.16b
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
    DX128_STEP_ROTATE_BACK v24, v25
.L128lo_fin:
    lsl     x14, x14, #3
    lsl     x15, x15, #3
    DX128_FINALIZE_EMIT x1, x2, x14, x15
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #96
    ret
TURKEY_ASM_END turkey_aegis128l_open_oneshot_arm64

TURKEY_ASM_FUNC turkey_aegis128l_mac_oneshot_arm64
    sub     sp, sp, #96
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    ldp     q6, q7, [x0, #96]
    DX128_ZERO_Q
    lsr     x10, x4, #5
    cmp     x10, #8
    b.lo    .L128lm_1
.p2align 6
.L128lm_8:
    DX128_ABS_8X x3
    sub     x10, x10, #8
    cmp     x10, #8
    b.hs    .L128lm_8
.L128lm_1:
    cbz     x10, .L128lm_rem
.L128lm_1lp:
    ldp     q24, q25, [x3], #32
    DX128_STEP_ROTATE_BACK v24, v25
    subs    x10, x10, #1
    b.ne    .L128lm_1lp
.L128lm_rem:
    and     x10, x4, #31
    cbz     x10, .L128lm_fin
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
    add     x11, sp, #64
    COPY_LT32 x11, x3, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    stp     q31, q31, [sp, #64]
    DX128_STEP_ROTATE_BACK v24, v25
.L128lm_fin:
    lsl     x14, x4, #3
    lsl     x15, x2, #3
    DX128_FINALIZE_EMIT x1, x2, x14, x15
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #96
    ret
TURKEY_ASM_END turkey_aegis128l_mac_oneshot_arm64

/*
 * Strided DX128 tile loops for AEGIS-128X2 (stride 32, rate 64) and AEGIS-128X4 (stride 64,
 * rate 128)
 */

.macro DX128_STRIDE_LOAD xbase, stride
    ldr     q0, [\xbase, #(0 * \stride)]
    ldr     q1, [\xbase, #(1 * \stride)]
    ldr     q2, [\xbase, #(2 * \stride)]
    ldr     q3, [\xbase, #(3 * \stride)]
    ldr     q4, [\xbase, #(4 * \stride)]
    ldr     q5, [\xbase, #(5 * \stride)]
    ldr     q6, [\xbase, #(6 * \stride)]
    ldr     q7, [\xbase, #(7 * \stride)]
.endm

.macro DX128_STRIDE_STORE xbase, stride
    str     q0, [\xbase, #(0 * \stride)]
    str     q1, [\xbase, #(1 * \stride)]
    str     q2, [\xbase, #(2 * \stride)]
    str     q3, [\xbase, #(3 * \stride)]
    str     q4, [\xbase, #(4 * \stride)]
    str     q5, [\xbase, #(5 * \stride)]
    str     q6, [\xbase, #(6 * \stride)]
    str     q7, [\xbase, #(7 * \stride)]
.endm

.macro DX128_LANE_ABS_LOOP stride, rate, xin, xcnt
    cmp     \xcnt, #8
    b.lo    151f
.p2align 6
150:
    DX128_ABS_STEP_OFF \xin, (0*\rate), (0*\rate+\stride), v0,v1,v2,v3,v4,v5,v6,v7, \
                       v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ABS_STEP_OFF \xin, (1*\rate), (1*\rate+\stride), v7,v0,v1,v2,v3,v4,v5,v6, \
                       v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_ABS_STEP_OFF \xin, (2*\rate), (2*\rate+\stride), v6,v7,v0,v1,v2,v3,v4,v5, \
                       v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ABS_STEP_OFF \xin, (3*\rate), (3*\rate+\stride), v5,v6,v7,v0,v1,v2,v3,v4, \
                       v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_ABS_STEP_OFF \xin, (4*\rate), (4*\rate+\stride), v4,v5,v6,v7,v0,v1,v2,v3, \
                       v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ABS_STEP_OFF \xin, (5*\rate), (5*\rate+\stride), v3,v4,v5,v6,v7,v0,v1,v2, \
                       v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_ABS_STEP_OFF \xin, (6*\rate), (6*\rate+\stride), v2,v3,v4,v5,v6,v7,v0,v1, \
                       v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_ABS_STEP_OFF \xin, (7*\rate), (7*\rate+\stride), v1,v2,v3,v4,v5,v6,v7,v0, \
                       v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    add     \xin, \xin, #(8 * \rate)
    sub     \xcnt, \xcnt, #8
    cmp     \xcnt, #8
    b.hs    150b
151:
    cbz     \xcnt, 153f
152:
    ldr     q24, [\xin, #0]
    ldr     q25, [\xin, #\stride]
    add     \xin, \xin, #\rate
    DX128_STEP_ROTATE_BACK v24, v25
    subs    \xcnt, \xcnt, #1
    b.ne    152b
153:
.endm

.macro DX128_LANE_CRYPT_LOOP is_dec, stride, rate, xdst, xsrc, xcnt
    cmp     \xcnt, #8
    b.lo    161f
.p2align 6
160:
    DX128_CRYPT_STEP_OFF \is_dec,\xdst,\xsrc,(0*\rate),(0*\rate+\stride), v0,v1,v2,v3,v4,v5,v6,v7, \
                         v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_CRYPT_STEP_OFF \is_dec,\xdst,\xsrc,(1*\rate),(1*\rate+\stride), v7,v0,v1,v2,v3,v4,v5,v6, \
                         v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_CRYPT_STEP_OFF \is_dec,\xdst,\xsrc,(2*\rate),(2*\rate+\stride), v6,v7,v0,v1,v2,v3,v4,v5, \
                         v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_CRYPT_STEP_OFF \is_dec,\xdst,\xsrc,(3*\rate),(3*\rate+\stride), v5,v6,v7,v0,v1,v2,v3,v4, \
                         v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_CRYPT_STEP_OFF \is_dec,\xdst,\xsrc,(4*\rate),(4*\rate+\stride), v4,v5,v6,v7,v0,v1,v2,v3, \
                         v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_CRYPT_STEP_OFF \is_dec,\xdst,\xsrc,(5*\rate),(5*\rate+\stride), v3,v4,v5,v6,v7,v0,v1,v2, \
                         v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_CRYPT_STEP_OFF \is_dec,\xdst,\xsrc,(6*\rate),(6*\rate+\stride), v2,v3,v4,v5,v6,v7,v0,v1, \
                         v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    DX128_CRYPT_STEP_OFF \is_dec,\xdst,\xsrc,(7*\rate),(7*\rate+\stride), v1,v2,v3,v4,v5,v6,v7,v0, \
                         v16,v17,v18,v19,v20,v21,v22,v23, v8,v9,v10,v11,v12,v13,v14,v15
    add     \xdst, \xdst, #(8 * \rate)
    add     \xsrc, \xsrc, #(8 * \rate)
    sub     \xcnt, \xcnt, #8
    cmp     \xcnt, #8
    b.hs    160b
161:
    cbz     \xcnt, 163f
162:
    DX128_CRYPT_STEP_OFF \is_dec,\xdst,\xsrc, 0, \stride, v0,v1,v2,v3,v4,v5,v6,v7, \
                         v8,v9,v10,v11,v12,v13,v14,v15, v16,v17,v18,v19,v20,v21,v22,v23
    add     \xdst, \xdst, #\rate
    add     \xsrc, \xsrc, #\rate
    DX128_ROTATE_BACK
    subs    \xcnt, \xcnt, #1
    b.ne    162b
163:
.endm

/* AEGIS-128X2 functions */

TURKEY_ASM_FUNC turkey_aegis128x2_init_arm64
    SAVE_D8_15
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(ctx_d2)
    PAIR128_INIT_REGS x1, x2, x9, x10, w11
    stp     q0, q8,  [x0, #0]
    stp     q1, q9,  [x0, #32]
    stp     q2, q10, [x0, #64]
    stp     q3, q11, [x0, #96]
    stp     q4, q12, [x0, #128]
    stp     q5, q13, [x0, #160]
    stp     q6, q14, [x0, #192]
    stp     q7, q15, [x0, #224]
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128x2_init_arm64

TURKEY_ASM_FUNC turkey_aegis128x2_absorb_arm64
    cbz     x2, .L128x2_abs_ret
    SAVE_D8_15
    mov     x4, x0
    mov     x5, x1
    mov     x6, x2
.L128x2_abs_tile:
    mov     x7, #256
    cmp     x6, x7
    csel    x7, x6, x7, lo
    mov     x9, #0
.L128x2_abs_lane:
    add     x10, x4, x9
    add     x11, x5, x9
    mov     x12, x7
    DX128_STRIDE_LOAD x10, 32
    DX128_ZERO_Q
    DX128_LANE_ABS_LOOP 32, 64, x11, x12
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 32
    add     x9, x9, #16
    cmp     x9, #32
    b.lo    .L128x2_abs_lane
    add     x5, x5, x7, lsl #6
    subs    x6, x6, x7
    b.ne    .L128x2_abs_tile
    RESTORE_D8_15
.L128x2_abs_ret:
    ret
TURKEY_ASM_END turkey_aegis128x2_absorb_arm64

TURKEY_ASM_FUNC turkey_aegis128x2_enc_arm64
    cbz     x3, .L128x2_enc_ret
    SAVE_D8_15
    mov     x4, x0; mov x5, x1; mov x6, x2; mov x7, x3
.L128x2_enc_tile:
    mov     x8, #256
    cmp     x7, x8
    csel    x8, x7, x8, lo
    mov     x9, #0
.L128x2_enc_lane:
    add     x10, x4, x9
    add     x11, x5, x9
    add     x12, x6, x9
    mov     x13, x8
    DX128_STRIDE_LOAD x10, 32
    DX128_ZERO_Q
    DX128_LANE_CRYPT_LOOP 0, 32, 64, x11, x12, x13
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 32
    add     x9, x9, #16
    cmp     x9, #32
    b.lo    .L128x2_enc_lane
    add     x5, x5, x8, lsl #6
    add     x6, x6, x8, lsl #6
    subs    x7, x7, x8
    b.ne    .L128x2_enc_tile
    RESTORE_D8_15
.L128x2_enc_ret:
    ret
TURKEY_ASM_END turkey_aegis128x2_enc_arm64

TURKEY_ASM_FUNC turkey_aegis128x2_dec_arm64
    cbz     x3, .L128x2_dec_ret
    SAVE_D8_15
    mov     x4, x0; mov x5, x1; mov x6, x2; mov x7, x3
.L128x2_dec_tile:
    mov     x8, #256
    cmp     x7, x8
    csel    x8, x7, x8, lo
    mov     x9, #0
.L128x2_dec_lane:
    add     x10, x4, x9
    add     x11, x5, x9
    add     x12, x6, x9
    mov     x13, x8
    DX128_STRIDE_LOAD x10, 32
    DX128_ZERO_Q
    DX128_LANE_CRYPT_LOOP 1, 32, 64, x11, x12, x13
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 32
    add     x9, x9, #16
    cmp     x9, #32
    b.lo    .L128x2_dec_lane
    add     x5, x5, x8, lsl #6
    add     x6, x6, x8, lsl #6
    subs    x7, x7, x8
    b.ne    .L128x2_dec_tile
    RESTORE_D8_15
.L128x2_dec_ret:
    ret
TURKEY_ASM_END turkey_aegis128x2_dec_arm64

TURKEY_ASM_FUNC turkey_aegis128x2_dec_partial_arm64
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
    eor     v30.16b, v1.16b, v6.16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v24.16b, v24.16b, v30.16b
    eor     v30.16b, v2.16b, v5.16b
    eor     v30.16b, v30.16b, v29.16b
    eor     v26.16b, v26.16b, v30.16b
    and     v28.16b, v10.16b, v11.16b
    and     v29.16b, v14.16b, v15.16b
    eor     v30.16b, v9.16b,  v14.16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v25.16b, v25.16b, v30.16b
    eor     v30.16b, v10.16b, v13.16b
    eor     v30.16b, v30.16b, v29.16b
    eor     v27.16b, v27.16b, v30.16b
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
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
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
TURKEY_ASM_END turkey_aegis128x2_dec_partial_arm64

TURKEY_ASM_FUNC turkey_aegis128x2_finalize_arm64
    SAVE_D8_15
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #32]
    ldp     q2, q10, [x0, #64];  ldp q3, q11, [x0, #96]
    ldp     q4, q12, [x0, #128]; ldp q5, q13, [x0, #160]
    ldp     q6, q14, [x0, #192]; ldp q7, q15, [x0, #224]
    movi    v31.16b, #0
    fmov    d28, x3
    ins     v28.d[1], x4
    PAIR128_FINAL7_REGS w9
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25, v28
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v28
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
TURKEY_ASM_END turkey_aegis128x2_finalize_arm64

/* 2-lane finalize_mac for 128X2, state in registers only. */
TURKEY_ASM_FUNC turkey_aegis128x2_finalize_mac_arm64
    SAVE_D8_15
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #32]
    ldp     q2, q10, [x0, #64];  ldp q3, q11, [x0, #96]
    ldp     q4, q12, [x0, #128]; ldp q5, q13, [x0, #160]
    ldp     q6, q14, [x0, #192]; ldp q7, q15, [x0, #224]
    movi    v31.16b, #0
    lsl     x4, x2, #3
    fmov    d28, x3
    ins     v28.d[1], x4
    PAIR128_FINAL7_REGS w9
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25, v28
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v28
    cmp     x2, #16
    b.ne    1f
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    b       2f
1:
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
2:
    mov     x5, #2
    DX128_ZERO_Q
    DX128_FINALIZE_EMIT x1, x2, x5, x4
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128x2_finalize_mac_arm64

/*
 * 128X2 seal_oneshot / open_oneshot. Up to 1024 B the state stays in registers; above that it is
 * on the stack and the lanes are processed in tiles.
 * Stack layout (416 B):
 *   [sp+0..63]    = d8..d15
 *   [sp+64..95]   = x19..x22 (saved only on the bulk path)
 *   [sp+96..159]  = 64B partial pad
 *   [sp+160..415] = 256B state (used and wiped only on the bulk path)
 */
.macro DEFINE_128X2_AEAD_ONESHOT name, is_dec
TURKEY_ASM_FUNC \name
    ldr     x9, [sp]
    sub     sp, sp, #416
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    TURKEY_ASM_ADR_LOCAL x10, TURKEY_ASM_LOCAL(ctx_d2)
    PAIR128_INIT_REGS x3, x4, x10, x11, w12
    orr     x10, x6, x9
    cmp     x10, #1024
    b.hi    20f
    /* Up to 1024 B: 2 lanes in registers */
    mov     x14, x6
    mov     x15, x9
    cmp     x6, #16
    b.ne    1f
    ldr     q24, [x5]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v31
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v31, v31
    b       5f
1:
    lsr     x10, x6, #6
    cbz     x10, 3f
2:
    ldp     q24, q25, [x5, #0]
    ldp     q26, q27, [x5, #32]
    add     x5, x5, #64
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    subs    x10, x10, #1
    b.ne    2b
3:
    and     x10, x6, #63
    cbz     x10, 5f
    stp     q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]
    add     x11, sp, #96
    COPY_LT64 x11, x5, x10, x12, w12
    ldp     q24, q25, [sp, #96]
    ldp     q26, q27, [sp, #128]
    stp     q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
5:
    lsr     x10, x9, #6
    cbz     x10, 7f
6:
    ldp     q24, q25, [x7, #0]
    ldp     q26, q27, [x7, #32]
    add     x7, x7, #64
    and     v28.16b, v2.16b, v3.16b
    and     v29.16b, v6.16b, v7.16b
    eor     v30.16b, v1.16b, v6.16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v28.16b, v24.16b, v30.16b
    eor     v30.16b, v2.16b, v5.16b
    eor     v30.16b, v30.16b, v29.16b
    eor     v29.16b, v26.16b, v30.16b
    str     q28, [x0, #0]
    str     q29, [x0, #32]
  .if \is_dec
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v28, v29
  .else
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
  .endif
    and     v28.16b, v10.16b, v11.16b
    and     v29.16b, v14.16b, v15.16b
    eor     v30.16b, v9.16b,  v14.16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v28.16b, v25.16b, v30.16b
    eor     v30.16b, v10.16b, v13.16b
    eor     v30.16b, v30.16b, v29.16b
    eor     v29.16b, v27.16b, v30.16b
    str     q28, [x0, #16]
    str     q29, [x0, #48]
    add     x0, x0, #64
  .if \is_dec
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v28, v29
  .else
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
  .endif
    subs    x10, x10, #1
    b.ne    6b
7:
    and     x10, x9, #63
    cbz     x10, 9f
    stp     q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]
    add     x11, sp, #96
    COPY_LT64 x11, x7, x10, x12, w12
    ldp     q24, q25, [sp, #96]
    ldp     q26, q27, [sp, #128]
    and     v28.16b, v2.16b, v3.16b
    and     v29.16b, v6.16b, v7.16b
    eor     v30.16b, v1.16b, v6.16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v28.16b, v24.16b, v30.16b
    eor     v30.16b, v2.16b, v5.16b
    eor     v30.16b, v30.16b, v29.16b
    eor     v29.16b, v26.16b, v30.16b
    str     q28, [sp, #96]
    str     q29, [sp, #128]
    and     v28.16b, v10.16b, v11.16b
    and     v29.16b, v14.16b, v15.16b
    eor     v30.16b, v9.16b,  v14.16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v28.16b, v25.16b, v30.16b
    eor     v30.16b, v10.16b, v13.16b
    eor     v30.16b, v30.16b, v29.16b
    eor     v29.16b, v27.16b, v30.16b
    str     q28, [sp, #112]
    str     q29, [sp, #144]
  .if !\is_dec
    /* Update the state with the original pt before COPY_LT64 clobbers v24..v25. */
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
  .endif
    add     x11, sp, #96
    COPY_LT64 x0, x11, x10, x12, w12
  .if \is_dec
    add     x11, sp, #96
    add     x11, x11, x10
    mov     x12, #64
    sub     x12, x12, x10
    ZERO_LT128 x11, x12
    ldp     q24, q25, [sp, #96]
    ldp     q26, q27, [sp, #128]
    stp     q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
  .else
    stp     q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]
  .endif
9:
    lsl     x14, x14, #3
    lsl     x15, x15, #3
    fmov    d28, x14
    ins     v28.d[1], x15
    PAIR128_FINAL7_REGS w10
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25, v28
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v28
    eor     v24.16b, v24.16b, v26.16b
    cmp     x2, #16
    b.ne    10f
    str     q24, [x1]
    b       11f
10:
    eor     v25.16b, v25.16b, v27.16b
    stp     q24, q25, [x1]
11:
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #416
    ret
    /* Above 1024 B: tiled DX128 */
20:
    stp     x19, x20, [sp, #64]
    stp     x21, x22, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x7
    mov     x14, x6
    mov     x15, x9
    cmp     x6, #16
    b.ne    21f
    ldr     q24, [x5]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v31
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v31, v31
    mov     x6, #0
21:
    add     x4, sp, #160                /* 256B st */
    stp     q0, q8,  [x4, #0];   stp q1, q9,  [x4, #32]
    stp     q2, q10, [x4, #64];  stp q3, q11, [x4, #96]
    stp     q4, q12, [x4, #128]; stp q5, q13, [x4, #160]
    stp     q6, q14, [x4, #192]; stp q7, q15, [x4, #224]
    lsr     x3, x6, #6
    cbz     x3, 24f
22:
    mov     x7, #256
    cmp     x3, x7
    csel    x7, x3, x7, lo
    mov     x8, #0
23:
    add     x10, x4, x8
    add     x11, x5, x8
    mov     x12, x7
    DX128_STRIDE_LOAD x10, 32
    DX128_ZERO_Q
    DX128_LANE_ABS_LOOP 32, 64, x11, x12
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 32
    add     x8, x8, #16
    cmp     x8, #32
    b.lo    23b
    add     x5, x5, x7, lsl #6
    subs    x3, x3, x7
    b.ne    22b
24:
    and     x10, x6, #63
    cbz     x10, 25f
    movi    v31.16b, #0
    stp     q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]
    add     x11, sp, #96
    COPY_LT64 x11, x5, x10, x12, w12
    ldp     q0, q8,  [x4, #0];   ldp q1, q9,  [x4, #32]
    ldp     q2, q10, [x4, #64];  ldp q3, q11, [x4, #96]
    ldp     q4, q12, [x4, #128]; ldp q5, q13, [x4, #160]
    ldp     q6, q14, [x4, #192]; ldp q7, q15, [x4, #224]
    ldp     q24, q25, [sp, #96]
    ldp     q26, q27, [sp, #128]
    stp     q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    stp     q0, q8,  [x4, #0];   stp q1, q9,  [x4, #32]
    stp     q2, q10, [x4, #64];  stp q3, q11, [x4, #96]
    stp     q4, q12, [x4, #128]; stp q5, q13, [x4, #160]
    stp     q6, q14, [x4, #192]; stp q7, q15, [x4, #224]
25:
    lsr     x3, x15, #6
    cbz     x3, 28f
26:
    mov     x7, #256
    cmp     x3, x7
    csel    x7, x3, x7, lo
    mov     x8, #0
27:
    add     x10, x4, x8
    add     x11, x19, x8
    add     x12, x22, x8
    mov     x13, x7
    DX128_STRIDE_LOAD x10, 32
    DX128_ZERO_Q
    DX128_LANE_CRYPT_LOOP \is_dec, 32, 64, x11, x12, x13
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 32
    add     x8, x8, #16
    cmp     x8, #32
    b.lo    27b
    add     x19, x19, x7, lsl #6
    add     x22, x22, x7, lsl #6
    subs    x3, x3, x7
    b.ne    26b
28:
    movi    v31.16b, #0
    ldp     q0, q8,  [x4, #0];   ldp q1, q9,  [x4, #32]
    ldp     q2, q10, [x4, #64];  ldp q3, q11, [x4, #96]
    ldp     q4, q12, [x4, #128]; ldp q5, q13, [x4, #160]
    ldp     q6, q14, [x4, #192]; ldp q7, q15, [x4, #224]
    stp     q31, q31, [x4, #0];   stp q31, q31, [x4, #32]
    stp     q31, q31, [x4, #64];  stp q31, q31, [x4, #96]
    stp     q31, q31, [x4, #128]; stp q31, q31, [x4, #160]
    stp     q31, q31, [x4, #192]; stp q31, q31, [x4, #224]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x7, x22
    mov     x9, x15
    ldp     x21, x22, [sp, #80]
    ldp     x19, x20, [sp, #64]
    b       7b
TURKEY_ASM_END \name
.endm

DEFINE_128X2_AEAD_ONESHOT turkey_aegis128x2_seal_oneshot_arm64, 0
DEFINE_128X2_AEAD_ONESHOT turkey_aegis128x2_open_oneshot_arm64, 1

/* 128X2 mac_oneshot: state in registers up to 1024 B, tiled DX128 above. */
TURKEY_ASM_FUNC turkey_aegis128x2_mac_oneshot_arm64
    sub     sp, sp, #384                /* [sp+0..63]=d8..15, [64..127]=pad, [128..383]=st */
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    movi    v31.16b, #0
    cmp     x4, #1024
    b.hi    20f
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #32]
    ldp     q2, q10, [x0, #64];  ldp q3, q11, [x0, #96]
    ldp     q4, q12, [x0, #128]; ldp q5, q13, [x0, #160]
    ldp     q6, q14, [x0, #192]; ldp q7, q15, [x0, #224]
    lsr     x10, x4, #6
    cbz     x10, 2f
1:
    ldp     q24, q25, [x3, #0]
    ldp     q26, q27, [x3, #32]
    add     x3, x3, #64
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    subs    x10, x10, #1
    b.ne    1b
2:
    and     x10, x4, #63
    cbz     x10, 3f
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    add     x11, sp, #64
    COPY_LT64 x11, x3, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
3:
    lsl     x5, x4, #3
    lsl     x6, x2, #3
    fmov    d28, x5
    ins     v28.d[1], x6
    PAIR128_FINAL7_REGS w9
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25, v28
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v28
    cmp     x2, #16
    b.ne    4f
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    b       5f
4:
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
5:
    mov     x5, #2
    DX128_ZERO_Q
    DX128_FINALIZE_EMIT x1, x2, x5, x6
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #384
    ret
20:
    add     x5, sp, #128
    ldp     q0, q1, [x0, #0];   ldp q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64];  ldp q6, q7, [x0, #96]
    stp     q0, q1, [x5, #0];   stp q2, q3, [x5, #32]
    stp     q4, q5, [x5, #64];  stp q6, q7, [x5, #96]
    ldp     q0, q1, [x0, #128]; ldp q2, q3, [x0, #160]
    ldp     q4, q5, [x0, #192]; ldp q6, q7, [x0, #224]
    stp     q0, q1, [x5, #128]; stp q2, q3, [x5, #160]
    stp     q4, q5, [x5, #192]; stp q6, q7, [x5, #224]
    lsr     x6, x4, #6
21:
    mov     x7, #256
    cmp     x6, x7
    csel    x7, x6, x7, lo
    mov     x8, #0
22:
    add     x10, x5, x8
    add     x11, x3, x8
    mov     x12, x7
    DX128_STRIDE_LOAD x10, 32
    DX128_ZERO_Q
    DX128_LANE_ABS_LOOP 32, 64, x11, x12
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 32
    add     x8, x8, #16
    cmp     x8, #32
    b.lo    22b
    add     x3, x3, x7, lsl #6
    subs    x6, x6, x7
    b.ne    21b
    movi    v31.16b, #0
    ldp     q0, q8,  [x5, #0];   ldp q1, q9,  [x5, #32]
    ldp     q2, q10, [x5, #64];  ldp q3, q11, [x5, #96]
    ldp     q4, q12, [x5, #128]; ldp q5, q13, [x5, #160]
    ldp     q6, q14, [x5, #192]; ldp q7, q15, [x5, #224]
    stp     q31, q31, [x5, #0];   stp q31, q31, [x5, #32]
    stp     q31, q31, [x5, #64];  stp q31, q31, [x5, #96]
    stp     q31, q31, [x5, #128]; stp q31, q31, [x5, #160]
    stp     q31, q31, [x5, #192]; stp q31, q31, [x5, #224]
    b       2b
TURKEY_ASM_END turkey_aegis128x2_mac_oneshot_arm64

/* AEGIS-128X4 functions */

TURKEY_ASM_FUNC turkey_aegis128x4_init_arm64
    SAVE_D8_15
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(ctx_d4)
    PAIR128_INIT_REGS x1, x2, x9, x10, w11
    stp     q0, q8,  [x0, #0];   stp q1, q9,  [x0, #64]
    stp     q2, q10, [x0, #128]; stp q3, q11, [x0, #192]
    stp     q4, q12, [x0, #256]; stp q5, q13, [x0, #320]
    stp     q6, q14, [x0, #384]; stp q7, q15, [x0, #448]
    add     x9, x9, #32
    PAIR128_INIT_REGS x1, x2, x9, x10, w11
    stp     q0, q8,  [x0, #32];  stp q1, q9,  [x0, #96]
    stp     q2, q10, [x0, #160]; stp q3, q11, [x0, #224]
    stp     q4, q12, [x0, #288]; stp q5, q13, [x0, #352]
    stp     q6, q14, [x0, #416]; stp q7, q15, [x0, #480]
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128x4_init_arm64

TURKEY_ASM_FUNC turkey_aegis128x4_absorb_arm64
    cbz     x2, .L128x4_abs_ret
    SAVE_D8_15
    mov     x4, x0; mov x5, x1; mov x6, x2
.L128x4_abs_tile:
    mov     x7, #128
    cmp     x6, x7
    csel    x7, x6, x7, lo
    mov     x9, #0
.L128x4_abs_lane:
    add     x10, x4, x9
    add     x11, x5, x9
    mov     x12, x7
    DX128_STRIDE_LOAD x10, 64
    DX128_ZERO_Q
    DX128_LANE_ABS_LOOP 64, 128, x11, x12
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 64
    add     x9, x9, #16
    cmp     x9, #64
    b.lo    .L128x4_abs_lane
    add     x5, x5, x7, lsl #7
    subs    x6, x6, x7
    b.ne    .L128x4_abs_tile
    RESTORE_D8_15
.L128x4_abs_ret:
    ret
TURKEY_ASM_END turkey_aegis128x4_absorb_arm64

TURKEY_ASM_FUNC turkey_aegis128x4_enc_arm64
    cbz     x3, .L128x4_enc_ret
    SAVE_D8_15
    mov     x4, x0; mov x5, x1; mov x6, x2; mov x7, x3
.L128x4_enc_tile:
    mov     x8, #128
    cmp     x7, x8
    csel    x8, x7, x8, lo
    mov     x9, #0
.L128x4_enc_lane:
    add     x10, x4, x9
    add     x11, x5, x9
    add     x12, x6, x9
    mov     x13, x8
    DX128_STRIDE_LOAD x10, 64
    DX128_ZERO_Q
    DX128_LANE_CRYPT_LOOP 0, 64, 128, x11, x12, x13
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 64
    add     x9, x9, #16
    cmp     x9, #64
    b.lo    .L128x4_enc_lane
    add     x5, x5, x8, lsl #7
    add     x6, x6, x8, lsl #7
    subs    x7, x7, x8
    b.ne    .L128x4_enc_tile
    RESTORE_D8_15
.L128x4_enc_ret:
    ret
TURKEY_ASM_END turkey_aegis128x4_enc_arm64

TURKEY_ASM_FUNC turkey_aegis128x4_dec_arm64
    cbz     x3, .L128x4_dec_ret
    SAVE_D8_15
    mov     x4, x0; mov x5, x1; mov x6, x2; mov x7, x3
.L128x4_dec_tile:
    mov     x8, #128
    cmp     x7, x8
    csel    x8, x7, x8, lo
    mov     x9, #0
.L128x4_dec_lane:
    add     x10, x4, x9
    add     x11, x5, x9
    add     x12, x6, x9
    mov     x13, x8
    DX128_STRIDE_LOAD x10, 64
    DX128_ZERO_Q
    DX128_LANE_CRYPT_LOOP 1, 64, 128, x11, x12, x13
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 64
    add     x9, x9, #16
    cmp     x9, #64
    b.lo    .L128x4_dec_lane
    add     x5, x5, x8, lsl #7
    add     x6, x6, x8, lsl #7
    subs    x7, x7, x8
    b.ne    .L128x4_dec_tile
    RESTORE_D8_15
.L128x4_dec_ret:
    ret
TURKEY_ASM_END turkey_aegis128x4_dec_arm64

TURKEY_ASM_FUNC turkey_aegis128x4_dec_partial_arm64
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
    eor     v28.16b, v1.16b, v6.16b
    eor     v29.16b, v2.16b, v5.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     v24.16b, v24.16b, v28.16b
    eor     v25.16b, v25.16b, v29.16b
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
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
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
TURKEY_ASM_END turkey_aegis128x4_dec_partial_arm64

TURKEY_ASM_FUNC turkey_aegis128x4_finalize_arm64
    SAVE_D8_15
    movi    v31.16b, #0
    fmov    d28, x3
    ins     v28.d[1], x4
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #64]
    ldp     q2, q10, [x0, #128]; ldp q3, q11, [x0, #192]
    ldp     q4, q12, [x0, #256]; ldp q5, q13, [x0, #320]
    ldp     q6, q14, [x0, #384]; ldp q7, q15, [x0, #448]
    PAIR128_FINAL7_REGS w9
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v29, v30, v24
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v24
    eor     v29.16b, v29.16b, v26.16b
    eor     v30.16b, v30.16b, v27.16b
    ldp     q0, q8,  [x0, #32];  ldp q1, q9,  [x0, #96]
    ldp     q2, q10, [x0, #160]; ldp q3, q11, [x0, #224]
    ldp     q4, q12, [x0, #288]; ldp q5, q13, [x0, #352]
    ldp     q6, q14, [x0, #416]; ldp q7, q15, [x0, #480]
    PAIR128_FINAL7_REGS w9
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25, v26
    eor     v29.16b, v29.16b, v24.16b
    eor     v30.16b, v30.16b, v25.16b
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v24
    eor     v29.16b, v29.16b, v26.16b
    cmp     x2, #16
    b.ne    1f
    str     q29, [x1]
    b       2f
1:
    eor     v30.16b, v30.16b, v27.16b
    stp     q29, q30, [x1]
2:
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis128x4_finalize_arm64

TURKEY_ASM_FUNC turkey_aegis128x4_finalize_mac_arm64
    sub     sp, sp, #128                /* [sp+0..63]=d8..15, [sp+64..127]=pair1 subtags */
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
    PAIR128_FINAL7_REGS w9
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25, v29
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v29
    stp     q24, q25, [sp, #64]
    stp     q26, q27, [sp, #96]
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #64]
    ldp     q2, q10, [x0, #128]; ldp q3, q11, [x0, #192]
    ldp     q4, q12, [x0, #256]; ldp q5, q13, [x0, #320]
    ldp     q6, q14, [x0, #384]; ldp q7, q15, [x0, #448]
    PAIR128_FINAL7_REGS w9
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25, v29
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v29
    cmp     x2, #16
    b.ne    1f
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    ldr     q24, [sp, #64]
    ldr     q26, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    b       2f
1:
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
2:
    mov     x5, #4
    DX128_ZERO_Q
    DX128_FINALIZE_EMIT x1, x2, x5, x4
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #128
    ret
TURKEY_ASM_END turkey_aegis128x4_finalize_mac_arm64

/*
 * 128X4 seal_oneshot / open_oneshot:
 *  - up to 1024 B and no aad/out overlap: pair 0, then pair 1, in registers;
 *  - otherwise: tiled DX128 with a 512B state on the stack, wiped afterwards.
 * Stack layout (752 B):
 *   [sp+0..63]    = d8..d15
 *   [sp+64..111]  = x19..x24
 *   [sp+112..239] = 128B msg_pad (generic pad on the tiled path)
 *   [sp+240..751] = 512B state on the tiled path; otherwise:
 *                   [sp+240..367] = 128B aad_pad (disjoint from msg_pad)
 *                   [sp+368..399] = 32B pair 0 tag accumulator
 *                   [sp+400..463] = 64B pair 1 ciphertext copy for decryption
 */
.macro DEFINE_128X4_AEAD_ONESHOT name, is_dec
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
    mov     x19, x0                     /* out */
    mov     x20, x1                     /* tag */
    mov     x21, x2                     /* tag_len */
    mov     x22, x7                     /* in */
    mov     x23, x6                     /* aad_len */
    mov     x24, x9                     /* msg_len */
    orr     x10, x6, x9
    cmp     x10, #1024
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
    /* Pair 0, then pair 1, state in registers */
    movi    v31.16b, #0
    /* Fill aad_pad once at [sp+240..367] if aad_len != 16 && (aad_len & 127) */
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
    mov     x14, #0                     /* pair offset: 0 then 32 */
2:
    TURKEY_ASM_ADR_LOCAL x10, TURKEY_ASM_LOCAL(ctx_d4)
    add     x10, x10, x14
    PAIR128_INIT_REGS x3, x4, x10, x11, w12
    cmp     x23, #16
    b.ne    3f
    cbnz    x14, 29f
    ldr     q24, [x5]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v31
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v31, v31
    b       7f
29:
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v31, v31
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v31, v31
    b       7f
3:
    add     x15, x5, x14
    lsr     x10, x23, #7
    cbz     x10, 5f
4:
    ldp     q24, q25, [x15, #0]
    ldp     q26, q27, [x15, #64]
    add     x15, x15, #128
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    subs    x10, x10, #1
    b.ne    4b
5:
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
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
7:
    add     x0, x19, x14
    add     x7, x22, x14
    lsr     x10, x24, #7
    cbz     x10, 9f
8:
    ldp     q24, q25, [x7, #0]
    ldp     q26, q27, [x7, #64]
    add     x7, x7, #128
    and     v28.16b, v2.16b, v3.16b
    and     v29.16b, v6.16b, v7.16b
    eor     v30.16b, v1.16b, v6.16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v28.16b, v24.16b, v30.16b
    eor     v30.16b, v2.16b, v5.16b
    eor     v30.16b, v30.16b, v29.16b
    eor     v29.16b, v26.16b, v30.16b
    str     q28, [x0, #0]
    str     q29, [x0, #64]
  .if \is_dec
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v28, v29
  .else
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
  .endif
    and     v28.16b, v10.16b, v11.16b
    and     v29.16b, v14.16b, v15.16b
    eor     v30.16b, v9.16b,  v14.16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v28.16b, v25.16b, v30.16b
    eor     v30.16b, v10.16b, v13.16b
    eor     v30.16b, v30.16b, v29.16b
    eor     v29.16b, v27.16b, v30.16b
    str     q28, [x0, #16]
    str     q29, [x0, #80]
    add     x0, x0, #128
  .if \is_dec
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v28, v29
  .else
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
  .endif
    subs    x10, x10, #1
    b.ne    8b
9:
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
    eor     v30.16b, v1.16b, v6.16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v28.16b, v24.16b, v30.16b
    eor     v30.16b, v2.16b, v5.16b
    eor     v30.16b, v30.16b, v29.16b
    eor     v29.16b, v26.16b, v30.16b
    str     q28, [x11, #0]
    str     q29, [x11, #64]
    and     v28.16b, v10.16b, v11.16b
    and     v29.16b, v14.16b, v15.16b
    eor     v30.16b, v9.16b,  v14.16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v28.16b, v25.16b, v30.16b
    eor     v30.16b, v10.16b, v13.16b
    eor     v30.16b, v30.16b, v29.16b
    eor     v29.16b, v27.16b, v30.16b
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
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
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
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    sub     x0, x0, x14
    add     x11, sp, #112
    COPY_LT128 x0, x11, x10, x12, w12
    stp     q31, q31, [sp, #112]; stp q31, q31, [sp, #144]
    stp     q31, q31, [sp, #176]; stp q31, q31, [sp, #208]
  .else
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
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
    PAIR128_FINAL7_REGS w10
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x21, v24, v25, v28
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x21, v26, v27, v28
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
    /* Tiled DX128 (above 1024 B, or aad/out overlap) */
30:
    add     x15, sp, #240               /* 512B st */
    TURKEY_ASM_ADR_LOCAL x10, TURKEY_ASM_LOCAL(ctx_d4)
    PAIR128_INIT_REGS x3, x4, x10, x11, w12
    cmp     x23, #16
    b.ne    31f
    ldr     q24, [x5]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v31
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v31, v31
31:
    stp     q0, q8,  [x15, #0];   stp q1, q9,  [x15, #64]
    stp     q2, q10, [x15, #128]; stp q3, q11, [x15, #192]
    stp     q4, q12, [x15, #256]; stp q5, q13, [x15, #320]
    stp     q6, q14, [x15, #384]; stp q7, q15, [x15, #448]
    add     x10, x10, #32
    PAIR128_INIT_REGS x3, x4, x10, x11, w12
    cmp     x23, #16
    b.ne    32f
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v31, v31
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v31, v31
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
    DX128_STRIDE_LOAD x10, 64
    DX128_ZERO_Q
    DX128_LANE_ABS_LOOP 64, 128, x11, x12
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 64
    add     x8, x8, #16
    cmp     x8, #64
    b.lo    34b
    add     x5, x5, x7, lsl #7
    subs    x3, x3, x7
    b.ne    33b
35:
    and     x10, x6, #127
    cbz     x10, 37f
    movi    v31.16b, #0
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
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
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
    DX128_STRIDE_LOAD x10, 64
    DX128_ZERO_Q
    DX128_LANE_CRYPT_LOOP \is_dec, 64, 128, x11, x12, x13
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 64
    add     x8, x8, #16
    cmp     x8, #64
    b.lo    39b
    add     x19, x19, x7, lsl #7
    add     x22, x22, x7, lsl #7
    subs    x3, x3, x7
    b.ne    38b
40:
    and     x10, x24, #127
    cbz     x10, 44f
    movi    v31.16b, #0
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
    eor     v28.16b, v1.16b, v6.16b
    eor     v29.16b, v2.16b, v5.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     v28.16b, v24.16b, v28.16b
    eor     v29.16b, v25.16b, v29.16b
    str     q28, [x12, #0]
    str     q29, [x12, #64]
  .if !\is_dec
    ldr     q0, [x11, #0]
    ldr     q4, [x11, #256]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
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
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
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
    movi    v31.16b, #0
    lsl     x11, x23, #3
    lsl     x12, x24, #3
    fmov    d28, x11
    ins     v28.d[1], x12
    ldp     q0, q8,  [x15, #0];   ldp q1, q9,  [x15, #64]
    ldp     q2, q10, [x15, #128]; ldp q3, q11, [x15, #192]
    ldp     q4, q12, [x15, #256]; ldp q5, q13, [x15, #320]
    ldp     q6, q14, [x15, #384]; ldp q7, q15, [x15, #448]
    PAIR128_FINAL7_REGS w10
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x21, v29, v30, v24
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x21, v26, v27, v24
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
    PAIR128_FINAL7_REGS w10
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x21, v24, v25, v26
    eor     v29.16b, v29.16b, v24.16b
    eor     v30.16b, v30.16b, v25.16b
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x21, v26, v27, v24
    eor     v29.16b, v29.16b, v26.16b
    cmp     x21, #16
    b.ne    46f
    str     q29, [x20]
    b       14b
46:
    eor     v30.16b, v30.16b, v27.16b
    stp     q29, q30, [x20]
    b       14b
TURKEY_ASM_END \name
.endm

DEFINE_128X4_AEAD_ONESHOT turkey_aegis128x4_seal_oneshot_arm64, 0
DEFINE_128X4_AEAD_ONESHOT turkey_aegis128x4_open_oneshot_arm64, 1

/*
 * 128X4 mac_oneshot: state in registers up to 1024 B, tiled DX128 above.
 * Stack layout (704 B):
 *   [sp+0..63]    = d8..d15
 *   [sp+64..191]  = 128B pad (the tiled finalize also uses [sp+64..127] for subtags)
 *   [sp+192..703] = 512B state (the register path uses [sp+192..255] for pair 1 subtags)
 */
TURKEY_ASM_FUNC turkey_aegis128x4_mac_oneshot_arm64
    sub     sp, sp, #704
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    movi    v31.16b, #0
    cmp     x4, #1024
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
    cbz     x12, 3f
2:
    ldp     q24, q25, [x11, #0]
    ldp     q26, q27, [x11, #64]
    add     x11, x11, #128
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    subs    x12, x12, #1
    b.ne    2b
3:
    cbz     x10, 4f
    ldp     q24, q25, [sp, #96]
    ldp     q26, q27, [sp, #160]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
4:
    lsl     x5, x4, #3
    lsl     x6, x2, #3
    fmov    d28, x5
    ins     v28.d[1], x6
    PAIR128_FINAL7_REGS w9
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25, v29
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v29
    stp     q24, q25, [sp, #192]
    stp     q26, q27, [sp, #224]
    ldp     q0, q8,  [x0, #0];   ldp q1, q9,  [x0, #64]
    ldp     q2, q10, [x0, #128]; ldp q3, q11, [x0, #192]
    ldp     q4, q12, [x0, #256]; ldp q5, q13, [x0, #320]
    ldp     q6, q14, [x0, #384]; ldp q7, q15, [x0, #448]
    mov     x11, x3
    lsr     x12, x4, #7
    cbz     x12, 6f
5:
    ldp     q24, q25, [x11, #0]
    ldp     q26, q27, [x11, #64]
    add     x11, x11, #128
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
    subs    x12, x12, #1
    b.ne    5b
6:
    cbz     x10, 7f
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #128]
    stp     q31, q31, [sp, #64];  stp q31, q31, [sp, #96]
    stp     q31, q31, [sp, #128]; stp q31, q31, [sp, #160]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
7:
    fmov    d28, x5
    ins     v28.d[1], x6
    PAIR128_FINAL7_REGS w9
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25, v29
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v29
    cmp     x2, #16
    b.ne    8f
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    ldr     q24, [sp, #192]
    ldr     q26, [sp, #224]
    stp     q31, q31, [sp, #192]
    stp     q31, q31, [sp, #224]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    b       9f
8:
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
    ldp     q24, q25, [sp, #192]
    ldp     q26, q27, [sp, #224]
    stp     q31, q31, [sp, #192]
    stp     q31, q31, [sp, #224]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
9:
    mov     x5, #4
    DX128_ZERO_Q
    DX128_FINALIZE_EMIT x1, x2, x5, x6
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #704
    ret
    /* Above 1024 B: tiled DX128 */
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
    DX128_STRIDE_LOAD x10, 64
    DX128_ZERO_Q
    DX128_LANE_ABS_LOOP 64, 128, x11, x12
    DX128_COLLAPSE v0,v1,v2,v3,v4,v5,v6,v7, v8,v9,v10,v11,v12,v13,v14,v15
    DX128_STRIDE_STORE x10, 64
    add     x8, x8, #16
    cmp     x8, #64
    b.lo    23b
    add     x3, x3, x7, lsl #7
    subs    x6, x6, x7
    b.ne    22b
    movi    v31.16b, #0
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
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    LANE128_STD_STEP v8,v9,v10,v11,v12,v13,v14,v15, v25, v27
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
    PAIR128_FINAL7_REGS w9
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25, v29
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v29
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
    PAIR128_FINAL7_REGS w9
    LANE128_SUBTAG v0,v1,v2,v3,v4,v5,v6,v7, x2, v24, v25, v29
    LANE128_SUBTAG v8,v9,v10,v11,v12,v13,v14,v15, x2, v26, v27, v29
    cmp     x2, #16
    b.ne    27f
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    ldr     q24, [sp, #64]
    ldr     q26, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v26
    b       9b
27:
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v24, v25
    LANE128_STD_STEP v0,v1,v2,v3,v4,v5,v6,v7, v26, v27
    b       9b
TURKEY_ASM_END turkey_aegis128x4_mac_oneshot_arm64

TURKEY_ASM_NOTES
