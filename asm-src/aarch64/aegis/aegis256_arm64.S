/*
 * aegis256_arm64.S - AEGIS-256, AEGIS-256X2 and AEGIS-256X4 (RFC 10032) for ARMv8-A with AES
 * (MIT OR Apache-2.0).
 *
 * Every aese+aesmc pair inside a loop starts on an 8-byte boundary: Oryon, Cortex-A76 and
 * Cortex-A55 only fuse the pair reliably there. The instruction counts noted at the macros
 * keep that alignment, so keep them even when editing.
 * Secret stack scratch is wiped before return.
 *
 * Register maps:
 *   DX256 (1 lane, delayed XOR: s[i] = p[i] ^ q[i]):
 *     v0..v5   = p0..p5 (renamed at each step of the 6-step unrolled loops)
 *     v8..v13  = q0..q5 (even steps), v16..v21 = q0..q5 (odd steps)
 *     v24..v31 = loads, keystream and scratch
 *   MAXD DX256 (2 lanes, AEGIS-256X2 / 256X4):
 *     v0..v5   = lane A p0..p5,  v6..v11  + v24 = lane A q0..q5 + free register
 *     v12..v17 = lane B p0..p5,  v18..v23 + v25 = lane B q0..q5 + free register
 *     v26..v31 = message, keystream and scratch
 *     The AES order is (5,4,3,2,1,0) on even steps and (5,4,3,1,2,0) on odd steps. The register
 *     names then repeat after exactly 6 steps, and a result is read at least 24 instructions
 *     after it is written, without any mov.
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

.macro COPY_LT16 dst, src, len, tx, tw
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

.macro COPY_LT32 dst, src, len, tx, tw
    tbz     \len, #4, 101f
    ldr     q26, [\src], #16
    str     q26, [\dst], #16
101:
    COPY_LT16 \dst, \src, \len, \tx, \tw
.endm

.macro COPY_LT64 dst, src, len, tx, tw
    tbz     \len, #5, 100f
    ldp     q26, q27, [\src], #32
    stp     q26, q27, [\dst], #32
100:
    COPY_LT32 \dst, \src, \len, \tx, \tw
.endm

/* Zero 0 < len < 64 bytes at dst (v31 must be zero). */
.macro ZERO_LT64 dst, len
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

/* 1-lane DX256 macros (AEGIS-256) */

.macro DX256_ZERO_Q
    movi    v8.16b,  #0
    movi    v9.16b,  #0
    movi    v10.16b, #0
    movi    v11.16b, #0
    movi    v12.16b, #0
    movi    v13.16b, #0
.endm

.macro DX256_COLLAPSE p0,p1,p2,p3,p4,p5, q0,q1,q2,q3,q4,q5
    eor     \p0\().16b, \p0\().16b, \q0\().16b
    eor     \p1\().16b, \p1\().16b, \q1\().16b
    eor     \p2\().16b, \p2\().16b, \q2\().16b
    eor     \p3\().16b, \p3\().16b, \q3\().16b
    eor     \p4\().16b, \p4\().16b, \q4\().16b
    eor     \p5\().16b, \p5\().16b, \q5\().16b
.endm

/* One DX256 update with message register m (20 instructions, even). */
.macro DX256_STEP_MSG p0,p1,p2,p3,p4,p5, q0,q1,q2,q3,q4,q5, t0,t1,t2,t3,t4,t5, m
.p2align 3
    eor     \t1\().16b, \p1\().16b, \q1\().16b
    eor     \t2\().16b, \p2\().16b, \q2\().16b
    FUSED_AES \p1, \q1
    FUSED_AES \p2, \q2
    eor     \t3\().16b, \p3\().16b, \q3\().16b
    eor     \t4\().16b, \p4\().16b, \q4\().16b
    FUSED_AES \p3, \q3
    FUSED_AES \p4, \q4
    eor     \t5\().16b, \p5\().16b, \q5\().16b
    eor     \t0\().16b, \p0\().16b, \q0\().16b
    FUSED_AES \p5, \q5
    FUSED_AES \p0, \q0
    eor     \t0\().16b, \t0\().16b, \m\().16b
.endm

/* Two DX256 updates with m0, m1 (38 instructions, even). */
.macro DX256_STEP_MSG_PAIR p0,p1,p2,p3,p4,p5, m0, m1
    eor     v17.16b, \p1\().16b, v9.16b
    eor     v18.16b, \p2\().16b, v10.16b
    FUSED_AES \p1, v9
    FUSED_AES \p2, v10
    eor     v19.16b, \p3\().16b, v11.16b
    eor     v20.16b, \p4\().16b, v12.16b
    FUSED_AES \p3, v11
    FUSED_AES \p4, v12
    eor     v21.16b, \p5\().16b, v13.16b
    eor     v16.16b, \p0\().16b, v8.16b
    FUSED_AES \p5, v13
    FUSED_AES \p0, v8
    eor     v16.16b, v16.16b, \m0\().16b
    /* Step B starts at +76, an odd instruction: the single eor aligns its 6 AES pairs. */
    eor     v9.16b,  \p0\().16b, v17.16b
    FUSED_AES \p0, v17
    eor     v10.16b, \p1\().16b, v18.16b
    eor     v11.16b, \p2\().16b, v19.16b
    FUSED_AES \p1, v18
    FUSED_AES \p2, v19
    eor     v12.16b, \p3\().16b, v20.16b
    eor     v13.16b, \p4\().16b, v21.16b
    FUSED_AES \p3, v20
    FUSED_AES \p4, v21
    eor     v8.16b,  \p5\().16b, v16.16b
    eor     v8.16b,  v8.16b,  \m1\().16b
    FUSED_AES \p5, v16
.endm

/* One DX256 absorb step from [src], #16 (20 instructions, even). */
.macro DX256_ABS_STEP src, p0,p1,p2,p3,p4,p5, q0,q1,q2,q3,q4,q5, t0,t1,t2,t3,t4,t5
.p2align 3
    ldr     q24, [\src], #16
    eor     \t5\().16b, \p5\().16b, \q5\().16b
    FUSED_AES \p5, \q5
    eor     \t0\().16b, \p0\().16b, \q0\().16b
    eor     \t1\().16b, \p1\().16b, \q1\().16b
    FUSED_AES \p0, \q0
    FUSED_AES \p1, \q1
    eor     \t0\().16b, \t0\().16b, v24.16b
    eor     \t2\().16b, \p2\().16b, \q2\().16b
    FUSED_AES \p2, \q2
    eor     \t3\().16b, \p3\().16b, \q3\().16b
    eor     \t4\().16b, \p4\().16b, \q4\().16b
    FUSED_AES \p3, \q3
    FUSED_AES \p4, \q4
.endm

/* Two DX256 encrypt steps with ldp+stp (50 instructions, even). */
.macro DX256_ENC_PAIR dst, src, p0,p1,p2,p3,p4,p5
    ldp     q24, q25, [\src], #32
    eor     v17.16b, \p1\().16b, v9.16b
    FUSED_AES \p1, v9
    eor     v18.16b, \p2\().16b, v10.16b
    eor     v19.16b, \p3\().16b, v11.16b
    FUSED_AES \p2, v10
    FUSED_AES \p3, v11
    eor     v20.16b, \p4\().16b, v12.16b
    eor     v21.16b, \p5\().16b, v13.16b
    FUSED_AES \p4, v12
    FUSED_AES \p5, v13
    and     v26.16b, v18.16b, v19.16b
    eor     v16.16b, \p0\().16b, v8.16b
    FUSED_AES \p0, v8
    eor     v27.16b, v17.16b, v20.16b
    eor     v16.16b, v16.16b, v24.16b
    eor     v27.16b, v27.16b, v21.16b
    eor     v26.16b, v27.16b, v26.16b
    eor     v28.16b, v24.16b, v26.16b
    /* Step B starts at +100, an odd instruction: the single eor aligns its 6 AES pairs. */
    eor     v9.16b,  \p0\().16b, v17.16b
    FUSED_AES \p0, v17
    eor     v10.16b, \p1\().16b, v18.16b
    eor     v11.16b, \p2\().16b, v19.16b
    FUSED_AES \p1, v18
    FUSED_AES \p2, v19
    eor     v12.16b, \p3\().16b, v20.16b
    eor     v13.16b, \p4\().16b, v21.16b
    FUSED_AES \p3, v20
    FUSED_AES \p4, v21
    and     v26.16b, v10.16b, v11.16b
    eor     v8.16b,  \p5\().16b, v16.16b
    FUSED_AES \p5, v16
    eor     v27.16b, v9.16b,  v12.16b
    eor     v8.16b,  v8.16b,  v25.16b
    eor     v27.16b, v27.16b, v13.16b
    eor     v26.16b, v27.16b, v26.16b
    eor     v29.16b, v25.16b, v26.16b
    stp     q28, q29, [\dst], #32
.endm

/*
 * Two DX256 decrypt steps (50 instructions, even). The XORs form a balanced tree and the AES of
 * p1 starts early.
 */
.macro DX256_DEC_PAIR dst, src, p0,p1,p2,p3,p4,p5
    ldp     q24, q25, [\src], #32
    eor     v17.16b, \p1\().16b, v9.16b
    FUSED_AES \p1, v9
    eor     v18.16b, \p2\().16b, v10.16b
    eor     v19.16b, \p3\().16b, v11.16b
    FUSED_AES \p2, v10
    FUSED_AES \p3, v11
    eor     v20.16b, \p4\().16b, v12.16b
    eor     v21.16b, \p5\().16b, v13.16b
    FUSED_AES \p4, v12
    FUSED_AES \p5, v13
    and     v26.16b, v18.16b, v19.16b
    eor     v30.16b, \p0\().16b, v8.16b
    FUSED_AES \p0, v8
    eor     v27.16b, v24.16b, v21.16b
    eor     v28.16b, v20.16b, v17.16b
    eor     v26.16b, v26.16b, v27.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v16.16b, v30.16b, v28.16b
    /* Step B starts at +100, an odd instruction: the single eor aligns its 6 AES pairs. */
    eor     v9.16b,  \p0\().16b, v17.16b
    FUSED_AES \p0, v17
    eor     v10.16b, \p1\().16b, v18.16b
    eor     v11.16b, \p2\().16b, v19.16b
    FUSED_AES \p1, v18
    FUSED_AES \p2, v19
    eor     v12.16b, \p3\().16b, v20.16b
    eor     v13.16b, \p4\().16b, v21.16b
    FUSED_AES \p3, v20
    FUSED_AES \p4, v21
    and     v26.16b, v10.16b, v11.16b
    eor     v30.16b, \p5\().16b, v16.16b
    FUSED_AES \p5, v16
    eor     v27.16b, v25.16b, v13.16b
    eor     v29.16b, v12.16b, v9.16b
    eor     v26.16b, v26.16b, v27.16b
    eor     v29.16b, v29.16b, v26.16b
    eor     v8.16b,  v30.16b, v29.16b
    stp     q28, q29, [\dst], #32
.endm

/* One DX256 encrypt/decrypt step for tails of fewer than 6 blocks. */
.macro DX256_CRYPT_STEP is_dec, dst, src, p0,p1,p2,p3,p4,p5, q0,q1,q2,q3,q4,q5, \
                        t0,t1,t2,t3,t4,t5
.p2align 3
    ldr     q24, [\src], #16
    eor     \t1\().16b, \p1\().16b, \q1\().16b
    FUSED_AES \p1, \q1
    eor     \t2\().16b, \p2\().16b, \q2\().16b
    eor     \t3\().16b, \p3\().16b, \q3\().16b
    FUSED_AES \p2, \q2
    FUSED_AES \p3, \q3
    eor     \t4\().16b, \p4\().16b, \q4\().16b
    eor     \t5\().16b, \p5\().16b, \q5\().16b
    FUSED_AES \p4, \q4
    FUSED_AES \p5, \q5
    and     v26.16b, \t2\().16b, \t3\().16b
    eor     v25.16b, \p0\().16b, \q0\().16b
    FUSED_AES \p0, \q0
    eor     v27.16b, \t4\().16b, \t5\().16b
    eor     v26.16b, v27.16b, v26.16b
    eor     v28.16b, v24.16b, v26.16b
    eor     v28.16b, v28.16b, \t1\().16b
.if \is_dec
    eor     \t0\().16b, v25.16b, v28.16b
.else
    eor     \t0\().16b, v25.16b, v24.16b
.endif
    str     q28, [\dst], #16
.endm

.macro DX256_ROTATE_BACK
    mov     v28.16b, v5.16b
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
.endm

.macro DX256_ABS_6X src
    DX256_ABS_STEP \src, v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21
    DX256_ABS_STEP \src, v5,v0,v1,v2,v3,v4, v16,v17,v18,v19,v20,v21, v8,v9,v10,v11,v12,v13
    DX256_ABS_STEP \src, v4,v5,v0,v1,v2,v3, v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21
    DX256_ABS_STEP \src, v3,v4,v5,v0,v1,v2, v16,v17,v18,v19,v20,v21, v8,v9,v10,v11,v12,v13
    DX256_ABS_STEP \src, v2,v3,v4,v5,v0,v1, v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21
    DX256_ABS_STEP \src, v1,v2,v3,v4,v5,v0, v16,v17,v18,v19,v20,v21, v8,v9,v10,v11,v12,v13
.endm

.macro DX256_CRYPT_6X is_dec, dst, src
.if \is_dec
    DX256_DEC_PAIR \dst, \src, v0,v1,v2,v3,v4,v5
    DX256_DEC_PAIR \dst, \src, v4,v5,v0,v1,v2,v3
    DX256_DEC_PAIR \dst, \src, v2,v3,v4,v5,v0,v1
.else
    DX256_ENC_PAIR \dst, \src, v0,v1,v2,v3,v4,v5
    DX256_ENC_PAIR \dst, \src, v4,v5,v0,v1,v2,v3
    DX256_ENC_PAIR \dst, \src, v2,v3,v4,v5,v0,v1
.endif
.endm

/* 16-round DX256 init from key=[xkey], nonce=[xnonce] -> P=v0..v5, Q=v8..v13. */
.macro DX256_INIT_REGS xkey, xnonce, xtmp
    TURKEY_ASM_ADR_LOCAL \xtmp, TURKEY_ASM_LOCAL(aegis_c0)
    ldp     q28, q29, [\xtmp]           /* C0, C1 */
    ldp     q24, q25, [\xkey]           /* k0, k1 */
    ldp     q26, q27, [\xnonce]         /* n0, n1 */
    eor     v26.16b, v24.16b, v26.16b   /* k0^n0 */
    eor     v27.16b, v25.16b, v27.16b   /* k1^n1 */
    /* Pre-shift P by +4 mod 6 so 16 rounds land on v0..v5, Q=v8..v13. */
    mov     v4.16b, v26.16b
    mov     v5.16b, v27.16b
    mov     v0.16b, v29.16b
    mov     v1.16b, v28.16b
    eor     v2.16b, v24.16b, v28.16b
    eor     v3.16b, v25.16b, v29.16b
    DX256_ZERO_Q
.p2align 3
    DX256_STEP_MSG_PAIR v4,v5,v0,v1,v2,v3, v24, v25
    DX256_STEP_MSG_PAIR v2,v3,v4,v5,v0,v1, v26, v27
    DX256_STEP_MSG_PAIR v0,v1,v2,v3,v4,v5, v24, v25
    DX256_STEP_MSG_PAIR v4,v5,v0,v1,v2,v3, v26, v27
    DX256_STEP_MSG_PAIR v2,v3,v4,v5,v0,v1, v24, v25
    DX256_STEP_MSG_PAIR v0,v1,v2,v3,v4,v5, v26, v27
    DX256_STEP_MSG_PAIR v4,v5,v0,v1,v2,v3, v24, v25
    DX256_STEP_MSG_PAIR v2,v3,v4,v5,v0,v1, v26, v27
.endm

/* 7-round DX256 finalize from P=v0..v5, Q=v8..v13, emit 16B or 32B tag. */
.macro DX256_FINALIZE_EMIT xtag, xtaglen, xadbits, xmsgbits
    fmov    d24, \xadbits
    ins     v24.d[1], \xmsgbits
    eor     v25.16b, v3.16b, v11.16b
    eor     v24.16b, v24.16b, v25.16b
.p2align 3
    DX256_STEP_MSG_PAIR v0,v1,v2,v3,v4,v5, v24, v24
    DX256_STEP_MSG_PAIR v4,v5,v0,v1,v2,v3, v24, v24
    DX256_STEP_MSG_PAIR v2,v3,v4,v5,v0,v1, v24, v24
    DX256_STEP_MSG v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21, v24
    /* Final state: P=(v5,v0,v1,v2,v3,v4), Q=(v16..v21) */
    DX256_COLLAPSE v5,v0,v1,v2,v3,v4, v16,v17,v18,v19,v20,v21
    eor     v24.16b, v5.16b, v0.16b
    eor     v25.16b, v2.16b, v3.16b
    eor     v24.16b, v24.16b, v1.16b
    eor     v25.16b, v25.16b, v4.16b
    cmp     \xtaglen, #16
    b.ne    125f
    eor     v24.16b, v24.16b, v25.16b
    str     q24, [\xtag]
    b       126f
125:
    stp     q24, q25, [\xtag]
126:
.endm

/* 2-lane MAXD DX256 macros (AEGIS-256X2 and AEGIS-256X4) */

.macro PAIR256_DX0_ZERO_Q
    movi    v6.16b,  #0; movi v7.16b,  #0; movi v8.16b,  #0
    movi    v9.16b,  #0; movi v10.16b, #0; movi v11.16b, #0
    movi    v18.16b, #0; movi v19.16b, #0; movi v20.16b, #0
    movi    v21.16b, #0; movi v22.16b, #0; movi v23.16b, #0
.endm

.macro PAIR256_DX0_COLLAPSE
    eor     v0.16b,  v0.16b,  v6.16b;  eor v1.16b,  v1.16b,  v7.16b
    eor     v2.16b,  v2.16b,  v8.16b;  eor v3.16b,  v3.16b,  v9.16b
    eor     v4.16b,  v4.16b,  v10.16b; eor v5.16b,  v5.16b,  v11.16b
    eor     v12.16b, v12.16b, v18.16b; eor v13.16b, v13.16b, v19.16b
    eor     v14.16b, v14.16b, v20.16b; eor v15.16b, v15.16b, v21.16b
    eor     v16.16b, v16.16b, v22.16b; eor v17.16b, v17.16b, v23.16b
.endm

/*
 * One 2-lane MAXD DX256 step.
 * mode: 0=absorb, 1=encrypt, 2=decrypt. stride: 32 (256X2) or 64 (256X4).
 */
.macro P256_MAXD_B mode, swap12, stride, dst, src, pa0,pa1,pa2,pa3,pa4,pa5, \
                   pb0,pb1,pb2,pb3,pb4,pb5, qa0,qa1,qa2,qa3,qa4,qa5, ta, \
                   qb0,qb1,qb2,qb3,qb4,qb5, tb
    ldp     q26, q27, [\src], #\stride
    eor     \ta\().16b, \pa5\().16b, \qa5\().16b
    FUSED_AES \pa5, \qa5
    eor     \tb\().16b, \pb5\().16b, \qb5\().16b
    eor     \qa5\().16b, \pa4\().16b, \qa4\().16b
    FUSED_AES \pb5, \qb5
    FUSED_AES \pa4, \qa4
    eor     \qb5\().16b, \pb4\().16b, \qb4\().16b
    eor     \qa4\().16b, \pa3\().16b, \qa3\().16b
    FUSED_AES \pb4, \qb4
    FUSED_AES \pa3, \qa3
    eor     \qb4\().16b, \pb3\().16b, \qb3\().16b
.if \swap12 == 0
    eor     \qa3\().16b, \pa2\().16b, \qa2\().16b
    FUSED_AES \pb3, \qb3
    FUSED_AES \pa2, \qa2
  .if \mode == 0
    eor     \qb3\().16b, \pb2\().16b, \qb2\().16b
    eor     \qa2\().16b, \pa1\().16b, \qa1\().16b
    FUSED_AES \pb2, \qb2
    FUSED_AES \pa1, \qa1
    eor     \qb2\().16b, \pb1\().16b, \qb1\().16b
    eor     \qa1\().16b, \pa0\().16b, \qa0\().16b
    FUSED_AES \pb1, \qb1
    eor     \qb1\().16b, \pb0\().16b, \qb0\().16b
    eor     \qa1\().16b, \qa1\().16b, v26.16b
    FUSED_AES \pa0, \qa0
    FUSED_AES \pb0, \qb0
    eor     \qb1\().16b, \qb1\().16b, v27.16b
    nop
  .else
    eor     \qb3\().16b, \pb2\().16b, \qb2\().16b
    eor     v30.16b, \qa5\().16b, \ta\().16b
    FUSED_AES \pb2, \qb2
    and     v28.16b, \qa3\().16b, \qa4\().16b
    eor     v31.16b, \qb5\().16b, \tb\().16b
    eor     \qa2\().16b, \pa1\().16b, \qa1\().16b
    and     v29.16b, \qb3\().16b, \qb4\().16b
    FUSED_AES \pa1, \qa1
    eor     v30.16b, v30.16b, v28.16b
    eor     \qb2\().16b, \pb1\().16b, \qb1\().16b
    FUSED_AES \pb1, \qb1
    eor     v31.16b, v31.16b, v29.16b
    eor     v30.16b, v30.16b, v26.16b
    eor     \qa1\().16b, \pa0\().16b, \qa0\().16b
    eor     v31.16b, v31.16b, v27.16b
    FUSED_AES \pa0, \qa0
    eor     \qb1\().16b, \pb0\().16b, \qb0\().16b
    eor     v30.16b, v30.16b, \qa2\().16b
    FUSED_AES \pb0, \qb0
    eor     v31.16b, v31.16b, \qb2\().16b
    stp     q30, q31, [\dst], #\stride
    .if \mode == 1
      eor   \qa1\().16b, \qa1\().16b, v26.16b
      eor   \qb1\().16b, \qb1\().16b, v27.16b
    .else
      eor   \qa1\().16b, \qa1\().16b, v30.16b
      eor   \qb1\().16b, \qb1\().16b, v31.16b
    .endif
  .endif
.else
    eor     \qa3\().16b, \pa1\().16b, \qa1\().16b
    FUSED_AES \pb3, \qb3
    FUSED_AES \pa1, \qa1
  .if \mode == 0
    eor     \qb3\().16b, \pb1\().16b, \qb1\().16b
    eor     \qa1\().16b, \pa2\().16b, \qa2\().16b
    FUSED_AES \pb1, \qb1
    FUSED_AES \pa2, \qa2
    eor     \qb1\().16b, \pb2\().16b, \qb2\().16b
    eor     \qa2\().16b, \pa0\().16b, \qa0\().16b
    FUSED_AES \pb2, \qb2
    eor     \qb2\().16b, \pb0\().16b, \qb0\().16b
    eor     \qa2\().16b, \qa2\().16b, v26.16b
    FUSED_AES \pa0, \qa0
    FUSED_AES \pb0, \qb0
    eor     \qb2\().16b, \qb2\().16b, v27.16b
    nop
  .else
    eor     \qb3\().16b, \pb1\().16b, \qb1\().16b
    eor     v30.16b, \qa5\().16b, \ta\().16b
    FUSED_AES \pb1, \qb1
    eor     \qa1\().16b, \pa2\().16b, \qa2\().16b
    eor     v31.16b, \qb5\().16b, \tb\().16b
    FUSED_AES \pa2, \qa2
    eor     \qb1\().16b, \pb2\().16b, \qb2\().16b
    and     v28.16b, \qa1\().16b, \qa4\().16b
    FUSED_AES \pb2, \qb2
    and     v29.16b, \qb1\().16b, \qb4\().16b
    eor     v30.16b, v30.16b, v28.16b
    eor     v31.16b, v31.16b, v29.16b
    eor     v30.16b, v30.16b, v26.16b
    eor     \qa2\().16b, \pa0\().16b, \qa0\().16b
    eor     v31.16b, v31.16b, v27.16b
    FUSED_AES \pa0, \qa0
    eor     \qb2\().16b, \pb0\().16b, \qb0\().16b
    eor     v30.16b, v30.16b, \qa3\().16b
    FUSED_AES \pb0, \qb0
    eor     v31.16b, v31.16b, \qb3\().16b
    stp     q30, q31, [\dst], #\stride
    .if \mode == 1
      eor   \qa2\().16b, \qa2\().16b, v26.16b
      eor   \qb2\().16b, \qb2\().16b, v27.16b
    .else
      eor   \qa2\().16b, \qa2\().16b, v30.16b
      eor   \qb2\().16b, \qb2\().16b, v31.16b
    .endif
  .endif
.endif
.endm

/* Six 2-lane MAXD DX256 steps, one full register rotation. */
.macro PAIR256_MAXD_6X mode, stride, dst, src
    P256_MAXD_B \mode,0,\stride,\dst,\src, v0,v1,v2,v3,v4,v5, v12,v13,v14,v15,v16,v17, \
                v6,v7,v8,v9,v10,v11, v24, v18,v19,v20,v21,v22,v23, v25
    P256_MAXD_B \mode,1,\stride,\dst,\src, v5,v0,v1,v2,v3,v4, v17,v12,v13,v14,v15,v16, \
                v7,v8,v9,v10,v11,v24, v6, v19,v20,v21,v22,v23,v25, v18
    P256_MAXD_B \mode,0,\stride,\dst,\src, v4,v5,v0,v1,v2,v3, v16,v17,v12,v13,v14,v15, \
                v9,v10,v8,v11,v24,v6, v7, v21,v22,v20,v23,v25,v18, v19
    P256_MAXD_B \mode,1,\stride,\dst,\src, v3,v4,v5,v0,v1,v2, v15,v16,v17,v12,v13,v14, \
                v10,v8,v11,v24,v6,v7, v9, v22,v20,v23,v25,v18,v19, v21
    P256_MAXD_B \mode,0,\stride,\dst,\src, v2,v3,v4,v5,v0,v1, v14,v15,v16,v17,v12,v13, \
                v11,v24,v8,v6,v7,v9, v10, v23,v25,v20,v18,v19,v21, v22
    P256_MAXD_B \mode,1,\stride,\dst,\src, v1,v2,v3,v4,v5,v0, v13,v14,v15,v16,v17,v12, \
                v24,v8,v6,v7,v9,v10, v11, v25,v20,v18,v19,v21,v22, v23
.endm

/* One plain-state AEGIS-256 update on one lane (tails, init, finalize, finalize_mac). */
.macro LANE256_STD_STEP a0,a1,a2,a3,a4,a5, m
.p2align 3
    mov     v16.16b, \a5\().16b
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
    eor     \a0\().16b, \a0\().16b, \m\().16b
    eor     \a0\().16b, \a0\().16b, v16.16b
    eor     \a1\().16b, \a1\().16b, v17.16b
    eor     \a2\().16b, \a2\().16b, v18.16b
    eor     \a3\().16b, \a3\().16b, v19.16b
    eor     \a4\().16b, \a4\().16b, v20.16b
    eor     \a5\().16b, \a5\().16b, v21.16b
.endm

/* One plain-state AEGIS-256 update on two lanes (A=v0..v5, B=v6..v11, v31=zero). */
.macro PAIR256_STD_STEP mA, mB
.p2align 3
    mov     v12.16b, v5.16b;  mov v13.16b, v0.16b
    FUSED_AES v12, v31;       FUSED_AES v13, v31
    mov     v14.16b, v1.16b;  mov v15.16b, v2.16b
    FUSED_AES v14, v31;       FUSED_AES v15, v31
    mov     v16.16b, v3.16b;  mov v17.16b, v4.16b
    FUSED_AES v16, v31;       FUSED_AES v17, v31
    mov     v18.16b, v11.16b; mov v19.16b, v6.16b
    FUSED_AES v18, v31;       FUSED_AES v19, v31
    mov     v20.16b, v7.16b;  mov v21.16b, v8.16b
    FUSED_AES v20, v31;       FUSED_AES v21, v31
    mov     v22.16b, v9.16b;  mov v23.16b, v10.16b
    FUSED_AES v22, v31;       FUSED_AES v23, v31
    eor     v0.16b,  v0.16b,  \mA\().16b
    eor     v6.16b,  v6.16b,  \mB\().16b
    eor     v0.16b,  v0.16b,  v12.16b
    eor     v1.16b,  v1.16b,  v13.16b
    eor     v2.16b,  v2.16b,  v14.16b
    eor     v3.16b,  v3.16b,  v15.16b
    eor     v4.16b,  v4.16b,  v16.16b
    eor     v5.16b,  v5.16b,  v17.16b
    eor     v6.16b,  v6.16b,  v18.16b
    eor     v7.16b,  v7.16b,  v19.16b
    eor     v8.16b,  v8.16b,  v20.16b
    eor     v9.16b,  v9.16b,  v21.16b
    eor     v10.16b, v10.16b, v22.16b
    eor     v11.16b, v11.16b, v23.16b
.endm

/*
 * 2-lane 16-round 256X init -> A=v0..v5, B=v6..v11, v31=zero.
 * Shares the 4 lane-invariant Round-0 AES ops across Lane A and Lane B.
 */
.macro PAIR256_INIT_REGS xkey, xnonce, xctxptr, xtmp, wcnt
    TURKEY_ASM_ADR_LOCAL \xtmp, TURKEY_ASM_LOCAL(aegis_c0)
    ldp     q22, q23, [\xtmp]           /* C0, C1 */
    ldp     q28, q29, [\xctxptr]        /* ctxA, ctxB */
    ldp     q24, q25, [\xkey]           /* k0, k1 */
    ldp     q26, q27, [\xnonce]         /* n0, n1 */
    movi    v31.16b, #0
    eor     v0.16b,  v24.16b, v26.16b   /* k0^n0 */
    eor     v1.16b,  v25.16b, v27.16b   /* k1^n1 */
    eor     v4.16b,  v24.16b, v22.16b   /* k0^C0 */
    eor     v5.16b,  v25.16b, v23.16b   /* k1^C1 */
    eor     v3.16b,  v22.16b, v28.16b   /* A.s3 = C0^ctxA */
    eor     v9.16b,  v22.16b, v29.16b   /* B.s3 = C0^ctxB */
    eor     v11.16b, v5.16b,  v29.16b   /* B.s5 = (k1^C1)^ctxB */
    eor     v5.16b,  v5.16b,  v28.16b   /* A.s5 = (k1^C1)^ctxA */
.p2align 3
    mov     v13.16b, v0.16b;  mov v14.16b, v1.16b
    FUSED_AES v13, v31;       FUSED_AES v14, v31
    mov     v15.16b, v23.16b; mov v17.16b, v4.16b
    FUSED_AES v15, v31;       FUSED_AES v17, v31
    mov     v12.16b, v5.16b;  mov v16.16b, v3.16b
    FUSED_AES v12, v31;       FUSED_AES v16, v31
    mov     v18.16b, v11.16b; mov v19.16b, v9.16b
    FUSED_AES v18, v31;       FUSED_AES v19, v31
    eor     v6.16b,  v26.16b, v18.16b   /* B.s0' = n0 ^ AES(B.s5) */
    eor     v18.16b, v26.16b, v12.16b   /* A.s0' = n0 ^ AES(A.s5) */
    mov     v26.16b, v0.16b             /* k0^n0 */
    mov     v27.16b, v1.16b             /* k1^n1 */
    mov     v0.16b,  v18.16b
    eor     v1.16b,  v1.16b,  v13.16b;  mov v7.16b,  v1.16b
    eor     v2.16b,  v23.16b, v14.16b;  mov v8.16b,  v2.16b
    eor     v3.16b,  v3.16b,  v15.16b;  eor v9.16b,  v9.16b,  v15.16b
    eor     v10.16b, v4.16b,  v19.16b;  eor v4.16b,  v4.16b,  v16.16b
    eor     v5.16b,  v5.16b,  v17.16b;  eor v11.16b, v11.16b, v17.16b
    /* Rounds 1, 2, 3 (k1, k0^n0, k1^n1), then 3x4 = 12 rounds -> 16 total. */
    eor     v3.16b, v3.16b, v28.16b;  eor v5.16b,  v5.16b,  v28.16b
    eor     v9.16b, v9.16b, v29.16b;  eor v11.16b, v11.16b, v29.16b
    PAIR256_STD_STEP v25, v25
    eor     v3.16b, v3.16b, v28.16b;  eor v5.16b,  v5.16b,  v28.16b
    eor     v9.16b, v9.16b, v29.16b;  eor v11.16b, v11.16b, v29.16b
    PAIR256_STD_STEP v26, v26
    eor     v3.16b, v3.16b, v28.16b;  eor v5.16b,  v5.16b,  v28.16b
    eor     v9.16b, v9.16b, v29.16b;  eor v11.16b, v11.16b, v29.16b
    PAIR256_STD_STEP v27, v27
    mov     \wcnt, #3
.p2align 4
140:
    eor     v3.16b, v3.16b, v28.16b;  eor v5.16b,  v5.16b,  v28.16b
    eor     v9.16b, v9.16b, v29.16b;  eor v11.16b, v11.16b, v29.16b
    PAIR256_STD_STEP v24, v24
    eor     v3.16b, v3.16b, v28.16b;  eor v5.16b,  v5.16b,  v28.16b
    eor     v9.16b, v9.16b, v29.16b;  eor v11.16b, v11.16b, v29.16b
    PAIR256_STD_STEP v25, v25
    eor     v3.16b, v3.16b, v28.16b;  eor v5.16b,  v5.16b,  v28.16b
    eor     v9.16b, v9.16b, v29.16b;  eor v11.16b, v11.16b, v29.16b
    PAIR256_STD_STEP v26, v26
    eor     v3.16b, v3.16b, v28.16b;  eor v5.16b,  v5.16b,  v28.16b
    eor     v9.16b, v9.16b, v29.16b;  eor v11.16b, v11.16b, v29.16b
    PAIR256_STD_STEP v27, v27
    subs    \wcnt, \wcnt, #1
    b.ne    140b
.endm

/* 2-lane 7-round finalize on A=v0..v5, B=v6..v11 with u in v28, v31=zero. */
.macro PAIR256_FINAL7_REGS wcnt
    eor     v24.16b, v3.16b, v28.16b
    eor     v25.16b, v9.16b, v28.16b
    mov     \wcnt, #7
.p2align 4
145:
    PAIR256_STD_STEP v24, v25
    subs    \wcnt, \wcnt, #1
    b.ne    145b
.endm

/* Compute 16B or 32B subtag from 256 lane s0..s5 into (out0, out1). */
.macro LANE256_SUBTAG s0,s1,s2,s3,s4,s5, xtaglen, out0, out1
    eor     \out0\().16b, \s0\().16b, \s1\().16b
    eor     \out1\().16b, \s3\().16b, \s4\().16b
    eor     \out0\().16b, \out0\().16b, \s2\().16b
    eor     \out1\().16b, \out1\().16b, \s5\().16b
    cmp     \xtaglen, #16
    b.ne    148f
    eor     \out0\().16b, \out0\().16b, \out1\().16b
148:
.endm

.macro PAIR256_STD_TO_DX0
    mov     v12.16b, v6.16b;  mov v13.16b, v7.16b;  mov v14.16b, v8.16b
    mov     v15.16b, v9.16b;  mov v16.16b, v10.16b; mov v17.16b, v11.16b
    PAIR256_DX0_ZERO_Q
.endm

.macro PAIR256_DX0_TO_STD
    PAIR256_DX0_COLLAPSE
    mov     v6.16b,  v12.16b; mov v7.16b,  v13.16b; mov v8.16b,  v14.16b
    mov     v9.16b,  v15.16b; mov v10.16b, v16.16b; mov v11.16b, v17.16b
    movi    v31.16b, #0
.endm

.macro PAIR256_STD_CRYPT_1 is_dec, stride, dst, src
    ldp     q24, q25, [\src], #\stride
    and     v26.16b, v2.16b, v3.16b
    and     v27.16b, v8.16b, v9.16b
    eor     v28.16b, v1.16b, v4.16b
    eor     v29.16b, v7.16b, v10.16b
    eor     v28.16b, v28.16b, v5.16b
    eor     v29.16b, v29.16b, v11.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     v28.16b, v28.16b, v24.16b
    eor     v29.16b, v29.16b, v25.16b
    stp     q28, q29, [\dst], #\stride
.if \is_dec
    PAIR256_STD_STEP v28, v29
.else
    PAIR256_STD_STEP v24, v25
.endif
.endm

/* AEGIS-256 functions */

TURKEY_ASM_FUNC turkey_aegis256_init_arm64
    SAVE_D8_15
    DX256_INIT_REGS x1, x2, x9
    DX256_COLLAPSE v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis256_init_arm64

TURKEY_ASM_FUNC turkey_aegis256_absorb_arm64
    cbz     x2, .L256_abs_ret
    SAVE_D8_15
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    DX256_ZERO_Q
    cmp     x2, #6
    b.lo    .L256_abs_tail
.p2align 6
.L256_abs_6:
    DX256_ABS_6X x1
    sub     x2, x2, #6
    cmp     x2, #6
    b.hs    .L256_abs_6
.L256_abs_tail:
    cbz     x2, .L256_abs_done
.L256_abs_1:
    DX256_ABS_STEP x1, v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21
    DX256_ROTATE_BACK
    subs    x2, x2, #1
    b.ne    .L256_abs_1
.L256_abs_done:
    DX256_COLLAPSE v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    RESTORE_D8_15
.L256_abs_ret:
    ret
TURKEY_ASM_END turkey_aegis256_absorb_arm64

TURKEY_ASM_FUNC turkey_aegis256_enc_arm64
    cbz     x3, .L256_enc_ret
    SAVE_D8_15
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    DX256_ZERO_Q
    cmp     x3, #6
    b.lo    .L256_enc_tail
.p2align 6
.L256_enc_6:
    DX256_CRYPT_6X 0, x1, x2
    sub     x3, x3, #6
    cmp     x3, #6
    b.hs    .L256_enc_6
.L256_enc_tail:
    cbz     x3, .L256_enc_done
.L256_enc_1:
    DX256_CRYPT_STEP 0, x1, x2, v0,v1,v2,v3,v4,v5, \
                     v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21
    DX256_ROTATE_BACK
    subs    x3, x3, #1
    b.ne    .L256_enc_1
.L256_enc_done:
    DX256_COLLAPSE v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    RESTORE_D8_15
.L256_enc_ret:
    ret
TURKEY_ASM_END turkey_aegis256_enc_arm64

TURKEY_ASM_FUNC turkey_aegis256_dec_arm64
    cbz     x3, .L256_dec_ret
    SAVE_D8_15
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    DX256_ZERO_Q
    cmp     x3, #6
    b.lo    .L256_dec_tail
.p2align 6
.L256_dec_6:
    DX256_CRYPT_6X 1, x1, x2
    sub     x3, x3, #6
    cmp     x3, #6
    b.hs    .L256_dec_6
.L256_dec_tail:
    cbz     x3, .L256_dec_done
.L256_dec_1:
    DX256_CRYPT_STEP 1, x1, x2, v0,v1,v2,v3,v4,v5, \
                     v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21
    DX256_ROTATE_BACK
    subs    x3, x3, #1
    b.ne    .L256_dec_1
.L256_dec_done:
    DX256_COLLAPSE v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    RESTORE_D8_15
.L256_dec_ret:
    ret
TURKEY_ASM_END turkey_aegis256_dec_arm64

TURKEY_ASM_FUNC turkey_aegis256_dec_partial_arm64
    sub     sp, sp, #16
    movi    v31.16b, #0
    str     q31, [sp]
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    mov     x9, sp
    mov     x10, x2
    COPY_LT16 x9, x10, x3, x11, w11
    ldr     q24, [sp]
    and     v25.16b, v2.16b, v3.16b
    eor     v26.16b, v1.16b, v4.16b
    eor     v26.16b, v26.16b, v5.16b
    eor     v26.16b, v26.16b, v25.16b
    eor     v24.16b, v24.16b, v26.16b
    str     q24, [sp]
    mov     x9, x1
    mov     x10, sp
    COPY_LT16 x9, x10, x3, x11, w11
    add     x9, sp, x3
    mov     x10, #16
    sub     x10, x10, x3
    ZERO_LT64 x9, x10
    ldr     q24, [sp]
    str     q31, [sp]
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v24
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    stp     q4, q5, [x0, #64]
    add     sp, sp, #16
    ret
TURKEY_ASM_END turkey_aegis256_dec_partial_arm64

TURKEY_ASM_FUNC turkey_aegis256_finalize_arm64
    SAVE_D8_15
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    DX256_ZERO_Q
    DX256_FINALIZE_EMIT x1, x2, x3, x4
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis256_finalize_arm64

TURKEY_ASM_FUNC turkey_aegis256_finalize_mac_arm64
    lsl     x4, x2, #3
    b       TURKEY_ASM_SYM(turkey_aegis256_finalize_arm64)
TURKEY_ASM_END turkey_aegis256_finalize_mac_arm64

/* AEGIS-256 seal_oneshot and open_oneshot for all sizes, state in registers only. */
.macro DEFINE_256_AEAD_ONESHOT name, is_dec
TURKEY_ASM_FUNC \name
    ldr     x9, [sp]
    sub     sp, sp, #80                 /* [sp+0..63]=d8..15, [sp+64..79]=16B pad */
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    DX256_INIT_REGS x3, x4, x10
    mov     x14, x6
    mov     x15, x9
    lsr     x10, x6, #4
    cmp     x10, #6
    b.lo    2f
.p2align 6
1:
    DX256_ABS_6X x5
    sub     x10, x10, #6
    cmp     x10, #6
    b.hs    1b
2:
    cbz     x10, 4f
3:
    DX256_ABS_STEP x5, v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21
    DX256_ROTATE_BACK
    subs    x10, x10, #1
    b.ne    3b
4:
    and     x10, x6, #15
    cbz     x10, 5f
    movi    v31.16b, #0
    str     q31, [sp, #64]
    add     x11, sp, #64
    COPY_LT16 x11, x5, x10, x12, w12
    ldr     q24, [sp, #64]
    str     q31, [sp, #64]
    DX256_STEP_MSG v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21, v24
    DX256_ROTATE_BACK
5:
    lsr     x10, x9, #4
    cmp     x10, #6
    b.lo    7f
.p2align 6
6:
    DX256_CRYPT_6X \is_dec, x0, x7
    sub     x10, x10, #6
    cmp     x10, #6
    b.hs    6b
7:
    cbz     x10, 9f
8:
    DX256_CRYPT_STEP \is_dec, x0, x7, v0,v1,v2,v3,v4,v5, \
                     v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21
    DX256_ROTATE_BACK
    subs    x10, x10, #1
    b.ne    8b
9:
    and     x10, x9, #15
    cbz     x10, 10f
    movi    v31.16b, #0
    str     q31, [sp, #64]
    add     x11, sp, #64
    COPY_LT16 x11, x7, x10, x12, w12
  .if \is_dec
    eor     v17.16b, v1.16b, v9.16b
    eor     v18.16b, v2.16b, v10.16b
    eor     v19.16b, v3.16b, v11.16b
    eor     v20.16b, v4.16b, v12.16b
    eor     v21.16b, v5.16b, v13.16b
    ldr     q24, [sp, #64]
    and     v25.16b, v18.16b, v19.16b
    eor     v26.16b, v17.16b, v20.16b
    eor     v26.16b, v26.16b, v21.16b
    eor     v26.16b, v26.16b, v25.16b
    eor     v24.16b, v24.16b, v26.16b
    str     q24, [sp, #64]
    add     x11, sp, #64
    COPY_LT16 x0, x11, x10, x12, w12
    add     x11, sp, #64
    add     x11, x11, x10
    mov     x12, #16
    sub     x12, x12, x10
    ZERO_LT64 x11, x12
    ldr     q24, [sp, #64]
    str     q31, [sp, #64]
    DX256_STEP_MSG v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21, v24
    DX256_ROTATE_BACK
  .else
    add     x11, sp, #64
    add     x12, sp, #64
    DX256_CRYPT_STEP 0, x11, x12, v0,v1,v2,v3,v4,v5, \
                     v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21
    DX256_ROTATE_BACK
    add     x11, sp, #64
    COPY_LT16 x0, x11, x10, x12, w12
    movi    v31.16b, #0
    str     q31, [sp, #64]
  .endif
10:
    lsl     x14, x14, #3
    lsl     x15, x15, #3
    DX256_FINALIZE_EMIT x1, x2, x14, x15
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #80
    ret
TURKEY_ASM_END \name
.endm

DEFINE_256_AEAD_ONESHOT turkey_aegis256_seal_oneshot_arm64, 0
DEFINE_256_AEAD_ONESHOT turkey_aegis256_open_oneshot_arm64, 1

TURKEY_ASM_FUNC turkey_aegis256_mac_oneshot_arm64
    sub     sp, sp, #80
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    ldp     q0, q1, [x0, #0]
    ldp     q2, q3, [x0, #32]
    ldp     q4, q5, [x0, #64]
    DX256_ZERO_Q
    lsr     x10, x4, #4
    cmp     x10, #6
    b.lo    2f
.p2align 6
1:
    DX256_ABS_6X x3
    sub     x10, x10, #6
    cmp     x10, #6
    b.hs    1b
2:
    cbz     x10, 4f
3:
    DX256_ABS_STEP x3, v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21
    DX256_ROTATE_BACK
    subs    x10, x10, #1
    b.ne    3b
4:
    and     x10, x4, #15
    cbz     x10, 5f
    movi    v31.16b, #0
    str     q31, [sp, #64]
    add     x11, sp, #64
    COPY_LT16 x11, x3, x10, x12, w12
    ldr     q24, [sp, #64]
    str     q31, [sp, #64]
    DX256_STEP_MSG v0,v1,v2,v3,v4,v5, v8,v9,v10,v11,v12,v13, v16,v17,v18,v19,v20,v21, v24
    DX256_ROTATE_BACK
5:
    lsl     x14, x4, #3
    lsl     x15, x2, #3
    DX256_FINALIZE_EMIT x1, x2, x14, x15
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #80
    ret
TURKEY_ASM_END turkey_aegis256_mac_oneshot_arm64

/* AEGIS-256X2 functions; the state stays in registers for all sizes */

TURKEY_ASM_FUNC turkey_aegis256x2_init_arm64
    SAVE_D8_15
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(ctx_d2)
    PAIR256_INIT_REGS x1, x2, x9, x10, w11
    stp     q0, q6,  [x0, #0];   stp q1, q7,  [x0, #32]
    stp     q2, q8,  [x0, #64];  stp q3, q9,  [x0, #96]
    stp     q4, q10, [x0, #128]; stp q5, q11, [x0, #160]
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis256x2_init_arm64

TURKEY_ASM_FUNC turkey_aegis256x2_absorb_arm64
    cbz     x2, .L256x2_abs_ret
    SAVE_D8_15
    ldp     q0, q12, [x0, #0];   ldp q1, q13, [x0, #32]
    ldp     q2, q14, [x0, #64];  ldp q3, q15, [x0, #96]
    ldp     q4, q16, [x0, #128]; ldp q5, q17, [x0, #160]
    PAIR256_DX0_ZERO_Q
    cmp     x2, #6
    b.lo    2f
.p2align 6
1:
    PAIR256_MAXD_6X 0, 32, x0, x1
    sub     x2, x2, #6
    cmp     x2, #6
    b.hs    1b
2:
    PAIR256_DX0_TO_STD
    cbz     x2, 4f
3:
    ldp     q24, q25, [x1], #32
    PAIR256_STD_STEP v24, v25
    subs    x2, x2, #1
    b.ne    3b
4:
    stp     q0, q6,  [x0, #0];   stp q1, q7,  [x0, #32]
    stp     q2, q8,  [x0, #64];  stp q3, q9,  [x0, #96]
    stp     q4, q10, [x0, #128]; stp q5, q11, [x0, #160]
    RESTORE_D8_15
.L256x2_abs_ret:
    ret
TURKEY_ASM_END turkey_aegis256x2_absorb_arm64

.macro DEFINE_256X2_CRYPT name, mode, is_dec
TURKEY_ASM_FUNC \name
    cbz     x3, 5f
    SAVE_D8_15
    ldp     q0, q12, [x0, #0];   ldp q1, q13, [x0, #32]
    ldp     q2, q14, [x0, #64];  ldp q3, q15, [x0, #96]
    ldp     q4, q16, [x0, #128]; ldp q5, q17, [x0, #160]
    PAIR256_DX0_ZERO_Q
    cmp     x3, #6
    b.lo    2f
.p2align 6
1:
    PAIR256_MAXD_6X \mode, 32, x1, x2
    sub     x3, x3, #6
    cmp     x3, #6
    b.hs    1b
2:
    PAIR256_DX0_TO_STD
    cbz     x3, 4f
3:
    PAIR256_STD_CRYPT_1 \is_dec, 32, x1, x2
    subs    x3, x3, #1
    b.ne    3b
4:
    stp     q0, q6,  [x0, #0];   stp q1, q7,  [x0, #32]
    stp     q2, q8,  [x0, #64];  stp q3, q9,  [x0, #96]
    stp     q4, q10, [x0, #128]; stp q5, q11, [x0, #160]
    RESTORE_D8_15
5:
    ret
TURKEY_ASM_END \name
.endm

DEFINE_256X2_CRYPT turkey_aegis256x2_enc_arm64, 1, 0
DEFINE_256X2_CRYPT turkey_aegis256x2_dec_arm64, 2, 1

TURKEY_ASM_FUNC turkey_aegis256x2_dec_partial_arm64
    sub     sp, sp, #96                 /* [sp+0..63]=d8..15, [sp+64..95]=32B pad */
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    movi    v31.16b, #0
    stp     q31, q31, [sp, #64]
    add     x9, sp, #64
    mov     x10, x2
    COPY_LT32 x9, x10, x3, x11, w11
    ldp     q0, q6,  [x0, #0];   ldp q1, q7,  [x0, #32]
    ldp     q2, q8,  [x0, #64];  ldp q3, q9,  [x0, #96]
    ldp     q4, q10, [x0, #128]; ldp q5, q11, [x0, #160]
    ldp     q24, q25, [sp, #64]
    and     v26.16b, v2.16b, v3.16b
    and     v27.16b, v8.16b, v9.16b
    eor     v28.16b, v1.16b, v4.16b
    eor     v29.16b, v7.16b, v10.16b
    eor     v28.16b, v28.16b, v5.16b
    eor     v29.16b, v29.16b, v11.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     v24.16b, v24.16b, v28.16b
    eor     v25.16b, v25.16b, v29.16b
    stp     q24, q25, [sp, #64]
    mov     x9, x1
    add     x10, sp, #64
    COPY_LT32 x9, x10, x3, x11, w11
    add     x9, sp, #64
    add     x9, x9, x3
    mov     x10, #32
    sub     x10, x10, x3
    ZERO_LT64 x9, x10
    ldp     q24, q25, [sp, #64]
    stp     q31, q31, [sp, #64]
    PAIR256_STD_STEP v24, v25
    stp     q0, q6,  [x0, #0];   stp q1, q7,  [x0, #32]
    stp     q2, q8,  [x0, #64];  stp q3, q9,  [x0, #96]
    stp     q4, q10, [x0, #128]; stp q5, q11, [x0, #160]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #96
    ret
TURKEY_ASM_END turkey_aegis256x2_dec_partial_arm64

TURKEY_ASM_FUNC turkey_aegis256x2_finalize_arm64
    SAVE_D8_15
    ldp     q0, q6,  [x0, #0];   ldp q1, q7,  [x0, #32]
    ldp     q2, q8,  [x0, #64];  ldp q3, q9,  [x0, #96]
    ldp     q4, q10, [x0, #128]; ldp q5, q11, [x0, #160]
    movi    v31.16b, #0
    fmov    d28, x3
    ins     v28.d[1], x4
    PAIR256_FINAL7_REGS w9
    LANE256_SUBTAG v0,v1,v2,v3,v4,v5, x2, v24, v25
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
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
TURKEY_ASM_END turkey_aegis256x2_finalize_arm64

TURKEY_ASM_FUNC turkey_aegis256x2_finalize_mac_arm64
    SAVE_D8_15
    ldp     q0, q6,  [x0, #0];   ldp q1, q7,  [x0, #32]
    ldp     q2, q8,  [x0, #64];  ldp q3, q9,  [x0, #96]
    ldp     q4, q10, [x0, #128]; ldp q5, q11, [x0, #160]
    movi    v31.16b, #0
    lsl     x4, x2, #3
    fmov    d28, x3
    ins     v28.d[1], x4
    PAIR256_FINAL7_REGS w9
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    cmp     x2, #16
    b.eq    1f
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v27
1:
    mov     x5, #2
    DX256_ZERO_Q
    DX256_FINALIZE_EMIT x1, x2, x5, x4
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis256x2_finalize_mac_arm64

/* 256X2 seal_oneshot and open_oneshot for all sizes, state in registers only. */
.macro DEFINE_256X2_AEAD_ONESHOT name, mode, is_dec
TURKEY_ASM_FUNC \name
    ldr     x9, [sp]
    sub     sp, sp, #96                 /* [sp+0..63]=d8..15, [sp+64..95]=32B pad */
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    TURKEY_ASM_ADR_LOCAL x10, TURKEY_ASM_LOCAL(ctx_d2)
    PAIR256_INIT_REGS x3, x4, x10, x11, w12
    mov     x14, x6
    mov     x15, x9
    cmp     x6, #16
    b.ne    1f
    ldr     q24, [x5]
    PAIR256_STD_STEP v24, v31
    b       5f
1:
    lsr     x10, x6, #5
    cmp     x10, #6
    b.lo    3f
    PAIR256_STD_TO_DX0
.p2align 6
2:
    PAIR256_MAXD_6X 0, 32, x0, x5
    sub     x10, x10, #6
    cmp     x10, #6
    b.hs    2b
    PAIR256_DX0_TO_STD
3:
    cbz     x10, 4f
30:
    ldp     q24, q25, [x5], #32
    PAIR256_STD_STEP v24, v25
    subs    x10, x10, #1
    b.ne    30b
4:
    and     x10, x6, #31
    cbz     x10, 5f
    stp     q31, q31, [sp, #64]
    add     x11, sp, #64
    COPY_LT32 x11, x5, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    stp     q31, q31, [sp, #64]
    PAIR256_STD_STEP v24, v25
5:
    lsr     x10, x9, #5
    cmp     x10, #6
    b.lo    7f
    PAIR256_STD_TO_DX0
.p2align 6
6:
    PAIR256_MAXD_6X \mode, 32, x0, x7
    sub     x10, x10, #6
    cmp     x10, #6
    b.hs    6b
    PAIR256_DX0_TO_STD
7:
    cbz     x10, 8f
70:
    PAIR256_STD_CRYPT_1 \is_dec, 32, x0, x7
    subs    x10, x10, #1
    b.ne    70b
8:
    and     x10, x9, #31
    cbz     x10, 9f
    stp     q31, q31, [sp, #64]
    add     x11, sp, #64
    COPY_LT32 x11, x7, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    and     v26.16b, v2.16b, v3.16b
    and     v27.16b, v8.16b, v9.16b
    eor     v28.16b, v1.16b, v4.16b
    eor     v29.16b, v7.16b, v10.16b
    eor     v28.16b, v28.16b, v5.16b
    eor     v29.16b, v29.16b, v11.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     v28.16b, v28.16b, v24.16b
    eor     v29.16b, v29.16b, v25.16b
    stp     q28, q29, [sp, #64]
  .if !\is_dec
    PAIR256_STD_STEP v24, v25
  .endif
    add     x11, sp, #64
    COPY_LT32 x0, x11, x10, x12, w12
  .if \is_dec
    add     x11, sp, #64
    add     x11, x11, x10
    mov     x12, #32
    sub     x12, x12, x10
    ZERO_LT64 x11, x12
    ldp     q24, q25, [sp, #64]
    stp     q31, q31, [sp, #64]
    PAIR256_STD_STEP v24, v25
  .else
    stp     q31, q31, [sp, #64]
  .endif
9:
    lsl     x14, x14, #3
    lsl     x15, x15, #3
    fmov    d28, x14
    ins     v28.d[1], x15
    PAIR256_FINAL7_REGS w10
    LANE256_SUBTAG v0,v1,v2,v3,v4,v5, x2, v24, v25
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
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
    add     sp, sp, #96
    ret
TURKEY_ASM_END \name
.endm

DEFINE_256X2_AEAD_ONESHOT turkey_aegis256x2_seal_oneshot_arm64, 1, 0
DEFINE_256X2_AEAD_ONESHOT turkey_aegis256x2_open_oneshot_arm64, 2, 1

TURKEY_ASM_FUNC turkey_aegis256x2_mac_oneshot_arm64
    sub     sp, sp, #96
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    lsr     x10, x4, #5
    cmp     x10, #6
    b.lo    2f
    ldp     q0, q12, [x0, #0];   ldp q1, q13, [x0, #32]
    ldp     q2, q14, [x0, #64];  ldp q3, q15, [x0, #96]
    ldp     q4, q16, [x0, #128]; ldp q5, q17, [x0, #160]
    PAIR256_DX0_ZERO_Q
.p2align 6
1:
    PAIR256_MAXD_6X 0, 32, x0, x3
    sub     x10, x10, #6
    cmp     x10, #6
    b.hs    1b
    PAIR256_DX0_TO_STD
    b       3f
2:
    ldp     q0, q6,  [x0, #0];   ldp q1, q7,  [x0, #32]
    ldp     q2, q8,  [x0, #64];  ldp q3, q9,  [x0, #96]
    ldp     q4, q10, [x0, #128]; ldp q5, q11, [x0, #160]
    movi    v31.16b, #0
3:
    cbz     x10, 4f
30:
    ldp     q24, q25, [x3], #32
    PAIR256_STD_STEP v24, v25
    subs    x10, x10, #1
    b.ne    30b
4:
    and     x10, x4, #31
    cbz     x10, 5f
    stp     q31, q31, [sp, #64]
    add     x11, sp, #64
    COPY_LT32 x11, x3, x10, x12, w12
    ldp     q24, q25, [sp, #64]
    stp     q31, q31, [sp, #64]
    PAIR256_STD_STEP v24, v25
5:
    lsl     x5, x4, #3
    lsl     x6, x2, #3
    fmov    d28, x5
    ins     v28.d[1], x6
    PAIR256_FINAL7_REGS w9
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    cmp     x2, #16
    b.eq    6f
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v27
6:
    mov     x5, #2
    DX256_ZERO_Q
    DX256_FINALIZE_EMIT x1, x2, x5, x6
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #96
    ret
TURKEY_ASM_END turkey_aegis256x2_mac_oneshot_arm64

/* AEGIS-256X4 functions, as two pairs of lanes */

TURKEY_ASM_FUNC turkey_aegis256x4_init_arm64
    SAVE_D8_15
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(ctx_d4)
    PAIR256_INIT_REGS x1, x2, x9, x10, w11
    stp     q0, q6,  [x0, #0];   stp q1, q7,  [x0, #64]
    stp     q2, q8,  [x0, #128]; stp q3, q9,  [x0, #192]
    stp     q4, q10, [x0, #256]; stp q5, q11, [x0, #320]
    add     x9, x9, #32
    PAIR256_INIT_REGS x1, x2, x9, x10, w11
    stp     q0, q6,  [x0, #32];  stp q1, q7,  [x0, #96]
    stp     q2, q8,  [x0, #160]; stp q3, q9,  [x0, #224]
    stp     q4, q10, [x0, #288]; stp q5, q11, [x0, #352]
    RESTORE_D8_15
    ret
TURKEY_ASM_END turkey_aegis256x4_init_arm64

TURKEY_ASM_FUNC turkey_aegis256x4_absorb_arm64
    cbz     x2, .L256x4_abs_ret
    SAVE_D8_15
    mov     x4, x0; mov x5, x1; mov x6, x2
.L256x4_abs_tile:
    mov     x7, #256
    cmp     x6, x7
    csel    x7, x6, x7, lo
    mov     x8, #0
.L256x4_abs_pair:
    add     x9,  x4, x8
    add     x10, x5, x8
    mov     x11, x7
    cmp     x11, #6
    b.lo    2f
    ldp     q0, q12, [x9, #0];   ldp q1, q13, [x9, #64]
    ldp     q2, q14, [x9, #128]; ldp q3, q15, [x9, #192]
    ldp     q4, q16, [x9, #256]; ldp q5, q17, [x9, #320]
    PAIR256_DX0_ZERO_Q
.p2align 6
1:
    PAIR256_MAXD_6X 0, 64, x9, x10
    sub     x11, x11, #6
    cmp     x11, #6
    b.hs    1b
    PAIR256_DX0_TO_STD
    b       3f
2:
    ldp     q0, q6,  [x9, #0];   ldp q1, q7,  [x9, #64]
    ldp     q2, q8,  [x9, #128]; ldp q3, q9,  [x9, #192]
    ldp     q4, q10, [x9, #256]; ldp q5, q11, [x9, #320]
    movi    v31.16b, #0
3:
    cbz     x11, 4f
30:
    ldp     q24, q25, [x10], #64
    PAIR256_STD_STEP v24, v25
    subs    x11, x11, #1
    b.ne    30b
4:
    stp     q0, q6,  [x9, #0];   stp q1, q7,  [x9, #64]
    stp     q2, q8,  [x9, #128]; stp q3, q9,  [x9, #192]
    stp     q4, q10, [x9, #256]; stp q5, q11, [x9, #320]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    .L256x4_abs_pair
    add     x5, x5, x7, lsl #6
    subs    x6, x6, x7
    b.ne    .L256x4_abs_tile
    RESTORE_D8_15
.L256x4_abs_ret:
    ret
TURKEY_ASM_END turkey_aegis256x4_absorb_arm64

.macro DEFINE_256X4_CRYPT name, mode, is_dec
TURKEY_ASM_FUNC \name
    cbz     x3, 6f
    SAVE_D8_15
    mov     x4, x0; mov x5, x1; mov x6, x2; mov x7, x3
10:
    mov     x8, #256
    cmp     x7, x8
    csel    x8, x7, x8, lo
    mov     x9, #0
11:
    add     x10, x4, x9
    add     x11, x5, x9
    add     x12, x6, x9
    mov     x13, x8
    cmp     x13, #6
    b.lo    2f
    ldp     q0, q12, [x10, #0];   ldp q1, q13, [x10, #64]
    ldp     q2, q14, [x10, #128]; ldp q3, q15, [x10, #192]
    ldp     q4, q16, [x10, #256]; ldp q5, q17, [x10, #320]
    PAIR256_DX0_ZERO_Q
.p2align 6
1:
    PAIR256_MAXD_6X \mode, 64, x11, x12
    sub     x13, x13, #6
    cmp     x13, #6
    b.hs    1b
    PAIR256_DX0_TO_STD
    b       3f
2:
    ldp     q0, q6,  [x10, #0];   ldp q1, q7,  [x10, #64]
    ldp     q2, q8,  [x10, #128]; ldp q3, q9,  [x10, #192]
    ldp     q4, q10, [x10, #256]; ldp q5, q11, [x10, #320]
    movi    v31.16b, #0
3:
    cbz     x13, 4f
30:
    PAIR256_STD_CRYPT_1 \is_dec, 64, x11, x12
    subs    x13, x13, #1
    b.ne    30b
4:
    stp     q0, q6,  [x10, #0];   stp q1, q7,  [x10, #64]
    stp     q2, q8,  [x10, #128]; stp q3, q9,  [x10, #192]
    stp     q4, q10, [x10, #256]; stp q5, q11, [x10, #320]
    add     x9, x9, #32
    cmp     x9, #64
    b.lo    11b
    add     x5, x5, x8, lsl #6
    add     x6, x6, x8, lsl #6
    subs    x7, x7, x8
    b.ne    10b
    RESTORE_D8_15
6:
    ret
TURKEY_ASM_END \name
.endm

DEFINE_256X4_CRYPT turkey_aegis256x4_enc_arm64, 1, 0
DEFINE_256X4_CRYPT turkey_aegis256x4_dec_arm64, 2, 1

TURKEY_ASM_FUNC turkey_aegis256x4_dec_partial_arm64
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
    mov     x9, #0
1:
    add     x10, x0, x9
    add     x11, sp, #64
    add     x11, x11, x9
    ldp     q1, q7,  [x10, #64];  ldp q2, q8,  [x10, #128]
    ldp     q3, q9,  [x10, #192]; ldp q4, q10, [x10, #256]
    ldp     q5, q11, [x10, #320]
    ldp     q24, q25, [x11]
    and     v26.16b, v2.16b, v3.16b
    and     v27.16b, v8.16b, v9.16b
    eor     v28.16b, v1.16b, v4.16b
    eor     v29.16b, v7.16b, v10.16b
    eor     v28.16b, v28.16b, v5.16b
    eor     v29.16b, v29.16b, v11.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     v24.16b, v24.16b, v28.16b
    eor     v25.16b, v25.16b, v29.16b
    stp     q24, q25, [x11]
    add     x9, x9, #32
    cmp     x9, #64
    b.lo    1b
    mov     x9, x1
    add     x10, sp, #64
    COPY_LT64 x9, x10, x3, x11, w11
    add     x9, sp, #64
    add     x9, x9, x3
    mov     x10, #64
    sub     x10, x10, x3
    ZERO_LT64 x9, x10
    mov     x9, #0
2:
    add     x10, x0, x9
    add     x11, sp, #64
    add     x11, x11, x9
    ldp     q0, q6,  [x10, #0];   ldp q1, q7,  [x10, #64]
    ldp     q2, q8,  [x10, #128]; ldp q3, q9,  [x10, #192]
    ldp     q4, q10, [x10, #256]; ldp q5, q11, [x10, #320]
    ldp     q24, q25, [x11]
    PAIR256_STD_STEP v24, v25
    stp     q0, q6,  [x10, #0];   stp q1, q7,  [x10, #64]
    stp     q2, q8,  [x10, #128]; stp q3, q9,  [x10, #192]
    stp     q4, q10, [x10, #256]; stp q5, q11, [x10, #320]
    add     x9, x9, #32
    cmp     x9, #64
    b.lo    2b
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #128
    ret
TURKEY_ASM_END turkey_aegis256x4_dec_partial_arm64

TURKEY_ASM_FUNC turkey_aegis256x4_finalize_arm64
    SAVE_D8_15
    movi    v31.16b, #0
    fmov    d28, x3
    ins     v28.d[1], x4
    ldp     q0, q6,  [x0, #0];   ldp q1, q7,  [x0, #64]
    ldp     q2, q8,  [x0, #128]; ldp q3, q9,  [x0, #192]
    ldp     q4, q10, [x0, #256]; ldp q5, q11, [x0, #320]
    PAIR256_FINAL7_REGS w9
    LANE256_SUBTAG v0,v1,v2,v3,v4,v5, x2, v29, v30
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
    eor     v29.16b, v29.16b, v26.16b
    eor     v30.16b, v30.16b, v27.16b
    ldp     q0, q6,  [x0, #32];  ldp q1, q7,  [x0, #96]
    ldp     q2, q8,  [x0, #160]; ldp q3, q9,  [x0, #224]
    ldp     q4, q10, [x0, #288]; ldp q5, q11, [x0, #352]
    PAIR256_FINAL7_REGS w9
    LANE256_SUBTAG v0,v1,v2,v3,v4,v5, x2, v24, v25
    eor     v29.16b, v29.16b, v24.16b
    eor     v30.16b, v30.16b, v25.16b
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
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
TURKEY_ASM_END turkey_aegis256x4_finalize_arm64

TURKEY_ASM_FUNC turkey_aegis256x4_finalize_mac_arm64
    sub     sp, sp, #128                /* [sp+0..63]=d8..15, [sp+64..127]=pair1 subtags */
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    movi    v31.16b, #0
    lsl     x4, x2, #3
    fmov    d28, x3
    ins     v28.d[1], x4
    ldp     q0, q6,  [x0, #32];  ldp q1, q7,  [x0, #96]
    ldp     q2, q8,  [x0, #160]; ldp q3, q9,  [x0, #224]
    ldp     q4, q10, [x0, #288]; ldp q5, q11, [x0, #352]
    PAIR256_FINAL7_REGS w9
    LANE256_SUBTAG v0,v1,v2,v3,v4,v5, x2, v24, v25
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
    stp     q24, q25, [sp, #64]
    stp     q26, q27, [sp, #96]
    ldp     q0, q6,  [x0, #0];   ldp q1, q7,  [x0, #64]
    ldp     q2, q8,  [x0, #128]; ldp q3, q9,  [x0, #192]
    ldp     q4, q10, [x0, #256]; ldp q5, q11, [x0, #320]
    PAIR256_FINAL7_REGS w9
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
    cmp     x2, #16
    b.ne    1f
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    ldr     q24, [sp, #64]
    ldr     q26, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v24
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    b       2f
1:
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v27
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v24
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v25
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v27
2:
    mov     x5, #4
    DX256_ZERO_Q
    DX256_FINALIZE_EMIT x1, x2, x5, x4
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #128
    ret
TURKEY_ASM_END turkey_aegis256x4_finalize_mac_arm64

/*
 * 256X4 seal_oneshot and open_oneshot:
 *  - up to 16 KB and no aad/out overlap: state in registers only;
 *  - otherwise: 256-block tiles with a 384B state on the stack, wiped afterwards.
 * Stack layout (560 B):
 *   [sp+0..63]    = d8..d15
 *   [sp+64..111]  = x19..x24
 *   [sp+112..175] = 64B msg_pad (generic pad on the tiled path)
 *   [sp+176..559] = 384B state on the tiled path; otherwise:
 *                   [sp+176..239] = 64B aad_pad (disjoint from msg_pad)
 *                   [sp+240..271] = 32B pair 0 tag accumulator
 *                   [sp+272..303] = 32B pair 1 ciphertext copy for decryption
 */
.macro DEFINE_256X4_AEAD_ONESHOT name, mode, is_dec
TURKEY_ASM_FUNC \name
    ldr     x9, [sp]
    sub     sp, sp, #560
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
    and     x10, x23, #63
    cbz     x10, 19f
    stp     q31, q31, [sp, #176]
    stp     q31, q31, [sp, #208]
    and     x11, x23, #~63
    add     x12, x5, x11
    add     x11, sp, #176
    COPY_LT64 x11, x12, x10, x13, w13
19:
    mov     x14, #0
2:
    TURKEY_ASM_ADR_LOCAL x10, TURKEY_ASM_LOCAL(ctx_d4)
    add     x10, x10, x14
    PAIR256_INIT_REGS x3, x4, x10, x11, w12
    cmp     x23, #16
    b.ne    3f
    cbnz    x14, 29f
    ldr     q24, [x5]
    PAIR256_STD_STEP v24, v31
    b       7f
29:
    PAIR256_STD_STEP v31, v31
    b       7f
3:
    add     x15, x5, x14
    lsr     x10, x23, #6
    cmp     x10, #6
    b.lo    4f
    PAIR256_STD_TO_DX0
.p2align 6
31:
    PAIR256_MAXD_6X 0, 64, x0, x15
    sub     x10, x10, #6
    cmp     x10, #6
    b.hs    31b
    PAIR256_DX0_TO_STD
4:
    cbz     x10, 5f
40:
    ldp     q24, q25, [x15], #64
    PAIR256_STD_STEP v24, v25
    subs    x10, x10, #1
    b.ne    40b
5:
    and     x10, x23, #63
    cbz     x10, 7f
    add     x11, sp, #176
    add     x11, x11, x14
    ldp     q24, q25, [x11]
    cbz     x14, 6f
    stp     q31, q31, [sp, #176]
    stp     q31, q31, [sp, #208]
6:
    PAIR256_STD_STEP v24, v25
7:
    add     x0, x19, x14
    add     x7, x22, x14
    lsr     x10, x24, #6
    cmp     x10, #6
    b.lo    8f
    PAIR256_STD_TO_DX0
.p2align 6
71:
    PAIR256_MAXD_6X \mode, 64, x0, x7
    sub     x10, x10, #6
    cmp     x10, #6
    b.hs    71b
    PAIR256_DX0_TO_STD
8:
    cbz     x10, 9f
80:
    PAIR256_STD_CRYPT_1 \is_dec, 64, x0, x7
    subs    x10, x10, #1
    b.ne    80b
9:
    and     x10, x24, #63
    cbz     x10, 11f
    cbnz    x14, 10f
    stp     q31, q31, [sp, #112]
    stp     q31, q31, [sp, #144]
    add     x11, sp, #112
    COPY_LT64 x11, x7, x10, x12, w12
10:
    add     x11, sp, #112
    add     x11, x11, x14
    ldp     q24, q25, [x11]
    and     v26.16b, v2.16b, v3.16b
    and     v27.16b, v8.16b, v9.16b
    eor     v28.16b, v1.16b, v4.16b
    eor     v29.16b, v7.16b, v10.16b
    eor     v28.16b, v28.16b, v5.16b
    eor     v29.16b, v29.16b, v11.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     v28.16b, v28.16b, v24.16b
    eor     v29.16b, v29.16b, v25.16b
    stp     q28, q29, [x11]
  .if \is_dec
    cbnz    x14, 105f
    ldp     q24, q25, [sp, #144]
    stp     q24, q25, [sp, #272]
    add     x12, sp, #112
    add     x12, x12, x10
    mov     x13, #64
    sub     x13, x13, x10
    ZERO_LT64 x12, x13
    ldp     q24, q25, [sp, #112]
    PAIR256_STD_STEP v24, v25
    ldp     q24, q25, [sp, #272]
    stp     q24, q25, [sp, #144]
    stp     q31, q31, [sp, #272]
    b       11f
105:
    add     x12, sp, #112
    add     x12, x12, x10
    mov     x13, #64
    sub     x13, x13, x10
    ZERO_LT64 x12, x13
    ldp     q24, q25, [sp, #144]
    PAIR256_STD_STEP v24, v25
    sub     x0, x0, x14
    add     x11, sp, #112
    COPY_LT64 x0, x11, x10, x12, w12
    stp     q31, q31, [sp, #112]
    stp     q31, q31, [sp, #144]
  .else
    PAIR256_STD_STEP v24, v25
    cbz     x14, 11f
    sub     x0, x0, x14
    add     x11, sp, #112
    COPY_LT64 x0, x11, x10, x12, w12
    stp     q31, q31, [sp, #112]
    stp     q31, q31, [sp, #144]
  .endif
11:
    lsl     x11, x23, #3
    lsl     x12, x24, #3
    fmov    d28, x11
    ins     v28.d[1], x12
    PAIR256_FINAL7_REGS w10
    LANE256_SUBTAG v0,v1,v2,v3,v4,v5, x21, v24, v25
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x21, v26, v27
    eor     v24.16b, v24.16b, v26.16b
    eor     v25.16b, v25.16b, v27.16b
    cbnz    x14, 12f
    stp     q24, q25, [sp, #240]
    mov     x14, #32
    b       2b
12:
    ldp     q26, q27, [sp, #240]
    stp     q31, q31, [sp, #240]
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
    add     sp, sp, #560
    ret
    /* Tiled (above 16 KB, or aad/out overlap) */
30:
    add     x15, sp, #176               /* 384B st */
    TURKEY_ASM_ADR_LOCAL x10, TURKEY_ASM_LOCAL(ctx_d4)
    PAIR256_INIT_REGS x3, x4, x10, x11, w12
    cmp     x23, #16
    b.ne    32f
    ldr     q24, [x5]
    PAIR256_STD_STEP v24, v31
32:
    stp     q0, q6,  [x15, #0];   stp q1, q7,  [x15, #64]
    stp     q2, q8,  [x15, #128]; stp q3, q9,  [x15, #192]
    stp     q4, q10, [x15, #256]; stp q5, q11, [x15, #320]
    add     x10, x10, #32
    PAIR256_INIT_REGS x3, x4, x10, x11, w12
    cmp     x23, #16
    b.ne    33f
    PAIR256_STD_STEP v31, v31
    mov     x6, #0
33:
    stp     q0, q6,  [x15, #32];  stp q1, q7,  [x15, #96]
    stp     q2, q8,  [x15, #160]; stp q3, q9,  [x15, #224]
    stp     q4, q10, [x15, #288]; stp q5, q11, [x15, #352]
    lsr     x3, x6, #6
    cbz     x3, 37f
34:
    mov     x7, #256
    cmp     x3, x7
    csel    x7, x3, x7, lo
    mov     x8, #0
35:
    add     x9,  x15, x8
    add     x10, x5,  x8
    mov     x11, x7
    cmp     x11, #6
    b.lo    352f
    ldp     q0, q12, [x9, #0];   ldp q1, q13, [x9, #64]
    ldp     q2, q14, [x9, #128]; ldp q3, q15, [x9, #192]
    ldp     q4, q16, [x9, #256]; ldp q5, q17, [x9, #320]
    PAIR256_DX0_ZERO_Q
.p2align 6
351:
    PAIR256_MAXD_6X 0, 64, x9, x10
    sub     x11, x11, #6
    cmp     x11, #6
    b.hs    351b
    PAIR256_DX0_TO_STD
    b       353f
352:
    ldp     q0, q6,  [x9, #0];   ldp q1, q7,  [x9, #64]
    ldp     q2, q8,  [x9, #128]; ldp q3, q9,  [x9, #192]
    ldp     q4, q10, [x9, #256]; ldp q5, q11, [x9, #320]
    movi    v31.16b, #0
353:
    cbz     x11, 354f
355:
    ldp     q24, q25, [x10], #64
    PAIR256_STD_STEP v24, v25
    subs    x11, x11, #1
    b.ne    355b
354:
    stp     q0, q6,  [x9, #0];   stp q1, q7,  [x9, #64]
    stp     q2, q8,  [x9, #128]; stp q3, q9,  [x9, #192]
    stp     q4, q10, [x9, #256]; stp q5, q11, [x9, #320]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    35b
    add     x5, x5, x7, lsl #6
    subs    x3, x3, x7
    b.ne    34b
37:
    and     x10, x6, #63
    cbz     x10, 39f
    movi    v31.16b, #0
    stp     q31, q31, [sp, #112]
    stp     q31, q31, [sp, #144]
    add     x11, sp, #112
    COPY_LT64 x11, x5, x10, x12, w12
    mov     x8, #0
38:
    add     x9, x15, x8
    add     x11, sp, #112
    add     x11, x11, x8
    ldp     q0, q6,  [x9, #0];   ldp q1, q7,  [x9, #64]
    ldp     q2, q8,  [x9, #128]; ldp q3, q9,  [x9, #192]
    ldp     q4, q10, [x9, #256]; ldp q5, q11, [x9, #320]
    ldp     q24, q25, [x11]
    PAIR256_STD_STEP v24, v25
    stp     q0, q6,  [x9, #0];   stp q1, q7,  [x9, #64]
    stp     q2, q8,  [x9, #128]; stp q3, q9,  [x9, #192]
    stp     q4, q10, [x9, #256]; stp q5, q11, [x9, #320]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    38b
    stp     q31, q31, [sp, #112]
    stp     q31, q31, [sp, #144]
39:
    lsr     x3, x24, #6
    cbz     x3, 42f
40:
    mov     x7, #256
    cmp     x3, x7
    csel    x7, x3, x7, lo
    mov     x8, #0
41:
    add     x9,  x15, x8
    add     x10, x19, x8
    add     x11, x22, x8
    mov     x12, x7
    cmp     x12, #6
    b.lo    412f
    ldp     q0, q12, [x9, #0];   ldp q1, q13, [x9, #64]
    ldp     q2, q14, [x9, #128]; ldp q3, q15, [x9, #192]
    ldp     q4, q16, [x9, #256]; ldp q5, q17, [x9, #320]
    PAIR256_DX0_ZERO_Q
.p2align 6
411:
    PAIR256_MAXD_6X \mode, 64, x10, x11
    sub     x12, x12, #6
    cmp     x12, #6
    b.hs    411b
    PAIR256_DX0_TO_STD
    b       413f
412:
    ldp     q0, q6,  [x9, #0];   ldp q1, q7,  [x9, #64]
    ldp     q2, q8,  [x9, #128]; ldp q3, q9,  [x9, #192]
    ldp     q4, q10, [x9, #256]; ldp q5, q11, [x9, #320]
    movi    v31.16b, #0
413:
    cbz     x12, 414f
415:
    PAIR256_STD_CRYPT_1 \is_dec, 64, x10, x11
    subs    x12, x12, #1
    b.ne    415b
414:
    stp     q0, q6,  [x9, #0];   stp q1, q7,  [x9, #64]
    stp     q2, q8,  [x9, #128]; stp q3, q9,  [x9, #192]
    stp     q4, q10, [x9, #256]; stp q5, q11, [x9, #320]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    41b
    add     x19, x19, x7, lsl #6
    add     x22, x22, x7, lsl #6
    subs    x3, x3, x7
    b.ne    40b
42:
    and     x10, x24, #63
    cbz     x10, 45f
    movi    v31.16b, #0
    stp     q31, q31, [sp, #112]
    stp     q31, q31, [sp, #144]
    add     x11, sp, #112
    COPY_LT64 x11, x22, x10, x12, w12
    mov     x8, #0
43:
    add     x9, x15, x8
    add     x11, sp, #112
    add     x11, x11, x8
    ldp     q0, q6,  [x9, #0];   ldp q1, q7,  [x9, #64]
    ldp     q2, q8,  [x9, #128]; ldp q3, q9,  [x9, #192]
    ldp     q4, q10, [x9, #256]; ldp q5, q11, [x9, #320]
    ldp     q24, q25, [x11]
    and     v26.16b, v2.16b, v3.16b
    and     v27.16b, v8.16b, v9.16b
    eor     v28.16b, v1.16b, v4.16b
    eor     v29.16b, v7.16b, v10.16b
    eor     v28.16b, v28.16b, v5.16b
    eor     v29.16b, v29.16b, v11.16b
    eor     v28.16b, v28.16b, v26.16b
    eor     v29.16b, v29.16b, v27.16b
    eor     v28.16b, v28.16b, v24.16b
    eor     v29.16b, v29.16b, v25.16b
    stp     q28, q29, [x11]
  .if !\is_dec
    PAIR256_STD_STEP v24, v25
    stp     q0, q6,  [x9, #0];   stp q1, q7,  [x9, #64]
    stp     q2, q8,  [x9, #128]; stp q3, q9,  [x9, #192]
    stp     q4, q10, [x9, #256]; stp q5, q11, [x9, #320]
  .endif
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    43b
    add     x11, sp, #112
    COPY_LT64 x19, x11, x10, x12, w12
  .if \is_dec
    add     x11, sp, #112
    add     x11, x11, x10
    mov     x12, #64
    sub     x12, x12, x10
    ZERO_LT64 x11, x12
    mov     x8, #0
44:
    add     x9, x15, x8
    add     x11, sp, #112
    add     x11, x11, x8
    ldp     q0, q6,  [x9, #0];   ldp q1, q7,  [x9, #64]
    ldp     q2, q8,  [x9, #128]; ldp q3, q9,  [x9, #192]
    ldp     q4, q10, [x9, #256]; ldp q5, q11, [x9, #320]
    ldp     q24, q25, [x11]
    PAIR256_STD_STEP v24, v25
    stp     q0, q6,  [x9, #0];   stp q1, q7,  [x9, #64]
    stp     q2, q8,  [x9, #128]; stp q3, q9,  [x9, #192]
    stp     q4, q10, [x9, #256]; stp q5, q11, [x9, #320]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    44b
  .endif
    stp     q31, q31, [sp, #112]
    stp     q31, q31, [sp, #144]
45:
    movi    v31.16b, #0
    lsl     x11, x23, #3
    lsl     x12, x24, #3
    fmov    d28, x11
    ins     v28.d[1], x12
    ldp     q0, q6,  [x15, #0];   ldp q1, q7,  [x15, #64]
    ldp     q2, q8,  [x15, #128]; ldp q3, q9,  [x15, #192]
    ldp     q4, q10, [x15, #256]; ldp q5, q11, [x15, #320]
    PAIR256_FINAL7_REGS w10
    LANE256_SUBTAG v0,v1,v2,v3,v4,v5, x21, v29, v30
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x21, v26, v27
    eor     v29.16b, v29.16b, v26.16b
    eor     v30.16b, v30.16b, v27.16b
    ldp     q0, q6,  [x15, #32];  ldp q1, q7,  [x15, #96]
    ldp     q2, q8,  [x15, #160]; ldp q3, q9,  [x15, #224]
    ldp     q4, q10, [x15, #288]; ldp q5, q11, [x15, #352]
    mov     x8, x15
    mov     w9, #12
46:
    stp     q31, q31, [x8], #32
    subs    w9, w9, #1
    b.ne    46b
    PAIR256_FINAL7_REGS w10
    LANE256_SUBTAG v0,v1,v2,v3,v4,v5, x21, v24, v25
    eor     v29.16b, v29.16b, v24.16b
    eor     v30.16b, v30.16b, v25.16b
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x21, v26, v27
    eor     v29.16b, v29.16b, v26.16b
    cmp     x21, #16
    b.ne    47f
    str     q29, [x20]
    b       14b
47:
    eor     v30.16b, v30.16b, v27.16b
    stp     q29, q30, [x20]
    b       14b
TURKEY_ASM_END \name
.endm

DEFINE_256X4_AEAD_ONESHOT turkey_aegis256x4_seal_oneshot_arm64, 1, 0
DEFINE_256X4_AEAD_ONESHOT turkey_aegis256x4_open_oneshot_arm64, 2, 1

/*
 * 256X4 mac_oneshot: state in registers up to 16 KB, tiled above.
 * Stack layout (512 B):
 *   [sp+0..63]    = d8..d15
 *   [sp+64..127]  = 64B pad (the tiled finalize also uses it for pair 1 subtags)
 *   [sp+128..511] = 384B state (the register path uses [sp+128..191] for pair 1 subtags)
 */
TURKEY_ASM_FUNC turkey_aegis256x4_mac_oneshot_arm64
    sub     sp, sp, #512
    stp     d8,  d9,  [sp, #0]
    stp     d10, d11, [sp, #16]
    stp     d12, d13, [sp, #32]
    stp     d14, d15, [sp, #48]
    movi    v31.16b, #0
    cmp     x4, #16384
    b.hi    20f
    and     x10, x4, #63
    cbz     x10, 1f
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    and     x11, x4, #~63
    add     x12, x3, x11
    add     x11, sp, #64
    COPY_LT64 x11, x12, x10, x13, w13
1:
    add     x11, x3, #32
    lsr     x12, x4, #6
    cmp     x12, #6
    b.lo    2f
    ldp     q0, q12, [x0, #32];  ldp q1, q13, [x0, #96]
    ldp     q2, q14, [x0, #160]; ldp q3, q15, [x0, #224]
    ldp     q4, q16, [x0, #288]; ldp q5, q17, [x0, #352]
    PAIR256_DX0_ZERO_Q
.p2align 6
11:
    PAIR256_MAXD_6X 0, 64, x0, x11
    sub     x12, x12, #6
    cmp     x12, #6
    b.hs    11b
    PAIR256_DX0_TO_STD
    b       3f
2:
    ldp     q0, q6,  [x0, #32];  ldp q1, q7,  [x0, #96]
    ldp     q2, q8,  [x0, #160]; ldp q3, q9,  [x0, #224]
    ldp     q4, q10, [x0, #288]; ldp q5, q11, [x0, #352]
    movi    v31.16b, #0
3:
    cbz     x12, 4f
30:
    ldp     q24, q25, [x11], #64
    PAIR256_STD_STEP v24, v25
    subs    x12, x12, #1
    b.ne    30b
4:
    cbz     x10, 5f
    ldp     q24, q25, [sp, #96]
    PAIR256_STD_STEP v24, v25
5:
    lsl     x5, x4, #3
    lsl     x6, x2, #3
    fmov    d28, x5
    ins     v28.d[1], x6
    PAIR256_FINAL7_REGS w9
    LANE256_SUBTAG v0,v1,v2,v3,v4,v5, x2, v24, v25
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
    stp     q24, q25, [sp, #128]
    stp     q26, q27, [sp, #160]
    mov     x11, x3
    lsr     x12, x4, #6
    cmp     x12, #6
    b.lo    6f
    ldp     q0, q12, [x0, #0];   ldp q1, q13, [x0, #64]
    ldp     q2, q14, [x0, #128]; ldp q3, q15, [x0, #192]
    ldp     q4, q16, [x0, #256]; ldp q5, q17, [x0, #320]
    PAIR256_DX0_ZERO_Q
.p2align 6
51:
    PAIR256_MAXD_6X 0, 64, x0, x11
    sub     x12, x12, #6
    cmp     x12, #6
    b.hs    51b
    PAIR256_DX0_TO_STD
    b       7f
6:
    ldp     q0, q6,  [x0, #0];   ldp q1, q7,  [x0, #64]
    ldp     q2, q8,  [x0, #128]; ldp q3, q9,  [x0, #192]
    ldp     q4, q10, [x0, #256]; ldp q5, q11, [x0, #320]
    movi    v31.16b, #0
7:
    cbz     x12, 8f
70:
    ldp     q24, q25, [x11], #64
    PAIR256_STD_STEP v24, v25
    subs    x12, x12, #1
    b.ne    70b
8:
    cbz     x10, 9f
    ldp     q24, q25, [sp, #64]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    PAIR256_STD_STEP v24, v25
9:
    fmov    d28, x5
    ins     v28.d[1], x6
    PAIR256_FINAL7_REGS w9
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
    cmp     x2, #16
    b.ne    10f
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    ldr     q24, [sp, #128]
    ldr     q26, [sp, #160]
    stp     q31, q31, [sp, #128]
    stp     q31, q31, [sp, #160]
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v24
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    b       12f
10:
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v27
    ldp     q24, q25, [sp, #128]
    ldp     q26, q27, [sp, #160]
    stp     q31, q31, [sp, #128]
    stp     q31, q31, [sp, #160]
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v24
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v25
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v27
12:
    mov     x5, #4
    DX256_ZERO_Q
    DX256_FINALIZE_EMIT x1, x2, x5, x6
    ldp     d14, d15, [sp, #48]
    ldp     d12, d13, [sp, #32]
    ldp     d10, d11, [sp, #16]
    ldp     d8,  d9,  [sp, #0]
    add     sp, sp, #512
    ret
    /* Above 16 KB: tiled */
20:
    add     x5, sp, #128
    mov     x8, x0
    mov     x9, x5
    mov     w10, #12
21:
    ldp     q0, q1, [x8], #32
    stp     q0, q1, [x9], #32
    subs    w10, w10, #1
    b.ne    21b
    lsr     x6, x4, #6
22:
    mov     x7, #256
    cmp     x6, x7
    csel    x7, x6, x7, lo
    mov     x8, #0
23:
    add     x9,  x5, x8
    add     x10, x3, x8
    mov     x11, x7
    cmp     x11, #6
    b.lo    232f
    ldp     q0, q12, [x9, #0];   ldp q1, q13, [x9, #64]
    ldp     q2, q14, [x9, #128]; ldp q3, q15, [x9, #192]
    ldp     q4, q16, [x9, #256]; ldp q5, q17, [x9, #320]
    PAIR256_DX0_ZERO_Q
.p2align 6
231:
    PAIR256_MAXD_6X 0, 64, x9, x10
    sub     x11, x11, #6
    cmp     x11, #6
    b.hs    231b
    PAIR256_DX0_TO_STD
    b       233f
232:
    ldp     q0, q6,  [x9, #0];   ldp q1, q7,  [x9, #64]
    ldp     q2, q8,  [x9, #128]; ldp q3, q9,  [x9, #192]
    ldp     q4, q10, [x9, #256]; ldp q5, q11, [x9, #320]
    movi    v31.16b, #0
233:
    cbz     x11, 234f
235:
    ldp     q24, q25, [x10], #64
    PAIR256_STD_STEP v24, v25
    subs    x11, x11, #1
    b.ne    235b
234:
    stp     q0, q6,  [x9, #0];   stp q1, q7,  [x9, #64]
    stp     q2, q8,  [x9, #128]; stp q3, q9,  [x9, #192]
    stp     q4, q10, [x9, #256]; stp q5, q11, [x9, #320]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    23b
    add     x3, x3, x7, lsl #6
    subs    x6, x6, x7
    b.ne    22b
    movi    v31.16b, #0
    and     x10, x4, #63
    cbz     x10, 25f
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    add     x11, sp, #64
    COPY_LT64 x11, x3, x10, x12, w12
    mov     x8, #0
24:
    add     x9, x5, x8
    add     x11, sp, #64
    add     x11, x11, x8
    ldp     q0, q6,  [x9, #0];   ldp q1, q7,  [x9, #64]
    ldp     q2, q8,  [x9, #128]; ldp q3, q9,  [x9, #192]
    ldp     q4, q10, [x9, #256]; ldp q5, q11, [x9, #320]
    ldp     q24, q25, [x11]
    PAIR256_STD_STEP v24, v25
    stp     q0, q6,  [x9, #0];   stp q1, q7,  [x9, #64]
    stp     q2, q8,  [x9, #128]; stp q3, q9,  [x9, #192]
    stp     q4, q10, [x9, #256]; stp q5, q11, [x9, #320]
    add     x8, x8, #32
    cmp     x8, #64
    b.lo    24b
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
25:
    lsl     x14, x4, #3
    lsl     x6, x2, #3
    fmov    d28, x14
    ins     v28.d[1], x6
    ldp     q0, q6,  [x5, #32];  ldp q1, q7,  [x5, #96]
    ldp     q2, q8,  [x5, #160]; ldp q3, q9,  [x5, #224]
    ldp     q4, q10, [x5, #288]; ldp q5, q11, [x5, #352]
    PAIR256_FINAL7_REGS w9
    LANE256_SUBTAG v0,v1,v2,v3,v4,v5, x2, v24, v25
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
    stp     q24, q25, [sp, #64]
    stp     q26, q27, [sp, #96]
    ldp     q0, q6,  [x5, #0];   ldp q1, q7,  [x5, #64]
    ldp     q2, q8,  [x5, #128]; ldp q3, q9,  [x5, #192]
    ldp     q4, q10, [x5, #256]; ldp q5, q11, [x5, #320]
    mov     x8, x5
    mov     w9, #12
26:
    stp     q31, q31, [x8], #32
    subs    w9, w9, #1
    b.ne    26b
    fmov    d28, x14
    ins     v28.d[1], x6
    PAIR256_FINAL7_REGS w9
    LANE256_SUBTAG v6,v7,v8,v9,v10,v11, x2, v26, v27
    cmp     x2, #16
    b.ne    27f
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    ldr     q24, [sp, #64]
    ldr     q26, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v24
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    b       12b
27:
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v27
    ldp     q24, q25, [sp, #64]
    ldp     q26, q27, [sp, #96]
    stp     q31, q31, [sp, #64]
    stp     q31, q31, [sp, #96]
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v24
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v25
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v26
    LANE256_STD_STEP v0,v1,v2,v3,v4,v5, v27
    b       12b
TURKEY_ASM_END turkey_aegis256x4_mac_oneshot_arm64

TURKEY_ASM_NOTES
