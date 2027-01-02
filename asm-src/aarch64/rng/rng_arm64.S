/*
 * rng_arm64.S - ARMv8 Crypto AES-256-CTR fast-key-erasure block generator
 * (MIT OR Apache-2.0).
 *
 * void turkey_rng_gen_arm64(
 *     const uint8_t key[32],
 *     uint8_t next_key[32],
 *     uint8_t *out,
 *     size_t nblocks
 * )
 *
 * Blocks 0 and 1 become next_key; their rounds are interleaved with the AES-256
 * key expansion. All 15 round keys remain in v16..v30 for the entire call so no
 * key material ever touches the stack. The bulk loop encrypts 12 blocks per batch
 * in v0..v11 with adjacent fused aese+aesmc pairs; 1..8-block tails use v0..v7.
 *
 * Register map:
 *   x0..x3   : key, next_key, out, nblocks
 *   x4..x7   : LE64 block counters (x4 = current counter, x5..x7 = x4 + 1..3)
 *   v16..v30 : rk[0..14] (caller-saved)
 *   v0..v11  : AES block states (v0..v7 caller-saved; d8..d11 saved only if nblocks >= 9)
 */

#include "arm64_asm_abi.inc"

.arch armv8-a+aes

TURKEY_ASM_RODATA
.p2align 4
TURKEY_ASM_LOCAL(aes_rot_idx):
    .byte 9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3, 12
TURKEY_ASM_LOCAL(aes_sub_idx):
    .byte 12, 9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3, 12, 9, 6, 3

.text

/* Prefix XOR of prev2 (words [a,b,c,d] -> [a, a^b, a^b^c, a^b^c^d]) XOR mask into dst. */
.macro KEY_PREFIX_XOR dst, prev2, mask
    ext     v7.16b, v2.16b, \prev2\().16b, #12
    eor     \dst\().16b, \prev2\().16b, v7.16b
    ext     v7.16b, v2.16b, \dst\().16b, #8
    eor     \dst\().16b, \dst\().16b, v7.16b
    eor     \dst\().16b, \dst\().16b, \mask\().16b
.endm

/* Even round key rk[r] (r = 2,4,6,8,10,12): RotWord(SubWord(w3)) ^ rcon, plus next_key round. */
.macro KEY_STEP_EVEN dst, prev2, prev1, rcon
    mov     w5, #\rcon
    dup     v5.4s, w5
    mov     v6.16b, \prev1\().16b
    aese    v6.16b, v2.16b
    tbl     v6.16b, {v6.16b}, v3.16b
    eor     v6.16b, v6.16b, v5.16b
    KEY_PREFIX_XOR \dst, \prev2, v6
    aese    v0.16b, \dst\().16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, \dst\().16b
    aesmc   v1.16b, v1.16b
.endm

/* Odd round key rk[r] (r = 3,5,7,9,11): SubWord(w3), plus next_key round. */
.macro KEY_STEP_ODD dst, prev2, prev1
    mov     v6.16b, \prev1\().16b
    aese    v6.16b, v2.16b
    tbl     v6.16b, {v6.16b}, v4.16b
    KEY_PREFIX_XOR \dst, \prev2, v6
    aese    v0.16b, \dst\().16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, \dst\().16b
    aesmc   v1.16b, v1.16b
.endm

/* Fused AES round (SubBytes + ShiftRows + MixColumns) on 8 blocks v0..v7. */
.macro AES_ROUND_8 rk
    aese    v0.16b, \rk\().16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, \rk\().16b
    aesmc   v1.16b, v1.16b
    aese    v2.16b, \rk\().16b
    aesmc   v2.16b, v2.16b
    aese    v3.16b, \rk\().16b
    aesmc   v3.16b, v3.16b
    aese    v4.16b, \rk\().16b
    aesmc   v4.16b, v4.16b
    aese    v5.16b, \rk\().16b
    aesmc   v5.16b, v5.16b
    aese    v6.16b, \rk\().16b
    aesmc   v6.16b, v6.16b
    aese    v7.16b, \rk\().16b
    aesmc   v7.16b, v7.16b
.endm

/* Fused AES round on 12 blocks v0..v11. */
.macro AES_ROUND_12 rk
    AES_ROUND_8 \rk
    aese    v8.16b, \rk\().16b
    aesmc   v8.16b, v8.16b
    aese    v9.16b, \rk\().16b
    aesmc   v9.16b, v9.16b
    aese    v10.16b, \rk\().16b
    aesmc   v10.16b, v10.16b
    aese    v11.16b, \rk\().16b
    aesmc   v11.16b, v11.16b
.endm

/* Encrypt 8 LE64 counters starting at x4 into v0..v7 (x4 += 8). */
.macro ENCRYPT_8
    add     x5, x4, #1
    add     x6, x4, #2
    add     x7, x4, #3
    fmov    d0, x4
    fmov    d1, x5
    fmov    d2, x6
    fmov    d3, x7
    add     x4, x4, #4
    add     x5, x4, #1
    add     x6, x4, #2
    add     x7, x4, #3
    fmov    d4, x4
    fmov    d5, x5
    fmov    d6, x6
    fmov    d7, x7
    add     x4, x4, #4

    AES_ROUND_8 v16
    AES_ROUND_8 v17
    AES_ROUND_8 v18
    AES_ROUND_8 v19
    AES_ROUND_8 v20
    AES_ROUND_8 v21
    AES_ROUND_8 v22
    AES_ROUND_8 v23
    AES_ROUND_8 v24
    AES_ROUND_8 v25
    AES_ROUND_8 v26
    AES_ROUND_8 v27
    AES_ROUND_8 v28

    aese    v0.16b, v29.16b
    aese    v1.16b, v29.16b
    aese    v2.16b, v29.16b
    aese    v3.16b, v29.16b
    aese    v4.16b, v29.16b
    aese    v5.16b, v29.16b
    aese    v6.16b, v29.16b
    aese    v7.16b, v29.16b
    eor     v0.16b, v0.16b, v30.16b
    eor     v1.16b, v1.16b, v30.16b
    eor     v2.16b, v2.16b, v30.16b
    eor     v3.16b, v3.16b, v30.16b
    eor     v4.16b, v4.16b, v30.16b
    eor     v5.16b, v5.16b, v30.16b
    eor     v6.16b, v6.16b, v30.16b
    eor     v7.16b, v7.16b, v30.16b
.endm

/* Encrypt 12 LE64 counters starting at x4 into v0..v11 (x4 += 12). */
.macro ENCRYPT_12
    add     x5, x4, #1
    add     x6, x4, #2
    add     x7, x4, #3
    fmov    d0, x4
    fmov    d1, x5
    fmov    d2, x6
    fmov    d3, x7
    add     x4, x4, #4
    add     x5, x4, #1
    add     x6, x4, #2
    add     x7, x4, #3
    fmov    d4, x4
    fmov    d5, x5
    fmov    d6, x6
    fmov    d7, x7
    add     x4, x4, #4
    add     x5, x4, #1
    add     x6, x4, #2
    add     x7, x4, #3
    fmov    d8, x4
    fmov    d9, x5
    fmov    d10, x6
    fmov    d11, x7
    add     x4, x4, #4

    AES_ROUND_12 v16
    AES_ROUND_12 v17
    AES_ROUND_12 v18
    AES_ROUND_12 v19
    AES_ROUND_12 v20
    AES_ROUND_12 v21
    AES_ROUND_12 v22
    AES_ROUND_12 v23
    AES_ROUND_12 v24
    AES_ROUND_12 v25
    AES_ROUND_12 v26
    AES_ROUND_12 v27
    AES_ROUND_12 v28

    aese    v0.16b, v29.16b
    aese    v1.16b, v29.16b
    aese    v2.16b, v29.16b
    aese    v3.16b, v29.16b
    aese    v4.16b, v29.16b
    aese    v5.16b, v29.16b
    aese    v6.16b, v29.16b
    aese    v7.16b, v29.16b
    aese    v8.16b, v29.16b
    aese    v9.16b, v29.16b
    aese    v10.16b, v29.16b
    aese    v11.16b, v29.16b
    eor     v0.16b, v0.16b, v30.16b
    eor     v1.16b, v1.16b, v30.16b
    eor     v2.16b, v2.16b, v30.16b
    eor     v3.16b, v3.16b, v30.16b
    eor     v4.16b, v4.16b, v30.16b
    eor     v5.16b, v5.16b, v30.16b
    eor     v6.16b, v6.16b, v30.16b
    eor     v7.16b, v7.16b, v30.16b
    eor     v8.16b, v8.16b, v30.16b
    eor     v9.16b, v9.16b, v30.16b
    eor     v10.16b, v10.16b, v30.16b
    eor     v11.16b, v11.16b, v30.16b
.endm

/* Store exact 1..8 blocks from v0..v7 into [x2] according to x3 (1 <= x3 <= 8). */
.macro STORE_1_8 done_lbl
    tbz     x3, #3, 1f
    stp     q0, q1, [x2], #32
    stp     q2, q3, [x2], #32
    stp     q4, q5, [x2], #32
    stp     q6, q7, [x2], #32
    b       \done_lbl
1:
    tbz     x3, #2, 2f
    stp     q0, q1, [x2], #32
    stp     q2, q3, [x2], #32
    mov     v0.16b, v4.16b
    mov     v1.16b, v5.16b
    mov     v2.16b, v6.16b
2:
    tbz     x3, #1, 3f
    stp     q0, q1, [x2], #32
    mov     v0.16b, v2.16b
3:
    tbz     x3, #0, \done_lbl
    str     q0, [x2]
.endm

TURKEY_ASM_FUNC turkey_rng_gen_arm64
    /* Load key into rk0=v16, rk1=v17 before writing next_key (key == next_key allowed). */
    ldp     q16, q17, [x0]
    movi    v0.16b, #0
    mov     x4, #1
    fmov    d1, x4
    movi    v2.16b, #0
    TURKEY_ASM_ADR_LOCAL x5, TURKEY_ASM_LOCAL(aes_rot_idx)
    ldp     q3, q4, [x5]

    /* Rounds 0..1 of next_key blocks 0 and 1. */
    aese    v0.16b, v16.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v16.16b
    aesmc   v1.16b, v1.16b
    aese    v0.16b, v17.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v17.16b
    aesmc   v1.16b, v1.16b

    /* Expand rk[2..12] into v18..v28 interleaved with next_key rounds 2..12. */
    KEY_STEP_EVEN v18, v16, v17, 0x01
    KEY_STEP_ODD  v19, v17, v18
    KEY_STEP_EVEN v20, v18, v19, 0x02
    KEY_STEP_ODD  v21, v19, v20
    KEY_STEP_EVEN v22, v20, v21, 0x04
    KEY_STEP_ODD  v23, v21, v22
    KEY_STEP_EVEN v24, v22, v23, 0x08
    KEY_STEP_ODD  v25, v23, v24
    KEY_STEP_EVEN v26, v24, v25, 0x10
    KEY_STEP_ODD  v27, v25, v26
    KEY_STEP_EVEN v28, v26, v27, 0x20

    /* rk[13] = v29 and final aese (no aesmc) of next_key. */
    mov     v6.16b, v28.16b
    aese    v6.16b, v2.16b
    tbl     v6.16b, {v6.16b}, v4.16b
    KEY_PREFIX_XOR v29, v27, v6
    aese    v0.16b, v29.16b
    aese    v1.16b, v29.16b

    /* rk[14] = v30 and final AddRoundKey of next_key. */
    mov     w5, #0x40
    dup     v5.4s, w5
    mov     v6.16b, v29.16b
    aese    v6.16b, v2.16b
    tbl     v6.16b, {v6.16b}, v3.16b
    eor     v6.16b, v6.16b, v5.16b
    KEY_PREFIX_XOR v30, v28, v6
    eor     v0.16b, v0.16b, v30.16b
    eor     v1.16b, v1.16b, v30.16b
    stp     q0, q1, [x1]

    cbz     x3, .Lrng_wipe_caller
    mov     x4, #2
    cmp     x3, #8
    b.hi    .Lrng_large

    /* 1..8 output blocks: zero stack frame, v0..v7 only. */
    ENCRYPT_8
    STORE_1_8 .Lrng_wipe_caller
    b       .Lrng_wipe_caller

.Lrng_large:
    stp     d8, d9, [sp, #-32]!
    stp     d10, d11, [sp, #16]

    subs    x3, x3, #12
    b.lo    .Lrng_tail

.p2align 4
.Lrng_loop12:
    ENCRYPT_12
    stp     q0, q1, [x2], #32
    stp     q2, q3, [x2], #32
    stp     q4, q5, [x2], #32
    stp     q6, q7, [x2], #32
    stp     q8, q9, [x2], #32
    stp     q10, q11, [x2], #32
    subs    x3, x3, #12
    b.hs    .Lrng_loop12

.Lrng_tail:
    adds    x3, x3, #12
    b.eq    .Lrng_restore
    cmp     x3, #8
    b.hi    .Lrng_tail_9_11

    /* 1..8 remaining blocks (includes the 128-block buffer refill tail of 8). */
    ENCRYPT_8
    STORE_1_8 .Lrng_restore
    b       .Lrng_restore

.Lrng_tail_9_11:
    ENCRYPT_12
    stp     q0, q1, [x2], #32
    stp     q2, q3, [x2], #32
    stp     q4, q5, [x2], #32
    stp     q6, q7, [x2], #32
    mov     v0.16b, v8.16b
    mov     v1.16b, v9.16b
    mov     v2.16b, v10.16b
    tbz     x3, #1, 4f
    stp     q0, q1, [x2], #32
    mov     v0.16b, v2.16b
4:
    tbz     x3, #0, .Lrng_restore
    str     q0, [x2]

.Lrng_restore:
    /* Wipe upper 64 bits of v8..v11 before restoring caller's d8..d11. */
    movi    v8.16b, #0
    movi    v9.16b, #0
    movi    v10.16b, #0
    movi    v11.16b, #0
    ldp     d10, d11, [sp, #16]
    ldp     d8, d9, [sp], #32

.Lrng_wipe_caller:
    movi    v0.16b, #0
    movi    v1.16b, #0
    movi    v2.16b, #0
    movi    v3.16b, #0
    movi    v4.16b, #0
    movi    v5.16b, #0
    movi    v6.16b, #0
    movi    v7.16b, #0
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
    ret
TURKEY_ASM_END turkey_rng_gen_arm64

TURKEY_ASM_NOTES
