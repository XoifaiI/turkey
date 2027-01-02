/*
 * curve25519_comb_arm64.S - AArch64 64-bit field multiply and constant-time selection from the
 * affine-Niels comb table (MIT OR Apache-2.0).
 *
 * Leaf functions, no stack.
 *
 * Register map (turkey_fe64_mul_arm64):
 *   x0: z[4] out, x1: x[4] in (reused as scratch), x2..x5: y[0..3],
 *   x6: x[i], x7..x14: 512-bit accumulator, x15..x17: mul/umulh temps.
 *
 * Register map (niels_select[_s2n]_ct_neon):
 *   x0: out (96 B), x1: tbl (8 * 96 B, any alignment), w2: idx, w3: neg,
 *   v0..v5: selected entry, v6: dup(idx), v7: index counter, v16: dup(1),
 *   v17..v22: loaded table entry, v23: cmeq mask, v24: dup(neg_mask),
 *   x5..x15: inline constant-time neg_p25519 on xy2d.
 */

#include "arm64_asm_abi.inc"

/* 64-bit mul+umulh field multiply mod p = 2^255 - 19 (x0=z, x1=x, x2=y). */
TURKEY_ASM_FUNC turkey_fe64_mul_arm64
    ldp     x3, x4, [x2, #16]
    ldp     x2, x5, [x2, #0]
    ldr     x6, [x1, #0]
    mul     x7, x6, x2
    umulh   x8, x6, x2
    mul     x12, x6, x5
    umulh   x9, x6, x5
    mul     x13, x6, x3
    umulh   x10, x6, x3
    mul     x14, x6, x4
    umulh   x11, x6, x4
    adds    x8, x8, x12
    adcs    x9, x9, x13
    adcs    x10, x10, x14
    adc     x11, x11, xzr

    ldr     x6, [x1, #8]
    mul     x13, x6, x2
    umulh   x14, x6, x2
    mul     x15, x6, x5
    umulh   x16, x6, x5
    adds    x8, x8, x13
    adcs    x9, x9, x15
    mul     x13, x6, x3
    umulh   x15, x6, x3
    mul     x17, x6, x4
    umulh   x12, x6, x4
    adcs    x10, x10, x13
    adcs    x11, x11, x17
    adc     x12, x12, xzr
    adds    x9, x9, x14
    adcs    x10, x10, x16
    adcs    x11, x11, x15
    adc     x12, x12, xzr

    ldr     x6, [x1, #16]
    mul     x14, x6, x2
    umulh   x15, x6, x2
    mul     x16, x6, x5
    umulh   x17, x6, x5
    adds    x9, x9, x14
    adcs    x10, x10, x16
    mul     x14, x6, x3
    umulh   x16, x6, x3
    adcs    x11, x11, x14
    mul     x14, x6, x4
    umulh   x13, x6, x4
    adcs    x12, x12, x14
    adc     x13, x13, xzr
    adds    x10, x10, x15
    adcs    x11, x11, x17
    adcs    x12, x12, x16
    adc     x13, x13, xzr

    ldr     x6, [x1, #24]
    mul     x1, x6, x2
    umulh   x15, x6, x2
    mul     x16, x6, x5
    umulh   x17, x6, x5
    adds    x10, x10, x1
    adcs    x11, x11, x16
    mul     x1, x6, x3
    umulh   x16, x6, x3
    adcs    x12, x12, x1
    mul     x1, x6, x4
    umulh   x14, x6, x4
    adcs    x13, x13, x1
    adc     x14, x14, xzr
    adds    x11, x11, x15
    adcs    x12, x12, x17
    adcs    x13, x13, x16
    adc     x14, x14, xzr

    mov     x1, #38
    mul     x2, x11, x1
    umulh   x3, x11, x1
    mul     x4, x12, x1
    umulh   x5, x12, x1
    mul     x6, x13, x1
    umulh   x15, x13, x1
    mul     x16, x14, x1
    umulh   x17, x14, x1
    adds    x7, x7, x2
    adcs    x8, x8, x4
    adcs    x9, x9, x6
    adcs    x10, x10, x16
    adc     x17, x17, xzr
    adds    x8, x8, x3
    adcs    x9, x9, x5
    adcs    x10, x10, x15
    adc     x17, x17, xzr

    lsl     x17, x17, #1
    orr     x17, x17, x10, lsr #63
    and     x10, x10, #0x7fffffffffffffff
    mov     x1, #19
    madd    x17, x17, x1, x1
    adds    x7, x7, x17
    adcs    x8, x8, xzr
    adcs    x9, x9, xzr
    adc     x10, x10, xzr
    tst     x10, #0x8000000000000000
    csel    x1, xzr, x1, ne
    subs    x7, x7, x1
    sbcs    x8, x8, xzr
    sbcs    x9, x9, xzr
    sbc     x10, x10, xzr
    and     x10, x10, #0x7fffffffffffffff
    stp     x7, x8, [x0, #0]
    stp     x9, x10, [x0, #16]
    ret
TURKEY_ASM_END turkey_fe64_mul_arm64

/* Scan one 96-byte Niels entry at [x1, #off] and merge into v0..v5. */
.macro NIELS_SCAN_STEP off, inc_ctr
    ldp     q17, q18, [x1, #\off]
    ldp     q19, q20, [x1, #(\off + 32)]
    ldp     q21, q22, [x1, #(\off + 64)]
    cmeq    v23.2d, v6.2d, v7.2d
    .if \inc_ctr
    add     v7.2d, v7.2d, v16.2d
    .endif
    bit     v0.16b, v17.16b, v23.16b
    bit     v1.16b, v18.16b, v23.16b
    bit     v2.16b, v19.16b, v23.16b
    bit     v3.16b, v20.16b, v23.16b
    bit     v4.16b, v21.16b, v23.16b
    bit     v5.16b, v22.16b, v23.16b
.endm

/* CT 8-entry affine-Niels select + conditional negate (swap_s2n=1 for s2n pepadd). */
.macro NIELS_SELECT_BODY swap_s2n
    mov     w2, w2
    dup     v6.2d, x2
    movi    v7.2d, #0
    mov     x5, #1
    dup     v16.2d, x5
    ldp     q17, q18, [x1, #0]
    ldp     q19, q20, [x1, #32]
    ldp     q21, q22, [x1, #64]
    cmeq    v23.2d, v6.2d, v7.2d
    add     v7.2d, v7.2d, v16.2d
    and     v0.16b, v17.16b, v23.16b
    and     v1.16b, v18.16b, v23.16b
    and     v2.16b, v19.16b, v23.16b
    and     v3.16b, v20.16b, v23.16b
    and     v4.16b, v21.16b, v23.16b
    and     v5.16b, v22.16b, v23.16b
    NIELS_SCAN_STEP 96, 1
    NIELS_SCAN_STEP 192, 1
    NIELS_SCAN_STEP 288, 1
    NIELS_SCAN_STEP 384, 1
    NIELS_SCAN_STEP 480, 1
    NIELS_SCAN_STEP 576, 1
    NIELS_SCAN_STEP 672, 0
    and     x5, x3, #1
    neg     x5, x5
    dup     v24.2d, x5
    eor     v17.16b, v0.16b, v2.16b
    eor     v18.16b, v1.16b, v3.16b
    and     v17.16b, v17.16b, v24.16b
    and     v18.16b, v18.16b, v24.16b
    eor     v0.16b, v0.16b, v17.16b
    eor     v1.16b, v1.16b, v18.16b
    eor     v2.16b, v2.16b, v17.16b
    eor     v3.16b, v3.16b, v18.16b
    .if \swap_s2n
    stp     q2, q3, [x0, #0]
    stp     q0, q1, [x0, #32]
    .else
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    .endif
    umov    x5, v4.d[0]
    umov    x6, v4.d[1]
    umov    x7, v5.d[0]
    umov    x8, v5.d[1]
    mov     x9, #-19
    mov     x13, #-1
    lsr     x11, x13, #1
    subs    x9, x9, x5
    sbcs    x10, x13, x6
    sbcs    x12, x13, x7
    sbc     x11, x11, x8
    orr     x14, x5, x6
    orr     x15, x7, x8
    orr     x14, x14, x15
    tst     w3, #1
    ccmp    x14, #0, #4, ne
    csel    x5, x9, x5, ne
    csel    x6, x10, x6, ne
    csel    x7, x12, x7, ne
    csel    x8, x11, x8, ne
    stp     x5, x6, [x0, #64]
    stp     x7, x8, [x0, #80]
    ret
.endm

TURKEY_ASM_FUNC turkey_ed25519_niels_select_ct_neon
    NIELS_SELECT_BODY 0
TURKEY_ASM_END turkey_ed25519_niels_select_ct_neon

TURKEY_ASM_FUNC turkey_ed25519_niels_select_s2n_ct_neon
    NIELS_SELECT_BODY 1
TURKEY_ASM_END turkey_ed25519_niels_select_s2n_ct_neon

/* Convert ed25519_niels_t (x1) + is_sub (w2) to s2n pepadd layout (x0). */
TURKEY_ASM_FUNC turkey_ed25519_niels_to_s2n_arm64
    ldp     q0, q1, [x1, #0]
    ldp     q2, q3, [x1, #32]
    ldp     x5, x6, [x1, #64]
    ldp     x7, x8, [x1, #80]
    cmp     w2, #0
    csetm   x3, ne
    dup     v4.2d, x3
    mov     x9, #-19
    mov     x13, #-1
    lsr     x11, x13, #1
    eor     v5.16b, v2.16b, v0.16b
    eor     v6.16b, v3.16b, v1.16b
    subs    x9, x9, x5
    sbcs    x10, x13, x6
    sbcs    x12, x13, x7
    sbc     x11, x11, x8
    and     v5.16b, v5.16b, v4.16b
    and     v6.16b, v6.16b, v4.16b
    orr     x14, x5, x6
    orr     x15, x7, x8
    eor     v2.16b, v2.16b, v5.16b
    eor     v3.16b, v3.16b, v6.16b
    eor     v0.16b, v0.16b, v5.16b
    eor     v1.16b, v1.16b, v6.16b
    orr     x14, x14, x15
    cmp     w2, #0
    ccmp    x14, #0, #4, ne
    csel    x5, x9, x5, ne
    csel    x6, x10, x6, ne
    csel    x7, x12, x7, ne
    csel    x8, x11, x8, ne
    stp     q2, q3, [x0, #0]
    stp     q0, q1, [x0, #32]
    stp     x5, x6, [x0, #64]
    stp     x7, x8, [x0, #80]
    ret
TURKEY_ASM_END turkey_ed25519_niels_to_s2n_arm64

TURKEY_ASM_NOTES
