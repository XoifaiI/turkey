/*
 * poly1305_arm64.S - Poly1305 for AArch64: scalar radix-2^64, NEON radix-2^26, and both combined
 * (MIT OR Apache-2.0).
 *
 * No secrets are written to the stack; frames only hold the caller's registers.
 */

#include "arm64_asm_abi.inc"

/*
 * void turkey_poly1305_p64_4way_asm(
 *     uint64_t h[3], const p64_pow_t pk[4], const uint8_t *data, size_t nchunks4
 * )
 * 4 blocks (64 B) per iteration with one reduction, radix 2^64.
 * Regs: x0=h_ptr, x1=pk, x2=data, x3=nchunks4, x4..x6=h0..h2, x7=1,
 *       x8..x12=acc, x13..x16,x19..x23=temps.
 */
TURKEY_ASM_FUNC turkey_poly1305_p64_4way_asm
    cbz  x3, .Lturkey_poly1305_p64_4way_asm_ret
    sub  sp, sp, #48
    stp  x19, x20, [sp, #0]
    stp  x21, x22, [sp, #16]
    str  x23,      [sp, #32]
    ldp  x4,  x5,  [x0, #0]
    ldr  x6,       [x0, #16]
    mov  x7, #1
.p2align 4
.Lturkey_poly1305_p64_4way_asm_loop:
    ldp  x13, x14, [x2, #48]
    ldp  x15, x16, [x1, #0]
    mul   x8,  x13, x15
    umulh x9,  x13, x15
    mul   x19, x13, x16
    umulh x10, x13, x16
    mul   x20, x14, x15
    umulh x21, x14, x15
    mul   x22, x14, x16
    umulh x11, x14, x16
    adds  x9,  x9,  x19
    adcs  x10, x10, x22
    adc   x11, x11, xzr
    adds  x9,  x9,  x20
    adcs  x10, x10, x21
    adc   x11, x11, xzr
    adds  x10, x10, x15
    adcs  x11, x11, x16
    adc   x12, xzr, xzr
    ldp  x13, x14, [x2, #32]
    ldp  x15, x16, [x1, #32]
    ldr  x23,      [x1, #48]
    mul   x19, x13, x15
    umulh x20, x13, x15
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    mul   x19, x13, x16
    umulh x20, x13, x16
    mul   x21, x14, x23
    umulh x22, x14, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x14, x15
    umulh x20, x14, x15
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x16
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x2, #16]
    ldp  x15, x16, [x1, #64]
    ldr  x23,      [x1, #80]
    mul   x19, x13, x15
    umulh x20, x13, x15
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    mul   x19, x13, x16
    umulh x20, x13, x16
    mul   x21, x14, x23
    umulh x22, x14, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x14, x15
    umulh x20, x14, x15
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x16
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x2, #0]
    add  x2,  x2,  #64
    ldp  x15, x16, [x1, #96]
    ldr  x23,      [x1, #112]
    adds  x4,  x4,  x13
    adcs  x5,  x5,  x14
    adc   x6,  x6,  x7
    mul   x19, x4,  x15
    umulh x20, x4,  x15
    mul   x21, x5,  x16
    umulh x22, x5,  x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    mul   x19, x4,  x16
    umulh x20, x4,  x16
    mul   x21, x6,  x16
    umulh x22, x6,  x16
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x5,  x15
    umulh x20, x5,  x15
    mul   x21, x5,  x23
    umulh x22, x5,  x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x6,  x15
    umulh x20, x6,  x15
    madd  x12, x6,  x23, x12
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    mul   x19, x4,  x23
    umulh x20, x4,  x23
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    lsl   x19, x13, #2
    extr  x20, x14, x13, #62
    extr  x21, x15, x14, #62
    adds  x19, x19, x13
    adcs  x20, x20, x14
    adc   x21, x21, x15
    and   x6,  x10, #3
    adds  x4,  x8,  x19
    adcs  x5,  x9,  x20
    adc   x6,  x6,  x21
    and   x19, x6,  #-4
    add   x19, x19, x6,  lsr #2
    and   x6,  x6,  #3
    adds  x4,  x4,  x19
    adcs  x5,  x5,  xzr
    adc   x6,  x6,  xzr
    subs  x3,  x3,  #1
    b.ne .Lturkey_poly1305_p64_4way_asm_loop
    stp  x4,  x5,  [x0, #0]
    str  x6,       [x0, #16]
    ldr  x23,      [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp, #0]
    add  sp, sp, #48
.Lturkey_poly1305_p64_4way_asm_ret:
    ret
TURKEY_ASM_END turkey_poly1305_p64_4way_asm

/*
 * void turkey_poly1305_neon_2l4b_asm(
 *     uint64_t h26[5], const uint8_t *data, size_t nchunks4, const uint32_t pw[40]
 * )
 * 2 NEON lanes, 4 blocks (64 B) per iteration, radix 2^26.
 * pw[0..19]=pack(r^2,r^4), pw[20..39]=pack(r^1,r^2).
 * Regs: v0..v4=d, v8..v12=s, v13=mask26, v14=hibit24, v15..v19=m,
 *       v20..v24=pw, v25..v29=temps.
 */
TURKEY_ASM_FUNC turkey_poly1305_neon_2l4b_asm
    cbz  x2, .Lturkey_poly1305_neon_2l4b_asm_ret
    sub  sp, sp, #64
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    movz x9, #0xffff
    movk x9, #0x03ff, lsl #16
    dup  v13.2d, x9
    movz x9, #0x0100, lsl #16
    dup  v14.2d, x9
    ldp  q20, q21, [x3, #0]
    ldp  q22, q23, [x3, #32]
    ldr  q24,      [x3, #64]
    movi v25.2d, #0
    movi v26.2d, #0
    movi v27.2d, #0
    movi v28.2d, #0
    movi v29.2d, #0
    ldp  x9,  x10, [x0, #0]
    ldp  x11, x12, [x0, #16]
    ldr  x13,      [x0, #32]
    mov  v25.d[0], x9
    mov  v26.d[0], x10
    mov  v27.d[0], x11
    mov  v28.d[0], x12
    mov  v29.d[0], x13
    ldp  q0, q1, [x1, #0]
    zip1 v2.2d, v0.2d, v1.2d
    zip2 v3.2d, v0.2d, v1.2d
    and  v15.16b, v2.16b, v13.16b
    ushr v0.2d,  v2.2d,  #26
    shl  v17.2d,  v3.2d,  #12
    ushr v1.2d,  v3.2d,  #14
    ushr v19.2d,  v3.2d,  #40
    sri  v17.2d,  v2.2d,  #52
    and  v16.16b, v0.16b, v13.16b
    and  v18.16b, v1.16b, v13.16b
    and  v17.16b, v17.16b, v13.16b
    orr  v19.16b, v19.16b, v14.16b
    add  v15.2d, v15.2d, v25.2d
    add  v16.2d, v16.2d, v26.2d
    add  v17.2d, v17.2d, v27.2d
    add  v18.2d, v18.2d, v28.2d
    add  v19.2d, v19.2d, v29.2d
    xtn  v15.2s, v15.2d
    xtn  v16.2s, v16.2d
    xtn  v17.2s, v17.2d
    xtn  v18.2s, v18.2d
    xtn  v19.2s, v19.2d
    ldp  q25, q26, [x1, #32]
    zip1 v27.2d, v25.2d, v26.2d
    zip2 v28.2d, v25.2d, v26.2d
    and  v0.16b, v27.16b, v13.16b
    ushr v25.2d,  v27.2d,  #26
    shl  v2.2d,  v28.2d,  #12
    ushr v26.2d,  v28.2d,  #14
    ushr v4.2d,  v28.2d,  #40
    sri  v2.2d,  v27.2d,  #52
    and  v1.16b, v25.16b, v13.16b
    and  v3.16b, v26.16b, v13.16b
    and  v2.16b, v2.16b, v13.16b
    orr  v4.16b, v4.16b, v14.16b
    umlal v0.2d, v15.2s, v20.s[0]
    umlal v1.2d, v15.2s, v20.s[2]
    umlal v2.2d, v15.2s, v21.s[0]
    umlal v3.2d, v15.2s, v21.s[2]
    umlal v4.2d, v15.2s, v22.s[0]
    umlal v0.2d, v16.2s, v24.s[0]
    umlal v1.2d, v16.2s, v20.s[0]
    umlal v2.2d, v16.2s, v20.s[2]
    umlal v3.2d, v16.2s, v21.s[0]
    umlal v4.2d, v16.2s, v21.s[2]
    umlal v0.2d, v17.2s, v23.s[2]
    umlal v1.2d, v17.2s, v24.s[0]
    umlal v2.2d, v17.2s, v20.s[0]
    umlal v3.2d, v17.2s, v20.s[2]
    umlal v4.2d, v17.2s, v21.s[0]
    umlal v0.2d, v18.2s, v23.s[0]
    umlal v1.2d, v18.2s, v23.s[2]
    umlal v2.2d, v18.2s, v24.s[0]
    umlal v3.2d, v18.2s, v20.s[0]
    umlal v4.2d, v18.2s, v20.s[2]
    umlal v0.2d, v19.2s, v22.s[2]
    umlal v1.2d, v19.2s, v23.s[0]
    umlal v2.2d, v19.2s, v23.s[2]
    umlal v3.2d, v19.2s, v24.s[0]
    umlal v4.2d, v19.2s, v20.s[0]
    usra v1.2d, v0.2d, #26
    and  v0.16b, v0.16b, v13.16b
    usra v4.2d, v3.2d, #26
    and  v3.16b, v3.16b, v13.16b
    usra v2.2d, v1.2d, #26
    and  v1.16b, v1.16b, v13.16b
    ushr v25.2d,  v4.2d, #26
    and  v4.16b, v4.16b, v13.16b
    shl  v26.2d,  v25.2d, #2
    add  v25.2d,  v25.2d, v26.2d
    usra v3.2d, v2.2d, #26
    and  v2.16b, v2.16b, v13.16b
    add  v0.2d, v0.2d, v25.2d
    usra v1.2d, v0.2d, #26
    and  v0.16b, v0.16b, v13.16b
    usra v4.2d, v3.2d, #26
    and  v3.16b, v3.16b, v13.16b
    xtn  v8.2s, v0.2d
    xtn  v9.2s, v1.2d
    xtn  v10.2s, v2.2d
    xtn  v11.2s, v3.2d
    xtn  v12.2s, v4.2d
    subs x2, x2, #1
    b.eq .Lturkey_poly1305_neon_2l4b_asm_fin
.p2align 4
.Lturkey_poly1305_neon_2l4b_asm_loop:
    add  x1, x1, #64
    ldp  q25, q26, [x1, #0]
    zip1 v27.2d, v25.2d, v26.2d
    zip2 v28.2d, v25.2d, v26.2d
    and  v15.16b, v27.16b, v13.16b
    ushr v25.2d,  v27.2d,  #26
    shl  v17.2d,  v28.2d,  #12
    ushr v26.2d,  v28.2d,  #14
    ushr v19.2d,  v28.2d,  #40
    sri  v17.2d,  v27.2d,  #52
    and  v16.16b, v25.16b, v13.16b
    and  v18.16b, v26.16b, v13.16b
    and  v17.16b, v17.16b, v13.16b
    orr  v19.16b, v19.16b, v14.16b
    xtn  v15.2s, v15.2d
    xtn  v16.2s, v16.2d
    xtn  v17.2s, v17.2d
    xtn  v18.2s, v18.2d
    xtn  v19.2s, v19.2d
    ldp  q25, q26, [x1, #32]
    zip1 v27.2d, v25.2d, v26.2d
    zip2 v28.2d, v25.2d, v26.2d
    and  v0.16b, v27.16b, v13.16b
    ushr v25.2d,  v27.2d,  #26
    shl  v2.2d,  v28.2d,  #12
    ushr v26.2d,  v28.2d,  #14
    ushr v4.2d,  v28.2d,  #40
    sri  v2.2d,  v27.2d,  #52
    and  v1.16b, v25.16b, v13.16b
    and  v3.16b, v26.16b, v13.16b
    and  v2.16b, v2.16b, v13.16b
    orr  v4.16b, v4.16b, v14.16b
    umlal v0.2d, v15.2s, v20.s[0]
    umlal v1.2d, v15.2s, v20.s[2]
    umlal v2.2d, v15.2s, v21.s[0]
    umlal v3.2d, v15.2s, v21.s[2]
    umlal v4.2d, v15.2s, v22.s[0]
    umlal v0.2d, v16.2s, v24.s[0]
    umlal v1.2d, v16.2s, v20.s[0]
    umlal v2.2d, v16.2s, v20.s[2]
    umlal v3.2d, v16.2s, v21.s[0]
    umlal v4.2d, v16.2s, v21.s[2]
    umlal v0.2d, v17.2s, v23.s[2]
    umlal v1.2d, v17.2s, v24.s[0]
    umlal v2.2d, v17.2s, v20.s[0]
    umlal v3.2d, v17.2s, v20.s[2]
    umlal v4.2d, v17.2s, v21.s[0]
    umlal v0.2d, v18.2s, v23.s[0]
    umlal v1.2d, v18.2s, v23.s[2]
    umlal v2.2d, v18.2s, v24.s[0]
    umlal v3.2d, v18.2s, v20.s[0]
    umlal v4.2d, v18.2s, v20.s[2]
    umlal v0.2d, v19.2s, v22.s[2]
    umlal v1.2d, v19.2s, v23.s[0]
    umlal v2.2d, v19.2s, v23.s[2]
    umlal v3.2d, v19.2s, v24.s[0]
    umlal v4.2d, v19.2s, v20.s[0]
    umlal v0.2d, v8.2s, v20.s[1]
    umlal v1.2d, v8.2s, v20.s[3]
    umlal v2.2d, v8.2s, v21.s[1]
    umlal v3.2d, v8.2s, v21.s[3]
    umlal v4.2d, v8.2s, v22.s[1]
    umlal v0.2d, v9.2s, v24.s[1]
    umlal v1.2d, v9.2s, v20.s[1]
    umlal v2.2d, v9.2s, v20.s[3]
    umlal v3.2d, v9.2s, v21.s[1]
    umlal v4.2d, v9.2s, v21.s[3]
    umlal v0.2d, v10.2s, v23.s[3]
    umlal v1.2d, v10.2s, v24.s[1]
    umlal v2.2d, v10.2s, v20.s[1]
    umlal v3.2d, v10.2s, v20.s[3]
    umlal v4.2d, v10.2s, v21.s[1]
    umlal v0.2d, v11.2s, v23.s[1]
    umlal v1.2d, v11.2s, v23.s[3]
    umlal v2.2d, v11.2s, v24.s[1]
    umlal v3.2d, v11.2s, v20.s[1]
    umlal v4.2d, v11.2s, v20.s[3]
    umlal v0.2d, v12.2s, v22.s[3]
    umlal v1.2d, v12.2s, v23.s[1]
    umlal v2.2d, v12.2s, v23.s[3]
    umlal v3.2d, v12.2s, v24.s[1]
    umlal v4.2d, v12.2s, v20.s[1]
    usra v1.2d, v0.2d, #26
    and  v0.16b, v0.16b, v13.16b
    usra v4.2d, v3.2d, #26
    and  v3.16b, v3.16b, v13.16b
    usra v2.2d, v1.2d, #26
    and  v1.16b, v1.16b, v13.16b
    ushr v25.2d,  v4.2d, #26
    and  v4.16b, v4.16b, v13.16b
    shl  v26.2d,  v25.2d, #2
    add  v25.2d,  v25.2d, v26.2d
    usra v3.2d, v2.2d, #26
    and  v2.16b, v2.16b, v13.16b
    add  v0.2d, v0.2d, v25.2d
    usra v1.2d, v0.2d, #26
    and  v0.16b, v0.16b, v13.16b
    usra v4.2d, v3.2d, #26
    and  v3.16b, v3.16b, v13.16b
    xtn  v8.2s, v0.2d
    xtn  v9.2s, v1.2d
    xtn  v10.2s, v2.2d
    xtn  v11.2s, v3.2d
    xtn  v12.2s, v4.2d
    subs x2, x2, #1
    b.ne .Lturkey_poly1305_neon_2l4b_asm_loop
.Lturkey_poly1305_neon_2l4b_asm_fin:
    ldp  q20, q21, [x3, #80]
    ldp  q22, q23, [x3, #112]
    ldr  q24,      [x3, #144]
    umull v0.2d, v8.2s, v20.s[1]
    umull v1.2d, v8.2s, v20.s[3]
    umull v2.2d, v8.2s, v21.s[1]
    umull v3.2d, v8.2s, v21.s[3]
    umull v4.2d, v8.2s, v22.s[1]
    umlal v0.2d, v9.2s, v24.s[1]
    umlal v1.2d, v9.2s, v20.s[1]
    umlal v2.2d, v9.2s, v20.s[3]
    umlal v3.2d, v9.2s, v21.s[1]
    umlal v4.2d, v9.2s, v21.s[3]
    umlal v0.2d, v10.2s, v23.s[3]
    umlal v1.2d, v10.2s, v24.s[1]
    umlal v2.2d, v10.2s, v20.s[1]
    umlal v3.2d, v10.2s, v20.s[3]
    umlal v4.2d, v10.2s, v21.s[1]
    umlal v0.2d, v11.2s, v23.s[1]
    umlal v1.2d, v11.2s, v23.s[3]
    umlal v2.2d, v11.2s, v24.s[1]
    umlal v3.2d, v11.2s, v20.s[1]
    umlal v4.2d, v11.2s, v20.s[3]
    umlal v0.2d, v12.2s, v22.s[3]
    umlal v1.2d, v12.2s, v23.s[1]
    umlal v2.2d, v12.2s, v23.s[3]
    umlal v3.2d, v12.2s, v24.s[1]
    umlal v4.2d, v12.2s, v20.s[1]
    umull v15.2d, v8.2s, v20.s[0]
    umull v16.2d, v8.2s, v20.s[2]
    umull v17.2d, v8.2s, v21.s[0]
    umull v18.2d, v8.2s, v21.s[2]
    umull v19.2d, v8.2s, v22.s[0]
    umlal v15.2d, v9.2s, v24.s[0]
    umlal v16.2d, v9.2s, v20.s[0]
    umlal v17.2d, v9.2s, v20.s[2]
    umlal v18.2d, v9.2s, v21.s[0]
    umlal v19.2d, v9.2s, v21.s[2]
    umlal v15.2d, v10.2s, v23.s[2]
    umlal v16.2d, v10.2s, v24.s[0]
    umlal v17.2d, v10.2s, v20.s[0]
    umlal v18.2d, v10.2s, v20.s[2]
    umlal v19.2d, v10.2s, v21.s[0]
    umlal v15.2d, v11.2s, v23.s[0]
    umlal v16.2d, v11.2s, v23.s[2]
    umlal v17.2d, v11.2s, v24.s[0]
    umlal v18.2d, v11.2s, v20.s[0]
    umlal v19.2d, v11.2s, v20.s[2]
    umlal v15.2d, v12.2s, v22.s[2]
    umlal v16.2d, v12.2s, v23.s[0]
    umlal v17.2d, v12.2s, v23.s[2]
    umlal v18.2d, v12.2s, v24.s[0]
    umlal v19.2d, v12.2s, v20.s[0]
    mov  x9,  v0.d[0]
    mov  x10, v15.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #0]
    mov  x9,  v1.d[0]
    mov  x10, v16.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #8]
    mov  x9,  v2.d[0]
    mov  x10, v17.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #16]
    mov  x9,  v3.d[0]
    mov  x10, v18.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #24]
    mov  x9,  v4.d[0]
    mov  x10, v19.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #32]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    add  sp, sp, #64
.Lturkey_poly1305_neon_2l4b_asm_ret:
    ret
TURKEY_ASM_END turkey_poly1305_neon_2l4b_asm

/*
 * void turkey_poly1305_hybrid_10b_asm(
 *     uint64_t h26[5], const uint8_t *data, size_t nchunks10,
 *     const uint32_t pw_neon[60], const p64_pow_t pk_s[2], uint64_t hs[3]
 * )
 * 160 B per iteration: 8 blocks in NEON and 2 in scalar radix 2^64.
 * 144 B frame for d8..d15, x19..x28.
 */
TURKEY_ASM_FUNC turkey_poly1305_hybrid_10b_asm
    cbz  x2, .Lturkey_poly1305_hybrid_10b_asm_ret
    sub  sp, sp, #144
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    stp  x25, x26, [sp, #112]
    stp  x27, x28, [sp, #128]
    movz x9, #0xffff
    movk x9, #0x03ff, lsl #16
    dup  v13.2d, x9
    movz x9, #0x0100, lsl #16
    dup  v14.2d, x9
    ldp  q20, q21, [x3, #0]
    ldp  q22, q23, [x3, #32]
    ldr  q24,      [x3, #64]
    ldp  q25, q26, [x3, #80]
    ldp  q27, q28, [x3, #112]
    ldr  q29,      [x3, #144]
    movi v8.2d,  #0
    movi v9.2d,  #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    ldp  x9,  x10, [x0, #0]
    ldp  x11, x12, [x0, #16]
    ldr  x13,      [x0, #32]
    mov  v8.d[0],  x9
    mov  v9.d[0],  x10
    mov  v10.d[0], x11
    mov  v11.d[0], x12
    mov  v12.d[0], x13
    ldp  q5, q6, [x1, #96]
    ldp  x8,  x9,  [x1, #144]
    zip1 v7.2d, v5.2d, v6.2d
    zip2 v30.2d, v5.2d, v6.2d
    and  v0.16b, v7.16b, v13.16b
    mov  x10, #1
    ushr v5.2d,  v7.2d,  #26
    shl  v2.2d,  v30.2d,  #12
    ushr v6.2d,  v30.2d,  #14
    ushr v4.2d,  v30.2d,  #40
    mov  x11, #0
    sri  v2.2d,  v7.2d,  #52
    and  v1.16b, v5.16b, v13.16b
    and  v3.16b, v6.16b, v13.16b
    and  v2.16b, v2.16b, v13.16b
    mov  x12, #0
    orr  v4.16b, v4.16b, v14.16b
    ldp  q5, q6, [x1, #64]
    zip1 v7.2d, v5.2d, v6.2d
    zip2 v30.2d, v5.2d, v6.2d
    ldp  x13, x14, [x1, #128]
    and  v15.16b, v7.16b, v13.16b
    ushr v5.2d,  v7.2d,  #26
    shl  v17.2d,  v30.2d,  #12
    ushr v6.2d,  v30.2d,  #14
    ldp  x15, x16, [x4, #0]
    ushr v19.2d,  v30.2d,  #40
    sri  v17.2d,  v7.2d,  #52
    and  v16.16b, v5.16b, v13.16b
    and  v18.16b, v6.16b, v13.16b
    mul   x19, x13, x15
    umulh x20, x13, x15
    and  v17.16b, v17.16b, v13.16b
    orr  v19.16b, v19.16b, v14.16b
    xtn  v15.2s, v15.2d
    xtn  v16.2s, v16.2d
    mul   x21, x14, x16
    umulh x22, x14, x16
    xtn  v17.2s, v17.2d
    xtn  v18.2s, v18.2d
    xtn  v19.2s, v19.2d
    adds  x8,  x8,  x19
    umlal v0.2d, v15.2s, v20.s[0]
    umlal v1.2d, v15.2s, v20.s[2]
    umlal v2.2d, v15.2s, v21.s[0]
    umlal v3.2d, v15.2s, v21.s[2]
    adcs  x9,  x9,  x20
    umlal v4.2d, v15.2s, v22.s[0]
    umlal v0.2d, v16.2s, v24.s[0]
    umlal v1.2d, v16.2s, v20.s[0]
    umlal v2.2d, v16.2s, v20.s[2]
    adcs  x10, x10, x21
    umlal v3.2d, v16.2s, v21.s[0]
    umlal v4.2d, v16.2s, v21.s[2]
    umlal v0.2d, v17.2s, v23.s[2]
    umlal v1.2d, v17.2s, v24.s[0]
    adcs  x11, x11, x22
    umlal v2.2d, v17.2s, v20.s[0]
    umlal v3.2d, v17.2s, v20.s[2]
    umlal v4.2d, v17.2s, v21.s[0]
    umlal v0.2d, v18.2s, v23.s[0]
    adc   x12, x12, xzr
    umlal v1.2d, v18.2s, v23.s[2]
    umlal v2.2d, v18.2s, v24.s[0]
    umlal v3.2d, v18.2s, v20.s[0]
    umlal v4.2d, v18.2s, v20.s[2]
    mul   x19, x13, x16
    umulh x20, x13, x16
    umlal v0.2d, v19.2s, v22.s[2]
    umlal v1.2d, v19.2s, v23.s[0]
    umlal v2.2d, v19.2s, v23.s[2]
    umlal v3.2d, v19.2s, v24.s[0]
    mul   x21, x14, x15
    umulh x22, x14, x15
    umlal v4.2d, v19.2s, v20.s[0]
    ldp  q5, q6, [x1, #32]
    zip1 v7.2d, v5.2d, v6.2d
    zip2 v30.2d, v5.2d, v6.2d
    adds  x9,  x9,  x19
    and  v15.16b, v7.16b, v13.16b
    ushr v5.2d,  v7.2d,  #26
    shl  v17.2d,  v30.2d,  #12
    adcs  x10, x10, x20
    ushr v6.2d,  v30.2d,  #14
    ushr v19.2d,  v30.2d,  #40
    sri  v17.2d,  v7.2d,  #52
    and  v16.16b, v5.16b, v13.16b
    adcs  x11, x11, x16
    and  v18.16b, v6.16b, v13.16b
    and  v17.16b, v17.16b, v13.16b
    orr  v19.16b, v19.16b, v14.16b
    xtn  v15.2s, v15.2d
    adc   x12, x12, xzr
    xtn  v16.2s, v16.2d
    xtn  v17.2s, v17.2d
    xtn  v18.2s, v18.2d
    xtn  v19.2s, v19.2d
    adds  x9,  x9,  x21
    umlal v0.2d, v15.2s, v20.s[1]
    umlal v1.2d, v15.2s, v20.s[3]
    umlal v2.2d, v15.2s, v21.s[1]
    umlal v3.2d, v15.2s, v21.s[3]
    adcs  x10, x10, x22
    umlal v4.2d, v15.2s, v22.s[1]
    umlal v0.2d, v16.2s, v24.s[1]
    umlal v1.2d, v16.2s, v20.s[1]
    umlal v2.2d, v16.2s, v20.s[3]
    adcs  x11, x11, xzr
    umlal v3.2d, v16.2s, v21.s[1]
    umlal v4.2d, v16.2s, v21.s[3]
    umlal v0.2d, v17.2s, v23.s[3]
    umlal v1.2d, v17.2s, v24.s[1]
    adc   x12, x12, xzr
    umlal v2.2d, v17.2s, v20.s[1]
    umlal v3.2d, v17.2s, v20.s[3]
    umlal v4.2d, v17.2s, v21.s[1]
    adds  x10, x10, x15
    umlal v0.2d, v18.2s, v23.s[1]
    umlal v1.2d, v18.2s, v23.s[3]
    umlal v2.2d, v18.2s, v24.s[1]
    umlal v3.2d, v18.2s, v20.s[1]
    adcs  x11, x11, xzr
    umlal v4.2d, v18.2s, v20.s[3]
    umlal v0.2d, v19.2s, v22.s[3]
    umlal v1.2d, v19.2s, v23.s[1]
    umlal v2.2d, v19.2s, v23.s[3]
    adc   x12, x12, xzr
    umlal v3.2d, v19.2s, v24.s[1]
    umlal v4.2d, v19.2s, v20.s[1]
    ldp  q5, q6, [x1, #0]
    zip1 v7.2d, v5.2d, v6.2d
    extr  x13, x11, x10, #2
    zip2 v30.2d, v5.2d, v6.2d
    and  v15.16b, v7.16b, v13.16b
    ushr v5.2d,  v7.2d,  #26
    shl  v17.2d,  v30.2d,  #12
    extr  x14, x12, x11, #2
    ushr v6.2d,  v30.2d,  #14
    ushr v19.2d,  v30.2d,  #40
    sri  v17.2d,  v7.2d,  #52
    and  v16.16b, v5.16b, v13.16b
    lsr   x15, x12, #2
    and  v18.16b, v6.16b, v13.16b
    and  v17.16b, v17.16b, v13.16b
    orr  v19.16b, v19.16b, v14.16b
    add  v15.2d, v15.2d, v8.2d
    lsl   x19, x13, #2
    add  v16.2d, v16.2d, v9.2d
    add  v17.2d, v17.2d, v10.2d
    add  v18.2d, v18.2d, v11.2d
    add  v19.2d, v19.2d, v12.2d
    extr  x20, x14, x13, #62
    xtn  v15.2s, v15.2d
    xtn  v16.2s, v16.2d
    xtn  v17.2s, v17.2d
    extr  x21, x15, x14, #62
    xtn  v18.2s, v18.2d
    xtn  v19.2s, v19.2d
    umull v5.2d, v15.2s, v25.s[0]
    umull v6.2d, v15.2s, v25.s[2]
    adds  x19, x19, x13
    umull v7.2d, v15.2s, v26.s[0]
    umull v30.2d, v15.2s, v26.s[2]
    umull v31.2d, v15.2s, v27.s[0]
    umlal v5.2d, v16.2s, v29.s[0]
    adcs  x20, x20, x14
    umlal v6.2d, v16.2s, v25.s[0]
    umlal v7.2d, v16.2s, v25.s[2]
    umlal v30.2d, v16.2s, v26.s[0]
    umlal v31.2d, v16.2s, v26.s[2]
    adc   x21, x21, x15
    umlal v5.2d, v17.2s, v28.s[2]
    umlal v6.2d, v17.2s, v29.s[0]
    umlal v7.2d, v17.2s, v25.s[0]
    umlal v30.2d, v17.2s, v25.s[2]
    and   x26, x10, #3
    umlal v31.2d, v17.2s, v26.s[0]
    umlal v5.2d, v18.2s, v28.s[0]
    umlal v6.2d, v18.2s, v28.s[2]
    umlal v7.2d, v18.2s, v29.s[0]
    adds  x24, x8,  x19
    umlal v30.2d, v18.2s, v25.s[0]
    umlal v31.2d, v18.2s, v25.s[2]
    umlal v5.2d, v19.2s, v27.s[2]
    umlal v6.2d, v19.2s, v28.s[0]
    adcs  x25, x9,  x20
    umlal v7.2d, v19.2s, v28.s[2]
    umlal v30.2d, v19.2s, v29.s[0]
    umlal v31.2d, v19.2s, v25.s[0]
    adc   x26, x26, x21
    add  v0.2d, v0.2d, v5.2d
    add  v1.2d, v1.2d, v6.2d
    add  v2.2d, v2.2d, v7.2d
    add  v3.2d, v3.2d, v30.2d
    and   x19, x26, #-4
    add  v4.2d, v4.2d, v31.2d
    usra v1.2d, v0.2d, #26
    and  v0.16b, v0.16b, v13.16b
    usra v4.2d, v3.2d, #26
    add   x19, x19, x26, lsr #2
    and  v3.16b, v3.16b, v13.16b
    usra v2.2d, v1.2d, #26
    and  v1.16b, v1.16b, v13.16b
    ushr v5.2d,  v4.2d, #26
    and   x26, x26, #3
    and  v4.16b, v4.16b, v13.16b
    shl  v6.2d,  v5.2d, #2
    add  v5.2d,  v5.2d, v6.2d
    usra v3.2d, v2.2d, #26
    adds  x24, x24, x19
    and  v2.16b, v2.16b, v13.16b
    add  v0.2d, v0.2d, v5.2d
    usra v1.2d, v0.2d, #26
    and  v0.16b, v0.16b, v13.16b
    adcs  x25, x25, xzr
    usra v4.2d, v3.2d, #26
    and  v3.16b, v3.16b, v13.16b
    xtn  v8.2s, v0.2d
    xtn  v9.2s, v1.2d
    adc   x26, x26, xzr
    xtn  v10.2s, v2.2d
    xtn  v11.2s, v3.2d
    xtn  v12.2s, v4.2d
    subs x2, x2, #1
    b.eq .Lturkey_poly1305_hybrid_10b_asm_fin
.p2align 4
.Lturkey_poly1305_hybrid_10b_asm_loop:
    add  x1, x1, #160
    ldp  q5, q6, [x1, #96]
    ldp  x8,  x9,  [x1, #144]
    zip1 v7.2d, v5.2d, v6.2d
    zip2 v30.2d, v5.2d, v6.2d
    mov  x10, #1
    and  v0.16b, v7.16b, v13.16b
    ushr v5.2d,  v7.2d,  #26
    shl  v2.2d,  v30.2d,  #12
    mov  x11, #0
    ushr v6.2d,  v30.2d,  #14
    ushr v4.2d,  v30.2d,  #40
    mov  x12, #0
    sri  v2.2d,  v7.2d,  #52
    and  v1.16b, v5.16b, v13.16b
    and  v3.16b, v6.16b, v13.16b
    ldp  x13, x14, [x1, #128]
    and  v2.16b, v2.16b, v13.16b
    orr  v4.16b, v4.16b, v14.16b
    ldp  x15, x16, [x4, #0]
    ldp  q5, q6, [x1, #64]
    zip1 v7.2d, v5.2d, v6.2d
    zip2 v30.2d, v5.2d, v6.2d
    mul   x19, x13, x15
    umulh x20, x13, x15
    and  v15.16b, v7.16b, v13.16b
    ushr v5.2d,  v7.2d,  #26
    shl  v17.2d,  v30.2d,  #12
    mul   x21, x14, x16
    umulh x22, x14, x16
    ushr v6.2d,  v30.2d,  #14
    ushr v19.2d,  v30.2d,  #40
    adds  x8,  x8,  x19
    sri  v17.2d,  v7.2d,  #52
    and  v16.16b, v5.16b, v13.16b
    and  v18.16b, v6.16b, v13.16b
    adcs  x9,  x9,  x20
    and  v17.16b, v17.16b, v13.16b
    orr  v19.16b, v19.16b, v14.16b
    adcs  x10, x10, x21
    xtn  v15.2s, v15.2d
    xtn  v16.2s, v16.2d
    xtn  v17.2s, v17.2d
    adcs  x11, x11, x22
    xtn  v18.2s, v18.2d
    xtn  v19.2s, v19.2d
    umlal v0.2d, v15.2s, v20.s[0]
    adc   x12, x12, xzr
    umlal v1.2d, v15.2s, v20.s[2]
    umlal v2.2d, v15.2s, v21.s[0]
    mul   x19, x13, x16
    umulh x20, x13, x16
    umlal v3.2d, v15.2s, v21.s[2]
    umlal v4.2d, v15.2s, v22.s[0]
    umlal v0.2d, v16.2s, v24.s[0]
    mul   x21, x14, x15
    umulh x22, x14, x15
    umlal v1.2d, v16.2s, v20.s[0]
    umlal v2.2d, v16.2s, v20.s[2]
    adds  x9,  x9,  x19
    umlal v3.2d, v16.2s, v21.s[0]
    umlal v4.2d, v16.2s, v21.s[2]
    umlal v0.2d, v17.2s, v23.s[2]
    adcs  x10, x10, x20
    umlal v1.2d, v17.2s, v24.s[0]
    umlal v2.2d, v17.2s, v20.s[0]
    adcs  x11, x11, x16
    umlal v3.2d, v17.2s, v20.s[2]
    umlal v4.2d, v17.2s, v21.s[0]
    umlal v0.2d, v18.2s, v23.s[0]
    adc   x12, x12, xzr
    umlal v1.2d, v18.2s, v23.s[2]
    umlal v2.2d, v18.2s, v24.s[0]
    umlal v3.2d, v18.2s, v20.s[0]
    adds  x9,  x9,  x21
    umlal v4.2d, v18.2s, v20.s[2]
    umlal v0.2d, v19.2s, v22.s[2]
    adcs  x10, x10, x22
    umlal v1.2d, v19.2s, v23.s[0]
    umlal v2.2d, v19.2s, v23.s[2]
    umlal v3.2d, v19.2s, v24.s[0]
    adcs  x11, x11, xzr
    umlal v4.2d, v19.2s, v20.s[0]
    ldp  q5, q6, [x1, #32]
    adc   x12, x12, xzr
    zip1 v7.2d, v5.2d, v6.2d
    zip2 v30.2d, v5.2d, v6.2d
    and  v15.16b, v7.16b, v13.16b
    adds  x10, x10, x15
    ushr v5.2d,  v7.2d,  #26
    shl  v17.2d,  v30.2d,  #12
    ushr v6.2d,  v30.2d,  #14
    adcs  x11, x11, xzr
    ushr v19.2d,  v30.2d,  #40
    sri  v17.2d,  v7.2d,  #52
    adc   x12, x12, xzr
    and  v16.16b, v5.16b, v13.16b
    and  v18.16b, v6.16b, v13.16b
    and  v17.16b, v17.16b, v13.16b
    ldp  x15, x16, [x4, #32]
    orr  v19.16b, v19.16b, v14.16b
    xtn  v15.2s, v15.2d
    ldr  x23,      [x4, #48]
    xtn  v16.2s, v16.2d
    xtn  v17.2s, v17.2d
    xtn  v18.2s, v18.2d
    mul   x19, x24, x15
    umulh x20, x24, x15
    xtn  v19.2s, v19.2d
    umlal v0.2d, v15.2s, v20.s[1]
    umlal v1.2d, v15.2s, v20.s[3]
    mul   x21, x25, x16
    umulh x22, x25, x16
    umlal v2.2d, v15.2s, v21.s[1]
    umlal v3.2d, v15.2s, v21.s[3]
    adds  x8,  x8,  x19
    umlal v4.2d, v15.2s, v22.s[1]
    umlal v0.2d, v16.2s, v24.s[1]
    umlal v1.2d, v16.2s, v20.s[1]
    adcs  x9,  x9,  x20
    umlal v2.2d, v16.2s, v20.s[3]
    umlal v3.2d, v16.2s, v21.s[1]
    adcs  x10, x10, x21
    umlal v4.2d, v16.2s, v21.s[3]
    umlal v0.2d, v17.2s, v23.s[3]
    umlal v1.2d, v17.2s, v24.s[1]
    adcs  x11, x11, x22
    umlal v2.2d, v17.2s, v20.s[1]
    umlal v3.2d, v17.2s, v20.s[3]
    adc   x12, x12, xzr
    umlal v4.2d, v17.2s, v21.s[1]
    umlal v0.2d, v18.2s, v23.s[1]
    umlal v1.2d, v18.2s, v23.s[3]
    mul   x19, x24, x16
    umulh x20, x24, x16
    umlal v2.2d, v18.2s, v24.s[1]
    umlal v3.2d, v18.2s, v20.s[1]
    umlal v4.2d, v18.2s, v20.s[3]
    mul   x21, x26, x16
    umulh x22, x26, x16
    umlal v0.2d, v19.2s, v22.s[3]
    umlal v1.2d, v19.2s, v23.s[1]
    adds  x9,  x9,  x19
    umlal v2.2d, v19.2s, v23.s[3]
    umlal v3.2d, v19.2s, v24.s[1]
    umlal v4.2d, v19.2s, v20.s[1]
    adcs  x10, x10, x20
    ldp  q5, q6, [x1, #0]
    zip1 v7.2d, v5.2d, v6.2d
    adcs  x11, x11, x21
    zip2 v30.2d, v5.2d, v6.2d
    and  v15.16b, v7.16b, v13.16b
    ushr v5.2d,  v7.2d,  #26
    adc   x12, x12, x22
    shl  v17.2d,  v30.2d,  #12
    ushr v6.2d,  v30.2d,  #14
    ushr v19.2d,  v30.2d,  #40
    mul   x19, x25, x15
    umulh x20, x25, x15
    sri  v17.2d,  v7.2d,  #52
    and  v16.16b, v5.16b, v13.16b
    mul   x21, x25, x23
    umulh x22, x25, x23
    and  v18.16b, v6.16b, v13.16b
    and  v17.16b, v17.16b, v13.16b
    orr  v19.16b, v19.16b, v14.16b
    adds  x9,  x9,  x19
    xtn  v15.2s, v15.2d
    xtn  v16.2s, v16.2d
    adcs  x10, x10, x20
    xtn  v17.2s, v17.2d
    xtn  v18.2s, v18.2d
    xtn  v19.2s, v19.2d
    adcs  x11, x11, x21
    umull v5.2d, v15.2s, v25.s[0]
    umull v6.2d, v15.2s, v25.s[2]
    adc   x12, x12, x22
    umull v7.2d, v15.2s, v26.s[0]
    umull v30.2d, v15.2s, v26.s[2]
    umull v31.2d, v15.2s, v27.s[0]
    mul   x19, x26, x15
    umulh x20, x26, x15
    umlal v5.2d, v16.2s, v29.s[0]
    umlal v6.2d, v16.2s, v25.s[0]
    umlal v7.2d, v16.2s, v25.s[2]
    madd  x12, x26, x23, x12
    umlal v30.2d, v16.2s, v26.s[0]
    umlal v31.2d, v16.2s, v26.s[2]
    adds  x10, x10, x19
    umlal v5.2d, v17.2s, v28.s[2]
    umlal v6.2d, v17.2s, v29.s[0]
    umlal v7.2d, v17.2s, v25.s[0]
    adcs  x11, x11, x20
    umlal v30.2d, v17.2s, v25.s[2]
    umlal v31.2d, v17.2s, v26.s[0]
    adc   x12, x12, xzr
    umlal v5.2d, v18.2s, v28.s[0]
    umlal v6.2d, v18.2s, v28.s[2]
    umlal v7.2d, v18.2s, v29.s[0]
    mul   x19, x24, x23
    umulh x20, x24, x23
    umlal v30.2d, v18.2s, v25.s[0]
    umlal v31.2d, v18.2s, v25.s[2]
    umlal v5.2d, v19.2s, v27.s[2]
    adds  x10, x10, x19
    umlal v6.2d, v19.2s, v28.s[0]
    umlal v7.2d, v19.2s, v28.s[2]
    adcs  x11, x11, x20
    umlal v30.2d, v19.2s, v29.s[0]
    umlal v31.2d, v19.2s, v25.s[0]
    umlal v5.2d, v8.2s, v25.s[1]
    adc   x12, x12, xzr
    umlal v6.2d, v8.2s, v25.s[3]
    umlal v7.2d, v8.2s, v26.s[1]
    extr  x13, x11, x10, #2
    umlal v30.2d, v8.2s, v26.s[3]
    umlal v31.2d, v8.2s, v27.s[1]
    umlal v5.2d, v9.2s, v29.s[1]
    extr  x14, x12, x11, #2
    umlal v6.2d, v9.2s, v25.s[1]
    umlal v7.2d, v9.2s, v25.s[3]
    umlal v30.2d, v9.2s, v26.s[1]
    lsr   x15, x12, #2
    umlal v31.2d, v9.2s, v26.s[3]
    umlal v5.2d, v10.2s, v28.s[3]
    lsl   x19, x13, #2
    umlal v6.2d, v10.2s, v29.s[1]
    umlal v7.2d, v10.2s, v25.s[1]
    umlal v30.2d, v10.2s, v25.s[3]
    extr  x20, x14, x13, #62
    umlal v31.2d, v10.2s, v26.s[1]
    umlal v5.2d, v11.2s, v28.s[1]
    extr  x21, x15, x14, #62
    umlal v6.2d, v11.2s, v28.s[3]
    umlal v7.2d, v11.2s, v29.s[1]
    umlal v30.2d, v11.2s, v25.s[1]
    adds  x19, x19, x13
    umlal v31.2d, v11.2s, v25.s[3]
    umlal v5.2d, v12.2s, v27.s[3]
    adcs  x20, x20, x14
    umlal v6.2d, v12.2s, v28.s[1]
    umlal v7.2d, v12.2s, v28.s[3]
    umlal v30.2d, v12.2s, v29.s[1]
    adc   x21, x21, x15
    umlal v31.2d, v12.2s, v25.s[1]
    add  v0.2d, v0.2d, v5.2d
    add  v1.2d, v1.2d, v6.2d
    and   x26, x10, #3
    add  v2.2d, v2.2d, v7.2d
    add  v3.2d, v3.2d, v30.2d
    adds  x24, x8,  x19
    add  v4.2d, v4.2d, v31.2d
    usra v1.2d, v0.2d, #26
    and  v0.16b, v0.16b, v13.16b
    adcs  x25, x9,  x20
    usra v4.2d, v3.2d, #26
    and  v3.16b, v3.16b, v13.16b
    adc   x26, x26, x21
    usra v2.2d, v1.2d, #26
    and  v1.16b, v1.16b, v13.16b
    ushr v5.2d,  v4.2d, #26
    and   x19, x26, #-4
    and  v4.16b, v4.16b, v13.16b
    shl  v6.2d,  v5.2d, #2
    add  v5.2d,  v5.2d, v6.2d
    add   x19, x19, x26, lsr #2
    usra v3.2d, v2.2d, #26
    and  v2.16b, v2.16b, v13.16b
    and   x26, x26, #3
    add  v0.2d, v0.2d, v5.2d
    usra v1.2d, v0.2d, #26
    and  v0.16b, v0.16b, v13.16b
    adds  x24, x24, x19
    usra v4.2d, v3.2d, #26
    and  v3.16b, v3.16b, v13.16b
    adcs  x25, x25, xzr
    xtn  v8.2s, v0.2d
    xtn  v9.2s, v1.2d
    xtn  v10.2s, v2.2d
    adc   x26, x26, xzr
    xtn  v11.2s, v3.2d
    xtn  v12.2s, v4.2d
    subs x2, x2, #1
    b.ne .Lturkey_poly1305_hybrid_10b_asm_loop
.Lturkey_poly1305_hybrid_10b_asm_fin:
    ldp  q20, q21, [x3, #160]
    ldp  q22, q23, [x3, #192]
    ldr  q24,      [x3, #224]
    stp  x24, x25, [x5, #0]
    str  x26,      [x5, #16]
    umull v0.2d, v8.2s, v20.s[1]
    umull v1.2d, v8.2s, v20.s[3]
    umull v2.2d, v8.2s, v21.s[1]
    umull v3.2d, v8.2s, v21.s[3]
    umull v4.2d, v8.2s, v22.s[1]
    umlal v0.2d, v9.2s, v24.s[1]
    umlal v1.2d, v9.2s, v20.s[1]
    umlal v2.2d, v9.2s, v20.s[3]
    umlal v3.2d, v9.2s, v21.s[1]
    umlal v4.2d, v9.2s, v21.s[3]
    umlal v0.2d, v10.2s, v23.s[3]
    umlal v1.2d, v10.2s, v24.s[1]
    umlal v2.2d, v10.2s, v20.s[1]
    umlal v3.2d, v10.2s, v20.s[3]
    umlal v4.2d, v10.2s, v21.s[1]
    umlal v0.2d, v11.2s, v23.s[1]
    umlal v1.2d, v11.2s, v23.s[3]
    umlal v2.2d, v11.2s, v24.s[1]
    umlal v3.2d, v11.2s, v20.s[1]
    umlal v4.2d, v11.2s, v20.s[3]
    umlal v0.2d, v12.2s, v22.s[3]
    umlal v1.2d, v12.2s, v23.s[1]
    umlal v2.2d, v12.2s, v23.s[3]
    umlal v3.2d, v12.2s, v24.s[1]
    umlal v4.2d, v12.2s, v20.s[1]
    umull v15.2d, v8.2s, v20.s[0]
    umull v16.2d, v8.2s, v20.s[2]
    umull v17.2d, v8.2s, v21.s[0]
    umull v18.2d, v8.2s, v21.s[2]
    umull v19.2d, v8.2s, v22.s[0]
    umlal v15.2d, v9.2s, v24.s[0]
    umlal v16.2d, v9.2s, v20.s[0]
    umlal v17.2d, v9.2s, v20.s[2]
    umlal v18.2d, v9.2s, v21.s[0]
    umlal v19.2d, v9.2s, v21.s[2]
    umlal v15.2d, v10.2s, v23.s[2]
    umlal v16.2d, v10.2s, v24.s[0]
    umlal v17.2d, v10.2s, v20.s[0]
    umlal v18.2d, v10.2s, v20.s[2]
    umlal v19.2d, v10.2s, v21.s[0]
    umlal v15.2d, v11.2s, v23.s[0]
    umlal v16.2d, v11.2s, v23.s[2]
    umlal v17.2d, v11.2s, v24.s[0]
    umlal v18.2d, v11.2s, v20.s[0]
    umlal v19.2d, v11.2s, v20.s[2]
    umlal v15.2d, v12.2s, v22.s[2]
    umlal v16.2d, v12.2s, v23.s[0]
    umlal v17.2d, v12.2s, v23.s[2]
    umlal v18.2d, v12.2s, v24.s[0]
    umlal v19.2d, v12.2s, v20.s[0]
    mov  x9,  v0.d[0]
    mov  x10, v15.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #0]
    mov  x9,  v1.d[0]
    mov  x10, v16.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #8]
    mov  x9,  v2.d[0]
    mov  x10, v17.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #16]
    mov  x9,  v3.d[0]
    mov  x10, v18.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #24]
    mov  x9,  v4.d[0]
    mov  x10, v19.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #32]
    ldp  x27, x28, [sp, #128]
    ldp  x25, x26, [sp, #112]
    ldp  x23, x24, [sp, #96]
    ldp  x21, x22, [sp, #80]
    ldp  x19, x20, [sp, #64]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    add  sp, sp, #144
.Lturkey_poly1305_hybrid_10b_asm_ret:
    ret
TURKEY_ASM_END turkey_poly1305_hybrid_10b_asm

/*
 * void turkey_poly1305_hybrid_14b_asm(
 *     uint64_t h26[5], const uint8_t *data, size_t nchunks14,
 *     const uint32_t pw_neon[60], const p64_pow_t pk_s[6], uint64_t hs[3]
 * )
 * 224 B per iteration: 8 blocks in NEON and 6 in scalar radix 2^64.
 * 144 B frame for d8..d15, x19..x28.
 */
TURKEY_ASM_FUNC turkey_poly1305_hybrid_14b_asm
    cbz  x2, .Lturkey_poly1305_hybrid_14b_asm_ret
    sub  sp, sp, #144
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    stp  x25, x26, [sp, #112]
    stp  x27, x28, [sp, #128]
    movz x9, #0xffff
    movk x9, #0x03ff, lsl #16
    dup  v13.2d, x9
    movz x9, #0x0100, lsl #16
    dup  v14.2d, x9
    ldp  q20, q21, [x3, #0]
    ldp  q22, q23, [x3, #32]
    ldr  q24,      [x3, #64]
    ldp  q25, q26, [x3, #80]
    ldp  q27, q28, [x3, #112]
    ldr  q29,      [x3, #144]
    movi v8.2d,  #0
    movi v9.2d,  #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    ldp  x9,  x10, [x0, #0]
    ldp  x11, x12, [x0, #16]
    ldr  x13,      [x0, #32]
    mov  v8.d[0],  x9
    mov  v9.d[0],  x10
    mov  v10.d[0], x11
    mov  v11.d[0], x12
    mov  v12.d[0], x13
    ldp  q5, q6, [x1, #96]
    ldp  x8,  x9,  [x1, #208]
    zip1 v7.2d, v5.2d, v6.2d
    mov  x10, #1
    zip2 v30.2d, v5.2d, v6.2d
    mov  x11, #0
    and  v0.16b, v7.16b, v13.16b
    mov  x12, #0
    ushr v5.2d,  v7.2d,  #26
    ldp  x13, x14, [x1, #192]
    shl  v2.2d,  v30.2d,  #12
    ldp  x15, x16, [x4, #0]
    ushr v6.2d,  v30.2d,  #14
    mul   x19, x13, x15
    umulh x20, x13, x15
    ushr v4.2d,  v30.2d,  #40
    mul   x21, x14, x16
    umulh x22, x14, x16
    sri  v2.2d,  v7.2d,  #52
    adds  x8,  x8,  x19
    and  v1.16b, v5.16b, v13.16b
    adcs  x9,  x9,  x20
    and  v3.16b, v6.16b, v13.16b
    and  v2.16b, v2.16b, v13.16b
    adcs  x10, x10, x21
    orr  v4.16b, v4.16b, v14.16b
    adcs  x11, x11, x22
    ldp  q5, q6, [x1, #64]
    adc   x12, x12, xzr
    zip1 v7.2d, v5.2d, v6.2d
    mul   x19, x13, x16
    umulh x20, x13, x16
    zip2 v30.2d, v5.2d, v6.2d
    mul   x21, x14, x15
    umulh x22, x14, x15
    and  v15.16b, v7.16b, v13.16b
    adds  x9,  x9,  x19
    ushr v5.2d,  v7.2d,  #26
    adcs  x10, x10, x20
    shl  v17.2d,  v30.2d,  #12
    adcs  x11, x11, x16
    ushr v6.2d,  v30.2d,  #14
    adc   x12, x12, xzr
    ushr v19.2d,  v30.2d,  #40
    sri  v17.2d,  v7.2d,  #52
    adds  x9,  x9,  x21
    and  v16.16b, v5.16b, v13.16b
    adcs  x10, x10, x22
    and  v18.16b, v6.16b, v13.16b
    adcs  x11, x11, xzr
    and  v17.16b, v17.16b, v13.16b
    adc   x12, x12, xzr
    orr  v19.16b, v19.16b, v14.16b
    adds  x10, x10, x15
    xtn  v15.2s, v15.2d
    adcs  x11, x11, xzr
    xtn  v16.2s, v16.2d
    adc   x12, x12, xzr
    xtn  v17.2s, v17.2d
    ldp  x13, x14, [x1, #176]
    xtn  v18.2s, v18.2d
    ldp  x15, x16, [x4, #32]
    xtn  v19.2s, v19.2d
    umlal v0.2d, v15.2s, v20.s[0]
    ldr  x23,      [x4, #48]
    umlal v1.2d, v15.2s, v20.s[2]
    mul   x19, x13, x15
    umulh x20, x13, x15
    umlal v2.2d, v15.2s, v21.s[0]
    mul   x21, x14, x16
    umulh x22, x14, x16
    umlal v3.2d, v15.2s, v21.s[2]
    adds  x8,  x8,  x19
    umlal v4.2d, v15.2s, v22.s[0]
    adcs  x9,  x9,  x20
    umlal v0.2d, v16.2s, v24.s[0]
    adcs  x10, x10, x21
    umlal v1.2d, v16.2s, v20.s[0]
    adcs  x11, x11, x22
    umlal v2.2d, v16.2s, v20.s[2]
    adc   x12, x12, xzr
    umlal v3.2d, v16.2s, v21.s[0]
    mul   x19, x13, x16
    umulh x20, x13, x16
    umlal v4.2d, v16.2s, v21.s[2]
    umlal v0.2d, v17.2s, v23.s[2]
    mul   x21, x14, x23
    umulh x22, x14, x23
    umlal v1.2d, v17.2s, v24.s[0]
    adds  x9,  x9,  x19
    umlal v2.2d, v17.2s, v20.s[0]
    adcs  x10, x10, x20
    umlal v3.2d, v17.2s, v20.s[2]
    adcs  x11, x11, x21
    umlal v4.2d, v17.2s, v21.s[0]
    adc   x12, x12, x22
    umlal v0.2d, v18.2s, v23.s[0]
    mul   x19, x14, x15
    umulh x20, x14, x15
    umlal v1.2d, v18.2s, v23.s[2]
    adds  x9,  x9,  x19
    umlal v2.2d, v18.2s, v24.s[0]
    adcs  x10, x10, x20
    umlal v3.2d, v18.2s, v20.s[0]
    adcs  x11, x11, x16
    umlal v4.2d, v18.2s, v20.s[2]
    adc   x12, x12, x23
    umlal v0.2d, v19.2s, v22.s[2]
    umlal v1.2d, v19.2s, v23.s[0]
    mul   x19, x13, x23
    umulh x20, x13, x23
    umlal v2.2d, v19.2s, v23.s[2]
    adds  x10, x10, x19
    umlal v3.2d, v19.2s, v24.s[0]
    adcs  x11, x11, x20
    umlal v4.2d, v19.2s, v20.s[0]
    adc   x12, x12, xzr
    ldp  q5, q6, [x1, #32]
    adds  x10, x10, x15
    zip1 v7.2d, v5.2d, v6.2d
    adcs  x11, x11, xzr
    zip2 v30.2d, v5.2d, v6.2d
    adc   x12, x12, xzr
    and  v15.16b, v7.16b, v13.16b
    ldp  x13, x14, [x1, #160]
    ushr v5.2d,  v7.2d,  #26
    ldp  x15, x16, [x4, #64]
    shl  v17.2d,  v30.2d,  #12
    ushr v6.2d,  v30.2d,  #14
    ldr  x23,      [x4, #80]
    ushr v19.2d,  v30.2d,  #40
    mul   x19, x13, x15
    umulh x20, x13, x15
    sri  v17.2d,  v7.2d,  #52
    mul   x21, x14, x16
    umulh x22, x14, x16
    and  v16.16b, v5.16b, v13.16b
    adds  x8,  x8,  x19
    and  v18.16b, v6.16b, v13.16b
    adcs  x9,  x9,  x20
    and  v17.16b, v17.16b, v13.16b
    adcs  x10, x10, x21
    orr  v19.16b, v19.16b, v14.16b
    adcs  x11, x11, x22
    xtn  v15.2s, v15.2d
    adc   x12, x12, xzr
    xtn  v16.2s, v16.2d
    mul   x19, x13, x16
    umulh x20, x13, x16
    xtn  v17.2s, v17.2d
    xtn  v18.2s, v18.2d
    mul   x21, x14, x23
    umulh x22, x14, x23
    xtn  v19.2s, v19.2d
    adds  x9,  x9,  x19
    umlal v0.2d, v15.2s, v20.s[1]
    adcs  x10, x10, x20
    umlal v1.2d, v15.2s, v20.s[3]
    adcs  x11, x11, x21
    umlal v2.2d, v15.2s, v21.s[1]
    adc   x12, x12, x22
    umlal v3.2d, v15.2s, v21.s[3]
    mul   x19, x14, x15
    umulh x20, x14, x15
    umlal v4.2d, v15.2s, v22.s[1]
    adds  x9,  x9,  x19
    umlal v0.2d, v16.2s, v24.s[1]
    adcs  x10, x10, x20
    umlal v1.2d, v16.2s, v20.s[1]
    adcs  x11, x11, x16
    umlal v2.2d, v16.2s, v20.s[3]
    umlal v3.2d, v16.2s, v21.s[1]
    adc   x12, x12, x23
    umlal v4.2d, v16.2s, v21.s[3]
    mul   x19, x13, x23
    umulh x20, x13, x23
    umlal v0.2d, v17.2s, v23.s[3]
    adds  x10, x10, x19
    umlal v1.2d, v17.2s, v24.s[1]
    adcs  x11, x11, x20
    umlal v2.2d, v17.2s, v20.s[1]
    adc   x12, x12, xzr
    umlal v3.2d, v17.2s, v20.s[3]
    adds  x10, x10, x15
    umlal v4.2d, v17.2s, v21.s[1]
    adcs  x11, x11, xzr
    umlal v0.2d, v18.2s, v23.s[1]
    adc   x12, x12, xzr
    umlal v1.2d, v18.2s, v23.s[3]
    ldp  x13, x14, [x1, #144]
    umlal v2.2d, v18.2s, v24.s[1]
    ldp  x15, x16, [x4, #96]
    umlal v3.2d, v18.2s, v20.s[1]
    umlal v4.2d, v18.2s, v20.s[3]
    ldr  x23,      [x4, #112]
    umlal v0.2d, v19.2s, v22.s[3]
    mul   x19, x13, x15
    umulh x20, x13, x15
    umlal v1.2d, v19.2s, v23.s[1]
    mul   x21, x14, x16
    umulh x22, x14, x16
    umlal v2.2d, v19.2s, v23.s[3]
    adds  x8,  x8,  x19
    umlal v3.2d, v19.2s, v24.s[1]
    adcs  x9,  x9,  x20
    umlal v4.2d, v19.2s, v20.s[1]
    adcs  x10, x10, x21
    ldp  q5, q6, [x1, #0]
    adcs  x11, x11, x22
    zip1 v7.2d, v5.2d, v6.2d
    adc   x12, x12, xzr
    zip2 v30.2d, v5.2d, v6.2d
    mul   x19, x13, x16
    umulh x20, x13, x16
    and  v15.16b, v7.16b, v13.16b
    ushr v5.2d,  v7.2d,  #26
    mul   x21, x14, x23
    umulh x22, x14, x23
    shl  v17.2d,  v30.2d,  #12
    adds  x9,  x9,  x19
    ushr v6.2d,  v30.2d,  #14
    adcs  x10, x10, x20
    ushr v19.2d,  v30.2d,  #40
    adcs  x11, x11, x21
    sri  v17.2d,  v7.2d,  #52
    adc   x12, x12, x22
    and  v16.16b, v5.16b, v13.16b
    mul   x19, x14, x15
    umulh x20, x14, x15
    and  v18.16b, v6.16b, v13.16b
    adds  x9,  x9,  x19
    and  v17.16b, v17.16b, v13.16b
    adcs  x10, x10, x20
    orr  v19.16b, v19.16b, v14.16b
    adcs  x11, x11, x16
    add  v15.2d, v15.2d, v8.2d
    add  v16.2d, v16.2d, v9.2d
    adc   x12, x12, x23
    add  v17.2d, v17.2d, v10.2d
    mul   x19, x13, x23
    umulh x20, x13, x23
    add  v18.2d, v18.2d, v11.2d
    adds  x10, x10, x19
    add  v19.2d, v19.2d, v12.2d
    adcs  x11, x11, x20
    xtn  v15.2s, v15.2d
    adc   x12, x12, xzr
    xtn  v16.2s, v16.2d
    adds  x10, x10, x15
    xtn  v17.2s, v17.2d
    adcs  x11, x11, xzr
    xtn  v18.2s, v18.2d
    adc   x12, x12, xzr
    xtn  v19.2s, v19.2d
    ldp  x13, x14, [x1, #128]
    umull v5.2d, v15.2s, v25.s[0]
    umull v6.2d, v15.2s, v25.s[2]
    ldp  x15, x16, [x4, #128]
    umull v7.2d, v15.2s, v26.s[0]
    ldr  x23,      [x4, #144]
    umull v30.2d, v15.2s, v26.s[2]
    mul   x19, x13, x15
    umulh x20, x13, x15
    umull v31.2d, v15.2s, v27.s[0]
    mul   x21, x14, x16
    umulh x22, x14, x16
    umlal v5.2d, v16.2s, v29.s[0]
    adds  x8,  x8,  x19
    umlal v6.2d, v16.2s, v25.s[0]
    adcs  x9,  x9,  x20
    umlal v7.2d, v16.2s, v25.s[2]
    adcs  x10, x10, x21
    umlal v30.2d, v16.2s, v26.s[0]
    adcs  x11, x11, x22
    umlal v31.2d, v16.2s, v26.s[2]
    adc   x12, x12, xzr
    umlal v5.2d, v17.2s, v28.s[2]
    mul   x19, x13, x16
    umulh x20, x13, x16
    umlal v6.2d, v17.2s, v29.s[0]
    umlal v7.2d, v17.2s, v25.s[0]
    mul   x21, x14, x23
    umulh x22, x14, x23
    umlal v30.2d, v17.2s, v25.s[2]
    adds  x9,  x9,  x19
    umlal v31.2d, v17.2s, v26.s[0]
    adcs  x10, x10, x20
    umlal v5.2d, v18.2s, v28.s[0]
    adcs  x11, x11, x21
    umlal v6.2d, v18.2s, v28.s[2]
    adc   x12, x12, x22
    umlal v7.2d, v18.2s, v29.s[0]
    mul   x19, x14, x15
    umulh x20, x14, x15
    umlal v30.2d, v18.2s, v25.s[0]
    adds  x9,  x9,  x19
    umlal v31.2d, v18.2s, v25.s[2]
    adcs  x10, x10, x20
    umlal v5.2d, v19.2s, v27.s[2]
    adcs  x11, x11, x16
    umlal v6.2d, v19.2s, v28.s[0]
    umlal v7.2d, v19.2s, v28.s[2]
    adc   x12, x12, x23
    umlal v30.2d, v19.2s, v29.s[0]
    mul   x19, x13, x23
    umulh x20, x13, x23
    umlal v31.2d, v19.2s, v25.s[0]
    adds  x10, x10, x19
    add  v0.2d, v0.2d, v5.2d
    adcs  x11, x11, x20
    add  v1.2d, v1.2d, v6.2d
    adc   x12, x12, xzr
    add  v2.2d, v2.2d, v7.2d
    adds  x10, x10, x15
    add  v3.2d, v3.2d, v30.2d
    adcs  x11, x11, xzr
    add  v4.2d, v4.2d, v31.2d
    adc   x12, x12, xzr
    usra v1.2d, v0.2d, #26
    extr  x13, x11, x10, #2
    and  v0.16b, v0.16b, v13.16b
    usra v4.2d, v3.2d, #26
    extr  x14, x12, x11, #2
    and  v3.16b, v3.16b, v13.16b
    lsr   x15, x12, #2
    usra v2.2d, v1.2d, #26
    lsl   x19, x13, #2
    and  v1.16b, v1.16b, v13.16b
    extr  x20, x14, x13, #62
    ushr v5.2d,  v4.2d, #26
    extr  x21, x15, x14, #62
    and  v4.16b, v4.16b, v13.16b
    adds  x19, x19, x13
    shl  v6.2d,  v5.2d, #2
    adcs  x20, x20, x14
    add  v5.2d,  v5.2d, v6.2d
    adc   x21, x21, x15
    usra v3.2d, v2.2d, #26
    and   x26, x10, #3
    and  v2.16b, v2.16b, v13.16b
    add  v0.2d, v0.2d, v5.2d
    adds  x24, x8,  x19
    usra v1.2d, v0.2d, #26
    adcs  x25, x9,  x20
    and  v0.16b, v0.16b, v13.16b
    adc   x26, x26, x21
    usra v4.2d, v3.2d, #26
    and   x19, x26, #-4
    and  v3.16b, v3.16b, v13.16b
    add   x19, x19, x26, lsr #2
    xtn  v8.2s, v0.2d
    and   x26, x26, #3
    xtn  v9.2s, v1.2d
    adds  x24, x24, x19
    xtn  v10.2s, v2.2d
    adcs  x25, x25, xzr
    xtn  v11.2s, v3.2d
    adc   x26, x26, xzr
    xtn  v12.2s, v4.2d
    subs x2, x2, #1
    b.eq .Lturkey_poly1305_hybrid_14b_asm_fin
.p2align 4
.Lturkey_poly1305_hybrid_14b_asm_loop:
    add  x1, x1, #224
    ldp  q5, q6, [x1, #96]
    ldp  x8,  x9,  [x1, #208]
    zip1 v7.2d, v5.2d, v6.2d
    mov  x10, #1
    zip2 v30.2d, v5.2d, v6.2d
    mov  x11, #0
    and  v0.16b, v7.16b, v13.16b
    mov  x12, #0
    ushr v5.2d,  v7.2d,  #26
    ldp  x13, x14, [x1, #192]
    shl  v2.2d,  v30.2d,  #12
    ldp  x15, x16, [x4, #0]
    ushr v6.2d,  v30.2d,  #14
    mul   x19, x13, x15
    umulh x20, x13, x15
    ushr v4.2d,  v30.2d,  #40
    mul   x21, x14, x16
    umulh x22, x14, x16
    sri  v2.2d,  v7.2d,  #52
    adds  x8,  x8,  x19
    and  v1.16b, v5.16b, v13.16b
    adcs  x9,  x9,  x20
    and  v3.16b, v6.16b, v13.16b
    adcs  x10, x10, x21
    and  v2.16b, v2.16b, v13.16b
    adcs  x11, x11, x22
    orr  v4.16b, v4.16b, v14.16b
    adc   x12, x12, xzr
    ldp  q5, q6, [x1, #64]
    mul   x19, x13, x16
    umulh x20, x13, x16
    zip1 v7.2d, v5.2d, v6.2d
    mul   x21, x14, x15
    umulh x22, x14, x15
    zip2 v30.2d, v5.2d, v6.2d
    adds  x9,  x9,  x19
    and  v15.16b, v7.16b, v13.16b
    adcs  x10, x10, x20
    ushr v5.2d,  v7.2d,  #26
    adcs  x11, x11, x16
    shl  v17.2d,  v30.2d,  #12
    adc   x12, x12, xzr
    ushr v6.2d,  v30.2d,  #14
    adds  x9,  x9,  x21
    ushr v19.2d,  v30.2d,  #40
    adcs  x10, x10, x22
    sri  v17.2d,  v7.2d,  #52
    adcs  x11, x11, xzr
    and  v16.16b, v5.16b, v13.16b
    adc   x12, x12, xzr
    and  v18.16b, v6.16b, v13.16b
    adds  x10, x10, x15
    and  v17.16b, v17.16b, v13.16b
    adcs  x11, x11, xzr
    orr  v19.16b, v19.16b, v14.16b
    adc   x12, x12, xzr
    xtn  v15.2s, v15.2d
    ldp  x13, x14, [x1, #176]
    xtn  v16.2s, v16.2d
    xtn  v17.2s, v17.2d
    ldp  x15, x16, [x4, #32]
    xtn  v18.2s, v18.2d
    ldr  x23,      [x4, #48]
    xtn  v19.2s, v19.2d
    mul   x19, x13, x15
    umulh x20, x13, x15
    umlal v0.2d, v15.2s, v20.s[0]
    mul   x21, x14, x16
    umulh x22, x14, x16
    umlal v1.2d, v15.2s, v20.s[2]
    adds  x8,  x8,  x19
    umlal v2.2d, v15.2s, v21.s[0]
    adcs  x9,  x9,  x20
    umlal v3.2d, v15.2s, v21.s[2]
    adcs  x10, x10, x21
    umlal v4.2d, v15.2s, v22.s[0]
    adcs  x11, x11, x22
    umlal v0.2d, v16.2s, v24.s[0]
    adc   x12, x12, xzr
    umlal v1.2d, v16.2s, v20.s[0]
    mul   x19, x13, x16
    umulh x20, x13, x16
    umlal v2.2d, v16.2s, v20.s[2]
    mul   x21, x14, x23
    umulh x22, x14, x23
    umlal v3.2d, v16.2s, v21.s[0]
    adds  x9,  x9,  x19
    umlal v4.2d, v16.2s, v21.s[2]
    adcs  x10, x10, x20
    umlal v0.2d, v17.2s, v23.s[2]
    adcs  x11, x11, x21
    umlal v1.2d, v17.2s, v24.s[0]
    adc   x12, x12, x22
    umlal v2.2d, v17.2s, v20.s[0]
    mul   x19, x14, x15
    umulh x20, x14, x15
    umlal v3.2d, v17.2s, v20.s[2]
    adds  x9,  x9,  x19
    umlal v4.2d, v17.2s, v21.s[0]
    adcs  x10, x10, x20
    umlal v0.2d, v18.2s, v23.s[0]
    adcs  x11, x11, x16
    umlal v1.2d, v18.2s, v23.s[2]
    adc   x12, x12, x23
    umlal v2.2d, v18.2s, v24.s[0]
    mul   x19, x13, x23
    umulh x20, x13, x23
    umlal v3.2d, v18.2s, v20.s[0]
    adds  x10, x10, x19
    umlal v4.2d, v18.2s, v20.s[2]
    adcs  x11, x11, x20
    umlal v0.2d, v19.2s, v22.s[2]
    adc   x12, x12, xzr
    umlal v1.2d, v19.2s, v23.s[0]
    adds  x10, x10, x15
    umlal v2.2d, v19.2s, v23.s[2]
    adcs  x11, x11, xzr
    umlal v3.2d, v19.2s, v24.s[0]
    adc   x12, x12, xzr
    umlal v4.2d, v19.2s, v20.s[0]
    ldp  q5, q6, [x1, #32]
    ldp  x13, x14, [x1, #160]
    zip1 v7.2d, v5.2d, v6.2d
    ldp  x15, x16, [x4, #64]
    zip2 v30.2d, v5.2d, v6.2d
    ldr  x23,      [x4, #80]
    and  v15.16b, v7.16b, v13.16b
    mul   x19, x13, x15
    umulh x20, x13, x15
    ushr v5.2d,  v7.2d,  #26
    mul   x21, x14, x16
    umulh x22, x14, x16
    shl  v17.2d,  v30.2d,  #12
    adds  x8,  x8,  x19
    ushr v6.2d,  v30.2d,  #14
    adcs  x9,  x9,  x20
    ushr v19.2d,  v30.2d,  #40
    adcs  x10, x10, x21
    sri  v17.2d,  v7.2d,  #52
    adcs  x11, x11, x22
    and  v16.16b, v5.16b, v13.16b
    adc   x12, x12, xzr
    and  v18.16b, v6.16b, v13.16b
    mul   x19, x13, x16
    umulh x20, x13, x16
    and  v17.16b, v17.16b, v13.16b
    mul   x21, x14, x23
    umulh x22, x14, x23
    orr  v19.16b, v19.16b, v14.16b
    adds  x9,  x9,  x19
    xtn  v15.2s, v15.2d
    adcs  x10, x10, x20
    xtn  v16.2s, v16.2d
    adcs  x11, x11, x21
    xtn  v17.2s, v17.2d
    adc   x12, x12, x22
    xtn  v18.2s, v18.2d
    mul   x19, x14, x15
    umulh x20, x14, x15
    xtn  v19.2s, v19.2d
    adds  x9,  x9,  x19
    umlal v0.2d, v15.2s, v20.s[1]
    adcs  x10, x10, x20
    umlal v1.2d, v15.2s, v20.s[3]
    adcs  x11, x11, x16
    umlal v2.2d, v15.2s, v21.s[1]
    adc   x12, x12, x23
    umlal v3.2d, v15.2s, v21.s[3]
    mul   x19, x13, x23
    umulh x20, x13, x23
    umlal v4.2d, v15.2s, v22.s[1]
    adds  x10, x10, x19
    umlal v0.2d, v16.2s, v24.s[1]
    adcs  x11, x11, x20
    umlal v1.2d, v16.2s, v20.s[1]
    adc   x12, x12, xzr
    umlal v2.2d, v16.2s, v20.s[3]
    adds  x10, x10, x15
    umlal v3.2d, v16.2s, v21.s[1]
    adcs  x11, x11, xzr
    umlal v4.2d, v16.2s, v21.s[3]
    umlal v0.2d, v17.2s, v23.s[3]
    adc   x12, x12, xzr
    umlal v1.2d, v17.2s, v24.s[1]
    ldp  x13, x14, [x1, #144]
    umlal v2.2d, v17.2s, v20.s[1]
    ldp  x15, x16, [x4, #96]
    umlal v3.2d, v17.2s, v20.s[3]
    ldr  x23,      [x4, #112]
    umlal v4.2d, v17.2s, v21.s[1]
    mul   x19, x13, x15
    umulh x20, x13, x15
    umlal v0.2d, v18.2s, v23.s[1]
    mul   x21, x14, x16
    umulh x22, x14, x16
    umlal v1.2d, v18.2s, v23.s[3]
    adds  x8,  x8,  x19
    umlal v2.2d, v18.2s, v24.s[1]
    adcs  x9,  x9,  x20
    umlal v3.2d, v18.2s, v20.s[1]
    adcs  x10, x10, x21
    umlal v4.2d, v18.2s, v20.s[3]
    adcs  x11, x11, x22
    umlal v0.2d, v19.2s, v22.s[3]
    adc   x12, x12, xzr
    umlal v1.2d, v19.2s, v23.s[1]
    mul   x19, x13, x16
    umulh x20, x13, x16
    umlal v2.2d, v19.2s, v23.s[3]
    mul   x21, x14, x23
    umulh x22, x14, x23
    umlal v3.2d, v19.2s, v24.s[1]
    adds  x9,  x9,  x19
    umlal v4.2d, v19.2s, v20.s[1]
    adcs  x10, x10, x20
    ldp  q5, q6, [x1, #0]
    adcs  x11, x11, x21
    zip1 v7.2d, v5.2d, v6.2d
    adc   x12, x12, x22
    zip2 v30.2d, v5.2d, v6.2d
    mul   x19, x14, x15
    umulh x20, x14, x15
    and  v15.16b, v7.16b, v13.16b
    adds  x9,  x9,  x19
    ushr v5.2d,  v7.2d,  #26
    adcs  x10, x10, x20
    shl  v17.2d,  v30.2d,  #12
    adcs  x11, x11, x16
    ushr v6.2d,  v30.2d,  #14
    adc   x12, x12, x23
    ushr v19.2d,  v30.2d,  #40
    mul   x19, x13, x23
    umulh x20, x13, x23
    sri  v17.2d,  v7.2d,  #52
    adds  x10, x10, x19
    and  v16.16b, v5.16b, v13.16b
    adcs  x11, x11, x20
    and  v18.16b, v6.16b, v13.16b
    adc   x12, x12, xzr
    and  v17.16b, v17.16b, v13.16b
    orr  v19.16b, v19.16b, v14.16b
    adds  x10, x10, x15
    xtn  v15.2s, v15.2d
    adcs  x11, x11, xzr
    xtn  v16.2s, v16.2d
    adc   x12, x12, xzr
    xtn  v17.2s, v17.2d
    ldp  x13, x14, [x1, #128]
    xtn  v18.2s, v18.2d
    ldp  x15, x16, [x4, #128]
    xtn  v19.2s, v19.2d
    ldr  x23,      [x4, #144]
    umull v5.2d, v15.2s, v25.s[0]
    mul   x19, x13, x15
    umulh x20, x13, x15
    umull v6.2d, v15.2s, v25.s[2]
    mul   x21, x14, x16
    umulh x22, x14, x16
    umull v7.2d, v15.2s, v26.s[0]
    adds  x8,  x8,  x19
    umull v30.2d, v15.2s, v26.s[2]
    adcs  x9,  x9,  x20
    umull v31.2d, v15.2s, v27.s[0]
    adcs  x10, x10, x21
    umlal v5.2d, v16.2s, v29.s[0]
    adcs  x11, x11, x22
    umlal v6.2d, v16.2s, v25.s[0]
    adc   x12, x12, xzr
    umlal v7.2d, v16.2s, v25.s[2]
    mul   x19, x13, x16
    umulh x20, x13, x16
    umlal v30.2d, v16.2s, v26.s[0]
    mul   x21, x14, x23
    umulh x22, x14, x23
    umlal v31.2d, v16.2s, v26.s[2]
    adds  x9,  x9,  x19
    umlal v5.2d, v17.2s, v28.s[2]
    adcs  x10, x10, x20
    umlal v6.2d, v17.2s, v29.s[0]
    adcs  x11, x11, x21
    umlal v7.2d, v17.2s, v25.s[0]
    adc   x12, x12, x22
    umlal v30.2d, v17.2s, v25.s[2]
    mul   x19, x14, x15
    umulh x20, x14, x15
    umlal v31.2d, v17.2s, v26.s[0]
    adds  x9,  x9,  x19
    umlal v5.2d, v18.2s, v28.s[0]
    adcs  x10, x10, x20
    umlal v6.2d, v18.2s, v28.s[2]
    adcs  x11, x11, x16
    umlal v7.2d, v18.2s, v29.s[0]
    adc   x12, x12, x23
    umlal v30.2d, v18.2s, v25.s[0]
    mul   x19, x13, x23
    umulh x20, x13, x23
    umlal v31.2d, v18.2s, v25.s[2]
    adds  x10, x10, x19
    umlal v5.2d, v19.2s, v27.s[2]
    adcs  x11, x11, x20
    umlal v6.2d, v19.2s, v28.s[0]
    umlal v7.2d, v19.2s, v28.s[2]
    adc   x12, x12, xzr
    umlal v30.2d, v19.2s, v29.s[0]
    adds  x10, x10, x15
    umlal v31.2d, v19.2s, v25.s[0]
    adcs  x11, x11, xzr
    umlal v5.2d, v8.2s, v25.s[1]
    adc   x12, x12, xzr
    umlal v6.2d, v8.2s, v25.s[3]
    ldp  x15, x16, [x4, #160]
    umlal v7.2d, v8.2s, v26.s[1]
    ldr  x23,      [x4, #176]
    umlal v30.2d, v8.2s, v26.s[3]
    mul   x19, x24, x15
    umulh x20, x24, x15
    umlal v31.2d, v8.2s, v27.s[1]
    mul   x21, x25, x16
    umulh x22, x25, x16
    umlal v5.2d, v9.2s, v29.s[1]
    adds  x8,  x8,  x19
    umlal v6.2d, v9.2s, v25.s[1]
    adcs  x9,  x9,  x20
    umlal v7.2d, v9.2s, v25.s[3]
    adcs  x10, x10, x21
    umlal v30.2d, v9.2s, v26.s[1]
    adcs  x11, x11, x22
    umlal v31.2d, v9.2s, v26.s[3]
    adc   x12, x12, xzr
    umlal v5.2d, v10.2s, v28.s[3]
    mul   x19, x24, x16
    umulh x20, x24, x16
    umlal v6.2d, v10.2s, v29.s[1]
    mul   x21, x26, x16
    umulh x22, x26, x16
    umlal v7.2d, v10.2s, v25.s[1]
    adds  x9,  x9,  x19
    umlal v30.2d, v10.2s, v25.s[3]
    adcs  x10, x10, x20
    umlal v31.2d, v10.2s, v26.s[1]
    adcs  x11, x11, x21
    umlal v5.2d, v11.2s, v28.s[1]
    adc   x12, x12, x22
    umlal v6.2d, v11.2s, v28.s[3]
    mul   x19, x25, x15
    umulh x20, x25, x15
    umlal v7.2d, v11.2s, v29.s[1]
    mul   x21, x25, x23
    umulh x22, x25, x23
    umlal v30.2d, v11.2s, v25.s[1]
    adds  x9,  x9,  x19
    umlal v31.2d, v11.2s, v25.s[3]
    adcs  x10, x10, x20
    umlal v5.2d, v12.2s, v27.s[3]
    adcs  x11, x11, x21
    umlal v6.2d, v12.2s, v28.s[1]
    adc   x12, x12, x22
    umlal v7.2d, v12.2s, v28.s[3]
    mul   x19, x26, x15
    umulh x20, x26, x15
    umlal v30.2d, v12.2s, v29.s[1]
    madd  x12, x26, x23, x12
    umlal v31.2d, v12.2s, v25.s[1]
    add  v0.2d, v0.2d, v5.2d
    adds  x10, x10, x19
    add  v1.2d, v1.2d, v6.2d
    adcs  x11, x11, x20
    add  v2.2d, v2.2d, v7.2d
    adc   x12, x12, xzr
    add  v3.2d, v3.2d, v30.2d
    mul   x19, x24, x23
    umulh x20, x24, x23
    add  v4.2d, v4.2d, v31.2d
    adds  x10, x10, x19
    usra v1.2d, v0.2d, #26
    adcs  x11, x11, x20
    and  v0.16b, v0.16b, v13.16b
    adc   x12, x12, xzr
    usra v4.2d, v3.2d, #26
    extr  x13, x11, x10, #2
    and  v3.16b, v3.16b, v13.16b
    extr  x14, x12, x11, #2
    usra v2.2d, v1.2d, #26
    lsr   x15, x12, #2
    and  v1.16b, v1.16b, v13.16b
    lsl   x19, x13, #2
    ushr v5.2d,  v4.2d, #26
    extr  x20, x14, x13, #62
    and  v4.16b, v4.16b, v13.16b
    extr  x21, x15, x14, #62
    shl  v6.2d,  v5.2d, #2
    adds  x19, x19, x13
    add  v5.2d,  v5.2d, v6.2d
    adcs  x20, x20, x14
    usra v3.2d, v2.2d, #26
    adc   x21, x21, x15
    and  v2.16b, v2.16b, v13.16b
    and   x26, x10, #3
    add  v0.2d, v0.2d, v5.2d
    adds  x24, x8,  x19
    usra v1.2d, v0.2d, #26
    adcs  x25, x9,  x20
    and  v0.16b, v0.16b, v13.16b
    adc   x26, x26, x21
    usra v4.2d, v3.2d, #26
    and   x19, x26, #-4
    and  v3.16b, v3.16b, v13.16b
    add   x19, x19, x26, lsr #2
    xtn  v8.2s, v0.2d
    and   x26, x26, #3
    xtn  v9.2s, v1.2d
    adds  x24, x24, x19
    xtn  v10.2s, v2.2d
    adcs  x25, x25, xzr
    xtn  v11.2s, v3.2d
    adc   x26, x26, xzr
    xtn  v12.2s, v4.2d
    subs x2, x2, #1
    b.ne .Lturkey_poly1305_hybrid_14b_asm_loop
.Lturkey_poly1305_hybrid_14b_asm_fin:
    ldp  q20, q21, [x3, #160]
    ldp  q22, q23, [x3, #192]
    ldr  q24,      [x3, #224]
    stp  x24, x25, [x5, #0]
    str  x26,      [x5, #16]
    umull v0.2d, v8.2s, v20.s[1]
    umull v1.2d, v8.2s, v20.s[3]
    umull v2.2d, v8.2s, v21.s[1]
    umull v3.2d, v8.2s, v21.s[3]
    umull v4.2d, v8.2s, v22.s[1]
    umlal v0.2d, v9.2s, v24.s[1]
    umlal v1.2d, v9.2s, v20.s[1]
    umlal v2.2d, v9.2s, v20.s[3]
    umlal v3.2d, v9.2s, v21.s[1]
    umlal v4.2d, v9.2s, v21.s[3]
    umlal v0.2d, v10.2s, v23.s[3]
    umlal v1.2d, v10.2s, v24.s[1]
    umlal v2.2d, v10.2s, v20.s[1]
    umlal v3.2d, v10.2s, v20.s[3]
    umlal v4.2d, v10.2s, v21.s[1]
    umlal v0.2d, v11.2s, v23.s[1]
    umlal v1.2d, v11.2s, v23.s[3]
    umlal v2.2d, v11.2s, v24.s[1]
    umlal v3.2d, v11.2s, v20.s[1]
    umlal v4.2d, v11.2s, v20.s[3]
    umlal v0.2d, v12.2s, v22.s[3]
    umlal v1.2d, v12.2s, v23.s[1]
    umlal v2.2d, v12.2s, v23.s[3]
    umlal v3.2d, v12.2s, v24.s[1]
    umlal v4.2d, v12.2s, v20.s[1]
    umull v15.2d, v8.2s, v20.s[0]
    umull v16.2d, v8.2s, v20.s[2]
    umull v17.2d, v8.2s, v21.s[0]
    umull v18.2d, v8.2s, v21.s[2]
    umull v19.2d, v8.2s, v22.s[0]
    umlal v15.2d, v9.2s, v24.s[0]
    umlal v16.2d, v9.2s, v20.s[0]
    umlal v17.2d, v9.2s, v20.s[2]
    umlal v18.2d, v9.2s, v21.s[0]
    umlal v19.2d, v9.2s, v21.s[2]
    umlal v15.2d, v10.2s, v23.s[2]
    umlal v16.2d, v10.2s, v24.s[0]
    umlal v17.2d, v10.2s, v20.s[0]
    umlal v18.2d, v10.2s, v20.s[2]
    umlal v19.2d, v10.2s, v21.s[0]
    umlal v15.2d, v11.2s, v23.s[0]
    umlal v16.2d, v11.2s, v23.s[2]
    umlal v17.2d, v11.2s, v24.s[0]
    umlal v18.2d, v11.2s, v20.s[0]
    umlal v19.2d, v11.2s, v20.s[2]
    umlal v15.2d, v12.2s, v22.s[2]
    umlal v16.2d, v12.2s, v23.s[0]
    umlal v17.2d, v12.2s, v23.s[2]
    umlal v18.2d, v12.2s, v24.s[0]
    umlal v19.2d, v12.2s, v20.s[0]
    mov  x9,  v0.d[0]
    mov  x10, v15.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #0]
    mov  x9,  v1.d[0]
    mov  x10, v16.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #8]
    mov  x9,  v2.d[0]
    mov  x10, v17.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #16]
    mov  x9,  v3.d[0]
    mov  x10, v18.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #24]
    mov  x9,  v4.d[0]
    mov  x10, v19.d[1]
    add  x9,  x9, x10
    str  x9,  [x0, #32]
    ldp  x27, x28, [sp, #128]
    ldp  x25, x26, [sp, #112]
    ldp  x23, x24, [sp, #96]
    ldp  x21, x22, [sp, #80]
    ldp  x19, x20, [sp, #64]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    add  sp, sp, #144
.Lturkey_poly1305_hybrid_14b_asm_ret:
    ret
TURKEY_ASM_END turkey_poly1305_hybrid_14b_asm

TURKEY_ASM_NOTES
