/*
 * chacha20_arm64.inc - Macros shared by chacha20_neon.S and chacha20_sve2.S
 * (MIT OR Apache-2.0).
 *
 * Register use of all macros:
 *  - vertical blocks: 1 state word of 4 blocks per vector register
 *  - horizontal block: 1 state row per vector register
 *  - scalar block: words 0..15 in w8..w17, w19..w24; packed in pairs in x8, x10, x12, x14, x16,
 *    x19, x21, x23
 */

#ifndef TURKEY_CHACHA20_ARM64_INC
#define TURKEY_CHACHA20_ARM64_INC

/*
 * h = (h + x11 + x12 * 2^64 + hibit * 2^128) * r mod 2^130 - 5, partially reduced.
 * s1 = r1 + (r1 >> 2). Clobbers x13..x17.
 */
.macro P64_BLOCK h0, h1, h2, hibit, r0, r1, s1
    adds  \h0, \h0, x11
    adcs  \h1, \h1, x12
    adc   \h2, \h2, \hibit
    mul   x13, \h0, \r0
    umulh x14, \h0, \r0
    mul   x16, \h1, \s1
    umulh x17, \h1, \s1
    adds  x13, x13, x16
    adcs  x14, x14, x17
    adc   x15, xzr,  xzr
    mul   x16, \h0, \r1
    umulh x17, \h0, \r1
    adds  x14, x14, x16
    adc   x15, x15, x17
    mul   x16, \h1, \r0
    umulh x17, \h1, \r0
    adds  x14, x14, x16
    adc   x15, x15, x17
    mul   x16, \h2, \s1
    mul   x17, \h2, \r0
    adds  x14, x14, x16
    adc   x15, x15, x17
    and   \h2, x15, #3
    and   x16, x15, #-4
    add   x16, x16, x15, lsr #2
    adds  \h0, x13, x16
    adcs  \h1, x14, xzr
    adc   \h2, \h2, xzr
.endm

/* Save d8..d15 and x19..x28 at [sp, #0..#143]. */
.macro SAVE_CALLEE_REGS
    stp  d8, d9, [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    stp  x25, x26, [sp, #112]
    stp  x27, x28, [sp, #128]
.endm

.macro RESTORE_CALLEE_REGS
    ldp  x27, x28, [sp, #128]
    ldp  x25, x26, [sp, #112]
    ldp  x23, x24, [sp, #96]
    ldp  x21, x22, [sp, #80]
    ldp  x19, x20, [sp, #64]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8, d9, [sp, #0]
.endm

/* v0..v15 = state v16..v19, one word per register. */
.macro DUP_STATE_4V
    dup  v0.4s, v16.s[0]
    dup  v1.4s, v16.s[1]
    dup  v2.4s, v16.s[2]
    dup  v3.4s, v16.s[3]
    dup  v4.4s, v17.s[0]
    dup  v5.4s, v17.s[1]
    dup  v6.4s, v17.s[2]
    dup  v7.4s, v17.s[3]
    dup  v8.4s, v18.s[0]
    dup  v9.4s, v18.s[1]
    dup  v10.4s, v18.s[2]
    dup  v11.4s, v18.s[3]
    dup  v12.4s, v19.s[0]
    dup  v13.4s, v19.s[1]
    dup  v14.4s, v19.s[2]
    dup  v15.4s, v19.s[3]
.endm

/* Write one row of 4 consecutive blocks to out ^ in, starting at byte off. Clobbers v25..v28. */
.macro ROW_XOR_STORE_4V a, b, c, d, out, in, off
    ldr  q25, [\in, #\off]
    ldr  q26, [\in, #(\off+64)]
    ldr  q27, [\in, #(\off+128)]
    ldr  q28, [\in, #(\off+192)]
    eor  v\a\().16b, v\a\().16b, v25.16b
    eor  v\b\().16b, v\b\().16b, v26.16b
    eor  v\c\().16b, v\c\().16b, v27.16b
    eor  v\d\().16b, v\d\().16b, v28.16b
    str  q\a, [\out, #\off]
    str  q\b, [\out, #(\off+64)]
    str  q\c, [\out, #(\off+128)]
    str  q\d, [\out, #(\off+192)]
.endm

/* Write one row of 4 consecutive blocks to out, starting at byte off. */
.macro ROW_STORE_4V a, b, c, d, out, off
    str  q\a, [\out, #\off]
    str  q\b, [\out, #(\off+64)]
    str  q\c, [\out, #(\off+128)]
    str  q\d, [\out, #(\off+192)]
.endm

/* Store the scalar block at out + off. */
.macro STORE_1G out, off
    str  x8, [\out, #\off]
    str  x10, [\out, #(\off+8)]
    str  x12, [\out, #(\off+16)]
    str  x14, [\out, #(\off+24)]
    str  x16, [\out, #(\off+32)]
    str  x19, [\out, #(\off+40)]
    str  x21, [\out, #(\off+48)]
    str  x23, [\out, #(\off+56)]
.endm

/* Add state words 0..11 at [sp, #144] to the scalar block and pack them into 64-bit registers. */
.macro FEED_1G t0, t1
    ldp  \t0, \t1, [sp, #144]
    add  w8, w8, \t0
    add  w9, w9, \t1
    orr  x8, x8, x9, lsl #32
    ldp  \t0, \t1, [sp, #152]
    add  w10, w10, \t0
    add  w11, w11, \t1
    orr  x10, x10, x11, lsl #32
    ldp  \t0, \t1, [sp, #160]
    add  w12, w12, \t0
    add  w13, w13, \t1
    orr  x12, x12, x13, lsl #32
    ldp  \t0, \t1, [sp, #168]
    add  w14, w14, \t0
    add  w15, w15, \t1
    orr  x14, x14, x15, lsl #32
    ldp  \t0, \t1, [sp, #176]
    add  w16, w16, \t0
    add  w17, w17, \t1
    orr  x16, x16, x17, lsl #32
    ldp  \t0, \t1, [sp, #184]
    add  w19, w19, \t0
    add  w20, w20, \t1
    orr  x19, x19, x20, lsl #32
.endm

/* Load state words 0..11 from [sp, #144] into the scalar block. */
.macro LOAD_1G_STATE
    ldp  w8, w9, [sp, #144]
    ldp  w10, w11, [sp, #152]
    ldp  w12, w13, [sp, #160]
    ldp  w14, w15, [sp, #168]
    ldp  w16, w17, [sp, #176]
    ldp  w19, w20, [sp, #184]
.endm

/* FEED_1G for words 12..15, with block counter ctr + n. */
.macro FEED_1G_CTR ctr, n, t0, t1
    add  \t0, \ctr, #\n
    ldr  \t1, [sp, #196]
    add  w21, w21, \t0
    add  w22, w22, \t1
    orr  x21, x21, x22, lsl #32
    ldp  \t0, \t1, [sp, #200]
    add  w23, w23, \t0
    add  w24, w24, \t1
    orr  x23, x23, x24, lsl #32
.endm

/*
 * r = x19, x20 (clamped), s1 = x4, r^2 = x21..x23, from the first 16 bytes of block 0 (x8, x10);
 * x6 = address of the clamp mask.
 * Clobbers x6..x9.
 */
.macro P64_KEY_SETUP
    ldp  x6,  x7,  [x6]
    and  x19, x8,  x6
    and  x20, x10, x7
    add   x4,   x20,   x20, lsr #2
    mul   x21, x19,   x19
    umulh x22, x19,   x19
    mul   x8,   x20,   x4
    umulh x9,   x20,   x4
    adds  x21, x21, x8
    adcs  x22, x22, x9
    adc   x23, xzr,    xzr
    mul   x8,   x19,   x20
    umulh x9,   x19,   x20
    adds  x22, x22, x8
    adc   x23, x23, x9
    adds  x22, x22, x8
    adc   x23, x23, x9
    and   x8,   x23, #-4
    add   x8,   x8,   x23, lsr #2
    and   x23, x23, #3
    adds  x21, x21, x8
    adcs  x22, x22, xzr
    adc   x23, x23, xzr
    and   x8,   x23, #-4
    add   x8,   x8,   x23, lsr #2
    and   x23, x23, #3
    adds  x21, x21, x8
    adcs  x22, x22, xzr
    adc   x23, x23, xzr
.endm

/* v25..v28 = the 4 words of the state row at [sp, #state]. */
.macro DUP_ROW state
    ldr  q25, [sp, #\state]
    dup  v26.4s, v25.s[1]
    dup  v27.4s, v25.s[2]
    dup  v28.4s, v25.s[3]
    dup  v25.4s, v25.s[0]
.endm

/* DUP_ROW for the counter row: word 0 comes from register ctr. */
.macro DUP_ROW_CTR state, ctr
    ldr  q25, [sp, #\state]
    dup  v26.4s, v25.s[1]
    dup  v27.4s, v25.s[2]
    dup  v28.4s, v25.s[3]
    dup  v25.4s, \ctr
.endm

/* Add v25..v28 to 4 vertical registers. */
.macro ADD_ROW a, b, c, d
    add  v\a\().4s, v\a\().4s, v25.4s
    add  v\b\().4s, v\b\().4s, v26.4s
    add  v\c\().4s, v\c\().4s, v27.4s
    add  v\d\().4s, v\d\().4s, v28.4s
.endm

/* Turn 4 vertical registers into one row of each of the 4 blocks. Clobbers v25..v28. */
.macro TRANSPOSE_4V a, b, c, d
    zip1 v25.4s, v\a\().4s, v\b\().4s
    zip2 v26.4s, v\a\().4s, v\b\().4s
    zip1 v27.4s, v\c\().4s, v\d\().4s
    zip2 v28.4s, v\c\().4s, v\d\().4s
    zip1 v\a\().2d, v25.2d, v27.2d
    zip2 v\b\().2d, v25.2d, v27.2d
    zip1 v\c\().2d, v26.2d, v28.2d
    zip2 v\d\().2d, v26.2d, v28.2d
.endm

/* Fully reduce h in constant time, add s = s0 + s1 * 2^64 and store the 16-byte tag. */
.macro P64_TAG h0, h1, h2, t0, t1, t2, s0, s1, out
    lsr  \t0, \h2, #2
    add  \t0, \t0, \t0, lsl #2
    and  \h2, \h2, #3
    adds \h0, \h0, \t0
    adcs \h1, \h1, xzr
    adc  \h2, \h2, xzr
    adds \t0, \h0, #5
    adcs \t1, \h1, xzr
    adc  \t2, \h2, xzr
    cmp  \t2, #4
    csel \h0, \t0, \h0, hs
    csel \h1, \t1, \h1, hs
    adds \h0, \h0, \s0
    adc  \h1, \h1, \s1
    stp  \h0, \h1, [\out]
.endm

/*
 * Add state row vsrc to 4 vertical registers, then transpose to 1 row per block.
 * Clobbers v25..v28.
 */
.macro ROW_FEED_4V a, b, c, d, src
    dup  v25.4s, v\src\().s[0]
    dup  v26.4s, v\src\().s[1]
    dup  v27.4s, v\src\().s[2]
    dup  v28.4s, v\src\().s[3]
    ADD_ROW \a, \b, \c, \d
    TRANSPOSE_4V \a, \b, \c, \d
.endm

#endif /* TURKEY_CHACHA20_ARM64_INC */
