/*
 * chacha20_neon.S - ChaCha20, HChaCha20 and interleaved ChaCha20-Poly1305 for AArch64 NEON
 * (MIT OR Apache-2.0).
 *
 * Stack scratch is wiped before return. "No secrets on the stack" below means that the frame
 * only holds the caller's registers.
 *
 * The interleaved rounds are one macro each on purpose. The order of their vector, scalar and
 * Poly1305 instructions is tuned per CPU type, so do not split them up or merge the variants.
 */

#include "arm64_asm_abi.inc"
#include "chacha20_arm64.inc"

/* One scalar round: 4 quarter rounds on (a, b, c, d). */
.macro ROUND_1G a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3
    add  \a0, \a0, \b0
    add  \a1, \a1, \b1
    add  \a2, \a2, \b2
    add  \a3, \a3, \b3
    eor  \d0, \d0, \a0
    eor  \d1, \d1, \a1
    eor  \d2, \d2, \a2
    eor  \d3, \d3, \a3
    ror  \d0, \d0, #16
    ror  \d1, \d1, #16
    ror  \d2, \d2, #16
    ror  \d3, \d3, #16
    add  \c0, \c0, \d0
    add  \c1, \c1, \d1
    add  \c2, \c2, \d2
    add  \c3, \c3, \d3
    eor  \b0, \b0, \c0
    eor  \b1, \b1, \c1
    eor  \b2, \b2, \c2
    eor  \b3, \b3, \c3
    ror  \b0, \b0, #20
    ror  \b1, \b1, #20
    ror  \b2, \b2, #20
    ror  \b3, \b3, #20
    add  \a0, \a0, \b0
    add  \a1, \a1, \b1
    add  \a2, \a2, \b2
    add  \a3, \a3, \b3
    eor  \d0, \d0, \a0
    eor  \d1, \d1, \a1
    eor  \d2, \d2, \a2
    eor  \d3, \d3, \a3
    ror  \d0, \d0, #24
    ror  \d1, \d1, #24
    ror  \d2, \d2, #24
    ror  \d3, \d3, #24
    add  \c0, \c0, \d0
    add  \c1, \c1, \d1
    add  \c2, \c2, \d2
    add  \c3, \c3, \d3
    eor  \b0, \b0, \c0
    eor  \b1, \b1, \c1
    eor  \b2, \b2, \c2
    eor  \b3, \b3, \c3
    ror  \b0, \b0, #25
    ror  \b1, \b1, #25
    ror  \b2, \b2, #25
    ror  \b3, \b3, #25
.endm

/* One round over 1 horizontal block (v0..v3); rot_b and rot_d as in ROUND_1H_DROUND_1G. */
.macro ROUND_1H rot_b, rot_d
    add  v0.4s, v0.4s, v1.4s
    eor  v3.16b, v3.16b, v0.16b
    rev32 v3.8h, v3.8h
    add  v2.4s, v2.4s, v3.4s
    eor  v25.16b, v1.16b, v2.16b
    shl  v1.4s, v25.4s, #12
    sri  v1.4s, v25.4s, #20
    add  v0.4s, v0.4s, v1.4s
    eor  v3.16b, v3.16b, v0.16b
    tbl  v3.16b, {v3.16b}, v24.16b
    add  v2.4s, v2.4s, v3.4s
    eor  v25.16b, v1.16b, v2.16b
    shl  v1.4s, v25.4s, #7
    sri  v1.4s, v25.4s, #25
    ext  v1.16b, v1.16b, v1.16b, #\rot_b
    ext  v2.16b, v2.16b, v2.16b, #8
    ext  v3.16b, v3.16b, v3.16b, #\rot_d
.endm

/* XOR the scalar block (8 packed words, x8..x23) with 64 bytes at in + off. */
.macro XOR_1G in, tmp, off
    ldr  \tmp, [\in, #\off]
    eor  x8, x8, \tmp
    ldr  \tmp, [\in, #(\off+8)]
    eor  x10, x10, \tmp
    ldr  \tmp, [\in, #(\off+16)]
    eor  x12, x12, \tmp
    ldr  \tmp, [\in, #(\off+24)]
    eor  x14, x14, \tmp
    ldr  \tmp, [\in, #(\off+32)]
    eor  x16, x16, \tmp
    ldr  \tmp, [\in, #(\off+40)]
    eor  x19, x19, \tmp
    ldr  \tmp, [\in, #(\off+48)]
    eor  x21, x21, \tmp
    ldr  \tmp, [\in, #(\off+56)]
    eor  x23, x23, \tmp
.endm

/* v25..v28 = horizontal block + state at [sp, #144], with block counter ctr + n. Clobbers w9. */
.macro FEED_1H a, b, c, d, ctr, n
    ldp  q25, q26, [sp, #144]
    ldp  q27, q28, [sp, #176]
    add  w9, \ctr, #\n
    mov  v28.s[0], w9
    add  v25.4s, v25.4s, v\a\().4s
    add  v26.4s, v26.4s, v\b\().4s
    add  v27.4s, v27.4s, v\c\().4s
    add  v28.4s, v28.4s, v\d\().4s
.endm

/* Write v25..v28 ^ 64 bytes at in + off to out + off. Overwrites va..vd. */
.macro XOR_STORE_1H a, b, c, d, out, in, off
    ldp  q\a, q\b, [\in, #\off]
    ldp  q\c, q\d, [\in, #(\off+32)]
    eor  v25.16b, v25.16b, v\a\().16b
    eor  v26.16b, v26.16b, v\b\().16b
    eor  v27.16b, v27.16b, v\c\().16b
    eor  v28.16b, v28.16b, v\d\().16b
    stp  q25, q26, [\out, #\off]
    stp  q27, q28, [\out, #(\off+32)]
.endm

/* ROW_FEED_4V with the state row loaded from [sp, #state]. */
.macro ROW_FEED_4V_MEM a, b, c, d, state
    DUP_ROW \state
    ADD_ROW \a, \b, \c, \d
    TRANSPOSE_4V \a, \b, \c, \d
.endm

/* ROW_FEED_4V_MEM for the counter row: word 0 comes from register ctr. */
.macro ROW_FEED_4V_CTR a, b, c, d, state, ctr
    DUP_ROW_CTR \state, \ctr
    ADD_ROW \a, \b, \c, \d
    TRANSPOSE_4V \a, \b, \c, \d
.endm

/*
 * Double round over 4 vertical blocks (v0..v15), 2 horizontal blocks (v16..v19, v20..v23) and
 * 1 scalar block (w8..w17, w19..w24). Clobbers v25..v30; v24 = rotl8 table.
 * The horizontal blocks run ahead of the vertical ones. This order is tuned for cores with two
 * NEON pipes such as Cortex-A76 and A55; do not reorder it.
 */
.macro DROUND_4V2H1G_STAGGERED
    add  v16.4s, v16.4s, v17.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  v20.4s, v20.4s, v21.4s
    add  w10, w10, w14
    add  v0.4s, v0.4s, v4.4s
    add  w11, w11, w15
    add  v1.4s, v1.4s, v5.4s
    eor  w21, w21, w8
    add  v2.4s, v2.4s, v6.4s
    eor  w22, w22, w9
    add  v3.4s, v3.4s, v7.4s
    eor  w23, w23, w10
    eor  v19.16b, v19.16b, v16.16b
    eor  w24, w24, w11
    eor  v23.16b, v23.16b, v20.16b
    ror  w21, w21, #16
    eor  v12.16b, v12.16b, v0.16b
    ror  w22, w22, #16
    eor  v13.16b, v13.16b, v1.16b
    ror  w23, w23, #16
    eor  v14.16b, v14.16b, v2.16b
    ror  w24, w24, #16
    eor  v15.16b, v15.16b, v3.16b
    add  w16, w16, w21
    rev32 v19.8h, v19.8h
    add  w17, w17, w22
    rev32 v23.8h, v23.8h
    add  w19, w19, w23
    add  v18.4s, v18.4s, v19.4s
    add  w20, w20, w24
    add  v22.4s, v22.4s, v23.4s
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  v29.16b, v17.16b, v18.16b
    eor  w14, w14, w19
    eor  v30.16b, v21.16b, v22.16b
    eor  w15, w15, w20
    rev32 v12.8h, v12.8h
    ror  w12, w12, #20
    shl  v17.4s, v29.4s, #12
    ror  w13, w13, #20
    rev32 v13.8h, v13.8h
    ror  w14, w14, #20
    rev32 v14.8h, v14.8h
    ror  w15, w15, #20
    rev32 v15.8h, v15.8h
    add  w8, w8, w12
    shl  v21.4s, v30.4s, #12
    add  w9, w9, w13
    add  v8.4s, v8.4s, v12.4s
    add  w10, w10, w14
    add  v9.4s, v9.4s, v13.4s
    add  w11, w11, w15
    add  v10.4s, v10.4s, v14.4s
    eor  w21, w21, w8
    sri  v17.4s, v29.4s, #20
    eor  w22, w22, w9
    add  v11.4s, v11.4s, v15.4s
    eor  w23, w23, w10
    eor  v25.16b, v4.16b, v8.16b
    eor  w24, w24, w11
    eor  v26.16b, v5.16b, v9.16b
    ror  w21, w21, #24
    ror  w22, w22, #24
    sri  v21.4s, v30.4s, #20
    ror  w23, w23, #24
    eor  v27.16b, v6.16b, v10.16b
    ror  w24, w24, #24
    eor  v28.16b, v7.16b, v11.16b
    add  w16, w16, w21
    shl  v4.4s, v25.4s, #12
    add  w17, w17, w22
    add  v16.4s, v16.4s, v17.4s
    add  w19, w19, w23
    add  v20.4s, v20.4s, v21.4s
    add  w20, w20, w24
    shl  v5.4s, v26.4s, #12
    eor  w12, w12, w16
    eor  v19.16b, v19.16b, v16.16b
    eor  w13, w13, w17
    shl  v6.4s, v27.4s, #12
    eor  w14, w14, w19
    eor  v23.16b, v23.16b, v20.16b
    eor  w15, w15, w20
    shl  v7.4s, v28.4s, #12
    ror  w12, w12, #25
    tbl  v19.16b, {v19.16b}, v24.16b
    ror  w13, w13, #25
    sri  v4.4s, v25.4s, #20
    ror  w14, w14, #25
    tbl  v23.16b, {v23.16b}, v24.16b
    ror  w15, w15, #25
    add  v18.4s, v18.4s, v19.4s
    add  w8, w8, w13
    add  w9, w9, w14
    sri  v5.4s, v26.4s, #20
    add  w10, w10, w15
    add  v22.4s, v22.4s, v23.4s
    add  w11, w11, w12
    sri  v6.4s, v27.4s, #20
    eor  w24, w24, w8
    eor  v29.16b, v17.16b, v18.16b
    eor  w21, w21, w9
    sri  v7.4s, v28.4s, #20
    eor  w22, w22, w10
    eor  v30.16b, v21.16b, v22.16b
    eor  w23, w23, w11
    add  v0.4s, v0.4s, v4.4s
    ror  w24, w24, #16
    shl  v17.4s, v29.4s, #7
    ror  w21, w21, #16
    add  v1.4s, v1.4s, v5.4s
    ror  w22, w22, #16
    add  v2.4s, v2.4s, v6.4s
    ror  w23, w23, #16
    add  v3.4s, v3.4s, v7.4s
    add  w19, w19, w24
    eor  v12.16b, v12.16b, v0.16b
    add  w20, w20, w21
    eor  v13.16b, v13.16b, v1.16b
    add  w16, w16, w22
    shl  v21.4s, v30.4s, #7
    add  w17, w17, w23
    eor  v14.16b, v14.16b, v2.16b
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  v15.16b, v15.16b, v3.16b
    eor  w15, w15, w16
    tbl  v12.16b, {v12.16b}, v24.16b
    eor  w12, w12, w17
    tbl  v13.16b, {v13.16b}, v24.16b
    ror  w13, w13, #20
    tbl  v14.16b, {v14.16b}, v24.16b
    ror  w14, w14, #20
    sri  v17.4s, v29.4s, #25
    ror  w15, w15, #20
    tbl  v15.16b, {v15.16b}, v24.16b
    ror  w12, w12, #20
    add  v8.4s, v8.4s, v12.4s
    add  w8, w8, w13
    add  v9.4s, v9.4s, v13.4s
    add  w9, w9, w14
    add  v10.4s, v10.4s, v14.4s
    add  w10, w10, w15
    add  v11.4s, v11.4s, v15.4s
    add  w11, w11, w12
    sri  v21.4s, v30.4s, #25
    eor  w24, w24, w8
    eor  v25.16b, v4.16b, v8.16b
    eor  w21, w21, w9
    eor  v26.16b, v5.16b, v9.16b
    eor  w22, w22, w10
    eor  v27.16b, v6.16b, v10.16b
    eor  w23, w23, w11
    eor  v28.16b, v7.16b, v11.16b
    ror  w24, w24, #24
    ror  w21, w21, #24
    shl  v4.4s, v25.4s, #7
    ror  w22, w22, #24
    ext  v17.16b, v17.16b, v17.16b, #4
    ror  w23, w23, #24
    shl  v5.4s, v26.4s, #7
    add  w19, w19, w24
    ext  v18.16b, v18.16b, v18.16b, #8
    add  w20, w20, w21
    shl  v6.4s, v27.4s, #7
    add  w16, w16, w22
    ext  v19.16b, v19.16b, v19.16b, #12
    add  w17, w17, w23
    shl  v7.4s, v28.4s, #7
    eor  w13, w13, w19
    sri  v4.4s, v25.4s, #25
    eor  w14, w14, w20
    ext  v21.16b, v21.16b, v21.16b, #4
    eor  w15, w15, w16
    sri  v5.4s, v26.4s, #25
    eor  w12, w12, w17
    ext  v22.16b, v22.16b, v22.16b, #8
    ror  w13, w13, #25
    sri  v6.4s, v27.4s, #25
    ror  w14, w14, #25
    ext  v23.16b, v23.16b, v23.16b, #12
    ror  w15, w15, #25
    sri  v7.4s, v28.4s, #25
    ror  w12, w12, #25
    add  v16.4s, v16.4s, v17.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  v20.4s, v20.4s, v21.4s
    add  w10, w10, w14
    add  v0.4s, v0.4s, v5.4s
    add  w11, w11, w15
    add  v1.4s, v1.4s, v6.4s
    eor  w21, w21, w8
    add  v2.4s, v2.4s, v7.4s
    eor  w22, w22, w9
    add  v3.4s, v3.4s, v4.4s
    eor  w23, w23, w10
    eor  v19.16b, v19.16b, v16.16b
    eor  w24, w24, w11
    eor  v23.16b, v23.16b, v20.16b
    ror  w21, w21, #16
    eor  v15.16b, v15.16b, v0.16b
    ror  w22, w22, #16
    eor  v12.16b, v12.16b, v1.16b
    ror  w23, w23, #16
    eor  v13.16b, v13.16b, v2.16b
    ror  w24, w24, #16
    eor  v14.16b, v14.16b, v3.16b
    add  w16, w16, w21
    rev32 v19.8h, v19.8h
    add  w17, w17, w22
    rev32 v23.8h, v23.8h
    add  w19, w19, w23
    add  v18.4s, v18.4s, v19.4s
    add  w20, w20, w24
    add  v22.4s, v22.4s, v23.4s
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  v29.16b, v17.16b, v18.16b
    eor  w14, w14, w19
    eor  v30.16b, v21.16b, v22.16b
    eor  w15, w15, w20
    rev32 v15.8h, v15.8h
    ror  w12, w12, #20
    shl  v17.4s, v29.4s, #12
    ror  w13, w13, #20
    rev32 v12.8h, v12.8h
    ror  w14, w14, #20
    rev32 v13.8h, v13.8h
    ror  w15, w15, #20
    rev32 v14.8h, v14.8h
    add  w8, w8, w12
    shl  v21.4s, v30.4s, #12
    add  w9, w9, w13
    add  v10.4s, v10.4s, v15.4s
    add  w10, w10, w14
    add  v11.4s, v11.4s, v12.4s
    add  w11, w11, w15
    add  v8.4s, v8.4s, v13.4s
    eor  w21, w21, w8
    sri  v17.4s, v29.4s, #20
    eor  w22, w22, w9
    add  v9.4s, v9.4s, v14.4s
    eor  w23, w23, w10
    eor  v25.16b, v5.16b, v10.16b
    eor  w24, w24, w11
    eor  v26.16b, v6.16b, v11.16b
    ror  w21, w21, #24
    ror  w22, w22, #24
    sri  v21.4s, v30.4s, #20
    ror  w23, w23, #24
    eor  v27.16b, v7.16b, v8.16b
    ror  w24, w24, #24
    eor  v28.16b, v4.16b, v9.16b
    add  w16, w16, w21
    shl  v5.4s, v25.4s, #12
    add  w17, w17, w22
    add  v16.4s, v16.4s, v17.4s
    add  w19, w19, w23
    add  v20.4s, v20.4s, v21.4s
    add  w20, w20, w24
    shl  v6.4s, v26.4s, #12
    eor  w12, w12, w16
    eor  v19.16b, v19.16b, v16.16b
    eor  w13, w13, w17
    shl  v7.4s, v27.4s, #12
    eor  w14, w14, w19
    eor  v23.16b, v23.16b, v20.16b
    eor  w15, w15, w20
    shl  v4.4s, v28.4s, #12
    ror  w12, w12, #25
    tbl  v19.16b, {v19.16b}, v24.16b
    ror  w13, w13, #25
    sri  v5.4s, v25.4s, #20
    ror  w14, w14, #25
    tbl  v23.16b, {v23.16b}, v24.16b
    ror  w15, w15, #25
    add  v18.4s, v18.4s, v19.4s
    add  w8, w8, w13
    add  w9, w9, w14
    sri  v6.4s, v26.4s, #20
    add  w10, w10, w15
    add  v22.4s, v22.4s, v23.4s
    add  w11, w11, w12
    sri  v7.4s, v27.4s, #20
    eor  w24, w24, w8
    eor  v29.16b, v17.16b, v18.16b
    eor  w21, w21, w9
    sri  v4.4s, v28.4s, #20
    eor  w22, w22, w10
    eor  v30.16b, v21.16b, v22.16b
    eor  w23, w23, w11
    add  v0.4s, v0.4s, v5.4s
    ror  w24, w24, #16
    shl  v17.4s, v29.4s, #7
    ror  w21, w21, #16
    add  v1.4s, v1.4s, v6.4s
    ror  w22, w22, #16
    add  v2.4s, v2.4s, v7.4s
    ror  w23, w23, #16
    add  v3.4s, v3.4s, v4.4s
    add  w19, w19, w24
    eor  v15.16b, v15.16b, v0.16b
    add  w20, w20, w21
    eor  v12.16b, v12.16b, v1.16b
    add  w16, w16, w22
    shl  v21.4s, v30.4s, #7
    add  w17, w17, w23
    eor  v13.16b, v13.16b, v2.16b
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  v14.16b, v14.16b, v3.16b
    eor  w15, w15, w16
    tbl  v15.16b, {v15.16b}, v24.16b
    eor  w12, w12, w17
    tbl  v12.16b, {v12.16b}, v24.16b
    ror  w13, w13, #20
    tbl  v13.16b, {v13.16b}, v24.16b
    ror  w14, w14, #20
    sri  v17.4s, v29.4s, #25
    ror  w15, w15, #20
    tbl  v14.16b, {v14.16b}, v24.16b
    ror  w12, w12, #20
    add  v10.4s, v10.4s, v15.4s
    add  w8, w8, w13
    add  v11.4s, v11.4s, v12.4s
    add  w9, w9, w14
    add  v8.4s, v8.4s, v13.4s
    add  w10, w10, w15
    add  v9.4s, v9.4s, v14.4s
    add  w11, w11, w12
    sri  v21.4s, v30.4s, #25
    eor  w24, w24, w8
    eor  v25.16b, v5.16b, v10.16b
    eor  w21, w21, w9
    eor  v26.16b, v6.16b, v11.16b
    eor  w22, w22, w10
    eor  v27.16b, v7.16b, v8.16b
    eor  w23, w23, w11
    eor  v28.16b, v4.16b, v9.16b
    ror  w24, w24, #24
    ror  w21, w21, #24
    shl  v5.4s, v25.4s, #7
    ror  w22, w22, #24
    ext  v17.16b, v17.16b, v17.16b, #12
    ror  w23, w23, #24
    shl  v6.4s, v26.4s, #7
    add  w19, w19, w24
    ext  v18.16b, v18.16b, v18.16b, #8
    add  w20, w20, w21
    shl  v7.4s, v27.4s, #7
    add  w16, w16, w22
    ext  v19.16b, v19.16b, v19.16b, #4
    add  w17, w17, w23
    shl  v4.4s, v28.4s, #7
    eor  w13, w13, w19
    sri  v5.4s, v25.4s, #25
    eor  w14, w14, w20
    ext  v21.16b, v21.16b, v21.16b, #12
    eor  w15, w15, w16
    sri  v6.4s, v26.4s, #25
    eor  w12, w12, w17
    ext  v22.16b, v22.16b, v22.16b, #8
    ror  w13, w13, #25
    sri  v7.4s, v27.4s, #25
    ror  w14, w14, #25
    ext  v23.16b, v23.16b, v23.16b, #4
    ror  w15, w15, #25
    sri  v4.4s, v28.4s, #25
    ror  w12, w12, #25
.endm

/*
 * Same work and registers as DROUND_4V2H1G_STAGGERED, with all 6 NEON blocks in step. This order
 * is tuned for wide cores; do not reorder it.
 */
.macro DROUND_4V2H1G_FLAT
    add  v0.4s, v0.4s, v4.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  v1.4s, v1.4s, v5.4s
    add  w10, w10, w14
    add  v2.4s, v2.4s, v6.4s
    add  w11, w11, w15
    add  v3.4s, v3.4s, v7.4s
    eor  w21, w21, w8
    add  v16.4s, v16.4s, v17.4s
    eor  w22, w22, w9
    add  v20.4s, v20.4s, v21.4s
    eor  w23, w23, w10
    eor  v12.16b, v12.16b, v0.16b
    eor  w24, w24, w11
    eor  v13.16b, v13.16b, v1.16b
    ror  w21, w21, #16
    eor  v14.16b, v14.16b, v2.16b
    ror  w22, w22, #16
    eor  v15.16b, v15.16b, v3.16b
    ror  w23, w23, #16
    eor  v19.16b, v19.16b, v16.16b
    ror  w24, w24, #16
    eor  v23.16b, v23.16b, v20.16b
    add  w16, w16, w21
    rev32 v12.8h, v12.8h
    add  w17, w17, w22
    rev32 v13.8h, v13.8h
    add  w19, w19, w23
    rev32 v14.8h, v14.8h
    add  w20, w20, w24
    rev32 v15.8h, v15.8h
    eor  w12, w12, w16
    eor  w13, w13, w17
    rev32 v19.8h, v19.8h
    eor  w14, w14, w19
    rev32 v23.8h, v23.8h
    eor  w15, w15, w20
    add  v8.4s, v8.4s, v12.4s
    ror  w12, w12, #20
    add  v9.4s, v9.4s, v13.4s
    ror  w13, w13, #20
    add  v10.4s, v10.4s, v14.4s
    ror  w14, w14, #20
    add  v11.4s, v11.4s, v15.4s
    ror  w15, w15, #20
    add  v18.4s, v18.4s, v19.4s
    add  w8, w8, w12
    add  v22.4s, v22.4s, v23.4s
    add  w9, w9, w13
    eor  v25.16b, v4.16b, v8.16b
    add  w10, w10, w14
    eor  v26.16b, v5.16b, v9.16b
    add  w11, w11, w15
    eor  v27.16b, v6.16b, v10.16b
    eor  w21, w21, w8
    eor  v28.16b, v7.16b, v11.16b
    eor  w22, w22, w9
    eor  v29.16b, v17.16b, v18.16b
    eor  w23, w23, w10
    eor  v30.16b, v21.16b, v22.16b
    eor  w24, w24, w11
    shl  v4.4s, v25.4s, #12
    ror  w21, w21, #24
    ror  w22, w22, #24
    shl  v5.4s, v26.4s, #12
    ror  w23, w23, #24
    shl  v6.4s, v27.4s, #12
    ror  w24, w24, #24
    shl  v7.4s, v28.4s, #12
    add  w16, w16, w21
    shl  v17.4s, v29.4s, #12
    add  w17, w17, w22
    shl  v21.4s, v30.4s, #12
    add  w19, w19, w23
    sri  v4.4s, v25.4s, #20
    add  w20, w20, w24
    sri  v5.4s, v26.4s, #20
    eor  w12, w12, w16
    sri  v6.4s, v27.4s, #20
    eor  w13, w13, w17
    sri  v7.4s, v28.4s, #20
    eor  w14, w14, w19
    sri  v17.4s, v29.4s, #20
    eor  w15, w15, w20
    sri  v21.4s, v30.4s, #20
    ror  w12, w12, #25
    add  v0.4s, v0.4s, v4.4s
    ror  w13, w13, #25
    add  v1.4s, v1.4s, v5.4s
    ror  w14, w14, #25
    add  v2.4s, v2.4s, v6.4s
    ror  w15, w15, #25
    add  v3.4s, v3.4s, v7.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  v16.4s, v16.4s, v17.4s
    add  w10, w10, w15
    add  v20.4s, v20.4s, v21.4s
    add  w11, w11, w12
    eor  v12.16b, v12.16b, v0.16b
    eor  w24, w24, w8
    eor  v13.16b, v13.16b, v1.16b
    eor  w21, w21, w9
    eor  v14.16b, v14.16b, v2.16b
    eor  w22, w22, w10
    eor  v15.16b, v15.16b, v3.16b
    eor  w23, w23, w11
    eor  v19.16b, v19.16b, v16.16b
    ror  w24, w24, #16
    eor  v23.16b, v23.16b, v20.16b
    ror  w21, w21, #16
    tbl  v12.16b, {v12.16b}, v24.16b
    ror  w22, w22, #16
    tbl  v13.16b, {v13.16b}, v24.16b
    ror  w23, w23, #16
    tbl  v14.16b, {v14.16b}, v24.16b
    add  w19, w19, w24
    tbl  v15.16b, {v15.16b}, v24.16b
    add  w20, w20, w21
    tbl  v19.16b, {v19.16b}, v24.16b
    add  w16, w16, w22
    tbl  v23.16b, {v23.16b}, v24.16b
    add  w17, w17, w23
    add  v8.4s, v8.4s, v12.4s
    eor  w13, w13, w19
    eor  w14, w14, w20
    add  v9.4s, v9.4s, v13.4s
    eor  w15, w15, w16
    add  v10.4s, v10.4s, v14.4s
    eor  w12, w12, w17
    add  v11.4s, v11.4s, v15.4s
    ror  w13, w13, #20
    add  v18.4s, v18.4s, v19.4s
    ror  w14, w14, #20
    add  v22.4s, v22.4s, v23.4s
    ror  w15, w15, #20
    eor  v25.16b, v4.16b, v8.16b
    ror  w12, w12, #20
    eor  v26.16b, v5.16b, v9.16b
    add  w8, w8, w13
    eor  v27.16b, v6.16b, v10.16b
    add  w9, w9, w14
    eor  v28.16b, v7.16b, v11.16b
    add  w10, w10, w15
    eor  v29.16b, v17.16b, v18.16b
    add  w11, w11, w12
    eor  v30.16b, v21.16b, v22.16b
    eor  w24, w24, w8
    shl  v4.4s, v25.4s, #7
    eor  w21, w21, w9
    shl  v5.4s, v26.4s, #7
    eor  w22, w22, w10
    shl  v6.4s, v27.4s, #7
    eor  w23, w23, w11
    shl  v7.4s, v28.4s, #7
    ror  w24, w24, #24
    ror  w21, w21, #24
    shl  v17.4s, v29.4s, #7
    ror  w22, w22, #24
    shl  v21.4s, v30.4s, #7
    ror  w23, w23, #24
    sri  v4.4s, v25.4s, #25
    add  w19, w19, w24
    sri  v5.4s, v26.4s, #25
    add  w20, w20, w21
    sri  v6.4s, v27.4s, #25
    add  w16, w16, w22
    sri  v7.4s, v28.4s, #25
    add  w17, w17, w23
    sri  v17.4s, v29.4s, #25
    eor  w13, w13, w19
    sri  v21.4s, v30.4s, #25
    eor  w14, w14, w20
    ext  v17.16b, v17.16b, v17.16b, #4
    eor  w15, w15, w16
    ext  v18.16b, v18.16b, v18.16b, #8
    eor  w12, w12, w17
    ext  v19.16b, v19.16b, v19.16b, #12
    ror  w13, w13, #25
    ext  v21.16b, v21.16b, v21.16b, #4
    ror  w14, w14, #25
    ext  v22.16b, v22.16b, v22.16b, #8
    ror  w15, w15, #25
    ext  v23.16b, v23.16b, v23.16b, #12
    ror  w12, w12, #25
    add  v0.4s, v0.4s, v5.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  v1.4s, v1.4s, v6.4s
    add  w10, w10, w14
    add  v2.4s, v2.4s, v7.4s
    add  w11, w11, w15
    add  v3.4s, v3.4s, v4.4s
    eor  w21, w21, w8
    add  v16.4s, v16.4s, v17.4s
    eor  w22, w22, w9
    add  v20.4s, v20.4s, v21.4s
    eor  w23, w23, w10
    eor  v15.16b, v15.16b, v0.16b
    eor  w24, w24, w11
    eor  v12.16b, v12.16b, v1.16b
    ror  w21, w21, #16
    eor  v13.16b, v13.16b, v2.16b
    ror  w22, w22, #16
    eor  v14.16b, v14.16b, v3.16b
    ror  w23, w23, #16
    eor  v19.16b, v19.16b, v16.16b
    ror  w24, w24, #16
    eor  v23.16b, v23.16b, v20.16b
    add  w16, w16, w21
    rev32 v15.8h, v15.8h
    add  w17, w17, w22
    rev32 v12.8h, v12.8h
    add  w19, w19, w23
    rev32 v13.8h, v13.8h
    add  w20, w20, w24
    rev32 v14.8h, v14.8h
    eor  w12, w12, w16
    eor  w13, w13, w17
    rev32 v19.8h, v19.8h
    eor  w14, w14, w19
    rev32 v23.8h, v23.8h
    eor  w15, w15, w20
    add  v10.4s, v10.4s, v15.4s
    ror  w12, w12, #20
    add  v11.4s, v11.4s, v12.4s
    ror  w13, w13, #20
    add  v8.4s, v8.4s, v13.4s
    ror  w14, w14, #20
    add  v9.4s, v9.4s, v14.4s
    ror  w15, w15, #20
    add  v18.4s, v18.4s, v19.4s
    add  w8, w8, w12
    add  v22.4s, v22.4s, v23.4s
    add  w9, w9, w13
    eor  v25.16b, v5.16b, v10.16b
    add  w10, w10, w14
    eor  v26.16b, v6.16b, v11.16b
    add  w11, w11, w15
    eor  v27.16b, v7.16b, v8.16b
    eor  w21, w21, w8
    eor  v28.16b, v4.16b, v9.16b
    eor  w22, w22, w9
    eor  v29.16b, v17.16b, v18.16b
    eor  w23, w23, w10
    eor  v30.16b, v21.16b, v22.16b
    eor  w24, w24, w11
    shl  v5.4s, v25.4s, #12
    ror  w21, w21, #24
    ror  w22, w22, #24
    shl  v6.4s, v26.4s, #12
    ror  w23, w23, #24
    shl  v7.4s, v27.4s, #12
    ror  w24, w24, #24
    shl  v4.4s, v28.4s, #12
    add  w16, w16, w21
    shl  v17.4s, v29.4s, #12
    add  w17, w17, w22
    shl  v21.4s, v30.4s, #12
    add  w19, w19, w23
    sri  v5.4s, v25.4s, #20
    add  w20, w20, w24
    sri  v6.4s, v26.4s, #20
    eor  w12, w12, w16
    sri  v7.4s, v27.4s, #20
    eor  w13, w13, w17
    sri  v4.4s, v28.4s, #20
    eor  w14, w14, w19
    sri  v17.4s, v29.4s, #20
    eor  w15, w15, w20
    sri  v21.4s, v30.4s, #20
    ror  w12, w12, #25
    add  v0.4s, v0.4s, v5.4s
    ror  w13, w13, #25
    add  v1.4s, v1.4s, v6.4s
    ror  w14, w14, #25
    add  v2.4s, v2.4s, v7.4s
    ror  w15, w15, #25
    add  v3.4s, v3.4s, v4.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  v16.4s, v16.4s, v17.4s
    add  w10, w10, w15
    add  v20.4s, v20.4s, v21.4s
    add  w11, w11, w12
    eor  v15.16b, v15.16b, v0.16b
    eor  w24, w24, w8
    eor  v12.16b, v12.16b, v1.16b
    eor  w21, w21, w9
    eor  v13.16b, v13.16b, v2.16b
    eor  w22, w22, w10
    eor  v14.16b, v14.16b, v3.16b
    eor  w23, w23, w11
    eor  v19.16b, v19.16b, v16.16b
    ror  w24, w24, #16
    eor  v23.16b, v23.16b, v20.16b
    ror  w21, w21, #16
    tbl  v15.16b, {v15.16b}, v24.16b
    ror  w22, w22, #16
    tbl  v12.16b, {v12.16b}, v24.16b
    ror  w23, w23, #16
    tbl  v13.16b, {v13.16b}, v24.16b
    add  w19, w19, w24
    tbl  v14.16b, {v14.16b}, v24.16b
    add  w20, w20, w21
    tbl  v19.16b, {v19.16b}, v24.16b
    add  w16, w16, w22
    tbl  v23.16b, {v23.16b}, v24.16b
    add  w17, w17, w23
    add  v10.4s, v10.4s, v15.4s
    eor  w13, w13, w19
    eor  w14, w14, w20
    add  v11.4s, v11.4s, v12.4s
    eor  w15, w15, w16
    add  v8.4s, v8.4s, v13.4s
    eor  w12, w12, w17
    add  v9.4s, v9.4s, v14.4s
    ror  w13, w13, #20
    add  v18.4s, v18.4s, v19.4s
    ror  w14, w14, #20
    add  v22.4s, v22.4s, v23.4s
    ror  w15, w15, #20
    eor  v25.16b, v5.16b, v10.16b
    ror  w12, w12, #20
    eor  v26.16b, v6.16b, v11.16b
    add  w8, w8, w13
    eor  v27.16b, v7.16b, v8.16b
    add  w9, w9, w14
    eor  v28.16b, v4.16b, v9.16b
    add  w10, w10, w15
    eor  v29.16b, v17.16b, v18.16b
    add  w11, w11, w12
    eor  v30.16b, v21.16b, v22.16b
    eor  w24, w24, w8
    shl  v5.4s, v25.4s, #7
    eor  w21, w21, w9
    shl  v6.4s, v26.4s, #7
    eor  w22, w22, w10
    shl  v7.4s, v27.4s, #7
    eor  w23, w23, w11
    shl  v4.4s, v28.4s, #7
    ror  w24, w24, #24
    ror  w21, w21, #24
    shl  v17.4s, v29.4s, #7
    ror  w22, w22, #24
    shl  v21.4s, v30.4s, #7
    ror  w23, w23, #24
    sri  v5.4s, v25.4s, #25
    add  w19, w19, w24
    sri  v6.4s, v26.4s, #25
    add  w20, w20, w21
    sri  v7.4s, v27.4s, #25
    add  w16, w16, w22
    sri  v4.4s, v28.4s, #25
    add  w17, w17, w23
    sri  v17.4s, v29.4s, #25
    eor  w13, w13, w19
    sri  v21.4s, v30.4s, #25
    eor  w14, w14, w20
    ext  v17.16b, v17.16b, v17.16b, #12
    eor  w15, w15, w16
    ext  v18.16b, v18.16b, v18.16b, #8
    eor  w12, w12, w17
    ext  v19.16b, v19.16b, v19.16b, #4
    ror  w13, w13, #25
    ext  v21.16b, v21.16b, v21.16b, #12
    ror  w14, w14, #25
    ext  v22.16b, v22.16b, v22.16b, #8
    ror  w15, w15, #25
    ext  v23.16b, v23.16b, v23.16b, #4
    ror  w12, w12, #25
.endm

/*
 * Double round over 4 vertical blocks (v0..v15) and 1 scalar block (w8..w17, w19..w24).
 * Clobbers v25..v28; v24 = rotl8 table. The order is tuned; do not reorder it.
 */
.macro DROUND_4V1G
    add  v0.4s, v0.4s, v4.4s
    add  w8, w8, w12
    add  v1.4s, v1.4s, v5.4s
    add  w9, w9, w13
    add  v2.4s, v2.4s, v6.4s
    add  w10, w10, w14
    add  v3.4s, v3.4s, v7.4s
    add  w11, w11, w15
    eor  v12.16b, v12.16b, v0.16b
    eor  w21, w21, w8
    eor  v13.16b, v13.16b, v1.16b
    eor  w22, w22, w9
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    eor  w23, w23, w10
    rev32 v12.8h, v12.8h
    eor  w24, w24, w11
    rev32 v13.8h, v13.8h
    ror  w21, w21, #16
    rev32 v14.8h, v14.8h
    ror  w22, w22, #16
    rev32 v15.8h, v15.8h
    ror  w23, w23, #16
    add  v8.4s, v8.4s, v12.4s
    ror  w24, w24, #16
    add  v9.4s, v9.4s, v13.4s
    eor  v25.16b, v4.16b, v8.16b
    add  w16, w16, w21
    eor  v26.16b, v5.16b, v9.16b
    add  w17, w17, w22
    shl  v4.4s, v25.4s, #12
    add  w19, w19, w23
    add  v10.4s, v10.4s, v14.4s
    add  w20, w20, w24
    shl  v5.4s, v26.4s, #12
    eor  w12, w12, w16
    add  v11.4s, v11.4s, v15.4s
    eor  w13, w13, w17
    sri  v4.4s, v25.4s, #20
    eor  v27.16b, v6.16b, v10.16b
    eor  w14, w14, w19
    sri  v5.4s, v26.4s, #20
    eor  w15, w15, w20
    eor  v28.16b, v7.16b, v11.16b
    ror  w12, w12, #20
    shl  v6.4s, v27.4s, #12
    ror  w13, w13, #20
    add  v0.4s, v0.4s, v4.4s
    ror  w14, w14, #20
    shl  v7.4s, v28.4s, #12
    ror  w15, w15, #20
    add  v1.4s, v1.4s, v5.4s
    sri  v6.4s, v27.4s, #20
    add  w8, w8, w12
    eor  v12.16b, v12.16b, v0.16b
    add  w9, w9, w13
    sri  v7.4s, v28.4s, #20
    add  w10, w10, w14
    eor  v13.16b, v13.16b, v1.16b
    add  w11, w11, w15
    tbl  v12.16b, {v12.16b}, v24.16b
    eor  w21, w21, w8
    tbl  v13.16b, {v13.16b}, v24.16b
    eor  w22, w22, w9
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    eor  w23, w23, w10
    add  v8.4s, v8.4s, v12.4s
    eor  w24, w24, w11
    add  v9.4s, v9.4s, v13.4s
    ror  w21, w21, #24
    eor  v14.16b, v14.16b, v2.16b
    ror  w22, w22, #24
    eor  v15.16b, v15.16b, v3.16b
    ror  w23, w23, #24
    eor  v25.16b, v4.16b, v8.16b
    ror  w24, w24, #24
    eor  v26.16b, v5.16b, v9.16b
    shl  v4.4s, v25.4s, #7
    add  w16, w16, w21
    tbl  v14.16b, {v14.16b}, v24.16b
    add  w17, w17, w22
    shl  v5.4s, v26.4s, #7
    add  w19, w19, w23
    tbl  v15.16b, {v15.16b}, v24.16b
    add  w20, w20, w24
    sri  v4.4s, v25.4s, #25
    eor  w12, w12, w16
    add  v10.4s, v10.4s, v14.4s
    eor  w13, w13, w17
    sri  v5.4s, v26.4s, #25
    add  v11.4s, v11.4s, v15.4s
    eor  w14, w14, w19
    eor  v27.16b, v6.16b, v10.16b
    eor  w15, w15, w20
    eor  v28.16b, v7.16b, v11.16b
    ror  w12, w12, #25
    shl  v6.4s, v27.4s, #7
    ror  w13, w13, #25
    shl  v7.4s, v28.4s, #7
    ror  w14, w14, #25
    sri  v6.4s, v27.4s, #25
    ror  w15, w15, #25
    sri  v7.4s, v28.4s, #25
    add  v0.4s, v0.4s, v5.4s
    add  w8, w8, w13
    add  v1.4s, v1.4s, v6.4s
    add  w9, w9, w14
    add  v2.4s, v2.4s, v7.4s
    add  w10, w10, w15
    add  v3.4s, v3.4s, v4.4s
    add  w11, w11, w12
    eor  v15.16b, v15.16b, v0.16b
    eor  w24, w24, w8
    eor  v12.16b, v12.16b, v1.16b
    eor  w21, w21, w9
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    eor  w22, w22, w10
    rev32 v15.8h, v15.8h
    eor  w23, w23, w11
    rev32 v12.8h, v12.8h
    ror  w24, w24, #16
    rev32 v13.8h, v13.8h
    ror  w21, w21, #16
    rev32 v14.8h, v14.8h
    ror  w22, w22, #16
    add  v10.4s, v10.4s, v15.4s
    ror  w23, w23, #16
    add  v11.4s, v11.4s, v12.4s
    eor  v25.16b, v5.16b, v10.16b
    add  w19, w19, w24
    eor  v26.16b, v6.16b, v11.16b
    add  w20, w20, w21
    shl  v5.4s, v25.4s, #12
    add  w16, w16, w22
    add  v8.4s, v8.4s, v13.4s
    add  w17, w17, w23
    shl  v6.4s, v26.4s, #12
    eor  w13, w13, w19
    add  v9.4s, v9.4s, v14.4s
    eor  w14, w14, w20
    sri  v5.4s, v25.4s, #20
    eor  v27.16b, v7.16b, v8.16b
    eor  w15, w15, w16
    sri  v6.4s, v26.4s, #20
    eor  w12, w12, w17
    eor  v28.16b, v4.16b, v9.16b
    ror  w13, w13, #20
    shl  v7.4s, v27.4s, #12
    ror  w14, w14, #20
    add  v0.4s, v0.4s, v5.4s
    ror  w15, w15, #20
    shl  v4.4s, v28.4s, #12
    ror  w12, w12, #20
    add  v1.4s, v1.4s, v6.4s
    sri  v7.4s, v27.4s, #20
    add  w8, w8, w13
    eor  v15.16b, v15.16b, v0.16b
    add  w9, w9, w14
    sri  v4.4s, v28.4s, #20
    add  w10, w10, w15
    eor  v12.16b, v12.16b, v1.16b
    add  w11, w11, w12
    tbl  v15.16b, {v15.16b}, v24.16b
    eor  w24, w24, w8
    tbl  v12.16b, {v12.16b}, v24.16b
    eor  w21, w21, w9
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    eor  w22, w22, w10
    add  v10.4s, v10.4s, v15.4s
    eor  w23, w23, w11
    add  v11.4s, v11.4s, v12.4s
    ror  w24, w24, #24
    eor  v13.16b, v13.16b, v2.16b
    ror  w21, w21, #24
    eor  v14.16b, v14.16b, v3.16b
    ror  w22, w22, #24
    eor  v25.16b, v5.16b, v10.16b
    ror  w23, w23, #24
    eor  v26.16b, v6.16b, v11.16b
    shl  v5.4s, v25.4s, #7
    add  w19, w19, w24
    tbl  v13.16b, {v13.16b}, v24.16b
    add  w20, w20, w21
    shl  v6.4s, v26.4s, #7
    add  w16, w16, w22
    tbl  v14.16b, {v14.16b}, v24.16b
    add  w17, w17, w23
    sri  v5.4s, v25.4s, #25
    eor  w13, w13, w19
    add  v8.4s, v8.4s, v13.4s
    eor  w14, w14, w20
    sri  v6.4s, v26.4s, #25
    add  v9.4s, v9.4s, v14.4s
    eor  w15, w15, w16
    eor  v27.16b, v7.16b, v8.16b
    eor  w12, w12, w17
    eor  v28.16b, v4.16b, v9.16b
    ror  w13, w13, #25
    shl  v7.4s, v27.4s, #7
    ror  w14, w14, #25
    shl  v4.4s, v28.4s, #7
    ror  w15, w15, #25
    sri  v7.4s, v27.4s, #25
    ror  w12, w12, #25
    sri  v4.4s, v28.4s, #25
.endm

/*
 * Double round over 1 horizontal block (v0..v3) interleaved with one Poly1305 block from [ptr].
 * h = x8..x10, r = x19, x20, s1 = x21, x22 = 1. Clobbers v25, x11..x17; v24 = rotl8 table.
 */
.macro DROUND_1H_P64 ptr
    add  v0.4s, v0.4s, v1.4s
    ldp  x11, x12, [\ptr], #16
    eor  v3.16b, v3.16b, v0.16b
    adds  x8, x8, x11
    rev32 v3.8h, v3.8h
    adcs  x9, x9, x12
    add  v2.4s, v2.4s, v3.4s
    eor  v25.16b, v1.16b, v2.16b
    adc   x10, x10, x22
    shl  v1.4s, v25.4s, #12
    mul   x13, x8, x19
    umulh x14, x8, x19
    sri  v1.4s, v25.4s, #20
    mul   x16, x9, x21
    umulh x17, x9, x21
    add  v0.4s, v0.4s, v1.4s
    eor  v3.16b, v3.16b, v0.16b
    adds  x13, x13, x16
    tbl  v3.16b, {v3.16b}, v24.16b
    adcs  x14, x14, x17
    add  v2.4s, v2.4s, v3.4s
    adc   x15, xzr,  xzr
    eor  v25.16b, v1.16b, v2.16b
    shl  v1.4s, v25.4s, #7
    mul   x16, x8, x20
    umulh x17, x8, x20
    sri  v1.4s, v25.4s, #25
    adds  x14, x14, x16
    ext  v1.16b, v1.16b, v1.16b, #4
    adc   x15, x15, x17
    ext  v2.16b, v2.16b, v2.16b, #8
    ext  v3.16b, v3.16b, v3.16b, #12
    mul   x16, x9, x19
    umulh x17, x9, x19
    add  v0.4s, v0.4s, v1.4s
    adds  x14, x14, x16
    eor  v3.16b, v3.16b, v0.16b
    rev32 v3.8h, v3.8h
    adc   x15, x15, x17
    add  v2.4s, v2.4s, v3.4s
    mul   x16, x10, x21
    eor  v25.16b, v1.16b, v2.16b
    mul   x17, x10, x19
    shl  v1.4s, v25.4s, #12
    sri  v1.4s, v25.4s, #20
    adds  x14, x14, x16
    add  v0.4s, v0.4s, v1.4s
    adc   x15, x15, x17
    eor  v3.16b, v3.16b, v0.16b
    and   x10, x15, #3
    tbl  v3.16b, {v3.16b}, v24.16b
    add  v2.4s, v2.4s, v3.4s
    and   x16, x15, #-4
    eor  v25.16b, v1.16b, v2.16b
    add   x16, x16, x15, lsr #2
    shl  v1.4s, v25.4s, #7
    adds  x8, x13, x16
    sri  v1.4s, v25.4s, #25
    ext  v1.16b, v1.16b, v1.16b, #12
    adcs  x9, x14, xzr
    ext  v2.16b, v2.16b, v2.16b, #8
    adc   x10, x10, xzr
    ext  v3.16b, v3.16b, v3.16b, #4
.endm

/*
 * One round over 1 horizontal block (v0..v3) interleaved with a double round over 1 scalar block.
 * rot_b, rot_d: byte rotation of rows b and d, 4 and 12 after a column round, 12 and 4 after a
 * diagonal round. Clobbers v25; v24 = rotl8 table.
 */
.macro ROUND_1H_DROUND_1G rot_b, rot_d
    add  v0.4s, v0.4s, v1.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  v3.16b, v3.16b, v0.16b
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    ror  w24, w24, #16
    rev32 v3.8h, v3.8h
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    add  v2.4s, v2.4s, v3.4s
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #20
    ror  w13, w13, #20
    ror  w14, w14, #20
    eor  v25.16b, v1.16b, v2.16b
    ror  w15, w15, #20
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    shl  v1.4s, v25.4s, #12
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #24
    ror  w22, w22, #24
    sri  v1.4s, v25.4s, #20
    ror  w23, w23, #24
    ror  w24, w24, #24
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    add  v0.4s, v0.4s, v1.4s
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #25
    ror  w13, w13, #25
    eor  v3.16b, v3.16b, v0.16b
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    tbl  v3.16b, {v3.16b}, v24.16b
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #16
    add  v2.4s, v2.4s, v3.4s
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    eor  v25.16b, v1.16b, v2.16b
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    shl  v1.4s, v25.4s, #7
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  w8, w8, w13
    add  w9, w9, w14
    sri  v1.4s, v25.4s, #25
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    ext  v1.16b, v1.16b, v1.16b, #\rot_b
    ror  w24, w24, #24
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    add  w19, w19, w24
    ext  v2.16b, v2.16b, v2.16b, #8
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    ext  v3.16b, v3.16b, v3.16b, #\rot_d
    eor  w12, w12, w17
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    ror  w12, w12, #25
.endm

/*
 * void turkey_chacha20_block_neon(
 *     uint8_t out[64], const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12]
 * )
 * Scalar, 1 block. No secrets on the stack (saves x19..x24).
 * Regs: x0=out, x1=key, w2=ctr, x3=nonce, w8..w17,w19..w24=state.
 */
TURKEY_ASM_FUNC turkey_chacha20_block_neon
    sub  sp, sp, #48
    stp  x19, x20, [sp, #0]
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    TURKEY_ASM_ADR_LOCAL x4, .Lccn_sigma
    ldp  w8,  w9,  [x4, #0]
    ldp  w10, w11, [x4, #8]
    ldp  w12, w13, [x1, #0]
    ldp  w14, w15, [x1, #8]
    ldp  w16, w17, [x1, #16]
    ldp  w19, w20, [x1, #24]
    mov  w21, w2
    ldr  w22,      [x3, #0]
    ldp  w23, w24, [x3, #4]
    mov  w5, #10
.p2align 4
.Lturkey_chacha20_block_neon_r:
    ROUND_1G w8, w9, w10, w11, w12, w13, w14, w15, w16, w17, w19, w20, w21, w22, w23, w24
    ROUND_1G w8, w9, w10, w11, w13, w14, w15, w12, w19, w20, w16, w17, w24, w21, w22, w23
    subs w5, w5, #1
    b.ne .Lturkey_chacha20_block_neon_r
    ldp  w6, w7, [x4, #0]
    add  w8, w8, w6
    add  w9, w9, w7
    ldp  w6, w7, [x4, #8]
    add  w10, w10, w6
    add  w11, w11, w7
    ldp  w6, w7, [x1, #0]
    add  w12, w12, w6
    add  w13, w13, w7
    ldp  w6, w7, [x1, #8]
    add  w14, w14, w6
    add  w15, w15, w7
    ldp  w6, w7, [x1, #16]
    add  w16, w16, w6
    add  w17, w17, w7
    ldp  w6, w7, [x1, #24]
    add  w19, w19, w6
    add  w20, w20, w7
    add  w21, w21, w2
    ldr  w6,     [x3, #0]
    add  w22, w22, w6
    ldp  w6, w7, [x3, #4]
    add  w23, w23, w6
    add  w24, w24, w7
    stp  w8,  w9,  [x0, #0]
    stp  w10, w11, [x0, #8]
    stp  w12, w13, [x0, #16]
    stp  w14, w15, [x0, #24]
    stp  w16, w17, [x0, #32]
    stp  w19, w20, [x0, #40]
    stp  w21, w22, [x0, #48]
    stp  w23, w24, [x0, #56]
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp, #0]
    add  sp, sp, #48
    ret
TURKEY_ASM_END turkey_chacha20_block_neon

/*
 * void turkey_hchacha20_neon(
 *     uint8_t out[32], const uint8_t key[32], const uint8_t nonce16[16]
 * )
 * Scalar. No secrets on the stack (saves x19..x24).
 */
TURKEY_ASM_FUNC turkey_hchacha20_neon
    sub  sp, sp, #48
    stp  x19, x20, [sp, #0]
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    TURKEY_ASM_ADR_LOCAL x4, .Lccn_sigma
    ldp  w8,  w9,  [x4, #0]
    ldp  w10, w11, [x4, #8]
    ldp  w12, w13, [x1, #0]
    ldp  w14, w15, [x1, #8]
    ldp  w16, w17, [x1, #16]
    ldp  w19, w20, [x1, #24]
    ldp  w21, w22, [x2, #0]
    ldp  w23, w24, [x2, #8]
    mov  w5, #10
.p2align 4
.Lturkey_hchacha20_neon_r:
    ROUND_1G w8, w9, w10, w11, w12, w13, w14, w15, w16, w17, w19, w20, w21, w22, w23, w24
    ROUND_1G w8, w9, w10, w11, w13, w14, w15, w12, w19, w20, w16, w17, w24, w21, w22, w23
    subs w5, w5, #1
    b.ne .Lturkey_hchacha20_neon_r
    stp  w8,  w9,  [x0, #0]
    stp  w10, w11, [x0, #8]
    stp  w21, w22, [x0, #16]
    stp  w23, w24, [x0, #24]
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp, #0]
    add  sp, sp, #48
    ret
TURKEY_ASM_END turkey_hchacha20_neon

/*
 * void turkey_chacha20_otk_xor_blk1_neon_asm(
 *     uint8_t otk[32], uint8_t out[64], const uint8_t *in,
 *     const uint8_t key[32], const uint8_t nonce[12]
 * )
 * Block 0 (scalar) -> otk[32], block 1 (NEON) -> out[64] ^ in, or raw keystream if in == NULL.
 * Scalar and NEON instructions alternate. No secrets on the stack (48 B frame, x19..x24).
 */
TURKEY_ASM_FUNC turkey_chacha20_otk_xor_blk1_neon_asm
    sub  sp, sp, #48
    stp  x19, x20, [sp, #0]
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    TURKEY_ASM_ADR_LOCAL x5, .Lccn_sigma
    TURKEY_ASM_ADR_LOCAL x6, .Lccn_rotl8
    ldr  q24, [x6]
    ldr  q16, [x5]
    ldp  q17, q18, [x3]
    mov  w21, #1
    ldr  w22,      [x4, #0]
    ldp  w23, w24, [x4, #4]
    ins  v19.s[0], w21
    ins  v19.s[1], w22
    ins  v19.s[2], w23
    ins  v19.s[3], w24
    mov  v0.16b, v16.16b
    mov  v1.16b, v17.16b
    mov  v2.16b, v18.16b
    mov  v3.16b, v19.16b
    ldp  w8,  w9,  [x5, #0]
    ldp  w10, w11, [x5, #8]
    ldp  w12, w13, [x3, #0]
    ldp  w14, w15, [x3, #8]
    ldp  w16, w17, [x3, #16]
    ldp  w19, w20, [x3, #24]
    mov  w21, #0
    mov  w7, #10
.p2align 4
.Lturkey_chacha20_otk_xor_blk1_neon_asm_r:
    add  v0.4s, v0.4s, v1.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    eor  v3.16b, v3.16b, v0.16b
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    rev32 v3.8h, v3.8h
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #16
    add  v2.4s, v2.4s, v3.4s
    ror  w22, w22, #16
    ror  w23, w23, #16
    ror  w24, w24, #16
    eor  v25.16b, v1.16b, v2.16b
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    shl  v1.4s, v25.4s, #12
    add  w20, w20, w24
    eor  w12, w12, w16
    sri  v1.4s, v25.4s, #20
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    add  v0.4s, v0.4s, v1.4s
    ror  w12, w12, #20
    ror  w13, w13, #20
    ror  w14, w14, #20
    eor  v3.16b, v3.16b, v0.16b
    ror  w15, w15, #20
    add  w8, w8, w12
    add  w9, w9, w13
    tbl  v3.16b, {v3.16b}, v24.16b
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    add  v2.4s, v2.4s, v3.4s
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    eor  v25.16b, v1.16b, v2.16b
    ror  w21, w21, #24
    ror  w22, w22, #24
    shl  v1.4s, v25.4s, #7
    ror  w23, w23, #24
    ror  w24, w24, #24
    add  w16, w16, w21
    sri  v1.4s, v25.4s, #25
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    ext  v1.16b, v1.16b, v1.16b, #4
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w15, w15, w20
    ror  w12, w12, #25
    ror  w13, w13, #25
    ext  v3.16b, v3.16b, v3.16b, #12
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  v0.4s, v0.4s, v1.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    eor  v3.16b, v3.16b, v0.16b
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    rev32 v3.8h, v3.8h
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #16
    add  v2.4s, v2.4s, v3.4s
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    eor  v25.16b, v1.16b, v2.16b
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    shl  v1.4s, v25.4s, #12
    add  w17, w17, w23
    eor  w13, w13, w19
    sri  v1.4s, v25.4s, #20
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    add  v0.4s, v0.4s, v1.4s
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    eor  v3.16b, v3.16b, v0.16b
    ror  w12, w12, #20
    add  w8, w8, w13
    add  w9, w9, w14
    tbl  v3.16b, {v3.16b}, v24.16b
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    add  v2.4s, v2.4s, v3.4s
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    eor  v25.16b, v1.16b, v2.16b
    ror  w24, w24, #24
    ror  w21, w21, #24
    shl  v1.4s, v25.4s, #7
    ror  w22, w22, #24
    ror  w23, w23, #24
    add  w19, w19, w24
    sri  v1.4s, v25.4s, #25
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    ext  v1.16b, v1.16b, v1.16b, #12
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w12, w12, w17
    ror  w13, w13, #25
    ror  w14, w14, #25
    ext  v3.16b, v3.16b, v3.16b, #4
    ror  w15, w15, #25
    ror  w12, w12, #25
    subs w7, w7, #1
    b.ne .Lturkey_chacha20_otk_xor_blk1_neon_asm_r
    ldp  w6,  w7,  [x5, #0]
    add  w8,  w8,  w6
    add  w9,  w9,  w7
    ldp  w6,  w7,  [x5, #8]
    add  w10, w10, w6
    add  w11, w11, w7
    ldp  w6,  w7,  [x3, #0]
    add  w12, w12, w6
    add  w13, w13, w7
    ldp  w6,  w7,  [x3, #8]
    add  w14, w14, w6
    add  w15, w15, w7
    stp  w8,  w9,  [x0, #0]
    stp  w10, w11, [x0, #8]
    stp  w12, w13, [x0, #16]
    stp  w14, w15, [x0, #24]
    add  v0.4s, v0.4s, v16.4s
    add  v1.4s, v1.4s, v17.4s
    add  v2.4s, v2.4s, v18.4s
    add  v3.4s, v3.4s, v19.4s
    cbz  x2, .Lturkey_chacha20_otk_xor_blk1_neon_asm_ks
    ldp  q20, q21, [x2, #0]
    ldp  q22, q23, [x2, #32]
    eor  v0.16b, v0.16b, v20.16b
    eor  v1.16b, v1.16b, v21.16b
    eor  v2.16b, v2.16b, v22.16b
    eor  v3.16b, v3.16b, v23.16b
.Lturkey_chacha20_otk_xor_blk1_neon_asm_ks:
    stp  q0, q1, [x1, #0]
    stp  q2, q3, [x1, #32]
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp, #0]
    add  sp, sp, #48
    ret
TURKEY_ASM_END turkey_chacha20_otk_xor_blk1_neon_asm

/*
 * void turkey_chacha20_blk1_aead_neon_asm(
 *     uint8_t *out, const uint8_t *in, uint8_t tag16[16], const uint8_t key[32],
 *     const uint8_t nonce[12], const uint8_t *aad, size_t aad_len, const uint8_t *open_ct
 * )
 * Whole AEAD for a 64 B message; open_ct != NULL selects open.
 * No secrets on the stack (48 B frame).
 */
TURKEY_ASM_FUNC turkey_chacha20_blk1_aead_neon_asm
    sub  sp, sp, #48
    stp  x19, x20, [sp, #0]
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    TURKEY_ASM_ADR_LOCAL x16, .Lccn_rotl8
    ldr  q24, [x16]
    TURKEY_ASM_ADR_LOCAL x16, .Lccn_sigma
    ldr  q16, [x16]
    ldp  q17, q18, [x3]
    mov  w21, #1
    ldr  w22,      [x4, #0]
    ldp  w23, w24, [x4, #4]
    mov  x4,  x16
    ins  v19.s[0], w21
    ins  v19.s[1], w22
    ins  v19.s[2], w23
    ins  v19.s[3], w24
    mov  v0.16b, v16.16b
    mov  v1.16b, v17.16b
    mov  v2.16b, v18.16b
    mov  v3.16b, v19.16b
    ldp  w8,  w9,  [x4, #0]
    ldp  w10, w11, [x4, #8]
    ldp  w12, w13, [x3, #0]
    ldp  w14, w15, [x3, #8]
    ldp  w16, w17, [x3, #16]
    ldp  w19, w20, [x3, #24]
    mov  w21, #0
    cbz  x7, .Lturkey_chacha20_blk1_aead_neon_asm_seal
    mov  w1, #5
.p2align 4
.Lturkey_chacha20_blk1_aead_neon_asm_r0:
    ROUND_1H_DROUND_1G 4, 12
    ROUND_1H_DROUND_1G 12, 4
    subs w1, w1, #1
    b.ne .Lturkey_chacha20_blk1_aead_neon_asm_r0
    ldp  w16, w22, [x4, #0]
    add  w8,  w8,  w16
    add  w9,  w9,  w22
    orr  x8,  x8,  x9,  lsl #32
    ldp  w16, w22, [x4, #8]
    add  w10, w10, w16
    add  w11, w11, w22
    orr  x10, x10, x11, lsl #32
    ldp  w16, w22, [x3, #0]
    add  w12, w12, w16
    add  w13, w13, w22
    orr  x23, x12, x13, lsl #32
    ldp  w16, w22, [x3, #8]
    add  w14, w14, w16
    add  w15, w15, w22
    orr  x24, x14, x15, lsl #32
    TURKEY_ASM_ADR_LOCAL x4, .Lccn_pclamp
    ldp  x3,  x4,  [x4]
    and  x19, x8,  x3
    and  x20, x10, x4
    add  x21, x20, x20, lsr #2
    mov  x8,  #0
    mov  x9,  #0
    mov  x10, #0
    mov  x22, #1
    lsr  x3,  x6,  #4
    cmp  x3,  #1
    b.ls .Lturkey_chacha20_blk1_aead_neon_asm_d5
    sub  x3,  x3,  #1
.p2align 4
.Lturkey_chacha20_blk1_aead_neon_asm_aadx:
    ldp  x11, x12, [x5], #16
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    subs x3,  x3,  #1
    b.ne .Lturkey_chacha20_blk1_aead_neon_asm_aadx
    mov  x3,  #1
.Lturkey_chacha20_blk1_aead_neon_asm_d5:
    cbz  x3, .Lturkey_chacha20_blk1_aead_neon_asm_d5_plain
    DROUND_1H_P64 x5
    b    .Lturkey_chacha20_blk1_aead_neon_asm_d6
.Lturkey_chacha20_blk1_aead_neon_asm_d5_plain:
    ROUND_1H 4, 12
    ROUND_1H 12, 4
.Lturkey_chacha20_blk1_aead_neon_asm_d6:
    mov  w4, #4
.p2align 4
.Lturkey_chacha20_blk1_aead_neon_asm_ro:
    DROUND_1H_P64 x7
    subs w4, w4, #1
    b.ne .Lturkey_chacha20_blk1_aead_neon_asm_ro
    add  v0.4s, v0.4s, v16.4s
    add  v1.4s, v1.4s, v17.4s
    add  v2.4s, v2.4s, v18.4s
    add  v3.4s, v3.4s, v19.4s
    stp  q0, q1, [x0, #0]
    stp  q2, q3, [x0, #32]
    b    .Lturkey_chacha20_blk1_aead_neon_asm_fin
.Lturkey_chacha20_blk1_aead_neon_asm_seal:
    mov  w7, #2
.p2align 4
.Lturkey_chacha20_blk1_aead_neon_asm_rs:
    add  v0.4s, v0.4s, v1.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  v3.16b, v3.16b, v0.16b
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    rev32 v3.8h, v3.8h
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    add  v2.4s, v2.4s, v3.4s
    ror  w24, w24, #16
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    eor  v25.16b, v1.16b, v2.16b
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    shl  v1.4s, v25.4s, #12
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #20
    ror  w13, w13, #20
    sri  v1.4s, v25.4s, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  w8, w8, w12
    add  v0.4s, v0.4s, v1.4s
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  v3.16b, v3.16b, v0.16b
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    tbl  v3.16b, {v3.16b}, v24.16b
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    ror  w24, w24, #24
    add  v2.4s, v2.4s, v3.4s
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    eor  v25.16b, v1.16b, v2.16b
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    shl  v1.4s, v25.4s, #7
    eor  w15, w15, w20
    ror  w12, w12, #25
    ror  w13, w13, #25
    sri  v1.4s, v25.4s, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  w8, w8, w13
    add  w9, w9, w14
    ext  v1.16b, v1.16b, v1.16b, #4
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #16
    ext  v3.16b, v3.16b, v3.16b, #12
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    add  v0.4s, v0.4s, v1.4s
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    eor  v3.16b, v3.16b, v0.16b
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    rev32 v3.8h, v3.8h
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  v2.4s, v2.4s, v3.4s
    ror  w12, w12, #20
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    eor  v25.16b, v1.16b, v2.16b
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    shl  v1.4s, v25.4s, #12
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #24
    ror  w21, w21, #24
    sri  v1.4s, v25.4s, #20
    ror  w22, w22, #24
    ror  w23, w23, #24
    add  w19, w19, w24
    add  v0.4s, v0.4s, v1.4s
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  v3.16b, v3.16b, v0.16b
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    tbl  v3.16b, {v3.16b}, v24.16b
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    ror  w12, w12, #25
    add  v2.4s, v2.4s, v3.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    eor  v25.16b, v1.16b, v2.16b
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    shl  v1.4s, v25.4s, #7
    eor  w24, w24, w11
    ror  w21, w21, #16
    ror  w22, w22, #16
    sri  v1.4s, v25.4s, #25
    ror  w23, w23, #16
    ror  w24, w24, #16
    add  w16, w16, w21
    add  w17, w17, w22
    ext  v1.16b, v1.16b, v1.16b, #12
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #20
    ext  v3.16b, v3.16b, v3.16b, #4
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  v0.4s, v0.4s, v1.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  v3.16b, v3.16b, v0.16b
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    rev32 v3.8h, v3.8h
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    add  v2.4s, v2.4s, v3.4s
    ror  w24, w24, #24
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    eor  v25.16b, v1.16b, v2.16b
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    shl  v1.4s, v25.4s, #12
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #25
    ror  w13, w13, #25
    sri  v1.4s, v25.4s, #20
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  w8, w8, w13
    add  v0.4s, v0.4s, v1.4s
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  v3.16b, v3.16b, v0.16b
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    tbl  v3.16b, {v3.16b}, v24.16b
    ror  w24, w24, #16
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    add  v2.4s, v2.4s, v3.4s
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    eor  v25.16b, v1.16b, v2.16b
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    shl  v1.4s, v25.4s, #7
    eor  w12, w12, w17
    ror  w13, w13, #20
    ror  w14, w14, #20
    sri  v1.4s, v25.4s, #25
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  w8, w8, w13
    add  w9, w9, w14
    ext  v1.16b, v1.16b, v1.16b, #4
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #24
    ext  v3.16b, v3.16b, v3.16b, #12
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    add  v0.4s, v0.4s, v1.4s
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    eor  v3.16b, v3.16b, v0.16b
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    rev32 v3.8h, v3.8h
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  v2.4s, v2.4s, v3.4s
    ror  w12, w12, #25
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    eor  v25.16b, v1.16b, v2.16b
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    shl  v1.4s, v25.4s, #12
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #16
    ror  w22, w22, #16
    sri  v1.4s, v25.4s, #20
    ror  w23, w23, #16
    ror  w24, w24, #16
    add  w16, w16, w21
    add  v0.4s, v0.4s, v1.4s
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  v3.16b, v3.16b, v0.16b
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    tbl  v3.16b, {v3.16b}, v24.16b
    ror  w12, w12, #20
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  v2.4s, v2.4s, v3.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    eor  v25.16b, v1.16b, v2.16b
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    shl  v1.4s, v25.4s, #7
    eor  w24, w24, w11
    ror  w21, w21, #24
    ror  w22, w22, #24
    sri  v1.4s, v25.4s, #25
    ror  w23, w23, #24
    ror  w24, w24, #24
    add  w16, w16, w21
    add  w17, w17, w22
    ext  v1.16b, v1.16b, v1.16b, #12
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #25
    ext  v3.16b, v3.16b, v3.16b, #4
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  v0.4s, v0.4s, v1.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    eor  v3.16b, v3.16b, v0.16b
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    rev32 v3.8h, v3.8h
    ror  w24, w24, #16
    ror  w21, w21, #16
    ror  w22, w22, #16
    add  v2.4s, v2.4s, v3.4s
    ror  w23, w23, #16
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    eor  v25.16b, v1.16b, v2.16b
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    shl  v1.4s, v25.4s, #12
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #20
    ror  w14, w14, #20
    sri  v1.4s, v25.4s, #20
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  w8, w8, w13
    add  v0.4s, v0.4s, v1.4s
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  v3.16b, v3.16b, v0.16b
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    tbl  v3.16b, {v3.16b}, v24.16b
    ror  w24, w24, #24
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    add  v2.4s, v2.4s, v3.4s
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    eor  v25.16b, v1.16b, v2.16b
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    shl  v1.4s, v25.4s, #7
    eor  w12, w12, w17
    ror  w13, w13, #25
    ror  w14, w14, #25
    sri  v1.4s, v25.4s, #25
    ror  w15, w15, #25
    ror  w12, w12, #25
    add  w8, w8, w12
    add  w9, w9, w13
    ext  v1.16b, v1.16b, v1.16b, #4
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #16
    ext  v3.16b, v3.16b, v3.16b, #12
    ror  w22, w22, #16
    ror  w23, w23, #16
    ror  w24, w24, #16
    add  v0.4s, v0.4s, v1.4s
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    eor  v3.16b, v3.16b, v0.16b
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    rev32 v3.8h, v3.8h
    ror  w12, w12, #20
    ror  w13, w13, #20
    ror  w14, w14, #20
    add  v2.4s, v2.4s, v3.4s
    ror  w15, w15, #20
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    eor  v25.16b, v1.16b, v2.16b
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    shl  v1.4s, v25.4s, #12
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #24
    ror  w22, w22, #24
    sri  v1.4s, v25.4s, #20
    ror  w23, w23, #24
    ror  w24, w24, #24
    add  w16, w16, w21
    add  v0.4s, v0.4s, v1.4s
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  v3.16b, v3.16b, v0.16b
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    tbl  v3.16b, {v3.16b}, v24.16b
    ror  w12, w12, #25
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  v2.4s, v2.4s, v3.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    eor  v25.16b, v1.16b, v2.16b
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    shl  v1.4s, v25.4s, #7
    eor  w23, w23, w11
    ror  w24, w24, #16
    ror  w21, w21, #16
    sri  v1.4s, v25.4s, #25
    ror  w22, w22, #16
    ror  w23, w23, #16
    add  w19, w19, w24
    add  w20, w20, w21
    ext  v1.16b, v1.16b, v1.16b, #12
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #20
    ext  v3.16b, v3.16b, v3.16b, #4
    ror  w14, w14, #20
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  v0.4s, v0.4s, v1.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    eor  v3.16b, v3.16b, v0.16b
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    rev32 v3.8h, v3.8h
    ror  w24, w24, #24
    ror  w21, w21, #24
    ror  w22, w22, #24
    add  v2.4s, v2.4s, v3.4s
    ror  w23, w23, #24
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    eor  v25.16b, v1.16b, v2.16b
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    shl  v1.4s, v25.4s, #12
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #25
    ror  w14, w14, #25
    sri  v1.4s, v25.4s, #20
    ror  w15, w15, #25
    ror  w12, w12, #25
    add  w8, w8, w12
    add  v0.4s, v0.4s, v1.4s
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  v3.16b, v3.16b, v0.16b
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    tbl  v3.16b, {v3.16b}, v24.16b
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    ror  w24, w24, #16
    add  v2.4s, v2.4s, v3.4s
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    eor  v25.16b, v1.16b, v2.16b
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    shl  v1.4s, v25.4s, #7
    eor  w15, w15, w20
    ror  w12, w12, #20
    ror  w13, w13, #20
    sri  v1.4s, v25.4s, #25
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  w8, w8, w12
    add  w9, w9, w13
    ext  v1.16b, v1.16b, v1.16b, #4
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #24
    ext  v3.16b, v3.16b, v3.16b, #12
    ror  w22, w22, #24
    ror  w23, w23, #24
    ror  w24, w24, #24
    add  v0.4s, v0.4s, v1.4s
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    eor  v3.16b, v3.16b, v0.16b
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    rev32 v3.8h, v3.8h
    ror  w12, w12, #25
    ror  w13, w13, #25
    ror  w14, w14, #25
    add  v2.4s, v2.4s, v3.4s
    ror  w15, w15, #25
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    eor  v25.16b, v1.16b, v2.16b
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    shl  v1.4s, v25.4s, #12
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #16
    ror  w21, w21, #16
    sri  v1.4s, v25.4s, #20
    ror  w22, w22, #16
    ror  w23, w23, #16
    add  w19, w19, w24
    add  v0.4s, v0.4s, v1.4s
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  v3.16b, v3.16b, v0.16b
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    tbl  v3.16b, {v3.16b}, v24.16b
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  v2.4s, v2.4s, v3.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    eor  v25.16b, v1.16b, v2.16b
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    shl  v1.4s, v25.4s, #7
    eor  w23, w23, w11
    ror  w24, w24, #24
    ror  w21, w21, #24
    sri  v1.4s, v25.4s, #25
    ror  w22, w22, #24
    ror  w23, w23, #24
    add  w19, w19, w24
    add  w20, w20, w21
    ext  v1.16b, v1.16b, v1.16b, #12
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #25
    ext  v3.16b, v3.16b, v3.16b, #4
    ror  w14, w14, #25
    ror  w15, w15, #25
    ror  w12, w12, #25
    subs w7, w7, #1
    b.ne .Lturkey_chacha20_blk1_aead_neon_asm_rs
    ldp  w16, w22, [x4, #0]
    add  w8,  w8,  w16
    add  w9,  w9,  w22
    orr  x8,  x8,  x9,  lsl #32
    ldp  w16, w22, [x4, #8]
    add  w10, w10, w16
    add  w11, w11, w22
    orr  x10, x10, x11, lsl #32
    ldp  w16, w22, [x3, #0]
    add  w12, w12, w16
    add  w13, w13, w22
    orr  x23, x12, x13, lsl #32
    ldp  w16, w22, [x3, #8]
    add  w14, w14, w16
    add  w15, w15, w22
    orr  x24, x14, x15, lsl #32
    TURKEY_ASM_ADR_LOCAL x4, .Lccn_pclamp
    ldp  x3,  x4,  [x4]
    and  x19, x8,  x3
    and  x20, x10, x4
    add  x21, x20, x20, lsr #2
    mov  x8,  #0
    mov  x9,  #0
    mov  x10, #0
    mov  x22, #1
    lsr  x3,  x6,  #4
    cmp  x3,  #1
    b.ls .Lturkey_chacha20_blk1_aead_neon_asm_sd8
    sub  x3,  x3,  #1
.p2align 4
.Lturkey_chacha20_blk1_aead_neon_asm_saadx:
    ldp  x11, x12, [x5], #16
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    subs x3, x3, #1
    b.ne .Lturkey_chacha20_blk1_aead_neon_asm_saadx
    mov  x3, #1
.Lturkey_chacha20_blk1_aead_neon_asm_sd8:
    cbz  x3, .Lturkey_chacha20_blk1_aead_neon_asm_sd8_plain
    DROUND_1H_P64 x5
    b    .Lturkey_chacha20_blk1_aead_neon_asm_sd9
.Lturkey_chacha20_blk1_aead_neon_asm_sd8_plain:
    ROUND_1H 4, 12
    ROUND_1H 12, 4
.Lturkey_chacha20_blk1_aead_neon_asm_sd9:
    ROUND_1H 4, 12
    ROUND_1H 12, 4
    add  v0.4s, v0.4s, v16.4s
    add  v1.4s, v1.4s, v17.4s
    add  v2.4s, v2.4s, v18.4s
    add  v3.4s, v3.4s, v19.4s
    ldp  q20, q21, [x1, #0]
    ldp  q22, q23, [x1, #32]
    eor  v0.16b, v0.16b, v20.16b
    eor  v1.16b, v1.16b, v21.16b
    eor  v2.16b, v2.16b, v22.16b
    eor  v3.16b, v3.16b, v23.16b
    stp  q0, q1, [x0, #0]
    stp  q2, q3, [x0, #32]
    fmov x11, d0
    fmov x12, v0.d[1]
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    fmov x11, d1
    fmov x12, v1.d[1]
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    fmov x11, d2
    fmov x12, v2.d[1]
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    fmov x11, d3
    fmov x12, v3.d[1]
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
.Lturkey_chacha20_blk1_aead_neon_asm_fin:
    mov  x11, x6
    mov  x12, #64
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    P64_TAG x8, x9, x10, x12, x13, x14, x23, x24, x2
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp, #0]
    add  sp, sp, #48
    ret
TURKEY_ASM_END turkey_chacha20_blk1_aead_neon_asm

/*
 * void turkey_chacha20_blk4_aead_neon_asm(
 *     uint8_t *out, const uint8_t *in, uint8_t tag16[16], const uint8_t key[32],
 *     const uint8_t nonce[12], const uint8_t *aad, size_t aad_len, const uint8_t *open_ct
 * )
 * Whole AEAD for a 256 B message: 4 NEON blocks, 1 scalar block and 2-way radix-2^64 Poly1305.
 * No secrets on the stack (144 B frame).
 */
TURKEY_ASM_FUNC turkey_chacha20_blk4_aead_neon_asm
    sub  sp, sp, #144
    SAVE_CALLEE_REGS
    mov  x25, x5
    mov  x26, x6
    mov  x27, x7
    TURKEY_ASM_ADR_LOCAL x5, .Lccn_sigma
    TURKEY_ASM_ADR_LOCAL x6, .Lccn_cinc
    TURKEY_ASM_ADR_LOCAL x7, .Lccn_rotl8
    ldr  q16, [x5]
    ldp  q17, q18, [x3]
    ldr  q20, [x6]
    ldr  q24, [x7]
    mov  w21, #1
    ldr  w22,      [x4, #0]
    ldp  w23, w24, [x4, #4]
    mov  x4,  x5
    ins  v19.s[0], w21
    ins  v19.s[1], w22
    ins  v19.s[2], w23
    ins  v19.s[3], w24
    DUP_STATE_4V
    add  v12.4s, v12.4s, v20.4s
    ldp  w8,  w9,  [x4, #0]
    ldp  w10, w11, [x4, #8]
    ldp  w12, w13, [x3, #0]
    ldp  w14, w15, [x3, #8]
    ldp  w16, w17, [x3, #16]
    ldp  w19, w20, [x3, #24]
    mov  w21, #0
    cbz  x27, .Lturkey_chacha20_blk4_aead_neon_asm_seal
    mov  w28, #5
.p2align 4
.Lturkey_chacha20_blk4_aead_neon_asm_or0:
    add  v0.4s, v0.4s, v4.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  v1.4s, v1.4s, v5.4s
    add  w10, w10, w14
    add  w11, w11, w15
    add  v2.4s, v2.4s, v6.4s
    eor  w21, w21, w8
    eor  w22, w22, w9
    add  v3.4s, v3.4s, v7.4s
    eor  w23, w23, w10
    eor  v12.16b, v12.16b, v0.16b
    eor  w24, w24, w11
    ror  w21, w21, #16
    eor  v13.16b, v13.16b, v1.16b
    ror  w22, w22, #16
    ror  w23, w23, #16
    eor  v14.16b, v14.16b, v2.16b
    ror  w24, w24, #16
    eor  v15.16b, v15.16b, v3.16b
    add  w16, w16, w21
    add  w17, w17, w22
    rev32 v12.8h, v12.8h
    add  w19, w19, w23
    add  w20, w20, w24
    rev32 v13.8h, v13.8h
    eor  w12, w12, w16
    eor  w13, w13, w17
    rev32 v14.8h, v14.8h
    eor  w14, w14, w19
    rev32 v15.8h, v15.8h
    eor  w15, w15, w20
    ror  w12, w12, #20
    add  v8.4s, v8.4s, v12.4s
    ror  w13, w13, #20
    ror  w14, w14, #20
    add  v9.4s, v9.4s, v13.4s
    ror  w15, w15, #20
    eor  v25.16b, v4.16b, v8.16b
    add  w8, w8, w12
    add  w9, w9, w13
    eor  v26.16b, v5.16b, v9.16b
    add  w10, w10, w14
    add  w11, w11, w15
    shl  v4.4s, v25.4s, #12
    eor  w21, w21, w8
    eor  w22, w22, w9
    add  v10.4s, v10.4s, v14.4s
    eor  w23, w23, w10
    shl  v5.4s, v26.4s, #12
    eor  w24, w24, w11
    ror  w21, w21, #24
    add  v11.4s, v11.4s, v15.4s
    ror  w22, w22, #24
    ror  w23, w23, #24
    sri  v4.4s, v25.4s, #20
    ror  w24, w24, #24
    eor  v27.16b, v6.16b, v10.16b
    add  w16, w16, w21
    add  w17, w17, w22
    sri  v5.4s, v26.4s, #20
    add  w19, w19, w23
    add  w20, w20, w24
    eor  v28.16b, v7.16b, v11.16b
    eor  w12, w12, w16
    eor  w13, w13, w17
    shl  v6.4s, v27.4s, #12
    eor  w14, w14, w19
    add  v0.4s, v0.4s, v4.4s
    eor  w15, w15, w20
    ror  w12, w12, #25
    shl  v7.4s, v28.4s, #12
    ror  w13, w13, #25
    ror  w14, w14, #25
    add  v1.4s, v1.4s, v5.4s
    ror  w15, w15, #25
    sri  v6.4s, v27.4s, #20
    add  w8, w8, w13
    add  w9, w9, w14
    eor  v12.16b, v12.16b, v0.16b
    add  w10, w10, w15
    add  w11, w11, w12
    sri  v7.4s, v28.4s, #20
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  v13.16b, v13.16b, v1.16b
    eor  w22, w22, w10
    tbl  v12.16b, {v12.16b}, v24.16b
    eor  w23, w23, w11
    ror  w24, w24, #16
    tbl  v13.16b, {v13.16b}, v24.16b
    ror  w21, w21, #16
    ror  w22, w22, #16
    add  v2.4s, v2.4s, v6.4s
    ror  w23, w23, #16
    add  v3.4s, v3.4s, v7.4s
    add  w19, w19, w24
    add  w20, w20, w21
    add  v8.4s, v8.4s, v12.4s
    add  w16, w16, w22
    add  w17, w17, w23
    add  v9.4s, v9.4s, v13.4s
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  v14.16b, v14.16b, v2.16b
    eor  w15, w15, w16
    eor  v15.16b, v15.16b, v3.16b
    eor  w12, w12, w17
    ror  w13, w13, #20
    eor  v25.16b, v4.16b, v8.16b
    ror  w14, w14, #20
    ror  w15, w15, #20
    eor  v26.16b, v5.16b, v9.16b
    ror  w12, w12, #20
    shl  v4.4s, v25.4s, #7
    add  w8, w8, w13
    add  w9, w9, w14
    tbl  v14.16b, {v14.16b}, v24.16b
    add  w10, w10, w15
    add  w11, w11, w12
    shl  v5.4s, v26.4s, #7
    eor  w24, w24, w8
    eor  w21, w21, w9
    tbl  v15.16b, {v15.16b}, v24.16b
    eor  w22, w22, w10
    sri  v4.4s, v25.4s, #25
    eor  w23, w23, w11
    ror  w24, w24, #24
    add  v10.4s, v10.4s, v14.4s
    ror  w21, w21, #24
    ror  w22, w22, #24
    sri  v5.4s, v26.4s, #25
    ror  w23, w23, #24
    add  v11.4s, v11.4s, v15.4s
    add  w19, w19, w24
    add  w20, w20, w21
    eor  v27.16b, v6.16b, v10.16b
    add  w16, w16, w22
    add  w17, w17, w23
    eor  v28.16b, v7.16b, v11.16b
    eor  w13, w13, w19
    eor  w14, w14, w20
    shl  v6.4s, v27.4s, #7
    eor  w15, w15, w16
    shl  v7.4s, v28.4s, #7
    eor  w12, w12, w17
    ror  w13, w13, #25
    sri  v6.4s, v27.4s, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    sri  v7.4s, v28.4s, #25
    ror  w12, w12, #25
    add  v0.4s, v0.4s, v5.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  v1.4s, v1.4s, v6.4s
    add  w10, w10, w14
    add  w11, w11, w15
    add  v2.4s, v2.4s, v7.4s
    eor  w21, w21, w8
    eor  w22, w22, w9
    add  v3.4s, v3.4s, v4.4s
    eor  w23, w23, w10
    eor  v15.16b, v15.16b, v0.16b
    eor  w24, w24, w11
    ror  w21, w21, #16
    eor  v12.16b, v12.16b, v1.16b
    ror  w22, w22, #16
    ror  w23, w23, #16
    eor  v13.16b, v13.16b, v2.16b
    ror  w24, w24, #16
    eor  v14.16b, v14.16b, v3.16b
    add  w16, w16, w21
    add  w17, w17, w22
    rev32 v15.8h, v15.8h
    add  w19, w19, w23
    add  w20, w20, w24
    rev32 v12.8h, v12.8h
    eor  w12, w12, w16
    eor  w13, w13, w17
    rev32 v13.8h, v13.8h
    eor  w14, w14, w19
    rev32 v14.8h, v14.8h
    eor  w15, w15, w20
    ror  w12, w12, #20
    add  v10.4s, v10.4s, v15.4s
    ror  w13, w13, #20
    ror  w14, w14, #20
    add  v11.4s, v11.4s, v12.4s
    ror  w15, w15, #20
    eor  v25.16b, v5.16b, v10.16b
    add  w8, w8, w12
    add  w9, w9, w13
    eor  v26.16b, v6.16b, v11.16b
    add  w10, w10, w14
    add  w11, w11, w15
    shl  v5.4s, v25.4s, #12
    eor  w21, w21, w8
    eor  w22, w22, w9
    add  v8.4s, v8.4s, v13.4s
    eor  w23, w23, w10
    shl  v6.4s, v26.4s, #12
    eor  w24, w24, w11
    ror  w21, w21, #24
    add  v9.4s, v9.4s, v14.4s
    ror  w22, w22, #24
    ror  w23, w23, #24
    sri  v5.4s, v25.4s, #20
    ror  w24, w24, #24
    eor  v27.16b, v7.16b, v8.16b
    add  w16, w16, w21
    add  w17, w17, w22
    sri  v6.4s, v26.4s, #20
    add  w19, w19, w23
    add  w20, w20, w24
    eor  v28.16b, v4.16b, v9.16b
    eor  w12, w12, w16
    eor  w13, w13, w17
    shl  v7.4s, v27.4s, #12
    eor  w14, w14, w19
    add  v0.4s, v0.4s, v5.4s
    eor  w15, w15, w20
    ror  w12, w12, #25
    shl  v4.4s, v28.4s, #12
    ror  w13, w13, #25
    ror  w14, w14, #25
    add  v1.4s, v1.4s, v6.4s
    ror  w15, w15, #25
    sri  v7.4s, v27.4s, #20
    add  w8, w8, w13
    add  w9, w9, w14
    eor  v15.16b, v15.16b, v0.16b
    add  w10, w10, w15
    add  w11, w11, w12
    sri  v4.4s, v28.4s, #20
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  v12.16b, v12.16b, v1.16b
    eor  w22, w22, w10
    tbl  v15.16b, {v15.16b}, v24.16b
    eor  w23, w23, w11
    ror  w24, w24, #16
    tbl  v12.16b, {v12.16b}, v24.16b
    ror  w21, w21, #16
    ror  w22, w22, #16
    add  v2.4s, v2.4s, v7.4s
    ror  w23, w23, #16
    add  v3.4s, v3.4s, v4.4s
    add  w19, w19, w24
    add  w20, w20, w21
    add  v10.4s, v10.4s, v15.4s
    add  w16, w16, w22
    add  w17, w17, w23
    add  v11.4s, v11.4s, v12.4s
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  v13.16b, v13.16b, v2.16b
    eor  w15, w15, w16
    eor  v14.16b, v14.16b, v3.16b
    eor  w12, w12, w17
    ror  w13, w13, #20
    eor  v25.16b, v5.16b, v10.16b
    ror  w14, w14, #20
    ror  w15, w15, #20
    eor  v26.16b, v6.16b, v11.16b
    ror  w12, w12, #20
    shl  v5.4s, v25.4s, #7
    add  w8, w8, w13
    add  w9, w9, w14
    tbl  v13.16b, {v13.16b}, v24.16b
    add  w10, w10, w15
    add  w11, w11, w12
    shl  v6.4s, v26.4s, #7
    eor  w24, w24, w8
    eor  w21, w21, w9
    tbl  v14.16b, {v14.16b}, v24.16b
    eor  w22, w22, w10
    sri  v5.4s, v25.4s, #25
    eor  w23, w23, w11
    ror  w24, w24, #24
    add  v8.4s, v8.4s, v13.4s
    ror  w21, w21, #24
    ror  w22, w22, #24
    sri  v6.4s, v26.4s, #25
    ror  w23, w23, #24
    add  v9.4s, v9.4s, v14.4s
    add  w19, w19, w24
    add  w20, w20, w21
    eor  v27.16b, v7.16b, v8.16b
    add  w16, w16, w22
    add  w17, w17, w23
    eor  v28.16b, v4.16b, v9.16b
    eor  w13, w13, w19
    eor  w14, w14, w20
    shl  v7.4s, v27.4s, #7
    eor  w15, w15, w16
    shl  v4.4s, v28.4s, #7
    eor  w12, w12, w17
    ror  w13, w13, #25
    sri  v7.4s, v27.4s, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    sri  v4.4s, v28.4s, #25
    ror  w12, w12, #25
    subs w28, w28, #1
    b.ne .Lturkey_chacha20_blk4_aead_neon_asm_or0
    ldp  w6,  w7,  [x4, #0]
    add  w8,  w8,  w6
    add  w9,  w9,  w7
    orr  x8,  x8,  x9,  lsl #32
    ldp  w6,  w7,  [x4, #8]
    add  w10, w10, w6
    add  w11, w11, w7
    orr  x10, x10, x11, lsl #32
    ldp  w6,  w7,  [x3, #0]
    add  w12, w12, w6
    add  w13, w13, w7
    orr  x12, x12, x13, lsl #32
    ldp  w6,  w7,  [x3, #8]
    add  w14, w14, w6
    add  w15, w15, w7
    orr  x14, x14, x15, lsl #32
    fmov d21, x12
    ins  v21.d[1], x14
    TURKEY_ASM_ADR_LOCAL x6, .Lccn_pclamp
    P64_KEY_SETUP
    mov  x3,  x26
    mov  x5,  x25
    mov  x24, #0
    mov  x25, #0
    mov  x26, #0
    mov  x28, #1
    lsr  x7,  x3,  #4
    cbz  x7, .Lturkey_chacha20_blk4_aead_neon_asm_od5
.p2align 4
.Lturkey_chacha20_blk4_aead_neon_asm_oaad:
    ldp  x11, x12, [x5], #16
    P64_BLOCK x24, x25, x26, x28, x19, x20, x4
    subs x7, x7, #1
    b.ne .Lturkey_chacha20_blk4_aead_neon_asm_oaad
.Lturkey_chacha20_blk4_aead_neon_asm_od5:
    mov  w5, #3
.p2align 4
.Lturkey_chacha20_blk4_aead_neon_asm_or2:
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    ldp   x13, x14, [x27, #16]
    mul   x8,  x13, x19
    umulh x9,  x13, x19
    mul   x15, x13, x20
    umulh x10, x13, x20
    mul   x16, x14, x19
    umulh x17, x14, x19
    mul   x6,  x14, x20
    umulh x11, x14, x20
    eor  v12.16b, v12.16b, v0.16b
    eor  v13.16b, v13.16b, v1.16b
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    adds  x9,  x9,  x15
    adcs  x10, x10, x6
    adc   x11, x11, xzr
    adds  x9,  x9,  x16
    adcs  x10, x10, x17
    rev32 v12.8h, v12.8h
    rev32 v13.8h, v13.8h
    rev32 v14.8h, v14.8h
    rev32 v15.8h, v15.8h
    adc   x11, x11, xzr
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, xzr, xzr
    ldp   x13, x14, [x27, #0]
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    eor  v25.16b, v4.16b, v8.16b
    eor  v26.16b, v5.16b, v9.16b
    add   x27, x27, #32
    adds  x24, x24, x13
    adcs  x25, x25, x14
    adc   x26, x26, x28
    shl  v4.4s, v25.4s, #12
    add  v10.4s, v10.4s, v14.4s
    shl  v5.4s, v26.4s, #12
    add  v11.4s, v11.4s, v15.4s
    mul   x15, x24, x21
    umulh x16, x24, x21
    mul   x17, x25, x22
    umulh x6,  x25, x22
    adds  x8,  x8,  x15
    adcs  x9,  x9,  x16
    adcs  x10, x10, x17
    sri  v4.4s, v25.4s, #20
    eor  v27.16b, v6.16b, v10.16b
    sri  v5.4s, v26.4s, #20
    eor  v28.16b, v7.16b, v11.16b
    adcs  x11, x11, x6
    adc   x12, x12, xzr
    mul   x15, x24, x22
    umulh x16, x24, x22
    mul   x17, x26, x22
    umulh x6,  x26, x22
    adds  x9,  x9,  x15
    shl  v6.4s, v27.4s, #12
    add  v0.4s, v0.4s, v4.4s
    shl  v7.4s, v28.4s, #12
    add  v1.4s, v1.4s, v5.4s
    adcs  x10, x10, x16
    adcs  x11, x11, x17
    adc   x12, x12, x6
    mul   x15, x25, x21
    umulh x16, x25, x21
    sri  v6.4s, v27.4s, #20
    eor  v12.16b, v12.16b, v0.16b
    sri  v7.4s, v28.4s, #20
    eor  v13.16b, v13.16b, v1.16b
    mul   x17, x25, x23
    umulh x6,  x25, x23
    adds  x9,  x9,  x15
    adcs  x10, x10, x16
    adcs  x11, x11, x17
    adc   x12, x12, x6
    tbl  v12.16b, {v12.16b}, v24.16b
    tbl  v13.16b, {v13.16b}, v24.16b
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    mul   x15, x26, x21
    umulh x16, x26, x21
    madd  x12, x26, x23, x12
    adds  x10, x10, x15
    adcs  x11, x11, x16
    adc   x12, x12, xzr
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    mul   x15, x24, x23
    umulh x16, x24, x23
    adds  x10, x10, x15
    adcs  x11, x11, x16
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    eor  v25.16b, v4.16b, v8.16b
    eor  v26.16b, v5.16b, v9.16b
    shl  v4.4s, v25.4s, #7
    tbl  v14.16b, {v14.16b}, v24.16b
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    lsl   x16, x13, #2
    extr  x17, x14, x13, #62
    shl  v5.4s, v26.4s, #7
    tbl  v15.16b, {v15.16b}, v24.16b
    sri  v4.4s, v25.4s, #25
    add  v10.4s, v10.4s, v14.4s
    extr  x6,  x15, x14, #62
    adds  x16, x16, x13
    adcs  x17, x17, x14
    adc   x6,  x6,  x15
    and   x26, x10, #3
    sri  v5.4s, v26.4s, #25
    add  v11.4s, v11.4s, v15.4s
    eor  v27.16b, v6.16b, v10.16b
    eor  v28.16b, v7.16b, v11.16b
    adds  x24, x8,  x16
    adcs  x25, x9,  x17
    adc   x26, x26, x6
    and   x16, x26, #-4
    add   x16, x16, x26, lsr #2
    shl  v6.4s, v27.4s, #7
    shl  v7.4s, v28.4s, #7
    sri  v6.4s, v27.4s, #25
    sri  v7.4s, v28.4s, #25
    and   x26, x26, #3
    adds  x24, x24, x16
    adcs  x25, x25, xzr
    adc   x26, x26, xzr
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    ldp   x13, x14, [x27, #16]
    mul   x8,  x13, x19
    umulh x9,  x13, x19
    mul   x15, x13, x20
    umulh x10, x13, x20
    mul   x16, x14, x19
    umulh x17, x14, x19
    mul   x6,  x14, x20
    umulh x11, x14, x20
    eor  v15.16b, v15.16b, v0.16b
    eor  v12.16b, v12.16b, v1.16b
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    adds  x9,  x9,  x15
    adcs  x10, x10, x6
    adc   x11, x11, xzr
    adds  x9,  x9,  x16
    adcs  x10, x10, x17
    rev32 v15.8h, v15.8h
    rev32 v12.8h, v12.8h
    rev32 v13.8h, v13.8h
    rev32 v14.8h, v14.8h
    adc   x11, x11, xzr
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, xzr, xzr
    ldp   x13, x14, [x27, #0]
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    eor  v25.16b, v5.16b, v10.16b
    eor  v26.16b, v6.16b, v11.16b
    add   x27, x27, #32
    adds  x24, x24, x13
    adcs  x25, x25, x14
    adc   x26, x26, x28
    shl  v5.4s, v25.4s, #12
    add  v8.4s, v8.4s, v13.4s
    shl  v6.4s, v26.4s, #12
    add  v9.4s, v9.4s, v14.4s
    mul   x15, x24, x21
    umulh x16, x24, x21
    mul   x17, x25, x22
    umulh x6,  x25, x22
    adds  x8,  x8,  x15
    adcs  x9,  x9,  x16
    adcs  x10, x10, x17
    sri  v5.4s, v25.4s, #20
    eor  v27.16b, v7.16b, v8.16b
    sri  v6.4s, v26.4s, #20
    eor  v28.16b, v4.16b, v9.16b
    adcs  x11, x11, x6
    adc   x12, x12, xzr
    mul   x15, x24, x22
    umulh x16, x24, x22
    mul   x17, x26, x22
    umulh x6,  x26, x22
    adds  x9,  x9,  x15
    shl  v7.4s, v27.4s, #12
    add  v0.4s, v0.4s, v5.4s
    shl  v4.4s, v28.4s, #12
    add  v1.4s, v1.4s, v6.4s
    adcs  x10, x10, x16
    adcs  x11, x11, x17
    adc   x12, x12, x6
    mul   x15, x25, x21
    umulh x16, x25, x21
    sri  v7.4s, v27.4s, #20
    eor  v15.16b, v15.16b, v0.16b
    sri  v4.4s, v28.4s, #20
    eor  v12.16b, v12.16b, v1.16b
    mul   x17, x25, x23
    umulh x6,  x25, x23
    adds  x9,  x9,  x15
    adcs  x10, x10, x16
    adcs  x11, x11, x17
    adc   x12, x12, x6
    tbl  v15.16b, {v15.16b}, v24.16b
    tbl  v12.16b, {v12.16b}, v24.16b
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    mul   x15, x26, x21
    umulh x16, x26, x21
    madd  x12, x26, x23, x12
    adds  x10, x10, x15
    adcs  x11, x11, x16
    adc   x12, x12, xzr
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    mul   x15, x24, x23
    umulh x16, x24, x23
    adds  x10, x10, x15
    adcs  x11, x11, x16
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    eor  v25.16b, v5.16b, v10.16b
    eor  v26.16b, v6.16b, v11.16b
    shl  v5.4s, v25.4s, #7
    tbl  v13.16b, {v13.16b}, v24.16b
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    lsl   x16, x13, #2
    extr  x17, x14, x13, #62
    shl  v6.4s, v26.4s, #7
    tbl  v14.16b, {v14.16b}, v24.16b
    sri  v5.4s, v25.4s, #25
    add  v8.4s, v8.4s, v13.4s
    extr  x6,  x15, x14, #62
    adds  x16, x16, x13
    adcs  x17, x17, x14
    adc   x6,  x6,  x15
    and   x26, x10, #3
    sri  v6.4s, v26.4s, #25
    add  v9.4s, v9.4s, v14.4s
    eor  v27.16b, v7.16b, v8.16b
    eor  v28.16b, v4.16b, v9.16b
    adds  x24, x8,  x16
    adcs  x25, x9,  x17
    adc   x26, x26, x6
    and   x16, x26, #-4
    add   x16, x16, x26, lsr #2
    shl  v7.4s, v27.4s, #7
    shl  v4.4s, v28.4s, #7
    sri  v7.4s, v27.4s, #25
    sri  v4.4s, v28.4s, #25
    and   x26, x26, #3
    adds  x24, x24, x16
    adcs  x25, x25, xzr
    adc   x26, x26, xzr
    subs w5, w5, #1
    b.ne .Lturkey_chacha20_blk4_aead_neon_asm_or2
    mov  w5, #2
.p2align 4
.Lturkey_chacha20_blk4_aead_neon_asm_or1:
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    ldp   x13, x14, [x27, #16]
    mul   x8,  x13, x19
    umulh x9,  x13, x19
    mul   x15, x13, x20
    umulh x10, x13, x20
    eor  v12.16b, v12.16b, v0.16b
    eor  v13.16b, v13.16b, v1.16b
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    mul   x16, x14, x19
    umulh x17, x14, x19
    mul   x6,  x14, x20
    umulh x11, x14, x20
    rev32 v12.8h, v12.8h
    rev32 v13.8h, v13.8h
    rev32 v14.8h, v14.8h
    rev32 v15.8h, v15.8h
    adds  x9,  x9,  x15
    adcs  x10, x10, x6
    adc   x11, x11, xzr
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    eor  v25.16b, v4.16b, v8.16b
    eor  v26.16b, v5.16b, v9.16b
    adds  x9,  x9,  x16
    adcs  x10, x10, x17
    shl  v4.4s, v25.4s, #12
    add  v10.4s, v10.4s, v14.4s
    shl  v5.4s, v26.4s, #12
    add  v11.4s, v11.4s, v15.4s
    adc   x11, x11, xzr
    adds  x10, x10, x19
    sri  v4.4s, v25.4s, #20
    eor  v27.16b, v6.16b, v10.16b
    sri  v5.4s, v26.4s, #20
    eor  v28.16b, v7.16b, v11.16b
    adcs  x11, x11, x20
    adc   x12, xzr, xzr
    ldp   x13, x14, [x27, #0]
    shl  v6.4s, v27.4s, #12
    add  v0.4s, v0.4s, v4.4s
    shl  v7.4s, v28.4s, #12
    add  v1.4s, v1.4s, v5.4s
    add   x27, x27, #32
    adds  x24, x24, x13
    sri  v6.4s, v27.4s, #20
    eor  v12.16b, v12.16b, v0.16b
    sri  v7.4s, v28.4s, #20
    eor  v13.16b, v13.16b, v1.16b
    adcs  x25, x25, x14
    adc   x26, x26, x28
    tbl  v12.16b, {v12.16b}, v24.16b
    tbl  v13.16b, {v13.16b}, v24.16b
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    mul   x15, x24, x21
    umulh x16, x24, x21
    mul   x17, x25, x22
    umulh x6,  x25, x22
    adds  x8,  x8,  x15
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    adcs  x9,  x9,  x16
    adcs  x10, x10, x17
    eor  v25.16b, v4.16b, v8.16b
    eor  v26.16b, v5.16b, v9.16b
    shl  v4.4s, v25.4s, #7
    tbl  v14.16b, {v14.16b}, v24.16b
    adcs  x11, x11, x6
    adc   x12, x12, xzr
    shl  v5.4s, v26.4s, #7
    tbl  v15.16b, {v15.16b}, v24.16b
    sri  v4.4s, v25.4s, #25
    add  v10.4s, v10.4s, v14.4s
    mul   x15, x24, x22
    umulh x16, x24, x22
    mul   x17, x26, x22
    umulh x6,  x26, x22
    adds  x9,  x9,  x15
    sri  v5.4s, v26.4s, #25
    add  v11.4s, v11.4s, v15.4s
    eor  v27.16b, v6.16b, v10.16b
    eor  v28.16b, v7.16b, v11.16b
    adcs  x10, x10, x16
    adcs  x11, x11, x17
    shl  v6.4s, v27.4s, #7
    shl  v7.4s, v28.4s, #7
    sri  v6.4s, v27.4s, #25
    sri  v7.4s, v28.4s, #25
    adc   x12, x12, x6
    mul   x15, x25, x21
    umulh x16, x25, x21
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    mul   x17, x25, x23
    umulh x6,  x25, x23
    adds  x9,  x9,  x15
    adcs  x10, x10, x16
    eor  v15.16b, v15.16b, v0.16b
    eor  v12.16b, v12.16b, v1.16b
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    adcs  x11, x11, x17
    adc   x12, x12, x6
    rev32 v15.8h, v15.8h
    rev32 v12.8h, v12.8h
    rev32 v13.8h, v13.8h
    rev32 v14.8h, v14.8h
    mul   x15, x26, x21
    umulh x16, x26, x21
    madd  x12, x26, x23, x12
    adds  x10, x10, x15
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    eor  v25.16b, v5.16b, v10.16b
    eor  v26.16b, v6.16b, v11.16b
    adcs  x11, x11, x16
    adc   x12, x12, xzr
    shl  v5.4s, v25.4s, #12
    add  v8.4s, v8.4s, v13.4s
    shl  v6.4s, v26.4s, #12
    add  v9.4s, v9.4s, v14.4s
    mul   x15, x24, x23
    umulh x16, x24, x23
    adds  x10, x10, x15
    sri  v5.4s, v25.4s, #20
    eor  v27.16b, v7.16b, v8.16b
    sri  v6.4s, v26.4s, #20
    eor  v28.16b, v4.16b, v9.16b
    adcs  x11, x11, x16
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    shl  v7.4s, v27.4s, #12
    add  v0.4s, v0.4s, v5.4s
    shl  v4.4s, v28.4s, #12
    add  v1.4s, v1.4s, v6.4s
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    sri  v7.4s, v27.4s, #20
    eor  v15.16b, v15.16b, v0.16b
    sri  v4.4s, v28.4s, #20
    eor  v12.16b, v12.16b, v1.16b
    lsl   x16, x13, #2
    extr  x17, x14, x13, #62
    tbl  v15.16b, {v15.16b}, v24.16b
    tbl  v12.16b, {v12.16b}, v24.16b
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    extr  x6,  x15, x14, #62
    adds  x16, x16, x13
    adcs  x17, x17, x14
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    adc   x6,  x6,  x15
    and   x26, x10, #3
    eor  v25.16b, v5.16b, v10.16b
    eor  v26.16b, v6.16b, v11.16b
    shl  v5.4s, v25.4s, #7
    tbl  v13.16b, {v13.16b}, v24.16b
    adds  x24, x8,  x16
    adcs  x25, x9,  x17
    shl  v6.4s, v26.4s, #7
    tbl  v14.16b, {v14.16b}, v24.16b
    sri  v5.4s, v25.4s, #25
    add  v8.4s, v8.4s, v13.4s
    adc   x26, x26, x6
    and   x16, x26, #-4
    add   x16, x16, x26, lsr #2
    sri  v6.4s, v26.4s, #25
    add  v9.4s, v9.4s, v14.4s
    eor  v27.16b, v7.16b, v8.16b
    eor  v28.16b, v4.16b, v9.16b
    and   x26, x26, #3
    adds  x24, x24, x16
    shl  v7.4s, v27.4s, #7
    shl  v4.4s, v28.4s, #7
    sri  v7.4s, v27.4s, #25
    sri  v4.4s, v28.4s, #25
    adcs  x25, x25, xzr
    adc   x26, x26, xzr
    subs w5, w5, #1
    b.ne .Lturkey_chacha20_blk4_aead_neon_asm_or1
    add  v12.4s, v12.4s, v20.4s
    ROW_FEED_4V 0, 1, 2, 3, 16
    ROW_STORE_4V 0, 1, 2, 3, x0, 0
    ROW_FEED_4V 4, 5, 6, 7, 17
    ROW_STORE_4V 4, 5, 6, 7, x0, 16
    ROW_FEED_4V 8, 9, 10, 11, 18
    ROW_STORE_4V 8, 9, 10, 11, x0, 32
    ROW_FEED_4V 12, 13, 14, 15, 19
    ROW_STORE_4V 12, 13, 14, 15, x0, 48
    b    .Lturkey_chacha20_blk4_aead_neon_asm_fin
.Lturkey_chacha20_blk4_aead_neon_asm_seal:
    mov  w28, #10
.p2align 4
.Lturkey_chacha20_blk4_aead_neon_asm_sr:
    DROUND_4V1G
    subs w28, w28, #1
    b.ne .Lturkey_chacha20_blk4_aead_neon_asm_sr
    ldp  w6,  w7,  [x4, #0]
    add  w8,  w8,  w6
    add  w9,  w9,  w7
    orr  x8,  x8,  x9,  lsl #32
    ldp  w6,  w7,  [x4, #8]
    add  w10, w10, w6
    add  w11, w11, w7
    orr  x10, x10, x11, lsl #32
    ldp  w6,  w7,  [x3, #0]
    add  w12, w12, w6
    add  w13, w13, w7
    orr  x12, x12, x13, lsl #32
    ldp  w6,  w7,  [x3, #8]
    add  w14, w14, w6
    add  w15, w15, w7
    orr  x14, x14, x15, lsl #32
    fmov d21, x12
    ins  v21.d[1], x14
    TURKEY_ASM_ADR_LOCAL x6, .Lccn_pclamp
    P64_KEY_SETUP
    mov  x3,  x26
    mov  x5,  x25
    add  v12.4s, v12.4s, v20.4s
    ROW_FEED_4V 0, 1, 2, 3, 16
    ROW_XOR_STORE_4V 0, 1, 2, 3, x0, x1, 0
    ROW_FEED_4V 4, 5, 6, 7, 17
    ROW_XOR_STORE_4V 4, 5, 6, 7, x0, x1, 16
    ROW_FEED_4V 8, 9, 10, 11, 18
    ROW_XOR_STORE_4V 8, 9, 10, 11, x0, x1, 32
    ROW_FEED_4V 12, 13, 14, 15, 19
    ROW_XOR_STORE_4V 12, 13, 14, 15, x0, x1, 48
    mov  x27, x0
    mov  x24, #0
    mov  x25, #0
    mov  x26, #0
    mov  x28, #1
    lsr  x7,  x3,  #4
    cbz  x7, .Lturkey_chacha20_blk4_aead_neon_asm_sct
.p2align 4
.Lturkey_chacha20_blk4_aead_neon_asm_saad:
    ldp  x11, x12, [x5], #16
    P64_BLOCK x24, x25, x26, x28, x19, x20, x4
    subs x7, x7, #1
    b.ne .Lturkey_chacha20_blk4_aead_neon_asm_saad
.Lturkey_chacha20_blk4_aead_neon_asm_sct:
    mov  w5, #8
.p2align 4
.Lturkey_chacha20_blk4_aead_neon_asm_sp2:
    ldp   x13, x14, [x27, #16]
    mul   x8,  x13, x19
    umulh x9,  x13, x19
    mul   x15, x13, x20
    umulh x10, x13, x20
    mul   x16, x14, x19
    umulh x17, x14, x19
    mul   x6,  x14, x20
    umulh x11, x14, x20
    adds  x9,  x9,  x15
    adcs  x10, x10, x6
    adc   x11, x11, xzr
    adds  x9,  x9,  x16
    adcs  x10, x10, x17
    adc   x11, x11, xzr
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, xzr, xzr
    ldp   x13, x14, [x27, #0]
    add   x27, x27, #32
    adds  x24, x24, x13
    adcs  x25, x25, x14
    adc   x26, x26, x28
    mul   x15, x24, x21
    umulh x16, x24, x21
    mul   x17, x25, x22
    umulh x6,  x25, x22
    adds  x8,  x8,  x15
    adcs  x9,  x9,  x16
    adcs  x10, x10, x17
    adcs  x11, x11, x6
    adc   x12, x12, xzr
    mul   x15, x24, x22
    umulh x16, x24, x22
    mul   x17, x26, x22
    umulh x6,  x26, x22
    adds  x9,  x9,  x15
    adcs  x10, x10, x16
    adcs  x11, x11, x17
    adc   x12, x12, x6
    mul   x15, x25, x21
    umulh x16, x25, x21
    mul   x17, x25, x23
    umulh x6,  x25, x23
    adds  x9,  x9,  x15
    adcs  x10, x10, x16
    adcs  x11, x11, x17
    adc   x12, x12, x6
    mul   x15, x26, x21
    umulh x16, x26, x21
    madd  x12, x26, x23, x12
    adds  x10, x10, x15
    adcs  x11, x11, x16
    adc   x12, x12, xzr
    mul   x15, x24, x23
    umulh x16, x24, x23
    adds  x10, x10, x15
    adcs  x11, x11, x16
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    lsl   x16, x13, #2
    extr  x17, x14, x13, #62
    extr  x6,  x15, x14, #62
    adds  x16, x16, x13
    adcs  x17, x17, x14
    adc   x6,  x6,  x15
    and   x26, x10, #3
    adds  x24, x8,  x16
    adcs  x25, x9,  x17
    adc   x26, x26, x6
    and   x16, x26, #-4
    add   x16, x16, x26, lsr #2
    and   x26, x26, #3
    adds  x24, x24, x16
    adcs  x25, x25, xzr
    adc   x26, x26, xzr
    subs w5, w5, #1
    b.ne .Lturkey_chacha20_blk4_aead_neon_asm_sp2
.Lturkey_chacha20_blk4_aead_neon_asm_fin:
    mov  x11, x3
    mov  x12, #256
    P64_BLOCK x24, x25, x26, x28, x19, x20, x4
    fmov  x11, d21
    fmov  x12, v21.d[1]
    P64_TAG x24, x25, x26, x13, x14, x15, x11, x12, x2
    RESTORE_CALLEE_REGS
    add  sp, sp, #144
    ret
TURKEY_ASM_END turkey_chacha20_blk4_aead_neon_asm

/*
 * void turkey_chacha20_otk_xor_4v_neon_asm(
 *     uint8_t otk[32], uint8_t out[256], const uint8_t *in,
 *     const uint8_t key[32], const uint8_t nonce[12]
 * )
 * Block 0 (scalar) -> otk[32], blocks 1..4 (NEON) -> out[256] ^ in, or raw keystream if
 * in == NULL. The initial state stays in v16..v19: no secrets on the stack (112 B frame for
 * d8..d15, x19..x24).
 */
TURKEY_ASM_FUNC turkey_chacha20_otk_xor_4v_neon_asm
    sub  sp, sp, #112
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    TURKEY_ASM_ADR_LOCAL x5, .Lccn_sigma
    TURKEY_ASM_ADR_LOCAL x6, .Lccn_rotl8
    TURKEY_ASM_ADR_LOCAL x7, .Lccn_cinc
    ldr  q24, [x6]
    ldr  q20, [x7]
    ldr  q16, [x5]
    ldp  q17, q18, [x3]
    mov  w21, #1
    ldr  w22,      [x4, #0]
    ldp  w23, w24, [x4, #4]
    ins  v19.s[0], w21
    ins  v19.s[1], w22
    ins  v19.s[2], w23
    ins  v19.s[3], w24
    DUP_STATE_4V
    add  v12.4s, v12.4s, v20.4s
    ldp  w8,  w9,  [x5, #0]
    ldp  w10, w11, [x5, #8]
    ldp  w12, w13, [x3, #0]
    ldp  w14, w15, [x3, #8]
    ldp  w16, w17, [x3, #16]
    ldp  w19, w20, [x3, #24]
    mov  w21, #0
    mov  w7, #10
.p2align 4
.Lturkey_chacha20_otk_xor_4v_neon_asm_r:
    DROUND_4V1G
    subs w7, w7, #1
    b.ne .Lturkey_chacha20_otk_xor_4v_neon_asm_r
    ldp  w6,  w7,  [x5, #0]
    add  w8,  w8,  w6
    add  w9,  w9,  w7
    ldp  w6,  w7,  [x5, #8]
    add  w10, w10, w6
    add  w11, w11, w7
    ldp  w6,  w7,  [x3, #0]
    add  w12, w12, w6
    add  w13, w13, w7
    ldp  w6,  w7,  [x3, #8]
    add  w14, w14, w6
    add  w15, w15, w7
    stp  w8,  w9,  [x0, #0]
    stp  w10, w11, [x0, #8]
    stp  w12, w13, [x0, #16]
    stp  w14, w15, [x0, #24]
    add  v12.4s, v12.4s, v20.4s
    cbz  x2, .Lturkey_chacha20_otk_xor_4v_neon_asm_ks
    ROW_FEED_4V 0, 1, 2, 3, 16
    ROW_XOR_STORE_4V 0, 1, 2, 3, x1, x2, 0
    ROW_FEED_4V 4, 5, 6, 7, 17
    ROW_XOR_STORE_4V 4, 5, 6, 7, x1, x2, 16
    ROW_FEED_4V 8, 9, 10, 11, 18
    ROW_XOR_STORE_4V 8, 9, 10, 11, x1, x2, 32
    ROW_FEED_4V 12, 13, 14, 15, 19
    ROW_XOR_STORE_4V 12, 13, 14, 15, x1, x2, 48
    b    .Lturkey_chacha20_otk_xor_4v_neon_asm_done
.Lturkey_chacha20_otk_xor_4v_neon_asm_ks:
    ROW_FEED_4V 0, 1, 2, 3, 16
    ROW_STORE_4V 0, 1, 2, 3, x1, 0
    ROW_FEED_4V 4, 5, 6, 7, 17
    ROW_STORE_4V 4, 5, 6, 7, x1, 16
    ROW_FEED_4V 8, 9, 10, 11, 18
    ROW_STORE_4V 8, 9, 10, 11, x1, 32
    ROW_FEED_4V 12, 13, 14, 15, 19
    ROW_STORE_4V 12, 13, 14, 15, x1, 48
.Lturkey_chacha20_otk_xor_4v_neon_asm_done:
    ldp  x23, x24, [sp, #96]
    ldp  x21, x22, [sp, #80]
    ldp  x19, x20, [sp, #64]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    add  sp, sp, #112
    ret
TURKEY_ASM_END turkey_chacha20_otk_xor_4v_neon_asm

/*
 * void turkey_chacha20_otk_xor_7blks_neon_asm(
 *     uint8_t otk[32], uint8_t out[448], const uint8_t *in,
 *     const uint8_t key[32], const uint8_t nonce[12]
 * )
 * Block 0 (scalar) -> otk[32], blocks 1..6 (NEON) and block 7 (scalar) -> out[448].
 * Wipes state[0..15] on the stack.
 */
TURKEY_ASM_FUNC turkey_chacha20_otk_xor_7blks_neon_asm
    sub  sp, sp, #208
    SAVE_CALLEE_REGS
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_sigma
    ldr  q0, [x9]
    ldp  q1, q2, [x3]
    ldr  w9,  [x4, #0]
    ldp  w10, w11, [x4, #4]
    stp  q0, q1, [sp, #144]
    str  q2,     [sp, #176]
    stp  wzr, w9, [sp, #192]
    stp  w10, w11, [sp, #200]
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_rotl8
    ldr  q24, [x9]
    mov  x27, x0
    mov  x25, x1
    mov  x26, x2
    mov  w28, #1
    ldp  q28, q29, [sp, #144]
    ldp  q30, q31, [sp, #176]
    dup  v0.4s,  v28.s[0]
    dup  v1.4s,  v28.s[1]
    dup  v2.4s,  v28.s[2]
    dup  v3.4s,  v28.s[3]
    dup  v4.4s,  v29.s[0]
    dup  v5.4s,  v29.s[1]
    dup  v6.4s,  v29.s[2]
    dup  v7.4s,  v29.s[3]
    dup  v8.4s,  v30.s[0]
    dup  v9.4s,  v30.s[1]
    dup  v10.4s, v30.s[2]
    dup  v11.4s, v30.s[3]
    dup  v12.4s, w28
    dup  v13.4s, v31.s[1]
    dup  v14.4s, v31.s[2]
    dup  v15.4s, v31.s[3]
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_cinc
    ldr  q28, [x9]
    add  v12.4s, v12.4s, v28.4s
    ldp  q16, q17, [sp, #144]
    ldp  q18, q19, [sp, #176]
    mov  v20.16b, v16.16b
    mov  v21.16b, v17.16b
    mov  v22.16b, v18.16b
    mov  v23.16b, v19.16b
    mov  w9,  #5
    mov  w10, #6
    mov  v19.s[0], w9
    mov  v23.s[0], w10
    LOAD_1G_STATE
    mov  w21, #0
    ldr  w22, [sp, #196]
    ldp  w23, w24, [sp, #200]
    mov  w0, #5
.p2align 4
.Lturkey_chacha20_otk_xor_7blks_neon_asm_r0:
    DROUND_4V2H1G_STAGGERED
    subs w0, w0, #1
    b.ne .Lturkey_chacha20_otk_xor_7blks_neon_asm_r0
    ldp  w1, w2, [sp, #144]
    add  w8,  w8,  w1
    add  w9,  w9,  w2
    ldp  w1, w2, [sp, #152]
    add  w10, w10, w1
    add  w11, w11, w2
    ldp  w1, w2, [sp, #160]
    add  w12, w12, w1
    add  w13, w13, w2
    ldp  w1, w2, [sp, #168]
    add  w14, w14, w1
    add  w15, w15, w2
    stp  w8,  w9,  [x27, #0]
    stp  w10, w11, [x27, #8]
    stp  w12, w13, [x27, #16]
    stp  w14, w15, [x27, #24]
    LOAD_1G_STATE
    mov  w21, #7
    ldr  w22, [sp, #196]
    ldp  w23, w24, [sp, #200]
    mov  w0, #5
.p2align 4
.Lturkey_chacha20_otk_xor_7blks_neon_asm_r1:
    DROUND_4V2H1G_STAGGERED
    subs w0, w0, #1
    b.ne .Lturkey_chacha20_otk_xor_7blks_neon_asm_r1
    FEED_1G w1, w2
    mov  w1, #7
    ldr  w2, [sp, #196]
    add  w21, w21, w1
    add  w22, w22, w2
    orr  x21, x21, x22, lsl #32
    ldp  w1, w2, [sp, #200]
    add  w23, w23, w1
    add  w24, w24, w2
    orr  x23, x23, x24, lsl #32
    cbz  x26, .Lturkey_chacha20_otk_xor_7blks_neon_asm_ks
    ldr  x3, [x26, #384]
    eor  x8, x8, x3
    str  x8, [x25, #384]
    ldr  x3, [x26, #392]
    eor  x10, x10, x3
    str  x10, [x25, #392]
    ldr  x3, [x26, #400]
    eor  x12, x12, x3
    str  x12, [x25, #400]
    ldr  x3, [x26, #408]
    eor  x14, x14, x3
    str  x14, [x25, #408]
    ldr  x3, [x26, #416]
    eor  x16, x16, x3
    str  x16, [x25, #416]
    ldr  x3, [x26, #424]
    eor  x19, x19, x3
    str  x19, [x25, #424]
    ldr  x3, [x26, #432]
    eor  x21, x21, x3
    str  x21, [x25, #432]
    ldr  x3, [x26, #440]
    eor  x23, x23, x3
    str  x23, [x25, #440]
    ldp  q25, q26, [sp, #144]
    ldp  q27, q28, [sp, #176]
    mov  w9, #5
    mov  v28.s[0], w9
    add  v25.4s, v25.4s, v16.4s
    add  v26.4s, v26.4s, v17.4s
    add  v27.4s, v27.4s, v18.4s
    add  v28.4s, v28.4s, v19.4s
    XOR_STORE_1H 16, 17, 18, 19, x25, x26, 256
    ldp  q25, q26, [sp, #144]
    ldp  q27, q28, [sp, #176]
    mov  w9, #6
    mov  v28.s[0], w9
    add  v25.4s, v25.4s, v20.4s
    add  v26.4s, v26.4s, v21.4s
    add  v27.4s, v27.4s, v22.4s
    add  v28.4s, v28.4s, v23.4s
    XOR_STORE_1H 20, 21, 22, 23, x25, x26, 320
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_cinc
    ldr  q25, [x9]
    add  v12.4s, v12.4s, v25.4s
    ROW_FEED_4V_MEM 0, 1, 2, 3, 144
    ROW_XOR_STORE_4V 0, 1, 2, 3, x25, x26, 0
    ROW_FEED_4V_MEM 4, 5, 6, 7, 160
    ROW_XOR_STORE_4V 4, 5, 6, 7, x25, x26, 16
    ROW_FEED_4V_MEM 8, 9, 10, 11, 176
    ROW_XOR_STORE_4V 8, 9, 10, 11, x25, x26, 32
    ROW_FEED_4V_CTR 12, 13, 14, 15, 192, w28
    ROW_XOR_STORE_4V 12, 13, 14, 15, x25, x26, 48
    b    .Lturkey_chacha20_otk_xor_7blks_neon_asm_done
.Lturkey_chacha20_otk_xor_7blks_neon_asm_ks:
    STORE_1G x25, 384
    ldp  q25, q26, [sp, #144]
    ldp  q27, q28, [sp, #176]
    mov  w9, #5
    mov  v28.s[0], w9
    add  v25.4s, v25.4s, v16.4s
    add  v26.4s, v26.4s, v17.4s
    add  v27.4s, v27.4s, v18.4s
    add  v28.4s, v28.4s, v19.4s
    stp  q25, q26, [x25, #256]
    stp  q27, q28, [x25, #288]
    ldp  q25, q26, [sp, #144]
    ldp  q27, q28, [sp, #176]
    mov  w9, #6
    mov  v28.s[0], w9
    add  v25.4s, v25.4s, v20.4s
    add  v26.4s, v26.4s, v21.4s
    add  v27.4s, v27.4s, v22.4s
    add  v28.4s, v28.4s, v23.4s
    stp  q25, q26, [x25, #320]
    stp  q27, q28, [x25, #352]
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_cinc
    ldr  q25, [x9]
    add  v12.4s, v12.4s, v25.4s
    ROW_FEED_4V_MEM 0, 1, 2, 3, 144
    ROW_STORE_4V 0, 1, 2, 3, x25, 0
    ROW_FEED_4V_MEM 4, 5, 6, 7, 160
    ROW_STORE_4V 4, 5, 6, 7, x25, 16
    ROW_FEED_4V_MEM 8, 9, 10, 11, 176
    ROW_STORE_4V 8, 9, 10, 11, x25, 32
    ROW_FEED_4V_CTR 12, 13, 14, 15, 192, w28
    ROW_STORE_4V 12, 13, 14, 15, x25, 48
.Lturkey_chacha20_otk_xor_7blks_neon_asm_done:
    stp  xzr, xzr, [sp, #144]
    stp  xzr, xzr, [sp, #160]
    stp  xzr, xzr, [sp, #176]
    stp  xzr, xzr, [sp, #192]
    RESTORE_CALLEE_REGS
    add  sp, sp, #208
    ret
TURKEY_ASM_END turkey_chacha20_otk_xor_7blks_neon_asm

/*
 * void turkey_chacha20_ks_5blks_neon_asm(
 *     uint8_t ks[320], const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12]
 * )
 * 4 NEON blocks (ctr..ctr+3) and 1 scalar block (ctr+4).
 * No secrets on the stack (state in v16..v19).
 */
TURKEY_ASM_FUNC turkey_chacha20_ks_5blks_neon_asm
    sub  sp, sp, #112
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    TURKEY_ASM_ADR_LOCAL x4, .Lccn_sigma
    TURKEY_ASM_ADR_LOCAL x5, .Lccn_rotl8
    TURKEY_ASM_ADR_LOCAL x6, .Lccn_cinc
    ldr  q24, [x5]
    ldr  q20, [x6]
    ldr  q16, [x4]
    ldp  q17, q18, [x1]
    ldr  w22,      [x3, #0]
    ldp  w23, w24, [x3, #4]
    ins  v19.s[0], w2
    ins  v19.s[1], w22
    ins  v19.s[2], w23
    ins  v19.s[3], w24
    DUP_STATE_4V
    add  v12.4s, v12.4s, v20.4s
    ldp  w8,  w9,  [x4, #0]
    ldp  w10, w11, [x4, #8]
    ldp  w12, w13, [x1, #0]
    ldp  w14, w15, [x1, #8]
    ldp  w16, w17, [x1, #16]
    ldp  w19, w20, [x1, #24]
    add  w21, w2,  #4
    mov  w7, #10
.p2align 4
.Lturkey_chacha20_ks_5blks_neon_asm_r:
    add  v0.4s, v0.4s, v4.4s
    add  w8, w8, w12
    add  v1.4s, v1.4s, v5.4s
    add  w9, w9, w13
    add  v2.4s, v2.4s, v6.4s
    add  w10, w10, w14
    add  v3.4s, v3.4s, v7.4s
    add  w11, w11, w15
    eor  v12.16b, v12.16b, v0.16b
    eor  w21, w21, w8
    eor  v13.16b, v13.16b, v1.16b
    eor  w22, w22, w9
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    eor  w23, w23, w10
    rev32 v12.8h, v12.8h
    eor  w24, w24, w11
    rev32 v13.8h, v13.8h
    ror  w21, w21, #16
    rev32 v14.8h, v14.8h
    ror  w22, w22, #16
    rev32 v15.8h, v15.8h
    ror  w23, w23, #16
    add  v8.4s, v8.4s, v12.4s
    ror  w24, w24, #16
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  w16, w16, w21
    add  v11.4s, v11.4s, v15.4s
    add  w17, w17, w22
    eor  v25.16b, v4.16b, v8.16b
    add  w19, w19, w23
    eor  v26.16b, v5.16b, v9.16b
    add  w20, w20, w24
    eor  v27.16b, v6.16b, v10.16b
    eor  w12, w12, w16
    eor  v28.16b, v7.16b, v11.16b
    eor  w13, w13, w17
    shl  v4.4s, v25.4s, #12
    shl  v5.4s, v26.4s, #12
    eor  w14, w14, w19
    shl  v6.4s, v27.4s, #12
    eor  w15, w15, w20
    shl  v7.4s, v28.4s, #12
    ror  w12, w12, #20
    sri  v4.4s, v25.4s, #20
    ror  w13, w13, #20
    sri  v5.4s, v26.4s, #20
    ror  w14, w14, #20
    sri  v6.4s, v27.4s, #20
    ror  w15, w15, #20
    sri  v7.4s, v28.4s, #20
    add  v0.4s, v0.4s, v4.4s
    add  w8, w8, w12
    add  v1.4s, v1.4s, v5.4s
    add  w9, w9, w13
    add  v2.4s, v2.4s, v6.4s
    add  w10, w10, w14
    add  v3.4s, v3.4s, v7.4s
    add  w11, w11, w15
    eor  v12.16b, v12.16b, v0.16b
    eor  w21, w21, w8
    eor  v13.16b, v13.16b, v1.16b
    eor  w22, w22, w9
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    eor  w23, w23, w10
    tbl  v12.16b, {v12.16b}, v24.16b
    eor  w24, w24, w11
    tbl  v13.16b, {v13.16b}, v24.16b
    ror  w21, w21, #24
    tbl  v14.16b, {v14.16b}, v24.16b
    ror  w22, w22, #24
    tbl  v15.16b, {v15.16b}, v24.16b
    ror  w23, w23, #24
    add  v8.4s, v8.4s, v12.4s
    ror  w24, w24, #24
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  w16, w16, w21
    add  v11.4s, v11.4s, v15.4s
    add  w17, w17, w22
    eor  v25.16b, v4.16b, v8.16b
    add  w19, w19, w23
    eor  v26.16b, v5.16b, v9.16b
    add  w20, w20, w24
    eor  v27.16b, v6.16b, v10.16b
    eor  w12, w12, w16
    eor  v28.16b, v7.16b, v11.16b
    eor  w13, w13, w17
    shl  v4.4s, v25.4s, #7
    shl  v5.4s, v26.4s, #7
    eor  w14, w14, w19
    shl  v6.4s, v27.4s, #7
    eor  w15, w15, w20
    shl  v7.4s, v28.4s, #7
    ror  w12, w12, #25
    sri  v4.4s, v25.4s, #25
    ror  w13, w13, #25
    sri  v5.4s, v26.4s, #25
    ror  w14, w14, #25
    sri  v6.4s, v27.4s, #25
    ror  w15, w15, #25
    sri  v7.4s, v28.4s, #25
    add  v0.4s, v0.4s, v5.4s
    add  w8, w8, w13
    add  v1.4s, v1.4s, v6.4s
    add  w9, w9, w14
    add  v2.4s, v2.4s, v7.4s
    add  w10, w10, w15
    add  v3.4s, v3.4s, v4.4s
    add  w11, w11, w12
    eor  v15.16b, v15.16b, v0.16b
    eor  w24, w24, w8
    eor  v12.16b, v12.16b, v1.16b
    eor  w21, w21, w9
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    eor  w22, w22, w10
    rev32 v15.8h, v15.8h
    eor  w23, w23, w11
    rev32 v12.8h, v12.8h
    ror  w24, w24, #16
    rev32 v13.8h, v13.8h
    ror  w21, w21, #16
    rev32 v14.8h, v14.8h
    ror  w22, w22, #16
    add  v10.4s, v10.4s, v15.4s
    ror  w23, w23, #16
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  w19, w19, w24
    add  v9.4s, v9.4s, v14.4s
    add  w20, w20, w21
    eor  v25.16b, v5.16b, v10.16b
    add  w16, w16, w22
    eor  v26.16b, v6.16b, v11.16b
    add  w17, w17, w23
    eor  v27.16b, v7.16b, v8.16b
    eor  w13, w13, w19
    eor  v28.16b, v4.16b, v9.16b
    eor  w14, w14, w20
    shl  v5.4s, v25.4s, #12
    shl  v6.4s, v26.4s, #12
    eor  w15, w15, w16
    shl  v7.4s, v27.4s, #12
    eor  w12, w12, w17
    shl  v4.4s, v28.4s, #12
    ror  w13, w13, #20
    sri  v5.4s, v25.4s, #20
    ror  w14, w14, #20
    sri  v6.4s, v26.4s, #20
    ror  w15, w15, #20
    sri  v7.4s, v27.4s, #20
    ror  w12, w12, #20
    sri  v4.4s, v28.4s, #20
    add  v0.4s, v0.4s, v5.4s
    add  w8, w8, w13
    add  v1.4s, v1.4s, v6.4s
    add  w9, w9, w14
    add  v2.4s, v2.4s, v7.4s
    add  w10, w10, w15
    add  v3.4s, v3.4s, v4.4s
    add  w11, w11, w12
    eor  v15.16b, v15.16b, v0.16b
    eor  w24, w24, w8
    eor  v12.16b, v12.16b, v1.16b
    eor  w21, w21, w9
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    eor  w22, w22, w10
    tbl  v15.16b, {v15.16b}, v24.16b
    eor  w23, w23, w11
    tbl  v12.16b, {v12.16b}, v24.16b
    ror  w24, w24, #24
    tbl  v13.16b, {v13.16b}, v24.16b
    ror  w21, w21, #24
    tbl  v14.16b, {v14.16b}, v24.16b
    ror  w22, w22, #24
    add  v10.4s, v10.4s, v15.4s
    ror  w23, w23, #24
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  w19, w19, w24
    add  v9.4s, v9.4s, v14.4s
    add  w20, w20, w21
    eor  v25.16b, v5.16b, v10.16b
    add  w16, w16, w22
    eor  v26.16b, v6.16b, v11.16b
    add  w17, w17, w23
    eor  v27.16b, v7.16b, v8.16b
    eor  w13, w13, w19
    eor  v28.16b, v4.16b, v9.16b
    eor  w14, w14, w20
    shl  v5.4s, v25.4s, #7
    shl  v6.4s, v26.4s, #7
    eor  w15, w15, w16
    shl  v7.4s, v27.4s, #7
    eor  w12, w12, w17
    shl  v4.4s, v28.4s, #7
    ror  w13, w13, #25
    sri  v5.4s, v25.4s, #25
    ror  w14, w14, #25
    sri  v6.4s, v26.4s, #25
    ror  w15, w15, #25
    sri  v7.4s, v27.4s, #25
    ror  w12, w12, #25
    sri  v4.4s, v28.4s, #25
    subs w7, w7, #1
    b.ne .Lturkey_chacha20_ks_5blks_neon_asm_r
    ins  v21.s[0], w8
    ins  v21.s[1], w9
    ins  v21.s[2], w10
    ins  v21.s[3], w11
    ins  v22.s[0], w12
    ins  v22.s[1], w13
    ins  v22.s[2], w14
    ins  v22.s[3], w15
    ins  v23.s[0], w16
    ins  v23.s[1], w17
    ins  v23.s[2], w19
    ins  v23.s[3], w20
    ins  v25.s[0], w21
    ins  v25.s[1], w22
    ins  v25.s[2], w23
    ins  v25.s[3], w24
    add  v21.4s, v21.4s, v16.4s
    add  v22.4s, v22.4s, v17.4s
    add  v23.4s, v23.4s, v18.4s
    add  w7, w2, #4
    mov  v26.16b, v19.16b
    ins  v26.s[0], w7
    add  v25.4s, v25.4s, v26.4s
    stp  q21, q22, [x0, #256]
    stp  q23, q25, [x0, #288]
    add  v12.4s, v12.4s, v20.4s
    ROW_FEED_4V 0, 1, 2, 3, 16
    ROW_STORE_4V 0, 1, 2, 3, x0, 0
    ROW_FEED_4V 4, 5, 6, 7, 17
    ROW_STORE_4V 4, 5, 6, 7, x0, 16
    ROW_FEED_4V 8, 9, 10, 11, 18
    ROW_STORE_4V 8, 9, 10, 11, x0, 32
    ROW_FEED_4V 12, 13, 14, 15, 19
    ROW_STORE_4V 12, 13, 14, 15, x0, 48
    ldp  x23, x24, [sp, #96]
    ldp  x21, x22, [sp, #80]
    ldp  x19, x20, [sp, #64]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    add  sp, sp, #112
    ret
TURKEY_ASM_END turkey_chacha20_ks_5blks_neon_asm

/*
 * Body shared by the two 8-block functions, which differ only in the instruction order of the
 * double round (dround).
 */
.macro XOR_8BLKS_FUNC name, dround
TURKEY_ASM_FUNC \name
    cbz  x2, .L\name\()_ret
    sub  sp, sp, #208
    SAVE_CALLEE_REGS
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_sigma
    ldr  q0, [x9]
    ldp  q1, q2, [x3]
    ldr  w9,  [x5, #0]
    ldp  w10, w11, [x5, #4]
    stp  q0, q1, [sp, #144]
    str  q2,     [sp, #176]
    stp  wzr, w9, [sp, #192]
    stp  w10, w11, [sp, #200]
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_rotl8
    ldr  q24, [x9]
    mov  x25, x0
    mov  x26, x1
    mov  x27, x2
    mov  w28, w4
.p2align 4
.L\name\()_chunk:
    ldp  q28, q29, [sp, #144]
    ldp  q30, q31, [sp, #176]
    dup  v0.4s,  v28.s[0]
    dup  v1.4s,  v28.s[1]
    dup  v2.4s,  v28.s[2]
    dup  v3.4s,  v28.s[3]
    dup  v4.4s,  v29.s[0]
    dup  v5.4s,  v29.s[1]
    dup  v6.4s,  v29.s[2]
    dup  v7.4s,  v29.s[3]
    dup  v8.4s,  v30.s[0]
    dup  v9.4s,  v30.s[1]
    dup  v10.4s, v30.s[2]
    dup  v11.4s, v30.s[3]
    dup  v12.4s, w28
    dup  v13.4s, v31.s[1]
    dup  v14.4s, v31.s[2]
    dup  v15.4s, v31.s[3]
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_cinc
    ldr  q28, [x9]
    add  v12.4s, v12.4s, v28.4s
    ldp  q16, q17, [sp, #144]
    ldp  q18, q19, [sp, #176]
    mov  v20.16b, v16.16b
    mov  v21.16b, v17.16b
    mov  v22.16b, v18.16b
    mov  v23.16b, v19.16b
    add  w9,  w28, #4
    add  w10, w28, #5
    mov  v19.s[0], w9
    mov  v23.s[0], w10
    LOAD_1G_STATE
    add  w21, w28, #6
    ldr  w22, [sp, #196]
    ldp  w23, w24, [sp, #200]
    mov  w0, #5
.p2align 4
.L\name\()_r0:
    \dround
    subs w0, w0, #1
    b.ne .L\name\()_r0
    FEED_1G w1, w2
    FEED_1G_CTR w28, 6, w1, w2
    cbz  x26, .L\name\()_gks0
    XOR_1G x26, x3, 384
.L\name\()_gks0:
    STORE_1G x25, 384
    LOAD_1G_STATE
    add  w21, w28, #7
    ldr  w22, [sp, #196]
    ldp  w23, w24, [sp, #200]
    mov  w0, #5
.p2align 4
.L\name\()_r1:
    \dround
    subs w0, w0, #1
    b.ne .L\name\()_r1
    FEED_1G w1, w2
    FEED_1G_CTR w28, 7, w1, w2
    cbz  x26, .L\name\()_gks1
    XOR_1G x26, x3, 448
.L\name\()_gks1:
    STORE_1G x25, 448
    cbz  x26, .L\name\()_vks
    FEED_1H 16, 17, 18, 19, w28, 4
    XOR_STORE_1H 16, 17, 18, 19, x25, x26, 256
    FEED_1H 20, 21, 22, 23, w28, 5
    XOR_STORE_1H 20, 21, 22, 23, x25, x26, 320
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_cinc
    ldr  q25, [x9]
    add  v12.4s, v12.4s, v25.4s
    ROW_FEED_4V_MEM 0, 1, 2, 3, 144
    ROW_XOR_STORE_4V 0, 1, 2, 3, x25, x26, 0
    ROW_FEED_4V_MEM 4, 5, 6, 7, 160
    ROW_XOR_STORE_4V 4, 5, 6, 7, x25, x26, 16
    ROW_FEED_4V_MEM 8, 9, 10, 11, 176
    ROW_XOR_STORE_4V 8, 9, 10, 11, x25, x26, 32
    ROW_FEED_4V_CTR 12, 13, 14, 15, 192, w28
    ROW_XOR_STORE_4V 12, 13, 14, 15, x25, x26, 48
    add  x26, x26, #512
    b    .L\name\()_next
.L\name\()_vks:
    FEED_1H 16, 17, 18, 19, w28, 4
    stp  q25, q26, [x25, #256]
    stp  q27, q28, [x25, #288]
    FEED_1H 20, 21, 22, 23, w28, 5
    stp  q25, q26, [x25, #320]
    stp  q27, q28, [x25, #352]
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_cinc
    ldr  q25, [x9]
    add  v12.4s, v12.4s, v25.4s
    ROW_FEED_4V_MEM 0, 1, 2, 3, 144
    ROW_STORE_4V 0, 1, 2, 3, x25, 0
    ROW_FEED_4V_MEM 4, 5, 6, 7, 160
    ROW_STORE_4V 4, 5, 6, 7, x25, 16
    ROW_FEED_4V_MEM 8, 9, 10, 11, 176
    ROW_STORE_4V 8, 9, 10, 11, x25, 32
    ROW_FEED_4V_CTR 12, 13, 14, 15, 192, w28
    ROW_STORE_4V 12, 13, 14, 15, x25, 48
.L\name\()_next:
    add  x25, x25, #512
    add  w28, w28, #8
    subs x27, x27, #1
    b.ne .L\name\()_chunk
    stp  xzr, xzr, [sp, #144]
    stp  xzr, xzr, [sp, #160]
    stp  xzr, xzr, [sp, #176]
    stp  xzr, xzr, [sp, #192]
    RESTORE_CALLEE_REGS
    add  sp, sp, #208
.L\name\()_ret:
    ret
TURKEY_ASM_END \name
.endm

/*
 * void turkey_chacha20_xor_8blks_neon_asm(
 *     uint8_t *out, const uint8_t *in, size_t nchunks8,
 *     const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12]
 * )
 * 8 blocks (512 B) per iteration: 6 NEON (4 vertical + 2 horizontal) and 2 scalar. Scheduled
 * for the two NEON pipes of Cortex-A76 and Cortex-A55.
 * in == NULL stores raw keystream. Wipes state[0..15] on the stack.
 */
XOR_8BLKS_FUNC turkey_chacha20_xor_8blks_neon_asm, DROUND_4V2H1G_STAGGERED

/*
 * void turkey_chacha20_xor_8blks_neon_wide_asm(
 *     uint8_t *out, const uint8_t *in, size_t nchunks8,
 *     const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12]
 * )
 * Same split as turkey_chacha20_xor_8blks_neon_asm, scheduled for wide cores (Oryon, Apple).
 * in == NULL stores raw keystream. Wipes state[0..15] on the stack.
 */
XOR_8BLKS_FUNC turkey_chacha20_xor_8blks_neon_wide_asm, DROUND_4V2H1G_FLAT

/*
 * void turkey_chacha20_seal_stitch_neon_asm(const turkey_arm64_stitch_args_t *a)
 * ChaCha20 (6 NEON + 1 scalar block, 448 B per iteration) interleaved with Poly1305 over the
 * previous 448 B of ciphertext.
 * a->prev_ct == NULL skips Poly1305 on chunk 0; a->pt == NULL stores raw keystream.
 * Wipes state[0..15] and h[0..2] on the stack.
 */
TURKEY_ASM_FUNC turkey_chacha20_seal_stitch_neon_asm
    ldr  x2, [x0, #16]
    cbz  x2, .Lturkey_chacha20_seal_stitch_neon_asm_ret
    sub  sp, sp, #240
    SAVE_CALLEE_REGS
    ldr  x7,  [x0, #24]
    ldr  x8,  [x0, #32]
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_sigma
    ldr  q0, [x9]
    ldp  q1, q2, [x7]
    ldr  w9,  [x8, #0]
    ldp  w10, w11, [x8, #4]
    stp  q0, q1, [sp, #144]
    str  q2,     [sp, #176]
    stp  wzr, w9, [sp, #192]
    stp  w10, w11, [sp, #200]
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_rotl8
    ldr  q24, [x9]
    ldr  x5,  [x0, #40]
    ldr  x6,  [x0, #48]
    ldr  x3,  [x0, #56]
    ldr  w4,  [x0, #64]
    ldp  x25, x26, [x5, #0]
    ldr  x27,      [x5, #16]
    stp  x25, x26, [sp, #208]
    stp  x27, x5,  [sp, #224]
    ldp  x0,  x1,  [x0, #0]
.p2align 4
.Lturkey_chacha20_seal_stitch_neon_asm_chunk:
    ldp  q28, q29, [sp, #144]
    ldp  q30, q31, [sp, #176]
    dup  v0.4s,  v28.s[0]
    dup  v1.4s,  v28.s[1]
    dup  v2.4s,  v28.s[2]
    dup  v3.4s,  v28.s[3]
    dup  v4.4s,  v29.s[0]
    dup  v5.4s,  v29.s[1]
    dup  v6.4s,  v29.s[2]
    dup  v7.4s,  v29.s[3]
    dup  v8.4s,  v30.s[0]
    dup  v9.4s,  v30.s[1]
    dup  v10.4s, v30.s[2]
    dup  v11.4s, v30.s[3]
    dup  v12.4s, w4
    dup  v13.4s, v31.s[1]
    dup  v14.4s, v31.s[2]
    dup  v15.4s, v31.s[3]
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_cinc
    ldr  q28, [x9]
    add  v12.4s, v12.4s, v28.4s
    ldp  q16, q17, [sp, #144]
    ldp  q18, q19, [sp, #176]
    mov  v20.16b, v16.16b
    mov  v21.16b, v17.16b
    mov  v22.16b, v18.16b
    mov  v23.16b, v19.16b
    add  w9,  w4,  #4
    add  w10, w4,  #5
    mov  v19.s[0], w9
    mov  v23.s[0], w10
    LOAD_1G_STATE
    add  w21, w4,  #6
    ldr  w22, [sp, #196]
    ldp  w23, w24, [sp, #200]
    mov  w28, #5
.p2align 4
.Lturkey_chacha20_seal_stitch_neon_asm_rg:
    DROUND_4V2H1G_FLAT
    subs w28, w28, #1
    b.ne .Lturkey_chacha20_seal_stitch_neon_asm_rg
    FEED_1G w5, w7
    FEED_1G_CTR w4, 6, w5, w7
    cbz  x1, .Lturkey_chacha20_seal_stitch_neon_asm_gks
    XOR_1G x1, x5, 384
.Lturkey_chacha20_seal_stitch_neon_asm_gks:
    STORE_1G x0, 384
    cbz  x3, .Lturkey_chacha20_seal_stitch_neon_asm_plain5
    ldp  x25, x26, [sp, #208]
    ldr  x27,      [sp, #224]
    mov  x17, #1
    mov  w28, #3
.p2align 4
.Lturkey_chacha20_seal_stitch_neon_asm_rp1:
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
    ldp  x13, x14, [x3, #48]
    ldp  x15, x16, [x6, #0]
    mul   x8,  x13, x15
    umulh x9,  x13, x15
    mul   x19, x13, x16
    umulh x10, x13, x16
    mul   x20, x14, x15
    umulh x21, x14, x15
    eor  v12.16b, v12.16b, v0.16b
    eor  v13.16b, v13.16b, v1.16b
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    mul   x22, x14, x16
    umulh x11, x14, x16
    adds  x9,  x9,  x19
    adcs  x10, x10, x22
    adc   x11, x11, xzr
    rev32 v12.8h, v12.8h
    rev32 v13.8h, v13.8h
    rev32 v14.8h, v14.8h
    rev32 v15.8h, v15.8h
    rev32 v19.8h, v19.8h
    rev32 v23.8h, v23.8h
    adds  x9,  x9,  x20
    adcs  x10, x10, x21
    adc   x11, x11, xzr
    adds  x10, x10, x15
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
    adcs  x11, x11, x16
    adc   x12, xzr, xzr
    ldp  x13, x14, [x3, #32]
    ldp  x15, x16, [x6, #32]
    eor  v25.16b, v4.16b, v8.16b
    eor  v26.16b, v5.16b, v9.16b
    eor  v27.16b, v6.16b, v10.16b
    eor  v28.16b, v7.16b, v11.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    ldr  x23,      [x6, #48]
    mul   x19, x13, x15
    umulh x20, x13, x15
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    shl  v4.4s, v25.4s, #12
    shl  v5.4s, v26.4s, #12
    shl  v6.4s, v27.4s, #12
    shl  v7.4s, v28.4s, #12
    shl  v17.4s, v29.4s, #12
    shl  v21.4s, v30.4s, #12
    adcs  x9,  x9,  x20
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    sri  v4.4s, v25.4s, #20
    sri  v5.4s, v26.4s, #20
    sri  v6.4s, v27.4s, #20
    sri  v7.4s, v28.4s, #20
    sri  v17.4s, v29.4s, #20
    sri  v21.4s, v30.4s, #20
    mul   x19, x13, x16
    umulh x20, x13, x16
    mul   x21, x14, x23
    umulh x22, x14, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
    adc   x12, x12, x22
    mul   x19, x14, x15
    umulh x20, x14, x15
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    eor  v12.16b, v12.16b, v0.16b
    eor  v13.16b, v13.16b, v1.16b
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    adcs  x11, x11, x16
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    tbl  v12.16b, {v12.16b}, v24.16b
    tbl  v13.16b, {v13.16b}, v24.16b
    tbl  v14.16b, {v14.16b}, v24.16b
    tbl  v15.16b, {v15.16b}, v24.16b
    tbl  v19.16b, {v19.16b}, v24.16b
    tbl  v23.16b, {v23.16b}, v24.16b
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    adcs  x11, x11, xzr
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #16]
    ldp  x15, x16, [x6, #64]
    ldr  x23,      [x6, #80]
    eor  v25.16b, v4.16b, v8.16b
    eor  v26.16b, v5.16b, v9.16b
    eor  v27.16b, v6.16b, v10.16b
    eor  v28.16b, v7.16b, v11.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    mul   x19, x13, x15
    umulh x20, x13, x15
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    shl  v4.4s, v25.4s, #7
    shl  v5.4s, v26.4s, #7
    shl  v6.4s, v27.4s, #7
    shl  v7.4s, v28.4s, #7
    shl  v17.4s, v29.4s, #7
    shl  v21.4s, v30.4s, #7
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    mul   x19, x13, x16
    umulh x20, x13, x16
    mul   x21, x14, x23
    umulh x22, x14, x23
    sri  v4.4s, v25.4s, #25
    sri  v5.4s, v26.4s, #25
    sri  v6.4s, v27.4s, #25
    sri  v7.4s, v28.4s, #25
    sri  v17.4s, v29.4s, #25
    sri  v21.4s, v30.4s, #25
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    ext  v17.16b, v17.16b, v17.16b, #4
    ext  v18.16b, v18.16b, v18.16b, #8
    ext  v19.16b, v19.16b, v19.16b, #12
    ext  v21.16b, v21.16b, v21.16b, #4
    ext  v22.16b, v22.16b, v22.16b, #8
    ext  v23.16b, v23.16b, v23.16b, #12
    mul   x19, x14, x15
    umulh x20, x14, x15
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x16
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    adcs  x11, x11, x20
    eor  v15.16b, v15.16b, v0.16b
    eor  v12.16b, v12.16b, v1.16b
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    adc   x12, x12, xzr
    adds  x10, x10, x15
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    rev32 v15.8h, v15.8h
    rev32 v12.8h, v12.8h
    rev32 v13.8h, v13.8h
    rev32 v14.8h, v14.8h
    rev32 v19.8h, v19.8h
    rev32 v23.8h, v23.8h
    ldp  x13, x14, [x3, #0]
    add  x3, x3, #64
    ldp  x15, x16, [x6, #96]
    ldr  x23, [x6, #112]
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
    adds  x25, x25, x13
    adcs  x26, x26, x14
    adc   x27, x27, x17
    mul   x19, x25, x15
    umulh x20, x25, x15
    mul   x21, x26, x16
    umulh x22, x26, x16
    eor  v25.16b, v5.16b, v10.16b
    eor  v26.16b, v6.16b, v11.16b
    eor  v27.16b, v7.16b, v8.16b
    eor  v28.16b, v4.16b, v9.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    shl  v5.4s, v25.4s, #12
    shl  v6.4s, v26.4s, #12
    shl  v7.4s, v27.4s, #12
    shl  v4.4s, v28.4s, #12
    shl  v17.4s, v29.4s, #12
    shl  v21.4s, v30.4s, #12
    adc   x12, x12, xzr
    mul   x19, x25, x16
    umulh x20, x25, x16
    mul   x21, x27, x16
    umulh x22, x27, x16
    adds  x9,  x9,  x19
    sri  v5.4s, v25.4s, #20
    sri  v6.4s, v26.4s, #20
    sri  v7.4s, v27.4s, #20
    sri  v4.4s, v28.4s, #20
    sri  v17.4s, v29.4s, #20
    sri  v21.4s, v30.4s, #20
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x26, x15
    umulh x20, x26, x15
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
    mul   x21, x26, x23
    umulh x22, x26, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    eor  v15.16b, v15.16b, v0.16b
    eor  v12.16b, v12.16b, v1.16b
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    adc   x12, x12, x22
    mul   x19, x27, x15
    umulh x20, x27, x15
    madd  x12, x27, x23, x12
    adds  x10, x10, x19
    tbl  v15.16b, {v15.16b}, v24.16b
    tbl  v12.16b, {v12.16b}, v24.16b
    tbl  v13.16b, {v13.16b}, v24.16b
    tbl  v14.16b, {v14.16b}, v24.16b
    tbl  v19.16b, {v19.16b}, v24.16b
    tbl  v23.16b, {v23.16b}, v24.16b
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    mul   x19, x25, x23
    umulh x20, x25, x23
    adds  x10, x10, x19
    adcs  x11, x11, x20
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    eor  v25.16b, v5.16b, v10.16b
    eor  v26.16b, v6.16b, v11.16b
    eor  v27.16b, v7.16b, v8.16b
    eor  v28.16b, v4.16b, v9.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    lsl   x19, x13, #2
    extr  x20, x14, x13, #62
    extr  x21, x15, x14, #62
    adds  x19, x19, x13
    shl  v5.4s, v25.4s, #7
    shl  v6.4s, v26.4s, #7
    shl  v7.4s, v27.4s, #7
    shl  v4.4s, v28.4s, #7
    shl  v17.4s, v29.4s, #7
    shl  v21.4s, v30.4s, #7
    adcs  x20, x20, x14
    adc   x21, x21, x15
    and   x27, x10, #3
    adds  x25, x8,  x19
    sri  v5.4s, v25.4s, #25
    sri  v6.4s, v26.4s, #25
    sri  v7.4s, v27.4s, #25
    sri  v4.4s, v28.4s, #25
    sri  v17.4s, v29.4s, #25
    sri  v21.4s, v30.4s, #25
    adcs  x26, x9,  x20
    adc   x27, x27, x21
    and   x19, x27, #-4
    add   x19, x19, x27, lsr #2
    ext  v17.16b, v17.16b, v17.16b, #12
    ext  v18.16b, v18.16b, v18.16b, #8
    ext  v19.16b, v19.16b, v19.16b, #4
    ext  v21.16b, v21.16b, v21.16b, #12
    ext  v22.16b, v22.16b, v22.16b, #8
    ext  v23.16b, v23.16b, v23.16b, #4
    and   x27, x27, #3
    adds  x25, x25, x19
    adcs  x26, x26, xzr
    adc   x27, x27, xzr
    subs w28, w28, #1
    b.ne .Lturkey_chacha20_seal_stitch_neon_asm_rp1
    mov  w28, #2
.p2align 4
.Lturkey_chacha20_seal_stitch_neon_asm_rp2:
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
    ldp  x13, x14, [x3, #48]
    ldp  x15, x16, [x6, #0]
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
    eor  v12.16b, v12.16b, v0.16b
    eor  v13.16b, v13.16b, v1.16b
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    adds  x9,  x9,  x20
    adcs  x10, x10, x21
    adc   x11, x11, xzr
    adds  x10, x10, x15
    adcs  x11, x11, x16
    adc   x12, xzr, xzr
    ldp  x13, x14, [x3, #32]
    ldp  x15, x16, [x6, #32]
    rev32 v12.8h, v12.8h
    rev32 v13.8h, v13.8h
    rev32 v14.8h, v14.8h
    rev32 v15.8h, v15.8h
    rev32 v19.8h, v19.8h
    rev32 v23.8h, v23.8h
    ldr  x23,      [x6, #48]
    mul   x19, x13, x15
    umulh x20, x13, x15
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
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
    eor  v25.16b, v4.16b, v8.16b
    eor  v26.16b, v5.16b, v9.16b
    eor  v27.16b, v6.16b, v10.16b
    eor  v28.16b, v7.16b, v11.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    adcs  x11, x11, x16
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    adcs  x11, x11, xzr
    shl  v4.4s, v25.4s, #12
    shl  v5.4s, v26.4s, #12
    shl  v6.4s, v27.4s, #12
    shl  v7.4s, v28.4s, #12
    shl  v17.4s, v29.4s, #12
    shl  v21.4s, v30.4s, #12
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #16]
    ldp  x15, x16, [x6, #64]
    ldr  x23,      [x6, #80]
    mul   x19, x13, x15
    umulh x20, x13, x15
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    sri  v4.4s, v25.4s, #20
    sri  v5.4s, v26.4s, #20
    sri  v6.4s, v27.4s, #20
    sri  v7.4s, v28.4s, #20
    sri  v17.4s, v29.4s, #20
    sri  v21.4s, v30.4s, #20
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
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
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
    eor  v12.16b, v12.16b, v0.16b
    eor  v13.16b, v13.16b, v1.16b
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    adc   x12, x12, xzr
    adds  x10, x10, x15
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #0]
    add  x3, x3, #64
    ldp  x15, x16, [x6, #96]
    ldr  x23, [x6, #112]
    tbl  v12.16b, {v12.16b}, v24.16b
    tbl  v13.16b, {v13.16b}, v24.16b
    tbl  v14.16b, {v14.16b}, v24.16b
    tbl  v15.16b, {v15.16b}, v24.16b
    tbl  v19.16b, {v19.16b}, v24.16b
    tbl  v23.16b, {v23.16b}, v24.16b
    adds  x25, x25, x13
    adcs  x26, x26, x14
    adc   x27, x27, x17
    mul   x19, x25, x15
    umulh x20, x25, x15
    mul   x21, x26, x16
    umulh x22, x26, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
    adc   x12, x12, xzr
    mul   x19, x25, x16
    umulh x20, x25, x16
    mul   x21, x27, x16
    umulh x22, x27, x16
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x26, x15
    umulh x20, x26, x15
    eor  v25.16b, v4.16b, v8.16b
    eor  v26.16b, v5.16b, v9.16b
    eor  v27.16b, v6.16b, v10.16b
    eor  v28.16b, v7.16b, v11.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    mul   x21, x26, x23
    umulh x22, x26, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x27, x15
    umulh x20, x27, x15
    madd  x12, x27, x23, x12
    adds  x10, x10, x19
    shl  v4.4s, v25.4s, #7
    shl  v5.4s, v26.4s, #7
    shl  v6.4s, v27.4s, #7
    shl  v7.4s, v28.4s, #7
    shl  v17.4s, v29.4s, #7
    shl  v21.4s, v30.4s, #7
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    mul   x19, x25, x23
    umulh x20, x25, x23
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    sri  v4.4s, v25.4s, #25
    sri  v5.4s, v26.4s, #25
    sri  v6.4s, v27.4s, #25
    sri  v7.4s, v28.4s, #25
    sri  v17.4s, v29.4s, #25
    sri  v21.4s, v30.4s, #25
    lsl   x19, x13, #2
    extr  x20, x14, x13, #62
    extr  x21, x15, x14, #62
    adds  x19, x19, x13
    adcs  x20, x20, x14
    adc   x21, x21, x15
    and   x27, x10, #3
    adds  x25, x8,  x19
    ext  v17.16b, v17.16b, v17.16b, #4
    ext  v18.16b, v18.16b, v18.16b, #8
    ext  v19.16b, v19.16b, v19.16b, #12
    ext  v21.16b, v21.16b, v21.16b, #4
    ext  v22.16b, v22.16b, v22.16b, #8
    ext  v23.16b, v23.16b, v23.16b, #12
    adcs  x26, x9,  x20
    adc   x27, x27, x21
    and   x19, x27, #-4
    add   x19, x19, x27, lsr #2
    and   x27, x27, #3
    adds  x25, x25, x19
    adcs  x26, x26, xzr
    adc   x27, x27, xzr
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
    ldp  x13, x14, [x3, #48]
    ldp  x15, x16, [x6, #0]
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
    eor  v15.16b, v15.16b, v0.16b
    eor  v12.16b, v12.16b, v1.16b
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    adds  x9,  x9,  x20
    adcs  x10, x10, x21
    adc   x11, x11, xzr
    adds  x10, x10, x15
    adcs  x11, x11, x16
    adc   x12, xzr, xzr
    ldp  x13, x14, [x3, #32]
    ldp  x15, x16, [x6, #32]
    rev32 v15.8h, v15.8h
    rev32 v12.8h, v12.8h
    rev32 v13.8h, v13.8h
    rev32 v14.8h, v14.8h
    rev32 v19.8h, v19.8h
    rev32 v23.8h, v23.8h
    ldr  x23,      [x6, #48]
    mul   x19, x13, x15
    umulh x20, x13, x15
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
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
    eor  v25.16b, v5.16b, v10.16b
    eor  v26.16b, v6.16b, v11.16b
    eor  v27.16b, v7.16b, v8.16b
    eor  v28.16b, v4.16b, v9.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    adcs  x11, x11, x16
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    adcs  x11, x11, xzr
    shl  v5.4s, v25.4s, #12
    shl  v6.4s, v26.4s, #12
    shl  v7.4s, v27.4s, #12
    shl  v4.4s, v28.4s, #12
    shl  v17.4s, v29.4s, #12
    shl  v21.4s, v30.4s, #12
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #16]
    ldp  x15, x16, [x6, #64]
    ldr  x23,      [x6, #80]
    mul   x19, x13, x15
    umulh x20, x13, x15
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    sri  v5.4s, v25.4s, #20
    sri  v6.4s, v26.4s, #20
    sri  v7.4s, v27.4s, #20
    sri  v4.4s, v28.4s, #20
    sri  v17.4s, v29.4s, #20
    sri  v21.4s, v30.4s, #20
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
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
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
    eor  v15.16b, v15.16b, v0.16b
    eor  v12.16b, v12.16b, v1.16b
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    adc   x12, x12, xzr
    adds  x10, x10, x15
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #0]
    add  x3, x3, #64
    ldp  x15, x16, [x6, #96]
    ldr  x23, [x6, #112]
    tbl  v15.16b, {v15.16b}, v24.16b
    tbl  v12.16b, {v12.16b}, v24.16b
    tbl  v13.16b, {v13.16b}, v24.16b
    tbl  v14.16b, {v14.16b}, v24.16b
    tbl  v19.16b, {v19.16b}, v24.16b
    tbl  v23.16b, {v23.16b}, v24.16b
    adds  x25, x25, x13
    adcs  x26, x26, x14
    adc   x27, x27, x17
    mul   x19, x25, x15
    umulh x20, x25, x15
    mul   x21, x26, x16
    umulh x22, x26, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
    adc   x12, x12, xzr
    mul   x19, x25, x16
    umulh x20, x25, x16
    mul   x21, x27, x16
    umulh x22, x27, x16
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x26, x15
    umulh x20, x26, x15
    eor  v25.16b, v5.16b, v10.16b
    eor  v26.16b, v6.16b, v11.16b
    eor  v27.16b, v7.16b, v8.16b
    eor  v28.16b, v4.16b, v9.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    mul   x21, x26, x23
    umulh x22, x26, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x27, x15
    umulh x20, x27, x15
    madd  x12, x27, x23, x12
    adds  x10, x10, x19
    shl  v5.4s, v25.4s, #7
    shl  v6.4s, v26.4s, #7
    shl  v7.4s, v27.4s, #7
    shl  v4.4s, v28.4s, #7
    shl  v17.4s, v29.4s, #7
    shl  v21.4s, v30.4s, #7
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    mul   x19, x25, x23
    umulh x20, x25, x23
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    sri  v5.4s, v25.4s, #25
    sri  v6.4s, v26.4s, #25
    sri  v7.4s, v27.4s, #25
    sri  v4.4s, v28.4s, #25
    sri  v17.4s, v29.4s, #25
    sri  v21.4s, v30.4s, #25
    lsl   x19, x13, #2
    extr  x20, x14, x13, #62
    extr  x21, x15, x14, #62
    adds  x19, x19, x13
    adcs  x20, x20, x14
    adc   x21, x21, x15
    and   x27, x10, #3
    adds  x25, x8,  x19
    ext  v17.16b, v17.16b, v17.16b, #12
    ext  v18.16b, v18.16b, v18.16b, #8
    ext  v19.16b, v19.16b, v19.16b, #4
    ext  v21.16b, v21.16b, v21.16b, #12
    ext  v22.16b, v22.16b, v22.16b, #8
    ext  v23.16b, v23.16b, v23.16b, #4
    adcs  x26, x9,  x20
    adc   x27, x27, x21
    and   x19, x27, #-4
    add   x19, x19, x27, lsr #2
    and   x27, x27, #3
    adds  x25, x25, x19
    adcs  x26, x26, xzr
    adc   x27, x27, xzr
    subs w28, w28, #1
    b.ne .Lturkey_chacha20_seal_stitch_neon_asm_rp2
    stp  x25, x26, [sp, #208]
    str  x27,      [sp, #224]
    b    .Lturkey_chacha20_seal_stitch_neon_asm_vout
.Lturkey_chacha20_seal_stitch_neon_asm_plain5:
    mov  x3, x0
    mov  w28, #5
.p2align 4
.Lturkey_chacha20_seal_stitch_neon_asm_rn:
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
    eor  v12.16b, v12.16b, v0.16b
    eor  v13.16b, v13.16b, v1.16b
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    rev32 v12.8h, v12.8h
    rev32 v13.8h, v13.8h
    rev32 v14.8h, v14.8h
    rev32 v15.8h, v15.8h
    rev32 v19.8h, v19.8h
    rev32 v23.8h, v23.8h
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
    eor  v25.16b, v4.16b, v8.16b
    eor  v26.16b, v5.16b, v9.16b
    eor  v27.16b, v6.16b, v10.16b
    eor  v28.16b, v7.16b, v11.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    shl  v4.4s, v25.4s, #12
    shl  v5.4s, v26.4s, #12
    shl  v6.4s, v27.4s, #12
    shl  v7.4s, v28.4s, #12
    shl  v17.4s, v29.4s, #12
    shl  v21.4s, v30.4s, #12
    sri  v4.4s, v25.4s, #20
    sri  v5.4s, v26.4s, #20
    sri  v6.4s, v27.4s, #20
    sri  v7.4s, v28.4s, #20
    sri  v17.4s, v29.4s, #20
    sri  v21.4s, v30.4s, #20
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
    eor  v12.16b, v12.16b, v0.16b
    eor  v13.16b, v13.16b, v1.16b
    eor  v14.16b, v14.16b, v2.16b
    eor  v15.16b, v15.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    tbl  v12.16b, {v12.16b}, v24.16b
    tbl  v13.16b, {v13.16b}, v24.16b
    tbl  v14.16b, {v14.16b}, v24.16b
    tbl  v15.16b, {v15.16b}, v24.16b
    tbl  v19.16b, {v19.16b}, v24.16b
    tbl  v23.16b, {v23.16b}, v24.16b
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
    eor  v25.16b, v4.16b, v8.16b
    eor  v26.16b, v5.16b, v9.16b
    eor  v27.16b, v6.16b, v10.16b
    eor  v28.16b, v7.16b, v11.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    shl  v4.4s, v25.4s, #7
    shl  v5.4s, v26.4s, #7
    shl  v6.4s, v27.4s, #7
    shl  v7.4s, v28.4s, #7
    shl  v17.4s, v29.4s, #7
    shl  v21.4s, v30.4s, #7
    sri  v4.4s, v25.4s, #25
    sri  v5.4s, v26.4s, #25
    sri  v6.4s, v27.4s, #25
    sri  v7.4s, v28.4s, #25
    sri  v17.4s, v29.4s, #25
    sri  v21.4s, v30.4s, #25
    ext  v17.16b, v17.16b, v17.16b, #4
    ext  v18.16b, v18.16b, v18.16b, #8
    ext  v19.16b, v19.16b, v19.16b, #12
    ext  v21.16b, v21.16b, v21.16b, #4
    ext  v22.16b, v22.16b, v22.16b, #8
    ext  v23.16b, v23.16b, v23.16b, #12
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
    eor  v15.16b, v15.16b, v0.16b
    eor  v12.16b, v12.16b, v1.16b
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    rev32 v15.8h, v15.8h
    rev32 v12.8h, v12.8h
    rev32 v13.8h, v13.8h
    rev32 v14.8h, v14.8h
    rev32 v19.8h, v19.8h
    rev32 v23.8h, v23.8h
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
    eor  v25.16b, v5.16b, v10.16b
    eor  v26.16b, v6.16b, v11.16b
    eor  v27.16b, v7.16b, v8.16b
    eor  v28.16b, v4.16b, v9.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    shl  v5.4s, v25.4s, #12
    shl  v6.4s, v26.4s, #12
    shl  v7.4s, v27.4s, #12
    shl  v4.4s, v28.4s, #12
    shl  v17.4s, v29.4s, #12
    shl  v21.4s, v30.4s, #12
    sri  v5.4s, v25.4s, #20
    sri  v6.4s, v26.4s, #20
    sri  v7.4s, v27.4s, #20
    sri  v4.4s, v28.4s, #20
    sri  v17.4s, v29.4s, #20
    sri  v21.4s, v30.4s, #20
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    add  v16.4s, v16.4s, v17.4s
    add  v20.4s, v20.4s, v21.4s
    eor  v15.16b, v15.16b, v0.16b
    eor  v12.16b, v12.16b, v1.16b
    eor  v13.16b, v13.16b, v2.16b
    eor  v14.16b, v14.16b, v3.16b
    eor  v19.16b, v19.16b, v16.16b
    eor  v23.16b, v23.16b, v20.16b
    tbl  v15.16b, {v15.16b}, v24.16b
    tbl  v12.16b, {v12.16b}, v24.16b
    tbl  v13.16b, {v13.16b}, v24.16b
    tbl  v14.16b, {v14.16b}, v24.16b
    tbl  v19.16b, {v19.16b}, v24.16b
    tbl  v23.16b, {v23.16b}, v24.16b
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    add  v18.4s, v18.4s, v19.4s
    add  v22.4s, v22.4s, v23.4s
    eor  v25.16b, v5.16b, v10.16b
    eor  v26.16b, v6.16b, v11.16b
    eor  v27.16b, v7.16b, v8.16b
    eor  v28.16b, v4.16b, v9.16b
    eor  v29.16b, v17.16b, v18.16b
    eor  v30.16b, v21.16b, v22.16b
    shl  v5.4s, v25.4s, #7
    shl  v6.4s, v26.4s, #7
    shl  v7.4s, v27.4s, #7
    shl  v4.4s, v28.4s, #7
    shl  v17.4s, v29.4s, #7
    shl  v21.4s, v30.4s, #7
    sri  v5.4s, v25.4s, #25
    sri  v6.4s, v26.4s, #25
    sri  v7.4s, v27.4s, #25
    sri  v4.4s, v28.4s, #25
    sri  v17.4s, v29.4s, #25
    sri  v21.4s, v30.4s, #25
    ext  v17.16b, v17.16b, v17.16b, #12
    ext  v18.16b, v18.16b, v18.16b, #8
    ext  v19.16b, v19.16b, v19.16b, #4
    ext  v21.16b, v21.16b, v21.16b, #12
    ext  v22.16b, v22.16b, v22.16b, #8
    ext  v23.16b, v23.16b, v23.16b, #4
    subs w28, w28, #1
    b.ne .Lturkey_chacha20_seal_stitch_neon_asm_rn
.Lturkey_chacha20_seal_stitch_neon_asm_vout:
    cbz  x1, .Lturkey_chacha20_seal_stitch_neon_asm_vks
    FEED_1H 16, 17, 18, 19, w4, 4
    XOR_STORE_1H 16, 17, 18, 19, x0, x1, 256
    FEED_1H 20, 21, 22, 23, w4, 5
    XOR_STORE_1H 20, 21, 22, 23, x0, x1, 320
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_cinc
    ldr  q25, [x9]
    add  v12.4s, v12.4s, v25.4s
    ROW_FEED_4V_MEM 0, 1, 2, 3, 144
    ROW_XOR_STORE_4V 0, 1, 2, 3, x0, x1, 0
    ROW_FEED_4V_MEM 4, 5, 6, 7, 160
    ROW_XOR_STORE_4V 4, 5, 6, 7, x0, x1, 16
    ROW_FEED_4V_MEM 8, 9, 10, 11, 176
    ROW_XOR_STORE_4V 8, 9, 10, 11, x0, x1, 32
    ROW_FEED_4V_CTR 12, 13, 14, 15, 192, w4
    ROW_XOR_STORE_4V 12, 13, 14, 15, x0, x1, 48
    add  x1, x1, #448
    b    .Lturkey_chacha20_seal_stitch_neon_asm_next
.Lturkey_chacha20_seal_stitch_neon_asm_vks:
    FEED_1H 16, 17, 18, 19, w4, 4
    stp  q25, q26, [x0, #256]
    stp  q27, q28, [x0, #288]
    FEED_1H 20, 21, 22, 23, w4, 5
    stp  q25, q26, [x0, #320]
    stp  q27, q28, [x0, #352]
    TURKEY_ASM_ADR_LOCAL x9, .Lccn_cinc
    ldr  q25, [x9]
    add  v12.4s, v12.4s, v25.4s
    ROW_FEED_4V_MEM 0, 1, 2, 3, 144
    ROW_STORE_4V 0, 1, 2, 3, x0, 0
    ROW_FEED_4V_MEM 4, 5, 6, 7, 160
    ROW_STORE_4V 4, 5, 6, 7, x0, 16
    ROW_FEED_4V_MEM 8, 9, 10, 11, 176
    ROW_STORE_4V 8, 9, 10, 11, x0, 32
    ROW_FEED_4V_CTR 12, 13, 14, 15, 192, w4
    ROW_STORE_4V 12, 13, 14, 15, x0, 48
.Lturkey_chacha20_seal_stitch_neon_asm_next:
    add  x0, x0, #448
    add  w4, w4, #7
    subs x2, x2, #1
    b.ne .Lturkey_chacha20_seal_stitch_neon_asm_chunk
    ldp  x25, x26, [sp, #208]
    ldp  x27, x5,  [sp, #224]
    stp  x25, x26, [x5, #0]
    str  x27,      [x5, #16]
    stp  xzr, xzr, [sp, #144]
    stp  xzr, xzr, [sp, #160]
    stp  xzr, xzr, [sp, #176]
    stp  xzr, xzr, [sp, #192]
    stp  xzr, xzr, [sp, #208]
    stp  xzr, xzr, [sp, #224]
    RESTORE_CALLEE_REGS
    add  sp, sp, #240
.Lturkey_chacha20_seal_stitch_neon_asm_ret:
    ret
TURKEY_ASM_END turkey_chacha20_seal_stitch_neon_asm

TURKEY_ASM_RODATA
.p2align 4
.Lccn_sigma:
    .word 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
.p2align 4
.Lccn_rotl8:
    .byte 3,0,1,2, 7,4,5,6, 11,8,9,10, 15,12,13,14
.p2align 4
.Lccn_cinc:
    .word 0, 1, 2, 3
.p2align 4
.Lccn_pclamp:
    .quad 0x0ffffffc0fffffff, 0x0ffffffc0ffffffc

TURKEY_ASM_NOTES
