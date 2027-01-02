/*
 * chacha20_sve2.S - ChaCha20 and interleaved ChaCha20-Poly1305 for AArch64 with SVE2 xar
 * (MIT OR Apache-2.0).
 *
 * Used only when TURKEY_CAP_ARM64_SVE2 is set. Stack scratch is wiped before return. "No secrets
 * on the stack" below means that the frame only holds the caller's registers.
 *
 * The interleaved rounds are one macro each on purpose. The order of their vector, scalar and
 * Poly1305 instructions is tuned per CPU type, so do not split them up or merge the variants.
 */

#include "arm64_asm_abi.inc"
#include "chacha20_arm64.inc"

    .arch armv8.2-a+sve2

/*
 * Double round over 8 vertical blocks (v0..v31) and 1 scalar block (w8..w17, w19..w24).
 * The order is tuned; do not reorder it.
 */
.macro DROUND_SVE_8V1G
    add  v0.4s, v0.4s, v4.4s
    add  w8, w8, w12
    add  v1.4s, v1.4s, v5.4s
    add  w9, w9, w13
    add  v2.4s, v2.4s, v6.4s
    add  w10, w10, w14
    add  v3.4s, v3.4s, v7.4s
    add  v16.4s, v16.4s, v20.4s
    add  w11, w11, w15
    add  v17.4s, v17.4s, v21.4s
    eor  w21, w21, w8
    add  v18.4s, v18.4s, v22.4s
    eor  w22, w22, w9
    add  v19.4s, v19.4s, v23.4s
    xar  z12.s, z12.s, z0.s, #16
    eor  w23, w23, w10
    xar  z13.s, z13.s, z1.s, #16
    eor  w24, w24, w11
    xar  z14.s, z14.s, z2.s, #16
    ror  w21, w21, #16
    xar  z15.s, z15.s, z3.s, #16
    xar  z28.s, z28.s, z16.s, #16
    ror  w22, w22, #16
    xar  z29.s, z29.s, z17.s, #16
    ror  w23, w23, #16
    xar  z30.s, z30.s, z18.s, #16
    ror  w24, w24, #16
    xar  z31.s, z31.s, z19.s, #16
    add  v8.4s, v8.4s, v12.4s
    add  w16, w16, w21
    add  v9.4s, v9.4s, v13.4s
    add  w17, w17, w22
    add  v10.4s, v10.4s, v14.4s
    add  w19, w19, w23
    add  v11.4s, v11.4s, v15.4s
    add  v24.4s, v24.4s, v28.4s
    add  w20, w20, w24
    add  v25.4s, v25.4s, v29.4s
    eor  w12, w12, w16
    add  v26.4s, v26.4s, v30.4s
    eor  w13, w13, w17
    add  v27.4s, v27.4s, v31.4s
    xar  z4.s, z4.s, z8.s, #20
    eor  w14, w14, w19
    xar  z5.s, z5.s, z9.s, #20
    eor  w15, w15, w20
    xar  z6.s, z6.s, z10.s, #20
    ror  w12, w12, #20
    xar  z7.s, z7.s, z11.s, #20
    xar  z20.s, z20.s, z24.s, #20
    ror  w13, w13, #20
    xar  z21.s, z21.s, z25.s, #20
    ror  w14, w14, #20
    xar  z22.s, z22.s, z26.s, #20
    ror  w15, w15, #20
    xar  z23.s, z23.s, z27.s, #20
    add  v0.4s, v0.4s, v4.4s
    add  w8, w8, w12
    add  v1.4s, v1.4s, v5.4s
    add  w9, w9, w13
    add  v2.4s, v2.4s, v6.4s
    add  w10, w10, w14
    add  v3.4s, v3.4s, v7.4s
    add  v16.4s, v16.4s, v20.4s
    add  w11, w11, w15
    add  v17.4s, v17.4s, v21.4s
    eor  w21, w21, w8
    add  v18.4s, v18.4s, v22.4s
    eor  w22, w22, w9
    add  v19.4s, v19.4s, v23.4s
    xar  z12.s, z12.s, z0.s, #24
    eor  w23, w23, w10
    xar  z13.s, z13.s, z1.s, #24
    eor  w24, w24, w11
    xar  z14.s, z14.s, z2.s, #24
    ror  w21, w21, #24
    xar  z15.s, z15.s, z3.s, #24
    xar  z28.s, z28.s, z16.s, #24
    ror  w22, w22, #24
    xar  z29.s, z29.s, z17.s, #24
    ror  w23, w23, #24
    xar  z30.s, z30.s, z18.s, #24
    ror  w24, w24, #24
    xar  z31.s, z31.s, z19.s, #24
    add  v8.4s, v8.4s, v12.4s
    add  w16, w16, w21
    add  v9.4s, v9.4s, v13.4s
    add  w17, w17, w22
    add  v10.4s, v10.4s, v14.4s
    add  w19, w19, w23
    add  v11.4s, v11.4s, v15.4s
    add  v24.4s, v24.4s, v28.4s
    add  w20, w20, w24
    add  v25.4s, v25.4s, v29.4s
    eor  w12, w12, w16
    add  v26.4s, v26.4s, v30.4s
    eor  w13, w13, w17
    add  v27.4s, v27.4s, v31.4s
    xar  z4.s, z4.s, z8.s, #25
    eor  w14, w14, w19
    xar  z5.s, z5.s, z9.s, #25
    eor  w15, w15, w20
    xar  z6.s, z6.s, z10.s, #25
    ror  w12, w12, #25
    xar  z7.s, z7.s, z11.s, #25
    xar  z20.s, z20.s, z24.s, #25
    ror  w13, w13, #25
    xar  z21.s, z21.s, z25.s, #25
    ror  w14, w14, #25
    xar  z22.s, z22.s, z26.s, #25
    ror  w15, w15, #25
    xar  z23.s, z23.s, z27.s, #25
    add  v0.4s, v0.4s, v5.4s
    add  w8, w8, w13
    add  v1.4s, v1.4s, v6.4s
    add  w9, w9, w14
    add  v2.4s, v2.4s, v7.4s
    add  w10, w10, w15
    add  v3.4s, v3.4s, v4.4s
    add  v16.4s, v16.4s, v21.4s
    add  w11, w11, w12
    add  v17.4s, v17.4s, v22.4s
    eor  w24, w24, w8
    add  v18.4s, v18.4s, v23.4s
    eor  w21, w21, w9
    add  v19.4s, v19.4s, v20.4s
    xar  z15.s, z15.s, z0.s, #16
    eor  w22, w22, w10
    xar  z12.s, z12.s, z1.s, #16
    eor  w23, w23, w11
    xar  z13.s, z13.s, z2.s, #16
    ror  w24, w24, #16
    xar  z14.s, z14.s, z3.s, #16
    xar  z31.s, z31.s, z16.s, #16
    ror  w21, w21, #16
    xar  z28.s, z28.s, z17.s, #16
    ror  w22, w22, #16
    xar  z29.s, z29.s, z18.s, #16
    ror  w23, w23, #16
    xar  z30.s, z30.s, z19.s, #16
    add  v10.4s, v10.4s, v15.4s
    add  w19, w19, w24
    add  v11.4s, v11.4s, v12.4s
    add  w20, w20, w21
    add  v8.4s, v8.4s, v13.4s
    add  w16, w16, w22
    add  v9.4s, v9.4s, v14.4s
    add  v26.4s, v26.4s, v31.4s
    add  w17, w17, w23
    add  v27.4s, v27.4s, v28.4s
    eor  w13, w13, w19
    add  v24.4s, v24.4s, v29.4s
    eor  w14, w14, w20
    add  v25.4s, v25.4s, v30.4s
    xar  z5.s, z5.s, z10.s, #20
    eor  w15, w15, w16
    xar  z6.s, z6.s, z11.s, #20
    eor  w12, w12, w17
    xar  z7.s, z7.s, z8.s, #20
    ror  w13, w13, #20
    xar  z4.s, z4.s, z9.s, #20
    xar  z21.s, z21.s, z26.s, #20
    ror  w14, w14, #20
    xar  z22.s, z22.s, z27.s, #20
    ror  w15, w15, #20
    xar  z23.s, z23.s, z24.s, #20
    ror  w12, w12, #20
    xar  z20.s, z20.s, z25.s, #20
    add  v0.4s, v0.4s, v5.4s
    add  w8, w8, w13
    add  v1.4s, v1.4s, v6.4s
    add  w9, w9, w14
    add  v2.4s, v2.4s, v7.4s
    add  w10, w10, w15
    add  v3.4s, v3.4s, v4.4s
    add  v16.4s, v16.4s, v21.4s
    add  w11, w11, w12
    add  v17.4s, v17.4s, v22.4s
    eor  w24, w24, w8
    add  v18.4s, v18.4s, v23.4s
    eor  w21, w21, w9
    add  v19.4s, v19.4s, v20.4s
    xar  z15.s, z15.s, z0.s, #24
    eor  w22, w22, w10
    xar  z12.s, z12.s, z1.s, #24
    eor  w23, w23, w11
    xar  z13.s, z13.s, z2.s, #24
    ror  w24, w24, #24
    xar  z14.s, z14.s, z3.s, #24
    xar  z31.s, z31.s, z16.s, #24
    ror  w21, w21, #24
    xar  z28.s, z28.s, z17.s, #24
    ror  w22, w22, #24
    xar  z29.s, z29.s, z18.s, #24
    ror  w23, w23, #24
    xar  z30.s, z30.s, z19.s, #24
    add  v10.4s, v10.4s, v15.4s
    add  w19, w19, w24
    add  v11.4s, v11.4s, v12.4s
    add  w20, w20, w21
    add  v8.4s, v8.4s, v13.4s
    add  w16, w16, w22
    add  v9.4s, v9.4s, v14.4s
    add  v26.4s, v26.4s, v31.4s
    add  w17, w17, w23
    add  v27.4s, v27.4s, v28.4s
    eor  w13, w13, w19
    add  v24.4s, v24.4s, v29.4s
    eor  w14, w14, w20
    add  v25.4s, v25.4s, v30.4s
    xar  z5.s, z5.s, z10.s, #25
    eor  w15, w15, w16
    xar  z6.s, z6.s, z11.s, #25
    eor  w12, w12, w17
    xar  z7.s, z7.s, z8.s, #25
    ror  w13, w13, #25
    xar  z4.s, z4.s, z9.s, #25
    xar  z21.s, z21.s, z26.s, #25
    ror  w14, w14, #25
    xar  z22.s, z22.s, z27.s, #25
    ror  w15, w15, #25
    xar  z23.s, z23.s, z24.s, #25
    ror  w12, w12, #25
    xar  z20.s, z20.s, z25.s, #25
.endm

/*
 * Double round over 4 vertical blocks (v0..v15) and 1 scalar block (w8..w17, w19..w24).
 * The order is tuned; do not reorder it.
 */
.macro DROUND_SVE_4V1G
    add  v0.4s, v0.4s, v4.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  v1.4s, v1.4s, v5.4s
    add  w10, w10, w14
    add  v2.4s, v2.4s, v6.4s
    add  w11, w11, w15
    eor  w21, w21, w8
    add  v3.4s, v3.4s, v7.4s
    eor  w22, w22, w9
    xar  z12.s, z12.s, z0.s, #16
    eor  w23, w23, w10
    eor  w24, w24, w11
    xar  z13.s, z13.s, z1.s, #16
    ror  w21, w21, #16
    xar  z14.s, z14.s, z2.s, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    xar  z15.s, z15.s, z3.s, #16
    ror  w24, w24, #16
    add  v8.4s, v8.4s, v12.4s
    add  w16, w16, w21
    add  w17, w17, w22
    add  v9.4s, v9.4s, v13.4s
    add  w19, w19, w23
    add  v10.4s, v10.4s, v14.4s
    add  w20, w20, w24
    eor  w12, w12, w16
    add  v11.4s, v11.4s, v15.4s
    eor  w13, w13, w17
    xar  z4.s, z4.s, z8.s, #20
    eor  w14, w14, w19
    eor  w15, w15, w20
    xar  z5.s, z5.s, z9.s, #20
    ror  w12, w12, #20
    xar  z6.s, z6.s, z10.s, #20
    ror  w13, w13, #20
    ror  w14, w14, #20
    xar  z7.s, z7.s, z11.s, #20
    ror  w15, w15, #20
    add  v0.4s, v0.4s, v4.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  v1.4s, v1.4s, v5.4s
    add  w10, w10, w14
    add  v2.4s, v2.4s, v6.4s
    add  w11, w11, w15
    eor  w21, w21, w8
    add  v3.4s, v3.4s, v7.4s
    eor  w22, w22, w9
    xar  z12.s, z12.s, z0.s, #24
    eor  w23, w23, w10
    eor  w24, w24, w11
    xar  z13.s, z13.s, z1.s, #24
    ror  w21, w21, #24
    xar  z14.s, z14.s, z2.s, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    xar  z15.s, z15.s, z3.s, #24
    ror  w24, w24, #24
    add  v8.4s, v8.4s, v12.4s
    add  w16, w16, w21
    add  w17, w17, w22
    add  v9.4s, v9.4s, v13.4s
    add  w19, w19, w23
    add  v10.4s, v10.4s, v14.4s
    add  w20, w20, w24
    eor  w12, w12, w16
    add  v11.4s, v11.4s, v15.4s
    eor  w13, w13, w17
    xar  z4.s, z4.s, z8.s, #25
    eor  w14, w14, w19
    eor  w15, w15, w20
    xar  z5.s, z5.s, z9.s, #25
    ror  w12, w12, #25
    xar  z6.s, z6.s, z10.s, #25
    ror  w13, w13, #25
    ror  w14, w14, #25
    xar  z7.s, z7.s, z11.s, #25
    ror  w15, w15, #25
    add  v0.4s, v0.4s, v5.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  v1.4s, v1.4s, v6.4s
    add  w10, w10, w15
    add  v2.4s, v2.4s, v7.4s
    add  w11, w11, w12
    eor  w24, w24, w8
    add  v3.4s, v3.4s, v4.4s
    eor  w21, w21, w9
    xar  z15.s, z15.s, z0.s, #16
    eor  w22, w22, w10
    eor  w23, w23, w11
    xar  z12.s, z12.s, z1.s, #16
    ror  w24, w24, #16
    xar  z13.s, z13.s, z2.s, #16
    ror  w21, w21, #16
    ror  w22, w22, #16
    xar  z14.s, z14.s, z3.s, #16
    ror  w23, w23, #16
    add  v10.4s, v10.4s, v15.4s
    add  w19, w19, w24
    add  w20, w20, w21
    add  v11.4s, v11.4s, v12.4s
    add  w16, w16, w22
    add  v8.4s, v8.4s, v13.4s
    add  w17, w17, w23
    eor  w13, w13, w19
    add  v9.4s, v9.4s, v14.4s
    eor  w14, w14, w20
    xar  z5.s, z5.s, z10.s, #20
    eor  w15, w15, w16
    eor  w12, w12, w17
    xar  z6.s, z6.s, z11.s, #20
    ror  w13, w13, #20
    xar  z7.s, z7.s, z8.s, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    xar  z4.s, z4.s, z9.s, #20
    ror  w12, w12, #20
    add  v0.4s, v0.4s, v5.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  v1.4s, v1.4s, v6.4s
    add  w10, w10, w15
    add  v2.4s, v2.4s, v7.4s
    add  w11, w11, w12
    eor  w24, w24, w8
    add  v3.4s, v3.4s, v4.4s
    eor  w21, w21, w9
    xar  z15.s, z15.s, z0.s, #24
    eor  w22, w22, w10
    eor  w23, w23, w11
    xar  z12.s, z12.s, z1.s, #24
    ror  w24, w24, #24
    xar  z13.s, z13.s, z2.s, #24
    ror  w21, w21, #24
    ror  w22, w22, #24
    xar  z14.s, z14.s, z3.s, #24
    ror  w23, w23, #24
    add  v10.4s, v10.4s, v15.4s
    add  w19, w19, w24
    add  w20, w20, w21
    add  v11.4s, v11.4s, v12.4s
    add  w16, w16, w22
    add  v8.4s, v8.4s, v13.4s
    add  w17, w17, w23
    eor  w13, w13, w19
    add  v9.4s, v9.4s, v14.4s
    eor  w14, w14, w20
    xar  z5.s, z5.s, z10.s, #25
    eor  w15, w15, w16
    eor  w12, w12, w17
    xar  z6.s, z6.s, z11.s, #25
    ror  w13, w13, #25
    xar  z7.s, z7.s, z8.s, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    xar  z4.s, z4.s, z9.s, #25
    ror  w12, w12, #25
.endm

/*
 * 7 rounds over 1 horizontal block (v0..v3) interleaved with 10 rounds over 1 scalar block.
 * rot_a, rot_b: 4, 12 when the first horizontal round is a column round, 12, 4 when it is a
 * diagonal round. The order is tuned; do not reorder it.
 */
.macro ROUNDS_SVE_7H_10G rot_a, rot_b
    add  v0.4s, v0.4s, v1.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    xar  z3.s, z3.s, z0.s, #16
    eor  w24, w24, w11
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    ror  w24, w24, #16
    add  w16, w16, w21
    add  v2.4s, v2.4s, v3.4s
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    xar  z1.s, z1.s, z2.s, #20
    eor  w15, w15, w20
    ror  w12, w12, #20
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  w8, w8, w12
    add  v0.4s, v0.4s, v1.4s
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    xar  z3.s, z3.s, z0.s, #24
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    ror  w24, w24, #24
    add  w16, w16, w21
    add  w17, w17, w22
    add  v2.4s, v2.4s, v3.4s
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    xar  z1.s, z1.s, z2.s, #25
    ror  w12, w12, #25
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  w8, w8, w13
    add  w9, w9, w14
    ext  v1.16b, v1.16b, v1.16b, #\rot_a
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #16
    ext  v2.16b, v2.16b, v2.16b, #8
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    ext  v3.16b, v3.16b, v3.16b, #\rot_b
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #20
    add  v0.4s, v0.4s, v1.4s
    ror  w14, w14, #20
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    xar  z3.s, z3.s, z0.s, #16
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #24
    ror  w21, w21, #24
    add  v2.4s, v2.4s, v3.4s
    ror  w22, w22, #24
    ror  w23, w23, #24
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    xar  z1.s, z1.s, z2.s, #20
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #25
    ror  w14, w14, #25
    add  v0.4s, v0.4s, v1.4s
    ror  w15, w15, #25
    ror  w12, w12, #25
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    xar  z3.s, z3.s, z0.s, #24
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #16
    ror  w22, w22, #16
    add  v2.4s, v2.4s, v3.4s
    ror  w23, w23, #16
    ror  w24, w24, #16
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    xar  z1.s, z1.s, z2.s, #25
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #20
    ror  w13, w13, #20
    ror  w14, w14, #20
    ext  v1.16b, v1.16b, v1.16b, #\rot_b
    ror  w15, w15, #20
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    ext  v3.16b, v3.16b, v3.16b, #\rot_a
    ror  w24, w24, #24
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    add  v0.4s, v0.4s, v1.4s
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #25
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    xar  z3.s, z3.s, z0.s, #16
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    add  v2.4s, v2.4s, v3.4s
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #16
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    xar  z1.s, z1.s, z2.s, #20
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    add  v0.4s, v0.4s, v1.4s
    eor  w12, w12, w17
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  w8, w8, w13
    xar  z3.s, z3.s, z0.s, #24
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    add  v2.4s, v2.4s, v3.4s
    eor  w23, w23, w11
    ror  w24, w24, #24
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    add  w19, w19, w24
    xar  z1.s, z1.s, z2.s, #25
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    ext  v1.16b, v1.16b, v1.16b, #\rot_a
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    ror  w12, w12, #25
    add  w8, w8, w12
    add  w9, w9, w13
    ext  v2.16b, v2.16b, v2.16b, #8
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    ext  v3.16b, v3.16b, v3.16b, #\rot_b
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    ror  w24, w24, #16
    add  w16, w16, w21
    add  w17, w17, w22
    add  v0.4s, v0.4s, v1.4s
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    xar  z3.s, z3.s, z0.s, #16
    ror  w12, w12, #20
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  v2.4s, v2.4s, v3.4s
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #24
    xar  z1.s, z1.s, z2.s, #20
    ror  w22, w22, #24
    ror  w23, w23, #24
    ror  w24, w24, #24
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    add  v0.4s, v0.4s, v1.4s
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #25
    xar  z3.s, z3.s, z0.s, #24
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    add  v2.4s, v2.4s, v3.4s
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #16
    ror  w21, w21, #16
    xar  z1.s, z1.s, z2.s, #25
    ror  w22, w22, #16
    ror  w23, w23, #16
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    ext  v1.16b, v1.16b, v1.16b, #\rot_b
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #20
    ror  w14, w14, #20
    ext  v2.16b, v2.16b, v2.16b, #8
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    ext  v3.16b, v3.16b, v3.16b, #\rot_a
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #24
    ror  w21, w21, #24
    ror  w22, w22, #24
    add  v0.4s, v0.4s, v1.4s
    ror  w23, w23, #24
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    xar  z3.s, z3.s, z0.s, #16
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  v2.4s, v2.4s, v3.4s
    ror  w12, w12, #25
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    xar  z1.s, z1.s, z2.s, #20
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    ror  w24, w24, #16
    add  v0.4s, v0.4s, v1.4s
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    xar  z3.s, z3.s, z0.s, #24
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #20
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  v2.4s, v2.4s, v3.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    xar  z1.s, z1.s, z2.s, #25
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    ror  w24, w24, #24
    add  w16, w16, w21
    ext  v1.16b, v1.16b, v1.16b, #\rot_a
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w15, w15, w20
    ror  w12, w12, #25
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  w8, w8, w13
    ext  v3.16b, v3.16b, v3.16b, #\rot_b
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    add  v0.4s, v0.4s, v1.4s
    eor  w23, w23, w11
    ror  w24, w24, #16
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    add  w19, w19, w24
    add  w20, w20, w21
    xar  z3.s, z3.s, z0.s, #16
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    add  v2.4s, v2.4s, v3.4s
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  w8, w8, w13
    add  w9, w9, w14
    xar  z1.s, z1.s, z2.s, #20
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    add  v0.4s, v0.4s, v1.4s
    ror  w24, w24, #24
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    xar  z3.s, z3.s, z0.s, #24
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #25
    add  v2.4s, v2.4s, v3.4s
    ror  w14, w14, #25
    ror  w15, w15, #25
    ror  w12, w12, #25
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    xar  z1.s, z1.s, z2.s, #25
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #16
    ext  v1.16b, v1.16b, v1.16b, #\rot_b
    ror  w22, w22, #16
    ror  w23, w23, #16
    ror  w24, w24, #16
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    ext  v2.16b, v2.16b, v2.16b, #8
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #20
    ror  w13, w13, #20
    ext  v3.16b, v3.16b, v3.16b, #\rot_a
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    add  v0.4s, v0.4s, v1.4s
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #24
    ror  w22, w22, #24
    xar  z3.s, z3.s, z0.s, #16
    ror  w23, w23, #24
    ror  w24, w24, #24
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    add  v2.4s, v2.4s, v3.4s
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #25
    ror  w13, w13, #25
    ror  w14, w14, #25
    xar  z1.s, z1.s, z2.s, #20
    ror  w15, w15, #25
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    add  v0.4s, v0.4s, v1.4s
    eor  w21, w21, w9
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #16
    ror  w21, w21, #16
    ror  w22, w22, #16
    xar  z3.s, z3.s, z0.s, #24
    ror  w23, w23, #16
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    add  v2.4s, v2.4s, v3.4s
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    ror  w12, w12, #20
    xar  z1.s, z1.s, z2.s, #25
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    ext  v1.16b, v1.16b, v1.16b, #\rot_a
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #24
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    ext  v2.16b, v2.16b, v2.16b, #8
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    ext  v3.16b, v3.16b, v3.16b, #\rot_b
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    ror  w12, w12, #25
.endm

/*
 * void turkey_chacha20_otk_xor_blk1_sve2_asm(
 *     uint8_t otk[32], uint8_t out[64], const uint8_t *in,
 *     const uint8_t key[32], const uint8_t nonce[12]
 * )
 * Block 0 (scalar) -> otk[32], block 1 (SVE2) -> out[64].
 * Scalar and SVE2 instructions alternate. No secrets on the stack (48 B frame, x19..x24).
 */
TURKEY_ASM_FUNC turkey_chacha20_otk_xor_blk1_sve2_asm
    sub  sp, sp, #48
    stp  x19, x20, [sp, #0]
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    TURKEY_ASM_ADR_LOCAL x5, .Lccs_sigma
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
.Lturkey_chacha20_otk_xor_blk1_sve2_asm_r:
    add  v0.4s, v0.4s, v1.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  w11, w11, w15
    eor  w21, w21, w8
    xar  z3.s, z3.s, z0.s, #16
    eor  w22, w22, w9
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #16
    add  v2.4s, v2.4s, v3.4s
    ror  w22, w22, #16
    ror  w23, w23, #16
    ror  w24, w24, #16
    add  w16, w16, w21
    add  w17, w17, w22
    xar  z1.s, z1.s, z2.s, #20
    add  w19, w19, w23
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    add  v0.4s, v0.4s, v1.4s
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #20
    ror  w13, w13, #20
    xar  z3.s, z3.s, z0.s, #24
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  v2.4s, v2.4s, v3.4s
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    eor  w23, w23, w10
    xar  z1.s, z1.s, z2.s, #25
    eor  w24, w24, w11
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    ext  v1.16b, v1.16b, v1.16b, #4
    ror  w24, w24, #24
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    add  w20, w20, w24
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w12, w12, w16
    eor  w13, w13, w17
    eor  w14, w14, w19
    eor  w15, w15, w20
    ext  v3.16b, v3.16b, v3.16b, #12
    ror  w12, w12, #25
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  v0.4s, v0.4s, v1.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  w11, w11, w12
    eor  w24, w24, w8
    xar  z3.s, z3.s, z0.s, #16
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
    xar  z1.s, z1.s, z2.s, #20
    add  w16, w16, w22
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    add  v0.4s, v0.4s, v1.4s
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #20
    ror  w14, w14, #20
    xar  z3.s, z3.s, z0.s, #24
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  v2.4s, v2.4s, v3.4s
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    eor  w22, w22, w10
    xar  z1.s, z1.s, z2.s, #25
    eor  w23, w23, w11
    ror  w24, w24, #24
    ror  w21, w21, #24
    ror  w22, w22, #24
    ext  v1.16b, v1.16b, v1.16b, #12
    ror  w23, w23, #24
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    add  w17, w17, w23
    ext  v2.16b, v2.16b, v2.16b, #8
    eor  w13, w13, w19
    eor  w14, w14, w20
    eor  w15, w15, w16
    eor  w12, w12, w17
    ext  v3.16b, v3.16b, v3.16b, #4
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    ror  w12, w12, #25
    subs w7, w7, #1
    b.ne .Lturkey_chacha20_otk_xor_blk1_sve2_asm_r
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
    cbz  x2, .Lturkey_chacha20_otk_xor_blk1_sve2_asm_ks
    ldp  q20, q21, [x2, #0]
    ldp  q22, q23, [x2, #32]
    eor  v0.16b, v0.16b, v20.16b
    eor  v1.16b, v1.16b, v21.16b
    eor  v2.16b, v2.16b, v22.16b
    eor  v3.16b, v3.16b, v23.16b
.Lturkey_chacha20_otk_xor_blk1_sve2_asm_ks:
    stp  q0, q1, [x1, #0]
    stp  q2, q3, [x1, #32]
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp, #0]
    add  sp, sp, #48
    ret
TURKEY_ASM_END turkey_chacha20_otk_xor_blk1_sve2_asm

/*
 * void turkey_chacha20_blk1_aead_sve2_asm(
 *     uint8_t *out, const uint8_t *in, uint8_t tag16[16], const uint8_t key[32],
 *     const uint8_t nonce[12], const uint8_t *aad, size_t aad_len, const uint8_t *open_ct
 * )
 * Whole AEAD for a 64 B message; open_ct != NULL selects open.
 * No secrets on the stack (48 B frame for open, 112 B for seal).
 */
TURKEY_ASM_FUNC turkey_chacha20_blk1_aead_sve2_asm
    cbz  x7, .Lturkey_chacha20_blk1_aead_sve2_asm_seal
    sub  sp, sp, #48
    stp  x19, x20, [sp, #0]
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    TURKEY_ASM_ADR_LOCAL x1, .Lccs_sigma
    ldr  q16, [x1]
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
    ldp  w8,  w9,  [x1, #0]
    ldp  w10, w11, [x1, #8]
    ldp  w12, w13, [x3, #0]
    ldp  w14, w15, [x3, #8]
    ldp  w16, w17, [x3, #16]
    ldp  w19, w20, [x3, #24]
    mov  w21, #0
    ROUNDS_SVE_7H_10G 4, 12
    ROUNDS_SVE_7H_10G 12, 4
    ldp  w4,  w22, [x1, #0]
    add  w8,  w8,  w4
    add  w9,  w9,  w22
    orr  x8,  x8,  x9,  lsl #32
    ldp  w4,  w22, [x1, #8]
    add  w10, w10, w4
    add  w11, w11, w22
    orr  x10, x10, x11, lsl #32
    ldp  w4,  w22, [x3, #0]
    add  w12, w12, w4
    add  w13, w13, w22
    orr  x23, x12, x13, lsl #32
    ldp  w4,  w22, [x3, #8]
    add  w14, w14, w4
    add  w15, w15, w22
    orr  x24, x14, x15, lsl #32
    TURKEY_ASM_ADR_LOCAL x1, .Lccs_pclamp
    ldp  x3,  x4,  [x1]
    and  x19, x8,  x3
    and  x20, x10, x4
    add  x21, x20, x20, lsr #2
    mov  x8,  #0
    mov  x9,  #0
    mov  x10, #0
    mov  x22, #1
    lsr  x4,  x6,  #4
    cmp  x4,  #1
    b.ls .Lturkey_chacha20_blk1_aead_sve2_asm_od7
    sub  x4,  x4,  #1
.p2align 4
.Lturkey_chacha20_blk1_aead_sve2_asm_oaadx:
    ldp  x11, x12, [x5], #16
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    subs x4, x4, #1
    b.ne .Lturkey_chacha20_blk1_aead_sve2_asm_oaadx
    mov  x4, #1
.Lturkey_chacha20_blk1_aead_sve2_asm_od7:
    cbz  x4, .Lturkey_chacha20_blk1_aead_sve2_asm_od7_noaad
    add  v0.4s, v0.4s, v1.4s
    ldp  x11, x12, [x5], #16
    adds  x8, x8, x11
    xar  z3.s, z3.s, z0.s, #16
    adcs  x9, x9, x12
    adc   x10, x10, x22
    add  v2.4s, v2.4s, v3.4s
    mul   x13, x8, x19
    umulh x14, x8, x19
    mul   x16, x9, x21
    umulh x17, x9, x21
    xar  z1.s, z1.s, z2.s, #20
    adds  x13, x13, x16
    adcs  x14, x14, x17
    add  v0.4s, v0.4s, v1.4s
    adc   x15, xzr,  xzr
    mul   x16, x8, x20
    umulh x17, x8, x20
    xar  z3.s, z3.s, z0.s, #24
    adds  x14, x14, x16
    adc   x15, x15, x17
    add  v2.4s, v2.4s, v3.4s
    mul   x16, x9, x19
    umulh x17, x9, x19
    adds  x14, x14, x16
    xar  z1.s, z1.s, z2.s, #25
    adc   x15, x15, x17
    mul   x16, x10, x21
    ext  v1.16b, v1.16b, v1.16b, #4
    mul   x17, x10, x19
    adds  x14, x14, x16
    ext  v2.16b, v2.16b, v2.16b, #8
    adc   x15, x15, x17
    ext  v3.16b, v3.16b, v3.16b, #12
    and   x10, x15, #3
    and   x16, x15, #-4
    add  v0.4s, v0.4s, v1.4s
    add   x16, x16, x15, lsr #2
    adds  x8, x13, x16
    xar  z3.s, z3.s, z0.s, #16
    adcs  x9, x14, xzr
    adc   x10, x10, xzr
    add  v2.4s, v2.4s, v3.4s
    ldp  x11, x12, [x7, #0]
    adds  x8, x8, x11
    xar  z1.s, z1.s, z2.s, #20
    adcs  x9, x9, x12
    adc   x10, x10, x22
    add  v0.4s, v0.4s, v1.4s
    mul   x13, x8, x19
    umulh x14, x8, x19
    mul   x16, x9, x21
    umulh x17, x9, x21
    xar  z3.s, z3.s, z0.s, #24
    adds  x13, x13, x16
    adcs  x14, x14, x17
    add  v2.4s, v2.4s, v3.4s
    adc   x15, xzr,  xzr
    mul   x16, x8, x20
    umulh x17, x8, x20
    xar  z1.s, z1.s, z2.s, #25
    adds  x14, x14, x16
    ext  v1.16b, v1.16b, v1.16b, #12
    adc   x15, x15, x17
    mul   x16, x9, x19
    umulh x17, x9, x19
    ext  v2.16b, v2.16b, v2.16b, #8
    adds  x14, x14, x16
    adc   x15, x15, x17
    ext  v3.16b, v3.16b, v3.16b, #4
    mul   x16, x10, x21
    mul   x17, x10, x19
    add  v0.4s, v0.4s, v1.4s
    adds  x14, x14, x16
    adc   x15, x15, x17
    xar  z3.s, z3.s, z0.s, #16
    and   x10, x15, #3
    and   x16, x15, #-4
    add  v2.4s, v2.4s, v3.4s
    add   x16, x16, x15, lsr #2
    adds  x8, x13, x16
    xar  z1.s, z1.s, z2.s, #20
    adcs  x9, x14, xzr
    adc   x10, x10, xzr
    add  v0.4s, v0.4s, v1.4s
    ldp  x11, x12, [x7, #16]
    adds  x8, x8, x11
    xar  z3.s, z3.s, z0.s, #24
    adcs  x9, x9, x12
    adc   x10, x10, x22
    add  v2.4s, v2.4s, v3.4s
    mul   x13, x8, x19
    umulh x14, x8, x19
    xar  z1.s, z1.s, z2.s, #25
    mul   x16, x9, x21
    umulh x17, x9, x21
    adds  x13, x13, x16
    ext  v1.16b, v1.16b, v1.16b, #4
    adcs  x14, x14, x17
    adc   x15, xzr,  xzr
    ext  v2.16b, v2.16b, v2.16b, #8
    mul   x16, x8, x20
    umulh x17, x8, x20
    adds  x14, x14, x16
    ext  v3.16b, v3.16b, v3.16b, #12
    adc   x15, x15, x17
    mul   x16, x9, x19
    umulh x17, x9, x19
    add  v0.4s, v0.4s, v1.4s
    adds  x14, x14, x16
    adc   x15, x15, x17
    xar  z3.s, z3.s, z0.s, #16
    mul   x16, x10, x21
    mul   x17, x10, x19
    add  v2.4s, v2.4s, v3.4s
    adds  x14, x14, x16
    adc   x15, x15, x17
    xar  z1.s, z1.s, z2.s, #20
    and   x10, x15, #3
    and   x16, x15, #-4
    add  v0.4s, v0.4s, v1.4s
    add   x16, x16, x15, lsr #2
    xar  z3.s, z3.s, z0.s, #24
    adds  x8, x13, x16
    adcs  x9, x14, xzr
    add  v2.4s, v2.4s, v3.4s
    adc   x10, x10, xzr
    ldp  x11, x12, [x7, #32]
    xar  z1.s, z1.s, z2.s, #25
    adds  x8, x8, x11
    adcs  x9, x9, x12
    ext  v1.16b, v1.16b, v1.16b, #12
    adc   x10, x10, x22
    mul   x13, x8, x19
    umulh x14, x8, x19
    ext  v2.16b, v2.16b, v2.16b, #8
    mul   x16, x9, x21
    umulh x17, x9, x21
    adds  x13, x13, x16
    ext  v3.16b, v3.16b, v3.16b, #4
    adcs  x14, x14, x17
    adc   x15, xzr,  xzr
    add  v0.4s, v0.4s, v1.4s
    mul   x16, x8, x20
    umulh x17, x8, x20
    adds  x14, x14, x16
    xar  z3.s, z3.s, z0.s, #16
    adc   x15, x15, x17
    mul   x16, x9, x19
    umulh x17, x9, x19
    add  v2.4s, v2.4s, v3.4s
    adds  x14, x14, x16
    adc   x15, x15, x17
    xar  z1.s, z1.s, z2.s, #20
    mul   x16, x10, x21
    add  v0.4s, v0.4s, v1.4s
    mul   x17, x10, x19
    adds  x14, x14, x16
    xar  z3.s, z3.s, z0.s, #24
    adc   x15, x15, x17
    and   x10, x15, #3
    add  v2.4s, v2.4s, v3.4s
    and   x16, x15, #-4
    add   x16, x16, x15, lsr #2
    xar  z1.s, z1.s, z2.s, #25
    adds  x8, x13, x16
    adcs  x9, x14, xzr
    ext  v1.16b, v1.16b, v1.16b, #4
    adc   x10, x10, xzr
    ldp  x11, x12, [x7, #48]
    ext  v2.16b, v2.16b, v2.16b, #8
    adds  x8, x8, x11
    adcs  x9, x9, x12
    ext  v3.16b, v3.16b, v3.16b, #12
    adc   x10, x10, x22
    mul   x13, x8, x19
    umulh x14, x8, x19
    add  v0.4s, v0.4s, v1.4s
    mul   x16, x9, x21
    umulh x17, x9, x21
    adds  x13, x13, x16
    xar  z3.s, z3.s, z0.s, #16
    adcs  x14, x14, x17
    add  v2.4s, v2.4s, v3.4s
    adc   x15, xzr,  xzr
    mul   x16, x8, x20
    umulh x17, x8, x20
    xar  z1.s, z1.s, z2.s, #20
    adds  x14, x14, x16
    adc   x15, x15, x17
    add  v0.4s, v0.4s, v1.4s
    mul   x16, x9, x19
    umulh x17, x9, x19
    adds  x14, x14, x16
    xar  z3.s, z3.s, z0.s, #24
    adc   x15, x15, x17
    mul   x16, x10, x21
    add  v2.4s, v2.4s, v3.4s
    mul   x17, x10, x19
    adds  x14, x14, x16
    xar  z1.s, z1.s, z2.s, #25
    adc   x15, x15, x17
    and   x10, x15, #3
    ext  v1.16b, v1.16b, v1.16b, #12
    and   x16, x15, #-4
    add   x16, x16, x15, lsr #2
    ext  v2.16b, v2.16b, v2.16b, #8
    adds  x8, x13, x16
    adcs  x9, x14, xzr
    ext  v3.16b, v3.16b, v3.16b, #4
    adc   x10, x10, xzr
    b    .Lturkey_chacha20_blk1_aead_sve2_asm_oout
.Lturkey_chacha20_blk1_aead_sve2_asm_od7_noaad:
    add  v0.4s, v0.4s, v1.4s
    ldp  x11, x12, [x7, #0]
    adds  x8, x8, x11
    xar  z3.s, z3.s, z0.s, #16
    adcs  x9, x9, x12
    adc   x10, x10, x22
    add  v2.4s, v2.4s, v3.4s
    mul   x13, x8, x19
    umulh x14, x8, x19
    xar  z1.s, z1.s, z2.s, #20
    mul   x16, x9, x21
    umulh x17, x9, x21
    adds  x13, x13, x16
    add  v0.4s, v0.4s, v1.4s
    adcs  x14, x14, x17
    xar  z3.s, z3.s, z0.s, #24
    adc   x15, xzr,  xzr
    mul   x16, x8, x20
    umulh x17, x8, x20
    add  v2.4s, v2.4s, v3.4s
    adds  x14, x14, x16
    xar  z1.s, z1.s, z2.s, #25
    adc   x15, x15, x17
    mul   x16, x9, x19
    umulh x17, x9, x19
    ext  v1.16b, v1.16b, v1.16b, #4
    adds  x14, x14, x16
    ext  v2.16b, v2.16b, v2.16b, #8
    adc   x15, x15, x17
    mul   x16, x10, x21
    ext  v3.16b, v3.16b, v3.16b, #12
    mul   x17, x10, x19
    add  v0.4s, v0.4s, v1.4s
    adds  x14, x14, x16
    adc   x15, x15, x17
    xar  z3.s, z3.s, z0.s, #16
    and   x10, x15, #3
    add  v2.4s, v2.4s, v3.4s
    and   x16, x15, #-4
    add   x16, x16, x15, lsr #2
    xar  z1.s, z1.s, z2.s, #20
    adds  x8, x13, x16
    add  v0.4s, v0.4s, v1.4s
    adcs  x9, x14, xzr
    adc   x10, x10, xzr
    xar  z3.s, z3.s, z0.s, #24
    ldp  x11, x12, [x7, #16]
    add  v2.4s, v2.4s, v3.4s
    adds  x8, x8, x11
    adcs  x9, x9, x12
    xar  z1.s, z1.s, z2.s, #25
    adc   x10, x10, x22
    ext  v1.16b, v1.16b, v1.16b, #12
    mul   x13, x8, x19
    umulh x14, x8, x19
    mul   x16, x9, x21
    umulh x17, x9, x21
    ext  v2.16b, v2.16b, v2.16b, #8
    adds  x13, x13, x16
    ext  v3.16b, v3.16b, v3.16b, #4
    adcs  x14, x14, x17
    adc   x15, xzr,  xzr
    add  v0.4s, v0.4s, v1.4s
    mul   x16, x8, x20
    umulh x17, x8, x20
    xar  z3.s, z3.s, z0.s, #16
    adds  x14, x14, x16
    adc   x15, x15, x17
    add  v2.4s, v2.4s, v3.4s
    mul   x16, x9, x19
    umulh x17, x9, x19
    xar  z1.s, z1.s, z2.s, #20
    adds  x14, x14, x16
    adc   x15, x15, x17
    add  v0.4s, v0.4s, v1.4s
    mul   x16, x10, x21
    xar  z3.s, z3.s, z0.s, #24
    mul   x17, x10, x19
    adds  x14, x14, x16
    add  v2.4s, v2.4s, v3.4s
    adc   x15, x15, x17
    xar  z1.s, z1.s, z2.s, #25
    and   x10, x15, #3
    and   x16, x15, #-4
    ext  v1.16b, v1.16b, v1.16b, #4
    add   x16, x16, x15, lsr #2
    ext  v2.16b, v2.16b, v2.16b, #8
    adds  x8, x13, x16
    adcs  x9, x14, xzr
    ext  v3.16b, v3.16b, v3.16b, #12
    adc   x10, x10, xzr
    add  v0.4s, v0.4s, v1.4s
    ldp  x11, x12, [x7, #32]
    adds  x8, x8, x11
    xar  z3.s, z3.s, z0.s, #16
    adcs  x9, x9, x12
    adc   x10, x10, x22
    add  v2.4s, v2.4s, v3.4s
    mul   x13, x8, x19
    umulh x14, x8, x19
    xar  z1.s, z1.s, z2.s, #20
    mul   x16, x9, x21
    umulh x17, x9, x21
    adds  x13, x13, x16
    add  v0.4s, v0.4s, v1.4s
    adcs  x14, x14, x17
    xar  z3.s, z3.s, z0.s, #24
    adc   x15, xzr,  xzr
    mul   x16, x8, x20
    umulh x17, x8, x20
    add  v2.4s, v2.4s, v3.4s
    adds  x14, x14, x16
    xar  z1.s, z1.s, z2.s, #25
    adc   x15, x15, x17
    mul   x16, x9, x19
    umulh x17, x9, x19
    ext  v1.16b, v1.16b, v1.16b, #12
    adds  x14, x14, x16
    ext  v2.16b, v2.16b, v2.16b, #8
    adc   x15, x15, x17
    mul   x16, x10, x21
    ext  v3.16b, v3.16b, v3.16b, #4
    mul   x17, x10, x19
    add  v0.4s, v0.4s, v1.4s
    adds  x14, x14, x16
    adc   x15, x15, x17
    xar  z3.s, z3.s, z0.s, #16
    and   x10, x15, #3
    add  v2.4s, v2.4s, v3.4s
    and   x16, x15, #-4
    add   x16, x16, x15, lsr #2
    xar  z1.s, z1.s, z2.s, #20
    adds  x8, x13, x16
    add  v0.4s, v0.4s, v1.4s
    adcs  x9, x14, xzr
    adc   x10, x10, xzr
    xar  z3.s, z3.s, z0.s, #24
    ldp  x11, x12, [x7, #48]
    add  v2.4s, v2.4s, v3.4s
    adds  x8, x8, x11
    adcs  x9, x9, x12
    xar  z1.s, z1.s, z2.s, #25
    adc   x10, x10, x22
    ext  v1.16b, v1.16b, v1.16b, #4
    mul   x13, x8, x19
    umulh x14, x8, x19
    mul   x16, x9, x21
    umulh x17, x9, x21
    ext  v2.16b, v2.16b, v2.16b, #8
    adds  x13, x13, x16
    ext  v3.16b, v3.16b, v3.16b, #12
    adcs  x14, x14, x17
    adc   x15, xzr,  xzr
    add  v0.4s, v0.4s, v1.4s
    mul   x16, x8, x20
    umulh x17, x8, x20
    xar  z3.s, z3.s, z0.s, #16
    adds  x14, x14, x16
    adc   x15, x15, x17
    add  v2.4s, v2.4s, v3.4s
    mul   x16, x9, x19
    umulh x17, x9, x19
    xar  z1.s, z1.s, z2.s, #20
    adds  x14, x14, x16
    adc   x15, x15, x17
    add  v0.4s, v0.4s, v1.4s
    mul   x16, x10, x21
    xar  z3.s, z3.s, z0.s, #24
    mul   x17, x10, x19
    adds  x14, x14, x16
    add  v2.4s, v2.4s, v3.4s
    adc   x15, x15, x17
    xar  z1.s, z1.s, z2.s, #25
    and   x10, x15, #3
    and   x16, x15, #-4
    ext  v1.16b, v1.16b, v1.16b, #12
    add   x16, x16, x15, lsr #2
    ext  v2.16b, v2.16b, v2.16b, #8
    adds  x8, x13, x16
    adcs  x9, x14, xzr
    ext  v3.16b, v3.16b, v3.16b, #4
    adc   x10, x10, xzr
.Lturkey_chacha20_blk1_aead_sve2_asm_oout:
    add  v0.4s, v0.4s, v16.4s
    add  v1.4s, v1.4s, v17.4s
    add  v2.4s, v2.4s, v18.4s
    add  v3.4s, v3.4s, v19.4s
    stp  q0, q1, [x0, #0]
    stp  q2, q3, [x0, #32]
    mov  x11, x6
    mov  x12, #64
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    P64_TAG x8, x9, x10, x12, x13, x14, x23, x24, x2
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp, #0]
    add  sp, sp, #48
    ret
.p2align 4
.Lturkey_chacha20_blk1_aead_sve2_asm_seal:
    sub  sp, sp, #112
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    TURKEY_ASM_ADR_LOCAL x7, .Lccs_sigma
    ldr  q16, [x7]
    ldp  q17, q18, [x3]
    TURKEY_ASM_ADR_LOCAL x7, .Lccs_cinc
    ldr  q20, [x7]
    mov  w21, #0
    ldr  w22,      [x4, #0]
    ldp  w23, w24, [x4, #4]
    ins  v19.s[0], w21
    ins  v19.s[1], w22
    ins  v19.s[2], w23
    ins  v19.s[3], w24
    DUP_STATE_4V
    add  v12.4s, v12.4s, v20.4s
    mov  w4, #10
.p2align 4
.Lturkey_chacha20_blk1_aead_sve2_asm_sr:
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    xar  z12.s, z12.s, z0.s, #16
    xar  z13.s, z13.s, z1.s, #16
    xar  z14.s, z14.s, z2.s, #16
    xar  z15.s, z15.s, z3.s, #16
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    xar  z4.s, z4.s, z8.s, #20
    xar  z5.s, z5.s, z9.s, #20
    xar  z6.s, z6.s, z10.s, #20
    xar  z7.s, z7.s, z11.s, #20
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    xar  z12.s, z12.s, z0.s, #24
    xar  z13.s, z13.s, z1.s, #24
    xar  z14.s, z14.s, z2.s, #24
    xar  z15.s, z15.s, z3.s, #24
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    xar  z4.s, z4.s, z8.s, #25
    xar  z5.s, z5.s, z9.s, #25
    xar  z6.s, z6.s, z10.s, #25
    xar  z7.s, z7.s, z11.s, #25
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    xar  z15.s, z15.s, z0.s, #16
    xar  z12.s, z12.s, z1.s, #16
    xar  z13.s, z13.s, z2.s, #16
    xar  z14.s, z14.s, z3.s, #16
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    xar  z5.s, z5.s, z10.s, #20
    xar  z6.s, z6.s, z11.s, #20
    xar  z7.s, z7.s, z8.s, #20
    xar  z4.s, z4.s, z9.s, #20
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    xar  z15.s, z15.s, z0.s, #24
    xar  z12.s, z12.s, z1.s, #24
    xar  z13.s, z13.s, z2.s, #24
    xar  z14.s, z14.s, z3.s, #24
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    xar  z5.s, z5.s, z10.s, #25
    xar  z6.s, z6.s, z11.s, #25
    xar  z7.s, z7.s, z8.s, #25
    xar  z4.s, z4.s, z9.s, #25
    subs w4, w4, #1
    b.ne .Lturkey_chacha20_blk1_aead_sve2_asm_sr
    add  v12.4s, v12.4s, v20.4s
    zip1 v25.4s, v0.4s,  v1.4s
    zip1 v27.4s, v2.4s,  v3.4s
    zip1 v26.2d, v25.2d, v27.2d
    zip2 v28.2d, v25.2d, v27.2d
    add  v0.4s,  v26.4s, v16.4s
    add  v1.4s,  v28.4s, v16.4s
    zip1 v25.4s, v4.4s,  v5.4s
    zip1 v27.4s, v6.4s,  v7.4s
    zip1 v26.2d, v25.2d, v27.2d
    zip2 v28.2d, v25.2d, v27.2d
    add  v2.4s,  v26.4s, v17.4s
    add  v3.4s,  v28.4s, v17.4s
    zip1 v25.4s, v8.4s,  v9.4s
    zip1 v27.4s, v10.4s, v11.4s
    zip2 v28.2d, v25.2d, v27.2d
    add  v4.4s,  v28.4s, v18.4s
    zip1 v25.4s, v12.4s, v13.4s
    zip1 v27.4s, v14.4s, v15.4s
    zip2 v28.2d, v25.2d, v27.2d
    add  v5.4s,  v28.4s, v19.4s
    fmov x8,  d0
    fmov x10, v0.d[1]
    fmov x23, d2
    fmov x24, v2.d[1]
    TURKEY_ASM_ADR_LOCAL x7, .Lccs_pclamp
    ldp  x3,  x4,  [x7]
    and  x19, x8,  x3
    and  x20, x10, x4
    add  x21, x20, x20, lsr #2
    mov  x8,  #0
    mov  x9,  #0
    mov  x10, #0
    mov  x22, #1
    ldp  q20, q21, [x1, #0]
    ldp  q22, q23, [x1, #32]
    eor  v1.16b, v1.16b, v20.16b
    eor  v3.16b, v3.16b, v21.16b
    eor  v4.16b, v4.16b, v22.16b
    eor  v5.16b, v5.16b, v23.16b
    stp  q1, q3, [x0, #0]
    stp  q4, q5, [x0, #32]
    lsr  x4, x6, #4
    cbz  x4, .Lturkey_chacha20_blk1_aead_sve2_asm_sct
.p2align 4
.Lturkey_chacha20_blk1_aead_sve2_asm_saad:
    ldp  x11, x12, [x5], #16
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    subs x4, x4, #1
    b.ne .Lturkey_chacha20_blk1_aead_sve2_asm_saad
.Lturkey_chacha20_blk1_aead_sve2_asm_sct:
    fmov x11, d1
    fmov x12, v1.d[1]
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    fmov x11, d3
    fmov x12, v3.d[1]
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    fmov x11, d4
    fmov x12, v4.d[1]
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    fmov x11, d5
    fmov x12, v5.d[1]
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    mov  x11, x6
    mov  x12, #64
    P64_BLOCK x8, x9, x10, x22, x19, x20, x21
    P64_TAG x8, x9, x10, x12, x13, x14, x23, x24, x2
    ldp  x23, x24, [sp, #96]
    ldp  x21, x22, [sp, #80]
    ldp  x19, x20, [sp, #64]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    add  sp, sp, #112
    ret
TURKEY_ASM_END turkey_chacha20_blk1_aead_sve2_asm

/*
 * void turkey_chacha20_blk4_aead_sve2_asm(
 *     uint8_t *out, const uint8_t *in, uint8_t tag16[16], const uint8_t key[32],
 *     const uint8_t nonce[12], const uint8_t *aad, size_t aad_len, const uint8_t *open_ct
 * )
 * Whole AEAD for a 256 B message: 4 SVE2 blocks, 1 scalar block and 2-way radix-2^64 Poly1305.
 * No secrets on the stack (144 B frame).
 */
TURKEY_ASM_FUNC turkey_chacha20_blk4_aead_sve2_asm
    sub  sp, sp, #144
    SAVE_CALLEE_REGS
    mov  x25, x5
    mov  x26, x6
    mov  x27, x7
    TURKEY_ASM_ADR_LOCAL x5, .Lccs_sigma
    TURKEY_ASM_ADR_LOCAL x6, .Lccs_cinc
    ldr  q16, [x5]
    ldp  q17, q18, [x3]
    ldr  q20, [x6]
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
    cbz  x27, .Lturkey_chacha20_blk4_aead_sve2_asm_seal
    mov  w28, #5
.p2align 4
.Lturkey_chacha20_blk4_aead_sve2_asm_or0:
    add  v0.4s, v0.4s, v4.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  v1.4s, v1.4s, v5.4s
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    add  v2.4s, v2.4s, v6.4s
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #16
    add  v3.4s, v3.4s, v7.4s
    ror  w22, w22, #16
    ror  w23, w23, #16
    ror  w24, w24, #16
    xar  z12.s, z12.s, z0.s, #16
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    xar  z13.s, z13.s, z1.s, #16
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    xar  z14.s, z14.s, z2.s, #16
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #20
    xar  z15.s, z15.s, z3.s, #16
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  v8.4s, v8.4s, v12.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  v9.4s, v9.4s, v13.4s
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    add  v10.4s, v10.4s, v14.4s
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #24
    add  v11.4s, v11.4s, v15.4s
    ror  w22, w22, #24
    ror  w23, w23, #24
    ror  w24, w24, #24
    xar  z4.s, z4.s, z8.s, #20
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    xar  z5.s, z5.s, z9.s, #20
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    xar  z6.s, z6.s, z10.s, #20
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #25
    xar  z7.s, z7.s, z11.s, #20
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  v0.4s, v0.4s, v4.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  v1.4s, v1.4s, v5.4s
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    add  v2.4s, v2.4s, v6.4s
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #16
    add  v3.4s, v3.4s, v7.4s
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    xar  z12.s, z12.s, z0.s, #24
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    xar  z13.s, z13.s, z1.s, #24
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    xar  z14.s, z14.s, z2.s, #24
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #20
    xar  z15.s, z15.s, z3.s, #24
    ror  w14, w14, #20
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  v8.4s, v8.4s, v12.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  v9.4s, v9.4s, v13.4s
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    add  v10.4s, v10.4s, v14.4s
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #24
    add  v11.4s, v11.4s, v15.4s
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    xar  z4.s, z4.s, z8.s, #25
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    xar  z5.s, z5.s, z9.s, #25
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    xar  z6.s, z6.s, z10.s, #25
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #25
    xar  z7.s, z7.s, z11.s, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    ror  w12, w12, #25
    add  v0.4s, v0.4s, v5.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  v1.4s, v1.4s, v6.4s
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    add  v2.4s, v2.4s, v7.4s
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #16
    add  v3.4s, v3.4s, v4.4s
    ror  w22, w22, #16
    ror  w23, w23, #16
    ror  w24, w24, #16
    xar  z15.s, z15.s, z0.s, #16
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    xar  z12.s, z12.s, z1.s, #16
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    xar  z13.s, z13.s, z2.s, #16
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #20
    xar  z14.s, z14.s, z3.s, #16
    ror  w13, w13, #20
    ror  w14, w14, #20
    ror  w15, w15, #20
    add  v10.4s, v10.4s, v15.4s
    add  w8, w8, w12
    add  w9, w9, w13
    add  w10, w10, w14
    add  v11.4s, v11.4s, v12.4s
    add  w11, w11, w15
    eor  w21, w21, w8
    eor  w22, w22, w9
    add  v8.4s, v8.4s, v13.4s
    eor  w23, w23, w10
    eor  w24, w24, w11
    ror  w21, w21, #24
    add  v9.4s, v9.4s, v14.4s
    ror  w22, w22, #24
    ror  w23, w23, #24
    ror  w24, w24, #24
    xar  z5.s, z5.s, z10.s, #20
    add  w16, w16, w21
    add  w17, w17, w22
    add  w19, w19, w23
    xar  z6.s, z6.s, z11.s, #20
    add  w20, w20, w24
    eor  w12, w12, w16
    eor  w13, w13, w17
    xar  z7.s, z7.s, z8.s, #20
    eor  w14, w14, w19
    eor  w15, w15, w20
    ror  w12, w12, #25
    xar  z4.s, z4.s, z9.s, #20
    ror  w13, w13, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    add  v0.4s, v0.4s, v5.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  v1.4s, v1.4s, v6.4s
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    add  v2.4s, v2.4s, v7.4s
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #16
    add  v3.4s, v3.4s, v4.4s
    ror  w21, w21, #16
    ror  w22, w22, #16
    ror  w23, w23, #16
    xar  z15.s, z15.s, z0.s, #24
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    xar  z12.s, z12.s, z1.s, #24
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    xar  z13.s, z13.s, z2.s, #24
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #20
    xar  z14.s, z14.s, z3.s, #24
    ror  w14, w14, #20
    ror  w15, w15, #20
    ror  w12, w12, #20
    add  v10.4s, v10.4s, v15.4s
    add  w8, w8, w13
    add  w9, w9, w14
    add  w10, w10, w15
    add  v11.4s, v11.4s, v12.4s
    add  w11, w11, w12
    eor  w24, w24, w8
    eor  w21, w21, w9
    add  v8.4s, v8.4s, v13.4s
    eor  w22, w22, w10
    eor  w23, w23, w11
    ror  w24, w24, #24
    add  v9.4s, v9.4s, v14.4s
    ror  w21, w21, #24
    ror  w22, w22, #24
    ror  w23, w23, #24
    xar  z5.s, z5.s, z10.s, #25
    add  w19, w19, w24
    add  w20, w20, w21
    add  w16, w16, w22
    xar  z6.s, z6.s, z11.s, #25
    add  w17, w17, w23
    eor  w13, w13, w19
    eor  w14, w14, w20
    xar  z7.s, z7.s, z8.s, #25
    eor  w15, w15, w16
    eor  w12, w12, w17
    ror  w13, w13, #25
    xar  z4.s, z4.s, z9.s, #25
    ror  w14, w14, #25
    ror  w15, w15, #25
    ror  w12, w12, #25
    subs w28, w28, #1
    b.ne .Lturkey_chacha20_blk4_aead_sve2_asm_or0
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
    TURKEY_ASM_ADR_LOCAL x6, .Lccs_pclamp
    P64_KEY_SETUP
    mov  x3,  x26
    mov  x5,  x25
    mov  x24, #0
    mov  x25, #0
    mov  x26, #0
    mov  x28, #1
    lsr  x7,  x3,  #4
    cbz  x7, .Lturkey_chacha20_blk4_aead_sve2_asm_od5
.p2align 4
.Lturkey_chacha20_blk4_aead_sve2_asm_oaad:
    ldp  x11, x12, [x5], #16
    P64_BLOCK x24, x25, x26, x28, x19, x20, x4
    subs x7, x7, #1
    b.ne .Lturkey_chacha20_blk4_aead_sve2_asm_oaad
.Lturkey_chacha20_blk4_aead_sve2_asm_od5:
    mov  w5, #3
.p2align 4
.Lturkey_chacha20_blk4_aead_sve2_asm_or2:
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
    adds  x9,  x9,  x15
    adcs  x10, x10, x6
    adc   x11, x11, xzr
    adds  x9,  x9,  x16
    xar  z12.s, z12.s, z0.s, #16
    xar  z13.s, z13.s, z1.s, #16
    xar  z14.s, z14.s, z2.s, #16
    xar  z15.s, z15.s, z3.s, #16
    adcs  x10, x10, x17
    adc   x11, x11, xzr
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, xzr, xzr
    ldp   x13, x14, [x27, #0]
    add   x27, x27, #32
    adds  x24, x24, x13
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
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
    xar  z4.s, z4.s, z8.s, #20
    xar  z5.s, z5.s, z9.s, #20
    xar  z6.s, z6.s, z10.s, #20
    xar  z7.s, z7.s, z11.s, #20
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
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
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
    xar  z12.s, z12.s, z0.s, #24
    xar  z13.s, z13.s, z1.s, #24
    xar  z14.s, z14.s, z2.s, #24
    xar  z15.s, z15.s, z3.s, #24
    adc   x12, x12, xzr
    mul   x15, x24, x23
    umulh x16, x24, x23
    adds  x10, x10, x15
    adcs  x11, x11, x16
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    lsl   x16, x13, #2
    extr  x17, x14, x13, #62
    extr  x6,  x15, x14, #62
    adds  x16, x16, x13
    adcs  x17, x17, x14
    adc   x6,  x6,  x15
    and   x26, x10, #3
    adds  x24, x8,  x16
    xar  z4.s, z4.s, z8.s, #25
    xar  z5.s, z5.s, z9.s, #25
    xar  z6.s, z6.s, z10.s, #25
    xar  z7.s, z7.s, z11.s, #25
    adcs  x25, x9,  x17
    adc   x26, x26, x6
    and   x16, x26, #-4
    add   x16, x16, x26, lsr #2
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
    adds  x9,  x9,  x15
    adcs  x10, x10, x6
    adc   x11, x11, xzr
    adds  x9,  x9,  x16
    xar  z15.s, z15.s, z0.s, #16
    xar  z12.s, z12.s, z1.s, #16
    xar  z13.s, z13.s, z2.s, #16
    xar  z14.s, z14.s, z3.s, #16
    adcs  x10, x10, x17
    adc   x11, x11, xzr
    adds  x10, x10, x19
    adcs  x11, x11, x20
    adc   x12, xzr, xzr
    ldp   x13, x14, [x27, #0]
    add   x27, x27, #32
    adds  x24, x24, x13
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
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
    xar  z5.s, z5.s, z10.s, #20
    xar  z6.s, z6.s, z11.s, #20
    xar  z7.s, z7.s, z8.s, #20
    xar  z4.s, z4.s, z9.s, #20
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
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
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
    xar  z15.s, z15.s, z0.s, #24
    xar  z12.s, z12.s, z1.s, #24
    xar  z13.s, z13.s, z2.s, #24
    xar  z14.s, z14.s, z3.s, #24
    adc   x12, x12, xzr
    mul   x15, x24, x23
    umulh x16, x24, x23
    adds  x10, x10, x15
    adcs  x11, x11, x16
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    lsl   x16, x13, #2
    extr  x17, x14, x13, #62
    extr  x6,  x15, x14, #62
    adds  x16, x16, x13
    adcs  x17, x17, x14
    adc   x6,  x6,  x15
    and   x26, x10, #3
    adds  x24, x8,  x16
    xar  z5.s, z5.s, z10.s, #25
    xar  z6.s, z6.s, z11.s, #25
    xar  z7.s, z7.s, z8.s, #25
    xar  z4.s, z4.s, z9.s, #25
    adcs  x25, x9,  x17
    adc   x26, x26, x6
    and   x16, x26, #-4
    add   x16, x16, x26, lsr #2
    and   x26, x26, #3
    adds  x24, x24, x16
    adcs  x25, x25, xzr
    adc   x26, x26, xzr
    subs w5, w5, #1
    b.ne .Lturkey_chacha20_blk4_aead_sve2_asm_or2
    mov  w5, #2
.p2align 4
.Lturkey_chacha20_blk4_aead_sve2_asm_or1:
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
    xar  z12.s, z12.s, z0.s, #16
    xar  z13.s, z13.s, z1.s, #16
    xar  z14.s, z14.s, z2.s, #16
    xar  z15.s, z15.s, z3.s, #16
    adds  x9,  x9,  x15
    adcs  x10, x10, x6
    adc   x11, x11, xzr
    adds  x9,  x9,  x16
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adcs  x10, x10, x17
    adc   x11, x11, xzr
    adds  x10, x10, x19
    adcs  x11, x11, x20
    xar  z4.s, z4.s, z8.s, #20
    xar  z5.s, z5.s, z9.s, #20
    xar  z6.s, z6.s, z10.s, #20
    xar  z7.s, z7.s, z11.s, #20
    adc   x12, xzr, xzr
    ldp   x13, x14, [x27, #0]
    add   x27, x27, #32
    adds  x24, x24, x13
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    adcs  x25, x25, x14
    adc   x26, x26, x28
    mul   x15, x24, x21
    umulh x16, x24, x21
    mul   x17, x25, x22
    umulh x6,  x25, x22
    xar  z12.s, z12.s, z0.s, #24
    xar  z13.s, z13.s, z1.s, #24
    xar  z14.s, z14.s, z2.s, #24
    xar  z15.s, z15.s, z3.s, #24
    adds  x8,  x8,  x15
    adcs  x9,  x9,  x16
    adcs  x10, x10, x17
    adcs  x11, x11, x6
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adc   x12, x12, xzr
    mul   x15, x24, x22
    umulh x16, x24, x22
    mul   x17, x26, x22
    umulh x6,  x26, x22
    adds  x9,  x9,  x15
    xar  z4.s, z4.s, z8.s, #25
    xar  z5.s, z5.s, z9.s, #25
    xar  z6.s, z6.s, z10.s, #25
    xar  z7.s, z7.s, z11.s, #25
    adcs  x10, x10, x16
    adcs  x11, x11, x17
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
    adcs  x11, x11, x17
    adc   x12, x12, x6
    xar  z15.s, z15.s, z0.s, #16
    xar  z12.s, z12.s, z1.s, #16
    xar  z13.s, z13.s, z2.s, #16
    xar  z14.s, z14.s, z3.s, #16
    mul   x15, x26, x21
    umulh x16, x26, x21
    madd  x12, x26, x23, x12
    adds  x10, x10, x15
    adcs  x11, x11, x16
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adc   x12, x12, xzr
    mul   x15, x24, x23
    umulh x16, x24, x23
    adds  x10, x10, x15
    adcs  x11, x11, x16
    xar  z5.s, z5.s, z10.s, #20
    xar  z6.s, z6.s, z11.s, #20
    xar  z7.s, z7.s, z8.s, #20
    xar  z4.s, z4.s, z9.s, #20
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    lsl   x16, x13, #2
    extr  x17, x14, x13, #62
    extr  x6,  x15, x14, #62
    adds  x16, x16, x13
    xar  z15.s, z15.s, z0.s, #24
    xar  z12.s, z12.s, z1.s, #24
    xar  z13.s, z13.s, z2.s, #24
    xar  z14.s, z14.s, z3.s, #24
    adcs  x17, x17, x14
    adc   x6,  x6,  x15
    and   x26, x10, #3
    adds  x24, x8,  x16
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adcs  x25, x9,  x17
    adc   x26, x26, x6
    and   x16, x26, #-4
    add   x16, x16, x26, lsr #2
    xar  z5.s, z5.s, z10.s, #25
    xar  z6.s, z6.s, z11.s, #25
    xar  z7.s, z7.s, z8.s, #25
    xar  z4.s, z4.s, z9.s, #25
    and   x26, x26, #3
    adds  x24, x24, x16
    adcs  x25, x25, xzr
    adc   x26, x26, xzr
    subs w5, w5, #1
    b.ne .Lturkey_chacha20_blk4_aead_sve2_asm_or1
    add  v12.4s, v12.4s, v20.4s
    ROW_FEED_4V 0, 1, 2, 3, 16
    ROW_STORE_4V 0, 1, 2, 3, x0, 0
    ROW_FEED_4V 4, 5, 6, 7, 17
    ROW_STORE_4V 4, 5, 6, 7, x0, 16
    ROW_FEED_4V 8, 9, 10, 11, 18
    ROW_STORE_4V 8, 9, 10, 11, x0, 32
    ROW_FEED_4V 12, 13, 14, 15, 19
    ROW_STORE_4V 12, 13, 14, 15, x0, 48
    b    .Lturkey_chacha20_blk4_aead_sve2_asm_fin
.Lturkey_chacha20_blk4_aead_sve2_asm_seal:
    mov  w28, #10
.p2align 4
.Lturkey_chacha20_blk4_aead_sve2_asm_sr:
    DROUND_SVE_4V1G
    subs w28, w28, #1
    b.ne .Lturkey_chacha20_blk4_aead_sve2_asm_sr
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
    TURKEY_ASM_ADR_LOCAL x6, .Lccs_pclamp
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
    cbz  x7, .Lturkey_chacha20_blk4_aead_sve2_asm_sct
.p2align 4
.Lturkey_chacha20_blk4_aead_sve2_asm_saad:
    ldp  x11, x12, [x5], #16
    P64_BLOCK x24, x25, x26, x28, x19, x20, x4
    subs x7, x7, #1
    b.ne .Lturkey_chacha20_blk4_aead_sve2_asm_saad
.Lturkey_chacha20_blk4_aead_sve2_asm_sct:
    mov  w5, #8
.p2align 4
.Lturkey_chacha20_blk4_aead_sve2_asm_sp2:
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
    b.ne .Lturkey_chacha20_blk4_aead_sve2_asm_sp2
.Lturkey_chacha20_blk4_aead_sve2_asm_fin:
    mov  x11, x3
    mov  x12, #256
    P64_BLOCK x24, x25, x26, x28, x19, x20, x4
    fmov  x11, d21
    fmov  x12, v21.d[1]
    P64_TAG x24, x25, x26, x13, x14, x15, x11, x12, x2
    RESTORE_CALLEE_REGS
    add  sp, sp, #144
    ret
TURKEY_ASM_END turkey_chacha20_blk4_aead_sve2_asm

/*
 * void turkey_chacha20_otk_xor_4v_sve2_asm(
 *     uint8_t otk[32], uint8_t out[256], const uint8_t *in,
 *     const uint8_t key[32], const uint8_t nonce[12]
 * )
 * Block 0 (scalar) -> otk[32], blocks 1..4 (SVE2) -> out[256] ^ in, or raw keystream if
 * in == NULL. The initial state stays in v16..v19: no secrets on the stack (112 B frame for
 * d8..d15, x19..x24).
 */
TURKEY_ASM_FUNC turkey_chacha20_otk_xor_4v_sve2_asm
    sub  sp, sp, #112
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    TURKEY_ASM_ADR_LOCAL x5, .Lccs_sigma
    TURKEY_ASM_ADR_LOCAL x6, .Lccs_cinc
    ldr  q16, [x5]
    ldp  q17, q18, [x3]
    ldr  q20, [x6]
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
.Lturkey_chacha20_otk_xor_4v_sve2_asm_r:
    DROUND_SVE_4V1G
    subs w7, w7, #1
    b.ne .Lturkey_chacha20_otk_xor_4v_sve2_asm_r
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
    cbz  x2, .Lturkey_chacha20_otk_xor_4v_sve2_asm_ks
    ROW_FEED_4V 0, 1, 2, 3, 16
    ROW_XOR_STORE_4V 0, 1, 2, 3, x1, x2, 0
    ROW_FEED_4V 4, 5, 6, 7, 17
    ROW_XOR_STORE_4V 4, 5, 6, 7, x1, x2, 16
    ROW_FEED_4V 8, 9, 10, 11, 18
    ROW_XOR_STORE_4V 8, 9, 10, 11, x1, x2, 32
    ROW_FEED_4V 12, 13, 14, 15, 19
    ROW_XOR_STORE_4V 12, 13, 14, 15, x1, x2, 48
    b    .Lturkey_chacha20_otk_xor_4v_sve2_asm_done
.Lturkey_chacha20_otk_xor_4v_sve2_asm_ks:
    ROW_FEED_4V 0, 1, 2, 3, 16
    ROW_STORE_4V 0, 1, 2, 3, x1, 0
    ROW_FEED_4V 4, 5, 6, 7, 17
    ROW_STORE_4V 4, 5, 6, 7, x1, 16
    ROW_FEED_4V 8, 9, 10, 11, 18
    ROW_STORE_4V 8, 9, 10, 11, x1, 32
    ROW_FEED_4V 12, 13, 14, 15, 19
    ROW_STORE_4V 12, 13, 14, 15, x1, 48
.Lturkey_chacha20_otk_xor_4v_sve2_asm_done:
    ldp  x23, x24, [sp, #96]
    ldp  x21, x22, [sp, #80]
    ldp  x19, x20, [sp, #64]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    add  sp, sp, #112
    ret
TURKEY_ASM_END turkey_chacha20_otk_xor_4v_sve2_asm

/*
 * void turkey_chacha20_otk_xor_8v_sve2_asm(
 *     uint8_t otk[32], uint8_t out[512], const uint8_t *in,
 *     const uint8_t key[32], const uint8_t nonce[12]
 * )
 * Block 0 (scalar) -> otk[32], blocks 1..8 (SVE2) -> out[512] ^ in, or raw keystream if
 * in == NULL. Wipes [sp,#144..271].
 */
TURKEY_ASM_FUNC turkey_chacha20_otk_xor_8v_sve2_asm
    sub  sp, sp, #272
    SAVE_CALLEE_REGS
    TURKEY_ASM_ADR_LOCAL x9, .Lccs_sigma
    ldr  q0, [x9]
    ldp  q1, q2, [x3]
    ldr  w9,  [x4, #0]
    ldp  w10, w11, [x4, #4]
    stp  q0, q1, [sp, #144]
    str  q2,     [sp, #176]
    stp  wzr, w9, [sp, #192]
    stp  w10, w11, [sp, #200]
    mov  x25, x0
    mov  x26, x1
    mov  x27, x2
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
    TURKEY_ASM_ADR_LOCAL x9, .Lccs_cinc
    ldr  q28, [x9]
    add  v12.4s, v12.4s, v28.4s
    mov  v16.16b, v0.16b
    mov  v17.16b, v1.16b
    mov  v18.16b, v2.16b
    mov  v19.16b, v3.16b
    mov  v20.16b, v4.16b
    mov  v21.16b, v5.16b
    mov  v22.16b, v6.16b
    mov  v23.16b, v7.16b
    mov  v24.16b, v8.16b
    mov  v25.16b, v9.16b
    mov  v26.16b, v10.16b
    mov  v27.16b, v11.16b
    movi v28.4s, #4
    add  v28.4s, v28.4s, v12.4s
    mov  v29.16b, v13.16b
    mov  v30.16b, v14.16b
    mov  v31.16b, v15.16b
    LOAD_1G_STATE
    mov  w21, #0
    ldr  w22, [sp, #196]
    ldp  w23, w24, [sp, #200]
    mov  w0, #10
.p2align 4
.Lturkey_chacha20_otk_xor_8v_sve2_asm_r:
    DROUND_SVE_8V1G
    subs w0, w0, #1
    b.ne .Lturkey_chacha20_otk_xor_8v_sve2_asm_r
    ldp  w1, w2, [sp, #144]
    add  w8, w8, w1
    add  w9, w9, w2
    ldp  w1, w2, [sp, #152]
    add  w10, w10, w1
    add  w11, w11, w2
    ldp  w1, w2, [sp, #160]
    add  w12, w12, w1
    add  w13, w13, w2
    ldp  w1, w2, [sp, #168]
    add  w14, w14, w1
    add  w15, w15, w2
    stp  w8,  w9,  [x25, #0]
    stp  w10, w11, [x25, #8]
    stp  w12, w13, [x25, #16]
    stp  w14, w15, [x25, #24]
    cbz  x27, .Lturkey_chacha20_otk_xor_8v_sve2_asm_ks
    stp  q25, q26, [sp, #208]
    stp  q27, q28, [sp, #240]
    DUP_ROW 144
    ADD_ROW 0, 1, 2, 3
    ADD_ROW 16, 17, 18, 19
    TRANSPOSE_4V 0, 1, 2, 3
    ROW_XOR_STORE_4V 0, 1, 2, 3, x26, x27, 0
    TRANSPOSE_4V 16, 17, 18, 19
    ROW_XOR_STORE_4V 16, 17, 18, 19, x26, x27, 256
    ldp  q0, q1, [sp, #208]
    ldp  q2, q3, [sp, #240]
    DUP_ROW 160
    ADD_ROW 4, 5, 6, 7
    ADD_ROW 20, 21, 22, 23
    TRANSPOSE_4V 4, 5, 6, 7
    ROW_XOR_STORE_4V 4, 5, 6, 7, x26, x27, 16
    TRANSPOSE_4V 20, 21, 22, 23
    ROW_XOR_STORE_4V 20, 21, 22, 23, x26, x27, 272
    DUP_ROW 176
    ADD_ROW 8, 9, 10, 11
    ADD_ROW 24, 0, 1, 2
    TRANSPOSE_4V 8, 9, 10, 11
    ROW_XOR_STORE_4V 8, 9, 10, 11, x26, x27, 32
    TRANSPOSE_4V 24, 0, 1, 2
    ROW_XOR_STORE_4V 24, 0, 1, 2, x26, x27, 288
    TURKEY_ASM_ADR_LOCAL x9, .Lccs_cinc
    ldr  q25, [x9]
    movi v26.4s, #4
    add  v12.4s, v12.4s, v25.4s
    add  v25.4s, v25.4s, v26.4s
    add  v3.4s,  v3.4s,  v25.4s
    DUP_ROW_CTR 192, w28
    ADD_ROW 12, 13, 14, 15
    ADD_ROW 3, 29, 30, 31
    TRANSPOSE_4V 12, 13, 14, 15
    ROW_XOR_STORE_4V 12, 13, 14, 15, x26, x27, 48
    TRANSPOSE_4V 3, 29, 30, 31
    ROW_XOR_STORE_4V 3, 29, 30, 31, x26, x27, 304
    b    .Lturkey_chacha20_otk_xor_8v_sve2_asm_done
.Lturkey_chacha20_otk_xor_8v_sve2_asm_ks:
    stp  q25, q26, [sp, #208]
    stp  q27, q28, [sp, #240]
    DUP_ROW 144
    ADD_ROW 0, 1, 2, 3
    ADD_ROW 16, 17, 18, 19
    TRANSPOSE_4V 0, 1, 2, 3
    ROW_STORE_4V 0, 1, 2, 3, x26, 0
    TRANSPOSE_4V 16, 17, 18, 19
    ROW_STORE_4V 16, 17, 18, 19, x26, 256
    ldp  q0, q1, [sp, #208]
    ldp  q2, q3, [sp, #240]
    DUP_ROW 160
    ADD_ROW 4, 5, 6, 7
    ADD_ROW 20, 21, 22, 23
    TRANSPOSE_4V 4, 5, 6, 7
    ROW_STORE_4V 4, 5, 6, 7, x26, 16
    TRANSPOSE_4V 20, 21, 22, 23
    ROW_STORE_4V 20, 21, 22, 23, x26, 272
    DUP_ROW 176
    ADD_ROW 8, 9, 10, 11
    ADD_ROW 24, 0, 1, 2
    TRANSPOSE_4V 8, 9, 10, 11
    ROW_STORE_4V 8, 9, 10, 11, x26, 32
    TRANSPOSE_4V 24, 0, 1, 2
    ROW_STORE_4V 24, 0, 1, 2, x26, 288
    TURKEY_ASM_ADR_LOCAL x9, .Lccs_cinc
    ldr  q25, [x9]
    movi v26.4s, #4
    add  v12.4s, v12.4s, v25.4s
    add  v25.4s, v25.4s, v26.4s
    add  v3.4s,  v3.4s,  v25.4s
    DUP_ROW_CTR 192, w28
    ADD_ROW 12, 13, 14, 15
    ADD_ROW 3, 29, 30, 31
    TRANSPOSE_4V 12, 13, 14, 15
    ROW_STORE_4V 12, 13, 14, 15, x26, 48
    TRANSPOSE_4V 3, 29, 30, 31
    ROW_STORE_4V 3, 29, 30, 31, x26, 304
.Lturkey_chacha20_otk_xor_8v_sve2_asm_done:
    stp  xzr, xzr, [sp, #144]
    stp  xzr, xzr, [sp, #160]
    stp  xzr, xzr, [sp, #176]
    stp  xzr, xzr, [sp, #192]
    stp  xzr, xzr, [sp, #208]
    stp  xzr, xzr, [sp, #224]
    stp  xzr, xzr, [sp, #240]
    stp  xzr, xzr, [sp, #256]
    RESTORE_CALLEE_REGS
    add  sp, sp, #272
    ret
TURKEY_ASM_END turkey_chacha20_otk_xor_8v_sve2_asm

/*
 * void turkey_chacha20_ks_5blks_sve2_asm(
 *     uint8_t ks[320], const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12]
 * )
 * 4 SVE2 blocks (ctr..ctr+3) and 1 scalar block (ctr+4).
 * No secrets on the stack (state in v16..v19).
 */
TURKEY_ASM_FUNC turkey_chacha20_ks_5blks_sve2_asm
    sub  sp, sp, #112
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    TURKEY_ASM_ADR_LOCAL x4, .Lccs_sigma
    TURKEY_ASM_ADR_LOCAL x5, .Lccs_cinc
    ldr  q16, [x4]
    ldp  q17, q18, [x1]
    ldr  q20, [x5]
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
.Lturkey_chacha20_ks_5blks_sve2_asm_r:
    DROUND_SVE_4V1G
    subs w7, w7, #1
    b.ne .Lturkey_chacha20_ks_5blks_sve2_asm_r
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
TURKEY_ASM_END turkey_chacha20_ks_5blks_sve2_asm

/*
 * void turkey_chacha20_xor_9blks_sve2_asm(
 *     uint8_t *out, const uint8_t *in, size_t nchunks9,
 *     const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12]
 * )
 * 9 blocks (576 B) per iteration: 8 SVE2 and 1 scalar.
 * in == NULL stores raw keystream. Wipes [sp,#144..271].
 */
TURKEY_ASM_FUNC turkey_chacha20_xor_9blks_sve2_asm
    cbz  x2, .Lturkey_chacha20_xor_9blks_sve2_asm_ret
    sub  sp, sp, #272
    SAVE_CALLEE_REGS
    TURKEY_ASM_ADR_LOCAL x9, .Lccs_sigma
    ldr  q0, [x9]
    ldp  q1, q2, [x3]
    ldr  w9,  [x5, #0]
    ldp  w10, w11, [x5, #4]
    stp  q0, q1, [sp, #144]
    str  q2,     [sp, #176]
    stp  wzr, w9, [sp, #192]
    stp  w10, w11, [sp, #200]
    mov  x25, x0
    mov  x26, x1
    mov  x27, x2
    mov  w28, w4
.p2align 4
.Lturkey_chacha20_xor_9blks_sve2_asm_chunk:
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
    TURKEY_ASM_ADR_LOCAL x9, .Lccs_cinc
    ldr  q28, [x9]
    add  v12.4s, v12.4s, v28.4s
    mov  v16.16b, v0.16b
    mov  v17.16b, v1.16b
    mov  v18.16b, v2.16b
    mov  v19.16b, v3.16b
    mov  v20.16b, v4.16b
    mov  v21.16b, v5.16b
    mov  v22.16b, v6.16b
    mov  v23.16b, v7.16b
    mov  v24.16b, v8.16b
    mov  v25.16b, v9.16b
    mov  v26.16b, v10.16b
    mov  v27.16b, v11.16b
    movi v28.4s, #4
    add  v28.4s, v28.4s, v12.4s
    mov  v29.16b, v13.16b
    mov  v30.16b, v14.16b
    mov  v31.16b, v15.16b
    LOAD_1G_STATE
    add  w21, w28, #8
    ldr  w22, [sp, #196]
    ldp  w23, w24, [sp, #200]
    mov  w0, #10
.p2align 4
.Lturkey_chacha20_xor_9blks_sve2_asm_r:
    DROUND_SVE_8V1G
    subs w0, w0, #1
    b.ne .Lturkey_chacha20_xor_9blks_sve2_asm_r
    FEED_1G w1, w2
    FEED_1G_CTR w28, 8, w1, w2
    cbz  x26, .Lturkey_chacha20_xor_9blks_sve2_asm_ks
    ldr  x3, [x26, #512]
    eor  x8, x8, x3
    str  x8, [x25, #512]
    ldr  x3, [x26, #520]
    eor  x10, x10, x3
    str  x10, [x25, #520]
    ldr  x3, [x26, #528]
    eor  x12, x12, x3
    str  x12, [x25, #528]
    ldr  x3, [x26, #536]
    eor  x14, x14, x3
    str  x14, [x25, #536]
    ldr  x3, [x26, #544]
    eor  x16, x16, x3
    str  x16, [x25, #544]
    ldr  x3, [x26, #552]
    eor  x19, x19, x3
    str  x19, [x25, #552]
    ldr  x3, [x26, #560]
    eor  x21, x21, x3
    str  x21, [x25, #560]
    ldr  x3, [x26, #568]
    eor  x23, x23, x3
    str  x23, [x25, #568]
    stp  q25, q26, [sp, #208]
    stp  q27, q28, [sp, #240]
    DUP_ROW 144
    ADD_ROW 0, 1, 2, 3
    ADD_ROW 16, 17, 18, 19
    TRANSPOSE_4V 0, 1, 2, 3
    ROW_XOR_STORE_4V 0, 1, 2, 3, x25, x26, 0
    TRANSPOSE_4V 16, 17, 18, 19
    ROW_XOR_STORE_4V 16, 17, 18, 19, x25, x26, 256
    ldp  q0, q1, [sp, #208]
    ldp  q2, q3, [sp, #240]
    DUP_ROW 160
    ADD_ROW 4, 5, 6, 7
    ADD_ROW 20, 21, 22, 23
    TRANSPOSE_4V 4, 5, 6, 7
    ROW_XOR_STORE_4V 4, 5, 6, 7, x25, x26, 16
    TRANSPOSE_4V 20, 21, 22, 23
    ROW_XOR_STORE_4V 20, 21, 22, 23, x25, x26, 272
    DUP_ROW 176
    ADD_ROW 8, 9, 10, 11
    ADD_ROW 24, 0, 1, 2
    TRANSPOSE_4V 8, 9, 10, 11
    ROW_XOR_STORE_4V 8, 9, 10, 11, x25, x26, 32
    TRANSPOSE_4V 24, 0, 1, 2
    ROW_XOR_STORE_4V 24, 0, 1, 2, x25, x26, 288
    TURKEY_ASM_ADR_LOCAL x9, .Lccs_cinc
    ldr  q25, [x9]
    movi v26.4s, #4
    add  v12.4s, v12.4s, v25.4s
    add  v25.4s, v25.4s, v26.4s
    add  v3.4s,  v3.4s,  v25.4s
    DUP_ROW_CTR 192, w28
    ADD_ROW 12, 13, 14, 15
    ADD_ROW 3, 29, 30, 31
    TRANSPOSE_4V 12, 13, 14, 15
    ROW_XOR_STORE_4V 12, 13, 14, 15, x25, x26, 48
    TRANSPOSE_4V 3, 29, 30, 31
    ROW_XOR_STORE_4V 3, 29, 30, 31, x25, x26, 304
    add  x26, x26, #576
    b    .Lturkey_chacha20_xor_9blks_sve2_asm_next
.Lturkey_chacha20_xor_9blks_sve2_asm_ks:
    STORE_1G x25, 512
    stp  q25, q26, [sp, #208]
    stp  q27, q28, [sp, #240]
    DUP_ROW 144
    ADD_ROW 0, 1, 2, 3
    ADD_ROW 16, 17, 18, 19
    TRANSPOSE_4V 0, 1, 2, 3
    ROW_STORE_4V 0, 1, 2, 3, x25, 0
    TRANSPOSE_4V 16, 17, 18, 19
    ROW_STORE_4V 16, 17, 18, 19, x25, 256
    ldp  q0, q1, [sp, #208]
    ldp  q2, q3, [sp, #240]
    DUP_ROW 160
    ADD_ROW 4, 5, 6, 7
    ADD_ROW 20, 21, 22, 23
    TRANSPOSE_4V 4, 5, 6, 7
    ROW_STORE_4V 4, 5, 6, 7, x25, 16
    TRANSPOSE_4V 20, 21, 22, 23
    ROW_STORE_4V 20, 21, 22, 23, x25, 272
    DUP_ROW 176
    ADD_ROW 8, 9, 10, 11
    ADD_ROW 24, 0, 1, 2
    TRANSPOSE_4V 8, 9, 10, 11
    ROW_STORE_4V 8, 9, 10, 11, x25, 32
    TRANSPOSE_4V 24, 0, 1, 2
    ROW_STORE_4V 24, 0, 1, 2, x25, 288
    TURKEY_ASM_ADR_LOCAL x9, .Lccs_cinc
    ldr  q25, [x9]
    movi v26.4s, #4
    add  v12.4s, v12.4s, v25.4s
    add  v25.4s, v25.4s, v26.4s
    add  v3.4s,  v3.4s,  v25.4s
    DUP_ROW_CTR 192, w28
    ADD_ROW 12, 13, 14, 15
    ADD_ROW 3, 29, 30, 31
    TRANSPOSE_4V 12, 13, 14, 15
    ROW_STORE_4V 12, 13, 14, 15, x25, 48
    TRANSPOSE_4V 3, 29, 30, 31
    ROW_STORE_4V 3, 29, 30, 31, x25, 304
.Lturkey_chacha20_xor_9blks_sve2_asm_next:
    add  x25, x25, #576
    add  w28, w28, #9
    subs x27, x27, #1
    b.ne .Lturkey_chacha20_xor_9blks_sve2_asm_chunk
    stp  xzr, xzr, [sp, #144]
    stp  xzr, xzr, [sp, #160]
    stp  xzr, xzr, [sp, #176]
    stp  xzr, xzr, [sp, #192]
    stp  xzr, xzr, [sp, #208]
    stp  xzr, xzr, [sp, #224]
    stp  xzr, xzr, [sp, #240]
    stp  xzr, xzr, [sp, #256]
    RESTORE_CALLEE_REGS
    add  sp, sp, #272
.Lturkey_chacha20_xor_9blks_sve2_asm_ret:
    ret
TURKEY_ASM_END turkey_chacha20_xor_9blks_sve2_asm

/*
 * void turkey_chacha20_seal_stitch_sve2_asm(const turkey_arm64_stitch_args_t *a)
 * ChaCha20 (8 SVE2 blocks, 512 B per iteration) interleaved with 8 Poly1305 steps over the
 * previous ciphertext, spread across all 10 double rounds.
 * If a->prev_ct == NULL, chunk 0 runs ChaCha20 alone and sets prev_ct = ct.
 * If a->pt == NULL, stores raw keystream (a->last_blks == 7 writes 448 B on the last chunk).
 * Wipes [sp,#144..287].
 */
TURKEY_ASM_FUNC turkey_chacha20_seal_stitch_sve2_asm
    ldr  x2, [x0, #16]
    cbz  x2, .Lturkey_chacha20_seal_stitch_sve2_asm_ret
    sub  sp, sp, #288
    SAVE_CALLEE_REGS
    ldr  x7,  [x0, #24]
    ldr  x8,  [x0, #32]
    TURKEY_ASM_ADR_LOCAL x9, .Lccs_sigma
    ldr  q0, [x9]
    ldp  q1, q2, [x7]
    ldr  w9,  [x8, #0]
    ldp  w10, w11, [x8, #4]
    stp  q0, q1, [sp, #144]
    str  q2,     [sp, #176]
    stp  wzr, w9, [sp, #192]
    stp  w10, w11, [sp, #200]
    ldr  x5,  [x0, #40]
    ldr  x6,  [x0, #48]
    ldr  x3,  [x0, #56]
    ldr  w4,  [x0, #64]
    ldr  w7,  [x0, #68]
    str  w7,  [sp, #272]
    ldp  x24, x25, [x5, #0]
    ldr  x26,      [x5, #16]
    mov  x17, #1
    ldp  x0,  x1,  [x0, #0]
.p2align 4
.Lturkey_chacha20_seal_stitch_sve2_asm_chunk:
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
    TURKEY_ASM_ADR_LOCAL x9, .Lccs_cinc
    ldr  q28, [x9]
    add  v12.4s, v12.4s, v28.4s
    mov  v16.16b, v0.16b
    mov  v17.16b, v1.16b
    mov  v18.16b, v2.16b
    mov  v19.16b, v3.16b
    mov  v20.16b, v4.16b
    mov  v21.16b, v5.16b
    mov  v22.16b, v6.16b
    mov  v23.16b, v7.16b
    mov  v24.16b, v8.16b
    mov  v25.16b, v9.16b
    mov  v26.16b, v10.16b
    mov  v27.16b, v11.16b
    movi v28.4s, #4
    add  v28.4s, v28.4s, v12.4s
    mov  v29.16b, v13.16b
    mov  v30.16b, v14.16b
    mov  v31.16b, v15.16b
    cbz  x3, .Lturkey_chacha20_seal_stitch_sve2_asm_plain
    mov  w27, #2
.p2align 4
.Lturkey_chacha20_seal_stitch_sve2_asm_rsp:
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    ldp  x13, x14, [x3, #48]
    ldp  x15, x16, [x6, #0]
    mul   x8,  x13, x15
    umulh x9,  x13, x15
    mul   x19, x13, x16
    umulh x10, x13, x16
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    mul   x20, x14, x15
    umulh x21, x14, x15
    mul   x22, x14, x16
    umulh x11, x14, x16
    adds  x9,  x9,  x19
    xar  z12.s, z12.s, z0.s, #16
    xar  z13.s, z13.s, z1.s, #16
    xar  z14.s, z14.s, z2.s, #16
    xar  z15.s, z15.s, z3.s, #16
    adcs  x10, x10, x22
    adc   x11, x11, xzr
    adds  x9,  x9,  x20
    xar  z28.s, z28.s, z16.s, #16
    xar  z29.s, z29.s, z17.s, #16
    xar  z30.s, z30.s, z18.s, #16
    xar  z31.s, z31.s, z19.s, #16
    adcs  x10, x10, x21
    adc   x11, x11, xzr
    adds  x10, x10, x15
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adcs  x11, x11, x16
    adc   x12, xzr, xzr
    ldp  x13, x14, [x3, #32]
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    ldp  x15, x16, [x6, #32]
    ldr  x23,      [x6, #48]
    mul   x19, x13, x15
    umulh x20, x13, x15
    xar  z4.s, z4.s, z8.s, #20
    xar  z5.s, z5.s, z9.s, #20
    xar  z6.s, z6.s, z10.s, #20
    xar  z7.s, z7.s, z11.s, #20
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    xar  z20.s, z20.s, z24.s, #20
    xar  z21.s, z21.s, z25.s, #20
    xar  z22.s, z22.s, z26.s, #20
    xar  z23.s, z23.s, z27.s, #20
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    mul   x19, x13, x16
    umulh x20, x13, x16
    mul   x21, x14, x23
    umulh x22, x14, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x14, x15
    umulh x20, x14, x15
    xar  z12.s, z12.s, z0.s, #24
    xar  z13.s, z13.s, z1.s, #24
    xar  z14.s, z14.s, z2.s, #24
    xar  z15.s, z15.s, z3.s, #24
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x16
    xar  z28.s, z28.s, z16.s, #24
    xar  z29.s, z29.s, z17.s, #24
    xar  z30.s, z30.s, z18.s, #24
    xar  z31.s, z31.s, z19.s, #24
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #16]
    xar  z4.s, z4.s, z8.s, #25
    xar  z5.s, z5.s, z9.s, #25
    xar  z6.s, z6.s, z10.s, #25
    xar  z7.s, z7.s, z11.s, #25
    ldp  x15, x16, [x6, #64]
    ldr  x23,      [x6, #80]
    mul   x19, x13, x15
    umulh x20, x13, x15
    xar  z20.s, z20.s, z24.s, #25
    xar  z21.s, z21.s, z25.s, #25
    xar  z22.s, z22.s, z26.s, #25
    xar  z23.s, z23.s, z27.s, #25
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    mul   x19, x13, x16
    umulh x20, x13, x16
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    mul   x21, x14, x23
    umulh x22, x14, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    xar  z15.s, z15.s, z0.s, #16
    xar  z12.s, z12.s, z1.s, #16
    xar  z13.s, z13.s, z2.s, #16
    xar  z14.s, z14.s, z3.s, #16
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x14, x15
    umulh x20, x14, x15
    xar  z31.s, z31.s, z16.s, #16
    xar  z28.s, z28.s, z17.s, #16
    xar  z29.s, z29.s, z18.s, #16
    xar  z30.s, z30.s, z19.s, #16
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x16
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    xar  z5.s, z5.s, z10.s, #20
    xar  z6.s, z6.s, z11.s, #20
    xar  z7.s, z7.s, z8.s, #20
    xar  z4.s, z4.s, z9.s, #20
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #0]
    xar  z21.s, z21.s, z26.s, #20
    xar  z22.s, z22.s, z27.s, #20
    xar  z23.s, z23.s, z24.s, #20
    xar  z20.s, z20.s, z25.s, #20
    add  x3, x3, #64
    ldp  x15, x16, [x6, #96]
    ldr  x23, [x6, #112]
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    adds  x24, x24, x13
    adcs  x25, x25, x14
    adc   x26, x26, x17
    mul   x19, x24, x15
    umulh x20, x24, x15
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    mul   x21, x25, x16
    umulh x22, x25, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    xar  z15.s, z15.s, z0.s, #24
    xar  z12.s, z12.s, z1.s, #24
    xar  z13.s, z13.s, z2.s, #24
    xar  z14.s, z14.s, z3.s, #24
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    xar  z31.s, z31.s, z16.s, #24
    xar  z28.s, z28.s, z17.s, #24
    xar  z29.s, z29.s, z18.s, #24
    xar  z30.s, z30.s, z19.s, #24
    mul   x19, x24, x16
    umulh x20, x24, x16
    mul   x21, x26, x16
    umulh x22, x26, x16
    adds  x9,  x9,  x19
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    mul   x19, x25, x15
    umulh x20, x25, x15
    mul   x21, x25, x23
    umulh x22, x25, x23
    adds  x9,  x9,  x19
    xar  z5.s, z5.s, z10.s, #25
    xar  z6.s, z6.s, z11.s, #25
    xar  z7.s, z7.s, z8.s, #25
    xar  z4.s, z4.s, z9.s, #25
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    xar  z21.s, z21.s, z26.s, #25
    xar  z22.s, z22.s, z27.s, #25
    xar  z23.s, z23.s, z24.s, #25
    xar  z20.s, z20.s, z25.s, #25
    mul   x19, x26, x15
    umulh x20, x26, x15
    madd  x12, x26, x23, x12
    adds  x10, x10, x19
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    mul   x19, x24, x23
    umulh x20, x24, x23
    adds  x10, x10, x19
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    xar  z12.s, z12.s, z0.s, #16
    xar  z13.s, z13.s, z1.s, #16
    xar  z14.s, z14.s, z2.s, #16
    xar  z15.s, z15.s, z3.s, #16
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    lsl   x19, x13, #2
    xar  z28.s, z28.s, z16.s, #16
    xar  z29.s, z29.s, z17.s, #16
    xar  z30.s, z30.s, z18.s, #16
    xar  z31.s, z31.s, z19.s, #16
    extr  x20, x14, x13, #62
    extr  x21, x15, x14, #62
    adds  x19, x19, x13
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adcs  x20, x20, x14
    adc   x21, x21, x15
    and   x26, x10, #3
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    adds  x24, x8,  x19
    adcs  x25, x9,  x20
    adc   x26, x26, x21
    xar  z4.s, z4.s, z8.s, #20
    xar  z5.s, z5.s, z9.s, #20
    xar  z6.s, z6.s, z10.s, #20
    xar  z7.s, z7.s, z11.s, #20
    and   x19, x26, #-4
    add   x19, x19, x26, lsr #2
    and   x26, x26, #3
    xar  z20.s, z20.s, z24.s, #20
    xar  z21.s, z21.s, z25.s, #20
    xar  z22.s, z22.s, z26.s, #20
    xar  z23.s, z23.s, z27.s, #20
    adds  x24, x24, x19
    adcs  x25, x25, xzr
    adc   x26, x26, xzr
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    ldp  x13, x14, [x3, #48]
    ldp  x15, x16, [x6, #0]
    mul   x8,  x13, x15
    umulh x9,  x13, x15
    mul   x19, x13, x16
    umulh x10, x13, x16
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    mul   x20, x14, x15
    umulh x21, x14, x15
    mul   x22, x14, x16
    umulh x11, x14, x16
    adds  x9,  x9,  x19
    xar  z12.s, z12.s, z0.s, #24
    xar  z13.s, z13.s, z1.s, #24
    xar  z14.s, z14.s, z2.s, #24
    xar  z15.s, z15.s, z3.s, #24
    adcs  x10, x10, x22
    adc   x11, x11, xzr
    adds  x9,  x9,  x20
    xar  z28.s, z28.s, z16.s, #24
    xar  z29.s, z29.s, z17.s, #24
    xar  z30.s, z30.s, z18.s, #24
    xar  z31.s, z31.s, z19.s, #24
    adcs  x10, x10, x21
    adc   x11, x11, xzr
    adds  x10, x10, x15
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adcs  x11, x11, x16
    adc   x12, xzr, xzr
    ldp  x13, x14, [x3, #32]
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    ldp  x15, x16, [x6, #32]
    ldr  x23,      [x6, #48]
    mul   x19, x13, x15
    umulh x20, x13, x15
    xar  z4.s, z4.s, z8.s, #25
    xar  z5.s, z5.s, z9.s, #25
    xar  z6.s, z6.s, z10.s, #25
    xar  z7.s, z7.s, z11.s, #25
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    xar  z20.s, z20.s, z24.s, #25
    xar  z21.s, z21.s, z25.s, #25
    xar  z22.s, z22.s, z26.s, #25
    xar  z23.s, z23.s, z27.s, #25
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    mul   x19, x13, x16
    umulh x20, x13, x16
    mul   x21, x14, x23
    umulh x22, x14, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x14, x15
    umulh x20, x14, x15
    xar  z15.s, z15.s, z0.s, #16
    xar  z12.s, z12.s, z1.s, #16
    xar  z13.s, z13.s, z2.s, #16
    xar  z14.s, z14.s, z3.s, #16
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x16
    xar  z31.s, z31.s, z16.s, #16
    xar  z28.s, z28.s, z17.s, #16
    xar  z29.s, z29.s, z18.s, #16
    xar  z30.s, z30.s, z19.s, #16
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #16]
    xar  z5.s, z5.s, z10.s, #20
    xar  z6.s, z6.s, z11.s, #20
    xar  z7.s, z7.s, z8.s, #20
    xar  z4.s, z4.s, z9.s, #20
    ldp  x15, x16, [x6, #64]
    ldr  x23,      [x6, #80]
    mul   x19, x13, x15
    umulh x20, x13, x15
    xar  z21.s, z21.s, z26.s, #20
    xar  z22.s, z22.s, z27.s, #20
    xar  z23.s, z23.s, z24.s, #20
    xar  z20.s, z20.s, z25.s, #20
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    mul   x19, x13, x16
    umulh x20, x13, x16
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    mul   x21, x14, x23
    umulh x22, x14, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    xar  z15.s, z15.s, z0.s, #24
    xar  z12.s, z12.s, z1.s, #24
    xar  z13.s, z13.s, z2.s, #24
    xar  z14.s, z14.s, z3.s, #24
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x14, x15
    umulh x20, x14, x15
    xar  z31.s, z31.s, z16.s, #24
    xar  z28.s, z28.s, z17.s, #24
    xar  z29.s, z29.s, z18.s, #24
    xar  z30.s, z30.s, z19.s, #24
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x16
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    xar  z5.s, z5.s, z10.s, #25
    xar  z6.s, z6.s, z11.s, #25
    xar  z7.s, z7.s, z8.s, #25
    xar  z4.s, z4.s, z9.s, #25
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #0]
    xar  z21.s, z21.s, z26.s, #25
    xar  z22.s, z22.s, z27.s, #25
    xar  z23.s, z23.s, z24.s, #25
    xar  z20.s, z20.s, z25.s, #25
    add  x3, x3, #64
    ldp  x15, x16, [x6, #96]
    ldr  x23, [x6, #112]
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    adds  x24, x24, x13
    adcs  x25, x25, x14
    adc   x26, x26, x17
    mul   x19, x24, x15
    umulh x20, x24, x15
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    mul   x21, x25, x16
    umulh x22, x25, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    xar  z12.s, z12.s, z0.s, #16
    xar  z13.s, z13.s, z1.s, #16
    xar  z14.s, z14.s, z2.s, #16
    xar  z15.s, z15.s, z3.s, #16
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    xar  z28.s, z28.s, z16.s, #16
    xar  z29.s, z29.s, z17.s, #16
    xar  z30.s, z30.s, z18.s, #16
    xar  z31.s, z31.s, z19.s, #16
    mul   x19, x24, x16
    umulh x20, x24, x16
    mul   x21, x26, x16
    umulh x22, x26, x16
    adds  x9,  x9,  x19
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    mul   x19, x25, x15
    umulh x20, x25, x15
    mul   x21, x25, x23
    umulh x22, x25, x23
    adds  x9,  x9,  x19
    xar  z4.s, z4.s, z8.s, #20
    xar  z5.s, z5.s, z9.s, #20
    xar  z6.s, z6.s, z10.s, #20
    xar  z7.s, z7.s, z11.s, #20
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    xar  z20.s, z20.s, z24.s, #20
    xar  z21.s, z21.s, z25.s, #20
    xar  z22.s, z22.s, z26.s, #20
    xar  z23.s, z23.s, z27.s, #20
    mul   x19, x26, x15
    umulh x20, x26, x15
    madd  x12, x26, x23, x12
    adds  x10, x10, x19
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    mul   x19, x24, x23
    umulh x20, x24, x23
    adds  x10, x10, x19
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    xar  z12.s, z12.s, z0.s, #24
    xar  z13.s, z13.s, z1.s, #24
    xar  z14.s, z14.s, z2.s, #24
    xar  z15.s, z15.s, z3.s, #24
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    lsl   x19, x13, #2
    xar  z28.s, z28.s, z16.s, #24
    xar  z29.s, z29.s, z17.s, #24
    xar  z30.s, z30.s, z18.s, #24
    xar  z31.s, z31.s, z19.s, #24
    extr  x20, x14, x13, #62
    extr  x21, x15, x14, #62
    adds  x19, x19, x13
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adcs  x20, x20, x14
    adc   x21, x21, x15
    and   x26, x10, #3
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    adds  x24, x8,  x19
    adcs  x25, x9,  x20
    adc   x26, x26, x21
    xar  z4.s, z4.s, z8.s, #25
    xar  z5.s, z5.s, z9.s, #25
    xar  z6.s, z6.s, z10.s, #25
    xar  z7.s, z7.s, z11.s, #25
    and   x19, x26, #-4
    add   x19, x19, x26, lsr #2
    and   x26, x26, #3
    xar  z20.s, z20.s, z24.s, #25
    xar  z21.s, z21.s, z25.s, #25
    xar  z22.s, z22.s, z26.s, #25
    xar  z23.s, z23.s, z27.s, #25
    adds  x24, x24, x19
    adcs  x25, x25, xzr
    adc   x26, x26, xzr
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    ldp  x13, x14, [x3, #48]
    ldp  x15, x16, [x6, #0]
    mul   x8,  x13, x15
    umulh x9,  x13, x15
    mul   x19, x13, x16
    umulh x10, x13, x16
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    mul   x20, x14, x15
    umulh x21, x14, x15
    mul   x22, x14, x16
    umulh x11, x14, x16
    adds  x9,  x9,  x19
    xar  z15.s, z15.s, z0.s, #16
    xar  z12.s, z12.s, z1.s, #16
    xar  z13.s, z13.s, z2.s, #16
    xar  z14.s, z14.s, z3.s, #16
    adcs  x10, x10, x22
    adc   x11, x11, xzr
    adds  x9,  x9,  x20
    xar  z31.s, z31.s, z16.s, #16
    xar  z28.s, z28.s, z17.s, #16
    xar  z29.s, z29.s, z18.s, #16
    xar  z30.s, z30.s, z19.s, #16
    adcs  x10, x10, x21
    adc   x11, x11, xzr
    adds  x10, x10, x15
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adcs  x11, x11, x16
    adc   x12, xzr, xzr
    ldp  x13, x14, [x3, #32]
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    ldp  x15, x16, [x6, #32]
    ldr  x23,      [x6, #48]
    mul   x19, x13, x15
    umulh x20, x13, x15
    xar  z5.s, z5.s, z10.s, #20
    xar  z6.s, z6.s, z11.s, #20
    xar  z7.s, z7.s, z8.s, #20
    xar  z4.s, z4.s, z9.s, #20
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    xar  z21.s, z21.s, z26.s, #20
    xar  z22.s, z22.s, z27.s, #20
    xar  z23.s, z23.s, z24.s, #20
    xar  z20.s, z20.s, z25.s, #20
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    mul   x19, x13, x16
    umulh x20, x13, x16
    mul   x21, x14, x23
    umulh x22, x14, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x14, x15
    umulh x20, x14, x15
    xar  z15.s, z15.s, z0.s, #24
    xar  z12.s, z12.s, z1.s, #24
    xar  z13.s, z13.s, z2.s, #24
    xar  z14.s, z14.s, z3.s, #24
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x16
    xar  z31.s, z31.s, z16.s, #24
    xar  z28.s, z28.s, z17.s, #24
    xar  z29.s, z29.s, z18.s, #24
    xar  z30.s, z30.s, z19.s, #24
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #16]
    xar  z5.s, z5.s, z10.s, #25
    xar  z6.s, z6.s, z11.s, #25
    xar  z7.s, z7.s, z8.s, #25
    xar  z4.s, z4.s, z9.s, #25
    ldp  x15, x16, [x6, #64]
    ldr  x23,      [x6, #80]
    mul   x19, x13, x15
    umulh x20, x13, x15
    xar  z21.s, z21.s, z26.s, #25
    xar  z22.s, z22.s, z27.s, #25
    xar  z23.s, z23.s, z24.s, #25
    xar  z20.s, z20.s, z25.s, #25
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    mul   x19, x13, x16
    umulh x20, x13, x16
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    mul   x21, x14, x23
    umulh x22, x14, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    xar  z12.s, z12.s, z0.s, #16
    xar  z13.s, z13.s, z1.s, #16
    xar  z14.s, z14.s, z2.s, #16
    xar  z15.s, z15.s, z3.s, #16
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x14, x15
    umulh x20, x14, x15
    xar  z28.s, z28.s, z16.s, #16
    xar  z29.s, z29.s, z17.s, #16
    xar  z30.s, z30.s, z18.s, #16
    xar  z31.s, z31.s, z19.s, #16
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x16
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    xar  z4.s, z4.s, z8.s, #20
    xar  z5.s, z5.s, z9.s, #20
    xar  z6.s, z6.s, z10.s, #20
    xar  z7.s, z7.s, z11.s, #20
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #0]
    xar  z20.s, z20.s, z24.s, #20
    xar  z21.s, z21.s, z25.s, #20
    xar  z22.s, z22.s, z26.s, #20
    xar  z23.s, z23.s, z27.s, #20
    add  x3, x3, #64
    ldp  x15, x16, [x6, #96]
    ldr  x23, [x6, #112]
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    adds  x24, x24, x13
    adcs  x25, x25, x14
    adc   x26, x26, x17
    mul   x19, x24, x15
    umulh x20, x24, x15
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    mul   x21, x25, x16
    umulh x22, x25, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    xar  z12.s, z12.s, z0.s, #24
    xar  z13.s, z13.s, z1.s, #24
    xar  z14.s, z14.s, z2.s, #24
    xar  z15.s, z15.s, z3.s, #24
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    xar  z28.s, z28.s, z16.s, #24
    xar  z29.s, z29.s, z17.s, #24
    xar  z30.s, z30.s, z18.s, #24
    xar  z31.s, z31.s, z19.s, #24
    mul   x19, x24, x16
    umulh x20, x24, x16
    mul   x21, x26, x16
    umulh x22, x26, x16
    adds  x9,  x9,  x19
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    mul   x19, x25, x15
    umulh x20, x25, x15
    mul   x21, x25, x23
    umulh x22, x25, x23
    adds  x9,  x9,  x19
    xar  z4.s, z4.s, z8.s, #25
    xar  z5.s, z5.s, z9.s, #25
    xar  z6.s, z6.s, z10.s, #25
    xar  z7.s, z7.s, z11.s, #25
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    xar  z20.s, z20.s, z24.s, #25
    xar  z21.s, z21.s, z25.s, #25
    xar  z22.s, z22.s, z26.s, #25
    xar  z23.s, z23.s, z27.s, #25
    mul   x19, x26, x15
    umulh x20, x26, x15
    madd  x12, x26, x23, x12
    adds  x10, x10, x19
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    mul   x19, x24, x23
    umulh x20, x24, x23
    adds  x10, x10, x19
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    xar  z15.s, z15.s, z0.s, #16
    xar  z12.s, z12.s, z1.s, #16
    xar  z13.s, z13.s, z2.s, #16
    xar  z14.s, z14.s, z3.s, #16
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    lsl   x19, x13, #2
    xar  z31.s, z31.s, z16.s, #16
    xar  z28.s, z28.s, z17.s, #16
    xar  z29.s, z29.s, z18.s, #16
    xar  z30.s, z30.s, z19.s, #16
    extr  x20, x14, x13, #62
    extr  x21, x15, x14, #62
    adds  x19, x19, x13
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adcs  x20, x20, x14
    adc   x21, x21, x15
    and   x26, x10, #3
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    adds  x24, x8,  x19
    adcs  x25, x9,  x20
    adc   x26, x26, x21
    xar  z5.s, z5.s, z10.s, #20
    xar  z6.s, z6.s, z11.s, #20
    xar  z7.s, z7.s, z8.s, #20
    xar  z4.s, z4.s, z9.s, #20
    and   x19, x26, #-4
    add   x19, x19, x26, lsr #2
    and   x26, x26, #3
    xar  z21.s, z21.s, z26.s, #20
    xar  z22.s, z22.s, z27.s, #20
    xar  z23.s, z23.s, z24.s, #20
    xar  z20.s, z20.s, z25.s, #20
    adds  x24, x24, x19
    adcs  x25, x25, xzr
    adc   x26, x26, xzr
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    ldp  x13, x14, [x3, #48]
    ldp  x15, x16, [x6, #0]
    mul   x8,  x13, x15
    umulh x9,  x13, x15
    mul   x19, x13, x16
    umulh x10, x13, x16
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    mul   x20, x14, x15
    umulh x21, x14, x15
    mul   x22, x14, x16
    umulh x11, x14, x16
    adds  x9,  x9,  x19
    xar  z15.s, z15.s, z0.s, #24
    xar  z12.s, z12.s, z1.s, #24
    xar  z13.s, z13.s, z2.s, #24
    xar  z14.s, z14.s, z3.s, #24
    adcs  x10, x10, x22
    adc   x11, x11, xzr
    adds  x9,  x9,  x20
    xar  z31.s, z31.s, z16.s, #24
    xar  z28.s, z28.s, z17.s, #24
    xar  z29.s, z29.s, z18.s, #24
    xar  z30.s, z30.s, z19.s, #24
    adcs  x10, x10, x21
    adc   x11, x11, xzr
    adds  x10, x10, x15
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adcs  x11, x11, x16
    adc   x12, xzr, xzr
    ldp  x13, x14, [x3, #32]
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    ldp  x15, x16, [x6, #32]
    ldr  x23,      [x6, #48]
    mul   x19, x13, x15
    umulh x20, x13, x15
    xar  z5.s, z5.s, z10.s, #25
    xar  z6.s, z6.s, z11.s, #25
    xar  z7.s, z7.s, z8.s, #25
    xar  z4.s, z4.s, z9.s, #25
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    xar  z21.s, z21.s, z26.s, #25
    xar  z22.s, z22.s, z27.s, #25
    xar  z23.s, z23.s, z24.s, #25
    xar  z20.s, z20.s, z25.s, #25
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    mul   x19, x13, x16
    umulh x20, x13, x16
    mul   x21, x14, x23
    umulh x22, x14, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x14, x15
    umulh x20, x14, x15
    xar  z12.s, z12.s, z0.s, #16
    xar  z13.s, z13.s, z1.s, #16
    xar  z14.s, z14.s, z2.s, #16
    xar  z15.s, z15.s, z3.s, #16
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x16
    xar  z28.s, z28.s, z16.s, #16
    xar  z29.s, z29.s, z17.s, #16
    xar  z30.s, z30.s, z18.s, #16
    xar  z31.s, z31.s, z19.s, #16
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #16]
    xar  z4.s, z4.s, z8.s, #20
    xar  z5.s, z5.s, z9.s, #20
    xar  z6.s, z6.s, z10.s, #20
    xar  z7.s, z7.s, z11.s, #20
    ldp  x15, x16, [x6, #64]
    ldr  x23,      [x6, #80]
    mul   x19, x13, x15
    umulh x20, x13, x15
    xar  z20.s, z20.s, z24.s, #20
    xar  z21.s, z21.s, z25.s, #20
    xar  z22.s, z22.s, z26.s, #20
    xar  z23.s, z23.s, z27.s, #20
    mul   x21, x14, x16
    umulh x22, x14, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    mul   x19, x13, x16
    umulh x20, x13, x16
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    mul   x21, x14, x23
    umulh x22, x14, x23
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    xar  z12.s, z12.s, z0.s, #24
    xar  z13.s, z13.s, z1.s, #24
    xar  z14.s, z14.s, z2.s, #24
    xar  z15.s, z15.s, z3.s, #24
    adcs  x11, x11, x21
    adc   x12, x12, x22
    mul   x19, x14, x15
    umulh x20, x14, x15
    xar  z28.s, z28.s, z16.s, #24
    xar  z29.s, z29.s, z17.s, #24
    xar  z30.s, z30.s, z18.s, #24
    xar  z31.s, z31.s, z19.s, #24
    adds  x9,  x9,  x19
    adcs  x10, x10, x20
    adcs  x11, x11, x16
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    adc   x12, x12, x23
    mul   x19, x13, x23
    umulh x20, x13, x23
    adds  x10, x10, x19
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    adds  x10, x10, x15
    xar  z4.s, z4.s, z8.s, #25
    xar  z5.s, z5.s, z9.s, #25
    xar  z6.s, z6.s, z10.s, #25
    xar  z7.s, z7.s, z11.s, #25
    adcs  x11, x11, xzr
    adc   x12, x12, xzr
    ldp  x13, x14, [x3, #0]
    xar  z20.s, z20.s, z24.s, #25
    xar  z21.s, z21.s, z25.s, #25
    xar  z22.s, z22.s, z26.s, #25
    xar  z23.s, z23.s, z27.s, #25
    add  x3, x3, #64
    ldp  x15, x16, [x6, #96]
    ldr  x23, [x6, #112]
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    adds  x24, x24, x13
    adcs  x25, x25, x14
    adc   x26, x26, x17
    mul   x19, x24, x15
    umulh x20, x24, x15
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    mul   x21, x25, x16
    umulh x22, x25, x16
    adds  x8,  x8,  x19
    adcs  x9,  x9,  x20
    xar  z15.s, z15.s, z0.s, #16
    xar  z12.s, z12.s, z1.s, #16
    xar  z13.s, z13.s, z2.s, #16
    xar  z14.s, z14.s, z3.s, #16
    adcs  x10, x10, x21
    adcs  x11, x11, x22
    adc   x12, x12, xzr
    xar  z31.s, z31.s, z16.s, #16
    xar  z28.s, z28.s, z17.s, #16
    xar  z29.s, z29.s, z18.s, #16
    xar  z30.s, z30.s, z19.s, #16
    mul   x19, x24, x16
    umulh x20, x24, x16
    mul   x21, x26, x16
    umulh x22, x26, x16
    adds  x9,  x9,  x19
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    mul   x19, x25, x15
    umulh x20, x25, x15
    mul   x21, x25, x23
    umulh x22, x25, x23
    adds  x9,  x9,  x19
    xar  z5.s, z5.s, z10.s, #20
    xar  z6.s, z6.s, z11.s, #20
    xar  z7.s, z7.s, z8.s, #20
    xar  z4.s, z4.s, z9.s, #20
    adcs  x10, x10, x20
    adcs  x11, x11, x21
    adc   x12, x12, x22
    xar  z21.s, z21.s, z26.s, #20
    xar  z22.s, z22.s, z27.s, #20
    xar  z23.s, z23.s, z24.s, #20
    xar  z20.s, z20.s, z25.s, #20
    mul   x19, x26, x15
    umulh x20, x26, x15
    madd  x12, x26, x23, x12
    adds  x10, x10, x19
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    mul   x19, x24, x23
    umulh x20, x24, x23
    adds  x10, x10, x19
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    adcs  x11, x11, x20
    adc   x12, x12, xzr
    extr  x13, x11, x10, #2
    xar  z15.s, z15.s, z0.s, #24
    xar  z12.s, z12.s, z1.s, #24
    xar  z13.s, z13.s, z2.s, #24
    xar  z14.s, z14.s, z3.s, #24
    extr  x14, x12, x11, #2
    lsr   x15, x12, #2
    lsl   x19, x13, #2
    xar  z31.s, z31.s, z16.s, #24
    xar  z28.s, z28.s, z17.s, #24
    xar  z29.s, z29.s, z18.s, #24
    xar  z30.s, z30.s, z19.s, #24
    extr  x20, x14, x13, #62
    extr  x21, x15, x14, #62
    adds  x19, x19, x13
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    adcs  x20, x20, x14
    adc   x21, x21, x15
    and   x26, x10, #3
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    adds  x24, x8,  x19
    adcs  x25, x9,  x20
    adc   x26, x26, x21
    xar  z5.s, z5.s, z10.s, #25
    xar  z6.s, z6.s, z11.s, #25
    xar  z7.s, z7.s, z8.s, #25
    xar  z4.s, z4.s, z9.s, #25
    and   x19, x26, #-4
    add   x19, x19, x26, lsr #2
    and   x26, x26, #3
    xar  z21.s, z21.s, z26.s, #25
    xar  z22.s, z22.s, z27.s, #25
    xar  z23.s, z23.s, z24.s, #25
    xar  z20.s, z20.s, z25.s, #25
    adds  x24, x24, x19
    adcs  x25, x25, xzr
    adc   x26, x26, xzr
    subs w27, w27, #1
    b.ne .Lturkey_chacha20_seal_stitch_sve2_asm_rsp
    b    .Lturkey_chacha20_seal_stitch_sve2_asm_out
.Lturkey_chacha20_seal_stitch_sve2_asm_plain:
    mov  x3, x0
    mov  w27, #10
.p2align 4
.Lturkey_chacha20_seal_stitch_sve2_asm_rp:
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    xar  z12.s, z12.s, z0.s, #16
    xar  z13.s, z13.s, z1.s, #16
    xar  z14.s, z14.s, z2.s, #16
    xar  z15.s, z15.s, z3.s, #16
    xar  z28.s, z28.s, z16.s, #16
    xar  z29.s, z29.s, z17.s, #16
    xar  z30.s, z30.s, z18.s, #16
    xar  z31.s, z31.s, z19.s, #16
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    xar  z4.s, z4.s, z8.s, #20
    xar  z5.s, z5.s, z9.s, #20
    xar  z6.s, z6.s, z10.s, #20
    xar  z7.s, z7.s, z11.s, #20
    xar  z20.s, z20.s, z24.s, #20
    xar  z21.s, z21.s, z25.s, #20
    xar  z22.s, z22.s, z26.s, #20
    xar  z23.s, z23.s, z27.s, #20
    add  v0.4s, v0.4s, v4.4s
    add  v1.4s, v1.4s, v5.4s
    add  v2.4s, v2.4s, v6.4s
    add  v3.4s, v3.4s, v7.4s
    add  v16.4s, v16.4s, v20.4s
    add  v17.4s, v17.4s, v21.4s
    add  v18.4s, v18.4s, v22.4s
    add  v19.4s, v19.4s, v23.4s
    xar  z12.s, z12.s, z0.s, #24
    xar  z13.s, z13.s, z1.s, #24
    xar  z14.s, z14.s, z2.s, #24
    xar  z15.s, z15.s, z3.s, #24
    xar  z28.s, z28.s, z16.s, #24
    xar  z29.s, z29.s, z17.s, #24
    xar  z30.s, z30.s, z18.s, #24
    xar  z31.s, z31.s, z19.s, #24
    add  v8.4s, v8.4s, v12.4s
    add  v9.4s, v9.4s, v13.4s
    add  v10.4s, v10.4s, v14.4s
    add  v11.4s, v11.4s, v15.4s
    add  v24.4s, v24.4s, v28.4s
    add  v25.4s, v25.4s, v29.4s
    add  v26.4s, v26.4s, v30.4s
    add  v27.4s, v27.4s, v31.4s
    xar  z4.s, z4.s, z8.s, #25
    xar  z5.s, z5.s, z9.s, #25
    xar  z6.s, z6.s, z10.s, #25
    xar  z7.s, z7.s, z11.s, #25
    xar  z20.s, z20.s, z24.s, #25
    xar  z21.s, z21.s, z25.s, #25
    xar  z22.s, z22.s, z26.s, #25
    xar  z23.s, z23.s, z27.s, #25
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    xar  z15.s, z15.s, z0.s, #16
    xar  z12.s, z12.s, z1.s, #16
    xar  z13.s, z13.s, z2.s, #16
    xar  z14.s, z14.s, z3.s, #16
    xar  z31.s, z31.s, z16.s, #16
    xar  z28.s, z28.s, z17.s, #16
    xar  z29.s, z29.s, z18.s, #16
    xar  z30.s, z30.s, z19.s, #16
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    xar  z5.s, z5.s, z10.s, #20
    xar  z6.s, z6.s, z11.s, #20
    xar  z7.s, z7.s, z8.s, #20
    xar  z4.s, z4.s, z9.s, #20
    xar  z21.s, z21.s, z26.s, #20
    xar  z22.s, z22.s, z27.s, #20
    xar  z23.s, z23.s, z24.s, #20
    xar  z20.s, z20.s, z25.s, #20
    add  v0.4s, v0.4s, v5.4s
    add  v1.4s, v1.4s, v6.4s
    add  v2.4s, v2.4s, v7.4s
    add  v3.4s, v3.4s, v4.4s
    add  v16.4s, v16.4s, v21.4s
    add  v17.4s, v17.4s, v22.4s
    add  v18.4s, v18.4s, v23.4s
    add  v19.4s, v19.4s, v20.4s
    xar  z15.s, z15.s, z0.s, #24
    xar  z12.s, z12.s, z1.s, #24
    xar  z13.s, z13.s, z2.s, #24
    xar  z14.s, z14.s, z3.s, #24
    xar  z31.s, z31.s, z16.s, #24
    xar  z28.s, z28.s, z17.s, #24
    xar  z29.s, z29.s, z18.s, #24
    xar  z30.s, z30.s, z19.s, #24
    add  v10.4s, v10.4s, v15.4s
    add  v11.4s, v11.4s, v12.4s
    add  v8.4s, v8.4s, v13.4s
    add  v9.4s, v9.4s, v14.4s
    add  v26.4s, v26.4s, v31.4s
    add  v27.4s, v27.4s, v28.4s
    add  v24.4s, v24.4s, v29.4s
    add  v25.4s, v25.4s, v30.4s
    xar  z5.s, z5.s, z10.s, #25
    xar  z6.s, z6.s, z11.s, #25
    xar  z7.s, z7.s, z8.s, #25
    xar  z4.s, z4.s, z9.s, #25
    xar  z21.s, z21.s, z26.s, #25
    xar  z22.s, z22.s, z27.s, #25
    xar  z23.s, z23.s, z24.s, #25
    xar  z20.s, z20.s, z25.s, #25
    subs w27, w27, #1
    b.ne .Lturkey_chacha20_seal_stitch_sve2_asm_rp
.Lturkey_chacha20_seal_stitch_sve2_asm_out:
    cbz  x1, .Lturkey_chacha20_seal_stitch_sve2_asm_ks_chk
    stp  q25, q26, [sp, #208]
    stp  q27, q28, [sp, #240]
    DUP_ROW 144
    ADD_ROW 0, 1, 2, 3
    ADD_ROW 16, 17, 18, 19
    TRANSPOSE_4V 0, 1, 2, 3
    ROW_XOR_STORE_4V 0, 1, 2, 3, x0, x1, 0
    TRANSPOSE_4V 16, 17, 18, 19
    ROW_XOR_STORE_4V 16, 17, 18, 19, x0, x1, 256
    ldp  q0, q1, [sp, #208]
    ldp  q2, q3, [sp, #240]
    DUP_ROW 160
    ADD_ROW 4, 5, 6, 7
    ADD_ROW 20, 21, 22, 23
    TRANSPOSE_4V 4, 5, 6, 7
    ROW_XOR_STORE_4V 4, 5, 6, 7, x0, x1, 16
    TRANSPOSE_4V 20, 21, 22, 23
    ROW_XOR_STORE_4V 20, 21, 22, 23, x0, x1, 272
    DUP_ROW 176
    ADD_ROW 8, 9, 10, 11
    ADD_ROW 24, 0, 1, 2
    TRANSPOSE_4V 8, 9, 10, 11
    ROW_XOR_STORE_4V 8, 9, 10, 11, x0, x1, 32
    TRANSPOSE_4V 24, 0, 1, 2
    ROW_XOR_STORE_4V 24, 0, 1, 2, x0, x1, 288
    TURKEY_ASM_ADR_LOCAL x28, .Lccs_cinc
    ldr  q25, [x28]
    movi v26.4s, #4
    add  v12.4s, v12.4s, v25.4s
    add  v25.4s, v25.4s, v26.4s
    add  v3.4s,  v3.4s,  v25.4s
    DUP_ROW_CTR 192, w4
    ADD_ROW 12, 13, 14, 15
    ADD_ROW 3, 29, 30, 31
    TRANSPOSE_4V 12, 13, 14, 15
    ROW_XOR_STORE_4V 12, 13, 14, 15, x0, x1, 48
    TRANSPOSE_4V 3, 29, 30, 31
    ROW_XOR_STORE_4V 3, 29, 30, 31, x0, x1, 304
    add  x1, x1, #512
    b    .Lturkey_chacha20_seal_stitch_sve2_asm_next
.Lturkey_chacha20_seal_stitch_sve2_asm_ks_chk:
    cmp  x2, #1
    b.ne .Lturkey_chacha20_seal_stitch_sve2_asm_ks8
    ldr  w28, [sp, #272]
    cmp  w28, #7
    b.eq .Lturkey_chacha20_seal_stitch_sve2_asm_ks7
.Lturkey_chacha20_seal_stitch_sve2_asm_ks8:
    stp  q25, q26, [sp, #208]
    stp  q27, q28, [sp, #240]
    DUP_ROW 144
    ADD_ROW 0, 1, 2, 3
    ADD_ROW 16, 17, 18, 19
    TRANSPOSE_4V 0, 1, 2, 3
    ROW_STORE_4V 0, 1, 2, 3, x0, 0
    TRANSPOSE_4V 16, 17, 18, 19
    ROW_STORE_4V 16, 17, 18, 19, x0, 256
    ldp  q0, q1, [sp, #208]
    ldp  q2, q3, [sp, #240]
    DUP_ROW 160
    ADD_ROW 4, 5, 6, 7
    ADD_ROW 20, 21, 22, 23
    TRANSPOSE_4V 4, 5, 6, 7
    ROW_STORE_4V 4, 5, 6, 7, x0, 16
    TRANSPOSE_4V 20, 21, 22, 23
    ROW_STORE_4V 20, 21, 22, 23, x0, 272
    DUP_ROW 176
    ADD_ROW 8, 9, 10, 11
    ADD_ROW 24, 0, 1, 2
    TRANSPOSE_4V 8, 9, 10, 11
    ROW_STORE_4V 8, 9, 10, 11, x0, 32
    TRANSPOSE_4V 24, 0, 1, 2
    ROW_STORE_4V 24, 0, 1, 2, x0, 288
    TURKEY_ASM_ADR_LOCAL x28, .Lccs_cinc
    ldr  q25, [x28]
    movi v26.4s, #4
    add  v12.4s, v12.4s, v25.4s
    add  v25.4s, v25.4s, v26.4s
    add  v3.4s,  v3.4s,  v25.4s
    DUP_ROW_CTR 192, w4
    ADD_ROW 12, 13, 14, 15
    ADD_ROW 3, 29, 30, 31
    TRANSPOSE_4V 12, 13, 14, 15
    ROW_STORE_4V 12, 13, 14, 15, x0, 48
    TRANSPOSE_4V 3, 29, 30, 31
    ROW_STORE_4V 3, 29, 30, 31, x0, 304
    b    .Lturkey_chacha20_seal_stitch_sve2_asm_next
.Lturkey_chacha20_seal_stitch_sve2_asm_ks7:
    stp  q25, q26, [sp, #208]
    stp  q27, q28, [sp, #240]
    DUP_ROW 144
    ADD_ROW 0, 1, 2, 3
    ADD_ROW 16, 17, 18, 19
    TRANSPOSE_4V 0, 1, 2, 3
    ROW_STORE_4V 0, 1, 2, 3, x0, 0
    zip1 v25.4s, v16.4s, v17.4s
    zip2 v26.4s, v16.4s, v17.4s
    zip1 v27.4s, v18.4s, v19.4s
    zip2 v28.4s, v18.4s, v19.4s
    zip1 v16.2d, v25.2d, v27.2d
    zip2 v17.2d, v25.2d, v27.2d
    zip1 v18.2d, v26.2d, v28.2d
    str  q16, [x0, #256]
    str  q17, [x0, #320]
    str  q18, [x0, #384]
    ldp  q0, q1, [sp, #208]
    ldp  q2, q3, [sp, #240]
    DUP_ROW 160
    ADD_ROW 4, 5, 6, 7
    ADD_ROW 20, 21, 22, 23
    TRANSPOSE_4V 4, 5, 6, 7
    ROW_STORE_4V 4, 5, 6, 7, x0, 16
    zip1 v25.4s, v20.4s, v21.4s
    zip2 v26.4s, v20.4s, v21.4s
    zip1 v27.4s, v22.4s, v23.4s
    zip2 v28.4s, v22.4s, v23.4s
    zip1 v20.2d, v25.2d, v27.2d
    zip2 v21.2d, v25.2d, v27.2d
    zip1 v22.2d, v26.2d, v28.2d
    str  q20, [x0, #272]
    str  q21, [x0, #336]
    str  q22, [x0, #400]
    DUP_ROW 176
    ADD_ROW 8, 9, 10, 11
    ADD_ROW 24, 0, 1, 2
    TRANSPOSE_4V 8, 9, 10, 11
    ROW_STORE_4V 8, 9, 10, 11, x0, 32
    zip1 v25.4s, v24.4s, v0.4s
    zip2 v26.4s, v24.4s, v0.4s
    zip1 v27.4s, v1.4s, v2.4s
    zip2 v28.4s, v1.4s, v2.4s
    zip1 v24.2d, v25.2d, v27.2d
    zip2 v0.2d, v25.2d, v27.2d
    zip1 v1.2d, v26.2d, v28.2d
    str  q24, [x0, #288]
    str  q0, [x0, #352]
    str  q1, [x0, #416]
    TURKEY_ASM_ADR_LOCAL x28, .Lccs_cinc
    ldr  q25, [x28]
    movi v26.4s, #4
    add  v12.4s, v12.4s, v25.4s
    add  v25.4s, v25.4s, v26.4s
    add  v3.4s,  v3.4s,  v25.4s
    DUP_ROW_CTR 192, w4
    ADD_ROW 12, 13, 14, 15
    ADD_ROW 3, 29, 30, 31
    TRANSPOSE_4V 12, 13, 14, 15
    ROW_STORE_4V 12, 13, 14, 15, x0, 48
    zip1 v25.4s, v3.4s, v29.4s
    zip2 v26.4s, v3.4s, v29.4s
    zip1 v27.4s, v30.4s, v31.4s
    zip2 v28.4s, v30.4s, v31.4s
    zip1 v3.2d, v25.2d, v27.2d
    zip2 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    str  q3, [x0, #304]
    str  q29, [x0, #368]
    str  q30, [x0, #432]
.Lturkey_chacha20_seal_stitch_sve2_asm_next:
    add  x0, x0, #512
    add  w4, w4, #8
    subs x2, x2, #1
    b.ne .Lturkey_chacha20_seal_stitch_sve2_asm_chunk
    stp  x24, x25, [x5, #0]
    str  x26,      [x5, #16]
    stp  xzr, xzr, [sp, #144]
    stp  xzr, xzr, [sp, #160]
    stp  xzr, xzr, [sp, #176]
    stp  xzr, xzr, [sp, #192]
    stp  xzr, xzr, [sp, #208]
    stp  xzr, xzr, [sp, #224]
    stp  xzr, xzr, [sp, #240]
    stp  xzr, xzr, [sp, #256]
    stp  xzr, xzr, [sp, #272]
    RESTORE_CALLEE_REGS
    add  sp, sp, #288
.Lturkey_chacha20_seal_stitch_sve2_asm_ret:
    ret
TURKEY_ASM_END turkey_chacha20_seal_stitch_sve2_asm

TURKEY_ASM_RODATA
.p2align 4
.Lccs_sigma:
    .word 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
.p2align 4
.Lccs_cinc:
    .word 0, 1, 2, 3
.p2align 4
.Lccs_pclamp:
    .quad 0x0ffffffc0fffffff, 0x0ffffffc0ffffffc

TURKEY_ASM_NOTES
