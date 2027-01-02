/*
 * curve25519_x4_neon.S - 4-way NEON X25519 ladder, Ed25519 batch point decoding and Pippenger
 * steps, radix 2^25.5 (MIT OR Apache-2.0).
 *
 * Stack scratch is wiped before return.
 */

#include "arm64_asm_abi.inc"

/*
 * 4-way field macros, radix 2^25.5.
 * The current field element is in v20..v29; v0..v19 hold 64-bit accumulators
 * during mul/sqr; x9, x10, x15 are scratch.
 */

.macro LOAD_FE4_RAW b, o, dst
    .if \dst == 20
    ldp     q20, q21, [\b, #(\o)]
    ldp     q22, q23, [\b, #(\o + 32)]
    ldp     q24, q25, [\b, #(\o + 64)]
    ldp     q26, q27, [\b, #(\o + 96)]
    ldp     q28, q29, [\b, #(\o + 128)]
    .elseif \dst == 0
    ldp     q0, q1, [\b, #(\o)]
    ldp     q2, q3, [\b, #(\o + 32)]
    ldp     q4, q5, [\b, #(\o + 64)]
    ldp     q6, q7, [\b, #(\o + 96)]
    ldp     q8, q9, [\b, #(\o + 128)]
    .else
    ldp     q10, q11, [\b, #(\o)]
    ldp     q12, q13, [\b, #(\o + 32)]
    ldp     q14, q15, [\b, #(\o + 64)]
    ldp     q16, q17, [\b, #(\o + 96)]
    ldp     q18, q19, [\b, #(\o + 128)]
    .endif
.endm

.macro LOAD_FE4 base, off=0, dst=20
    .if (\off + 128) <= 1008
    LOAD_FE4_RAW \base, \off, \dst
    .else
    add     x15, \base, #\off
    LOAD_FE4_RAW x15, 0, \dst
    .endif
.endm

.macro STORE_FE4_RAW b, o, src
    .if \src == 20
    stp     q20, q21, [\b, #(\o)]
    stp     q22, q23, [\b, #(\o + 32)]
    stp     q24, q25, [\b, #(\o + 64)]
    stp     q26, q27, [\b, #(\o + 96)]
    stp     q28, q29, [\b, #(\o + 128)]
    .else
    stp     q0, q1, [\b, #(\o)]
    stp     q2, q3, [\b, #(\o + 32)]
    stp     q4, q5, [\b, #(\o + 64)]
    stp     q6, q7, [\b, #(\o + 96)]
    stp     q8, q9, [\b, #(\o + 128)]
    .endif
.endm

.macro STORE_FE4 base, off=0, src=20
    .if (\off + 128) <= 1008
    STORE_FE4_RAW \base, \off, \src
    .else
    add     x15, \base, #\off
    STORE_FE4_RAW x15, 0, \src
    .endif
.endm

/* Multiply f (at [f_base, #f_off]) by g (in v20..v29) -> v20..v29. */
/* Even limbs first, then odd, with i=5 last so the carry overlaps the umlal. */
.macro FE4_MUL_GREG f_base, f_off=0
    .if (\f_off + 144) <= 1008
    FE4_MUL_GREG_RAW \f_base, \f_off
    .else
    add     x15, \f_base, #\f_off
    FE4_MUL_GREG_RAW x15, 0
    .endif
.endm

.macro FE4_MUL_GREG_RAW fb, fo
    ldp     q30, q31, [\fb, #(\fo + 128)]
    umull   v16.2d, v30.2s, v20.2s
    umull2  v17.2d, v30.4s, v20.4s
    umull   v18.2d, v31.2s, v20.2s
    umull2  v19.2d, v31.4s, v20.4s
    ldp     q30, q31, [\fb, #(\fo + 96)]
    umull   v12.2d, v30.2s, v20.2s
    umull2  v13.2d, v30.4s, v20.4s
    umull   v14.2d, v31.2s, v20.2s
    umull2  v15.2d, v31.4s, v20.4s
    ldp     q30, q31, [\fb, #(\fo + 64)]
    umull   v8.2d, v30.2s, v20.2s
    umull2  v9.2d, v30.4s, v20.4s
    umull   v10.2d, v31.2s, v20.2s
    umull2  v11.2d, v31.4s, v20.4s
    ldp     q30, q31, [\fb, #(\fo + 32)]
    umull   v4.2d, v30.2s, v20.2s
    umull2  v5.2d, v30.4s, v20.4s
    umull   v6.2d, v31.2s, v20.2s
    umull2  v7.2d, v31.4s, v20.4s
    ldp     q30, q31, [\fb, #(\fo + 0)]
    umull   v0.2d, v30.2s, v20.2s
    umull2  v1.2d, v30.4s, v20.4s
    umull   v2.2d, v31.2s, v20.2s
    umull2  v3.2d, v31.4s, v20.4s
    movi    v20.4s, #19
    ldr     q31, [\fb, #(\fo + 32)]
    umlal   v2.2d, v30.2s, v21.2s
    umlal2  v3.2d, v30.4s, v21.4s
    umlal   v4.2d, v30.2s, v22.2s
    umlal2  v5.2d, v30.4s, v22.4s
    umlal   v6.2d, v30.2s, v23.2s
    umlal2  v7.2d, v30.4s, v23.4s
    umlal   v8.2d, v30.2s, v24.2s
    umlal2  v9.2d, v30.4s, v24.4s
    umlal   v10.2d, v30.2s, v25.2s
    umlal2  v11.2d, v30.4s, v25.4s
    umlal   v12.2d, v30.2s, v26.2s
    umlal2  v13.2d, v30.4s, v26.4s
    umlal   v14.2d, v30.2s, v27.2s
    umlal2  v15.2d, v30.4s, v27.4s
    umlal   v16.2d, v30.2s, v28.2s
    umlal2  v17.2d, v30.4s, v28.4s
    umlal   v18.2d, v30.2s, v29.2s
    umlal2  v19.2d, v30.4s, v29.4s
    mov     v30.16b, v31.16b
    mul     v31.4s, v30.4s, v20.4s
    umlal   v6.2d, v30.2s, v21.2s
    umlal2  v7.2d, v30.4s, v21.4s
    umlal   v8.2d, v30.2s, v22.2s
    umlal2  v9.2d, v30.4s, v22.4s
    umlal   v10.2d, v30.2s, v23.2s
    umlal2  v11.2d, v30.4s, v23.4s
    umlal   v12.2d, v30.2s, v24.2s
    umlal2  v13.2d, v30.4s, v24.4s
    umlal   v14.2d, v30.2s, v25.2s
    umlal2  v15.2d, v30.4s, v25.4s
    umlal   v16.2d, v30.2s, v26.2s
    umlal2  v17.2d, v30.4s, v26.4s
    umlal   v18.2d, v30.2s, v27.2s
    umlal2  v19.2d, v30.4s, v27.4s
    ldr     q30, [\fb, #(\fo + 64)]
    umlal   v0.2d, v31.2s, v28.2s
    umlal2  v1.2d, v31.4s, v28.4s
    umlal   v2.2d, v31.2s, v29.2s
    umlal2  v3.2d, v31.4s, v29.4s
    mul     v31.4s, v30.4s, v20.4s
    umlal   v10.2d, v30.2s, v21.2s
    umlal2  v11.2d, v30.4s, v21.4s
    umlal   v12.2d, v30.2s, v22.2s
    umlal2  v13.2d, v30.4s, v22.4s
    umlal   v14.2d, v30.2s, v23.2s
    umlal2  v15.2d, v30.4s, v23.4s
    umlal   v16.2d, v30.2s, v24.2s
    umlal2  v17.2d, v30.4s, v24.4s
    umlal   v18.2d, v30.2s, v25.2s
    umlal2  v19.2d, v30.4s, v25.4s
    ldr     q30, [\fb, #(\fo + 96)]
    umlal   v0.2d, v31.2s, v26.2s
    umlal2  v1.2d, v31.4s, v26.4s
    umlal   v2.2d, v31.2s, v27.2s
    umlal2  v3.2d, v31.4s, v27.4s
    umlal   v4.2d, v31.2s, v28.2s
    umlal2  v5.2d, v31.4s, v28.4s
    umlal   v6.2d, v31.2s, v29.2s
    umlal2  v7.2d, v31.4s, v29.4s
    mul     v31.4s, v30.4s, v20.4s
    umlal   v14.2d, v30.2s, v21.2s
    umlal2  v15.2d, v30.4s, v21.4s
    umlal   v16.2d, v30.2s, v22.2s
    umlal2  v17.2d, v30.4s, v22.4s
    umlal   v18.2d, v30.2s, v23.2s
    umlal2  v19.2d, v30.4s, v23.4s
    ldr     q30, [\fb, #(\fo + 128)]
    umlal   v0.2d, v31.2s, v24.2s
    umlal2  v1.2d, v31.4s, v24.4s
    umlal   v2.2d, v31.2s, v25.2s
    umlal2  v3.2d, v31.4s, v25.4s
    umlal   v4.2d, v31.2s, v26.2s
    umlal2  v5.2d, v31.4s, v26.4s
    umlal   v6.2d, v31.2s, v27.2s
    umlal2  v7.2d, v31.4s, v27.4s
    umlal   v8.2d, v31.2s, v28.2s
    umlal2  v9.2d, v31.4s, v28.4s
    umlal   v10.2d, v31.2s, v29.2s
    umlal2  v11.2d, v31.4s, v29.4s
    mul     v31.4s, v30.4s, v20.4s
    umlal   v18.2d, v30.2s, v21.2s
    umlal2  v19.2d, v30.4s, v21.4s
    ldr     q30, [\fb, #(\fo + 16)]
    umlal   v0.2d, v31.2s, v22.2s
    umlal2  v1.2d, v31.4s, v22.4s
    umlal   v2.2d, v31.2s, v23.2s
    umlal2  v3.2d, v31.4s, v23.4s
    add     v23.4s, v23.4s, v23.4s
    umlal   v4.2d, v31.2s, v24.2s
    umlal2  v5.2d, v31.4s, v24.4s
    umlal   v6.2d, v31.2s, v25.2s
    umlal2  v7.2d, v31.4s, v25.4s
    add     v25.4s, v25.4s, v25.4s
    umlal   v8.2d, v31.2s, v26.2s
    umlal2  v9.2d, v31.4s, v26.4s
    umlal   v10.2d, v31.2s, v27.2s
    umlal2  v11.2d, v31.4s, v27.4s
    add     v27.4s, v27.4s, v27.4s
    umlal   v12.2d, v31.2s, v28.2s
    umlal2  v13.2d, v31.4s, v28.4s
    umlal   v14.2d, v31.2s, v29.2s
    umlal2  v15.2d, v31.4s, v29.4s
    add     v29.4s, v29.4s, v29.4s
    add     v21.4s, v21.4s, v21.4s
    mul     v31.4s, v30.4s, v20.4s
    umlal   v4.2d, v30.2s, v21.2s
    umlal2  v5.2d, v30.4s, v21.4s
    umlal   v6.2d, v30.2s, v22.2s
    umlal2  v7.2d, v30.4s, v22.4s
    umlal   v8.2d, v30.2s, v23.2s
    umlal2  v9.2d, v30.4s, v23.4s
    umlal   v10.2d, v30.2s, v24.2s
    umlal2  v11.2d, v30.4s, v24.4s
    umlal   v12.2d, v30.2s, v25.2s
    umlal2  v13.2d, v30.4s, v25.4s
    umlal   v14.2d, v30.2s, v26.2s
    umlal2  v15.2d, v30.4s, v26.4s
    umlal   v16.2d, v30.2s, v27.2s
    umlal2  v17.2d, v30.4s, v27.4s
    umlal   v18.2d, v30.2s, v28.2s
    umlal2  v19.2d, v30.4s, v28.4s
    ldr     q30, [\fb, #(\fo + 48)]
    umlal   v0.2d, v31.2s, v29.2s
    umlal2  v1.2d, v31.4s, v29.4s
    mul     v31.4s, v30.4s, v20.4s
    umlal   v8.2d, v30.2s, v21.2s
    umlal2  v9.2d, v30.4s, v21.4s
    umlal   v10.2d, v30.2s, v22.2s
    umlal2  v11.2d, v30.4s, v22.4s
    umlal   v12.2d, v30.2s, v23.2s
    umlal2  v13.2d, v30.4s, v23.4s
    umlal   v14.2d, v30.2s, v24.2s
    umlal2  v15.2d, v30.4s, v24.4s
    umlal   v16.2d, v30.2s, v25.2s
    umlal2  v17.2d, v30.4s, v25.4s
    umlal   v18.2d, v30.2s, v26.2s
    umlal2  v19.2d, v30.4s, v26.4s
    ldr     q30, [\fb, #(\fo + 112)]
    umlal   v0.2d, v31.2s, v27.2s
    umlal2  v1.2d, v31.4s, v27.4s
    umlal   v2.2d, v31.2s, v28.2s
    umlal2  v3.2d, v31.4s, v28.4s
    umlal   v4.2d, v31.2s, v29.2s
    umlal2  v5.2d, v31.4s, v29.4s
    mul     v31.4s, v30.4s, v20.4s
    umlal   v16.2d, v30.2s, v21.2s
    umlal2  v17.2d, v30.4s, v21.4s
    umlal   v18.2d, v30.2s, v22.2s
    umlal2  v19.2d, v30.4s, v22.4s
    ldr     q30, [\fb, #(\fo + 144)]
    umlal   v0.2d, v31.2s, v23.2s
    umlal2  v1.2d, v31.4s, v23.4s
    umlal   v2.2d, v31.2s, v24.2s
    umlal2  v3.2d, v31.4s, v24.4s
    umlal   v4.2d, v31.2s, v25.2s
    umlal2  v5.2d, v31.4s, v25.4s
    umlal   v6.2d, v31.2s, v26.2s
    umlal2  v7.2d, v31.4s, v26.4s
    umlal   v8.2d, v31.2s, v27.2s
    umlal2  v9.2d, v31.4s, v27.4s
    umlal   v10.2d, v31.2s, v28.2s
    umlal2  v11.2d, v31.4s, v28.4s
    umlal   v12.2d, v31.2s, v29.2s
    umlal2  v13.2d, v31.4s, v29.4s
    mul     v31.4s, v30.4s, v20.4s
    ldr     q30, [\fb, #(\fo + 80)]
    umlal   v0.2d, v31.2s, v21.2s
    umlal2  v1.2d, v31.4s, v21.4s
    umlal   v2.2d, v31.2s, v22.2s
    umlal2  v3.2d, v31.4s, v22.4s
    umlal   v4.2d, v31.2s, v23.2s
    umlal2  v5.2d, v31.4s, v23.4s
    umlal   v6.2d, v31.2s, v24.2s
    umlal2  v7.2d, v31.4s, v24.4s
    umlal   v8.2d, v31.2s, v25.2s
    umlal2  v9.2d, v31.4s, v25.4s
    umlal   v10.2d, v31.2s, v26.2s
    umlal2  v11.2d, v31.4s, v26.4s
    umlal   v12.2d, v31.2s, v27.2s
    umlal2  v13.2d, v31.4s, v27.4s
    umlal   v14.2d, v31.2s, v28.2s
    umlal2  v15.2d, v31.4s, v28.4s
    umlal   v16.2d, v31.2s, v29.2s
    umlal2  v17.2d, v31.4s, v29.4s
    mul     v31.4s, v30.4s, v20.4s
    mov     w9, #0x3ffffff
    mov     w10, #0x1ffffff
    dup     v20.2d, x9
    umlal   v12.2d, v30.2s, v21.2s
    umlal2  v13.2d, v30.4s, v21.4s
    umlal   v14.2d, v30.2s, v22.2s
    umlal2  v15.2d, v30.4s, v22.4s
    usra    v12.2d, v10.2d, #25
    usra    v13.2d, v11.2d, #25
    umlal   v16.2d, v30.2s, v23.2s
    umlal2  v17.2d, v30.4s, v23.4s
    umlal   v18.2d, v30.2s, v24.2s
    umlal2  v19.2d, v30.4s, v24.4s
    dup     v30.2d, x10
    usra    v14.2d, v12.2d, #26
    usra    v15.2d, v13.2d, #26
    umlal   v0.2d, v31.2s, v25.2s
    umlal2  v1.2d, v31.4s, v25.4s
    and     v10.16b, v10.16b, v30.16b
    and     v11.16b, v11.16b, v30.16b
    and     v12.16b, v12.16b, v20.16b
    and     v13.16b, v13.16b, v20.16b
    umlal   v2.2d, v31.2s, v26.2s
    umlal2  v3.2d, v31.4s, v26.4s
    usra    v16.2d, v14.2d, #25
    usra    v17.2d, v15.2d, #25
    usra    v2.2d, v0.2d, #26
    usra    v3.2d, v1.2d, #26
    umlal   v4.2d, v31.2s, v27.2s
    umlal2  v5.2d, v31.4s, v27.4s
    and     v0.16b, v0.16b, v20.16b
    and     v1.16b, v1.16b, v20.16b
    usra    v18.2d, v16.2d, #26
    usra    v19.2d, v17.2d, #26
    usra    v4.2d, v2.2d, #25
    usra    v5.2d, v3.2d, #25
    umlal   v6.2d, v31.2s, v28.2s
    umlal2  v7.2d, v31.4s, v28.4s
    and     v2.16b, v2.16b, v30.16b
    and     v3.16b, v3.16b, v30.16b
    ushr    v22.2d, v18.2d, #25
    ushr    v23.2d, v19.2d, #25
    umlal   v8.2d, v31.2s, v29.2s
    umlal2  v9.2d, v31.4s, v29.4s
    usra    v6.2d, v4.2d, #26
    usra    v7.2d, v5.2d, #26
    shl     v24.2d, v22.2d, #1
    shl     v25.2d, v23.2d, #1
    shl     v26.2d, v22.2d, #4
    shl     v27.2d, v23.2d, #4
    usra    v8.2d, v6.2d, #25
    usra    v9.2d, v7.2d, #25
    add     v24.2d, v24.2d, v22.2d
    add     v25.2d, v25.2d, v23.2d
    add     v24.2d, v24.2d, v26.2d
    add     v25.2d, v25.2d, v27.2d
    usra    v10.2d, v8.2d, #26
    usra    v11.2d, v9.2d, #26
    add     v0.2d, v0.2d, v24.2d
    add     v1.2d, v1.2d, v25.2d
    usra    v12.2d, v10.2d, #25
    usra    v13.2d, v11.2d, #25
    usra    v2.2d, v0.2d, #26
    usra    v3.2d, v1.2d, #26
    uzp1    v20.4s, v0.4s, v1.4s
    uzp1    v21.4s, v2.4s, v3.4s
    uzp1    v22.4s, v4.4s, v5.4s
    uzp1    v23.4s, v6.4s, v7.4s
    uzp1    v24.4s, v8.4s, v9.4s
    uzp1    v25.4s, v10.4s, v11.4s
    uzp1    v26.4s, v12.4s, v13.4s
    uzp1    v27.4s, v14.4s, v15.4s
    uzp1    v28.4s, v16.4s, v17.4s
    uzp1    v29.4s, v18.4s, v19.4s
    bic     v20.4s, #0xfc, lsl #24
    bic     v22.4s, #0xfc, lsl #24
    bic     v23.4s, #0xfe, lsl #24
    bic     v24.4s, #0xfc, lsl #24
    bic     v25.4s, #0xfe, lsl #24
    bic     v27.4s, #0xfe, lsl #24
    bic     v28.4s, #0xfc, lsl #24
    bic     v29.4s, #0xfe, lsl #24
.endm

/* Square v20..v29 in place. */
.macro FE4_SQR_REG
    umull   v0.2d, v20.2s, v20.2s
    umull2  v1.2d, v20.4s, v20.4s
    add     v30.4s, v20.4s, v20.4s
    movi    v20.4s, #19
    umull   v2.2d, v30.2s, v21.2s
    umull2  v3.2d, v30.4s, v21.4s
    umull   v4.2d, v30.2s, v22.2s
    umull2  v5.2d, v30.4s, v22.4s
    umull   v6.2d, v30.2s, v23.2s
    umull2  v7.2d, v30.4s, v23.4s
    umull   v8.2d, v30.2s, v24.2s
    umull2  v9.2d, v30.4s, v24.4s
    umull   v10.2d, v30.2s, v25.2s
    umull2  v11.2d, v30.4s, v25.4s
    umull   v12.2d, v30.2s, v26.2s
    umull2  v13.2d, v30.4s, v26.4s
    umull   v14.2d, v30.2s, v27.2s
    umull2  v15.2d, v30.4s, v27.4s
    umull   v16.2d, v30.2s, v28.2s
    umull2  v17.2d, v30.4s, v28.4s
    umull   v18.2d, v30.2s, v29.2s
    umull2  v19.2d, v30.4s, v29.4s
    add     v30.4s, v21.4s, v21.4s
    add     v31.4s, v30.4s, v30.4s
    umlal   v4.2d, v30.2s, v21.2s
    umlal2  v5.2d, v30.4s, v21.4s
    mov     v21.16b, v31.16b
    umlal   v6.2d, v30.2s, v22.2s
    umlal2  v7.2d, v30.4s, v22.4s
    umlal   v8.2d, v31.2s, v23.2s
    umlal2  v9.2d, v31.4s, v23.4s
    umlal   v10.2d, v30.2s, v24.2s
    umlal2  v11.2d, v30.4s, v24.4s
    umlal   v12.2d, v31.2s, v25.2s
    umlal2  v13.2d, v31.4s, v25.4s
    umlal   v14.2d, v30.2s, v26.2s
    umlal2  v15.2d, v30.4s, v26.4s
    umlal   v16.2d, v31.2s, v27.2s
    umlal2  v17.2d, v31.4s, v27.4s
    umlal   v18.2d, v30.2s, v28.2s
    umlal2  v19.2d, v30.4s, v28.4s
    umlal   v8.2d, v22.2s, v22.2s
    umlal2  v9.2d, v22.4s, v22.4s
    add     v22.4s, v22.4s, v22.4s
    umlal   v10.2d, v22.2s, v23.2s
    umlal2  v11.2d, v22.4s, v23.4s
    umlal   v12.2d, v22.2s, v24.2s
    umlal2  v13.2d, v22.4s, v24.4s
    umlal   v14.2d, v22.2s, v25.2s
    umlal2  v15.2d, v22.4s, v25.4s
    umlal   v16.2d, v22.2s, v26.2s
    umlal2  v17.2d, v22.4s, v26.4s
    umlal   v18.2d, v22.2s, v27.2s
    umlal2  v19.2d, v22.4s, v27.4s
    add     v30.4s, v23.4s, v23.4s
    add     v31.4s, v30.4s, v30.4s
    umlal   v12.2d, v30.2s, v23.2s
    umlal2  v13.2d, v30.4s, v23.4s
    mov     v23.16b, v30.16b
    umlal   v14.2d, v23.2s, v24.2s
    umlal2  v15.2d, v23.4s, v24.4s
    umlal   v16.2d, v31.2s, v25.2s
    umlal2  v17.2d, v31.4s, v25.4s
    umlal   v18.2d, v23.2s, v26.2s
    umlal2  v19.2d, v23.4s, v26.4s
    mul     v30.4s, v29.4s, v20.4s
    umlal   v16.2d, v24.2s, v24.2s
    umlal2  v17.2d, v24.4s, v24.4s
    add     v24.4s, v24.4s, v24.4s
    umlal   v18.2d, v24.2s, v25.2s
    umlal2  v19.2d, v24.4s, v25.4s
    add     v29.4s, v29.4s, v29.4s
    add     v31.4s, v28.4s, v28.4s
    umlal   v16.2d, v29.2s, v30.2s
    umlal2  v17.2d, v29.4s, v30.4s
    mul     v29.4s, v28.4s, v20.4s
    umlal   v14.2d, v31.2s, v30.2s
    umlal2  v15.2d, v31.4s, v30.4s
    shl     v31.4s, v27.4s, #2
    umlal   v12.2d, v31.2s, v30.2s
    umlal2  v13.2d, v31.4s, v30.4s
    add     v31.4s, v26.4s, v26.4s
    umlal   v10.2d, v31.2s, v30.2s
    umlal2  v11.2d, v31.4s, v30.4s
    shl     v31.4s, v25.4s, #2
    umlal   v8.2d, v31.2s, v30.2s
    umlal2  v9.2d, v31.4s, v30.4s
    umlal   v6.2d, v24.2s, v30.2s
    umlal2  v7.2d, v24.4s, v30.4s
    add     v31.4s, v23.4s, v23.4s
    umlal   v4.2d, v31.2s, v30.2s
    umlal2  v5.2d, v31.4s, v30.4s
    umlal   v2.2d, v22.2s, v30.2s
    umlal2  v3.2d, v22.4s, v30.4s
    umlal   v0.2d, v21.2s, v30.2s
    umlal2  v1.2d, v21.4s, v30.4s
    mul     v30.4s, v27.4s, v20.4s
    mul     v21.4s, v26.4s, v20.4s
    add     v27.4s, v27.4s, v27.4s
    umlal   v12.2d, v28.2s, v29.2s
    umlal2  v13.2d, v28.4s, v29.4s
    umlal   v10.2d, v27.2s, v29.2s
    umlal2  v11.2d, v27.4s, v29.4s
    mul     v28.4s, v25.4s, v20.4s
    mov     w9, #0x3ffffff
    mov     w10, #0x1ffffff
    dup     v20.2d, x9
    add     v31.4s, v26.4s, v26.4s
    add     v25.4s, v25.4s, v25.4s
    usra    v12.2d, v10.2d, #25
    usra    v13.2d, v11.2d, #25
    umlal   v8.2d, v31.2s, v29.2s
    umlal2  v9.2d, v31.4s, v29.4s
    umlal   v6.2d, v25.2s, v29.2s
    umlal2  v7.2d, v25.4s, v29.4s
    umlal   v4.2d, v24.2s, v29.2s
    umlal2  v5.2d, v24.4s, v29.4s
    usra    v14.2d, v12.2d, #26
    usra    v15.2d, v13.2d, #26
    umlal   v2.2d, v23.2s, v29.2s
    umlal2  v3.2d, v23.4s, v29.4s
    umlal   v0.2d, v22.2s, v29.2s
    umlal2  v1.2d, v22.4s, v29.4s
    dup     v29.2d, x10
    and     v10.16b, v10.16b, v29.16b
    and     v11.16b, v11.16b, v29.16b
    and     v12.16b, v12.16b, v20.16b
    and     v13.16b, v13.16b, v20.16b
    usra    v16.2d, v14.2d, #25
    usra    v17.2d, v15.2d, #25
    umlal   v8.2d, v27.2s, v30.2s
    umlal2  v9.2d, v27.4s, v30.4s
    umlal   v6.2d, v31.2s, v30.2s
    umlal2  v7.2d, v31.4s, v30.4s
    add     v31.4s, v25.4s, v25.4s
    usra    v18.2d, v16.2d, #26
    usra    v19.2d, v17.2d, #26
    umlal   v4.2d, v31.2s, v30.2s
    umlal2  v5.2d, v31.4s, v30.4s
    umlal   v2.2d, v24.2s, v30.2s
    umlal2  v3.2d, v24.4s, v30.4s
    add     v23.4s, v23.4s, v23.4s
    umlal   v0.2d, v23.2s, v30.2s
    umlal2  v1.2d, v23.4s, v30.4s
    ushr    v22.2d, v18.2d, #25
    ushr    v23.2d, v19.2d, #25
    umlal   v4.2d, v26.2s, v21.2s
    umlal2  v5.2d, v26.4s, v21.4s
    shl     v26.2d, v22.2d, #1
    shl     v27.2d, v23.2d, #1
    umlal   v2.2d, v25.2s, v21.2s
    umlal2  v3.2d, v25.4s, v21.4s
    shl     v30.2d, v22.2d, #4
    shl     v31.2d, v23.2d, #4
    umlal   v0.2d, v24.2s, v21.2s
    umlal2  v1.2d, v24.4s, v21.4s
    add     v26.2d, v26.2d, v22.2d
    add     v27.2d, v27.2d, v23.2d
    umlal   v0.2d, v25.2s, v28.2s
    umlal2  v1.2d, v25.4s, v28.4s
    add     v26.2d, v26.2d, v30.2d
    add     v27.2d, v27.2d, v31.2d
    usra    v2.2d, v0.2d, #26
    usra    v3.2d, v1.2d, #26
    and     v0.16b, v0.16b, v20.16b
    and     v1.16b, v1.16b, v20.16b
    add     v0.2d, v0.2d, v26.2d
    add     v1.2d, v1.2d, v27.2d
    usra    v4.2d, v2.2d, #25
    usra    v5.2d, v3.2d, #25
    and     v2.16b, v2.16b, v29.16b
    and     v3.16b, v3.16b, v29.16b
    usra    v6.2d, v4.2d, #26
    usra    v7.2d, v5.2d, #26
    usra    v2.2d, v0.2d, #26
    usra    v3.2d, v1.2d, #26
    usra    v8.2d, v6.2d, #25
    usra    v9.2d, v7.2d, #25
    usra    v10.2d, v8.2d, #26
    usra    v11.2d, v9.2d, #26
    usra    v12.2d, v10.2d, #25
    usra    v13.2d, v11.2d, #25
    uzp1    v20.4s, v0.4s, v1.4s
    uzp1    v21.4s, v2.4s, v3.4s
    uzp1    v22.4s, v4.4s, v5.4s
    uzp1    v23.4s, v6.4s, v7.4s
    uzp1    v24.4s, v8.4s, v9.4s
    uzp1    v25.4s, v10.4s, v11.4s
    uzp1    v26.4s, v12.4s, v13.4s
    uzp1    v27.4s, v14.4s, v15.4s
    uzp1    v28.4s, v16.4s, v17.4s
    uzp1    v29.4s, v18.4s, v19.4s
    bic     v20.4s, #0xfc, lsl #24
    bic     v22.4s, #0xfc, lsl #24
    bic     v23.4s, #0xfe, lsl #24
    bic     v24.4s, #0xfc, lsl #24
    bic     v25.4s, #0xfe, lsl #24
    bic     v27.4s, #0xfe, lsl #24
    bic     v28.4s, #0xfc, lsl #24
    bic     v29.4s, #0xfe, lsl #24
.endm

/* Multiply v20..v29 by 121665 (0x1db41) -> v20..v29. */
.macro FE4_MUL_A24_REG
    movz    w9, #0xdb41
    movk    w9, #0x1, lsl #16
    dup     v30.4s, w9
    umull   v0.2d, v20.2s, v30.2s
    umull2  v1.2d, v20.4s, v30.4s
    umull   v2.2d, v21.2s, v30.2s
    umull2  v3.2d, v21.4s, v30.4s
    umull   v4.2d, v22.2s, v30.2s
    umull2  v5.2d, v22.4s, v30.4s
    umull   v6.2d, v23.2s, v30.2s
    umull2  v7.2d, v23.4s, v30.4s
    umull   v8.2d, v24.2s, v30.2s
    umull2  v9.2d, v24.4s, v30.4s
    umull   v10.2d, v25.2s, v30.2s
    umull2  v11.2d, v25.4s, v30.4s
    umull   v12.2d, v26.2s, v30.2s
    umull2  v13.2d, v26.4s, v30.4s
    umull   v14.2d, v27.2s, v30.2s
    umull2  v15.2d, v27.4s, v30.4s
    umull   v16.2d, v28.2s, v30.2s
    umull2  v17.2d, v28.4s, v30.4s
    umull   v18.2d, v29.2s, v30.2s
    umull2  v19.2d, v29.4s, v30.4s
    mov     w9, #0x3ffffff
    mov     w10, #0x1ffffff
    dup     v20.2d, x9
    dup     v21.2d, x10
    usra    v2.2d, v0.2d, #26
    usra    v3.2d, v1.2d, #26
    usra    v12.2d, v10.2d, #25
    usra    v13.2d, v11.2d, #25
    and     v0.16b, v0.16b, v20.16b
    and     v1.16b, v1.16b, v20.16b
    and     v10.16b, v10.16b, v21.16b
    and     v11.16b, v11.16b, v21.16b
    usra    v4.2d, v2.2d, #25
    usra    v5.2d, v3.2d, #25
    usra    v14.2d, v12.2d, #26
    usra    v15.2d, v13.2d, #26
    and     v2.16b, v2.16b, v21.16b
    and     v3.16b, v3.16b, v21.16b
    and     v12.16b, v12.16b, v20.16b
    and     v13.16b, v13.16b, v20.16b
    usra    v6.2d, v4.2d, #26
    usra    v7.2d, v5.2d, #26
    usra    v16.2d, v14.2d, #25
    usra    v17.2d, v15.2d, #25
    usra    v8.2d, v6.2d, #25
    usra    v9.2d, v7.2d, #25
    usra    v18.2d, v16.2d, #26
    usra    v19.2d, v17.2d, #26
    usra    v10.2d, v8.2d, #26
    usra    v11.2d, v9.2d, #26
    ushr    v22.2d, v18.2d, #25
    ushr    v23.2d, v19.2d, #25
    shl     v24.2d, v22.2d, #1
    shl     v25.2d, v23.2d, #1
    shl     v26.2d, v22.2d, #4
    shl     v27.2d, v23.2d, #4
    add     v24.2d, v24.2d, v22.2d
    add     v25.2d, v25.2d, v23.2d
    add     v24.2d, v24.2d, v26.2d
    add     v25.2d, v25.2d, v27.2d
    add     v0.2d, v0.2d, v24.2d
    add     v1.2d, v1.2d, v25.2d
    usra    v12.2d, v10.2d, #25
    usra    v13.2d, v11.2d, #25
    usra    v2.2d, v0.2d, #26
    usra    v3.2d, v1.2d, #26
    uzp1    v20.4s, v0.4s, v1.4s
    uzp1    v21.4s, v2.4s, v3.4s
    uzp1    v22.4s, v4.4s, v5.4s
    uzp1    v23.4s, v6.4s, v7.4s
    uzp1    v24.4s, v8.4s, v9.4s
    uzp1    v25.4s, v10.4s, v11.4s
    uzp1    v26.4s, v12.4s, v13.4s
    uzp1    v27.4s, v14.4s, v15.4s
    uzp1    v28.4s, v16.4s, v17.4s
    uzp1    v29.4s, v18.4s, v19.4s
    bic     v20.4s, #0xfc, lsl #24
    bic     v22.4s, #0xfc, lsl #24
    bic     v23.4s, #0xfe, lsl #24
    bic     v24.4s, #0xfc, lsl #24
    bic     v25.4s, #0xfe, lsl #24
    bic     v27.4s, #0xfe, lsl #24
    bic     v28.4s, #0xfc, lsl #24
    bic     v29.4s, #0xfe, lsl #24
.endm

/* Fast 32-bit weak carry reduction in-place on v20..v29. Clobbers v0..v2. */
.macro FE4_CARRY32_REG
    movi    v2.4s, #19
    ushr    v0.4s, v20.4s, #26
    ushr    v1.4s, v24.4s, #26
    bic     v20.4s, #0xfc, lsl #24
    bic     v24.4s, #0xfc, lsl #24
    add     v21.4s, v21.4s, v0.4s
    add     v25.4s, v25.4s, v1.4s
    ushr    v0.4s, v21.4s, #25
    ushr    v1.4s, v25.4s, #25
    bic     v21.4s, #0xfe, lsl #24
    bic     v25.4s, #0xfe, lsl #24
    add     v22.4s, v22.4s, v0.4s
    add     v26.4s, v26.4s, v1.4s
    ushr    v0.4s, v22.4s, #26
    ushr    v1.4s, v26.4s, #26
    bic     v22.4s, #0xfc, lsl #24
    bic     v26.4s, #0xfc, lsl #24
    add     v23.4s, v23.4s, v0.4s
    add     v27.4s, v27.4s, v1.4s
    ushr    v0.4s, v23.4s, #25
    ushr    v1.4s, v27.4s, #25
    bic     v23.4s, #0xfe, lsl #24
    bic     v27.4s, #0xfe, lsl #24
    add     v24.4s, v24.4s, v0.4s
    add     v28.4s, v28.4s, v1.4s
    ushr    v0.4s, v24.4s, #26
    ushr    v1.4s, v28.4s, #26
    bic     v24.4s, #0xfc, lsl #24
    bic     v28.4s, #0xfc, lsl #24
    add     v25.4s, v25.4s, v0.4s
    add     v29.4s, v29.4s, v1.4s
    ushr    v0.4s, v29.4s, #25
    bic     v29.4s, #0xfe, lsl #24
    mla     v20.4s, v0.4s, v2.4s
    ushr    v0.4s, v20.4s, #26
    bic     v20.4s, #0xfc, lsl #24
    add     v21.4s, v21.4s, v0.4s
.endm

/* Canonicalize v20..v29 mod p = 2^255-19 in-place. Clobbers v0..v11. */
.macro FE4_CANON_REG
    movi    v11.4s, #19
    .rept   2
    ushr    v10.4s, v20.4s, #26
    bic     v20.4s, #0xfc, lsl #24
    add     v21.4s, v21.4s, v10.4s
    ushr    v10.4s, v21.4s, #25
    bic     v21.4s, #0xfe, lsl #24
    add     v22.4s, v22.4s, v10.4s
    ushr    v10.4s, v22.4s, #26
    bic     v22.4s, #0xfc, lsl #24
    add     v23.4s, v23.4s, v10.4s
    ushr    v10.4s, v23.4s, #25
    bic     v23.4s, #0xfe, lsl #24
    add     v24.4s, v24.4s, v10.4s
    ushr    v10.4s, v24.4s, #26
    bic     v24.4s, #0xfc, lsl #24
    add     v25.4s, v25.4s, v10.4s
    ushr    v10.4s, v25.4s, #25
    bic     v25.4s, #0xfe, lsl #24
    add     v26.4s, v26.4s, v10.4s
    ushr    v10.4s, v26.4s, #26
    bic     v26.4s, #0xfc, lsl #24
    add     v27.4s, v27.4s, v10.4s
    ushr    v10.4s, v27.4s, #25
    bic     v27.4s, #0xfe, lsl #24
    add     v28.4s, v28.4s, v10.4s
    ushr    v10.4s, v28.4s, #26
    bic     v28.4s, #0xfc, lsl #24
    add     v29.4s, v29.4s, v10.4s
    ushr    v10.4s, v29.4s, #25
    bic     v29.4s, #0xfe, lsl #24
    mla     v20.4s, v10.4s, v11.4s
    .endr
    add     v0.4s, v20.4s, v11.4s
    ushr    v10.4s, v0.4s, #26
    bic     v0.4s, #0xfc, lsl #24
    add     v1.4s, v21.4s, v10.4s
    ushr    v10.4s, v1.4s, #25
    bic     v1.4s, #0xfe, lsl #24
    add     v2.4s, v22.4s, v10.4s
    ushr    v10.4s, v2.4s, #26
    bic     v2.4s, #0xfc, lsl #24
    add     v3.4s, v23.4s, v10.4s
    ushr    v10.4s, v3.4s, #25
    bic     v3.4s, #0xfe, lsl #24
    add     v4.4s, v24.4s, v10.4s
    ushr    v10.4s, v4.4s, #26
    bic     v4.4s, #0xfc, lsl #24
    add     v5.4s, v25.4s, v10.4s
    ushr    v10.4s, v5.4s, #25
    bic     v5.4s, #0xfe, lsl #24
    add     v6.4s, v26.4s, v10.4s
    ushr    v10.4s, v6.4s, #26
    bic     v6.4s, #0xfc, lsl #24
    add     v7.4s, v27.4s, v10.4s
    ushr    v10.4s, v7.4s, #25
    bic     v7.4s, #0xfe, lsl #24
    add     v8.4s, v28.4s, v10.4s
    ushr    v10.4s, v8.4s, #26
    bic     v8.4s, #0xfc, lsl #24
    add     v9.4s, v29.4s, v10.4s
    ushr    v10.4s, v9.4s, #25
    bic     v9.4s, #0xfe, lsl #24
    neg     v10.4s, v10.4s
    bit     v20.16b, v0.16b, v10.16b
    bit     v21.16b, v1.16b, v10.16b
    bit     v22.16b, v2.16b, v10.16b
    bit     v23.16b, v3.16b, v10.16b
    bit     v24.16b, v4.16b, v10.16b
    bit     v25.16b, v5.16b, v10.16b
    bit     v26.16b, v6.16b, v10.16b
    bit     v27.16b, v7.16b, v10.16b
    bit     v28.16b, v8.16b, v10.16b
    bit     v29.16b, v9.16b, v10.16b
.endm

/* Load 4 x 32 B from [p0..p3, #off] and unpack to radix-2^25.5 in v20..v29. */
.macro UNPACK_4PTRS p0, p1, p2, p3, off=0
    ldp     q0, q4, [\p0, #\off]
    ldp     q1, q5, [\p1, #\off]
    ldp     q2, q6, [\p2, #\off]
    ldp     q3, q7, [\p3, #\off]
    trn1    v12.4s, v0.4s, v1.4s
    trn2    v13.4s, v0.4s, v1.4s
    trn1    v14.4s, v2.4s, v3.4s
    trn2    v15.4s, v2.4s, v3.4s
    zip1    v8.2d, v12.2d, v14.2d
    zip1    v9.2d, v13.2d, v15.2d
    zip2    v10.2d, v12.2d, v14.2d
    zip2    v11.2d, v13.2d, v15.2d
    trn1    v12.4s, v4.4s, v5.4s
    trn2    v13.4s, v4.4s, v5.4s
    trn1    v14.4s, v6.4s, v7.4s
    trn2    v15.4s, v6.4s, v7.4s
    zip1    v0.2d, v12.2d, v14.2d
    zip1    v1.2d, v13.2d, v15.2d
    zip2    v2.2d, v12.2d, v14.2d
    zip2    v3.2d, v13.2d, v15.2d
    mov     v20.16b, v8.16b
    bic     v20.4s, #0xfc, lsl #24
    ushr    v21.4s, v8.4s, #26
    sli     v21.4s, v9.4s, #6
    bic     v21.4s, #0xfe, lsl #24
    ushr    v22.4s, v9.4s, #19
    sli     v22.4s, v10.4s, #13
    bic     v22.4s, #0xfc, lsl #24
    ushr    v23.4s, v10.4s, #13
    sli     v23.4s, v11.4s, #19
    bic     v23.4s, #0xfe, lsl #24
    ushr    v24.4s, v11.4s, #6
    mov     v25.16b, v0.16b
    bic     v25.4s, #0xfe, lsl #24
    ushr    v26.4s, v0.4s, #25
    sli     v26.4s, v1.4s, #7
    bic     v26.4s, #0xfc, lsl #24
    ushr    v27.4s, v1.4s, #19
    sli     v27.4s, v2.4s, #13
    bic     v27.4s, #0xfe, lsl #24
    ushr    v28.4s, v2.4s, #12
    sli     v28.4s, v3.4s, #20
    bic     v28.4s, #0xfc, lsl #24
    ushr    v29.4s, v3.4s, #6
    bic     v29.4s, #0xfe, lsl #24
.endm

/* Canonicalize v20..v29 and transpose to 4 lanes x 32 B in v0..v7. */
.macro PACK_CANON_8Q
    FE4_CANON_REG
    mov     v8.16b, v20.16b
    sli     v8.4s, v21.4s, #26
    ushr    v9.4s, v21.4s, #6
    sli     v9.4s, v22.4s, #19
    ushr    v10.4s, v22.4s, #13
    sli     v10.4s, v23.4s, #13
    ushr    v11.4s, v23.4s, #19
    sli     v11.4s, v24.4s, #6
    mov     v12.16b, v25.16b
    sli     v12.4s, v26.4s, #25
    ushr    v13.4s, v26.4s, #7
    sli     v13.4s, v27.4s, #19
    ushr    v14.4s, v27.4s, #13
    sli     v14.4s, v28.4s, #12
    ushr    v15.4s, v28.4s, #20
    sli     v15.4s, v29.4s, #6
    trn1    v16.4s, v8.4s, v9.4s
    trn2    v17.4s, v8.4s, v9.4s
    trn1    v18.4s, v10.4s, v11.4s
    trn2    v19.4s, v10.4s, v11.4s
    zip1    v0.2d, v16.2d, v18.2d
    zip1    v1.2d, v17.2d, v19.2d
    zip2    v2.2d, v16.2d, v18.2d
    zip2    v3.2d, v17.2d, v19.2d
    trn1    v16.4s, v12.4s, v13.4s
    trn2    v17.4s, v12.4s, v13.4s
    trn1    v18.4s, v14.4s, v15.4s
    trn2    v19.4s, v14.4s, v15.4s
    zip1    v4.2d, v16.2d, v18.2d
    zip1    v5.2d, v17.2d, v19.2d
    zip2    v6.2d, v16.2d, v18.2d
    zip2    v7.2d, v17.2d, v19.2d
.endm

/* Compute r = a + 2*p - b directly into v20..v29. */
.macro FE4_SUB a_base, a_off, b_base, b_off
    TURKEY_ASM_ADR_LOCAL x9, .L_fe4_2p
    ldp     q16, q17, [x9, #0]
    ldr     q18, [x9, #32]
    LOAD_FE4 \a_base, \a_off, 20
    LOAD_FE4 \b_base, \b_off, 0
    add     v20.4s, v20.4s, v16.4s
    sub     v20.4s, v20.4s, v0.4s
    add     v21.4s, v21.4s, v18.4s
    sub     v21.4s, v21.4s, v1.4s
    add     v22.4s, v22.4s, v17.4s
    sub     v22.4s, v22.4s, v2.4s
    add     v23.4s, v23.4s, v18.4s
    sub     v23.4s, v23.4s, v3.4s
    add     v24.4s, v24.4s, v17.4s
    sub     v24.4s, v24.4s, v4.4s
    add     v25.4s, v25.4s, v18.4s
    sub     v25.4s, v25.4s, v5.4s
    add     v26.4s, v26.4s, v17.4s
    sub     v26.4s, v26.4s, v6.4s
    add     v27.4s, v27.4s, v18.4s
    sub     v27.4s, v27.4s, v7.4s
    add     v28.4s, v28.4s, v17.4s
    sub     v28.4s, v28.4s, v8.4s
    add     v29.4s, v29.4s, v18.4s
    sub     v29.4s, v29.4s, v9.4s
.endm

/* Compute add = a + b (-> v20..v29) and sub = a + 2*p - b (-> v0..v9). */
.macro FE4_ADD_SUB a_base, a_off, b_base, b_off
    TURKEY_ASM_ADR_LOCAL x9, .L_fe4_2p
    ldp     q30, q31, [x9, #0]
    LOAD_FE4 \a_base, \a_off, 0
    LOAD_FE4 \b_base, \b_off, 10
    add     v20.4s, v0.4s, v10.4s
    add     v21.4s, v1.4s, v11.4s
    add     v22.4s, v2.4s, v12.4s
    add     v23.4s, v3.4s, v13.4s
    add     v24.4s, v4.4s, v14.4s
    add     v25.4s, v5.4s, v15.4s
    add     v26.4s, v6.4s, v16.4s
    add     v27.4s, v7.4s, v17.4s
    add     v28.4s, v8.4s, v18.4s
    add     v29.4s, v9.4s, v19.4s
    add     v0.4s, v0.4s, v30.4s
    sub     v0.4s, v0.4s, v10.4s
    ldr     q30, [x9, #32]
    add     v1.4s, v1.4s, v30.4s
    sub     v1.4s, v1.4s, v11.4s
    add     v2.4s, v2.4s, v31.4s
    sub     v2.4s, v2.4s, v12.4s
    add     v3.4s, v3.4s, v30.4s
    sub     v3.4s, v3.4s, v13.4s
    add     v4.4s, v4.4s, v31.4s
    sub     v4.4s, v4.4s, v14.4s
    add     v5.4s, v5.4s, v30.4s
    sub     v5.4s, v5.4s, v15.4s
    add     v6.4s, v6.4s, v31.4s
    sub     v6.4s, v6.4s, v16.4s
    add     v7.4s, v7.4s, v30.4s
    sub     v7.4s, v7.4s, v17.4s
    add     v8.4s, v8.4s, v31.4s
    sub     v8.4s, v8.4s, v18.4s
    add     v9.4s, v9.4s, v30.4s
    sub     v9.4s, v9.4s, v19.4s
.endm

/* Convert 4-bit mask in mask_w to 4x32-bit all-ones/zeros vector in dst_v. */
.macro MASK4_TO_VEC mask_w, dst_v
    dup     \dst_v\().4s, \mask_w
    TURKEY_ASM_ADR_LOCAL x9, .L_mask4_bits
    ldr     q31, [x9]
    cmtst   \dst_v\().4s, \dst_v\().4s, v31.4s
.endm

/* Store v20..v29 into [base, #off] directly if public mask_w == 15, else blend. */
.macro BLEND_OR_STORE base, off, mask_w, lbl
    cmp     \mask_w, #15
    b.ne    \lbl\()_blend
    STORE_FE4 \base, \off, 20
    b       \lbl\()_done
\lbl\()_blend:
    MASK4_TO_VEC \mask_w, v30
    LOAD_FE4 \base, \off, 0
    bit     v0.16b, v20.16b, v30.16b
    bit     v1.16b, v21.16b, v30.16b
    bit     v2.16b, v22.16b, v30.16b
    bit     v3.16b, v23.16b, v30.16b
    bit     v4.16b, v24.16b, v30.16b
    bit     v5.16b, v25.16b, v30.16b
    bit     v6.16b, v26.16b, v30.16b
    bit     v7.16b, v27.16b, v30.16b
    bit     v8.16b, v28.16b, v30.16b
    bit     v9.16b, v29.16b, v30.16b
    STORE_FE4 \base, \off, 0
\lbl\()_done:
.endm

/* Fast 64-byte/iter NEON stack scratch wipe (len must be multiple of 32). */
.macro WIPE_NEON lbl, start_off, byte_len
    movi    v0.16b, #0
    add     x9, sp, #\start_off
    .if (\byte_len / 64) > 0
    mov     x10, #(\byte_len / 64)
\lbl:
    stp     q0, q0, [x9, #0]
    stp     q0, q0, [x9, #32]
    add     x9, x9, #64
    subs    x10, x10, #1
    b.ne    \lbl
    .endif
    .if (\byte_len % 64) == 32
    stp     q0, q0, [x9, #0]
    .endif
.endm

/* Load 4 Niels ptrs from [pts_reg], swapping ypx/ymx where sub_w bit is 1. */
.macro LOAD_NIELS4_PTRS pts_reg, sub_w
    ldp     x4, x5, [\pts_reg, #0]
    ldp     x6, x7, [\pts_reg, #16]
    add     x11, x4, #32
    tst     \sub_w, #1
    csel    x16, x11, x4, ne
    csel    x11, x4, x11, ne
    mov     x4, x16
    add     x12, x5, #32
    tst     \sub_w, #2
    csel    x16, x12, x5, ne
    csel    x12, x5, x12, ne
    mov     x5, x16
    add     x13, x6, #32
    tst     \sub_w, #4
    csel    x16, x13, x6, ne
    csel    x13, x6, x13, ne
    mov     x6, x16
    add     x14, x7, #32
    tst     \sub_w, #8
    csel    x16, x14, x7, ne
    csel    x14, x7, x14, ne
    mov     x7, x16
.endm

/* 4-way NEON constant-time X25519 Montgomery ladder (1 or 2 batches of 4). */
/* x0=out[8], x1=sk[8], x2=u[8], x3=count. */
/* Stack (1728 B): [0..127] saved regs; [128..1727] wiped scratch. */
TURKEY_ASM_FUNC turkey_x25519_scalarmul_x8_neon
    cbz     x3, .Lx25519_ret0
    sub     sp, sp, #1728
    stp     x19, x20, [sp, #0]
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     d8, d9, [sp, #64]
    stp     d10, d11, [sp, #80]
    stp     d12, d13, [sp, #96]
    stp     d14, d15, [sp, #112]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

.Lx25519_batch:
    ldp     x4, x5, [x20, #0]
    ldp     x6, x7, [x20, #16]
    ldp     q0, q4, [x4, #0]
    ldp     q1, q5, [x5, #0]
    ldp     q2, q6, [x6, #0]
    ldp     q3, q7, [x7, #0]
    trn1    v12.4s, v0.4s, v1.4s
    trn2    v13.4s, v0.4s, v1.4s
    trn1    v14.4s, v2.4s, v3.4s
    trn2    v15.4s, v2.4s, v3.4s
    zip1    v8.2d, v12.2d, v14.2d
    zip1    v9.2d, v13.2d, v15.2d
    zip2    v10.2d, v12.2d, v14.2d
    zip2    v11.2d, v13.2d, v15.2d
    bic     v8.4s, #7
    trn1    v12.4s, v4.4s, v5.4s
    trn2    v13.4s, v4.4s, v5.4s
    trn1    v14.4s, v6.4s, v7.4s
    trn2    v15.4s, v6.4s, v7.4s
    zip1    v0.2d, v12.2d, v14.2d
    zip1    v1.2d, v13.2d, v15.2d
    zip2    v2.2d, v12.2d, v14.2d
    zip2    v3.2d, v13.2d, v15.2d
    bic     v3.4s, #0x80, lsl #24
    orr     v3.4s, #0x40, lsl #24
    add     x15, sp, #1568
    stp     q8, q9, [x15, #0]
    stp     q10, q11, [x15, #32]
    stp     q0, q1, [x15, #64]
    stp     q2, q3, [x15, #96]

    ldp     x4, x5, [x21, #0]
    ldp     x6, x7, [x21, #16]
    UNPACK_4PTRS x4, x5, x6, x7, 0
    STORE_FE4 sp, 128, 20
    STORE_FE4 sp, 608, 20
    movi    v0.4s, #0
    movi    v1.4s, #1
    stp     q1, q0, [sp, #288]
    stp     q0, q0, [sp, #320]
    stp     q0, q0, [sp, #352]
    stp     q0, q0, [sp, #384]
    stp     q0, q0, [sp, #416]
    stp     q0, q0, [sp, #448]
    stp     q0, q0, [sp, #480]
    stp     q0, q0, [sp, #512]
    stp     q0, q0, [sp, #544]
    stp     q0, q0, [sp, #576]
    stp     q1, q0, [sp, #768]
    stp     q0, q0, [sp, #800]
    stp     q0, q0, [sp, #832]
    stp     q0, q0, [sp, #864]
    stp     q0, q0, [sp, #896]
    str     q0, [sp, #1696]

    mov     x23, #7
.Lx25519_word_loop:
    add     x9, sp, #1568
    ldr     q0, [x9, x23, lsl #4]
    mov     x24, #32
    cmp     x23, #7
    b.ne    .Lx25519_bit_loop
    shl     v0.4s, v0.4s, #1
    mov     x24, #31
.Lx25519_bit_loop:
    sshr    v1.4s, v0.4s, #31
    add     v0.4s, v0.4s, v0.4s
    add     x9, sp, #1568
    str     q0, [x9, x23, lsl #4]
    ldr     q2, [sp, #1696]
    eor     v16.16b, v1.16b, v2.16b
    str     q1, [sp, #1696]

    /* Paired cswap(x2,x3), cswap(z2,z3) + A=x2+z2, B=x2-z2, C=x3+z3, D=x3-z3. */
    TURKEY_ASM_ADR_LOCAL x9, .L_fe4_2p
    ldp     q17, q18, [x9, #0]
    ldr     q19, [x9, #32]
    add     x11, sp, #928
    add     x12, sp, #1088
    add     x13, sp, #1248
    ldp     q0, q1, [sp, #288]
    ldp     q2, q3, [sp, #608]
    ldp     q4, q5, [sp, #448]
    ldp     q6, q7, [sp, #768]
    eor     v8.16b, v0.16b, v2.16b
    eor     v9.16b, v1.16b, v3.16b
    eor     v10.16b, v4.16b, v6.16b
    eor     v11.16b, v5.16b, v7.16b
    and     v8.16b, v8.16b, v16.16b
    and     v9.16b, v9.16b, v16.16b
    and     v10.16b, v10.16b, v16.16b
    and     v11.16b, v11.16b, v16.16b
    eor     v0.16b, v0.16b, v8.16b
    eor     v1.16b, v1.16b, v9.16b
    eor     v2.16b, v2.16b, v8.16b
    eor     v3.16b, v3.16b, v9.16b
    eor     v4.16b, v4.16b, v10.16b
    eor     v5.16b, v5.16b, v11.16b
    eor     v6.16b, v6.16b, v10.16b
    eor     v7.16b, v7.16b, v11.16b
    add     v8.4s, v0.4s, v4.4s
    add     v9.4s, v1.4s, v5.4s
    add     v0.4s, v0.4s, v17.4s
    add     v1.4s, v1.4s, v19.4s
    sub     v0.4s, v0.4s, v4.4s
    sub     v1.4s, v1.4s, v5.4s
    add     v10.4s, v2.4s, v6.4s
    add     v11.4s, v3.4s, v7.4s
    add     v2.4s, v2.4s, v17.4s
    add     v3.4s, v3.4s, v19.4s
    sub     v20.4s, v2.4s, v6.4s
    sub     v21.4s, v3.4s, v7.4s
    stp     q8, q9, [x11, #0]
    stp     q0, q1, [x12, #0]
    stp     q10, q11, [x13, #0]
    ldp     q0, q1, [sp, #320]
    ldp     q2, q3, [sp, #640]
    ldp     q4, q5, [sp, #480]
    ldp     q6, q7, [sp, #800]
    eor     v8.16b, v0.16b, v2.16b
    eor     v9.16b, v1.16b, v3.16b
    eor     v10.16b, v4.16b, v6.16b
    eor     v11.16b, v5.16b, v7.16b
    and     v8.16b, v8.16b, v16.16b
    and     v9.16b, v9.16b, v16.16b
    and     v10.16b, v10.16b, v16.16b
    and     v11.16b, v11.16b, v16.16b
    eor     v0.16b, v0.16b, v8.16b
    eor     v1.16b, v1.16b, v9.16b
    eor     v2.16b, v2.16b, v8.16b
    eor     v3.16b, v3.16b, v9.16b
    eor     v4.16b, v4.16b, v10.16b
    eor     v5.16b, v5.16b, v11.16b
    eor     v6.16b, v6.16b, v10.16b
    eor     v7.16b, v7.16b, v11.16b
    add     v8.4s, v0.4s, v4.4s
    add     v9.4s, v1.4s, v5.4s
    add     v0.4s, v0.4s, v18.4s
    add     v1.4s, v1.4s, v19.4s
    sub     v0.4s, v0.4s, v4.4s
    sub     v1.4s, v1.4s, v5.4s
    add     v10.4s, v2.4s, v6.4s
    add     v11.4s, v3.4s, v7.4s
    add     v2.4s, v2.4s, v18.4s
    add     v3.4s, v3.4s, v19.4s
    sub     v22.4s, v2.4s, v6.4s
    sub     v23.4s, v3.4s, v7.4s
    stp     q8, q9, [x11, #32]
    stp     q0, q1, [x12, #32]
    stp     q10, q11, [x13, #32]
    ldp     q0, q1, [sp, #352]
    ldp     q2, q3, [sp, #672]
    ldp     q4, q5, [sp, #512]
    ldp     q6, q7, [sp, #832]
    eor     v8.16b, v0.16b, v2.16b
    eor     v9.16b, v1.16b, v3.16b
    eor     v10.16b, v4.16b, v6.16b
    eor     v11.16b, v5.16b, v7.16b
    and     v8.16b, v8.16b, v16.16b
    and     v9.16b, v9.16b, v16.16b
    and     v10.16b, v10.16b, v16.16b
    and     v11.16b, v11.16b, v16.16b
    eor     v0.16b, v0.16b, v8.16b
    eor     v1.16b, v1.16b, v9.16b
    eor     v2.16b, v2.16b, v8.16b
    eor     v3.16b, v3.16b, v9.16b
    eor     v4.16b, v4.16b, v10.16b
    eor     v5.16b, v5.16b, v11.16b
    eor     v6.16b, v6.16b, v10.16b
    eor     v7.16b, v7.16b, v11.16b
    add     v8.4s, v0.4s, v4.4s
    add     v9.4s, v1.4s, v5.4s
    add     v0.4s, v0.4s, v18.4s
    add     v1.4s, v1.4s, v19.4s
    sub     v0.4s, v0.4s, v4.4s
    sub     v1.4s, v1.4s, v5.4s
    add     v10.4s, v2.4s, v6.4s
    add     v11.4s, v3.4s, v7.4s
    add     v2.4s, v2.4s, v18.4s
    add     v3.4s, v3.4s, v19.4s
    sub     v24.4s, v2.4s, v6.4s
    sub     v25.4s, v3.4s, v7.4s
    stp     q8, q9, [x11, #64]
    stp     q0, q1, [x12, #64]
    stp     q10, q11, [x13, #64]
    ldp     q0, q1, [sp, #384]
    ldp     q2, q3, [sp, #704]
    ldp     q4, q5, [sp, #544]
    ldp     q6, q7, [sp, #864]
    eor     v8.16b, v0.16b, v2.16b
    eor     v9.16b, v1.16b, v3.16b
    eor     v10.16b, v4.16b, v6.16b
    eor     v11.16b, v5.16b, v7.16b
    and     v8.16b, v8.16b, v16.16b
    and     v9.16b, v9.16b, v16.16b
    and     v10.16b, v10.16b, v16.16b
    and     v11.16b, v11.16b, v16.16b
    eor     v0.16b, v0.16b, v8.16b
    eor     v1.16b, v1.16b, v9.16b
    eor     v2.16b, v2.16b, v8.16b
    eor     v3.16b, v3.16b, v9.16b
    eor     v4.16b, v4.16b, v10.16b
    eor     v5.16b, v5.16b, v11.16b
    eor     v6.16b, v6.16b, v10.16b
    eor     v7.16b, v7.16b, v11.16b
    add     v8.4s, v0.4s, v4.4s
    add     v9.4s, v1.4s, v5.4s
    add     v0.4s, v0.4s, v18.4s
    add     v1.4s, v1.4s, v19.4s
    sub     v0.4s, v0.4s, v4.4s
    sub     v1.4s, v1.4s, v5.4s
    add     v10.4s, v2.4s, v6.4s
    add     v11.4s, v3.4s, v7.4s
    add     v2.4s, v2.4s, v18.4s
    add     v3.4s, v3.4s, v19.4s
    sub     v26.4s, v2.4s, v6.4s
    sub     v27.4s, v3.4s, v7.4s
    stp     q8, q9, [x11, #96]
    stp     q0, q1, [x12, #96]
    stp     q10, q11, [x13, #96]
    ldp     q0, q1, [sp, #416]
    ldp     q2, q3, [sp, #736]
    ldp     q4, q5, [sp, #576]
    ldp     q6, q7, [sp, #896]
    eor     v8.16b, v0.16b, v2.16b
    eor     v9.16b, v1.16b, v3.16b
    eor     v10.16b, v4.16b, v6.16b
    eor     v11.16b, v5.16b, v7.16b
    and     v8.16b, v8.16b, v16.16b
    and     v9.16b, v9.16b, v16.16b
    and     v10.16b, v10.16b, v16.16b
    and     v11.16b, v11.16b, v16.16b
    eor     v0.16b, v0.16b, v8.16b
    eor     v1.16b, v1.16b, v9.16b
    eor     v2.16b, v2.16b, v8.16b
    eor     v3.16b, v3.16b, v9.16b
    eor     v4.16b, v4.16b, v10.16b
    eor     v5.16b, v5.16b, v11.16b
    eor     v6.16b, v6.16b, v10.16b
    eor     v7.16b, v7.16b, v11.16b
    add     v8.4s, v0.4s, v4.4s
    add     v9.4s, v1.4s, v5.4s
    add     v0.4s, v0.4s, v18.4s
    add     v1.4s, v1.4s, v19.4s
    sub     v0.4s, v0.4s, v4.4s
    sub     v1.4s, v1.4s, v5.4s
    add     v10.4s, v2.4s, v6.4s
    add     v11.4s, v3.4s, v7.4s
    add     v2.4s, v2.4s, v18.4s
    add     v3.4s, v3.4s, v19.4s
    sub     v28.4s, v2.4s, v6.4s
    sub     v29.4s, v3.4s, v7.4s
    stp     q8, q9, [x11, #128]
    stp     q0, q1, [x12, #128]
    stp     q10, q11, [x13, #128]
    FE4_MUL_GREG sp, 928
    STORE_FE4 sp, 1408, 20
    LOAD_FE4 sp, 1248, 20
    FE4_MUL_GREG sp, 1088
    TURKEY_ASM_ADR_LOCAL x9, .L_fe4_2p
    ldp     q16, q17, [x9, #0]
    ldr     q18, [x9, #32]
    LOAD_FE4 sp, 1408, 0
    add     x13, sp, #1248
    add     v10.4s, v0.4s, v16.4s
    add     v11.4s, v1.4s, v18.4s
    sub     v10.4s, v10.4s, v20.4s
    sub     v11.4s, v11.4s, v21.4s
    stp     q10, q11, [x13, #0]
    add     v20.4s, v0.4s, v20.4s
    add     v21.4s, v1.4s, v21.4s
    add     v10.4s, v2.4s, v17.4s
    add     v11.4s, v3.4s, v18.4s
    sub     v10.4s, v10.4s, v22.4s
    sub     v11.4s, v11.4s, v23.4s
    stp     q10, q11, [x13, #32]
    add     v22.4s, v2.4s, v22.4s
    add     v23.4s, v3.4s, v23.4s
    add     v10.4s, v4.4s, v17.4s
    add     v11.4s, v5.4s, v18.4s
    sub     v10.4s, v10.4s, v24.4s
    sub     v11.4s, v11.4s, v25.4s
    stp     q10, q11, [x13, #64]
    add     v24.4s, v4.4s, v24.4s
    add     v25.4s, v5.4s, v25.4s
    add     v10.4s, v6.4s, v17.4s
    add     v11.4s, v7.4s, v18.4s
    sub     v10.4s, v10.4s, v26.4s
    sub     v11.4s, v11.4s, v27.4s
    stp     q10, q11, [x13, #96]
    add     v26.4s, v6.4s, v26.4s
    add     v27.4s, v7.4s, v27.4s
    add     v10.4s, v8.4s, v17.4s
    add     v11.4s, v9.4s, v18.4s
    sub     v10.4s, v10.4s, v28.4s
    sub     v11.4s, v11.4s, v29.4s
    stp     q10, q11, [x13, #128]
    add     v28.4s, v8.4s, v28.4s
    add     v29.4s, v9.4s, v29.4s
    FE4_SQR_REG
    STORE_FE4 sp, 608, 20
    LOAD_FE4 sp, 1248, 20
    FE4_SQR_REG
    FE4_MUL_GREG sp, 128
    STORE_FE4 sp, 768, 20
    LOAD_FE4 sp, 928, 20
    FE4_SQR_REG
    STORE_FE4 sp, 1408, 20
    LOAD_FE4 sp, 1088, 20
    FE4_SQR_REG
    STORE_FE4 sp, 1248, 20
    FE4_MUL_GREG sp, 1408
    STORE_FE4 sp, 288, 20
    FE4_SUB sp, 1408, sp, 1248
    STORE_FE4 sp, 1248, 20
    FE4_MUL_A24_REG
    LOAD_FE4 sp, 1408, 0
    add     v20.4s, v20.4s, v0.4s
    add     v21.4s, v21.4s, v1.4s
    add     v22.4s, v22.4s, v2.4s
    add     v23.4s, v23.4s, v3.4s
    add     v24.4s, v24.4s, v4.4s
    add     v25.4s, v25.4s, v5.4s
    add     v26.4s, v26.4s, v6.4s
    add     v27.4s, v27.4s, v7.4s
    add     v28.4s, v28.4s, v8.4s
    add     v29.4s, v29.4s, v9.4s
    FE4_MUL_GREG sp, 1248
    STORE_FE4 sp, 448, 20

    add     x9, sp, #1568
    ldr     q0, [x9, x23, lsl #4]
    subs    x24, x24, #1
    b.ne    .Lx25519_bit_loop
    subs    x23, x23, #1
    b.ge    .Lx25519_word_loop

    ldr     q16, [sp, #1696]
    ldp     q0, q1, [sp, #288]
    ldp     q2, q3, [sp, #608]
    ldp     q4, q5, [sp, #448]
    ldp     q6, q7, [sp, #768]
    eor     v8.16b, v0.16b, v2.16b
    eor     v9.16b, v1.16b, v3.16b
    eor     v10.16b, v4.16b, v6.16b
    eor     v11.16b, v5.16b, v7.16b
    and     v8.16b, v8.16b, v16.16b
    and     v9.16b, v9.16b, v16.16b
    and     v10.16b, v10.16b, v16.16b
    and     v11.16b, v11.16b, v16.16b
    eor     v0.16b, v0.16b, v8.16b
    eor     v1.16b, v1.16b, v9.16b
    eor     v4.16b, v4.16b, v10.16b
    eor     v5.16b, v5.16b, v11.16b
    stp     q0, q1, [sp, #288]
    stp     q4, q5, [sp, #448]
    ldp     q0, q1, [sp, #320]
    ldp     q2, q3, [sp, #640]
    ldp     q4, q5, [sp, #480]
    ldp     q6, q7, [sp, #800]
    eor     v8.16b, v0.16b, v2.16b
    eor     v9.16b, v1.16b, v3.16b
    eor     v10.16b, v4.16b, v6.16b
    eor     v11.16b, v5.16b, v7.16b
    and     v8.16b, v8.16b, v16.16b
    and     v9.16b, v9.16b, v16.16b
    and     v10.16b, v10.16b, v16.16b
    and     v11.16b, v11.16b, v16.16b
    eor     v0.16b, v0.16b, v8.16b
    eor     v1.16b, v1.16b, v9.16b
    eor     v4.16b, v4.16b, v10.16b
    eor     v5.16b, v5.16b, v11.16b
    stp     q0, q1, [sp, #320]
    stp     q4, q5, [sp, #480]
    ldp     q0, q1, [sp, #352]
    ldp     q2, q3, [sp, #672]
    ldp     q4, q5, [sp, #512]
    ldp     q6, q7, [sp, #832]
    eor     v8.16b, v0.16b, v2.16b
    eor     v9.16b, v1.16b, v3.16b
    eor     v10.16b, v4.16b, v6.16b
    eor     v11.16b, v5.16b, v7.16b
    and     v8.16b, v8.16b, v16.16b
    and     v9.16b, v9.16b, v16.16b
    and     v10.16b, v10.16b, v16.16b
    and     v11.16b, v11.16b, v16.16b
    eor     v0.16b, v0.16b, v8.16b
    eor     v1.16b, v1.16b, v9.16b
    eor     v4.16b, v4.16b, v10.16b
    eor     v5.16b, v5.16b, v11.16b
    stp     q0, q1, [sp, #352]
    stp     q4, q5, [sp, #512]
    ldp     q0, q1, [sp, #384]
    ldp     q2, q3, [sp, #704]
    ldp     q4, q5, [sp, #544]
    ldp     q6, q7, [sp, #864]
    eor     v8.16b, v0.16b, v2.16b
    eor     v9.16b, v1.16b, v3.16b
    eor     v10.16b, v4.16b, v6.16b
    eor     v11.16b, v5.16b, v7.16b
    and     v8.16b, v8.16b, v16.16b
    and     v9.16b, v9.16b, v16.16b
    and     v10.16b, v10.16b, v16.16b
    and     v11.16b, v11.16b, v16.16b
    eor     v0.16b, v0.16b, v8.16b
    eor     v1.16b, v1.16b, v9.16b
    eor     v4.16b, v4.16b, v10.16b
    eor     v5.16b, v5.16b, v11.16b
    stp     q0, q1, [sp, #384]
    stp     q4, q5, [sp, #544]
    ldp     q0, q1, [sp, #416]
    ldp     q2, q3, [sp, #736]
    ldp     q4, q5, [sp, #576]
    ldp     q6, q7, [sp, #896]
    eor     v8.16b, v0.16b, v2.16b
    eor     v9.16b, v1.16b, v3.16b
    eor     v10.16b, v4.16b, v6.16b
    eor     v11.16b, v5.16b, v7.16b
    and     v8.16b, v8.16b, v16.16b
    and     v9.16b, v9.16b, v16.16b
    and     v10.16b, v10.16b, v16.16b
    and     v11.16b, v11.16b, v16.16b
    eor     v0.16b, v0.16b, v8.16b
    eor     v1.16b, v1.16b, v9.16b
    eor     v4.16b, v4.16b, v10.16b
    eor     v5.16b, v5.16b, v11.16b
    stp     q0, q1, [sp, #416]
    stp     q4, q5, [sp, #576]
    LOAD_FE4 sp, 448, 20
    TURKEY_ASM_ADR_LOCAL x11, .L_x25519_inv_tbl
    mov     x12, #13
.Lx25519_inv_step:
    ldrh    w13, [x11, #0]
    cbz     w13, .Lx25519_inv_mul
.Lx25519_inv_sqr:
    FE4_SQR_REG
    subs    w13, w13, #1
    b.ne    .Lx25519_inv_sqr
.Lx25519_inv_mul:
    ldrsh   w14, [x11, #2]
    tbnz    w14, #31, .Lx25519_inv_store
    add     x14, sp, x14
    FE4_MUL_GREG x14, 0
.Lx25519_inv_store:
    ldrsh   w14, [x11, #4]
    tbnz    w14, #31, .Lx25519_inv_next
    add     x14, sp, x14
    STORE_FE4 x14, 0, 20
.Lx25519_inv_next:
    add     x11, x11, #8
    subs    x12, x12, #1
    b.ne    .Lx25519_inv_step

    PACK_CANON_8Q
    ldp     x4, x5, [x19, #0]
    ldp     x6, x7, [x19, #16]
    stp     q0, q4, [x4, #0]
    stp     q1, q5, [x5, #0]
    stp     q2, q6, [x6, #0]
    stp     q3, q7, [x7, #0]

    cmp     x22, #4
    b.le    .Lx25519_done
    sub     x22, x22, #4
    add     x19, x19, #32
    add     x20, x20, #32
    add     x21, x21, #32
    b       .Lx25519_batch

.Lx25519_done:
    WIPE_NEON .Lx25519_wipe, 128, 1600
    ldp     x19, x20, [sp, #0]
    ldp     x21, x22, [sp, #16]
    ldp     x23, x24, [sp, #32]
    ldp     x25, x26, [sp, #48]
    ldp     d8, d9, [sp, #64]
    ldp     d10, d11, [sp, #80]
    ldp     d12, d13, [sp, #96]
    ldp     d14, d15, [sp, #112]
    add     sp, sp, #1728
.Lx25519_ret0:
    ret
TURKEY_ASM_END turkey_x25519_scalarmul_x8_neon

/* 4-way NEON Edwards25519 batch point decode (1 or 2 batches of 4). */
/* x0=xy_out[8][8], x1=ok_out[8], x2=enc[8], x3=count. */
TURKEY_ASM_FUNC turkey_ed25519_decode_x8_neon
    cbnz    x3, .Ldec_start
    str     xzr, [x1]
    movi    v0.16b, #0
    mov     x9, #8
.Ldec_zall:
    stp     q0, q0, [x0, #0]
    stp     q0, q0, [x0, #32]
    add     x0, x0, #64
    subs    x9, x9, #1
    b.ne    .Ldec_zall
    ret
.Ldec_start:
    sub     sp, sp, #1888
    stp     x19, x20, [sp, #0]
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     d8, d9, [sp, #64]
    stp     d10, d11, [sp, #80]
    stp     d12, d13, [sp, #96]
    stp     d14, d15, [sp, #112]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, #0

.Ldec_batch:
    mov     x14, #0
    mov     x15, #-19
    mov     x16, #-1
    lsr     x17, x16, #1
    add     x11, sp, #1568
    add     x12, sp, #1824
    add     x13, sp, #1828
.Ldec_meta:
    ldr     x4, [x21, x14, lsl #3]
    ldp     x5, x6, [x4, #0]
    ldp     x7, x8, [x4, #16]
    lsr     x9, x8, #63
    strb    w9, [x12, x14]
    and     x8, x8, x17
    stp     x5, x6, [x11, #0]
    stp     x7, x8, [x11, #16]
    cmp     x8, x17
    ccmp    x7, x16, #0, eq
    ccmp    x6, x16, #0, eq
    ccmp    x5, x15, #0, eq
    cset    w9, lo
    strb    w9, [x13, x14]
    add     x11, x11, #32
    add     x14, x14, #1
    cmp     x14, #4
    b.ne    .Ldec_meta

    ldp     x4, x5, [x21, #0]
    ldp     x6, x7, [x21, #16]
    UNPACK_4PTRS x4, x5, x6, x7, 0
    FE4_SQR_REG
    STORE_FE4 sp, 768, 20
    TURKEY_ASM_ADR_LOCAL x9, .L_fe4_2p
    ldp     q16, q17, [x9, #0]
    ldr     q18, [x9, #32]
    movi    v19.4s, #1
    add     v20.4s, v20.4s, v16.4s
    sub     v20.4s, v20.4s, v19.4s
    add     v21.4s, v21.4s, v18.4s
    add     v22.4s, v22.4s, v17.4s
    add     v23.4s, v23.4s, v18.4s
    add     v24.4s, v24.4s, v17.4s
    add     v25.4s, v25.4s, v18.4s
    add     v26.4s, v26.4s, v17.4s
    add     v27.4s, v27.4s, v18.4s
    add     v28.4s, v28.4s, v17.4s
    add     v29.4s, v29.4s, v18.4s
    FE4_CARRY32_REG
    STORE_FE4 sp, 128, 20

    LOAD_FE4 sp, 768, 20
    TURKEY_ASM_ADR_LOCAL x14, .L_fe4_d
    FE4_MUL_GREG x14, 0
    movi    v0.4s, #1
    add     v20.4s, v20.4s, v0.4s
    STORE_FE4 sp, 288, 20
    FE4_SQR_REG
    FE4_MUL_GREG sp, 288
    STORE_FE4 sp, 448, 20
    FE4_SQR_REG
    FE4_MUL_GREG sp, 288
    FE4_MUL_GREG sp, 128
    STORE_FE4 sp, 608, 20

    /* 12-step pow22523 chain (uv7^((p-5)/8)) + *v3 *u -> x, x^2*v -> vx2. */
    TURKEY_ASM_ADR_LOCAL x11, .L_dec_pow_tbl
    mov     x12, #15
.Ldec_pow_step:
    ldrh    w13, [x11, #0]
    cbz     w13, .Ldec_pow_mul
.Ldec_pow_sqr:
    FE4_SQR_REG
    subs    w13, w13, #1
    b.ne    .Ldec_pow_sqr
.Ldec_pow_mul:
    ldrsh   w14, [x11, #2]
    tbnz    w14, #31, .Ldec_pow_store
    add     x14, sp, x14
    FE4_MUL_GREG x14, 0
.Ldec_pow_store:
    ldrsh   w14, [x11, #4]
    tbnz    w14, #31, .Ldec_pow_next
    add     x14, sp, x14
    STORE_FE4 x14, 0, 20
.Ldec_pow_next:
    add     x11, x11, #8
    subs    x12, x12, #1
    b.ne    .Ldec_pow_step

    FE4_ADD_SUB sp, 928, sp, 128
    STORE_FE4 sp, 1088, 0
    FE4_CANON_REG
    orr     v0.16b, v20.16b, v21.16b
    orr     v1.16b, v22.16b, v23.16b
    orr     v2.16b, v24.16b, v25.16b
    orr     v3.16b, v26.16b, v27.16b
    orr     v4.16b, v28.16b, v29.16b
    orr     v0.16b, v0.16b, v1.16b
    orr     v2.16b, v2.16b, v3.16b
    orr     v0.16b, v0.16b, v2.16b
    orr     v0.16b, v0.16b, v4.16b
    cmeq    v0.4s, v0.4s, #0
    str     q0, [sp, #1856]
    LOAD_FE4 sp, 1088, 20
    FE4_CANON_REG
    orr     v0.16b, v20.16b, v21.16b
    orr     v1.16b, v22.16b, v23.16b
    orr     v2.16b, v24.16b, v25.16b
    orr     v3.16b, v26.16b, v27.16b
    orr     v4.16b, v28.16b, v29.16b
    orr     v0.16b, v0.16b, v1.16b
    orr     v2.16b, v2.16b, v3.16b
    orr     v0.16b, v0.16b, v2.16b
    orr     v0.16b, v0.16b, v4.16b
    cmeq    v0.4s, v0.4s, #0
    str     q0, [sp, #1840]

    LOAD_FE4 sp, 768, 20
    TURKEY_ASM_ADR_LOCAL x14, .L_fe4_sqrtm1
    FE4_MUL_GREG x14, 0
    ldr     q16, [sp, #1856]
    LOAD_FE4 sp, 768, 0
    bif     v20.16b, v0.16b, v16.16b
    bif     v21.16b, v1.16b, v16.16b
    bif     v22.16b, v2.16b, v16.16b
    bif     v23.16b, v3.16b, v16.16b
    bif     v24.16b, v4.16b, v16.16b
    bif     v25.16b, v5.16b, v16.16b
    bif     v26.16b, v6.16b, v16.16b
    bif     v27.16b, v7.16b, v16.16b
    bif     v28.16b, v8.16b, v16.16b
    bif     v29.16b, v9.16b, v16.16b
    PACK_CANON_8Q
    add     x15, sp, #1696
    stp     q0, q4, [x15, #0]
    stp     q1, q5, [x15, #32]
    stp     q2, q6, [x15, #64]
    stp     q3, q7, [x15, #96]
    ldr     q0, [sp, #1840]
    ldr     q1, [sp, #1856]
    orr     v0.16b, v0.16b, v1.16b
    str     q0, [sp, #1840]

    mov     x14, #0
    add     x11, sp, #1696
    add     x12, sp, #1568
    add     x13, sp, #1840
    add     x24, sp, #1824
    add     x25, sp, #1828
    mov     x26, x19
.Ldec_store_lane:
    ldrb    w4, [x25, x14]
    ldr     w5, [x13, x14, lsl #2]
    ldrb    w6, [x24, x14]
    ldp     x7, x8, [x11, #0]
    ldp     x9, x10, [x11, #16]
    orr     x0, x7, x8
    orr     x1, x9, x10
    orr     x0, x0, x1
    cbz     w4, .Ldec_bad
    cbz     w5, .Ldec_bad
    cbnz    x0, .Ldec_ok
    cbnz    w6, .Ldec_bad
.Ldec_ok:
    and     w1, w7, #1
    cmp     w1, w6
    b.eq    .Ldec_no_neg
    mov     x1, #-19
    mov     x2, #-1
    lsr     x3, x2, #1
    subs    x7, x1, x7
    sbcs    x8, x2, x8
    sbcs    x9, x2, x9
    sbc     x10, x3, x10
.Ldec_no_neg:
    stp     x7, x8, [x26, #0]
    stp     x9, x10, [x26, #16]
    ldp     q0, q1, [x12, #0]
    stp     q0, q1, [x26, #32]
    mov     w0, #1
    strb    w0, [x20, x14]
    b       .Ldec_next_lane
.Ldec_bad:
    stp     xzr, xzr, [x26, #0]
    stp     xzr, xzr, [x26, #16]
    stp     xzr, xzr, [x26, #32]
    stp     xzr, xzr, [x26, #48]
    strb    wzr, [x20, x14]
.Ldec_next_lane:
    add     x11, x11, #32
    add     x12, x12, #32
    add     x26, x26, #64
    add     x14, x14, #1
    cmp     x14, #4
    b.ne    .Ldec_store_lane

    cbnz    x23, .Ldec_done
    cmp     x22, #4
    b.le    .Ldec_zero_hi
    mov     x23, #1
    add     x19, x19, #256
    add     x20, x20, #4
    add     x21, x21, #32
    b       .Ldec_batch
.Ldec_zero_hi:
    str     wzr, [x20, #4]
    movi    v0.16b, #0
    add     x9, x19, #256
    mov     x10, #4
.Ldec_zloop:
    stp     q0, q0, [x9, #0]
    stp     q0, q0, [x9, #32]
    add     x9, x9, #64
    subs    x10, x10, #1
    b.ne    .Ldec_zloop
.Ldec_done:
    WIPE_NEON .Ldec_wipe, 128, 1760
    ldp     x19, x20, [sp, #0]
    ldp     x21, x22, [sp, #16]
    ldp     x23, x24, [sp, #32]
    ldp     x25, x26, [sp, #48]
    ldp     d8, d9, [sp, #64]
    ldp     d10, d11, [sp, #80]
    ldp     d12, d13, [sp, #96]
    ldp     d14, d15, [sp, #112]
    add     sp, sp, #1888
    ret
TURKEY_ASM_END turkey_ed25519_decode_x8_neon

/* 4-way NEON Pippenger bucket init from 4 affine-Niels points (1M). */
TURKEY_ASM_FUNC turkey_ed25519_pippenger_from_niels4_neon
    sub     sp, sp, #560
    stp     x19, x20, [sp, #0]
    stp     d8, d9, [sp, #16]
    stp     d10, d11, [sp, #32]
    stp     d12, d13, [sp, #48]
    stp     d14, d15, [sp, #64]
    mov     x19, x0
    LOAD_NIELS4_PTRS x1, w2
    UNPACK_4PTRS x4, x5, x6, x7, 0
    STORE_FE4 sp, 80, 20
    UNPACK_4PTRS x11, x12, x13, x14, 0
    STORE_FE4 sp, 240, 20
    FE4_ADD_SUB sp, 80, sp, 240
    STORE_FE4 sp, 400, 0
    STORE_FE4 sp, 80, 20
    add     v20.4s, v20.4s, v20.4s
    add     v21.4s, v21.4s, v21.4s
    add     v22.4s, v22.4s, v22.4s
    add     v23.4s, v23.4s, v23.4s
    add     v24.4s, v24.4s, v24.4s
    add     v25.4s, v25.4s, v25.4s
    add     v26.4s, v26.4s, v26.4s
    add     v27.4s, v27.4s, v27.4s
    add     v28.4s, v28.4s, v28.4s
    add     v29.4s, v29.4s, v29.4s
    FE4_CARRY32_REG
    STORE_FE4 x19, 160, 20
    LOAD_FE4 sp, 400, 20
    add     v20.4s, v20.4s, v20.4s
    add     v21.4s, v21.4s, v21.4s
    add     v22.4s, v22.4s, v22.4s
    add     v23.4s, v23.4s, v23.4s
    add     v24.4s, v24.4s, v24.4s
    add     v25.4s, v25.4s, v25.4s
    add     v26.4s, v26.4s, v26.4s
    add     v27.4s, v27.4s, v27.4s
    add     v28.4s, v28.4s, v28.4s
    add     v29.4s, v29.4s, v29.4s
    FE4_CARRY32_REG
    STORE_FE4 x19, 0, 20
    movi    v0.4s, #0
    movi    v1.4s, #4
    stp     q1, q0, [x19, #320]
    stp     q0, q0, [x19, #352]
    stp     q0, q0, [x19, #384]
    stp     q0, q0, [x19, #416]
    stp     q0, q0, [x19, #448]
    LOAD_FE4 sp, 80, 20
    FE4_MUL_GREG sp, 400
    STORE_FE4 x19, 480, 20
    WIPE_NEON .Lpf_wipe, 80, 480
    ldp     x19, x20, [sp, #0]
    ldp     d8, d9, [sp, #16]
    ldp     d10, d11, [sp, #32]
    ldp     d12, d13, [sp, #48]
    ldp     d14, d15, [sp, #64]
    add     sp, sp, #560
    ret
TURKEY_ASM_END turkey_ed25519_pippenger_from_niels4_neon

/* 4-way NEON Pippenger mixed extended + affine-Niels add (7M). */
TURKEY_ASM_FUNC turkey_ed25519_pippenger_add_niels4_neon
    sub     sp, sp, #896
    stp     x19, x20, [sp, #0]
    stp     x21, x22, [sp, #16]
    stp     d8, d9, [sp, #32]
    stp     d10, d11, [sp, #48]
    stp     d12, d13, [sp, #64]
    stp     d14, d15, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     w21, w2
    mov     w22, w3
    LOAD_NIELS4_PTRS x20, w21
    UNPACK_4PTRS x4, x5, x6, x7, 0
    STORE_FE4 sp, 416, 20
    UNPACK_4PTRS x11, x12, x13, x14, 0
    STORE_FE4 sp, 576, 20
    ldp     x4, x5, [x20, #0]
    ldp     x6, x7, [x20, #16]
    UNPACK_4PTRS x4, x5, x6, x7, 64
    STORE_FE4 sp, 736, 20

    FE4_ADD_SUB x19, 160, x19, 0
    STORE_FE4 sp, 96, 20
    mov     v20.16b, v0.16b
    mov     v21.16b, v1.16b
    mov     v22.16b, v2.16b
    mov     v23.16b, v3.16b
    mov     v24.16b, v4.16b
    mov     v25.16b, v5.16b
    mov     v26.16b, v6.16b
    mov     v27.16b, v7.16b
    mov     v28.16b, v8.16b
    mov     v29.16b, v9.16b
    FE4_MUL_GREG sp, 576
    STORE_FE4 sp, 256, 20
    LOAD_FE4 sp, 96, 20
    FE4_MUL_GREG sp, 416
    STORE_FE4 sp, 96, 20
    LOAD_FE4 x19, 480, 20
    FE4_MUL_GREG sp, 736
    STORE_FE4 sp, 416, 20
    LOAD_FE4 x19, 320, 20
    add     v20.4s, v20.4s, v20.4s
    add     v21.4s, v21.4s, v21.4s
    add     v22.4s, v22.4s, v22.4s
    add     v23.4s, v23.4s, v23.4s
    add     v24.4s, v24.4s, v24.4s
    add     v25.4s, v25.4s, v25.4s
    add     v26.4s, v26.4s, v26.4s
    add     v27.4s, v27.4s, v27.4s
    add     v28.4s, v28.4s, v28.4s
    add     v29.4s, v29.4s, v29.4s
    FE4_CARRY32_REG
    STORE_FE4 sp, 576, 20
    FE4_ADD_SUB sp, 96, sp, 256
    STORE_FE4 sp, 736, 20
    STORE_FE4 sp, 96, 0
    FE4_ADD_SUB sp, 576, sp, 416
    MASK4_TO_VEC w21, v30
    eor     v10.16b, v0.16b, v20.16b
    and     v10.16b, v10.16b, v30.16b
    eor     v0.16b, v0.16b, v10.16b
    eor     v20.16b, v20.16b, v10.16b
    eor     v10.16b, v1.16b, v21.16b
    and     v10.16b, v10.16b, v30.16b
    eor     v1.16b, v1.16b, v10.16b
    eor     v21.16b, v21.16b, v10.16b
    eor     v10.16b, v2.16b, v22.16b
    and     v10.16b, v10.16b, v30.16b
    eor     v2.16b, v2.16b, v10.16b
    eor     v22.16b, v22.16b, v10.16b
    eor     v10.16b, v3.16b, v23.16b
    and     v10.16b, v10.16b, v30.16b
    eor     v3.16b, v3.16b, v10.16b
    eor     v23.16b, v23.16b, v10.16b
    eor     v10.16b, v4.16b, v24.16b
    and     v10.16b, v10.16b, v30.16b
    eor     v4.16b, v4.16b, v10.16b
    eor     v24.16b, v24.16b, v10.16b
    eor     v10.16b, v5.16b, v25.16b
    and     v10.16b, v10.16b, v30.16b
    eor     v5.16b, v5.16b, v10.16b
    eor     v25.16b, v25.16b, v10.16b
    eor     v10.16b, v6.16b, v26.16b
    and     v10.16b, v10.16b, v30.16b
    eor     v6.16b, v6.16b, v10.16b
    eor     v26.16b, v26.16b, v10.16b
    eor     v10.16b, v7.16b, v27.16b
    and     v10.16b, v10.16b, v30.16b
    eor     v7.16b, v7.16b, v10.16b
    eor     v27.16b, v27.16b, v10.16b
    eor     v10.16b, v8.16b, v28.16b
    and     v10.16b, v10.16b, v30.16b
    eor     v8.16b, v8.16b, v10.16b
    eor     v28.16b, v28.16b, v10.16b
    eor     v10.16b, v9.16b, v29.16b
    and     v10.16b, v10.16b, v30.16b
    eor     v9.16b, v9.16b, v10.16b
    eor     v29.16b, v29.16b, v10.16b
    STORE_FE4 sp, 416, 0
    STORE_FE4 sp, 576, 20
    FE4_MUL_GREG sp, 736
    BLEND_OR_STORE x19, 160, w22, .Lpa_y
    LOAD_FE4 sp, 416, 20
    FE4_MUL_GREG sp, 576
    BLEND_OR_STORE x19, 320, w22, .Lpa_z
    LOAD_FE4 sp, 96, 20
    FE4_MUL_GREG sp, 416
    BLEND_OR_STORE x19, 0, w22, .Lpa_x
    LOAD_FE4 sp, 96, 20
    FE4_MUL_GREG sp, 736
    BLEND_OR_STORE x19, 480, w22, .Lpa_t

    WIPE_NEON .Lpa_wipe, 96, 800
    ldp     x19, x20, [sp, #0]
    ldp     x21, x22, [sp, #16]
    ldp     d8, d9, [sp, #32]
    ldp     d10, d11, [sp, #48]
    ldp     d12, d13, [sp, #64]
    ldp     d14, d15, [sp, #80]
    add     sp, sp, #896
    ret
TURKEY_ASM_END turkey_ed25519_pippenger_add_niels4_neon

/* 4-way NEON Pippenger bucket triangle sum + canonical export (no calls). */
TURKEY_ASM_FUNC turkey_ed25519_pippenger_triangle4_neon
    sub     sp, sp, #2880
    stp     x19, x20, [sp, #0]
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    stp     d8, d9, [sp, #80]
    stp     d10, d11, [sp, #96]
    stp     d12, d13, [sp, #112]
    stp     d14, d15, [sp, #128]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5

    movi    v0.16b, #0
    add     x9, sp, #160
    mov     x10, #20
.Lpt_init_z:
    stp     q0, q0, [x9, #0]
    stp     q0, q0, [x9, #32]
    add     x9, x9, #64
    subs    x10, x10, #1
    b.ne    .Lpt_init_z
    movi    v0.4s, #1
    str     q0, [sp, #320]
    str     q0, [sp, #480]
    str     q0, [sp, #960]
    str     q0, [sp, #1120]

    mov     w25, #0
    mov     x26, #15
.Lpt_slot_loop:
    mov     w27, #0
    mov     x9, #0
.Lpt_cnt_loop:
    add     x10, x23, x9
    lsl     x10, x10, #4
    add     x10, x10, x26
    ldrb    w11, [x22, x10]
    cbz     w11, .Lpt_cnt_next
    mov     w12, #1
    lsl     w12, w12, w9
    orr     w27, w27, w12
.Lpt_cnt_next:
    add     x9, x9, #1
    cmp     x9, x24
    b.lo    .Lpt_cnt_loop

    cbz     w27, .Lpt_check_seen
    MASK4_TO_VEC w27, v30
    mov     x9, #1280
    mul     x9, x26, x9
    add     x9, x21, x9
    add     x9, x9, x23, lsl #2
    add     x10, sp, #1440
    mov     x11, #40
.Lpt_load_bkt:
    ldr     q0, [x9]
    and     v0.16b, v0.16b, v30.16b
    str     q0, [x10]
    add     x9, x9, #32
    add     x10, x10, #16
    subs    x11, x11, #1
    b.ne    .Lpt_load_bkt

    orr     w25, w25, w27
    mov     x28, #0
    add     x6, sp, #160
    add     x7, sp, #1440
    mov     w8, w27
    b       .Lpt_ep4_add

.Lpt_check_seen:
    cbz     w25, .Lpt_next_slot
.Lpt_phase1:
    mov     x28, #1
    add     x6, sp, #800
    add     x7, sp, #160
    mov     w8, w25

.Lpt_ep4_add:
    FE4_ADD_SUB x6, 160, x6, 0
    STORE_FE4 sp, 2080, 20
    STORE_FE4 sp, 2240, 0
    FE4_ADD_SUB x7, 160, x7, 0
    STORE_FE4 sp, 2400, 20
    mov     v20.16b, v0.16b
    mov     v21.16b, v1.16b
    mov     v22.16b, v2.16b
    mov     v23.16b, v3.16b
    mov     v24.16b, v4.16b
    mov     v25.16b, v5.16b
    mov     v26.16b, v6.16b
    mov     v27.16b, v7.16b
    mov     v28.16b, v8.16b
    mov     v29.16b, v9.16b
    FE4_MUL_GREG sp, 2240
    STORE_FE4 sp, 2240, 20
    LOAD_FE4 sp, 2400, 20
    FE4_MUL_GREG sp, 2080
    STORE_FE4 sp, 2080, 20
    LOAD_FE4 x7, 480, 20
    FE4_MUL_GREG x6, 480
    TURKEY_ASM_ADR_LOCAL x14, .L_fe4_2d
    FE4_MUL_GREG x14, 0
    STORE_FE4 sp, 2400, 20
    LOAD_FE4 x7, 320, 20
    FE4_MUL_GREG x6, 320
    add     v20.4s, v20.4s, v20.4s
    add     v21.4s, v21.4s, v21.4s
    add     v22.4s, v22.4s, v22.4s
    add     v23.4s, v23.4s, v23.4s
    add     v24.4s, v24.4s, v24.4s
    add     v25.4s, v25.4s, v25.4s
    add     v26.4s, v26.4s, v26.4s
    add     v27.4s, v27.4s, v27.4s
    add     v28.4s, v28.4s, v28.4s
    add     v29.4s, v29.4s, v29.4s
    FE4_CARRY32_REG
    STORE_FE4 sp, 2560, 20
    FE4_ADD_SUB sp, 2080, sp, 2240
    STORE_FE4 sp, 2720, 20
    STORE_FE4 sp, 2080, 0
    FE4_ADD_SUB sp, 2560, sp, 2400
    STORE_FE4 sp, 2560, 20
    STORE_FE4 sp, 2400, 0
    FE4_MUL_GREG sp, 2720
    BLEND_OR_STORE x6, 160, w8, .Lpt_y
    LOAD_FE4 sp, 2400, 20
    FE4_MUL_GREG sp, 2560
    BLEND_OR_STORE x6, 320, w8, .Lpt_z
    LOAD_FE4 sp, 2080, 20
    FE4_MUL_GREG sp, 2400
    BLEND_OR_STORE x6, 0, w8, .Lpt_x
    LOAD_FE4 sp, 2080, 20
    FE4_MUL_GREG sp, 2720
    BLEND_OR_STORE x6, 480, w8, .Lpt_t

    cbz     x28, .Lpt_phase1
.Lpt_next_slot:
    subs    x26, x26, #1
    b.ge    .Lpt_slot_loop

    mov     x12, #0
    add     x13, sp, #800
    add     x14, sp, #2080
.Lpt_pack_loop:
    LOAD_FE4 x13, 0, 20
    PACK_CANON_8Q
    stp     q0, q4, [x14, #0]
    stp     q1, q5, [x14, #32]
    stp     q2, q6, [x14, #64]
    stp     q3, q7, [x14, #96]
    add     x13, x13, #160
    add     x14, x14, #128
    add     x12, x12, #1
    cmp     x12, #4
    b.ne    .Lpt_pack_loop

    mov     x9, #0
.Lpt_out_loop:
    add     x10, x23, x9
    mov     w11, #1
    lsl     w11, w11, w9
    tst     w25, w11
    b.eq    .Lpt_out_empty
    mov     w12, #1
    strb    w12, [x20, x10]
    add     x11, x19, x10, lsl #7
    add     x12, sp, #2080
    add     x12, x12, x9, lsl #5
    ldp     q0, q1, [x12, #0]
    ldp     q2, q3, [x12, #128]
    ldp     q4, q5, [x12, #256]
    ldp     q6, q7, [x12, #384]
    stp     q0, q1, [x11, #0]
    stp     q2, q3, [x11, #32]
    stp     q4, q5, [x11, #64]
    stp     q6, q7, [x11, #96]
    b       .Lpt_out_next
.Lpt_out_empty:
    strb    wzr, [x20, x10]
.Lpt_out_next:
    add     x9, x9, #1
    cmp     x9, x24
    b.lo    .Lpt_out_loop

    WIPE_NEON .Lpt_wipe, 160, 2720
    ldp     x19, x20, [sp, #0]
    ldp     x21, x22, [sp, #16]
    ldp     x23, x24, [sp, #32]
    ldp     x25, x26, [sp, #48]
    ldp     x27, x28, [sp, #64]
    ldp     d8, d9, [sp, #80]
    ldp     d10, d11, [sp, #96]
    ldp     d12, d13, [sp, #112]
    ldp     d14, d15, [sp, #128]
    add     sp, sp, #2880
    ret
TURKEY_ASM_END turkey_ed25519_pippenger_triangle4_neon

TURKEY_ASM_RODATA
.p2align 4
.L_fe4_2p:
    .word 0x07ffffda, 0x07ffffda, 0x07ffffda, 0x07ffffda
    .word 0x07fffffe, 0x07fffffe, 0x07fffffe, 0x07fffffe
    .word 0x03fffffe, 0x03fffffe, 0x03fffffe, 0x03fffffe
.p2align 4
.L_mask4_bits:
    .word 1, 2, 4, 8
.p2align 4
.L_fe4_d:
    .word 0x035978a3, 0x035978a3, 0x035978a3, 0x035978a3
    .word 0x00d37284, 0x00d37284, 0x00d37284, 0x00d37284
    .word 0x03156ebd, 0x03156ebd, 0x03156ebd, 0x03156ebd
    .word 0x006a0a0e, 0x006a0a0e, 0x006a0a0e, 0x006a0a0e
    .word 0x0001c029, 0x0001c029, 0x0001c029, 0x0001c029
    .word 0x0179e898, 0x0179e898, 0x0179e898, 0x0179e898
    .word 0x03a03cbb, 0x03a03cbb, 0x03a03cbb, 0x03a03cbb
    .word 0x01ce7198, 0x01ce7198, 0x01ce7198, 0x01ce7198
    .word 0x02e2b6ff, 0x02e2b6ff, 0x02e2b6ff, 0x02e2b6ff
    .word 0x01480db3, 0x01480db3, 0x01480db3, 0x01480db3
.p2align 4
.L_fe4_sqrtm1:
    .word 0x020ea0b0, 0x020ea0b0, 0x020ea0b0, 0x020ea0b0
    .word 0x0186c9d2, 0x0186c9d2, 0x0186c9d2, 0x0186c9d2
    .word 0x008f189d, 0x008f189d, 0x008f189d, 0x008f189d
    .word 0x0035697f, 0x0035697f, 0x0035697f, 0x0035697f
    .word 0x00bd0c60, 0x00bd0c60, 0x00bd0c60, 0x00bd0c60
    .word 0x01fbd7a7, 0x01fbd7a7, 0x01fbd7a7, 0x01fbd7a7
    .word 0x02804c9e, 0x02804c9e, 0x02804c9e, 0x02804c9e
    .word 0x01e16569, 0x01e16569, 0x01e16569, 0x01e16569
    .word 0x0004fc1d, 0x0004fc1d, 0x0004fc1d, 0x0004fc1d
    .word 0x00ae0c92, 0x00ae0c92, 0x00ae0c92, 0x00ae0c92
.p2align 4
.L_fe4_2d:
    .word 0x02b2f159, 0x02b2f159, 0x02b2f159, 0x02b2f159
    .word 0x01a6e509, 0x01a6e509, 0x01a6e509, 0x01a6e509
    .word 0x022add7a, 0x022add7a, 0x022add7a, 0x022add7a
    .word 0x00d4141d, 0x00d4141d, 0x00d4141d, 0x00d4141d
    .word 0x00038052, 0x00038052, 0x00038052, 0x00038052
    .word 0x00f3d130, 0x00f3d130, 0x00f3d130, 0x00f3d130
    .word 0x03407977, 0x03407977, 0x03407977, 0x03407977
    .word 0x019ce331, 0x019ce331, 0x019ce331, 0x019ce331
    .word 0x01c56dff, 0x01c56dff, 0x01c56dff, 0x01c56dff
    .word 0x00901b67, 0x00901b67, 0x00901b67, 0x00901b67
.p2align 3
.L_x25519_inv_tbl:
    .hword 1, 65535, 608, 0
    .hword 2, 448, 768, 0
    .hword 0, 608, 928, 0
    .hword 1, 768, 1088, 0
    .hword 5, 1088, 1248, 0
    .hword 10, 1248, 768, 0
    .hword 20, 768, 65535, 0
    .hword 10, 1248, 1088, 0
    .hword 50, 1088, 768, 0
    .hword 100, 768, 65535, 0
    .hword 50, 1088, 65535, 0
    .hword 5, 928, 65535, 0
    .hword 0, 288, 65535, 0
.p2align 3
.L_dec_pow_tbl:
    .hword 1, 65535, 768, 0
    .hword 2, 608, 928, 0
    .hword 0, 768, 1088, 0
    .hword 1, 928, 1248, 0
    .hword 5, 1248, 1408, 0
    .hword 10, 1408, 928, 0
    .hword 20, 928, 65535, 0
    .hword 10, 1408, 1248, 0
    .hword 50, 1248, 928, 0
    .hword 100, 928, 65535, 0
    .hword 50, 1248, 65535, 0
    .hword 2, 608, 65535, 0
    .hword 0, 448, 65535, 0
    .hword 0, 128, 768, 0
    .hword 1, 288, 928, 0

TURKEY_ASM_NOTES
