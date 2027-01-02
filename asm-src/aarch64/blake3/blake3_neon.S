/*
 * blake3_neon.S - BLAKE3 for AArch64: scalar compression, 4-way and 8-way NEON hashing of chunks
 * and parents (MIT OR Apache-2.0).
 *
 * Register maps and stack use:
 *   1 block, block runs, a single chunk or parent (scalar):
 *     w0..w15   : state words (w0..w7 hold the cv across blocks)
 *     x19       : current block
 *     w20..w28  : message words m[0..8]; w16, w17 are loaded with m[9..15] as needed
 *     Frame 128 B (80 B saved registers + 48 B scratch, wiped before return).
 *
 *   4-way NEON (2..7 chunks or parents):
 *     v0..v15   : state, 4 lanes (v0..v7 hold the cv across all 16 blocks)
 *     v16..v26  : message vectors m[0..10]
 *     v27..v30  : rotation results
 *     v31       : ROTR8 byte-permute table
 *     Frame 224 B (112 B saved registers + 32 B counters + 80 B m[11..15]); scratch wiped.
 *
 *   8-way NEON (8 or more chunks or parents):
 *     v0..v15   : group A state (v0..v7 hold cvA across blocks)
 *     v16..v27  : group B state u0..u11 (v16..v23 hold cvB across blocks)
 *     v28..v30  : free registers, renamed through 28 phases
 *     v31       : ROTR8 byte-permute table
 *     [sp+112]  : u12..u15 (64 B); [sp+176] = counters (64 B); [sp+240] = {mA,mB} (512 B)
 *     Frame 752 B (chunks) / 688 B (parents); scratch wiped before return.
 */

#include "arm64_asm_abi.inc"

/*
 * Scalar macros (x19 = block, w20..w28 = m[0..8]).
 * Each a += m_next is started early, during (eor b, c) and (ror b, #12/#7).
 */
.macro B3_GPR_LD_IF mi, dst
.if \mi >= 9
    ldr  w\dst, [x19, #(\mi * 4)]
.endif
.endm

.macro B3_GPR_CORE b0,b1,b2,b3, c0,c1,c2,c3, d0,d1,d2,d3, rd,rb, hn, m0,r0, m1,r1, m2,r2, m3,r3
    add  w0, w0, w\b0
    add  w1, w1, w\b1
    add  w2, w2, w\b2
    add  w3, w3, w\b3
    eor  w\d0, w\d0, w0
    eor  w\d1, w\d1, w1
    eor  w\d2, w\d2, w2
    eor  w\d3, w\d3, w3
    ror  w\d0, w\d0, #\rd
    ror  w\d1, w\d1, #\rd
    ror  w\d2, w\d2, #\rd
    ror  w\d3, w\d3, #\rd
    add  w\c0, w\c0, w\d0
.if \hn
    B3_GPR_LD_IF \m0, \r0
.endif
    add  w\c1, w\c1, w\d1
.if \hn
    B3_GPR_LD_IF \m1, \r1
.endif
    add  w\c2, w\c2, w\d2
    add  w\c3, w\c3, w\d3
    eor  w\b0, w\b0, w\c0
.if \hn
    add  w0, w0, w\r0
.endif
    eor  w\b1, w\b1, w\c1
.if \hn
    add  w1, w1, w\r1
    B3_GPR_LD_IF \m2, \r2
.endif
    eor  w\b2, w\b2, w\c2
.if \hn
    B3_GPR_LD_IF \m3, \r3
.endif
    eor  w\b3, w\b3, w\c3
    ror  w\b0, w\b0, #\rb
.if \hn
    add  w2, w2, w\r2
.endif
    ror  w\b1, w\b1, #\rb
.if \hn
    add  w3, w3, w\r3
.endif
    ror  w\b2, w\b2, #\rb
    ror  w\b3, w\b3, #\rb
.endm

.macro B3_GPR_PHASE is_diag, rd, rb, hn, m0,r0, m1,r1, m2,r2, m3,r3
.if \is_diag == 0
    B3_GPR_CORE 4,5,6,7, 8,9,10,11, 12,13,14,15, \rd,\rb, \hn, \
        \m0,\r0, \m1,\r1, \m2,\r2, \m3,\r3
.else
    B3_GPR_CORE 5,6,7,4, 10,11,8,9, 15,12,13,14, \rd,\rb, \hn, \
        \m0,\r0, \m1,\r1, \m2,\r2, \m3,\r3
.endif
.endm

.macro B3_GPR_7ROUNDS
    /* Before phase 0: a[0..3] += m[0,2,4,6] (in w20, w22, w24, w26). */
    add  w0, w0, w20
    add  w1, w1, w22
    add  w2, w2, w24
    add  w3, w3, w26
    B3_GPR_PHASE 0,16,12, 1, 1,21,3,23,5,25,7,27
    B3_GPR_PHASE 0,8,7, 1, 8,28,10,16,12,17,14,16
    B3_GPR_PHASE 1,16,12, 1, 9,16,11,17,13,16,15,17
    B3_GPR_PHASE 1,8,7, 1, 2,22,3,23,7,27,4,24
    B3_GPR_PHASE 0,16,12, 1, 6,26,10,16,0,20,13,17
    B3_GPR_PHASE 0,8,7, 1, 1,21,12,16,9,17,15,16
    B3_GPR_PHASE 1,16,12, 1, 11,16,5,25,14,17,8,28
    B3_GPR_PHASE 1,8,7, 1, 3,23,10,16,13,17,7,27
    B3_GPR_PHASE 0,16,12, 1, 4,24,12,16,2,22,14,17
    B3_GPR_PHASE 0,8,7, 1, 6,26,9,16,11,17,8,28
    B3_GPR_PHASE 1,16,12, 1, 5,25,0,20,15,16,1,21
    B3_GPR_PHASE 1,8,7, 1, 10,16,12,17,14,16,13,17
    B3_GPR_PHASE 0,16,12, 1, 7,27,9,16,3,23,15,17
    B3_GPR_PHASE 0,8,7, 1, 4,24,11,16,5,25,1,21
    B3_GPR_PHASE 1,16,12, 1, 0,20,2,22,8,28,6,26
    B3_GPR_PHASE 1,8,7, 1, 12,16,9,17,15,16,14,17
    B3_GPR_PHASE 0,16,12, 1, 13,16,11,17,10,16,8,28
    B3_GPR_PHASE 0,8,7, 1, 7,27,5,25,0,20,6,26
    B3_GPR_PHASE 1,16,12, 1, 2,22,3,23,1,21,4,24
    B3_GPR_PHASE 1,8,7, 1, 9,16,11,17,8,28,15,16
    B3_GPR_PHASE 0,16,12, 1, 14,16,5,25,12,17,1,21
    B3_GPR_PHASE 0,8,7, 1, 13,16,0,20,2,22,4,24
    B3_GPR_PHASE 1,16,12, 1, 3,23,10,16,6,26,7,27
    B3_GPR_PHASE 1,8,7, 1, 11,16,5,25,1,21,8,28
    B3_GPR_PHASE 0,16,12, 1, 15,16,0,20,9,17,6,26
    B3_GPR_PHASE 0,8,7, 1, 14,16,2,22,3,23,7,27
    B3_GPR_PHASE 1,16,12, 1, 10,16,12,17,4,24,13,16
    B3_GPR_PHASE 1,8,7, 0, 0,20,0,20,0,20,0,20
.endm

/* 4-way NEON macros (v0..v15 state, v16..v26 = m[0..10], [sp+144] = m[11..15]) */
.macro B3_NEON_4X_TRANSPOSE
    ldr  q8,  [x8,  #0]
    ldr  q9,  [x9,  #0]
    ldr  q10, [x10, #0]
    ldr  q11, [x11, #0]
    zip1 v12.4s, v8.4s,  v9.4s
    zip2 v13.4s, v8.4s,  v9.4s
    zip1 v14.4s, v10.4s, v11.4s
    zip2 v15.4s, v10.4s, v11.4s
    zip1 v16.2d, v12.2d, v14.2d
    zip2 v17.2d, v12.2d, v14.2d
    zip1 v18.2d, v13.2d, v15.2d
    zip2 v19.2d, v13.2d, v15.2d
    ldr  q8,  [x8,  #16]
    ldr  q9,  [x9,  #16]
    ldr  q10, [x10, #16]
    ldr  q11, [x11, #16]
    zip1 v12.4s, v8.4s,  v9.4s
    zip2 v13.4s, v8.4s,  v9.4s
    zip1 v14.4s, v10.4s, v11.4s
    zip2 v15.4s, v10.4s, v11.4s
    zip1 v20.2d, v12.2d, v14.2d
    zip2 v21.2d, v12.2d, v14.2d
    zip1 v22.2d, v13.2d, v15.2d
    zip2 v23.2d, v13.2d, v15.2d
    ldr  q8,  [x8,  #32]
    ldr  q9,  [x9,  #32]
    ldr  q10, [x10, #32]
    ldr  q11, [x11, #32]
    zip1 v12.4s, v8.4s,  v9.4s
    zip2 v13.4s, v8.4s,  v9.4s
    zip1 v14.4s, v10.4s, v11.4s
    zip2 v15.4s, v10.4s, v11.4s
    zip1 v24.2d, v12.2d, v14.2d
    zip2 v25.2d, v12.2d, v14.2d
    zip1 v26.2d, v13.2d, v15.2d
    zip2 v27.2d, v13.2d, v15.2d
    str  q27, [sp, #144]
    ldr  q8,  [x8,  #48]
    ldr  q9,  [x9,  #48]
    ldr  q10, [x10, #48]
    ldr  q11, [x11, #48]
    zip1 v12.4s, v8.4s,  v9.4s
    zip2 v13.4s, v8.4s,  v9.4s
    zip1 v14.4s, v10.4s, v11.4s
    zip2 v15.4s, v10.4s, v11.4s
    zip1 v27.2d, v12.2d, v14.2d
    zip2 v28.2d, v12.2d, v14.2d
    zip1 v29.2d, v13.2d, v15.2d
    zip2 v30.2d, v13.2d, v15.2d
    stp  q27, q28, [sp, #160]
    stp  q29, q30, [sp, #192]
.endm

.macro B3_NEON_4X_LDM mi, dst
.if \mi >= 11
    ldr  q\dst, [sp, #(144 + (\mi - 11) * 16)]
.endif
.endm

.macro B3_NEON_4X_ADDM areg, mi, mreg, dst
.if \mi < 11
    add  v\areg\().4s, v\areg\().4s, v\mreg\().4s
.else
    add  v\areg\().4s, v\areg\().4s, v\dst\().4s
.endif
.endm

.macro B3_NEON_4X_CORE is_first, b0,b1,b2,b3, c0,c1,c2,c3, d0,d1,d2,d3, p0,p1,p2,p3, \
    hn, m0,r0, m1,r1, m2,r2, m3,r3
    add  v0.4s, v0.4s, v\b0\().4s
    add  v1.4s, v1.4s, v\b1\().4s
    add  v2.4s, v2.4s, v\b2\().4s
    add  v3.4s, v3.4s, v\b3\().4s
    eor  v\d0\().16b, v\d0\().16b, v0.16b
    eor  v\d1\().16b, v\d1\().16b, v1.16b
    eor  v\d2\().16b, v\d2\().16b, v2.16b
    eor  v\d3\().16b, v\d3\().16b, v3.16b
.if \is_first
    rev32 v\d0\().8h, v\d0\().8h
    rev32 v\d1\().8h, v\d1\().8h
    rev32 v\d2\().8h, v\d2\().8h
    rev32 v\d3\().8h, v\d3\().8h
.else
    tbl  v\d0\().16b, {v\d0\().16b}, v31.16b
    tbl  v\d1\().16b, {v\d1\().16b}, v31.16b
    tbl  v\d2\().16b, {v\d2\().16b}, v31.16b
    tbl  v\d3\().16b, {v\d3\().16b}, v31.16b
.endif
    add  v\c0\().4s, v\c0\().4s, v\d0\().4s
    add  v\c1\().4s, v\c1\().4s, v\d1\().4s
    add  v\c2\().4s, v\c2\().4s, v\d2\().4s
    add  v\c3\().4s, v\c3\().4s, v\d3\().4s
    eor  v\b0\().16b, v\b0\().16b, v\c0\().16b
    eor  v\b1\().16b, v\b1\().16b, v\c1\().16b
    eor  v\b2\().16b, v\b2\().16b, v\c2\().16b
    eor  v\b3\().16b, v\b3\().16b, v\c3\().16b
.if \is_first
    shl  v\p0\().4s, v\b0\().4s, #20
    shl  v\p1\().4s, v\b1\().4s, #20
    shl  v\p2\().4s, v\b2\().4s, #20
    shl  v\p3\().4s, v\b3\().4s, #20
    sri  v\p0\().4s, v\b0\().4s, #12
    sri  v\p1\().4s, v\b1\().4s, #12
    sri  v\p2\().4s, v\b2\().4s, #12
    sri  v\p3\().4s, v\b3\().4s, #12
.else
    shl  v\p0\().4s, v\b0\().4s, #25
    shl  v\p1\().4s, v\b1\().4s, #25
    shl  v\p2\().4s, v\b2\().4s, #25
    shl  v\p3\().4s, v\b3\().4s, #25
    sri  v\p0\().4s, v\b0\().4s, #7
    sri  v\p1\().4s, v\b1\().4s, #7
    sri  v\p2\().4s, v\b2\().4s, #7
    sri  v\p3\().4s, v\b3\().4s, #7
.endif
.if \hn
    B3_NEON_4X_LDM \m0, \b0
    B3_NEON_4X_LDM \m1, \b1
    B3_NEON_4X_LDM \m2, \b2
    B3_NEON_4X_LDM \m3, \b3
    B3_NEON_4X_ADDM 0, \m0, \r0, \b0
    B3_NEON_4X_ADDM 1, \m1, \r1, \b1
    B3_NEON_4X_ADDM 2, \m2, \r2, \b2
    B3_NEON_4X_ADDM 3, \m3, \r3, \b3
.endif
.endm

.macro B3_NEON_4X_PHASE is_diag, is_first, hn, m0,r0, m1,r1, m2,r2, m3,r3
.if \is_diag == 0
  .if \is_first
    B3_NEON_4X_CORE 1, 4,5,6,7, 8,9,10,11, 12,13,14,15, 27,28,29,30, \
        \hn, \m0,\r0,\m1,\r1,\m2,\r2,\m3,\r3
  .else
    B3_NEON_4X_CORE 0, 27,28,29,30, 8,9,10,11, 12,13,14,15, 4,5,6,7, \
        \hn, \m0,\r0,\m1,\r1,\m2,\r2,\m3,\r3
  .endif
.else
  .if \is_first
    B3_NEON_4X_CORE 1, 5,6,7,4, 10,11,8,9, 15,12,13,14, 27,28,29,30, \
        \hn, \m0,\r0,\m1,\r1,\m2,\r2,\m3,\r3
  .else
    B3_NEON_4X_CORE 0, 27,28,29,30, 10,11,8,9, 15,12,13,14, 5,6,7,4, \
        \hn, \m0,\r0,\m1,\r1,\m2,\r2,\m3,\r3
  .endif
.endif
.endm

.macro B3_NEON_4X_7ROUNDS
    /* Before phase 0: a[0..3] += m[0,2,4,6] (in v16, v18, v20, v22). */
    add  v0.4s, v0.4s, v16.4s
    add  v1.4s, v1.4s, v18.4s
    add  v2.4s, v2.4s, v20.4s
    add  v3.4s, v3.4s, v22.4s
    B3_NEON_4X_PHASE 0,1, 1, 1,17,3,19,5,21,7,23
    B3_NEON_4X_PHASE 0,0, 1, 8,24,10,26,12,0,14,0
    B3_NEON_4X_PHASE 1,1, 1, 9,25,11,0,13,0,15,0
    B3_NEON_4X_PHASE 1,0, 1, 2,18,3,19,7,23,4,20
    B3_NEON_4X_PHASE 0,1, 1, 6,22,10,26,0,16,13,0
    B3_NEON_4X_PHASE 0,0, 1, 1,17,12,0,9,25,15,0
    B3_NEON_4X_PHASE 1,1, 1, 11,0,5,21,14,0,8,24
    B3_NEON_4X_PHASE 1,0, 1, 3,19,10,26,13,0,7,23
    B3_NEON_4X_PHASE 0,1, 1, 4,20,12,0,2,18,14,0
    B3_NEON_4X_PHASE 0,0, 1, 6,22,9,25,11,0,8,24
    B3_NEON_4X_PHASE 1,1, 1, 5,21,0,16,15,0,1,17
    B3_NEON_4X_PHASE 1,0, 1, 10,26,12,0,14,0,13,0
    B3_NEON_4X_PHASE 0,1, 1, 7,23,9,25,3,19,15,0
    B3_NEON_4X_PHASE 0,0, 1, 4,20,11,0,5,21,1,17
    B3_NEON_4X_PHASE 1,1, 1, 0,16,2,18,8,24,6,22
    B3_NEON_4X_PHASE 1,0, 1, 12,0,9,25,15,0,14,0
    B3_NEON_4X_PHASE 0,1, 1, 13,0,11,0,10,26,8,24
    B3_NEON_4X_PHASE 0,0, 1, 7,23,5,21,0,16,6,22
    B3_NEON_4X_PHASE 1,1, 1, 2,18,3,19,1,17,4,20
    B3_NEON_4X_PHASE 1,0, 1, 9,25,11,0,8,24,15,0
    B3_NEON_4X_PHASE 0,1, 1, 14,0,5,21,12,0,1,17
    B3_NEON_4X_PHASE 0,0, 1, 13,0,0,16,2,18,4,20
    B3_NEON_4X_PHASE 1,1, 1, 3,19,10,26,6,22,7,23
    B3_NEON_4X_PHASE 1,0, 1, 11,0,5,21,1,17,8,24
    B3_NEON_4X_PHASE 0,1, 1, 15,0,0,16,9,25,6,22
    B3_NEON_4X_PHASE 0,0, 1, 14,0,2,18,3,19,7,23
    B3_NEON_4X_PHASE 1,1, 1, 10,26,12,0,4,20,13,0
    B3_NEON_4X_PHASE 1,0, 0, 0,16,0,16,0,16,0,16
    eor  v0.16b, v0.16b, v8.16b
    eor  v1.16b, v1.16b, v9.16b
    eor  v2.16b, v2.16b, v10.16b
    eor  v3.16b, v3.16b, v11.16b
    eor  v4.16b, v4.16b, v12.16b
    eor  v5.16b, v5.16b, v13.16b
    eor  v6.16b, v6.16b, v14.16b
    eor  v7.16b, v7.16b, v15.16b
.endm

/* Store 1..4 transposed CVs from v0..v7 into [x19], bounded by public count in x21. */
.macro B3_STORE_UPTO4_CVS
    zip1 v8.4s,  v0.4s, v1.4s
    zip2 v9.4s,  v0.4s, v1.4s
    zip1 v10.4s, v2.4s, v3.4s
    zip2 v11.4s, v2.4s, v3.4s
    zip1 v12.2d, v8.2d,  v10.2d
    zip2 v13.2d, v8.2d,  v10.2d
    zip1 v14.2d, v9.2d,  v11.2d
    zip2 v15.2d, v9.2d,  v11.2d
    str  q12, [x19, #0]
    cmp  x21, #2
    b.lo 1f
    str  q13, [x19, #32]
    cmp  x21, #3
    b.lo 1f
    str  q14, [x19, #64]
    cmp  x21, #4
    b.lo 1f
    str  q15, [x19, #96]
1:
    zip1 v8.4s,  v4.4s, v5.4s
    zip2 v9.4s,  v4.4s, v5.4s
    zip1 v10.4s, v6.4s, v7.4s
    zip2 v11.4s, v6.4s, v7.4s
    zip1 v12.2d, v8.2d,  v10.2d
    zip2 v13.2d, v8.2d,  v10.2d
    zip1 v14.2d, v9.2d,  v11.2d
    zip2 v15.2d, v9.2d,  v11.2d
    str  q12, [x19, #16]
    cmp  x21, #2
    b.lo 2f
    str  q13, [x19, #48]
    cmp  x21, #3
    b.lo 2f
    str  q14, [x19, #80]
    cmp  x21, #4
    b.lo 2f
    str  q15, [x19, #112]
2:
.endm

/* 8-way NEON macros (x14 = interleaved {mA, mB}, [sp+112] = u12..u15) */
.macro B3_TRANSPOSE_4X4_STORE base_off
    ldr  q8,  [x8,  #0]
    ldr  q9,  [x9,  #0]
    ldr  q10, [x10, #0]
    ldr  q11, [x11, #0]
    zip1 v12.4s, v8.4s,  v9.4s
    zip2 v13.4s, v8.4s,  v9.4s
    zip1 v14.4s, v10.4s, v11.4s
    zip2 v15.4s, v10.4s, v11.4s
    zip1 v8.2d,  v12.2d, v14.2d
    zip2 v9.2d,  v12.2d, v14.2d
    zip1 v10.2d, v13.2d, v15.2d
    zip2 v11.2d, v13.2d, v15.2d
    str  q8,  [x14, #(\base_off + 0)]
    str  q9,  [x14, #(\base_off + 32)]
    str  q10, [x14, #(\base_off + 64)]
    str  q11, [x14, #(\base_off + 96)]
    ldr  q8,  [x8,  #16]
    ldr  q9,  [x9,  #16]
    ldr  q10, [x10, #16]
    ldr  q11, [x11, #16]
    zip1 v12.4s, v8.4s,  v9.4s
    zip2 v13.4s, v8.4s,  v9.4s
    zip1 v14.4s, v10.4s, v11.4s
    zip2 v15.4s, v10.4s, v11.4s
    zip1 v8.2d,  v12.2d, v14.2d
    zip2 v9.2d,  v12.2d, v14.2d
    zip1 v10.2d, v13.2d, v15.2d
    zip2 v11.2d, v13.2d, v15.2d
    str  q8,  [x14, #(\base_off + 128)]
    str  q9,  [x14, #(\base_off + 160)]
    str  q10, [x14, #(\base_off + 192)]
    str  q11, [x14, #(\base_off + 224)]
    ldr  q8,  [x8,  #32]
    ldr  q9,  [x9,  #32]
    ldr  q10, [x10, #32]
    ldr  q11, [x11, #32]
    zip1 v12.4s, v8.4s,  v9.4s
    zip2 v13.4s, v8.4s,  v9.4s
    zip1 v14.4s, v10.4s, v11.4s
    zip2 v15.4s, v10.4s, v11.4s
    zip1 v8.2d,  v12.2d, v14.2d
    zip2 v9.2d,  v12.2d, v14.2d
    zip1 v10.2d, v13.2d, v15.2d
    zip2 v11.2d, v13.2d, v15.2d
    str  q8,  [x14, #(\base_off + 256)]
    str  q9,  [x14, #(\base_off + 288)]
    str  q10, [x14, #(\base_off + 320)]
    str  q11, [x14, #(\base_off + 352)]
    ldr  q8,  [x8,  #48]
    ldr  q9,  [x9,  #48]
    ldr  q10, [x10, #48]
    ldr  q11, [x11, #48]
    zip1 v12.4s, v8.4s,  v9.4s
    zip2 v13.4s, v8.4s,  v9.4s
    zip1 v14.4s, v10.4s, v11.4s
    zip2 v15.4s, v10.4s, v11.4s
    zip1 v8.2d,  v12.2d, v14.2d
    zip2 v9.2d,  v12.2d, v14.2d
    zip1 v10.2d, v13.2d, v15.2d
    zip2 v11.2d, v13.2d, v15.2d
    str  q8,  [x14, #(\base_off + 384)]
    str  q9,  [x14, #(\base_off + 416)]
    str  q10, [x14, #(\base_off + 448)]
    str  q11, [x14, #(\base_off + 480)]
.endm

.macro B3_NEON_8X_ROTD is_first, r
.if \is_first
    rev32 v\r\().8h, v\r\().8h
.else
    tbl  v\r\().16b, {v\r\().16b}, v31.16b
.endif
.endm

.macro B3_NEON_8X_ADDNEXT nis_diag, slot, r0, r1, moff
    ldp  q\r0, q\r1, [x14, #\moff]
.if \nis_diag == 0
  .if \slot == 0
    add  v0.4s,  v0.4s,  v\r0\().4s
    add  v16.4s, v16.4s, v\r1\().4s
  .elseif \slot == 1
    add  v1.4s,  v1.4s,  v\r0\().4s
    add  v17.4s, v17.4s, v\r1\().4s
  .elseif \slot == 2
    add  v2.4s,  v2.4s,  v\r0\().4s
    add  v18.4s, v18.4s, v\r1\().4s
  .else
    add  v3.4s,  v3.4s,  v\r0\().4s
    add  v19.4s, v19.4s, v\r1\().4s
  .endif
.else
  .if \slot == 0
    add  v1.4s,  v1.4s,  v\r0\().4s
    add  v17.4s, v17.4s, v\r1\().4s
  .elseif \slot == 1
    add  v2.4s,  v2.4s,  v\r0\().4s
    add  v18.4s, v18.4s, v\r1\().4s
  .elseif \slot == 2
    add  v3.4s,  v3.4s,  v\r0\().4s
    add  v19.4s, v19.4s, v\r1\().4s
  .else
    add  v0.4s,  v0.4s,  v\r0\().4s
    add  v16.4s, v16.4s, v\r1\().4s
  .endif
.endif
.endm

.macro B3_NEON_8X_CORE is_first, a0,a1,a2,a3, ua0,ua1,ua2,ua3, c0,c1,c2,c3, uc0,uc1,uc2,uc3, \
    b0,ub0,b1,ub1,b2,ub2,b3,ub3, f0,f1,f2, hn,nd, m0,m1,m2,m3
    ldp  q\f0, q\f1, [sp, #112]
    add  v\a0\().4s,  v\a0\().4s,  v\b0\().4s
    add  v\ua0\().4s, v\ua0\().4s, v\ub0\().4s
    add  v\a1\().4s,  v\a1\().4s,  v\b1\().4s
    add  v\ua1\().4s, v\ua1\().4s, v\ub1\().4s
    add  v\a2\().4s,  v\a2\().4s,  v\b2\().4s
    add  v\ua2\().4s, v\ua2\().4s, v\ub2\().4s
    add  v\a3\().4s,  v\a3\().4s,  v\b3\().4s
    add  v\ua3\().4s, v\ua3\().4s, v\ub3\().4s
    eor  v12.16b,  v12.16b,  v\a0\().16b
    eor  v\f0\().16b, v\f0\().16b, v\ua0\().16b
    eor  v13.16b,  v13.16b,  v\a1\().16b
    eor  v\f1\().16b, v\f1\().16b, v\ua1\().16b
    B3_NEON_8X_ROTD \is_first, 12
    B3_NEON_8X_ROTD \is_first, \f0
    B3_NEON_8X_ROTD \is_first, 13
    B3_NEON_8X_ROTD \is_first, \f1
    eor  v14.16b,  v14.16b,  v\a2\().16b
    eor  v15.16b,  v15.16b,  v\a3\().16b
    add  v\c0\().4s,  v\c0\().4s,  v12.4s
    add  v\uc0\().4s, v\uc0\().4s, v\f0\().4s
    add  v\c1\().4s,  v\c1\().4s,  v13.4s
    add  v\uc1\().4s, v\uc1\().4s, v\f1\().4s
    stp  q\f0, q\f1, [sp, #112]
    ldp  q\f0, q\f1, [sp, #144]
    B3_NEON_8X_ROTD \is_first, 14
    B3_NEON_8X_ROTD \is_first, 15
    eor  v\b0\().16b,  v\b0\().16b,  v\c0\().16b
    eor  v\ub0\().16b, v\ub0\().16b, v\uc0\().16b
    eor  v\b1\().16b,  v\b1\().16b,  v\c1\().16b
    eor  v\ub1\().16b, v\ub1\().16b, v\uc1\().16b
    eor  v\f0\().16b,  v\f0\().16b,  v\ua2\().16b
    eor  v\f1\().16b,  v\f1\().16b,  v\ua3\().16b
    add  v\c2\().4s,  v\c2\().4s,  v14.4s
    add  v\c3\().4s,  v\c3\().4s,  v15.4s
    B3_NEON_8X_ROTD \is_first, \f0
    B3_NEON_8X_ROTD \is_first, \f1
    eor  v\b2\().16b,  v\b2\().16b,  v\c2\().16b
    eor  v\b3\().16b,  v\b3\().16b,  v\c3\().16b
    add  v\uc2\().4s, v\uc2\().4s, v\f0\().4s
    add  v\uc3\().4s, v\uc3\().4s, v\f1\().4s
    stp  q\f0, q\f1, [sp, #144]
    eor  v\ub2\().16b, v\ub2\().16b, v\uc2\().16b
    eor  v\ub3\().16b, v\ub3\().16b, v\uc3\().16b
.if \is_first
    shl  v\f0\().4s, v\b0\().4s,  #20
    shl  v\f1\().4s, v\ub0\().4s, #20
    shl  v\f2\().4s, v\b1\().4s,  #20
    sri  v\f0\().4s, v\b0\().4s,  #12
    sri  v\f1\().4s, v\ub0\().4s, #12
    sri  v\f2\().4s, v\b1\().4s,  #12
.else
    shl  v\f0\().4s, v\b0\().4s,  #25
    shl  v\f1\().4s, v\ub0\().4s, #25
    shl  v\f2\().4s, v\b1\().4s,  #25
    sri  v\f0\().4s, v\b0\().4s,  #7
    sri  v\f1\().4s, v\ub0\().4s, #7
    sri  v\f2\().4s, v\b1\().4s,  #7
.endif
.if \hn
    B3_NEON_8X_ADDNEXT \nd, 0, \b0, \ub0, \m0
.endif
.if \is_first
    shl  v\b0\().4s,  v\ub1\().4s, #20
    shl  v\ub0\().4s, v\b2\().4s,  #20
    shl  v\b1\().4s,  v\ub2\().4s, #20
    sri  v\b0\().4s,  v\ub1\().4s, #12
    sri  v\ub0\().4s, v\b2\().4s,  #12
    sri  v\b1\().4s,  v\ub2\().4s, #12
.else
    shl  v\b0\().4s,  v\ub1\().4s, #25
    shl  v\ub0\().4s, v\b2\().4s,  #25
    shl  v\b1\().4s,  v\ub2\().4s, #25
    sri  v\b0\().4s,  v\ub1\().4s, #7
    sri  v\ub0\().4s, v\b2\().4s,  #7
    sri  v\b1\().4s,  v\ub2\().4s, #7
.endif
.if \hn
    B3_NEON_8X_ADDNEXT \nd, 1, \ub1, \b2, \m1
.endif
.if \is_first
    shl  v\ub1\().4s, v\b3\().4s,  #20
    shl  v\b2\().4s,  v\ub3\().4s, #20
    sri  v\ub1\().4s, v\b3\().4s,  #12
    sri  v\b2\().4s,  v\ub3\().4s, #12
.else
    shl  v\ub1\().4s, v\b3\().4s,  #25
    shl  v\b2\().4s,  v\ub3\().4s, #25
    sri  v\ub1\().4s, v\b3\().4s,  #7
    sri  v\b2\().4s,  v\ub3\().4s, #7
.endif
.if \hn
    B3_NEON_8X_ADDNEXT \nd, 2, \ub2, \b3, \m2
    B3_NEON_8X_ADDNEXT \nd, 3, \ub2, \b3, \m3
.endif
.endm

.macro B3_NEON_8X_PHASE is_diag, is_first, b0,ub0,b1,ub1,b2,ub2,b3,ub3, f0,f1,f2, hn,nd, m0,m1,m2,m3
.if \is_diag == 0
    B3_NEON_8X_CORE \is_first, 0,1,2,3, 16,17,18,19, 8,9,10,11, 24,25,26,27, \
        \b0,\ub0,\b1,\ub1,\b2,\ub2,\b3,\ub3, \f0,\f1,\f2, \hn,\nd, \m0,\m1,\m2,\m3
.else
    B3_NEON_8X_CORE \is_first, 1,2,3,0, 17,18,19,16, 11,8,9,10, 27,24,25,26, \
        \b0,\ub0,\b1,\ub1,\b2,\ub2,\b3,\ub3, \f0,\f1,\f2, \hn,\nd, \m0,\m1,\m2,\m3
.endif
.endm

.macro B3_NEON_8X_7ROUNDS
    /* Before phase 0: a[0..3] += m[0,2,4,6]. */
    ldp  q28, q29, [x14, #0]
    add  v0.4s,  v0.4s,  v28.4s
    add  v16.4s, v16.4s, v29.4s
    ldp  q28, q29, [x14, #64]
    add  v1.4s,  v1.4s,  v28.4s
    add  v17.4s, v17.4s, v29.4s
    ldp  q28, q29, [x14, #128]
    add  v2.4s,  v2.4s,  v28.4s
    add  v18.4s, v18.4s, v29.4s
    ldp  q28, q29, [x14, #192]
    add  v3.4s,  v3.4s,  v28.4s
    add  v19.4s, v19.4s, v29.4s
    B3_NEON_8X_PHASE 0,1, 4,20,5,21,6,22,7,23, 28,29,30, 1,0, 32,96,160,224
    B3_NEON_8X_PHASE 0,0, 28,29,30,4,20,5,21,6, 22,7,23, 1,1, 320,384,448,256
    B3_NEON_8X_PHASE 1,1, 29,30,4,20,22,7,23,28, 5,21,6, 1,1, 352,416,480,288
    B3_NEON_8X_PHASE 1,0, 5,21,6,29,30,4,20,22, 7,23,28, 1,0, 64,96,224,128
    B3_NEON_8X_PHASE 0,1, 21,6,29,30,7,23,28,5, 4,20,22, 1,0, 192,320,0,416
    B3_NEON_8X_PHASE 0,0, 4,20,22,21,6,29,30,7, 23,28,5, 1,1, 384,288,480,32
    B3_NEON_8X_PHASE 1,1, 20,22,21,6,23,28,5,4, 29,30,7, 1,1, 160,448,256,352
    B3_NEON_8X_PHASE 1,0, 29,30,7,20,22,21,6,23, 28,5,4, 1,0, 96,320,416,224
    B3_NEON_8X_PHASE 0,1, 30,7,20,22,28,5,4,29, 21,6,23, 1,0, 128,384,64,448
    B3_NEON_8X_PHASE 0,0, 21,6,23,30,7,20,22,28, 5,4,29, 1,1, 288,352,256,192
    B3_NEON_8X_PHASE 1,1, 6,23,30,7,5,4,29,21, 20,22,28, 1,1, 0,480,32,160
    B3_NEON_8X_PHASE 1,0, 20,22,28,6,23,30,7,5, 4,29,21, 1,0, 320,384,448,416
    B3_NEON_8X_PHASE 0,1, 22,28,6,23,4,29,21,20, 30,7,5, 1,0, 224,288,96,480
    B3_NEON_8X_PHASE 0,0, 30,7,5,22,28,6,23,4, 29,21,20, 1,1, 352,160,32,128
    B3_NEON_8X_PHASE 1,1, 7,5,22,28,29,21,20,30, 6,23,4, 1,1, 64,256,192,0
    B3_NEON_8X_PHASE 1,0, 6,23,4,7,5,22,28,29, 21,20,30, 1,0, 384,288,480,448
    B3_NEON_8X_PHASE 0,1, 23,4,7,5,21,20,30,6, 22,28,29, 1,0, 416,352,320,256
    B3_NEON_8X_PHASE 0,0, 22,28,29,23,4,7,5,21, 20,30,6, 1,1, 160,0,192,224
    B3_NEON_8X_PHASE 1,1, 28,29,23,4,20,30,6,22, 7,5,21, 1,1, 96,32,128,64
    B3_NEON_8X_PHASE 1,0, 7,5,21,28,29,23,4,20, 30,6,22, 1,0, 288,352,256,480
    B3_NEON_8X_PHASE 0,1, 5,21,28,29,30,6,22,7, 23,4,20, 1,0, 448,160,384,32
    B3_NEON_8X_PHASE 0,0, 23,4,20,5,21,28,29,30, 6,22,7, 1,1, 0,64,128,416
    B3_NEON_8X_PHASE 1,1, 4,20,5,21,6,22,7,23, 28,29,30, 1,1, 320,192,224,96
    B3_NEON_8X_PHASE 1,0, 28,29,30,4,20,5,21,6, 22,7,23, 1,0, 352,160,32,256
    B3_NEON_8X_PHASE 0,1, 29,30,4,20,22,7,23,28, 5,21,6, 1,0, 480,0,288,192
    B3_NEON_8X_PHASE 0,0, 5,21,6,29,30,4,20,22, 7,23,28, 1,1, 64,96,224,448
    B3_NEON_8X_PHASE 1,1, 21,6,29,30,7,23,28,5, 4,20,22, 1,1, 384,128,416,320
    B3_NEON_8X_PHASE 1,0, 4,20,22,21,6,29,30,7, 23,28,5, 0,0, 0,0,0,0
    ldp  q29, q30, [sp, #112]
    eor  v0.16b, v0.16b, v8.16b
    eor  v1.16b, v1.16b, v9.16b
    eor  v2.16b, v2.16b, v10.16b
    eor  v3.16b, v3.16b, v11.16b
    eor  v20.16b, v20.16b, v12.16b
    eor  v21.16b, v21.16b, v13.16b
    eor  v23.16b, v23.16b, v14.16b
    eor  v5.16b, v5.16b, v15.16b
    ldp  q8, q9, [sp, #144]
    eor  v16.16b, v16.16b, v24.16b
    eor  v17.16b, v17.16b, v25.16b
    eor  v18.16b, v18.16b, v26.16b
    eor  v19.16b, v19.16b, v27.16b
    eor  v22.16b, v22.16b, v29.16b
    eor  v6.16b, v6.16b, v30.16b
    eor  v28.16b, v28.16b, v8.16b
    eor  v4.16b, v4.16b, v9.16b
    mov  v7.16b, v5.16b
    mov  v5.16b, v21.16b
    mov  v21.16b, v6.16b
    mov  v6.16b, v23.16b
    mov  v23.16b, v4.16b
    mov  v4.16b, v20.16b
    mov  v20.16b, v22.16b
    mov  v22.16b, v28.16b
.endm

/* Store 8 transposed CVs from v0..v7 (lanes 0..3) and v16..v23 (lanes 4..7) into [x19]. */
.macro B3_STORE_8_CVS
    zip1 v8.4s,  v0.4s,  v1.4s
    zip2 v9.4s,  v0.4s,  v1.4s
    zip1 v10.4s, v2.4s,  v3.4s
    zip2 v11.4s, v2.4s,  v3.4s
    zip1 v12.2d, v8.2d,  v10.2d
    zip2 v13.2d, v8.2d,  v10.2d
    zip1 v14.2d, v9.2d,  v11.2d
    zip2 v15.2d, v9.2d,  v11.2d
    str  q12, [x19, #0]
    str  q13, [x19, #32]
    str  q14, [x19, #64]
    str  q15, [x19, #96]
    zip1 v8.4s,  v4.4s,  v5.4s
    zip2 v9.4s,  v4.4s,  v5.4s
    zip1 v10.4s, v6.4s,  v7.4s
    zip2 v11.4s, v6.4s,  v7.4s
    zip1 v12.2d, v8.2d,  v10.2d
    zip2 v13.2d, v8.2d,  v10.2d
    zip1 v14.2d, v9.2d,  v11.2d
    zip2 v15.2d, v9.2d,  v11.2d
    str  q12, [x19, #16]
    str  q13, [x19, #48]
    str  q14, [x19, #80]
    str  q15, [x19, #112]
    zip1 v8.4s,  v16.4s, v17.4s
    zip2 v9.4s,  v16.4s, v17.4s
    zip1 v10.4s, v18.4s, v19.4s
    zip2 v11.4s, v18.4s, v19.4s
    zip1 v12.2d, v8.2d,  v10.2d
    zip2 v13.2d, v8.2d,  v10.2d
    zip1 v14.2d, v9.2d,  v11.2d
    zip2 v15.2d, v9.2d,  v11.2d
    str  q12, [x19, #128]
    str  q13, [x19, #160]
    str  q14, [x19, #192]
    str  q15, [x19, #224]
    zip1 v8.4s,  v20.4s, v21.4s
    zip2 v9.4s,  v20.4s, v21.4s
    zip1 v10.4s, v22.4s, v23.4s
    zip2 v11.4s, v22.4s, v23.4s
    zip1 v12.2d, v8.2d,  v10.2d
    zip2 v13.2d, v8.2d,  v10.2d
    zip1 v14.2d, v9.2d,  v11.2d
    zip2 v15.2d, v9.2d,  v11.2d
    str  q12, [x19, #144]
    str  q13, [x19, #176]
    str  q14, [x19, #208]
    str  q15, [x19, #240]
.endm

/* turkey_blake3_compress_neon(out, cv, block, counter, block_len, flags) */
.text
.p2align 6
TURKEY_ASM_FUNC turkey_blake3_compress_neon
    sub  sp, sp, #128
    stp  x19, x20, [sp, #0]
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x25, x26, [sp, #48]
    stp  x27, x28, [sp, #64]
    str  x0,       [sp, #80]    /* preserve out ptr (safe if out == cv or block) */
    mov  w12, w3
    lsr  x13, x3, #32
    mov  w14, w4
    mov  w15, w5
    mov  x19, x2
    mov  x16, x1
    ldp  w0,  w1,  [x16, #0]
    ldp  w2,  w3,  [x16, #8]
    ldp  w4,  w5,  [x16, #16]
    ldp  w6,  w7,  [x16, #24]
    stp  w0,  w1,  [sp, #96]    /* preserve cv[0..7] on stack (wiped before ret) */
    stp  w2,  w3,  [sp, #104]
    stp  w4,  w5,  [sp, #112]
    stp  w6,  w7,  [sp, #120]
    TURKEY_ASM_ADR_LOCAL x16, TURKEY_ASM_LOCAL(b3_iv)
    ldp  w8,  w9,  [x16, #0]
    ldp  w10, w11, [x16, #8]
    ldp  w20, w21, [x19, #0]
    ldp  w22, w23, [x19, #8]
    ldp  w24, w25, [x19, #16]
    ldp  w26, w27, [x19, #24]
    ldr  w28,      [x19, #32]
    B3_GPR_7ROUNDS
    ldr  x19, [sp, #80]
    eor  w0,  w0,  w8
    eor  w1,  w1,  w9
    eor  w2,  w2,  w10
    eor  w3,  w3,  w11
    eor  w4,  w4,  w12
    eor  w5,  w5,  w13
    eor  w6,  w6,  w14
    eor  w7,  w7,  w15
    stp  w0,  w1,  [x19, #0]
    stp  w2,  w3,  [x19, #8]
    stp  w4,  w5,  [x19, #16]
    stp  w6,  w7,  [x19, #24]
    ldp  w0,  w1,  [sp, #96]
    ldp  w2,  w3,  [sp, #104]
    ldp  w4,  w5,  [sp, #112]
    ldp  w6,  w7,  [sp, #120]
    eor  w8,  w8,  w0
    eor  w9,  w9,  w1
    eor  w10, w10, w2
    eor  w11, w11, w3
    eor  w12, w12, w4
    eor  w13, w13, w5
    eor  w14, w14, w6
    eor  w15, w15, w7
    stp  w8,  w9,  [x19, #32]
    stp  w10, w11, [x19, #40]
    stp  w12, w13, [x19, #48]
    stp  w14, w15, [x19, #56]
    stp  xzr, xzr, [sp, #80]
    stp  xzr, xzr, [sp, #96]
    stp  xzr, xzr, [sp, #112]
    ldp  x27, x28, [sp, #64]
    ldp  x25, x26, [sp, #48]
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp, #0]
    add  sp,  sp,  #128
    ret
TURKEY_ASM_END turkey_blake3_compress_neon

/*
 * turkey_blake3_compress_blocks_neon(cv, blocks, num_blocks, counter,
 *                                    flags, start_flag, end_flag)
 */
.p2align 6
TURKEY_ASM_FUNC turkey_blake3_compress_blocks_neon
    cbz  x2, .Lb3_cb_ret
    mov  x9, x0                 /* initial cv_in = cv_out */
.Lb3_cb_with_cv:                /* internal tail entry: x9 = cv_in, x0 = cv_out */
    sub  sp, sp, #128
    stp  x19, x20, [sp, #0]
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x25, x26, [sp, #48]
    stp  x27, x28, [sp, #64]
    stp  x0,  x2,  [sp, #80]    /* cv_out, num_blocks */
    str  x3,       [sp, #96]    /* counter */
    str  w4,       [sp, #104]   /* flags */
    str  w5,       [sp, #108]   /* start_flag */
    str  w6,       [sp, #112]   /* end_flag */
    mov  x19, x1                /* blocks ptr */
    ldp  w0,  w1,  [x9, #0]
    ldp  w2,  w3,  [x9, #8]
    ldp  w4,  w5,  [x9, #16]
    ldp  w6,  w7,  [x9, #24]
.p2align 4
.Lb3_cb_blk:
    ldr  w15,      [sp, #104]   /* flags */
    ldr  w16,      [sp, #108]   /* start_flag; 32-bit ldr avoids a store-forwarding stall */
    ldr  w17,      [sp, #112]   /* end_flag */
    ldr  x14,      [sp, #88]    /* remaining blocks */
    orr  w15, w15, w16
    str  wzr,      [sp, #108]   /* clear start_flag after first block */
    cmp  x14, #1
    csel w17, w17, wzr, eq
    orr  w15, w15, w17
    TURKEY_ASM_ADR_LOCAL x16, TURKEY_ASM_LOCAL(b3_iv)
    ldp  w8,  w9,  [x16, #0]
    ldp  w10, w11, [x16, #8]
    ldr  x16,      [sp, #96]    /* counter */
    mov  w12, w16
    lsr  x13, x16, #32
    mov  w14, #64
    ldp  w20, w21, [x19, #0]
    ldp  w22, w23, [x19, #8]
    ldp  w24, w25, [x19, #16]
    ldp  w26, w27, [x19, #24]
    ldr  w28,      [x19, #32]
    B3_GPR_7ROUNDS
    eor  w0,  w0,  w8
    eor  w1,  w1,  w9
    eor  w2,  w2,  w10
    eor  w3,  w3,  w11
    eor  w4,  w4,  w12
    eor  w5,  w5,  w13
    eor  w6,  w6,  w14
    eor  w7,  w7,  w15
    ldr  x16, [sp, #88]
    add  x19, x19, #64
    subs x16, x16, #1
    str  x16, [sp, #88]
    b.ne .Lb3_cb_blk
    ldr  x16, [sp, #80]
    stp  w0,  w1,  [x16, #0]
    stp  w2,  w3,  [x16, #8]
    stp  w4,  w5,  [x16, #16]
    stp  w6,  w7,  [x16, #24]
    stp  xzr, xzr, [sp, #80]
    stp  xzr, xzr, [sp, #96]
    stp  xzr, xzr, [sp, #112]
    ldp  x27, x28, [sp, #64]
    ldp  x25, x26, [sp, #48]
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp, #0]
    add  sp,  sp,  #128
.Lb3_cb_ret:
    ret
TURKEY_ASM_END turkey_blake3_compress_blocks_neon

/*
 * turkey_blake3_hash_chunks_neon(out_cvs, chunks, num_chunks, key,
 *                                start_counter, flags)
 */
.p2align 6
TURKEY_ASM_FUNC turkey_blake3_hash_chunks_neon
    cbz  x2, .Lhc_neon_ret
    cmp  x2, #1
    b.eq .Lhc_neon_1x
    cmp  x2, #8
    b.lo .Lhc_neon_4x

    /* 8-way NEON path (num_chunks >= 8). */
    sub  sp, sp, #752
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    mov  x19, x0
    mov  x20, x1
    mov  x21, x2
    mov  x22, x3
    mov  x23, x4
    mov  w24, w5
    add  x14, sp, #240
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(b3_rot8)
    ldr  q31, [x9]
.p2align 4
.Lhc_neon_8x_grp:
    add  x8,  x23, #0
    add  x9,  x23, #1
    add  x10, x23, #2
    add  x11, x23, #3
    mov  v8.s[0], w8
    mov  v8.s[1], w9
    mov  v8.s[2], w10
    mov  v8.s[3], w11
    lsr  x8,  x8,  #32
    lsr  x9,  x9,  #32
    lsr  x10, x10, #32
    lsr  x11, x11, #32
    mov  v9.s[0], w8
    mov  v9.s[1], w9
    mov  v9.s[2], w10
    mov  v9.s[3], w11
    stp  q8,  q9,  [sp, #176]
    add  x8,  x23, #4
    add  x9,  x23, #5
    add  x10, x23, #6
    add  x11, x23, #7
    mov  v8.s[0], w8
    mov  v8.s[1], w9
    mov  v8.s[2], w10
    mov  v8.s[3], w11
    lsr  x8,  x8,  #32
    lsr  x9,  x9,  #32
    lsr  x10, x10, #32
    lsr  x11, x11, #32
    mov  v9.s[0], w8
    mov  v9.s[1], w9
    mov  v9.s[2], w10
    mov  v9.s[3], w11
    stp  q8,  q9,  [sp, #208]
    ldp  q28, q29, [x22]
    dup  v0.4s,  v28.s[0]
    dup  v1.4s,  v28.s[1]
    dup  v2.4s,  v28.s[2]
    dup  v3.4s,  v28.s[3]
    dup  v4.4s,  v29.s[0]
    dup  v5.4s,  v29.s[1]
    dup  v6.4s,  v29.s[2]
    dup  v7.4s,  v29.s[3]
    mov  v16.16b, v0.16b
    mov  v17.16b, v1.16b
    mov  v18.16b, v2.16b
    mov  v19.16b, v3.16b
    mov  v20.16b, v4.16b
    mov  v21.16b, v5.16b
    mov  v22.16b, v6.16b
    mov  v23.16b, v7.16b
    mov  w12, #0
.p2align 4
.Lhc_neon_8x_blk:
    lsl  x13, x12, #6
    add  x8,  x20, x13
    add  x9,  x8,  #1024
    add  x10, x8,  #2048
    add  x11, x8,  #3072
    B3_TRANSPOSE_4X4_STORE 0
    add  x8,  x8,  #4096
    add  x9,  x9,  #4096
    add  x10, x10, #4096
    add  x11, x11, #4096
    B3_TRANSPOSE_4X4_STORE 16
    TURKEY_ASM_ADR_LOCAL x13, TURKEY_ASM_LOCAL(b3_iv)
    ldr  q28, [x13]
    dup  v8.4s,  v28.s[0]
    dup  v9.4s,  v28.s[1]
    dup  v10.4s, v28.s[2]
    dup  v11.4s, v28.s[3]
    mov  v24.16b, v8.16b
    mov  v25.16b, v9.16b
    mov  v26.16b, v10.16b
    mov  v27.16b, v11.16b
    ldp  q12, q13, [sp, #176]
    ldp  q28, q29, [sp, #208]
    stp  q28, q29, [sp, #112]
    movi v14.4s, #64
    mov  w13, w24
    cmp  w12, #0
    orr  w15, w13, #1
    csel w13, w15, w13, eq
    cmp  w12, #15
    orr  w15, w13, #2
    csel w13, w15, w13, eq
    dup  v15.4s, w13
    stp  q14, q15, [sp, #144]
    B3_NEON_8X_7ROUNDS
    add  w12, w12, #1
    cmp  w12, #16
    b.ne .Lhc_neon_8x_blk
    B3_STORE_8_CVS
    add  x19, x19, #256
    add  x20, x20, #8192
    add  x23, x23, #8
    sub  x21, x21, #8
    cmp  x21, #8
    b.hs .Lhc_neon_8x_grp
    /* Wipe the 8-way scratch [sp+112..751]. */
    add  x9,  sp, #112
    mov  w10, #40
.Lhc_neon_8x_wipe:
    stp  xzr, xzr, [x9], #16
    subs w10, w10, #1
    b.ne .Lhc_neon_8x_wipe
    mov  x0,  x19
    mov  x1,  x20
    mov  x2,  x21
    mov  x3,  x22
    mov  x4,  x23
    mov  w5,  w24
    ldp  x23, x24, [sp, #96]
    ldp  x21, x22, [sp, #80]
    ldp  x19, x20, [sp, #64]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp,  sp,  #752
    cbz  x2,  .Lhc_neon_ret
    cmp  x2,  #1
    b.eq .Lhc_neon_1x

    /* 4-way NEON path (2..7 chunks, 2..4 per iteration, never reads past the input). */
.p2align 4
.Lhc_neon_4x:
    sub  sp, sp, #224
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    mov  x19, x0
    mov  x20, x1
    mov  x21, x2
    mov  x22, x3
    mov  x23, x4
    mov  w24, w5
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(b3_rot8)
    ldr  q31, [x9]
.p2align 4
.Lhc_neon_4x_grp:
    add  x9,  x23, #1
    add  x10, x23, #2
    add  x11, x23, #3
    mov  v12.s[0], w23
    mov  v12.s[1], w9
    mov  v12.s[2], w10
    mov  v12.s[3], w11
    lsr  x12, x23, #32
    lsr  x9,  x9,  #32
    lsr  x10, x10, #32
    lsr  x11, x11, #32
    mov  v13.s[0], w12
    mov  v13.s[1], w9
    mov  v13.s[2], w10
    mov  v13.s[3], w11
    stp  q12, q13, [sp, #112]
    ldp  q16, q17, [x22]
    dup  v0.4s, v16.s[0]
    dup  v1.4s, v16.s[1]
    dup  v2.4s, v16.s[2]
    dup  v3.4s, v16.s[3]
    dup  v4.4s, v17.s[0]
    dup  v5.4s, v17.s[1]
    dup  v6.4s, v17.s[2]
    dup  v7.4s, v17.s[3]
    mov  x8,  x20
    add  x9,  x20, #1024
    add  x10, x20, #2048
    cmp  x21, #3
    csel x10, x10, x20, hs
    add  x11, x20, #3072
    cmp  x21, #4
    csel x11, x11, x20, hs
    mov  w12, #0
.p2align 4
.Lhc_neon_4x_blk:
    B3_NEON_4X_TRANSPOSE
    TURKEY_ASM_ADR_LOCAL x13, TURKEY_ASM_LOCAL(b3_iv)
    ldr  q14, [x13]
    dup  v8.4s,  v14.s[0]
    dup  v9.4s,  v14.s[1]
    dup  v10.4s, v14.s[2]
    dup  v11.4s, v14.s[3]
    ldp  q12, q13, [sp, #112]
    movi v14.4s, #64
    mov  w13, w24
    cmp  w12, #0
    orr  w14, w13, #1
    csel w13, w14, w13, eq
    cmp  w12, #15
    orr  w14, w13, #2
    csel w13, w14, w13, eq
    dup  v15.4s, w13
    B3_NEON_4X_7ROUNDS
    add  x8,  x8,  #64
    add  x9,  x9,  #64
    add  x10, x10, #64
    add  x11, x11, #64
    add  w12, w12, #1
    cmp  w12, #16
    b.ne .Lhc_neon_4x_blk
    B3_STORE_UPTO4_CVS
    cmp  x21, #4
    b.ls .Lhc_neon_4x_zero
    add  x19, x19, #128
    add  x20, x20, #4096
    add  x23, x23, #4
    sub  x21, x21, #4
    cmp  x21, #2
    b.hs .Lhc_neon_4x_grp
    b    .Lhc_neon_4x_done
.Lhc_neon_4x_zero:
    mov  x21, #0
.Lhc_neon_4x_done:
    stp  xzr, xzr, [sp, #112]
    stp  xzr, xzr, [sp, #128]
    stp  xzr, xzr, [sp, #144]
    stp  xzr, xzr, [sp, #160]
    stp  xzr, xzr, [sp, #176]
    stp  xzr, xzr, [sp, #192]
    stp  xzr, xzr, [sp, #208]
    mov  x0,  x19
    mov  x1,  x20
    mov  x2,  x21
    mov  x3,  x22
    mov  x4,  x23
    mov  w5,  w24
    ldp  x23, x24, [sp, #96]
    ldp  x21, x22, [sp, #80]
    ldp  x19, x20, [sp, #64]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp,  sp,  #224
    cbz  x2,  .Lhc_neon_ret
.Lhc_neon_1x:
    mov  x9,  x3
    mov  x2,  #16
    mov  x3,  x4
    mov  w4,  w5
    mov  w5,  #1
    mov  w6,  #2
    b    .Lb3_cb_with_cv
.Lhc_neon_ret:
    ret
TURKEY_ASM_END turkey_blake3_hash_chunks_neon

/* turkey_blake3_hash_parents_neon(out_cvs, child_cvs, num_parents, key, flags) */
.p2align 6
TURKEY_ASM_FUNC turkey_blake3_hash_parents_neon
    cbz  x2, .Lhp_neon_ret
    cmp  x2, #1
    b.eq .Lhp_neon_1x
    cmp  x2, #8
    b.lo .Lhp_neon_4x

    /* 8-way NEON parents (num_parents >= 8, safe when out_cvs == child_cvs). */
    sub  sp, sp, #688
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    mov  x19, x0
    mov  x20, x1
    mov  x21, x2
    mov  x22, x3
    orr  w24, w4, #4
    add  x14, sp, #176
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(b3_rot8)
    ldr  q31, [x9]
.p2align 4
.Lhp_neon_8x_grp:
    mov  x8,  x20
    add  x9,  x20, #64
    add  x10, x20, #128
    add  x11, x20, #192
    B3_TRANSPOSE_4X4_STORE 0
    add  x8,  x8,  #256
    add  x9,  x9,  #256
    add  x10, x10, #256
    add  x11, x11, #256
    B3_TRANSPOSE_4X4_STORE 16
    ldp  q28, q29, [x22]
    dup  v0.4s,  v28.s[0]
    dup  v1.4s,  v28.s[1]
    dup  v2.4s,  v28.s[2]
    dup  v3.4s,  v28.s[3]
    dup  v4.4s,  v29.s[0]
    dup  v5.4s,  v29.s[1]
    dup  v6.4s,  v29.s[2]
    dup  v7.4s,  v29.s[3]
    mov  v16.16b, v0.16b
    mov  v17.16b, v1.16b
    mov  v18.16b, v2.16b
    mov  v19.16b, v3.16b
    mov  v20.16b, v4.16b
    mov  v21.16b, v5.16b
    mov  v22.16b, v6.16b
    mov  v23.16b, v7.16b
    TURKEY_ASM_ADR_LOCAL x13, TURKEY_ASM_LOCAL(b3_iv)
    ldr  q28, [x13]
    dup  v8.4s,  v28.s[0]
    dup  v9.4s,  v28.s[1]
    dup  v10.4s, v28.s[2]
    dup  v11.4s, v28.s[3]
    mov  v24.16b, v8.16b
    mov  v25.16b, v9.16b
    mov  v26.16b, v10.16b
    mov  v27.16b, v11.16b
    movi v12.4s, #0
    movi v13.4s, #0
    stp  q12, q13, [sp, #112]
    movi v14.4s, #64
    dup  v15.4s, w24
    stp  q14, q15, [sp, #144]
    B3_NEON_8X_7ROUNDS
    B3_STORE_8_CVS
    add  x19, x19, #256
    add  x20, x20, #512
    sub  x21, x21, #8
    cmp  x21, #8
    b.hs .Lhp_neon_8x_grp
    add  x9,  sp, #112
    mov  w10, #36
.Lhp_neon_8x_wipe:
    stp  xzr, xzr, [x9], #16
    subs w10, w10, #1
    b.ne .Lhp_neon_8x_wipe
    mov  x0,  x19
    mov  x1,  x20
    mov  x2,  x21
    mov  x3,  x22
    mov  w4,  w24
    ldp  x23, x24, [sp, #96]
    ldp  x21, x22, [sp, #80]
    ldp  x19, x20, [sp, #64]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp,  sp,  #688
    cbz  x2,  .Lhp_neon_ret
    cmp  x2,  #1
    b.eq .Lhp_neon_1x

    /* 4-way NEON parents (2..7 parents, safe when out_cvs == child_cvs). */
.p2align 4
.Lhp_neon_4x:
    sub  sp, sp, #224
    stp  d8,  d9,  [sp, #0]
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    stp  x19, x20, [sp, #64]
    stp  x21, x22, [sp, #80]
    stp  x23, x24, [sp, #96]
    mov  x19, x0
    mov  x20, x1
    mov  x21, x2
    mov  x22, x3
    orr  w24, w4, #4
    TURKEY_ASM_ADR_LOCAL x9, TURKEY_ASM_LOCAL(b3_rot8)
    ldr  q31, [x9]
.p2align 4
.Lhp_neon_4x_grp:
    mov  x8,  x20
    add  x9,  x20, #64
    add  x10, x20, #128
    cmp  x21, #3
    csel x10, x10, x20, hs
    add  x11, x20, #192
    cmp  x21, #4
    csel x11, x11, x20, hs
    B3_NEON_4X_TRANSPOSE
    ldp  q8,  q9,  [x22]
    dup  v0.4s, v8.s[0]
    dup  v1.4s, v8.s[1]
    dup  v2.4s, v8.s[2]
    dup  v3.4s, v8.s[3]
    dup  v4.4s, v9.s[0]
    dup  v5.4s, v9.s[1]
    dup  v6.4s, v9.s[2]
    dup  v7.4s, v9.s[3]
    TURKEY_ASM_ADR_LOCAL x13, TURKEY_ASM_LOCAL(b3_iv)
    ldr  q14, [x13]
    dup  v8.4s,  v14.s[0]
    dup  v9.4s,  v14.s[1]
    dup  v10.4s, v14.s[2]
    dup  v11.4s, v14.s[3]
    movi v12.4s, #0
    movi v13.4s, #0
    movi v14.4s, #64
    dup  v15.4s, w24
    B3_NEON_4X_7ROUNDS
    B3_STORE_UPTO4_CVS
    cmp  x21, #4
    b.ls .Lhp_neon_4x_zero
    add  x19, x19, #128
    add  x20, x20, #256
    sub  x21, x21, #4
    cmp  x21, #2
    b.hs .Lhp_neon_4x_grp
    b    .Lhp_neon_4x_done
.Lhp_neon_4x_zero:
    mov  x21, #0
.Lhp_neon_4x_done:
    stp  xzr, xzr, [sp, #144]
    stp  xzr, xzr, [sp, #160]
    stp  xzr, xzr, [sp, #176]
    stp  xzr, xzr, [sp, #192]
    stp  xzr, xzr, [sp, #208]
    mov  x0,  x19
    mov  x1,  x20
    mov  x2,  x21
    mov  x3,  x22
    mov  w4,  w24
    ldp  x23, x24, [sp, #96]
    ldp  x21, x22, [sp, #80]
    ldp  x19, x20, [sp, #64]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp,  sp,  #224
    cbz  x2,  .Lhp_neon_ret
.Lhp_neon_1x:
    mov  x9,  x3
    mov  x2,  #1
    mov  x3,  #0
    orr  w4,  w4, #4
    mov  w5,  #0
    mov  w6,  #0
    b    .Lb3_cb_with_cv
.Lhp_neon_ret:
    ret
TURKEY_ASM_END turkey_blake3_hash_parents_neon

TURKEY_ASM_RODATA
.p2align 4
TURKEY_ASM_LOCAL(b3_iv):
    .word 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
.p2align 4
TURKEY_ASM_LOCAL(b3_rot8):
    .byte 1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12

TURKEY_ASM_NOTES
