/*
 * blake3_sve2.S - BLAKE3 hashing of chunks and parents with SVE2 xar (MIT OR Apache-2.0).
 *
 * Only the low 128 bits (v0..v31) of the SVE2 registers are used, so the code works for any
 * vector length and needs no predicates.
 *
 * Register maps and stack use:
 *   4-way (2..7 chunks, 1..7 parents):
 *     z0..z15   : state, 4 lanes (v0..v7 hold the cv across all 16 blocks)
 *     z16..z31  : message vectors m[0..15]
 *     Frame 144 B (chunks: 112 B saved registers + 32 B counters, wiped) / 112 B (parents:
 *     no secrets on the stack).
 *
 *   8-way (8 or more chunks or parents):
 *     z0..z15   : group A state (v0..v7 hold cvA across blocks)
 *     z16..z29  : group B state u0..u13 (v16..v23 hold cvB across blocks)
 *     z30..z31  : active pair (u14, u15) or message pair {mA[i], mB[i]}
 *     [sp+112]  : u14, u15 (32 B); [sp+144] = counters (64 B, chunks);
 *                 [sp+208] (chunks) / [sp+144] (parents) = interleaved {mA, mB} (512 B)
 *     Frame 720 B (chunks) / 656 B (parents); scratch wiped before return.
 */

.arch armv8.2-a+sve2
#include "arm64_asm_abi.inc"

/* 4-way macros (z0..z15 state, z16..z31 = m[0..15]) */
.macro B3_SVE2_4X_TRANSPOSE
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
    ldr  q8,  [x8,  #48]
    ldr  q9,  [x9,  #48]
    ldr  q10, [x10, #48]
    ldr  q11, [x11, #48]
    zip1 v12.4s, v8.4s,  v9.4s
    zip2 v13.4s, v8.4s,  v9.4s
    zip1 v14.4s, v10.4s, v11.4s
    zip2 v15.4s, v10.4s, v11.4s
    zip1 v28.2d, v12.2d, v14.2d
    zip2 v29.2d, v12.2d, v14.2d
    zip1 v30.2d, v13.2d, v15.2d
    zip2 v31.2d, v13.2d, v15.2d
.endm

.macro B3_SVE2_4X_CORE b0,b1,b2,b3, c0,c1,c2,c3, d0,d1,d2,d3, rd,rb, hn, nm0,nm1,nm2,nm3
    add  v0.4s, v0.4s, v\b0\().4s
    add  v1.4s, v1.4s, v\b1\().4s
    add  v2.4s, v2.4s, v\b2\().4s
    add  v3.4s, v3.4s, v\b3\().4s
    xar  z\d0\().s, z\d0\().s, z0.s, #\rd
    xar  z\d1\().s, z\d1\().s, z1.s, #\rd
    xar  z\d2\().s, z\d2\().s, z2.s, #\rd
    xar  z\d3\().s, z\d3\().s, z3.s, #\rd
    add  v\c0\().4s, v\c0\().4s, v\d0\().4s
    add  v\c1\().4s, v\c1\().4s, v\d1\().4s
    add  v\c2\().4s, v\c2\().4s, v\d2\().4s
    add  v\c3\().4s, v\c3\().4s, v\d3\().4s
    xar  z\b0\().s, z\b0\().s, z\c0\().s, #\rb
    xar  z\b1\().s, z\b1\().s, z\c1\().s, #\rb
.if \hn
    add  v0.4s, v0.4s, v\nm0\().4s
    add  v1.4s, v1.4s, v\nm1\().4s
.endif
    xar  z\b2\().s, z\b2\().s, z\c2\().s, #\rb
    xar  z\b3\().s, z\b3\().s, z\c3\().s, #\rb
.if \hn
    add  v2.4s, v2.4s, v\nm2\().4s
    add  v3.4s, v3.4s, v\nm3\().4s
.endif
.endm

.macro B3_SVE2_4X_PHASE is_diag, rd, rb, hn, nm0, nm1, nm2, nm3
.if \is_diag == 0
    B3_SVE2_4X_CORE 4,5,6,7, 8,9,10,11, 12,13,14,15, \rd,\rb, \hn, \nm0,\nm1,\nm2,\nm3
.else
    B3_SVE2_4X_CORE 5,6,7,4, 10,11,8,9, 15,12,13,14, \rd,\rb, \hn, \nm0,\nm1,\nm2,\nm3
.endif
.endm

.macro B3_SVE2_4X_7ROUNDS
    /* Before phase 0: a[0..3] += m[0,2,4,6] (m[0..15] are in v16..v31). */
    add  v0.4s, v0.4s, v16.4s
    add  v1.4s, v1.4s, v18.4s
    add  v2.4s, v2.4s, v20.4s
    add  v3.4s, v3.4s, v22.4s
    B3_SVE2_4X_PHASE 0,16,12, 1, 17,19,21,23
    B3_SVE2_4X_PHASE 0,8,7, 1, 24,26,28,30
    B3_SVE2_4X_PHASE 1,16,12, 1, 25,27,29,31
    B3_SVE2_4X_PHASE 1,8,7, 1, 18,19,23,20
    B3_SVE2_4X_PHASE 0,16,12, 1, 22,26,16,29
    B3_SVE2_4X_PHASE 0,8,7, 1, 17,28,25,31
    B3_SVE2_4X_PHASE 1,16,12, 1, 27,21,30,24
    B3_SVE2_4X_PHASE 1,8,7, 1, 19,26,29,23
    B3_SVE2_4X_PHASE 0,16,12, 1, 20,28,18,30
    B3_SVE2_4X_PHASE 0,8,7, 1, 22,25,27,24
    B3_SVE2_4X_PHASE 1,16,12, 1, 21,16,31,17
    B3_SVE2_4X_PHASE 1,8,7, 1, 26,28,30,29
    B3_SVE2_4X_PHASE 0,16,12, 1, 23,25,19,31
    B3_SVE2_4X_PHASE 0,8,7, 1, 20,27,21,17
    B3_SVE2_4X_PHASE 1,16,12, 1, 16,18,24,22
    B3_SVE2_4X_PHASE 1,8,7, 1, 28,25,31,30
    B3_SVE2_4X_PHASE 0,16,12, 1, 29,27,26,24
    B3_SVE2_4X_PHASE 0,8,7, 1, 23,21,16,22
    B3_SVE2_4X_PHASE 1,16,12, 1, 18,19,17,20
    B3_SVE2_4X_PHASE 1,8,7, 1, 25,27,24,31
    B3_SVE2_4X_PHASE 0,16,12, 1, 30,21,28,17
    B3_SVE2_4X_PHASE 0,8,7, 1, 29,16,18,20
    B3_SVE2_4X_PHASE 1,16,12, 1, 19,26,22,23
    B3_SVE2_4X_PHASE 1,8,7, 1, 27,21,17,24
    B3_SVE2_4X_PHASE 0,16,12, 1, 31,16,25,22
    B3_SVE2_4X_PHASE 0,8,7, 1, 30,18,19,23
    B3_SVE2_4X_PHASE 1,16,12, 1, 26,28,20,29
    B3_SVE2_4X_PHASE 1,8,7, 0, 16,16,16,16
    eor  v0.16b, v0.16b, v8.16b
    eor  v1.16b, v1.16b, v9.16b
    eor  v2.16b, v2.16b, v10.16b
    eor  v3.16b, v3.16b, v11.16b
    eor  v4.16b, v4.16b, v12.16b
    eor  v5.16b, v5.16b, v13.16b
    eor  v6.16b, v6.16b, v14.16b
    eor  v7.16b, v7.16b, v15.16b
.endm

.macro B3_SVE2_STORE_UPTO4_CVS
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

/* 8-way macros (x14 = interleaved {mA, mB}, [sp+112] = u14, u15) */
.macro B3_SVE2_TRANSPOSE_4X4 base_off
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

.macro B3_SVE2_8X_ADDNEXT nd, slot
.if \nd == 0
  .if \slot == 0
    add  v0.4s,  v0.4s,  v30.4s
    add  v16.4s, v16.4s, v31.4s
  .elseif \slot == 1
    add  v1.4s,  v1.4s,  v30.4s
    add  v17.4s, v17.4s, v31.4s
  .elseif \slot == 2
    add  v2.4s,  v2.4s,  v30.4s
    add  v18.4s, v18.4s, v31.4s
  .else
    add  v3.4s,  v3.4s,  v30.4s
    add  v19.4s, v19.4s, v31.4s
  .endif
.else
  .if \slot == 0
    add  v1.4s,  v1.4s,  v30.4s
    add  v17.4s, v17.4s, v31.4s
  .elseif \slot == 1
    add  v2.4s,  v2.4s,  v30.4s
    add  v18.4s, v18.4s, v31.4s
  .elseif \slot == 2
    add  v3.4s,  v3.4s,  v30.4s
    add  v19.4s, v19.4s, v31.4s
  .else
    add  v0.4s,  v0.4s,  v30.4s
    add  v16.4s, v16.4s, v31.4s
  .endif
.endif
.endm

.macro B3_SVE2_8X_CORE a0,a1,a2,a3, ua0,ua1,ua2,ua3, b0,b1,b2,b3, ub0,ub1,ub2,ub3, \
    c0,c1,c2,c3, uc0,uc1,uc2,uc3, rd,rb, hn,nd, m0,m1,m2,m3
    ldp  q30, q31, [sp, #112]
    add  v\a0\().4s,  v\a0\().4s,  v\b0\().4s
    add  v\ua0\().4s, v\ua0\().4s, v\ub0\().4s
    add  v\a1\().4s,  v\a1\().4s,  v\b1\().4s
    add  v\ua1\().4s, v\ua1\().4s, v\ub1\().4s
    add  v\a2\().4s,  v\a2\().4s,  v\b2\().4s
    add  v\ua2\().4s, v\ua2\().4s, v\ub2\().4s
    add  v\a3\().4s,  v\a3\().4s,  v\b3\().4s
    add  v\ua3\().4s, v\ua3\().4s, v\ub3\().4s
    xar  z12.s, z12.s, z\a0\().s,  #\rd
    xar  z28.s, z28.s, z\ua0\().s, #\rd
    xar  z13.s, z13.s, z\a1\().s,  #\rd
    xar  z29.s, z29.s, z\ua1\().s, #\rd
    xar  z14.s, z14.s, z\a2\().s,  #\rd
    xar  z30.s, z30.s, z\ua2\().s, #\rd
    xar  z15.s, z15.s, z\a3\().s,  #\rd
    xar  z31.s, z31.s, z\ua3\().s, #\rd
    add  v\c0\().4s,  v\c0\().4s,  v12.4s
    add  v\uc0\().4s, v\uc0\().4s, v28.4s
    add  v\c1\().4s,  v\c1\().4s,  v13.4s
    add  v\uc1\().4s, v\uc1\().4s, v29.4s
    add  v\c2\().4s,  v\c2\().4s,  v14.4s
    add  v\uc2\().4s, v\uc2\().4s, v30.4s
    add  v\c3\().4s,  v\c3\().4s,  v15.4s
    add  v\uc3\().4s, v\uc3\().4s, v31.4s
    stp  q30, q31, [sp, #112]
.if \hn
    ldp  q30, q31, [x14, #\m0]
    xar  z\b0\().s,  z\b0\().s,  z\c0\().s,  #\rb
    xar  z\ub0\().s, z\ub0\().s, z\uc0\().s, #\rb
    xar  z\b1\().s,  z\b1\().s,  z\c1\().s,  #\rb
    xar  z\ub1\().s, z\ub1\().s, z\uc1\().s, #\rb
    B3_SVE2_8X_ADDNEXT \nd, 0
    ldp  q30, q31, [x14, #\m1]
    xar  z\b2\().s,  z\b2\().s,  z\c2\().s,  #\rb
    xar  z\ub2\().s, z\ub2\().s, z\uc2\().s, #\rb
    xar  z\b3\().s,  z\b3\().s,  z\c3\().s,  #\rb
    xar  z\ub3\().s, z\ub3\().s, z\uc3\().s, #\rb
    B3_SVE2_8X_ADDNEXT \nd, 1
    ldp  q30, q31, [x14, #\m2]
    B3_SVE2_8X_ADDNEXT \nd, 2
    ldp  q30, q31, [x14, #\m3]
    B3_SVE2_8X_ADDNEXT \nd, 3
.else
    xar  z\b0\().s,  z\b0\().s,  z\c0\().s,  #\rb
    xar  z\ub0\().s, z\ub0\().s, z\uc0\().s, #\rb
    xar  z\b1\().s,  z\b1\().s,  z\c1\().s,  #\rb
    xar  z\ub1\().s, z\ub1\().s, z\uc1\().s, #\rb
    xar  z\b2\().s,  z\b2\().s,  z\c2\().s,  #\rb
    xar  z\ub2\().s, z\ub2\().s, z\uc2\().s, #\rb
    xar  z\b3\().s,  z\b3\().s,  z\c3\().s,  #\rb
    xar  z\ub3\().s, z\ub3\().s, z\uc3\().s, #\rb
.endif
.endm

.macro B3_SVE2_8X_PHASE is_diag, rd, rb, hn, nd, m0, m1, m2, m3
.if \is_diag == 0
    B3_SVE2_8X_CORE 0,1,2,3, 16,17,18,19, 4,5,6,7, 20,21,22,23, \
        8,9,10,11, 24,25,26,27, \rd,\rb, \hn,\nd, \m0,\m1,\m2,\m3
.else
    B3_SVE2_8X_CORE 1,2,3,0, 17,18,19,16, 6,7,4,5, 22,23,20,21, \
        11,8,9,10, 27,24,25,26, \rd,\rb, \hn,\nd, \m0,\m1,\m2,\m3
.endif
.endm

.macro B3_SVE2_8X_7ROUNDS
    /* Before phase 0: a[0..3] += m[0,2,4,6]. */
    ldp  q30, q31, [x14, #0]
    add  v0.4s,  v0.4s,  v30.4s
    add  v16.4s, v16.4s, v31.4s
    ldp  q30, q31, [x14, #64]
    add  v1.4s,  v1.4s,  v30.4s
    add  v17.4s, v17.4s, v31.4s
    ldp  q30, q31, [x14, #128]
    add  v2.4s,  v2.4s,  v30.4s
    add  v18.4s, v18.4s, v31.4s
    ldp  q30, q31, [x14, #192]
    add  v3.4s,  v3.4s,  v30.4s
    add  v19.4s, v19.4s, v31.4s
    B3_SVE2_8X_PHASE 0,16,12, 1,0, 32,96,160,224
    B3_SVE2_8X_PHASE 0,8,7, 1,1, 320,384,448,256
    B3_SVE2_8X_PHASE 1,16,12, 1,1, 352,416,480,288
    B3_SVE2_8X_PHASE 1,8,7, 1,0, 64,96,224,128
    B3_SVE2_8X_PHASE 0,16,12, 1,0, 192,320,0,416
    B3_SVE2_8X_PHASE 0,8,7, 1,1, 384,288,480,32
    B3_SVE2_8X_PHASE 1,16,12, 1,1, 160,448,256,352
    B3_SVE2_8X_PHASE 1,8,7, 1,0, 96,320,416,224
    B3_SVE2_8X_PHASE 0,16,12, 1,0, 128,384,64,448
    B3_SVE2_8X_PHASE 0,8,7, 1,1, 288,352,256,192
    B3_SVE2_8X_PHASE 1,16,12, 1,1, 0,480,32,160
    B3_SVE2_8X_PHASE 1,8,7, 1,0, 320,384,448,416
    B3_SVE2_8X_PHASE 0,16,12, 1,0, 224,288,96,480
    B3_SVE2_8X_PHASE 0,8,7, 1,1, 352,160,32,128
    B3_SVE2_8X_PHASE 1,16,12, 1,1, 64,256,192,0
    B3_SVE2_8X_PHASE 1,8,7, 1,0, 384,288,480,448
    B3_SVE2_8X_PHASE 0,16,12, 1,0, 416,352,320,256
    B3_SVE2_8X_PHASE 0,8,7, 1,1, 160,0,192,224
    B3_SVE2_8X_PHASE 1,16,12, 1,1, 96,32,128,64
    B3_SVE2_8X_PHASE 1,8,7, 1,0, 288,352,256,480
    B3_SVE2_8X_PHASE 0,16,12, 1,0, 448,160,384,32
    B3_SVE2_8X_PHASE 0,8,7, 1,1, 0,64,128,416
    B3_SVE2_8X_PHASE 1,16,12, 1,1, 320,192,224,96
    B3_SVE2_8X_PHASE 1,8,7, 1,0, 352,160,32,256
    B3_SVE2_8X_PHASE 0,16,12, 1,0, 480,0,288,192
    B3_SVE2_8X_PHASE 0,8,7, 1,1, 64,96,224,448
    B3_SVE2_8X_PHASE 1,16,12, 1,1, 384,128,416,320
    B3_SVE2_8X_PHASE 1,8,7, 0,0, 0,0,0,0
    ldp  q30, q31, [sp, #112]
    eor  v0.16b,  v0.16b,  v8.16b
    eor  v1.16b,  v1.16b,  v9.16b
    eor  v2.16b,  v2.16b,  v10.16b
    eor  v3.16b,  v3.16b,  v11.16b
    eor  v4.16b,  v4.16b,  v12.16b
    eor  v5.16b,  v5.16b,  v13.16b
    eor  v6.16b,  v6.16b,  v14.16b
    eor  v7.16b,  v7.16b,  v15.16b
    eor  v16.16b, v16.16b, v24.16b
    eor  v17.16b, v17.16b, v25.16b
    eor  v18.16b, v18.16b, v26.16b
    eor  v19.16b, v19.16b, v27.16b
    eor  v20.16b, v20.16b, v28.16b
    eor  v21.16b, v21.16b, v29.16b
    eor  v22.16b, v22.16b, v30.16b
    eor  v23.16b, v23.16b, v31.16b
.endm

.macro B3_SVE2_STORE_8_CVS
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

/*
 * turkey_blake3_hash_chunks_sve2(out_cvs, chunks, num_chunks, key,
 *                                start_counter, flags)
 */
.text
.p2align 6
TURKEY_ASM_FUNC turkey_blake3_hash_chunks_sve2
    cbz  x2, .Lhc_sve2_ret
    cmp  x2, #1
    b.eq .Lhc_sve2_1x
    cmp  x2, #8
    b.lo .Lhc_sve2_4x

    /* 8-way SVE2 path (num_chunks >= 8). */
    sub  sp, sp, #720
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
    add  x14, sp, #208
.p2align 4
.Lhc_sve2_8x_grp:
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
    stp  q8,  q9,  [sp, #144]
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
    stp  q8,  q9,  [sp, #176]
    ldp  q30, q31, [x22]
    dup  v0.4s,  v30.s[0]
    dup  v1.4s,  v30.s[1]
    dup  v2.4s,  v30.s[2]
    dup  v3.4s,  v30.s[3]
    dup  v4.4s,  v31.s[0]
    dup  v5.4s,  v31.s[1]
    dup  v6.4s,  v31.s[2]
    dup  v7.4s,  v31.s[3]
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
.Lhc_sve2_8x_blk:
    lsl  x13, x12, #6
    add  x8,  x20, x13
    add  x9,  x8,  #1024
    add  x10, x8,  #2048
    add  x11, x8,  #3072
    B3_SVE2_TRANSPOSE_4X4 0
    add  x8,  x8,  #4096
    add  x9,  x9,  #4096
    add  x10, x10, #4096
    add  x11, x11, #4096
    B3_SVE2_TRANSPOSE_4X4 16
    TURKEY_ASM_ADR_LOCAL x13, TURKEY_ASM_LOCAL(b3_iv)
    ldr  q30, [x13]
    dup  v8.4s,  v30.s[0]
    dup  v9.4s,  v30.s[1]
    dup  v10.4s, v30.s[2]
    dup  v11.4s, v30.s[3]
    mov  v24.16b, v8.16b
    mov  v25.16b, v9.16b
    mov  v26.16b, v10.16b
    mov  v27.16b, v11.16b
    ldp  q12, q13, [sp, #144]
    ldp  q28, q29, [sp, #176]
    movi v14.4s, #64
    mov  w13, w24
    cmp  w12, #0
    orr  w15, w13, #1
    csel w13, w15, w13, eq
    cmp  w12, #15
    orr  w15, w13, #2
    csel w13, w15, w13, eq
    dup  v15.4s, w13
    stp  q14, q15, [sp, #112]
    B3_SVE2_8X_7ROUNDS
    add  w12, w12, #1
    cmp  w12, #16
    b.ne .Lhc_sve2_8x_blk
    B3_SVE2_STORE_8_CVS
    add  x19, x19, #256
    add  x20, x20, #8192
    add  x23, x23, #8
    sub  x21, x21, #8
    cmp  x21, #8
    b.hs .Lhc_sve2_8x_grp
    /* Wipe the 8-way scratch [sp+112..719]. */
    add  x9,  sp, #112
    mov  w10, #38
.Lhc_sve2_8x_wipe:
    stp  xzr, xzr, [x9], #16
    subs w10, w10, #1
    b.ne .Lhc_sve2_8x_wipe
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
    add  sp,  sp,  #720
    cbz  x2,  .Lhc_sve2_ret
    cmp  x2,  #1
    b.eq .Lhc_sve2_1x

    /* 4-way path (2..7 chunks). */
.p2align 4
.Lhc_sve2_4x:
    sub  sp, sp, #144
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
.p2align 4
.Lhc_sve2_4x_grp:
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
.Lhc_sve2_4x_blk:
    B3_SVE2_4X_TRANSPOSE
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
    B3_SVE2_4X_7ROUNDS
    add  x8,  x8,  #64
    add  x9,  x9,  #64
    add  x10, x10, #64
    add  x11, x11, #64
    add  w12, w12, #1
    cmp  w12, #16
    b.ne .Lhc_sve2_4x_blk
    B3_SVE2_STORE_UPTO4_CVS
    cmp  x21, #4
    b.ls .Lhc_sve2_4x_zero
    add  x19, x19, #128
    add  x20, x20, #4096
    add  x23, x23, #4
    sub  x21, x21, #4
    cmp  x21, #2
    b.hs .Lhc_sve2_4x_grp
    b    .Lhc_sve2_4x_done
.Lhc_sve2_4x_zero:
    mov  x21, #0
.Lhc_sve2_4x_done:
    stp  xzr, xzr, [sp, #112]
    stp  xzr, xzr, [sp, #128]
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
    add  sp,  sp,  #144
    cbz  x2,  .Lhc_sve2_ret
.Lhc_sve2_1x:
    /* Single chunk: copy key to out_cvs and tail-branch to scalar GPR compress_blocks. */
    ldp  q0,  q1,  [x3]
    stp  q0,  q1,  [x0]
    mov  x2,  #16
    mov  x3,  x4
    mov  w4,  w5
    mov  w5,  #1
    mov  w6,  #2
    b    TURKEY_ASM_SYM(turkey_blake3_compress_blocks_neon)
.Lhc_sve2_ret:
    ret
TURKEY_ASM_END turkey_blake3_hash_chunks_sve2

/* turkey_blake3_hash_parents_sve2(out_cvs, child_cvs, num_parents, key, flags) */
.p2align 6
TURKEY_ASM_FUNC turkey_blake3_hash_parents_sve2
    cbz  x2, .Lhp_sve2_ret
    cmp  x2, #8
    b.lo .Lhp_sve2_4x

    /* 8-way SVE2 parents (num_parents >= 8, safe when out_cvs == child_cvs). */
    sub  sp, sp, #656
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
    add  x14, sp, #144
.p2align 4
.Lhp_sve2_8x_grp:
    mov  x8,  x20
    add  x9,  x20, #64
    add  x10, x20, #128
    add  x11, x20, #192
    B3_SVE2_TRANSPOSE_4X4 0
    add  x8,  x8,  #256
    add  x9,  x9,  #256
    add  x10, x10, #256
    add  x11, x11, #256
    B3_SVE2_TRANSPOSE_4X4 16
    ldp  q30, q31, [x22]
    dup  v0.4s,  v30.s[0]
    dup  v1.4s,  v30.s[1]
    dup  v2.4s,  v30.s[2]
    dup  v3.4s,  v30.s[3]
    dup  v4.4s,  v31.s[0]
    dup  v5.4s,  v31.s[1]
    dup  v6.4s,  v31.s[2]
    dup  v7.4s,  v31.s[3]
    mov  v16.16b, v0.16b
    mov  v17.16b, v1.16b
    mov  v18.16b, v2.16b
    mov  v19.16b, v3.16b
    mov  v20.16b, v4.16b
    mov  v21.16b, v5.16b
    mov  v22.16b, v6.16b
    mov  v23.16b, v7.16b
    TURKEY_ASM_ADR_LOCAL x13, TURKEY_ASM_LOCAL(b3_iv)
    ldr  q30, [x13]
    dup  v8.4s,  v30.s[0]
    dup  v9.4s,  v30.s[1]
    dup  v10.4s, v30.s[2]
    dup  v11.4s, v30.s[3]
    mov  v24.16b, v8.16b
    mov  v25.16b, v9.16b
    mov  v26.16b, v10.16b
    mov  v27.16b, v11.16b
    movi v12.4s, #0
    movi v13.4s, #0
    movi v28.4s, #0
    movi v29.4s, #0
    movi v14.4s, #64
    dup  v15.4s, w24
    stp  q14, q15, [sp, #112]
    B3_SVE2_8X_7ROUNDS
    B3_SVE2_STORE_8_CVS
    add  x19, x19, #256
    add  x20, x20, #512
    sub  x21, x21, #8
    cmp  x21, #8
    b.hs .Lhp_sve2_8x_grp
    add  x9,  sp, #112
    mov  w10, #34
.Lhp_sve2_8x_wipe:
    stp  xzr, xzr, [x9], #16
    subs w10, w10, #1
    b.ne .Lhp_sve2_8x_wipe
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
    add  sp,  sp,  #656
    cbz  x2,  .Lhp_sve2_ret

    /* 4-way parents (1..7 parents, no secrets on the stack, safe when out_cvs == child_cvs). */
.p2align 4
.Lhp_sve2_4x:
    sub  sp, sp, #112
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
.p2align 4
.Lhp_sve2_4x_grp:
    mov  x8,  x20
    add  x9,  x20, #64
    cmp  x21, #2
    csel x9,  x9,  x20, hs
    add  x10, x20, #128
    cmp  x21, #3
    csel x10, x10, x20, hs
    add  x11, x20, #192
    cmp  x21, #4
    csel x11, x11, x20, hs
    B3_SVE2_4X_TRANSPOSE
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
    B3_SVE2_4X_7ROUNDS
    B3_SVE2_STORE_UPTO4_CVS
    cmp  x21, #4
    b.ls .Lhp_sve2_4x_done
    add  x19, x19, #128
    add  x20, x20, #256
    sub  x21, x21, #4
    b    .Lhp_sve2_4x_grp
.Lhp_sve2_4x_done:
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
    add  sp,  sp,  #112
.Lhp_sve2_ret:
    ret
TURKEY_ASM_END turkey_blake3_hash_parents_sve2

TURKEY_ASM_RODATA
.p2align 4
TURKEY_ASM_LOCAL(b3_iv):
    .word 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a

TURKEY_ASM_NOTES
