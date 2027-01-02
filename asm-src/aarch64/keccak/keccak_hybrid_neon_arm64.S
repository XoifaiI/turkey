/*
 * keccak_hybrid_neon_arm64.S - 3-way Keccak-f[1600] for AArch64 without SHA3: two streams in NEON
 * interleaved with one scalar stream (MIT OR Apache-2.0).
 *
 * Register map:
 *   v0..v24           : 2-way interleaved NEON state (streams 0 and 1)
 *   v25..v31          : NEON Theta/Chi scratch
 *   x0..x17, x19..x25 : scalar state (stream 2)
 *   x26..x30          : scalar Theta/Chi scratch
 *   [sp, #160..#216]  : loop pointers/counts + 1 C0 slot (wiped on exit)
 */

#include "arm64_asm_abi.inc"

/* turkey_keccak_x3_permute_neon_arm64 */
TURKEY_ASM_FUNC turkey_keccak_x3_permute_neon_arm64
    hint #25
    stp  x19, x20, [sp, #-224]!
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x25, x26, [sp, #48]
    stp  x27, x28, [sp, #64]
    stp  x29, x30, [sp, #80]
    stp  d8,  d9,  [sp, #96]
    stp  d10, d11, [sp, #112]
    stp  d12, d13, [sp, #128]
    stp  d14, d15, [sp, #144]
    str  x0,  [sp, #160]
    str  xzr, [sp, #216]
    b    .Lx3n_load
TURKEY_ASM_END turkey_keccak_x3_permute_neon_arm64

/* turkey_keccak_x3_squeeze_final_neon_arm64 (does not store the state back) */
TURKEY_ASM_FUNC turkey_keccak_x3_squeeze_final_neon_arm64
    cbz  x5, .Lx3n_ret_nop
    hint #25
    stp  x19, x20, [sp, #-224]!
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x25, x26, [sp, #48]
    stp  x27, x28, [sp, #64]
    stp  x29, x30, [sp, #80]
    stp  d8,  d9,  [sp, #96]
    stp  d10, d11, [sp, #112]
    stp  d12, d13, [sp, #128]
    stp  d14, d15, [sp, #144]
    str  xzr, [sp, #160]
    str  x1,  [sp, #184]
    stp  x2,  x3,  [sp, #192]
    stp  x4,  x5,  [sp, #208]
    b    .Lx3n_load
TURKEY_ASM_END turkey_keccak_x3_squeeze_final_neon_arm64

/* turkey_keccak_x3_squeeze_blocks_neon_arm64 */
TURKEY_ASM_FUNC turkey_keccak_x3_squeeze_blocks_neon_arm64
    cbz  x5, .Lx3n_ret_nop
    hint #25
    stp  x19, x20, [sp, #-224]!
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x25, x26, [sp, #48]
    stp  x27, x28, [sp, #64]
    stp  x29, x30, [sp, #80]
    stp  d8,  d9,  [sp, #96]
    stp  d10, d11, [sp, #112]
    stp  d12, d13, [sp, #128]
    stp  d14, d15, [sp, #144]
    str  x0,  [sp, #160]
    str  x1,  [sp, #184]
    stp  x2,  x3,  [sp, #192]
    stp  x4,  x5,  [sp, #208]

.Lx3n_load:
    mov  x30, x0
    ldp  q0, q1, [x30, #0]
    ldp  q2, q3, [x30, #32]
    ldp  q4, q5, [x30, #64]
    ldp  q6, q7, [x30, #96]
    ldp  q8, q9, [x30, #128]
    ldp  q10, q11, [x30, #160]
    ldp  q12, q13, [x30, #192]
    ldp  q14, q15, [x30, #224]
    ldp  q16, q17, [x30, #256]
    ldp  q18, q19, [x30, #288]
    ldp  q20, q21, [x30, #320]
    ldp  q22, q23, [x30, #352]
    ldr  q24, [x30, #384]
    add  x30, x30, #400
    ldp  x0, x1, [x30, #0]
    ldp  x2, x3, [x30, #16]
    ldp  x4, x5, [x30, #32]
    ldp  x6, x7, [x30, #48]
    ldp  x8, x9, [x30, #64]
    ldp  x10, x11, [x30, #80]
    ldp  x12, x13, [x30, #96]
    ldp  x14, x15, [x30, #112]
    ldp  x16, x17, [x30, #128]
    ldp  x19, x20, [x30, #144]
    ldp  x21, x22, [x30, #160]
    ldp  x23, x24, [x30, #176]
    ldr  x25, [x30, #192]

.p2align 4
.Lx3n_perm:
    TURKEY_ASM_ADR_LOCAL x26, .Lx3n_rc
    str  x26, [sp, #168]
    /* Round 0 */
    eor  v25.16b, v1.16b, v6.16b
    eor  v30.16b, v4.16b, v9.16b
    eor  v25.16b, v25.16b, v11.16b
    eor  x26, x5, x10
    eor  x27, x1, x6
    eor  v30.16b, v30.16b, v14.16b
    eor  v25.16b, v25.16b, v16.16b
    eor  v30.16b, v30.16b, v19.16b
    eor  x28, x2, x7
    eor  x29, x3, x8
    eor  v25.16b, v25.16b, v21.16b
    eor  v30.16b, v30.16b, v24.16b
    eor  v28.16b, v2.16b, v7.16b
    eor  x30, x4, x9
    eor  x26, x26, x15
    shl  v27.2d, v25.2d, #1
    eor  v31.16b, v3.16b, v8.16b
    sri  v27.2d, v25.2d, #63
    eor  x27, x27, x11
    eor  x28, x28, x12
    eor  v28.16b, v28.16b, v12.16b
    eor  v27.16b, v27.16b, v30.16b
    eor  v31.16b, v31.16b, v13.16b
    eor  x29, x29, x13
    eor  x30, x30, x14
    eor  v28.16b, v28.16b, v17.16b
    eor  v31.16b, v31.16b, v18.16b
    eor  v28.16b, v28.16b, v22.16b
    eor  x26, x26, x21
    eor  x27, x27, x16
    eor  v31.16b, v31.16b, v23.16b
    eor  v26.16b, v5.16b, v10.16b
    shl  v29.2d, v30.2d, #1
    eor  x28, x28, x17
    eor  x29, x29, x19
    eor  v26.16b, v26.16b, v15.16b
    sri  v29.2d, v30.2d, #63
    eor  v26.16b, v26.16b, v20.16b
    eor  x30, x30, x20
    eor  x26, x26, x0
    eor  v29.16b, v29.16b, v28.16b
    eor  v26.16b, v26.16b, v0.16b
    shl  v30.2d, v28.2d, #1
    eor  x27, x27, x22
    eor  x28, x28, x23
    eor  v0.16b, v0.16b, v27.16b
    sri  v30.2d, v28.2d, #63
    eor  v30.16b, v30.16b, v26.16b
    eor  x29, x29, x24
    eor  x30, x30, x25
    shl  v28.2d, v26.2d, #1
    sri  v28.2d, v26.2d, #63
    eor  v28.16b, v28.16b, v31.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #63
    shl  v26.2d, v31.2d, #1
    sri  v26.2d, v31.2d, #63
    eor  v26.16b, v26.16b, v25.16b
    eor  x0, x26, x0
    eor  x5, x26, x5
    eor  v25.16b, v5.16b, v27.16b
    shl  v5.2d, v25.2d, #36
    sri  v5.2d, v25.2d, #28
    eor  x10, x26, x10
    eor  x15, x26, x15
    eor  v25.16b, v10.16b, v27.16b
    shl  v10.2d, v25.2d, #3
    sri  v10.2d, v25.2d, #61
    eor  x21, x26, x21
    eor  x26, x27, x29, ror #63
    eor  v25.16b, v15.16b, v27.16b
    shl  v15.2d, v25.2d, #41
    sri  v15.2d, v25.2d, #23
    ldr  x27, [sp, #176]
    eor  x2, x26, x2
    eor  v25.16b, v20.16b, v27.16b
    shl  v20.2d, v25.2d, #18
    sri  v20.2d, v25.2d, #46
    eor  x7, x26, x7
    eor  x12, x26, x12
    eor  v25.16b, v1.16b, v30.16b
    shl  v1.2d, v25.2d, #1
    sri  v1.2d, v25.2d, #63
    eor  x17, x26, x17
    eor  x23, x26, x23
    eor  v25.16b, v6.16b, v30.16b
    shl  v6.2d, v25.2d, #44
    sri  v6.2d, v25.2d, #20
    eor  x26, x27, x28, ror #63
    eor  x29, x29, x27, ror #63
    eor  v25.16b, v11.16b, v30.16b
    shl  v11.2d, v25.2d, #10
    sri  v11.2d, v25.2d, #54
    eor  x30, x28, x30, ror #63
    eor  x1, x26, x1
    eor  v25.16b, v16.16b, v30.16b
    shl  v16.2d, v25.2d, #45
    sri  v16.2d, v25.2d, #19
    eor  x4, x29, x4
    eor  x3, x30, x3
    eor  v25.16b, v21.16b, v30.16b
    shl  v21.2d, v25.2d, #2
    sri  v21.2d, v25.2d, #62
    eor  x6, x26, x6
    eor  x9, x29, x9
    eor  v25.16b, v12.16b, v26.16b
    shl  v12.2d, v25.2d, #43
    sri  v12.2d, v25.2d, #21
    eor  x8, x30, x8
    eor  x11, x26, x11
    eor  v25.16b, v18.16b, v29.16b
    shl  v18.2d, v25.2d, #21
    sri  v18.2d, v25.2d, #43
    eor  x14, x29, x14
    eor  x13, x30, x13
    eor  v25.16b, v24.16b, v28.16b
    shl  v24.2d, v25.2d, #14
    sri  v24.2d, v25.2d, #50
    eor  x16, x26, x16
    eor  x20, x29, x20
    bic  v31.16b, v12.16b, v6.16b
    eor  v25.16b, v3.16b, v29.16b
    eor  v31.16b, v0.16b, v31.16b
    eor  x19, x30, x19
    eor  x22, x26, x22
    shl  v3.2d, v25.2d, #28
    bic  v27.16b, v18.16b, v12.16b
    sri  v3.2d, v25.2d, #36
    eor  x25, x29, x25
    eor  x24, x30, x24
    eor  v27.16b, v6.16b, v27.16b
    eor  v25.16b, v9.16b, v28.16b
    bic  v30.16b, v24.16b, v18.16b
    bic  x26, x12, x6, ror #63
    bic  x27, x19, x12, ror #42
    shl  v9.2d, v25.2d, #20
    eor  v12.16b, v12.16b, v30.16b
    sri  v9.2d, v25.2d, #44
    bic  x28, x25, x19, ror #57
    bic  x29, x0, x25, ror #50
    bic  v30.16b, v0.16b, v24.16b
    eor  v25.16b, v22.16b, v26.16b
    eor  v18.16b, v18.16b, v30.16b
    bic  x30, x6, x0, ror #44
    eor  x0, x26, x0, ror #43
    shl  v22.2d, v25.2d, #61
    bic  v30.16b, v6.16b, v0.16b
    sri  v22.2d, v25.2d, #3
    eor  x6, x27, x6, ror #41
    eor  x12, x28, x12, ror #35
    eor  v24.16b, v24.16b, v30.16b
    bic  v0.16b, v10.16b, v9.16b
    eor  v25.16b, v7.16b, v26.16b
    eor  x19, x29, x19, ror #43
    eor  x25, x30, x25, ror #30
    eor  v0.16b, v3.16b, v0.16b
    shl  v7.2d, v25.2d, #6
    bic  v6.16b, v16.16b, v10.16b
    movz x26, #0x1
    eor  x0, x0, x26, ror #43
    sri  v7.2d, v25.2d, #58
    eor  v6.16b, v9.16b, v6.16b
    eor  v25.16b, v13.16b, v29.16b
    bic  x26, x10, x9, ror #47
    bic  x27, x16, x10, ror #42
    bic  v30.16b, v22.16b, v16.16b
    shl  v13.2d, v25.2d, #25
    eor  v10.16b, v10.16b, v30.16b
    bic  x28, x23, x16, ror #16
    bic  x29, x3, x23, ror #31
    sri  v13.2d, v25.2d, #39
    bic  v30.16b, v3.16b, v22.16b
    eor  v25.16b, v19.16b, v28.16b
    bic  x30, x9, x3, ror #56
    eor  x3, x26, x3, ror #39
    eor  v16.16b, v16.16b, v30.16b
    shl  v19.2d, v25.2d, #8
    bic  v30.16b, v9.16b, v3.16b
    eor  x9, x27, x9, ror #25
    eor  x10, x28, x10, ror #58
    sri  v19.2d, v25.2d, #56
    eor  v22.16b, v22.16b, v30.16b
    bic  v3.16b, v13.16b, v7.16b
    eor  x16, x29, x16, ror #47
    eor  x23, x30, x23, ror #23
    eor  v25.16b, v4.16b, v28.16b
    eor  v3.16b, v1.16b, v3.16b
    shl  v4.2d, v25.2d, #27
    bic  x26, x13, x7, ror #19
    bic  x27, x20, x13, ror #47
    bic  v9.16b, v19.16b, v13.16b
    sri  v4.2d, v25.2d, #37
    eor  v9.16b, v7.16b, v9.16b
    bic  x28, x21, x20, ror #10
    bic  x29, x1, x21, ror #47
    eor  v25.16b, v17.16b, v26.16b
    bic  v30.16b, v20.16b, v19.16b
    shl  v17.2d, v25.2d, #15
    bic  x30, x7, x1, ror #5
    eor  x1, x26, x1, ror #24
    eor  v13.16b, v13.16b, v30.16b
    sri  v17.2d, v25.2d, #49
    bic  v30.16b, v1.16b, v20.16b
    eor  x7, x27, x7, ror #2
    eor  x13, x28, x13, ror #57
    eor  v25.16b, v23.16b, v29.16b
    eor  v19.16b, v19.16b, v30.16b
    shl  v23.2d, v25.2d, #56
    eor  x20, x29, x20, ror #57
    eor  x21, x30, x21, ror #52
    bic  v30.16b, v7.16b, v1.16b
    sri  v23.2d, v25.2d, #8
    eor  v20.16b, v20.16b, v30.16b
    bic  x26, x11, x5, ror #38
    bic  x27, x17, x11, ror #5
    bic  v1.16b, v11.16b, v5.16b
    eor  v25.16b, v2.16b, v26.16b
    eor  v1.16b, v4.16b, v1.16b
    bic  x28, x24, x17, ror #41
    bic  x29, x4, x24, ror #35
    shl  v2.2d, v25.2d, #62
    bic  v7.16b, v17.16b, v11.16b
    sri  v2.2d, v25.2d, #2
    bic  x30, x5, x4, ror #9
    eor  x4, x26, x4, ror #47
    eor  v7.16b, v5.16b, v7.16b
    eor  v25.16b, v8.16b, v29.16b
    bic  v30.16b, v23.16b, v17.16b
    eor  x5, x27, x5, ror #43
    eor  x11, x28, x11, ror #46
    shl  v8.2d, v25.2d, #55
    eor  v11.16b, v11.16b, v30.16b
    sri  v8.2d, v25.2d, #9
    eor  x17, x29, x17, ror #12
    eor  x24, x30, x24, ror #44
    bic  v30.16b, v4.16b, v23.16b
    eor  v25.16b, v14.16b, v28.16b
    eor  v17.16b, v17.16b, v30.16b
    bic  x26, x14, x8, ror #48
    bic  x27, x15, x14, ror #2
    shl  v14.2d, v25.2d, #39
    bic  v30.16b, v5.16b, v4.16b
    sri  v14.2d, v25.2d, #25
    bic  x28, x22, x15, ror #25
    bic  x29, x2, x22, ror #60
    eor  v23.16b, v23.16b, v30.16b
    bic  v4.16b, v14.16b, v8.16b
    eor  v4.16b, v2.16b, v4.16b
    bic  x30, x8, x2, ror #57
    eor  x2, x26, x2, ror #41
    bic  v5.16b, v15.16b, v14.16b
    eor  v5.16b, v8.16b, v5.16b
    bic  v30.16b, v21.16b, v15.16b
    eor  x8, x27, x8, ror #50
    eor  x14, x28, x14, ror #27
    eor  v14.16b, v14.16b, v30.16b
    bic  v30.16b, v2.16b, v21.16b
    eor  v15.16b, v15.16b, v30.16b
    eor  x15, x29, x15, ror #21
    eor  x22, x30, x22, ror #53
    bic  v30.16b, v8.16b, v2.16b
    eor  v21.16b, v21.16b, v30.16b
    ldr  x26, [sp, #168]
    ld1r {v2.2d}, [x26], #8
    eor  v31.16b, v31.16b, v2.16b
    str  x26, [sp, #168]
    /* Round 1 */
    eor  v2.16b, v27.16b, v6.16b
    eor  v29.16b, v24.16b, v22.16b
    eor  v2.16b, v2.16b, v9.16b
    eor  x26, x3, x1, ror #42
    eor  x27, x6, x9, ror #40
    eor  v29.16b, v29.16b, v20.16b
    eor  v2.16b, v2.16b, v7.16b
    eor  v29.16b, v29.16b, v23.16b
    eor  x28, x12, x10, ror #17
    eor  x29, x19, x16, ror #36
    eor  v2.16b, v2.16b, v5.16b
    eor  v29.16b, v29.16b, v21.16b
    eor  v25.16b, v12.16b, v10.16b
    eor  x30, x25, x23, ror #24
    eor  x26, x26, x4, ror #57
    shl  v30.2d, v2.2d, #1
    eor  v28.16b, v18.16b, v16.16b
    sri  v30.2d, v2.2d, #63
    eor  x27, x27, x7, ror #13
    eor  x28, x28, x13, ror #60
    eor  v25.16b, v25.16b, v13.16b
    eor  v30.16b, v30.16b, v29.16b
    eor  v28.16b, v28.16b, v19.16b
    eor  x29, x29, x20, ror #63
    eor  x30, x30, x21, ror #38
    eor  v25.16b, v25.16b, v11.16b
    eor  v28.16b, v28.16b, v17.16b
    eor  v25.16b, v25.16b, v14.16b
    eor  x26, x26, x2, ror #28
    eor  x27, x27, x5, ror #6
    eor  v28.16b, v28.16b, v15.16b
    eor  v8.16b, v0.16b, v3.16b
    shl  v26.2d, v29.2d, #1
    eor  x28, x28, x11, ror #22
    eor  x29, x29, x17, ror #37
    eor  v8.16b, v8.16b, v1.16b
    sri  v26.2d, v29.2d, #63
    eor  v8.16b, v8.16b, v4.16b
    eor  x30, x30, x24, ror #8
    eor  x26, x26, x0, ror #24
    eor  v26.16b, v26.16b, v25.16b
    eor  v8.16b, v8.16b, v31.16b
    shl  v29.2d, v25.2d, #1
    eor  x27, x27, x8, ror #44
    eor  x28, x28, x14, ror #12
    eor  v31.16b, v31.16b, v30.16b
    sri  v29.2d, v25.2d, #63
    eor  v29.16b, v29.16b, v8.16b
    eor  x29, x29, x15, ror #2
    eor  x30, x30, x22, ror #53
    shl  v25.2d, v8.2d, #1
    sri  v25.2d, v8.2d, #63
    eor  v25.16b, v25.16b, v28.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #22
    shl  v8.2d, v28.2d, #1
    sri  v8.2d, v28.2d, #63
    eor  v8.16b, v8.16b, v2.16b
    eor  x0, x26, x0, ror #1
    eor  x3, x26, x3, ror #41
    eor  v2.16b, v0.16b, v30.16b
    shl  v0.2d, v2.2d, #36
    sri  v0.2d, v2.2d, #28
    eor  x1, x26, x1, ror #19
    eor  x4, x26, x4, ror #34
    eor  v2.16b, v3.16b, v30.16b
    shl  v3.2d, v2.2d, #3
    sri  v3.2d, v2.2d, #61
    eor  x2, x26, x2, ror #5
    eor  x26, x27, x29, ror #20
    eor  v2.16b, v1.16b, v30.16b
    shl  v1.2d, v2.2d, #41
    sri  v1.2d, v2.2d, #23
    ldr  x27, [sp, #176]
    eor  x12, x26, x12, ror #7
    eor  v2.16b, v4.16b, v30.16b
    shl  v4.2d, v2.2d, #18
    sri  v4.2d, v2.2d, #46
    eor  x10, x26, x10, ror #24
    eor  x13, x26, x13, ror #3
    eor  v2.16b, v27.16b, v29.16b
    shl  v27.2d, v2.2d, #1
    sri  v27.2d, v2.2d, #63
    eor  x11, x26, x11, ror #29
    eor  x14, x26, x14, ror #19
    eor  v2.16b, v6.16b, v29.16b
    shl  v6.2d, v2.2d, #44
    sri  v6.2d, v2.2d, #20
    eor  x26, x27, x28, ror #52
    eor  x29, x29, x27, ror #60
    eor  v2.16b, v9.16b, v29.16b
    shl  v9.2d, v2.2d, #10
    sri  v9.2d, v2.2d, #54
    eor  x30, x28, x30, ror #33
    eor  x6, x26, x6, ror #46
    eor  v2.16b, v7.16b, v29.16b
    shl  v7.2d, v2.2d, #45
    sri  v7.2d, v2.2d, #19
    eor  x25, x29, x25, ror #20
    eor  x19, x30, x19, ror #14
    eor  v2.16b, v5.16b, v29.16b
    shl  v5.2d, v2.2d, #2
    sri  v5.2d, v2.2d, #62
    eor  x9, x26, x9, ror #22
    eor  x23, x29, x23, ror #44
    eor  v2.16b, v13.16b, v8.16b
    shl  v13.2d, v2.2d, #43
    sri  v13.2d, v2.2d, #21
    eor  x16, x30, x16, ror #50
    eor  x7, x26, x7, ror #59
    eor  v2.16b, v17.16b, v26.16b
    shl  v17.2d, v2.2d, #21
    sri  v17.2d, v2.2d, #43
    eor  x21, x29, x21, ror #58
    eor  x20, x30, x20, ror #13
    eor  v2.16b, v21.16b, v25.16b
    shl  v21.2d, v2.2d, #14
    sri  v21.2d, v2.2d, #50
    eor  x5, x26, x5, ror #52
    eor  x24, x29, x24, ror #28
    bic  v28.16b, v13.16b, v6.16b
    eor  v2.16b, v18.16b, v26.16b
    eor  v28.16b, v31.16b, v28.16b
    eor  x17, x30, x17, ror #51
    eor  x8, x26, x8, ror #26
    shl  v18.2d, v2.2d, #28
    bic  v30.16b, v17.16b, v13.16b
    sri  v18.2d, v2.2d, #36
    eor  x22, x29, x22, ror #9
    eor  x15, x30, x15, ror #16
    eor  v30.16b, v6.16b, v30.16b
    eor  v2.16b, v22.16b, v25.16b
    bic  v29.16b, v21.16b, v17.16b
    bic  x26, x13, x9, ror #17
    bic  x27, x17, x13, ror #35
    shl  v22.2d, v2.2d, #20
    eor  v13.16b, v13.16b, v29.16b
    sri  v22.2d, v2.2d, #44
    bic  x28, x22, x17, ror #43
    bic  x29, x0, x22, ror #30
    bic  v29.16b, v31.16b, v21.16b
    eor  v2.16b, v14.16b, v8.16b
    eor  v17.16b, v17.16b, v29.16b
    bic  x30, x9, x0, ror #3
    eor  x0, x26, x0, ror #20
    shl  v14.2d, v2.2d, #61
    bic  v29.16b, v6.16b, v31.16b
    sri  v14.2d, v2.2d, #3
    eor  x9, x27, x9, ror #52
    eor  x13, x28, x13, ror #14
    eor  v21.16b, v21.16b, v29.16b
    bic  v31.16b, v3.16b, v22.16b
    eor  v2.16b, v10.16b, v8.16b
    eor  x17, x29, x17, ror #9
    eor  x22, x30, x22, ror #33
    eor  v31.16b, v18.16b, v31.16b
    shl  v10.2d, v2.2d, #6
    bic  v6.16b, v7.16b, v3.16b
    movz x26, #0x8082
    eor  x0, x0, x26
    sri  v10.2d, v2.2d, #58
    eor  v6.16b, v22.16b, v6.16b
    eor  v2.16b, v19.16b, v26.16b
    bic  x26, x1, x23, ror #27
    bic  x27, x5, x1, ror #1
    bic  v29.16b, v14.16b, v7.16b
    shl  v19.2d, v2.2d, #25
    eor  v3.16b, v3.16b, v29.16b
    bic  x28, x14, x5, ror #34
    bic  x29, x19, x14, ror #24
    sri  v19.2d, v2.2d, #39
    bic  v29.16b, v18.16b, v14.16b
    eor  v2.16b, v23.16b, v25.16b
    bic  x30, x23, x19, ror #42
    eor  x19, x26, x19, ror #5
    eor  v7.16b, v7.16b, v29.16b
    shl  v23.2d, v2.2d, #8
    bic  v29.16b, v22.16b, v18.16b
    eor  x23, x27, x23, ror #28
    eor  x1, x28, x1, ror #35
    sri  v23.2d, v2.2d, #56
    eor  v14.16b, v14.16b, v29.16b
    bic  v18.16b, v19.16b, v10.16b
    eor  x5, x29, x5, ror #58
    eor  x14, x30, x14, ror #2
    eor  v2.16b, v24.16b, v25.16b
    eor  v18.16b, v27.16b, v18.16b
    shl  v24.2d, v2.2d, #27
    bic  x26, x20, x10, ror #12
    bic  x27, x24, x20, ror #33
    bic  v22.16b, v23.16b, v19.16b
    sri  v24.2d, v2.2d, #37
    eor  v22.16b, v10.16b, v22.16b
    bic  x28, x2, x24, ror #54
    bic  x29, x6, x2, ror #6
    eor  v2.16b, v11.16b, v8.16b
    bic  v29.16b, v4.16b, v23.16b
    shl  v11.2d, v2.2d, #15
    bic  x30, x10, x6, ror #23
    eor  x6, x26, x6, ror #35
    eor  v19.16b, v19.16b, v29.16b
    sri  v11.2d, v2.2d, #49
    bic  v29.16b, v27.16b, v4.16b
    eor  x10, x27, x10, ror #45
    eor  x20, x28, x20, ror #23
    eor  v2.16b, v15.16b, v26.16b
    eor  v23.16b, v23.16b, v29.16b
    shl  v15.2d, v2.2d, #56
    eor  x24, x29, x24, ror #60
    eor  x2, x30, x2, ror #29
    bic  v29.16b, v10.16b, v27.16b
    sri  v15.2d, v2.2d, #8
    eor  v4.16b, v4.16b, v29.16b
    bic  x26, x7, x3, ror #61
    bic  x27, x11, x7, ror #23
    bic  v27.16b, v9.16b, v0.16b
    eor  v2.16b, v12.16b, v8.16b
    eor  v27.16b, v24.16b, v27.16b
    bic  x28, x15, x11, ror #34
    bic  x29, x25, x15, ror #21
    shl  v12.2d, v2.2d, #62
    bic  v10.16b, v11.16b, v9.16b
    sri  v12.2d, v2.2d, #2
    bic  x30, x3, x25, ror #53
    eor  x25, x26, x25, ror #50
    eor  v10.16b, v0.16b, v10.16b
    eor  v2.16b, v16.16b, v26.16b
    bic  v29.16b, v15.16b, v11.16b
    eor  x3, x27, x3, ror #20
    eor  x7, x28, x7, ror #57
    shl  v16.2d, v2.2d, #55
    eor  v9.16b, v9.16b, v29.16b
    sri  v16.2d, v2.2d, #9
    eor  x11, x29, x11, ror #55
    eor  x15, x30, x15, ror #10
    bic  v29.16b, v24.16b, v15.16b
    eor  v2.16b, v20.16b, v25.16b
    eor  v11.16b, v11.16b, v29.16b
    bic  x26, x21, x16, ror #34
    bic  x27, x4, x21, ror #46
    shl  v20.2d, v2.2d, #39
    bic  v29.16b, v0.16b, v24.16b
    sri  v20.2d, v2.2d, #25
    bic  x28, x8, x4, ror #48
    bic  x29, x12, x8, ror #14
    eor  v15.16b, v15.16b, v29.16b
    bic  v24.16b, v20.16b, v16.16b
    eor  v24.16b, v12.16b, v24.16b
    bic  x30, x16, x12, ror #50
    eor  x12, x26, x12, ror #20
    bic  v0.16b, v1.16b, v20.16b
    eor  v0.16b, v16.16b, v0.16b
    bic  v29.16b, v5.16b, v1.16b
    eor  x16, x27, x16, ror #16
    eor  x21, x28, x21, ror #30
    eor  v20.16b, v20.16b, v29.16b
    bic  v29.16b, v12.16b, v5.16b
    eor  v1.16b, v1.16b, v29.16b
    eor  x4, x29, x4, ror #62
    eor  x8, x30, x8
    bic  v29.16b, v16.16b, v12.16b
    eor  v5.16b, v5.16b, v29.16b
    ldr  x26, [sp, #168]
    ld1r {v12.2d}, [x26], #8
    eor  v28.16b, v28.16b, v12.16b
    str  x26, [sp, #168]
    /* Round 2 */
    eor  v12.16b, v30.16b, v6.16b
    eor  v26.16b, v21.16b, v14.16b
    eor  v12.16b, v12.16b, v22.16b
    eor  x26, x19, x6, ror #8
    eor  x27, x9, x23, ror #51
    eor  v26.16b, v26.16b, v4.16b
    eor  v12.16b, v12.16b, v10.16b
    eor  v26.16b, v26.16b, v15.16b
    eor  x28, x13, x1, ror #60
    eor  x29, x17, x5, ror #2
    eor  v12.16b, v12.16b, v0.16b
    eor  v26.16b, v26.16b, v5.16b
    eor  v2.16b, v13.16b, v3.16b
    eor  x30, x22, x14, ror #27
    eor  x26, x26, x25, ror #34
    shl  v29.2d, v12.2d, #1
    eor  v25.16b, v17.16b, v7.16b
    sri  v29.2d, v12.2d, #63
    eor  x27, x27, x10, ror #27
    eor  x28, x28, x20, ror #16
    eor  v2.16b, v2.16b, v19.16b
    eor  v29.16b, v29.16b, v26.16b
    eor  v25.16b, v25.16b, v23.16b
    eor  x29, x29, x24, ror #40
    eor  x30, x30, x2, ror #20
    eor  v2.16b, v2.16b, v9.16b
    eor  v25.16b, v25.16b, v11.16b
    eor  v2.16b, v2.16b, v20.16b
    eor  x26, x26, x12, ror #8
    eor  x27, x27, x3, ror #63
    eor  v25.16b, v25.16b, v1.16b
    eor  v16.16b, v31.16b, v18.16b
    shl  v8.2d, v26.2d, #1
    eor  x28, x28, x7, ror #8
    eor  x29, x29, x11, ror #17
    eor  v16.16b, v16.16b, v27.16b
    sri  v8.2d, v26.2d, #63
    eor  v16.16b, v16.16b, v24.16b
    eor  x30, x30, x15, ror #31
    eor  x26, x26, x0, ror #47
    eor  v8.16b, v8.16b, v2.16b
    eor  v16.16b, v16.16b, v28.16b
    shl  v26.2d, v2.2d, #1
    eor  x27, x27, x16, ror #14
    eor  x28, x28, x21, ror #9
    eor  v28.16b, v28.16b, v29.16b
    sri  v26.2d, v2.2d, #63
    eor  v26.16b, v26.16b, v16.16b
    eor  x29, x29, x4, ror #25
    eor  x30, x30, x8, ror #42
    shl  v2.2d, v16.2d, #1
    sri  v2.2d, v16.2d, #63
    eor  v2.16b, v2.16b, v25.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #11
    shl  v16.2d, v25.2d, #1
    sri  v16.2d, v25.2d, #63
    eor  v16.16b, v16.16b, v12.16b
    eor  x0, x26, x0, ror #47
    eor  x19, x26, x19
    eor  v12.16b, v31.16b, v29.16b
    shl  v31.2d, v12.2d, #36
    sri  v31.2d, v12.2d, #28
    eor  x6, x26, x6, ror #8
    eor  x25, x26, x25, ror #34
    eor  v12.16b, v18.16b, v29.16b
    shl  v18.2d, v12.2d, #3
    sri  v18.2d, v12.2d, #61
    eor  x12, x26, x12, ror #8
    eor  x26, x27, x29, ror #54
    eor  v12.16b, v27.16b, v29.16b
    shl  v27.2d, v12.2d, #41
    sri  v27.2d, v12.2d, #23
    ldr  x27, [sp, #176]
    eor  x13, x26, x13, ror #21
    eor  v12.16b, v24.16b, v29.16b
    shl  v24.2d, v12.2d, #18
    sri  v24.2d, v12.2d, #46
    eor  x1, x26, x1, ror #17
    eor  x20, x26, x20, ror #37
    eor  v12.16b, v30.16b, v26.16b
    shl  v30.2d, v12.2d, #1
    sri  v30.2d, v12.2d, #63
    eor  x7, x26, x7, ror #29
    eor  x21, x26, x21, ror #30
    eor  v12.16b, v6.16b, v26.16b
    shl  v6.2d, v12.2d, #44
    sri  v6.2d, v12.2d, #20
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  v12.16b, v22.16b, v26.16b
    shl  v22.2d, v12.2d, #10
    sri  v22.2d, v12.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x9, x26, x9, ror #12
    eor  v12.16b, v10.16b, v26.16b
    shl  v10.2d, v12.2d, #45
    sri  v10.2d, v12.2d, #19
    eor  x22, x29, x22, ror #61
    eor  x17, x30, x17, ror #34
    eor  v12.16b, v0.16b, v26.16b
    shl  v0.2d, v12.2d, #2
    sri  v0.2d, v12.2d, #62
    eor  x23, x26, x23, ror #63
    eor  x14, x29, x14, ror #24
    eor  v12.16b, v19.16b, v16.16b
    shl  v19.2d, v12.2d, #43
    sri  v19.2d, v12.2d, #21
    eor  x5, x30, x5, ror #36
    eor  x10, x26, x10, ror #39
    eor  v12.16b, v11.16b, v8.16b
    shl  v11.2d, v12.2d, #21
    sri  v11.2d, v12.2d, #43
    eor  x2, x29, x2, ror #17
    eor  x24, x30, x24, ror #10
    eor  v12.16b, v5.16b, v2.16b
    shl  v5.2d, v12.2d, #14
    sri  v5.2d, v12.2d, #50
    eor  x3, x26, x3, ror #11
    eor  x15, x29, x15, ror #28
    bic  v25.16b, v19.16b, v6.16b
    eor  v12.16b, v17.16b, v8.16b
    eor  v25.16b, v28.16b, v25.16b
    eor  x11, x30, x11, ror #51
    eor  x16, x26, x16, ror #26
    shl  v17.2d, v12.2d, #28
    bic  v29.16b, v11.16b, v19.16b
    sri  v17.2d, v12.2d, #36
    eor  x8, x29, x8, ror #39
    eor  x4, x30, x4, ror #59
    eor  v29.16b, v6.16b, v29.16b
    eor  v12.16b, v14.16b, v2.16b
    bic  v26.16b, v5.16b, v11.16b
    bic  x26, x20, x23, ror #51
    bic  x27, x11, x20, ror #21
    shl  v14.2d, v12.2d, #20
    eor  v19.16b, v19.16b, v26.16b
    sri  v14.2d, v12.2d, #44
    bic  x28, x8, x11, ror #23
    bic  x29, x0, x8, ror #53
    bic  v26.16b, v28.16b, v5.16b
    eor  v12.16b, v20.16b, v16.16b
    eor  v11.16b, v11.16b, v26.16b
    bic  x30, x23, x0, ror #44
    eor  x0, x26, x0, ror #31
    shl  v20.2d, v12.2d, #61
    bic  v26.16b, v6.16b, v28.16b
    sri  v20.2d, v12.2d, #3
    eor  x23, x27, x23, ror #8
    eor  x20, x28, x20, ror #44
    eor  v5.16b, v5.16b, v26.16b
    bic  v28.16b, v18.16b, v14.16b
    eor  v12.16b, v3.16b, v16.16b
    eor  x11, x29, x11, ror #12
    eor  x8, x30, x8, ror #33
    eor  v28.16b, v17.16b, v28.16b
    shl  v3.2d, v12.2d, #6
    bic  v6.16b, v10.16b, v18.16b
    movz x26, #0x808a
    movk x26, #0x8000, lsl #48
    sri  v3.2d, v12.2d, #58
    eor  v6.16b, v14.16b, v6.16b
    eor  v12.16b, v23.16b, v8.16b
    eor  x0, x0, x26, ror #14
    bic  x26, x6, x14, ror #50
    bic  v26.16b, v20.16b, v10.16b
    shl  v23.2d, v12.2d, #25
    eor  v18.16b, v18.16b, v26.16b
    bic  x27, x3, x6, ror #42
    bic  x28, x21, x3, ror #4
    sri  v23.2d, v12.2d, #39
    bic  v26.16b, v17.16b, v20.16b
    eor  v12.16b, v15.16b, v2.16b
    bic  x29, x17, x21, ror #10
    bic  x30, x14, x17, ror #22
    eor  v10.16b, v10.16b, v26.16b
    shl  v15.2d, v12.2d, #8
    bic  v26.16b, v14.16b, v17.16b
    eor  x17, x26, x17, ror #8
    eor  x14, x27, x14, ror #28
    sri  v15.2d, v12.2d, #56
    eor  v20.16b, v20.16b, v26.16b
    bic  v17.16b, v23.16b, v3.16b
    eor  x6, x28, x6, ror #46
    eor  x3, x29, x3, ror #14
    eor  v12.16b, v21.16b, v2.16b
    eor  v17.16b, v30.16b, v17.16b
    shl  v21.2d, v12.2d, #27
    eor  x21, x30, x21, ror #32
    bic  x26, x24, x1, ror #62
    bic  v14.16b, v15.16b, v23.16b
    sri  v21.2d, v12.2d, #37
    eor  v14.16b, v3.16b, v14.16b
    bic  x27, x15, x24, ror #13
    bic  x28, x12, x15, ror #13
    eor  v12.16b, v9.16b, v16.16b
    bic  v26.16b, v24.16b, v15.16b
    shl  v9.2d, v12.2d, #15
    bic  x29, x9, x12, ror #47
    bic  x30, x1, x9, ror #57
    eor  v23.16b, v23.16b, v26.16b
    sri  v9.2d, v12.2d, #49
    bic  v26.16b, v30.16b, v24.16b
    eor  x9, x26, x9, ror #55
    eor  x1, x27, x1, ror #11
    eor  v12.16b, v1.16b, v8.16b
    eor  v15.16b, v15.16b, v26.16b
    shl  v1.2d, v12.2d, #56
    eor  x24, x28, x24, ror #26
    eor  x15, x29, x15, ror #60
    bic  v26.16b, v3.16b, v30.16b
    sri  v1.2d, v12.2d, #8
    eor  v24.16b, v24.16b, v26.16b
    eor  x12, x30, x12, ror #40
    bic  x26, x10, x19, ror #38
    bic  v30.16b, v22.16b, v31.16b
    eor  v12.16b, v13.16b, v16.16b
    eor  v30.16b, v21.16b, v30.16b
    bic  x27, x7, x10, ror #57
    bic  x28, x4, x7, ror #20
    shl  v13.2d, v12.2d, #62
    bic  v3.16b, v9.16b, v22.16b
    sri  v13.2d, v12.2d, #2
    bic  x29, x22, x4, ror #1
    bic  x30, x19, x22, ror #12
    eor  v3.16b, v31.16b, v3.16b
    eor  v12.16b, v7.16b, v8.16b
    bic  v26.16b, v1.16b, v9.16b
    eor  x22, x26, x22, ror #50
    eor  x19, x27, x19, ror #31
    shl  v7.2d, v12.2d, #55
    eor  v22.16b, v22.16b, v26.16b
    sri  v7.2d, v12.2d, #9
    eor  x10, x28, x10, ror #13
    eor  x7, x29, x7, ror #21
    bic  v26.16b, v21.16b, v1.16b
    eor  v12.16b, v4.16b, v2.16b
    eor  v9.16b, v9.16b, v26.16b
    eor  x4, x30, x4, ror #13
    bic  x26, x2, x5, ror #14
    shl  v4.2d, v12.2d, #39
    bic  v26.16b, v31.16b, v21.16b
    sri  v4.2d, v12.2d, #25
    bic  x27, x25, x2, ror #5
    bic  x28, x16, x25, ror #25
    eor  v1.16b, v1.16b, v26.16b
    bic  v21.16b, v4.16b, v7.16b
    eor  v21.16b, v13.16b, v21.16b
    bic  x29, x13, x16, ror #48
    bic  x30, x5, x13, ror #36
    bic  v31.16b, v27.16b, v4.16b
    eor  v31.16b, v7.16b, v31.16b
    bic  v26.16b, v0.16b, v27.16b
    eor  x13, x26, x13, ror #50
    eor  x5, x27, x5, ror #19
    eor  v4.16b, v4.16b, v26.16b
    bic  v26.16b, v13.16b, v0.16b
    eor  v27.16b, v27.16b, v26.16b
    eor  x2, x28, x2, ror #30
    eor  x25, x29, x25, ror #9
    bic  v26.16b, v7.16b, v13.16b
    eor  v0.16b, v0.16b, v26.16b
    eor  x16, x30, x16, ror #20
    ldr  x26, [sp, #168]
    ld1r {v13.2d}, [x26], #8
    eor  v25.16b, v25.16b, v13.16b
    str  x26, [sp, #168]
    /* Round 3 */
    eor  v13.16b, v29.16b, v6.16b
    eor  v8.16b, v5.16b, v20.16b
    eor  v13.16b, v13.16b, v14.16b
    eor  x26, x17, x9, ror #11
    eor  x27, x23, x14, ror #7
    eor  v8.16b, v8.16b, v24.16b
    eor  v13.16b, v13.16b, v3.16b
    eor  v8.16b, v8.16b, v1.16b
    eor  x28, x20, x6, ror #26
    eor  x29, x11, x3, ror #5
    eor  v13.16b, v13.16b, v31.16b
    eor  v8.16b, v8.16b, v0.16b
    eor  v12.16b, v19.16b, v18.16b
    eor  x30, x8, x21, ror #27
    eor  x26, x26, x22, ror #57
    shl  v26.2d, v13.2d, #1
    eor  v2.16b, v11.16b, v10.16b
    sri  v26.2d, v13.2d, #63
    eor  x27, x27, x1, ror #47
    eor  x28, x28, x24, ror #57
    eor  v12.16b, v12.16b, v23.16b
    eor  v26.16b, v26.16b, v8.16b
    eor  v2.16b, v2.16b, v15.16b
    eor  x29, x29, x15, ror #63
    eor  x30, x30, x12, ror #50
    eor  v12.16b, v12.16b, v22.16b
    eor  v2.16b, v2.16b, v9.16b
    eor  v12.16b, v12.16b, v4.16b
    eor  x26, x26, x13, ror #31
    eor  x27, x27, x19, ror #49
    eor  v2.16b, v2.16b, v27.16b
    eor  v7.16b, v28.16b, v17.16b
    shl  v16.2d, v8.2d, #1
    eor  x28, x28, x10, ror #52
    eor  x29, x29, x7, ror #40
    eor  v7.16b, v7.16b, v30.16b
    sri  v16.2d, v8.2d, #63
    eor  v7.16b, v7.16b, v21.16b
    eor  x30, x30, x4, ror #8
    eor  x26, x26, x0, ror #36
    eor  v16.16b, v16.16b, v12.16b
    eor  v7.16b, v7.16b, v25.16b
    shl  v8.2d, v12.2d, #1
    eor  x27, x27, x5, ror #11
    eor  x28, x28, x2, ror #9
    eor  v25.16b, v25.16b, v26.16b
    sri  v8.2d, v12.2d, #63
    eor  v8.16b, v8.16b, v7.16b
    eor  x29, x29, x25, ror #14
    eor  x30, x30, x16, ror #22
    shl  v12.2d, v7.2d, #1
    sri  v12.2d, v7.2d, #63
    eor  v12.16b, v12.16b, v2.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #55
    shl  v7.2d, v2.2d, #1
    sri  v7.2d, v2.2d, #63
    eor  v7.16b, v7.16b, v13.16b
    eor  x0, x26, x0, ror #13
    eor  x17, x26, x17, ror #41
    eor  v13.16b, v28.16b, v26.16b
    shl  v28.2d, v13.2d, #36
    sri  v28.2d, v13.2d, #28
    eor  x9, x26, x9, ror #52
    eor  x22, x26, x22, ror #34
    eor  v13.16b, v17.16b, v26.16b
    shl  v17.2d, v13.2d, #3
    sri  v17.2d, v13.2d, #61
    eor  x13, x26, x13, ror #8
    eor  x26, x27, x29, ror #51
    eor  v13.16b, v30.16b, v26.16b
    shl  v30.2d, v13.2d, #41
    sri  v30.2d, v13.2d, #23
    ldr  x27, [sp, #176]
    eor  x20, x26, x20, ror #41
    eor  v13.16b, v21.16b, v26.16b
    shl  v21.2d, v13.2d, #18
    sri  v21.2d, v13.2d, #46
    eor  x6, x26, x6, ror #3
    eor  x24, x26, x24, ror #34
    eor  v13.16b, v29.16b, v8.16b
    shl  v29.2d, v13.2d, #1
    sri  v29.2d, v13.2d, #63
    eor  x10, x26, x10, ror #29
    eor  x2, x26, x2, ror #50
    eor  v13.16b, v6.16b, v8.16b
    shl  v6.2d, v13.2d, #44
    sri  v6.2d, v13.2d, #20
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  v13.16b, v14.16b, v8.16b
    shl  v14.2d, v13.2d, #10
    sri  v14.2d, v13.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x23, x26, x23, ror #15
    eor  v13.16b, v3.16b, v8.16b
    shl  v3.2d, v13.2d, #45
    sri  v3.2d, v13.2d, #19
    eor  x8, x29, x8, ror #20
    eor  x11, x30, x11, ror #11
    eor  v13.16b, v31.16b, v8.16b
    shl  v31.2d, v13.2d, #2
    sri  v31.2d, v13.2d, #62
    eor  x14, x26, x14, ror #22
    eor  x21, x29, x21, ror #47
    eor  v13.16b, v23.16b, v7.16b
    shl  v23.2d, v13.2d, #43
    sri  v23.2d, v13.2d, #21
    eor  x3, x30, x3, ror #16
    eor  x1, x26, x1, ror #62
    eor  v13.16b, v9.16b, v16.16b
    shl  v9.2d, v13.2d, #21
    sri  v9.2d, v13.2d, #43
    eor  x12, x29, x12, ror #6
    eor  x15, x30, x15, ror #10
    eor  v13.16b, v0.16b, v12.16b
    shl  v0.2d, v13.2d, #14
    sri  v0.2d, v13.2d, #50
    eor  x19, x26, x19
    eor  x4, x29, x4, ror #28
    bic  v2.16b, v23.16b, v6.16b
    eor  v13.16b, v11.16b, v16.16b
    eor  v2.16b, v25.16b, v2.16b
    eor  x7, x30, x7, ror #51
    eor  x5, x26, x5, ror #26
    shl  v11.2d, v13.2d, #28
    bic  v26.16b, v9.16b, v23.16b
    sri  v11.2d, v13.2d, #36
    eor  x16, x29, x16, ror #42
    eor  x25, x30, x25, ror #25
    eor  v26.16b, v6.16b, v26.16b
    eor  v13.16b, v20.16b, v12.16b
    bic  v8.16b, v0.16b, v9.16b
    bic  x26, x24, x14, ror #48
    bic  x27, x7, x24, ror #1
    shl  v20.2d, v13.2d, #20
    eor  v23.16b, v23.16b, v8.16b
    sri  v20.2d, v13.2d, #44
    bic  x28, x16, x7, ror #46
    bic  x29, x0, x16, ror #30
    bic  v8.16b, v25.16b, v0.16b
    eor  v13.16b, v4.16b, v7.16b
    eor  v9.16b, v9.16b, v8.16b
    bic  x30, x14, x0, ror #3
    eor  x0, x26, x0, ror #51
    shl  v4.2d, v13.2d, #61
    bic  v8.16b, v6.16b, v25.16b
    sri  v4.2d, v13.2d, #3
    eor  x14, x27, x14, ror #49
    eor  x24, x28, x24, ror #47
    eor  v0.16b, v0.16b, v8.16b
    bic  v25.16b, v17.16b, v20.16b
    eor  v13.16b, v18.16b, v7.16b
    eor  x7, x29, x7, ror #12
    eor  x16, x30, x16, ror #33
    eor  v25.16b, v11.16b, v25.16b
    shl  v18.2d, v13.2d, #6
    bic  v6.16b, v3.16b, v17.16b
    movz x26, #0x8000
    movk x26, #0x8000, lsl #16
    sri  v18.2d, v13.2d, #58
    eor  v6.16b, v20.16b, v6.16b
    eor  v13.16b, v15.16b, v16.16b
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #14
    bic  v8.16b, v4.16b, v3.16b
    shl  v15.2d, v13.2d, #25
    eor  v17.16b, v17.16b, v8.16b
    bic  x26, x9, x21, ror #27
    bic  x27, x19, x9, ror #1
    sri  v15.2d, v13.2d, #39
    bic  v8.16b, v11.16b, v4.16b
    eor  v13.16b, v1.16b, v12.16b
    bic  x28, x2, x19, ror #1
    bic  x29, x11, x2, ror #54
    eor  v3.16b, v3.16b, v8.16b
    shl  v1.2d, v13.2d, #8
    bic  v8.16b, v20.16b, v11.16b
    bic  x30, x21, x11, ror #45
    eor  x11, x26, x11, ror #8
    sri  v1.2d, v13.2d, #56
    eor  v4.16b, v4.16b, v8.16b
    bic  v11.16b, v15.16b, v18.16b
    eor  x21, x27, x21, ror #28
    eor  x9, x28, x9, ror #2
    eor  v13.16b, v5.16b, v12.16b
    eor  v11.16b, v29.16b, v11.16b
    shl  v5.2d, v13.2d, #27
    eor  x19, x29, x19, ror #55
    eor  x2, x30, x2, ror #35
    bic  v20.16b, v1.16b, v15.16b
    sri  v5.2d, v13.2d, #37
    eor  v20.16b, v18.16b, v20.16b
    bic  x26, x15, x6, ror #42
    bic  x27, x4, x15, ror #36
    eor  v13.16b, v22.16b, v7.16b
    bic  v8.16b, v21.16b, v1.16b
    shl  v22.2d, v13.2d, #15
    bic  x28, x13, x4, ror #54
    bic  x29, x23, x13, ror #6
    eor  v15.16b, v15.16b, v8.16b
    sri  v22.2d, v13.2d, #49
    bic  v8.16b, v29.16b, v21.16b
    bic  x30, x6, x23, ror #54
    eor  x23, x26, x23, ror #32
    eor  v13.16b, v27.16b, v16.16b
    eor  v1.16b, v1.16b, v8.16b
    shl  v27.2d, v13.2d, #56
    eor  x6, x27, x6, ror #14
    eor  x15, x28, x15, ror #26
    bic  v8.16b, v18.16b, v29.16b
    sri  v27.2d, v13.2d, #8
    eor  v21.16b, v21.16b, v8.16b
    eor  x4, x29, x4, ror #60
    eor  x13, x30, x13, ror #60
    bic  v29.16b, v14.16b, v28.16b
    eor  v13.16b, v19.16b, v7.16b
    eor  v29.16b, v5.16b, v29.16b
    bic  x26, x1, x17, ror #61
    bic  x27, x10, x1, ror #54
    shl  v19.2d, v13.2d, #62
    bic  v18.16b, v22.16b, v14.16b
    sri  v19.2d, v13.2d, #2
    bic  x28, x25, x10
    bic  x29, x8, x25, ror #24
    eor  v18.16b, v28.16b, v18.16b
    eor  v13.16b, v10.16b, v16.16b
    bic  v8.16b, v27.16b, v22.16b
    bic  x30, x17, x8, ror #53
    eor  x8, x26, x8, ror #50
    shl  v10.2d, v13.2d, #55
    eor  v14.16b, v14.16b, v8.16b
    sri  v10.2d, v13.2d, #9
    eor  x17, x27, x17, ror #51
    eor  x1, x28, x1, ror #54
    bic  v8.16b, v5.16b, v27.16b
    eor  v13.16b, v24.16b, v12.16b
    eor  v22.16b, v22.16b, v8.16b
    eor  x10, x29, x10, ror #24
    eor  x25, x30, x25, ror #13
    shl  v24.2d, v13.2d, #39
    bic  v8.16b, v28.16b, v5.16b
    sri  v24.2d, v13.2d, #25
    bic  x26, x12, x3, ror #37
    bic  x27, x22, x12, ror #46
    eor  v27.16b, v27.16b, v8.16b
    bic  v5.16b, v24.16b, v10.16b
    eor  v5.16b, v19.16b, v5.16b
    bic  x28, x5, x22, ror #48
    bic  x29, x20, x5, ror #45
    bic  v28.16b, v30.16b, v24.16b
    eor  v28.16b, v10.16b, v28.16b
    bic  v8.16b, v31.16b, v30.16b
    bic  x30, x3, x20, ror #16
    eor  x20, x26, x20, ror #53
    eor  v24.16b, v24.16b, v8.16b
    bic  v8.16b, v19.16b, v31.16b
    eor  v30.16b, v30.16b, v8.16b
    eor  x3, x27, x3, ror #19
    eor  x12, x28, x12, ror #30
    bic  v8.16b, v10.16b, v19.16b
    eor  v31.16b, v31.16b, v8.16b
    eor  x22, x29, x22, ror #29
    eor  x5, x30, x5, ror #61
    ldr  x26, [sp, #168]
    ld1r {v19.2d}, [x26], #8
    eor  v2.16b, v2.16b, v19.16b
    str  x26, [sp, #168]
    /* Round 4 */
    eor  v19.16b, v26.16b, v6.16b
    eor  v16.16b, v0.16b, v4.16b
    eor  v19.16b, v19.16b, v20.16b
    eor  x26, x11, x23, ror #11
    eor  x27, x14, x21, ror #48
    eor  v16.16b, v16.16b, v21.16b
    eor  v19.16b, v19.16b, v18.16b
    eor  v16.16b, v16.16b, v27.16b
    eor  x28, x24, x9, ror #29
    eor  x29, x7, x19, ror #5
    eor  v19.16b, v19.16b, v28.16b
    eor  v16.16b, v16.16b, v31.16b
    eor  v13.16b, v23.16b, v17.16b
    eor  x30, x16, x2, ror #27
    eor  x26, x26, x8, ror #34
    shl  v8.2d, v19.2d, #1
    eor  v12.16b, v9.16b, v3.16b
    sri  v8.2d, v19.2d, #63
    eor  x27, x27, x6, ror #24
    eor  x28, x28, x15, ror #16
    eor  v13.16b, v13.16b, v15.16b
    eor  v8.16b, v8.16b, v16.16b
    eor  v12.16b, v12.16b, v1.16b
    eor  x29, x29, x4, ror #40
    eor  x30, x30, x13, ror #53
    eor  v13.16b, v13.16b, v14.16b
    eor  v12.16b, v12.16b, v22.16b
    eor  v13.16b, v13.16b, v24.16b
    eor  x26, x26, x20, ror #8
    eor  x27, x27, x17, ror #29
    eor  v12.16b, v12.16b, v30.16b
    eor  v10.16b, v25.16b, v11.16b
    shl  v7.2d, v16.2d, #1
    eor  x28, x28, x1, ror #11
    eor  x29, x29, x10, ror #17
    eor  v10.16b, v10.16b, v29.16b
    sri  v7.2d, v16.2d, #63
    eor  v10.16b, v10.16b, v5.16b
    eor  x30, x30, x25, ror #31
    eor  x26, x26, x0, ror #16
    eor  v7.16b, v7.16b, v13.16b
    eor  v10.16b, v10.16b, v2.16b
    shl  v16.2d, v13.2d, #1
    eor  x27, x27, x3, ror #11
    eor  x28, x28, x12, ror #9
    eor  v2.16b, v2.16b, v8.16b
    sri  v16.2d, v13.2d, #63
    eor  v16.16b, v16.16b, v10.16b
    eor  x29, x29, x22, ror #58
    eor  x30, x30, x5, ror #45
    shl  v13.2d, v10.2d, #1
    sri  v13.2d, v10.2d, #63
    eor  v13.16b, v13.16b, v12.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #14
    shl  v10.2d, v12.2d, #1
    sri  v10.2d, v12.2d, #63
    eor  v10.16b, v10.16b, v19.16b
    eor  x0, x26, x0, ror #16
    eor  x11, x26, x11
    eor  v19.16b, v25.16b, v8.16b
    shl  v25.2d, v19.2d, #36
    sri  v25.2d, v19.2d, #28
    eor  x23, x26, x23, ror #11
    eor  x8, x26, x8, ror #34
    eor  v19.16b, v11.16b, v8.16b
    shl  v11.2d, v19.2d, #3
    sri  v11.2d, v19.2d, #61
    eor  x20, x26, x20, ror #8
    eor  x26, x27, x29, ror #51
    eor  v19.16b, v29.16b, v8.16b
    shl  v29.2d, v19.2d, #41
    sri  v29.2d, v19.2d, #23
    ldr  x27, [sp, #176]
    eor  x24, x26, x24, ror #18
    eor  v19.16b, v5.16b, v8.16b
    shl  v5.2d, v19.2d, #18
    sri  v5.2d, v19.2d, #46
    eor  x9, x26, x9, ror #47
    eor  x15, x26, x15, ror #34
    eor  v19.16b, v26.16b, v16.16b
    shl  v26.2d, v19.2d, #1
    sri  v26.2d, v19.2d, #63
    eor  x1, x26, x1, ror #29
    eor  x12, x26, x12, ror #27
    eor  v19.16b, v6.16b, v16.16b
    shl  v6.2d, v19.2d, #44
    sri  v6.2d, v19.2d, #20
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  v19.16b, v20.16b, v16.16b
    shl  v20.2d, v19.2d, #10
    sri  v20.2d, v19.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x14, x26, x14, ror #15
    eor  v19.16b, v18.16b, v16.16b
    shl  v18.2d, v19.2d, #45
    sri  v18.2d, v19.2d, #19
    eor  x16, x29, x16, ror #61
    eor  x7, x30, x7, ror #34
    eor  v19.16b, v28.16b, v16.16b
    shl  v28.2d, v19.2d, #2
    sri  v28.2d, v19.2d, #62
    eor  x21, x26, x21, ror #63
    eor  x2, x29, x2, ror #24
    eor  v19.16b, v15.16b, v10.16b
    shl  v15.2d, v19.2d, #43
    sri  v15.2d, v19.2d, #21
    eor  x19, x30, x19, ror #39
    eor  x6, x26, x6, ror #39
    eor  v19.16b, v22.16b, v7.16b
    shl  v22.2d, v19.2d, #21
    sri  v22.2d, v19.2d, #43
    eor  x13, x29, x13, ror #50
    eor  x4, x30, x4, ror #10
    eor  v19.16b, v31.16b, v13.16b
    shl  v31.2d, v19.2d, #14
    sri  v31.2d, v19.2d, #50
    eor  x17, x26, x17, ror #44
    eor  x25, x29, x25, ror #28
    bic  v12.16b, v15.16b, v6.16b
    eor  v19.16b, v9.16b, v7.16b
    eor  v12.16b, v2.16b, v12.16b
    eor  x10, x30, x10, ror #51
    eor  x3, x26, x3, ror #26
    shl  v9.2d, v19.2d, #28
    bic  v8.16b, v22.16b, v15.16b
    sri  v9.2d, v19.2d, #36
    eor  x5, x29, x5, ror #42
    eor  x22, x30, x22, ror #28
    eor  v8.16b, v6.16b, v8.16b
    eor  v19.16b, v4.16b, v13.16b
    bic  v16.16b, v31.16b, v22.16b
    bic  x26, x15, x21, ror #48
    bic  x27, x10, x15, ror #24
    shl  v4.2d, v19.2d, #20
    eor  v15.16b, v15.16b, v16.16b
    sri  v4.2d, v19.2d, #44
    bic  x28, x5, x10, ror #23
    bic  x29, x0, x5, ror #53
    bic  v16.16b, v2.16b, v31.16b
    eor  v19.16b, v24.16b, v10.16b
    eor  v22.16b, v22.16b, v16.16b
    bic  x30, x21, x0, ror #44
    eor  x0, x26, x0, ror #28
    shl  v24.2d, v19.2d, #61
    bic  v16.16b, v6.16b, v2.16b
    sri  v24.2d, v19.2d, #3
    eor  x21, x27, x21, ror #8
    eor  x15, x28, x15, ror #47
    eor  v31.16b, v31.16b, v16.16b
    bic  v2.16b, v11.16b, v4.16b
    eor  v19.16b, v17.16b, v10.16b
    eor  x10, x29, x10, ror #12
    eor  x5, x30, x5, ror #33
    eor  v2.16b, v9.16b, v2.16b
    shl  v17.2d, v19.2d, #6
    bic  v6.16b, v18.16b, v11.16b
    movz x26, #0x808b
    eor  x0, x0, x26, ror #58
    sri  v17.2d, v19.2d, #58
    eor  v6.16b, v4.16b, v6.16b
    eor  v19.16b, v1.16b, v7.16b
    bic  x26, x23, x2, ror #50
    bic  x27, x17, x23, ror #42
    bic  v16.16b, v24.16b, v18.16b
    shl  v1.2d, v19.2d, #25
    eor  v11.16b, v11.16b, v16.16b
    bic  x28, x12, x17, ror #1
    bic  x29, x7, x12, ror #13
    sri  v1.2d, v19.2d, #39
    bic  v16.16b, v9.16b, v24.16b
    eor  v19.16b, v27.16b, v13.16b
    bic  x30, x2, x7, ror #22
    eor  x7, x26, x7, ror #8
    eor  v18.16b, v18.16b, v16.16b
    shl  v27.2d, v19.2d, #8
    bic  v16.16b, v4.16b, v9.16b
    eor  x2, x27, x2, ror #28
    eor  x23, x28, x23, ror #43
    sri  v27.2d, v19.2d, #56
    eor  v24.16b, v24.16b, v16.16b
    bic  v9.16b, v1.16b, v17.16b
    eor  x17, x29, x17, ror #14
    eor  x12, x30, x12, ror #35
    eor  v19.16b, v0.16b, v13.16b
    eor  v9.16b, v26.16b, v9.16b
    shl  v0.2d, v19.2d, #27
    bic  x26, x4, x9, ror #1
    bic  x27, x25, x4, ror #13
    bic  v4.16b, v27.16b, v1.16b
    sri  v0.2d, v19.2d, #37
    eor  v4.16b, v17.16b, v4.16b
    bic  x28, x20, x25, ror #13
    bic  x29, x14, x20, ror #47
    eor  v19.16b, v14.16b, v10.16b
    bic  v16.16b, v5.16b, v27.16b
    shl  v14.2d, v19.2d, #15
    bic  x30, x9, x14, ror #54
    eor  x14, x26, x14, ror #55
    eor  v1.16b, v1.16b, v16.16b
    sri  v14.2d, v19.2d, #49
    bic  v16.16b, v26.16b, v5.16b
    eor  x9, x27, x9, ror #14
    eor  x4, x28, x4, ror #26
    eor  v19.16b, v30.16b, v7.16b
    eor  v27.16b, v27.16b, v16.16b
    shl  v30.2d, v19.2d, #56
    eor  x25, x29, x25, ror #60
    eor  x20, x30, x20, ror #37
    bic  v16.16b, v17.16b, v26.16b
    sri  v30.2d, v19.2d, #8
    eor  v5.16b, v5.16b, v16.16b
    bic  x26, x6, x11, ror #38
    bic  x27, x1, x6, ror #54
    bic  v26.16b, v20.16b, v25.16b
    eor  v19.16b, v23.16b, v10.16b
    eor  v26.16b, v0.16b, v26.16b
    bic  x28, x22, x1, ror #23
    bic  x29, x16, x22, ror #1
    shl  v23.2d, v19.2d, #62
    bic  v17.16b, v14.16b, v20.16b
    sri  v23.2d, v19.2d, #2
    bic  x30, x11, x16, ror #12
    eor  x16, x26, x16, ror #50
    eor  v17.16b, v25.16b, v17.16b
    eor  v19.16b, v3.16b, v7.16b
    bic  v16.16b, v30.16b, v14.16b
    eor  x11, x27, x11, ror #28
    eor  x6, x28, x6, ror #13
    shl  v3.2d, v19.2d, #55
    eor  v20.16b, v20.16b, v16.16b
    sri  v3.2d, v19.2d, #9
    eor  x1, x29, x1, ror #24
    eor  x22, x30, x22, ror #13
    bic  v16.16b, v0.16b, v30.16b
    eor  v19.16b, v21.16b, v13.16b
    eor  v14.16b, v14.16b, v16.16b
    bic  x26, x13, x19, ror #14
    bic  x27, x8, x13, ror #5
    shl  v21.2d, v19.2d, #39
    bic  v16.16b, v25.16b, v0.16b
    sri  v21.2d, v19.2d, #25
    bic  x28, x3, x8, ror #25
    bic  x29, x24, x3, ror #45
    eor  v30.16b, v30.16b, v16.16b
    bic  v0.16b, v21.16b, v3.16b
    eor  v0.16b, v23.16b, v0.16b
    bic  x30, x19, x24, ror #39
    eor  x24, x26, x24, ror #53
    bic  v25.16b, v29.16b, v21.16b
    eor  v25.16b, v3.16b, v25.16b
    bic  v16.16b, v28.16b, v29.16b
    eor  x19, x27, x19, ror #19
    eor  x13, x28, x13, ror #30
    eor  v21.16b, v21.16b, v16.16b
    bic  v16.16b, v23.16b, v28.16b
    eor  v29.16b, v29.16b, v16.16b
    eor  x8, x29, x8, ror #6
    eor  x3, x30, x3, ror #20
    bic  v16.16b, v3.16b, v23.16b
    eor  v28.16b, v28.16b, v16.16b
    ldr  x26, [sp, #168]
    ld1r {v23.2d}, [x26], #8
    eor  v12.16b, v12.16b, v23.16b
    str  x26, [sp, #168]
    /* Round 5 */
    eor  v23.16b, v8.16b, v6.16b
    eor  v7.16b, v31.16b, v24.16b
    eor  v23.16b, v23.16b, v4.16b
    eor  x26, x7, x14, ror #11
    eor  x27, x21, x2, ror #7
    eor  v7.16b, v7.16b, v5.16b
    eor  v23.16b, v23.16b, v17.16b
    eor  v7.16b, v7.16b, v30.16b
    eor  x28, x15, x23, ror #29
    eor  x29, x10, x17, ror #5
    eor  v23.16b, v23.16b, v25.16b
    eor  v7.16b, v7.16b, v28.16b
    eor  v19.16b, v15.16b, v11.16b
    eor  x30, x5, x12, ror #27
    eor  x26, x26, x16, ror #57
    shl  v16.2d, v23.2d, #1
    eor  v13.16b, v22.16b, v18.16b
    sri  v16.2d, v23.2d, #63
    eor  x27, x27, x9, ror #47
    eor  x28, x28, x4, ror #57
    eor  v19.16b, v19.16b, v1.16b
    eor  v16.16b, v16.16b, v7.16b
    eor  v13.16b, v13.16b, v27.16b
    eor  x29, x29, x25, ror #63
    eor  x30, x30, x20, ror #53
    eor  v19.16b, v19.16b, v20.16b
    eor  v13.16b, v13.16b, v14.16b
    eor  v19.16b, v19.16b, v21.16b
    eor  x26, x26, x24, ror #31
    eor  x27, x27, x11, ror #52
    eor  v13.16b, v13.16b, v29.16b
    eor  v3.16b, v2.16b, v9.16b
    shl  v10.2d, v7.2d, #1
    eor  x28, x28, x6, ror #52
    eor  x29, x29, x1, ror #40
    eor  v3.16b, v3.16b, v26.16b
    sri  v10.2d, v7.2d, #63
    eor  v3.16b, v3.16b, v0.16b
    eor  x30, x30, x22, ror #8
    eor  x26, x26, x0, ror #39
    eor  v10.16b, v10.16b, v19.16b
    eor  v3.16b, v3.16b, v12.16b
    shl  v7.2d, v19.2d, #1
    eor  x27, x27, x19, ror #11
    eor  x28, x28, x13, ror #9
    eor  v12.16b, v12.16b, v16.16b
    sri  v7.2d, v19.2d, #63
    eor  v7.16b, v7.16b, v3.16b
    eor  x29, x29, x8, ror #17
    eor  x30, x30, x3, ror #22
    shl  v19.2d, v3.2d, #1
    sri  v19.2d, v3.2d, #63
    eor  v19.16b, v19.16b, v13.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #55
    shl  v3.2d, v13.2d, #1
    sri  v3.2d, v13.2d, #63
    eor  v3.16b, v3.16b, v23.16b
    eor  x0, x26, x0, ror #16
    eor  x7, x26, x7, ror #41
    eor  v23.16b, v2.16b, v16.16b
    shl  v2.2d, v23.2d, #36
    sri  v2.2d, v23.2d, #28
    eor  x14, x26, x14, ror #52
    eor  x16, x26, x16, ror #34
    eor  v23.16b, v9.16b, v16.16b
    shl  v9.2d, v23.2d, #3
    sri  v9.2d, v23.2d, #61
    eor  x24, x26, x24, ror #8
    eor  x26, x27, x29, ror #51
    eor  v23.16b, v26.16b, v16.16b
    shl  v26.2d, v23.2d, #41
    sri  v26.2d, v23.2d, #23
    ldr  x27, [sp, #176]
    eor  x15, x26, x15, ror #41
    eor  v23.16b, v0.16b, v16.16b
    shl  v0.2d, v23.2d, #18
    sri  v0.2d, v23.2d, #46
    eor  x23, x26, x23, ror #6
    eor  x4, x26, x4, ror #34
    eor  v23.16b, v8.16b, v7.16b
    shl  v8.2d, v23.2d, #1
    sri  v8.2d, v23.2d, #63
    eor  x6, x26, x6, ror #29
    eor  x13, x26, x13, ror #50
    eor  v23.16b, v6.16b, v7.16b
    shl  v6.2d, v23.2d, #44
    sri  v6.2d, v23.2d, #20
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  v23.16b, v4.16b, v7.16b
    shl  v4.2d, v23.2d, #10
    sri  v4.2d, v23.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x21, x26, x21, ror #15
    eor  v23.16b, v17.16b, v7.16b
    shl  v17.2d, v23.2d, #45
    sri  v17.2d, v23.2d, #19
    eor  x5, x29, x5, ror #20
    eor  x10, x30, x10, ror #11
    eor  v23.16b, v25.16b, v7.16b
    shl  v25.2d, v23.2d, #2
    sri  v25.2d, v23.2d, #62
    eor  x2, x26, x2, ror #22
    eor  x12, x29, x12, ror #47
    eor  v23.16b, v1.16b, v3.16b
    shl  v1.2d, v23.2d, #43
    sri  v1.2d, v23.2d, #21
    eor  x17, x30, x17, ror #16
    eor  x9, x26, x9, ror #62
    eor  v23.16b, v14.16b, v10.16b
    shl  v14.2d, v23.2d, #21
    sri  v14.2d, v23.2d, #43
    eor  x20, x29, x20, ror #9
    eor  x25, x30, x25, ror #10
    eor  v23.16b, v28.16b, v19.16b
    shl  v28.2d, v23.2d, #14
    sri  v28.2d, v23.2d, #50
    eor  x11, x26, x11, ror #3
    eor  x22, x29, x22, ror #28
    bic  v13.16b, v1.16b, v6.16b
    eor  v23.16b, v22.16b, v10.16b
    eor  v13.16b, v12.16b, v13.16b
    eor  x1, x30, x1, ror #51
    eor  x19, x26, x19, ror #26
    shl  v22.2d, v23.2d, #28
    bic  v16.16b, v14.16b, v1.16b
    sri  v22.2d, v23.2d, #36
    eor  x3, x29, x3, ror #42
    eor  x8, x30, x8, ror #28
    eor  v16.16b, v6.16b, v16.16b
    eor  v23.16b, v24.16b, v19.16b
    bic  v7.16b, v28.16b, v14.16b
    bic  x26, x4, x2, ror #48
    bic  x27, x1, x4, ror #1
    shl  v24.2d, v23.2d, #20
    eor  v1.16b, v1.16b, v7.16b
    sri  v24.2d, v23.2d, #44
    bic  x28, x3, x1, ror #46
    bic  x29, x0, x3, ror #30
    bic  v7.16b, v12.16b, v28.16b
    eor  v23.16b, v21.16b, v3.16b
    eor  v14.16b, v14.16b, v7.16b
    bic  x30, x2, x0, ror #3
    eor  x0, x26, x0, ror #51
    shl  v21.2d, v23.2d, #61
    bic  v7.16b, v6.16b, v12.16b
    sri  v21.2d, v23.2d, #3
    eor  x2, x27, x2, ror #49
    eor  x4, x28, x4, ror #47
    eor  v28.16b, v28.16b, v7.16b
    bic  v12.16b, v9.16b, v24.16b
    eor  v23.16b, v11.16b, v3.16b
    eor  x1, x29, x1, ror #12
    eor  x3, x30, x3, ror #33
    eor  v12.16b, v22.16b, v12.16b
    shl  v11.2d, v23.2d, #6
    bic  v6.16b, v17.16b, v9.16b
    movz x26, #0x1
    movk x26, #0x8000, lsl #16
    sri  v11.2d, v23.2d, #58
    eor  v6.16b, v24.16b, v6.16b
    eor  v23.16b, v27.16b, v10.16b
    eor  x0, x0, x26, ror #61
    bic  x26, x14, x12, ror #27
    bic  v7.16b, v21.16b, v17.16b
    shl  v27.2d, v23.2d, #25
    eor  v9.16b, v9.16b, v7.16b
    bic  x27, x11, x14, ror #1
    bic  x28, x13, x11, ror #1
    sri  v27.2d, v23.2d, #39
    bic  v7.16b, v22.16b, v21.16b
    eor  v23.16b, v30.16b, v19.16b
    bic  x29, x10, x13, ror #54
    bic  x30, x12, x10, ror #45
    eor  v17.16b, v17.16b, v7.16b
    shl  v30.2d, v23.2d, #8
    bic  v7.16b, v24.16b, v22.16b
    eor  x10, x26, x10, ror #8
    eor  x12, x27, x12, ror #28
    sri  v30.2d, v23.2d, #56
    eor  v21.16b, v21.16b, v7.16b
    bic  v22.16b, v27.16b, v11.16b
    eor  x14, x28, x14, ror #2
    eor  x11, x29, x11, ror #55
    eor  v23.16b, v31.16b, v19.16b
    eor  v22.16b, v8.16b, v22.16b
    shl  v31.2d, v23.2d, #27
    eor  x13, x30, x13, ror #35
    bic  x26, x25, x23, ror #42
    bic  v24.16b, v30.16b, v27.16b
    sri  v31.2d, v23.2d, #37
    eor  v24.16b, v11.16b, v24.16b
    bic  x27, x22, x25, ror #36
    bic  x28, x24, x22, ror #54
    eor  v23.16b, v20.16b, v3.16b
    bic  v7.16b, v0.16b, v30.16b
    shl  v20.2d, v23.2d, #15
    bic  x29, x21, x24, ror #6
    bic  x30, x23, x21, ror #54
    eor  v27.16b, v27.16b, v7.16b
    sri  v20.2d, v23.2d, #49
    bic  v7.16b, v8.16b, v0.16b
    eor  x21, x26, x21, ror #32
    eor  x23, x27, x23, ror #14
    eor  v23.16b, v29.16b, v10.16b
    eor  v30.16b, v30.16b, v7.16b
    shl  v29.2d, v23.2d, #56
    eor  x25, x28, x25, ror #26
    eor  x22, x29, x22, ror #60
    bic  v7.16b, v11.16b, v8.16b
    sri  v29.2d, v23.2d, #8
    eor  v0.16b, v0.16b, v7.16b
    eor  x24, x30, x24, ror #60
    bic  x26, x9, x7, ror #61
    bic  v8.16b, v4.16b, v2.16b
    eor  v23.16b, v15.16b, v3.16b
    eor  v8.16b, v31.16b, v8.16b
    bic  x27, x6, x9, ror #54
    bic  x28, x8, x6
    shl  v15.2d, v23.2d, #62
    bic  v11.16b, v20.16b, v4.16b
    sri  v15.2d, v23.2d, #2
    bic  x29, x5, x8, ror #24
    bic  x30, x7, x5, ror #53
    eor  v11.16b, v2.16b, v11.16b
    eor  v23.16b, v18.16b, v10.16b
    bic  v7.16b, v29.16b, v20.16b
    eor  x5, x26, x5, ror #50
    eor  x7, x27, x7, ror #51
    shl  v18.2d, v23.2d, #55
    eor  v4.16b, v4.16b, v7.16b
    sri  v18.2d, v23.2d, #9
    eor  x9, x28, x9, ror #54
    eor  x6, x29, x6, ror #24
    bic  v7.16b, v31.16b, v29.16b
    eor  v23.16b, v5.16b, v19.16b
    eor  v20.16b, v20.16b, v7.16b
    eor  x8, x30, x8, ror #13
    bic  x26, x20, x17, ror #37
    shl  v5.2d, v23.2d, #39
    bic  v7.16b, v2.16b, v31.16b
    sri  v5.2d, v23.2d, #25
    bic  x27, x16, x20, ror #46
    bic  x28, x19, x16, ror #48
    eor  v29.16b, v29.16b, v7.16b
    bic  v31.16b, v5.16b, v18.16b
    eor  v31.16b, v15.16b, v31.16b
    bic  x29, x15, x19, ror #45
    bic  x30, x17, x15, ror #16
    bic  v2.16b, v26.16b, v5.16b
    eor  v2.16b, v18.16b, v2.16b
    bic  v7.16b, v25.16b, v26.16b
    eor  x15, x26, x15, ror #53
    eor  x17, x27, x17, ror #19
    eor  v5.16b, v5.16b, v7.16b
    bic  v7.16b, v15.16b, v25.16b
    eor  v26.16b, v26.16b, v7.16b
    eor  x20, x28, x20, ror #30
    eor  x16, x29, x16, ror #29
    bic  v7.16b, v18.16b, v15.16b
    eor  v25.16b, v25.16b, v7.16b
    eor  x19, x30, x19, ror #61
    ldr  x26, [sp, #168]
    ld1r {v15.2d}, [x26], #8
    eor  v13.16b, v13.16b, v15.16b
    str  x26, [sp, #168]
    /* Round 6 */
    eor  v15.16b, v16.16b, v6.16b
    eor  v10.16b, v28.16b, v21.16b
    eor  v15.16b, v15.16b, v24.16b
    eor  x26, x10, x21, ror #11
    eor  x27, x2, x12, ror #48
    eor  v10.16b, v10.16b, v0.16b
    eor  v15.16b, v15.16b, v11.16b
    eor  v10.16b, v10.16b, v29.16b
    eor  x28, x4, x14, ror #29
    eor  x29, x1, x11, ror #5
    eor  v15.16b, v15.16b, v2.16b
    eor  v10.16b, v10.16b, v25.16b
    eor  v23.16b, v1.16b, v9.16b
    eor  x30, x3, x13, ror #27
    eor  x26, x26, x5, ror #34
    shl  v7.2d, v15.2d, #1
    eor  v19.16b, v14.16b, v17.16b
    sri  v7.2d, v15.2d, #63
    eor  x27, x27, x23, ror #24
    eor  x28, x28, x25, ror #16
    eor  v23.16b, v23.16b, v27.16b
    eor  v7.16b, v7.16b, v10.16b
    eor  v19.16b, v19.16b, v30.16b
    eor  x29, x29, x22, ror #40
    eor  x30, x30, x24, ror #53
    eor  v23.16b, v23.16b, v4.16b
    eor  v19.16b, v19.16b, v20.16b
    eor  v23.16b, v23.16b, v5.16b
    eor  x26, x26, x15, ror #8
    eor  x27, x27, x7, ror #29
    eor  v19.16b, v19.16b, v26.16b
    eor  v18.16b, v12.16b, v22.16b
    shl  v3.2d, v10.2d, #1
    eor  x28, x28, x9, ror #11
    eor  x29, x29, x6, ror #17
    eor  v18.16b, v18.16b, v8.16b
    sri  v3.2d, v10.2d, #63
    eor  v18.16b, v18.16b, v31.16b
    eor  x30, x30, x8, ror #31
    eor  x26, x26, x0, ror #16
    eor  v3.16b, v3.16b, v23.16b
    eor  v18.16b, v18.16b, v13.16b
    shl  v10.2d, v23.2d, #1
    eor  x27, x27, x17, ror #11
    eor  x28, x28, x20, ror #9
    eor  v13.16b, v13.16b, v7.16b
    sri  v10.2d, v23.2d, #63
    eor  v10.16b, v10.16b, v18.16b
    eor  x29, x29, x16, ror #58
    eor  x30, x30, x19, ror #45
    shl  v23.2d, v18.2d, #1
    sri  v23.2d, v18.2d, #63
    eor  v23.16b, v23.16b, v19.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #14
    shl  v18.2d, v19.2d, #1
    sri  v18.2d, v19.2d, #63
    eor  v18.16b, v18.16b, v15.16b
    eor  x0, x26, x0, ror #16
    eor  x10, x26, x10
    eor  v15.16b, v12.16b, v7.16b
    shl  v12.2d, v15.2d, #36
    sri  v12.2d, v15.2d, #28
    eor  x21, x26, x21, ror #11
    eor  x5, x26, x5, ror #34
    eor  v15.16b, v22.16b, v7.16b
    shl  v22.2d, v15.2d, #3
    sri  v22.2d, v15.2d, #61
    eor  x15, x26, x15, ror #8
    eor  x26, x27, x29, ror #51
    eor  v15.16b, v8.16b, v7.16b
    shl  v8.2d, v15.2d, #41
    sri  v8.2d, v15.2d, #23
    ldr  x27, [sp, #176]
    eor  x4, x26, x4, ror #18
    eor  v15.16b, v31.16b, v7.16b
    shl  v31.2d, v15.2d, #18
    sri  v31.2d, v15.2d, #46
    eor  x14, x26, x14, ror #47
    eor  x25, x26, x25, ror #34
    eor  v15.16b, v16.16b, v10.16b
    shl  v16.2d, v15.2d, #1
    sri  v16.2d, v15.2d, #63
    eor  x9, x26, x9, ror #29
    eor  x20, x26, x20, ror #27
    eor  v15.16b, v6.16b, v10.16b
    shl  v6.2d, v15.2d, #44
    sri  v6.2d, v15.2d, #20
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  v15.16b, v24.16b, v10.16b
    shl  v24.2d, v15.2d, #10
    sri  v24.2d, v15.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x2, x26, x2, ror #15
    eor  v15.16b, v11.16b, v10.16b
    shl  v11.2d, v15.2d, #45
    sri  v11.2d, v15.2d, #19
    eor  x3, x29, x3, ror #61
    eor  x1, x30, x1, ror #34
    eor  v15.16b, v2.16b, v10.16b
    shl  v2.2d, v15.2d, #2
    sri  v2.2d, v15.2d, #62
    eor  x12, x26, x12, ror #63
    eor  x13, x29, x13, ror #24
    eor  v15.16b, v27.16b, v18.16b
    shl  v27.2d, v15.2d, #43
    sri  v27.2d, v15.2d, #21
    eor  x11, x30, x11, ror #39
    eor  x23, x26, x23, ror #39
    eor  v15.16b, v20.16b, v3.16b
    shl  v20.2d, v15.2d, #21
    sri  v20.2d, v15.2d, #43
    eor  x24, x29, x24, ror #50
    eor  x22, x30, x22, ror #10
    eor  v15.16b, v25.16b, v23.16b
    shl  v25.2d, v15.2d, #14
    sri  v25.2d, v15.2d, #50
    eor  x7, x26, x7, ror #44
    eor  x8, x29, x8, ror #28
    bic  v19.16b, v27.16b, v6.16b
    eor  v15.16b, v14.16b, v3.16b
    eor  v19.16b, v13.16b, v19.16b
    eor  x6, x30, x6, ror #51
    eor  x17, x26, x17, ror #26
    shl  v14.2d, v15.2d, #28
    bic  v7.16b, v20.16b, v27.16b
    sri  v14.2d, v15.2d, #36
    eor  x19, x29, x19, ror #42
    eor  x16, x30, x16, ror #28
    eor  v7.16b, v6.16b, v7.16b
    eor  v15.16b, v21.16b, v23.16b
    bic  v10.16b, v25.16b, v20.16b
    bic  x26, x25, x12, ror #48
    bic  x27, x6, x25, ror #24
    shl  v21.2d, v15.2d, #20
    eor  v27.16b, v27.16b, v10.16b
    sri  v21.2d, v15.2d, #44
    bic  x28, x19, x6, ror #23
    bic  x29, x0, x19, ror #53
    bic  v10.16b, v13.16b, v25.16b
    eor  v15.16b, v5.16b, v18.16b
    eor  v20.16b, v20.16b, v10.16b
    bic  x30, x12, x0, ror #44
    eor  x0, x26, x0, ror #28
    shl  v5.2d, v15.2d, #61
    bic  v10.16b, v6.16b, v13.16b
    sri  v5.2d, v15.2d, #3
    eor  x12, x27, x12, ror #8
    eor  x25, x28, x25, ror #47
    eor  v25.16b, v25.16b, v10.16b
    bic  v13.16b, v22.16b, v21.16b
    eor  v15.16b, v9.16b, v18.16b
    eor  x6, x29, x6, ror #12
    eor  x19, x30, x19, ror #33
    eor  v13.16b, v14.16b, v13.16b
    shl  v9.2d, v15.2d, #6
    bic  v6.16b, v11.16b, v22.16b
    movz x26, #0x8081
    movk x26, #0x8000, lsl #16
    sri  v9.2d, v15.2d, #58
    eor  v6.16b, v21.16b, v6.16b
    eor  v15.16b, v30.16b, v3.16b
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #41
    bic  v10.16b, v5.16b, v11.16b
    shl  v30.2d, v15.2d, #25
    eor  v22.16b, v22.16b, v10.16b
    bic  x26, x21, x13, ror #50
    bic  x27, x7, x21, ror #42
    sri  v30.2d, v15.2d, #39
    bic  v10.16b, v14.16b, v5.16b
    eor  v15.16b, v29.16b, v23.16b
    bic  x28, x20, x7, ror #1
    bic  x29, x1, x20, ror #13
    eor  v11.16b, v11.16b, v10.16b
    shl  v29.2d, v15.2d, #8
    bic  v10.16b, v21.16b, v14.16b
    bic  x30, x13, x1, ror #22
    eor  x1, x26, x1, ror #8
    sri  v29.2d, v15.2d, #56
    eor  v5.16b, v5.16b, v10.16b
    bic  v14.16b, v30.16b, v9.16b
    eor  x13, x27, x13, ror #28
    eor  x21, x28, x21, ror #43
    eor  v15.16b, v28.16b, v23.16b
    eor  v14.16b, v16.16b, v14.16b
    shl  v28.2d, v15.2d, #27
    eor  x7, x29, x7, ror #14
    eor  x20, x30, x20, ror #35
    bic  v21.16b, v29.16b, v30.16b
    sri  v28.2d, v15.2d, #37
    eor  v21.16b, v9.16b, v21.16b
    bic  x26, x22, x14, ror #1
    bic  x27, x8, x22, ror #13
    eor  v15.16b, v4.16b, v18.16b
    bic  v10.16b, v31.16b, v29.16b
    shl  v4.2d, v15.2d, #15
    bic  x28, x15, x8, ror #13
    bic  x29, x2, x15, ror #47
    eor  v30.16b, v30.16b, v10.16b
    sri  v4.2d, v15.2d, #49
    bic  v10.16b, v16.16b, v31.16b
    bic  x30, x14, x2, ror #54
    eor  x2, x26, x2, ror #55
    eor  v15.16b, v26.16b, v3.16b
    eor  v29.16b, v29.16b, v10.16b
    shl  v26.2d, v15.2d, #56
    eor  x14, x27, x14, ror #14
    eor  x22, x28, x22, ror #26
    bic  v10.16b, v9.16b, v16.16b
    sri  v26.2d, v15.2d, #8
    eor  v31.16b, v31.16b, v10.16b
    eor  x8, x29, x8, ror #60
    eor  x15, x30, x15, ror #37
    bic  v16.16b, v24.16b, v12.16b
    eor  v15.16b, v1.16b, v18.16b
    eor  v16.16b, v28.16b, v16.16b
    bic  x26, x23, x10, ror #38
    bic  x27, x9, x23, ror #54
    shl  v1.2d, v15.2d, #62
    bic  v9.16b, v4.16b, v24.16b
    sri  v1.2d, v15.2d, #2
    bic  x28, x16, x9, ror #23
    bic  x29, x3, x16, ror #1
    eor  v9.16b, v12.16b, v9.16b
    eor  v15.16b, v17.16b, v3.16b
    bic  v10.16b, v26.16b, v4.16b
    bic  x30, x10, x3, ror #12
    eor  x3, x26, x3, ror #50
    shl  v17.2d, v15.2d, #55
    eor  v24.16b, v24.16b, v10.16b
    sri  v17.2d, v15.2d, #9
    eor  x10, x27, x10, ror #28
    eor  x23, x28, x23, ror #13
    bic  v10.16b, v28.16b, v26.16b
    eor  v15.16b, v0.16b, v23.16b
    eor  v4.16b, v4.16b, v10.16b
    eor  x9, x29, x9, ror #24
    eor  x16, x30, x16, ror #13
    shl  v0.2d, v15.2d, #39
    bic  v10.16b, v12.16b, v28.16b
    sri  v0.2d, v15.2d, #25
    bic  x26, x24, x11, ror #14
    bic  x27, x5, x24, ror #5
    eor  v26.16b, v26.16b, v10.16b
    bic  v28.16b, v0.16b, v17.16b
    eor  v28.16b, v1.16b, v28.16b
    bic  x28, x17, x5, ror #25
    bic  x29, x4, x17, ror #45
    bic  v12.16b, v8.16b, v0.16b
    eor  v12.16b, v17.16b, v12.16b
    bic  v10.16b, v2.16b, v8.16b
    bic  x30, x11, x4, ror #39
    eor  x4, x26, x4, ror #53
    eor  v0.16b, v0.16b, v10.16b
    bic  v10.16b, v1.16b, v2.16b
    eor  v8.16b, v8.16b, v10.16b
    eor  x11, x27, x11, ror #19
    eor  x24, x28, x24, ror #30
    bic  v10.16b, v17.16b, v1.16b
    eor  v2.16b, v2.16b, v10.16b
    eor  x5, x29, x5, ror #6
    eor  x17, x30, x17, ror #20
    ldr  x26, [sp, #168]
    ld1r {v1.2d}, [x26], #8
    eor  v19.16b, v19.16b, v1.16b
    str  x26, [sp, #168]
    /* Round 7 */
    eor  v1.16b, v7.16b, v6.16b
    eor  v3.16b, v25.16b, v5.16b
    eor  v1.16b, v1.16b, v21.16b
    eor  x26, x1, x2, ror #11
    eor  x27, x12, x13, ror #7
    eor  v3.16b, v3.16b, v31.16b
    eor  v1.16b, v1.16b, v9.16b
    eor  v3.16b, v3.16b, v26.16b
    eor  x28, x25, x21, ror #29
    eor  x29, x6, x7, ror #5
    eor  v1.16b, v1.16b, v12.16b
    eor  v3.16b, v3.16b, v2.16b
    eor  v15.16b, v27.16b, v22.16b
    eor  x30, x19, x20, ror #27
    eor  x26, x26, x3, ror #57
    shl  v10.2d, v1.2d, #1
    eor  v23.16b, v20.16b, v11.16b
    sri  v10.2d, v1.2d, #63
    eor  x27, x27, x14, ror #47
    eor  x28, x28, x22, ror #57
    eor  v15.16b, v15.16b, v30.16b
    eor  v10.16b, v10.16b, v3.16b
    eor  v23.16b, v23.16b, v29.16b
    eor  x29, x29, x8, ror #63
    eor  x30, x30, x15, ror #53
    eor  v15.16b, v15.16b, v24.16b
    eor  v23.16b, v23.16b, v4.16b
    eor  v15.16b, v15.16b, v0.16b
    eor  x26, x26, x4, ror #31
    eor  x27, x27, x10, ror #52
    eor  v23.16b, v23.16b, v8.16b
    eor  v17.16b, v13.16b, v14.16b
    shl  v18.2d, v3.2d, #1
    eor  x28, x28, x23, ror #52
    eor  x29, x29, x9, ror #40
    eor  v17.16b, v17.16b, v16.16b
    sri  v18.2d, v3.2d, #63
    eor  v17.16b, v17.16b, v28.16b
    eor  x30, x30, x16, ror #8
    eor  x26, x26, x0, ror #39
    eor  v18.16b, v18.16b, v15.16b
    eor  v17.16b, v17.16b, v19.16b
    shl  v3.2d, v15.2d, #1
    eor  x27, x27, x11, ror #11
    eor  x28, x28, x24, ror #9
    eor  v19.16b, v19.16b, v10.16b
    sri  v3.2d, v15.2d, #63
    eor  v3.16b, v3.16b, v17.16b
    eor  x29, x29, x5, ror #17
    eor  x30, x30, x17, ror #22
    shl  v15.2d, v17.2d, #1
    sri  v15.2d, v17.2d, #63
    eor  v15.16b, v15.16b, v23.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #55
    shl  v17.2d, v23.2d, #1
    sri  v17.2d, v23.2d, #63
    eor  v17.16b, v17.16b, v1.16b
    eor  x0, x26, x0, ror #16
    eor  x1, x26, x1, ror #41
    eor  v1.16b, v13.16b, v10.16b
    shl  v13.2d, v1.2d, #36
    sri  v13.2d, v1.2d, #28
    eor  x2, x26, x2, ror #52
    eor  x3, x26, x3, ror #34
    eor  v1.16b, v14.16b, v10.16b
    shl  v14.2d, v1.2d, #3
    sri  v14.2d, v1.2d, #61
    eor  x4, x26, x4, ror #8
    eor  x26, x27, x29, ror #51
    eor  v1.16b, v16.16b, v10.16b
    shl  v16.2d, v1.2d, #41
    sri  v16.2d, v1.2d, #23
    ldr  x27, [sp, #176]
    eor  x25, x26, x25, ror #41
    eor  v1.16b, v28.16b, v10.16b
    shl  v28.2d, v1.2d, #18
    sri  v28.2d, v1.2d, #46
    eor  x21, x26, x21, ror #6
    eor  x22, x26, x22, ror #34
    eor  v1.16b, v7.16b, v3.16b
    shl  v7.2d, v1.2d, #1
    sri  v7.2d, v1.2d, #63
    eor  x23, x26, x23, ror #29
    eor  x24, x26, x24, ror #50
    eor  v1.16b, v6.16b, v3.16b
    shl  v6.2d, v1.2d, #44
    sri  v6.2d, v1.2d, #20
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  v1.16b, v21.16b, v3.16b
    shl  v21.2d, v1.2d, #10
    sri  v21.2d, v1.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x12, x26, x12, ror #15
    eor  v1.16b, v9.16b, v3.16b
    shl  v9.2d, v1.2d, #45
    sri  v9.2d, v1.2d, #19
    eor  x19, x29, x19, ror #20
    eor  x6, x30, x6, ror #11
    eor  v1.16b, v12.16b, v3.16b
    shl  v12.2d, v1.2d, #2
    sri  v12.2d, v1.2d, #62
    eor  x13, x26, x13, ror #22
    eor  x20, x29, x20, ror #47
    eor  v1.16b, v30.16b, v17.16b
    shl  v30.2d, v1.2d, #43
    sri  v30.2d, v1.2d, #21
    eor  x7, x30, x7, ror #16
    eor  x14, x26, x14, ror #62
    eor  v1.16b, v4.16b, v18.16b
    shl  v4.2d, v1.2d, #21
    sri  v4.2d, v1.2d, #43
    eor  x15, x29, x15, ror #9
    eor  x8, x30, x8, ror #10
    eor  v1.16b, v2.16b, v15.16b
    shl  v2.2d, v1.2d, #14
    sri  v2.2d, v1.2d, #50
    eor  x10, x26, x10, ror #3
    eor  x16, x29, x16, ror #28
    bic  v23.16b, v30.16b, v6.16b
    eor  v1.16b, v20.16b, v18.16b
    eor  v23.16b, v19.16b, v23.16b
    eor  x9, x30, x9, ror #51
    eor  x11, x26, x11, ror #26
    shl  v20.2d, v1.2d, #28
    bic  v10.16b, v4.16b, v30.16b
    sri  v20.2d, v1.2d, #36
    eor  x17, x29, x17, ror #42
    eor  x5, x30, x5, ror #28
    eor  v10.16b, v6.16b, v10.16b
    eor  v1.16b, v5.16b, v15.16b
    bic  v3.16b, v2.16b, v4.16b
    bic  x26, x22, x13, ror #48
    bic  x27, x9, x22, ror #1
    shl  v5.2d, v1.2d, #20
    eor  v30.16b, v30.16b, v3.16b
    sri  v5.2d, v1.2d, #44
    bic  x28, x17, x9, ror #46
    bic  x29, x0, x17, ror #30
    bic  v3.16b, v19.16b, v2.16b
    eor  v1.16b, v0.16b, v17.16b
    eor  v4.16b, v4.16b, v3.16b
    bic  x30, x13, x0, ror #3
    eor  x0, x26, x0, ror #51
    shl  v0.2d, v1.2d, #61
    bic  v3.16b, v6.16b, v19.16b
    sri  v0.2d, v1.2d, #3
    eor  x13, x27, x13, ror #49
    eor  x22, x28, x22, ror #47
    eor  v2.16b, v2.16b, v3.16b
    bic  v19.16b, v14.16b, v5.16b
    eor  v1.16b, v22.16b, v17.16b
    eor  x9, x29, x9, ror #12
    eor  x17, x30, x17, ror #33
    eor  v19.16b, v20.16b, v19.16b
    shl  v22.2d, v1.2d, #6
    bic  v6.16b, v9.16b, v14.16b
    movz x26, #0x8009
    movk x26, #0x8000, lsl #48
    sri  v22.2d, v1.2d, #58
    eor  v6.16b, v5.16b, v6.16b
    eor  v1.16b, v29.16b, v18.16b
    eor  x0, x0, x26, ror #44
    bic  x26, x2, x20, ror #27
    bic  v3.16b, v0.16b, v9.16b
    shl  v29.2d, v1.2d, #25
    eor  v14.16b, v14.16b, v3.16b
    bic  x27, x10, x2, ror #1
    bic  x28, x24, x10, ror #1
    sri  v29.2d, v1.2d, #39
    bic  v3.16b, v20.16b, v0.16b
    eor  v1.16b, v26.16b, v15.16b
    bic  x29, x6, x24, ror #54
    bic  x30, x20, x6, ror #45
    eor  v9.16b, v9.16b, v3.16b
    shl  v26.2d, v1.2d, #8
    bic  v3.16b, v5.16b, v20.16b
    eor  x6, x26, x6, ror #8
    eor  x20, x27, x20, ror #28
    sri  v26.2d, v1.2d, #56
    eor  v0.16b, v0.16b, v3.16b
    bic  v20.16b, v29.16b, v22.16b
    eor  x2, x28, x2, ror #2
    eor  x10, x29, x10, ror #55
    eor  v1.16b, v25.16b, v15.16b
    eor  v20.16b, v7.16b, v20.16b
    shl  v25.2d, v1.2d, #27
    eor  x24, x30, x24, ror #35
    bic  x26, x8, x21, ror #42
    bic  v5.16b, v26.16b, v29.16b
    sri  v25.2d, v1.2d, #37
    eor  v5.16b, v22.16b, v5.16b
    bic  x27, x16, x8, ror #36
    bic  x28, x4, x16, ror #54
    eor  v1.16b, v24.16b, v17.16b
    bic  v3.16b, v28.16b, v26.16b
    shl  v24.2d, v1.2d, #15
    bic  x29, x12, x4, ror #6
    bic  x30, x21, x12, ror #54
    eor  v29.16b, v29.16b, v3.16b
    sri  v24.2d, v1.2d, #49
    bic  v3.16b, v7.16b, v28.16b
    eor  x12, x26, x12, ror #32
    eor  x21, x27, x21, ror #14
    eor  v1.16b, v8.16b, v18.16b
    eor  v26.16b, v26.16b, v3.16b
    shl  v8.2d, v1.2d, #56
    eor  x8, x28, x8, ror #26
    eor  x16, x29, x16, ror #60
    bic  v3.16b, v22.16b, v7.16b
    sri  v8.2d, v1.2d, #8
    eor  v28.16b, v28.16b, v3.16b
    eor  x4, x30, x4, ror #60
    bic  x26, x14, x1, ror #61
    bic  v7.16b, v21.16b, v13.16b
    eor  v1.16b, v27.16b, v17.16b
    eor  v7.16b, v25.16b, v7.16b
    bic  x27, x23, x14, ror #54
    bic  x28, x5, x23
    shl  v27.2d, v1.2d, #62
    bic  v22.16b, v24.16b, v21.16b
    sri  v27.2d, v1.2d, #2
    bic  x29, x19, x5, ror #24
    bic  x30, x1, x19, ror #53
    eor  v22.16b, v13.16b, v22.16b
    eor  v1.16b, v11.16b, v18.16b
    bic  v3.16b, v8.16b, v24.16b
    eor  x19, x26, x19, ror #50
    eor  x1, x27, x1, ror #51
    shl  v11.2d, v1.2d, #55
    eor  v21.16b, v21.16b, v3.16b
    sri  v11.2d, v1.2d, #9
    eor  x14, x28, x14, ror #54
    eor  x23, x29, x23, ror #24
    bic  v3.16b, v25.16b, v8.16b
    eor  v1.16b, v31.16b, v15.16b
    eor  v24.16b, v24.16b, v3.16b
    eor  x5, x30, x5, ror #13
    bic  x26, x15, x7, ror #37
    shl  v31.2d, v1.2d, #39
    bic  v3.16b, v13.16b, v25.16b
    sri  v31.2d, v1.2d, #25
    bic  x27, x3, x15, ror #46
    bic  x28, x11, x3, ror #48
    eor  v8.16b, v8.16b, v3.16b
    bic  v25.16b, v31.16b, v11.16b
    eor  v25.16b, v27.16b, v25.16b
    bic  x29, x25, x11, ror #45
    bic  x30, x7, x25, ror #16
    bic  v13.16b, v16.16b, v31.16b
    eor  v13.16b, v11.16b, v13.16b
    bic  v3.16b, v12.16b, v16.16b
    eor  x25, x26, x25, ror #53
    eor  x7, x27, x7, ror #19
    eor  v31.16b, v31.16b, v3.16b
    bic  v3.16b, v27.16b, v12.16b
    eor  v16.16b, v16.16b, v3.16b
    eor  x15, x28, x15, ror #30
    eor  x3, x29, x3, ror #29
    bic  v3.16b, v11.16b, v27.16b
    eor  v12.16b, v12.16b, v3.16b
    eor  x11, x30, x11, ror #61
    ldr  x26, [sp, #168]
    ld1r {v27.2d}, [x26], #8
    eor  v23.16b, v23.16b, v27.16b
    str  x26, [sp, #168]
    /* Round 8 */
    eor  v27.16b, v10.16b, v6.16b
    eor  v18.16b, v2.16b, v0.16b
    eor  v27.16b, v27.16b, v5.16b
    eor  x26, x6, x12, ror #11
    eor  x27, x13, x20, ror #48
    eor  v18.16b, v18.16b, v28.16b
    eor  v27.16b, v27.16b, v22.16b
    eor  v18.16b, v18.16b, v8.16b
    eor  x28, x22, x2, ror #29
    eor  x29, x9, x10, ror #5
    eor  v27.16b, v27.16b, v13.16b
    eor  v18.16b, v18.16b, v12.16b
    eor  v1.16b, v30.16b, v14.16b
    eor  x30, x17, x24, ror #27
    eor  x26, x26, x19, ror #34
    shl  v3.2d, v27.2d, #1
    eor  v15.16b, v4.16b, v9.16b
    sri  v3.2d, v27.2d, #63
    eor  x27, x27, x21, ror #24
    eor  x28, x28, x8, ror #16
    eor  v1.16b, v1.16b, v29.16b
    eor  v3.16b, v3.16b, v18.16b
    eor  v15.16b, v15.16b, v26.16b
    eor  x29, x29, x16, ror #40
    eor  x30, x30, x4, ror #53
    eor  v1.16b, v1.16b, v21.16b
    eor  v15.16b, v15.16b, v24.16b
    eor  v1.16b, v1.16b, v31.16b
    eor  x26, x26, x25, ror #8
    eor  x27, x27, x1, ror #29
    eor  v15.16b, v15.16b, v16.16b
    eor  v11.16b, v19.16b, v20.16b
    shl  v17.2d, v18.2d, #1
    eor  x28, x28, x14, ror #11
    eor  x29, x29, x23, ror #17
    eor  v11.16b, v11.16b, v7.16b
    sri  v17.2d, v18.2d, #63
    eor  v11.16b, v11.16b, v25.16b
    eor  x30, x30, x5, ror #31
    eor  x26, x26, x0, ror #16
    eor  v17.16b, v17.16b, v1.16b
    eor  v11.16b, v11.16b, v23.16b
    shl  v18.2d, v1.2d, #1
    eor  x27, x27, x7, ror #11
    eor  x28, x28, x15, ror #9
    eor  v23.16b, v23.16b, v3.16b
    sri  v18.2d, v1.2d, #63
    eor  v18.16b, v18.16b, v11.16b
    eor  x29, x29, x3, ror #58
    eor  x30, x30, x11, ror #45
    shl  v1.2d, v11.2d, #1
    sri  v1.2d, v11.2d, #63
    eor  v1.16b, v1.16b, v15.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #14
    shl  v11.2d, v15.2d, #1
    sri  v11.2d, v15.2d, #63
    eor  v11.16b, v11.16b, v27.16b
    eor  x0, x26, x0, ror #16
    eor  x6, x26, x6
    eor  v27.16b, v19.16b, v3.16b
    shl  v19.2d, v27.2d, #36
    sri  v19.2d, v27.2d, #28
    eor  x12, x26, x12, ror #11
    eor  x19, x26, x19, ror #34
    eor  v27.16b, v20.16b, v3.16b
    shl  v20.2d, v27.2d, #3
    sri  v20.2d, v27.2d, #61
    eor  x25, x26, x25, ror #8
    eor  x26, x27, x29, ror #51
    eor  v27.16b, v7.16b, v3.16b
    shl  v7.2d, v27.2d, #41
    sri  v7.2d, v27.2d, #23
    ldr  x27, [sp, #176]
    eor  x22, x26, x22, ror #18
    eor  v27.16b, v25.16b, v3.16b
    shl  v25.2d, v27.2d, #18
    sri  v25.2d, v27.2d, #46
    eor  x2, x26, x2, ror #47
    eor  x8, x26, x8, ror #34
    eor  v27.16b, v10.16b, v18.16b
    shl  v10.2d, v27.2d, #1
    sri  v10.2d, v27.2d, #63
    eor  x14, x26, x14, ror #29
    eor  x15, x26, x15, ror #27
    eor  v27.16b, v6.16b, v18.16b
    shl  v6.2d, v27.2d, #44
    sri  v6.2d, v27.2d, #20
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  v27.16b, v5.16b, v18.16b
    shl  v5.2d, v27.2d, #10
    sri  v5.2d, v27.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x13, x26, x13, ror #15
    eor  v27.16b, v22.16b, v18.16b
    shl  v22.2d, v27.2d, #45
    sri  v22.2d, v27.2d, #19
    eor  x17, x29, x17, ror #61
    eor  x9, x30, x9, ror #34
    eor  v27.16b, v13.16b, v18.16b
    shl  v13.2d, v27.2d, #2
    sri  v13.2d, v27.2d, #62
    eor  x20, x26, x20, ror #63
    eor  x24, x29, x24, ror #24
    eor  v27.16b, v29.16b, v11.16b
    shl  v29.2d, v27.2d, #43
    sri  v29.2d, v27.2d, #21
    eor  x10, x30, x10, ror #39
    eor  x21, x26, x21, ror #39
    eor  v27.16b, v24.16b, v17.16b
    shl  v24.2d, v27.2d, #21
    sri  v24.2d, v27.2d, #43
    eor  x4, x29, x4, ror #50
    eor  x16, x30, x16, ror #10
    eor  v27.16b, v12.16b, v1.16b
    shl  v12.2d, v27.2d, #14
    sri  v12.2d, v27.2d, #50
    eor  x1, x26, x1, ror #44
    eor  x5, x29, x5, ror #28
    bic  v15.16b, v29.16b, v6.16b
    eor  v27.16b, v4.16b, v17.16b
    eor  v15.16b, v23.16b, v15.16b
    eor  x23, x30, x23, ror #51
    eor  x7, x26, x7, ror #26
    shl  v4.2d, v27.2d, #28
    bic  v3.16b, v24.16b, v29.16b
    sri  v4.2d, v27.2d, #36
    eor  x11, x29, x11, ror #42
    eor  x3, x30, x3, ror #28
    eor  v3.16b, v6.16b, v3.16b
    eor  v27.16b, v0.16b, v1.16b
    bic  v18.16b, v12.16b, v24.16b
    bic  x26, x8, x20, ror #48
    bic  x27, x23, x8, ror #24
    shl  v0.2d, v27.2d, #20
    eor  v29.16b, v29.16b, v18.16b
    sri  v0.2d, v27.2d, #44
    bic  x28, x11, x23, ror #23
    bic  x29, x0, x11, ror #53
    bic  v18.16b, v23.16b, v12.16b
    eor  v27.16b, v31.16b, v11.16b
    eor  v24.16b, v24.16b, v18.16b
    bic  x30, x20, x0, ror #44
    eor  x0, x26, x0, ror #28
    shl  v31.2d, v27.2d, #61
    bic  v18.16b, v6.16b, v23.16b
    sri  v31.2d, v27.2d, #3
    eor  x20, x27, x20, ror #8
    eor  x8, x28, x8, ror #47
    eor  v12.16b, v12.16b, v18.16b
    bic  v23.16b, v20.16b, v0.16b
    eor  v27.16b, v14.16b, v11.16b
    eor  x23, x29, x23, ror #12
    eor  x11, x30, x11, ror #33
    eor  v23.16b, v4.16b, v23.16b
    shl  v14.2d, v27.2d, #6
    bic  v6.16b, v22.16b, v20.16b
    movz x26, #0x8a
    eor  x0, x0, x26, ror #24
    sri  v14.2d, v27.2d, #58
    eor  v6.16b, v0.16b, v6.16b
    eor  v27.16b, v26.16b, v17.16b
    bic  x26, x12, x24, ror #50
    bic  x27, x1, x12, ror #42
    bic  v18.16b, v31.16b, v22.16b
    shl  v26.2d, v27.2d, #25
    eor  v20.16b, v20.16b, v18.16b
    bic  x28, x15, x1, ror #1
    bic  x29, x9, x15, ror #13
    sri  v26.2d, v27.2d, #39
    bic  v18.16b, v4.16b, v31.16b
    eor  v27.16b, v8.16b, v1.16b
    bic  x30, x24, x9, ror #22
    eor  x9, x26, x9, ror #8
    eor  v22.16b, v22.16b, v18.16b
    shl  v8.2d, v27.2d, #8
    bic  v18.16b, v0.16b, v4.16b
    eor  x24, x27, x24, ror #28
    eor  x12, x28, x12, ror #43
    sri  v8.2d, v27.2d, #56
    eor  v31.16b, v31.16b, v18.16b
    bic  v4.16b, v26.16b, v14.16b
    eor  x1, x29, x1, ror #14
    eor  x15, x30, x15, ror #35
    eor  v27.16b, v2.16b, v1.16b
    eor  v4.16b, v10.16b, v4.16b
    shl  v2.2d, v27.2d, #27
    bic  x26, x16, x2, ror #1
    bic  x27, x5, x16, ror #13
    bic  v0.16b, v8.16b, v26.16b
    sri  v2.2d, v27.2d, #37
    eor  v0.16b, v14.16b, v0.16b
    bic  x28, x25, x5, ror #13
    bic  x29, x13, x25, ror #47
    eor  v27.16b, v21.16b, v11.16b
    bic  v18.16b, v25.16b, v8.16b
    shl  v21.2d, v27.2d, #15
    bic  x30, x2, x13, ror #54
    eor  x13, x26, x13, ror #55
    eor  v26.16b, v26.16b, v18.16b
    sri  v21.2d, v27.2d, #49
    bic  v18.16b, v10.16b, v25.16b
    eor  x2, x27, x2, ror #14
    eor  x16, x28, x16, ror #26
    eor  v27.16b, v16.16b, v17.16b
    eor  v8.16b, v8.16b, v18.16b
    shl  v16.2d, v27.2d, #56
    eor  x5, x29, x5, ror #60
    eor  x25, x30, x25, ror #37
    bic  v18.16b, v14.16b, v10.16b
    sri  v16.2d, v27.2d, #8
    eor  v25.16b, v25.16b, v18.16b
    bic  x26, x21, x6, ror #38
    bic  x27, x14, x21, ror #54
    bic  v10.16b, v5.16b, v19.16b
    eor  v27.16b, v30.16b, v11.16b
    eor  v10.16b, v2.16b, v10.16b
    bic  x28, x3, x14, ror #23
    bic  x29, x17, x3, ror #1
    shl  v30.2d, v27.2d, #62
    bic  v14.16b, v21.16b, v5.16b
    sri  v30.2d, v27.2d, #2
    bic  x30, x6, x17, ror #12
    eor  x17, x26, x17, ror #50
    eor  v14.16b, v19.16b, v14.16b
    eor  v27.16b, v9.16b, v17.16b
    bic  v18.16b, v16.16b, v21.16b
    eor  x6, x27, x6, ror #28
    eor  x21, x28, x21, ror #13
    shl  v9.2d, v27.2d, #55
    eor  v5.16b, v5.16b, v18.16b
    sri  v9.2d, v27.2d, #9
    eor  x14, x29, x14, ror #24
    eor  x3, x30, x3, ror #13
    bic  v18.16b, v2.16b, v16.16b
    eor  v27.16b, v28.16b, v1.16b
    eor  v21.16b, v21.16b, v18.16b
    bic  x26, x4, x10, ror #14
    bic  x27, x19, x4, ror #5
    shl  v28.2d, v27.2d, #39
    bic  v18.16b, v19.16b, v2.16b
    sri  v28.2d, v27.2d, #25
    bic  x28, x7, x19, ror #25
    bic  x29, x22, x7, ror #45
    eor  v16.16b, v16.16b, v18.16b
    bic  v2.16b, v28.16b, v9.16b
    eor  v2.16b, v30.16b, v2.16b
    bic  x30, x10, x22, ror #39
    eor  x22, x26, x22, ror #53
    bic  v19.16b, v7.16b, v28.16b
    eor  v19.16b, v9.16b, v19.16b
    bic  v18.16b, v13.16b, v7.16b
    eor  x10, x27, x10, ror #19
    eor  x4, x28, x4, ror #30
    eor  v28.16b, v28.16b, v18.16b
    bic  v18.16b, v30.16b, v13.16b
    eor  v7.16b, v7.16b, v18.16b
    eor  x19, x29, x19, ror #6
    eor  x7, x30, x7, ror #20
    bic  v18.16b, v9.16b, v30.16b
    eor  v13.16b, v13.16b, v18.16b
    ldr  x26, [sp, #168]
    ld1r {v30.2d}, [x26], #8
    eor  v15.16b, v15.16b, v30.16b
    str  x26, [sp, #168]
    /* Round 9 */
    eor  v30.16b, v3.16b, v6.16b
    eor  v17.16b, v12.16b, v31.16b
    eor  v30.16b, v30.16b, v0.16b
    eor  x26, x9, x13, ror #11
    eor  x27, x20, x24, ror #7
    eor  v17.16b, v17.16b, v25.16b
    eor  v30.16b, v30.16b, v14.16b
    eor  v17.16b, v17.16b, v16.16b
    eor  x28, x8, x12, ror #29
    eor  x29, x23, x1, ror #5
    eor  v30.16b, v30.16b, v19.16b
    eor  v17.16b, v17.16b, v13.16b
    eor  v27.16b, v29.16b, v20.16b
    eor  x30, x11, x15, ror #27
    eor  x26, x26, x17, ror #57
    shl  v18.2d, v30.2d, #1
    eor  v1.16b, v24.16b, v22.16b
    sri  v18.2d, v30.2d, #63
    eor  x27, x27, x2, ror #47
    eor  x28, x28, x16, ror #57
    eor  v27.16b, v27.16b, v26.16b
    eor  v18.16b, v18.16b, v17.16b
    eor  v1.16b, v1.16b, v8.16b
    eor  x29, x29, x5, ror #63
    eor  x30, x30, x25, ror #53
    eor  v27.16b, v27.16b, v5.16b
    eor  v1.16b, v1.16b, v21.16b
    eor  v27.16b, v27.16b, v28.16b
    eor  x26, x26, x22, ror #31
    eor  x27, x27, x6, ror #52
    eor  v1.16b, v1.16b, v7.16b
    eor  v9.16b, v23.16b, v4.16b
    shl  v11.2d, v17.2d, #1
    eor  x28, x28, x21, ror #52
    eor  x29, x29, x14, ror #40
    eor  v9.16b, v9.16b, v10.16b
    sri  v11.2d, v17.2d, #63
    eor  v9.16b, v9.16b, v2.16b
    eor  x30, x30, x3, ror #8
    eor  x26, x26, x0, ror #39
    eor  v11.16b, v11.16b, v27.16b
    eor  v9.16b, v9.16b, v15.16b
    shl  v17.2d, v27.2d, #1
    eor  x27, x27, x10, ror #11
    eor  x28, x28, x4, ror #9
    eor  v15.16b, v15.16b, v18.16b
    sri  v17.2d, v27.2d, #63
    eor  v17.16b, v17.16b, v9.16b
    eor  x29, x29, x19, ror #17
    eor  x30, x30, x7, ror #22
    shl  v27.2d, v9.2d, #1
    sri  v27.2d, v9.2d, #63
    eor  v27.16b, v27.16b, v1.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #55
    shl  v9.2d, v1.2d, #1
    sri  v9.2d, v1.2d, #63
    eor  v9.16b, v9.16b, v30.16b
    eor  x0, x26, x0, ror #16
    eor  x9, x26, x9, ror #41
    eor  v30.16b, v23.16b, v18.16b
    shl  v23.2d, v30.2d, #36
    sri  v23.2d, v30.2d, #28
    eor  x13, x26, x13, ror #52
    eor  x17, x26, x17, ror #34
    eor  v30.16b, v4.16b, v18.16b
    shl  v4.2d, v30.2d, #3
    sri  v4.2d, v30.2d, #61
    eor  x22, x26, x22, ror #8
    eor  x26, x27, x29, ror #51
    eor  v30.16b, v10.16b, v18.16b
    shl  v10.2d, v30.2d, #41
    sri  v10.2d, v30.2d, #23
    ldr  x27, [sp, #176]
    eor  x8, x26, x8, ror #41
    eor  v30.16b, v2.16b, v18.16b
    shl  v2.2d, v30.2d, #18
    sri  v2.2d, v30.2d, #46
    eor  x12, x26, x12, ror #6
    eor  x16, x26, x16, ror #34
    eor  v30.16b, v3.16b, v17.16b
    shl  v3.2d, v30.2d, #1
    sri  v3.2d, v30.2d, #63
    eor  x21, x26, x21, ror #29
    eor  x4, x26, x4, ror #50
    eor  v30.16b, v6.16b, v17.16b
    shl  v6.2d, v30.2d, #44
    sri  v6.2d, v30.2d, #20
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  v30.16b, v0.16b, v17.16b
    shl  v0.2d, v30.2d, #10
    sri  v0.2d, v30.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x20, x26, x20, ror #15
    eor  v30.16b, v14.16b, v17.16b
    shl  v14.2d, v30.2d, #45
    sri  v14.2d, v30.2d, #19
    eor  x11, x29, x11, ror #20
    eor  x23, x30, x23, ror #11
    eor  v30.16b, v19.16b, v17.16b
    shl  v19.2d, v30.2d, #2
    sri  v19.2d, v30.2d, #62
    eor  x24, x26, x24, ror #22
    eor  x15, x29, x15, ror #47
    eor  v30.16b, v26.16b, v9.16b
    shl  v26.2d, v30.2d, #43
    sri  v26.2d, v30.2d, #21
    eor  x1, x30, x1, ror #16
    eor  x2, x26, x2, ror #62
    eor  v30.16b, v21.16b, v11.16b
    shl  v21.2d, v30.2d, #21
    sri  v21.2d, v30.2d, #43
    eor  x25, x29, x25, ror #9
    eor  x5, x30, x5, ror #10
    eor  v30.16b, v13.16b, v27.16b
    shl  v13.2d, v30.2d, #14
    sri  v13.2d, v30.2d, #50
    eor  x6, x26, x6, ror #3
    eor  x3, x29, x3, ror #28
    bic  v1.16b, v26.16b, v6.16b
    eor  v30.16b, v24.16b, v11.16b
    eor  v1.16b, v15.16b, v1.16b
    eor  x14, x30, x14, ror #51
    eor  x10, x26, x10, ror #26
    shl  v24.2d, v30.2d, #28
    bic  v18.16b, v21.16b, v26.16b
    sri  v24.2d, v30.2d, #36
    eor  x7, x29, x7, ror #42
    eor  x19, x30, x19, ror #28
    eor  v18.16b, v6.16b, v18.16b
    eor  v30.16b, v31.16b, v27.16b
    bic  v17.16b, v13.16b, v21.16b
    bic  x26, x16, x24, ror #48
    bic  x27, x14, x16, ror #1
    shl  v31.2d, v30.2d, #20
    eor  v26.16b, v26.16b, v17.16b
    sri  v31.2d, v30.2d, #44
    bic  x28, x7, x14, ror #46
    bic  x29, x0, x7, ror #30
    bic  v17.16b, v15.16b, v13.16b
    eor  v30.16b, v28.16b, v9.16b
    eor  v21.16b, v21.16b, v17.16b
    bic  x30, x24, x0, ror #3
    eor  x0, x26, x0, ror #51
    shl  v28.2d, v30.2d, #61
    bic  v17.16b, v6.16b, v15.16b
    sri  v28.2d, v30.2d, #3
    eor  x24, x27, x24, ror #49
    eor  x16, x28, x16, ror #47
    eor  v13.16b, v13.16b, v17.16b
    bic  v15.16b, v4.16b, v31.16b
    eor  v30.16b, v20.16b, v9.16b
    eor  x14, x29, x14, ror #12
    eor  x7, x30, x7, ror #33
    eor  v15.16b, v24.16b, v15.16b
    shl  v20.2d, v30.2d, #6
    bic  v6.16b, v14.16b, v4.16b
    movz x26, #0x88
    eor  x0, x0, x26, ror #27
    sri  v20.2d, v30.2d, #58
    eor  v6.16b, v31.16b, v6.16b
    eor  v30.16b, v8.16b, v11.16b
    bic  x26, x13, x15, ror #27
    bic  x27, x6, x13, ror #1
    bic  v17.16b, v28.16b, v14.16b
    shl  v8.2d, v30.2d, #25
    eor  v4.16b, v4.16b, v17.16b
    bic  x28, x4, x6, ror #1
    bic  x29, x23, x4, ror #54
    sri  v8.2d, v30.2d, #39
    bic  v17.16b, v24.16b, v28.16b
    eor  v30.16b, v16.16b, v27.16b
    bic  x30, x15, x23, ror #45
    eor  x23, x26, x23, ror #8
    eor  v14.16b, v14.16b, v17.16b
    shl  v16.2d, v30.2d, #8
    bic  v17.16b, v31.16b, v24.16b
    eor  x15, x27, x15, ror #28
    eor  x13, x28, x13, ror #2
    sri  v16.2d, v30.2d, #56
    eor  v28.16b, v28.16b, v17.16b
    bic  v24.16b, v8.16b, v20.16b
    eor  x6, x29, x6, ror #55
    eor  x4, x30, x4, ror #35
    eor  v30.16b, v12.16b, v27.16b
    eor  v24.16b, v3.16b, v24.16b
    shl  v12.2d, v30.2d, #27
    bic  x26, x5, x12, ror #42
    bic  x27, x3, x5, ror #36
    bic  v31.16b, v16.16b, v8.16b
    sri  v12.2d, v30.2d, #37
    eor  v31.16b, v20.16b, v31.16b
    bic  x28, x22, x3, ror #54
    bic  x29, x20, x22, ror #6
    eor  v30.16b, v5.16b, v9.16b
    bic  v17.16b, v2.16b, v16.16b
    shl  v5.2d, v30.2d, #15
    bic  x30, x12, x20, ror #54
    eor  x20, x26, x20, ror #32
    eor  v8.16b, v8.16b, v17.16b
    sri  v5.2d, v30.2d, #49
    bic  v17.16b, v3.16b, v2.16b
    eor  x12, x27, x12, ror #14
    eor  x5, x28, x5, ror #26
    eor  v30.16b, v7.16b, v11.16b
    eor  v16.16b, v16.16b, v17.16b
    shl  v7.2d, v30.2d, #56
    eor  x3, x29, x3, ror #60
    eor  x22, x30, x22, ror #60
    bic  v17.16b, v20.16b, v3.16b
    sri  v7.2d, v30.2d, #8
    eor  v2.16b, v2.16b, v17.16b
    bic  x26, x2, x9, ror #61
    bic  x27, x21, x2, ror #54
    bic  v3.16b, v0.16b, v23.16b
    eor  v30.16b, v29.16b, v9.16b
    eor  v3.16b, v12.16b, v3.16b
    bic  x28, x19, x21
    bic  x29, x11, x19, ror #24
    shl  v29.2d, v30.2d, #62
    bic  v20.16b, v5.16b, v0.16b
    sri  v29.2d, v30.2d, #2
    bic  x30, x9, x11, ror #53
    eor  x11, x26, x11, ror #50
    eor  v20.16b, v23.16b, v20.16b
    eor  v30.16b, v22.16b, v11.16b
    bic  v17.16b, v7.16b, v5.16b
    eor  x9, x27, x9, ror #51
    eor  x2, x28, x2, ror #54
    shl  v22.2d, v30.2d, #55
    eor  v0.16b, v0.16b, v17.16b
    sri  v22.2d, v30.2d, #9
    eor  x21, x29, x21, ror #24
    eor  x19, x30, x19, ror #13
    bic  v17.16b, v12.16b, v7.16b
    eor  v30.16b, v25.16b, v27.16b
    eor  v5.16b, v5.16b, v17.16b
    bic  x26, x25, x1, ror #37
    bic  x27, x17, x25, ror #46
    shl  v25.2d, v30.2d, #39
    bic  v17.16b, v23.16b, v12.16b
    sri  v25.2d, v30.2d, #25
    bic  x28, x10, x17, ror #48
    bic  x29, x8, x10, ror #45
    eor  v7.16b, v7.16b, v17.16b
    bic  v12.16b, v25.16b, v22.16b
    eor  v12.16b, v29.16b, v12.16b
    bic  x30, x1, x8, ror #16
    eor  x8, x26, x8, ror #53
    bic  v23.16b, v10.16b, v25.16b
    eor  v23.16b, v22.16b, v23.16b
    bic  v17.16b, v19.16b, v10.16b
    eor  x1, x27, x1, ror #19
    eor  x25, x28, x25, ror #30
    eor  v25.16b, v25.16b, v17.16b
    bic  v17.16b, v29.16b, v19.16b
    eor  v10.16b, v10.16b, v17.16b
    eor  x17, x29, x17, ror #29
    eor  x10, x30, x10, ror #61
    bic  v17.16b, v22.16b, v29.16b
    eor  v19.16b, v19.16b, v17.16b
    ldr  x26, [sp, #168]
    ld1r {v29.2d}, [x26], #8
    eor  v1.16b, v1.16b, v29.16b
    str  x26, [sp, #168]
    /* Round 10 */
    eor  v29.16b, v18.16b, v6.16b
    eor  v11.16b, v13.16b, v28.16b
    eor  v29.16b, v29.16b, v31.16b
    eor  x26, x23, x20, ror #11
    eor  x27, x24, x15, ror #48
    eor  v11.16b, v11.16b, v2.16b
    eor  v29.16b, v29.16b, v20.16b
    eor  v11.16b, v11.16b, v7.16b
    eor  x28, x16, x13, ror #29
    eor  x29, x14, x6, ror #5
    eor  v29.16b, v29.16b, v23.16b
    eor  v11.16b, v11.16b, v19.16b
    eor  v30.16b, v26.16b, v4.16b
    eor  x30, x7, x4, ror #27
    eor  x26, x26, x11, ror #34
    shl  v17.2d, v29.2d, #1
    eor  v27.16b, v21.16b, v14.16b
    sri  v17.2d, v29.2d, #63
    eor  x27, x27, x12, ror #24
    eor  x28, x28, x5, ror #16
    eor  v30.16b, v30.16b, v8.16b
    eor  v17.16b, v17.16b, v11.16b
    eor  v27.16b, v27.16b, v16.16b
    eor  x29, x29, x3, ror #40
    eor  x30, x30, x22, ror #53
    eor  v30.16b, v30.16b, v0.16b
    eor  v27.16b, v27.16b, v5.16b
    eor  v30.16b, v30.16b, v25.16b
    eor  x26, x26, x8, ror #8
    eor  x27, x27, x9, ror #29
    eor  v27.16b, v27.16b, v10.16b
    eor  v22.16b, v15.16b, v24.16b
    shl  v9.2d, v11.2d, #1
    eor  x28, x28, x2, ror #11
    eor  x29, x29, x21, ror #17
    eor  v22.16b, v22.16b, v3.16b
    sri  v9.2d, v11.2d, #63
    eor  v22.16b, v22.16b, v12.16b
    eor  x30, x30, x19, ror #31
    eor  x26, x26, x0, ror #16
    eor  v9.16b, v9.16b, v30.16b
    eor  v22.16b, v22.16b, v1.16b
    shl  v11.2d, v30.2d, #1
    eor  x27, x27, x1, ror #11
    eor  x28, x28, x25, ror #9
    eor  v1.16b, v1.16b, v17.16b
    sri  v11.2d, v30.2d, #63
    eor  v11.16b, v11.16b, v22.16b
    eor  x29, x29, x17, ror #58
    eor  x30, x30, x10, ror #45
    shl  v30.2d, v22.2d, #1
    sri  v30.2d, v22.2d, #63
    eor  v30.16b, v30.16b, v27.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #14
    shl  v22.2d, v27.2d, #1
    sri  v22.2d, v27.2d, #63
    eor  v22.16b, v22.16b, v29.16b
    eor  x0, x26, x0, ror #16
    eor  x23, x26, x23
    eor  v29.16b, v15.16b, v17.16b
    shl  v15.2d, v29.2d, #36
    sri  v15.2d, v29.2d, #28
    eor  x20, x26, x20, ror #11
    eor  x11, x26, x11, ror #34
    eor  v29.16b, v24.16b, v17.16b
    shl  v24.2d, v29.2d, #3
    sri  v24.2d, v29.2d, #61
    eor  x8, x26, x8, ror #8
    eor  x26, x27, x29, ror #51
    eor  v29.16b, v3.16b, v17.16b
    shl  v3.2d, v29.2d, #41
    sri  v3.2d, v29.2d, #23
    ldr  x27, [sp, #176]
    eor  x16, x26, x16, ror #18
    eor  v29.16b, v12.16b, v17.16b
    shl  v12.2d, v29.2d, #18
    sri  v12.2d, v29.2d, #46
    eor  x13, x26, x13, ror #47
    eor  x5, x26, x5, ror #34
    eor  v29.16b, v18.16b, v11.16b
    shl  v18.2d, v29.2d, #1
    sri  v18.2d, v29.2d, #63
    eor  x2, x26, x2, ror #29
    eor  x25, x26, x25, ror #27
    eor  v29.16b, v6.16b, v11.16b
    shl  v6.2d, v29.2d, #44
    sri  v6.2d, v29.2d, #20
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  v29.16b, v31.16b, v11.16b
    shl  v31.2d, v29.2d, #10
    sri  v31.2d, v29.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x24, x26, x24, ror #15
    eor  v29.16b, v20.16b, v11.16b
    shl  v20.2d, v29.2d, #45
    sri  v20.2d, v29.2d, #19
    eor  x7, x29, x7, ror #61
    eor  x14, x30, x14, ror #34
    eor  v29.16b, v23.16b, v11.16b
    shl  v23.2d, v29.2d, #2
    sri  v23.2d, v29.2d, #62
    eor  x15, x26, x15, ror #63
    eor  x4, x29, x4, ror #24
    eor  v29.16b, v8.16b, v22.16b
    shl  v8.2d, v29.2d, #43
    sri  v8.2d, v29.2d, #21
    eor  x6, x30, x6, ror #39
    eor  x12, x26, x12, ror #39
    eor  v29.16b, v5.16b, v9.16b
    shl  v5.2d, v29.2d, #21
    sri  v5.2d, v29.2d, #43
    eor  x22, x29, x22, ror #50
    eor  x3, x30, x3, ror #10
    eor  v29.16b, v19.16b, v30.16b
    shl  v19.2d, v29.2d, #14
    sri  v19.2d, v29.2d, #50
    eor  x9, x26, x9, ror #44
    eor  x19, x29, x19, ror #28
    bic  v27.16b, v8.16b, v6.16b
    eor  v29.16b, v21.16b, v9.16b
    eor  v27.16b, v1.16b, v27.16b
    eor  x21, x30, x21, ror #51
    eor  x1, x26, x1, ror #26
    shl  v21.2d, v29.2d, #28
    bic  v17.16b, v5.16b, v8.16b
    sri  v21.2d, v29.2d, #36
    eor  x10, x29, x10, ror #42
    eor  x17, x30, x17, ror #28
    eor  v17.16b, v6.16b, v17.16b
    eor  v29.16b, v28.16b, v30.16b
    bic  v11.16b, v19.16b, v5.16b
    bic  x26, x5, x15, ror #48
    bic  x27, x21, x5, ror #24
    shl  v28.2d, v29.2d, #20
    eor  v8.16b, v8.16b, v11.16b
    sri  v28.2d, v29.2d, #44
    bic  x28, x10, x21, ror #23
    bic  x29, x0, x10, ror #53
    bic  v11.16b, v1.16b, v19.16b
    eor  v29.16b, v25.16b, v22.16b
    eor  v5.16b, v5.16b, v11.16b
    bic  x30, x15, x0, ror #44
    eor  x0, x26, x0, ror #28
    shl  v25.2d, v29.2d, #61
    bic  v11.16b, v6.16b, v1.16b
    sri  v25.2d, v29.2d, #3
    eor  x15, x27, x15, ror #8
    eor  x5, x28, x5, ror #47
    eor  v19.16b, v19.16b, v11.16b
    bic  v1.16b, v24.16b, v28.16b
    eor  v29.16b, v4.16b, v22.16b
    eor  x21, x29, x21, ror #12
    eor  x10, x30, x10, ror #33
    eor  v1.16b, v21.16b, v1.16b
    shl  v4.2d, v29.2d, #6
    bic  v6.16b, v20.16b, v24.16b
    movz x26, #0x8009
    movk x26, #0x8000, lsl #16
    sri  v4.2d, v29.2d, #58
    eor  v6.16b, v28.16b, v6.16b
    eor  v29.16b, v16.16b, v9.16b
    eor  x0, x0, x26, ror #7
    bic  x26, x20, x4, ror #50
    bic  v11.16b, v25.16b, v20.16b
    shl  v16.2d, v29.2d, #25
    eor  v24.16b, v24.16b, v11.16b
    bic  x27, x9, x20, ror #42
    bic  x28, x25, x9, ror #1
    sri  v16.2d, v29.2d, #39
    bic  v11.16b, v21.16b, v25.16b
    eor  v29.16b, v7.16b, v30.16b
    bic  x29, x14, x25, ror #13
    bic  x30, x4, x14, ror #22
    eor  v20.16b, v20.16b, v11.16b
    shl  v7.2d, v29.2d, #8
    bic  v11.16b, v28.16b, v21.16b
    eor  x14, x26, x14, ror #8
    eor  x4, x27, x4, ror #28
    sri  v7.2d, v29.2d, #56
    eor  v25.16b, v25.16b, v11.16b
    bic  v21.16b, v16.16b, v4.16b
    eor  x20, x28, x20, ror #43
    eor  x9, x29, x9, ror #14
    eor  v29.16b, v13.16b, v30.16b
    eor  v21.16b, v18.16b, v21.16b
    shl  v13.2d, v29.2d, #27
    eor  x25, x30, x25, ror #35
    bic  x26, x3, x13, ror #1
    bic  v28.16b, v7.16b, v16.16b
    sri  v13.2d, v29.2d, #37
    eor  v28.16b, v4.16b, v28.16b
    bic  x27, x19, x3, ror #13
    bic  x28, x8, x19, ror #13
    eor  v29.16b, v0.16b, v22.16b
    bic  v11.16b, v12.16b, v7.16b
    shl  v0.2d, v29.2d, #15
    bic  x29, x24, x8, ror #47
    bic  x30, x13, x24, ror #54
    eor  v16.16b, v16.16b, v11.16b
    sri  v0.2d, v29.2d, #49
    bic  v11.16b, v18.16b, v12.16b
    eor  x24, x26, x24, ror #55
    eor  x13, x27, x13, ror #14
    eor  v29.16b, v10.16b, v9.16b
    eor  v7.16b, v7.16b, v11.16b
    shl  v10.2d, v29.2d, #56
    eor  x3, x28, x3, ror #26
    eor  x19, x29, x19, ror #60
    bic  v11.16b, v4.16b, v18.16b
    sri  v10.2d, v29.2d, #8
    eor  v12.16b, v12.16b, v11.16b
    eor  x8, x30, x8, ror #37
    bic  x26, x12, x23, ror #38
    bic  v18.16b, v31.16b, v15.16b
    eor  v29.16b, v26.16b, v22.16b
    eor  v18.16b, v13.16b, v18.16b
    bic  x27, x2, x12, ror #54
    bic  x28, x17, x2, ror #23
    shl  v26.2d, v29.2d, #62
    bic  v4.16b, v0.16b, v31.16b
    sri  v26.2d, v29.2d, #2
    bic  x29, x7, x17, ror #1
    bic  x30, x23, x7, ror #12
    eor  v4.16b, v15.16b, v4.16b
    eor  v29.16b, v14.16b, v9.16b
    bic  v11.16b, v10.16b, v0.16b
    eor  x7, x26, x7, ror #50
    eor  x23, x27, x23, ror #28
    shl  v14.2d, v29.2d, #55
    eor  v31.16b, v31.16b, v11.16b
    sri  v14.2d, v29.2d, #9
    eor  x12, x28, x12, ror #13
    eor  x2, x29, x2, ror #24
    bic  v11.16b, v13.16b, v10.16b
    eor  v29.16b, v2.16b, v30.16b
    eor  v0.16b, v0.16b, v11.16b
    eor  x17, x30, x17, ror #13
    bic  x26, x22, x6, ror #14
    shl  v2.2d, v29.2d, #39
    bic  v11.16b, v15.16b, v13.16b
    sri  v2.2d, v29.2d, #25
    bic  x27, x11, x22, ror #5
    bic  x28, x1, x11, ror #25
    eor  v10.16b, v10.16b, v11.16b
    bic  v13.16b, v2.16b, v14.16b
    eor  v13.16b, v26.16b, v13.16b
    bic  x29, x16, x1, ror #45
    bic  x30, x6, x16, ror #39
    bic  v15.16b, v3.16b, v2.16b
    eor  v15.16b, v14.16b, v15.16b
    bic  v11.16b, v23.16b, v3.16b
    eor  x16, x26, x16, ror #53
    eor  x6, x27, x6, ror #19
    eor  v2.16b, v2.16b, v11.16b
    bic  v11.16b, v26.16b, v23.16b
    eor  v3.16b, v3.16b, v11.16b
    eor  x22, x28, x22, ror #30
    eor  x11, x29, x11, ror #6
    bic  v11.16b, v14.16b, v26.16b
    eor  v23.16b, v23.16b, v11.16b
    eor  x1, x30, x1, ror #20
    ldr  x26, [sp, #168]
    ld1r {v26.2d}, [x26], #8
    eor  v27.16b, v27.16b, v26.16b
    str  x26, [sp, #168]
    /* Round 11 */
    eor  v26.16b, v17.16b, v6.16b
    eor  v9.16b, v19.16b, v25.16b
    eor  v26.16b, v26.16b, v28.16b
    eor  x26, x14, x24, ror #11
    eor  x27, x15, x4, ror #7
    eor  v9.16b, v9.16b, v12.16b
    eor  v26.16b, v26.16b, v4.16b
    eor  v9.16b, v9.16b, v10.16b
    eor  x28, x5, x20, ror #29
    eor  x29, x21, x9, ror #5
    eor  v26.16b, v26.16b, v15.16b
    eor  v9.16b, v9.16b, v23.16b
    eor  v29.16b, v8.16b, v24.16b
    eor  x30, x10, x25, ror #27
    eor  x26, x26, x7, ror #57
    shl  v11.2d, v26.2d, #1
    eor  v30.16b, v5.16b, v20.16b
    sri  v11.2d, v26.2d, #63
    eor  x27, x27, x13, ror #47
    eor  x28, x28, x3, ror #57
    eor  v29.16b, v29.16b, v16.16b
    eor  v11.16b, v11.16b, v9.16b
    eor  v30.16b, v30.16b, v7.16b
    eor  x29, x29, x19, ror #63
    eor  x30, x30, x8, ror #53
    eor  v29.16b, v29.16b, v31.16b
    eor  v30.16b, v30.16b, v0.16b
    eor  v29.16b, v29.16b, v2.16b
    eor  x26, x26, x16, ror #31
    eor  x27, x27, x23, ror #52
    eor  v30.16b, v30.16b, v3.16b
    eor  v14.16b, v1.16b, v21.16b
    shl  v22.2d, v9.2d, #1
    eor  x28, x28, x12, ror #52
    eor  x29, x29, x2, ror #40
    eor  v14.16b, v14.16b, v18.16b
    sri  v22.2d, v9.2d, #63
    eor  v14.16b, v14.16b, v13.16b
    eor  x30, x30, x17, ror #8
    eor  x26, x26, x0, ror #39
    eor  v22.16b, v22.16b, v29.16b
    eor  v14.16b, v14.16b, v27.16b
    shl  v9.2d, v29.2d, #1
    eor  x27, x27, x6, ror #11
    eor  x28, x28, x22, ror #9
    eor  v27.16b, v27.16b, v11.16b
    sri  v9.2d, v29.2d, #63
    eor  v9.16b, v9.16b, v14.16b
    eor  x29, x29, x11, ror #17
    eor  x30, x30, x1, ror #22
    shl  v29.2d, v14.2d, #1
    sri  v29.2d, v14.2d, #63
    eor  v29.16b, v29.16b, v30.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #55
    shl  v14.2d, v30.2d, #1
    sri  v14.2d, v30.2d, #63
    eor  v14.16b, v14.16b, v26.16b
    eor  x0, x26, x0, ror #16
    eor  x14, x26, x14, ror #41
    eor  v26.16b, v1.16b, v11.16b
    shl  v1.2d, v26.2d, #36
    sri  v1.2d, v26.2d, #28
    eor  x24, x26, x24, ror #52
    eor  x7, x26, x7, ror #34
    eor  v26.16b, v21.16b, v11.16b
    shl  v21.2d, v26.2d, #3
    sri  v21.2d, v26.2d, #61
    eor  x16, x26, x16, ror #8
    eor  x26, x27, x29, ror #51
    eor  v26.16b, v18.16b, v11.16b
    shl  v18.2d, v26.2d, #41
    sri  v18.2d, v26.2d, #23
    ldr  x27, [sp, #176]
    eor  x5, x26, x5, ror #41
    eor  v26.16b, v13.16b, v11.16b
    shl  v13.2d, v26.2d, #18
    sri  v13.2d, v26.2d, #46
    eor  x20, x26, x20, ror #6
    eor  x3, x26, x3, ror #34
    eor  v26.16b, v17.16b, v9.16b
    shl  v17.2d, v26.2d, #1
    sri  v17.2d, v26.2d, #63
    eor  x12, x26, x12, ror #29
    eor  x22, x26, x22, ror #50
    eor  v26.16b, v6.16b, v9.16b
    shl  v6.2d, v26.2d, #44
    sri  v6.2d, v26.2d, #20
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  v26.16b, v28.16b, v9.16b
    shl  v28.2d, v26.2d, #10
    sri  v28.2d, v26.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x15, x26, x15, ror #15
    eor  v26.16b, v4.16b, v9.16b
    shl  v4.2d, v26.2d, #45
    sri  v4.2d, v26.2d, #19
    eor  x10, x29, x10, ror #20
    eor  x21, x30, x21, ror #11
    eor  v26.16b, v15.16b, v9.16b
    shl  v15.2d, v26.2d, #2
    sri  v15.2d, v26.2d, #62
    eor  x4, x26, x4, ror #22
    eor  x25, x29, x25, ror #47
    eor  v26.16b, v16.16b, v14.16b
    shl  v16.2d, v26.2d, #43
    sri  v16.2d, v26.2d, #21
    eor  x9, x30, x9, ror #16
    eor  x13, x26, x13, ror #62
    eor  v26.16b, v0.16b, v22.16b
    shl  v0.2d, v26.2d, #21
    sri  v0.2d, v26.2d, #43
    eor  x8, x29, x8, ror #9
    eor  x19, x30, x19, ror #10
    eor  v26.16b, v23.16b, v29.16b
    shl  v23.2d, v26.2d, #14
    sri  v23.2d, v26.2d, #50
    eor  x23, x26, x23, ror #3
    eor  x17, x29, x17, ror #28
    bic  v30.16b, v16.16b, v6.16b
    eor  v26.16b, v5.16b, v22.16b
    eor  v30.16b, v27.16b, v30.16b
    eor  x2, x30, x2, ror #51
    eor  x6, x26, x6, ror #26
    shl  v5.2d, v26.2d, #28
    bic  v11.16b, v0.16b, v16.16b
    sri  v5.2d, v26.2d, #36
    eor  x1, x29, x1, ror #42
    eor  x11, x30, x11, ror #28
    eor  v11.16b, v6.16b, v11.16b
    eor  v26.16b, v25.16b, v29.16b
    bic  v9.16b, v23.16b, v0.16b
    bic  x26, x3, x4, ror #48
    bic  x27, x2, x3, ror #1
    shl  v25.2d, v26.2d, #20
    eor  v16.16b, v16.16b, v9.16b
    sri  v25.2d, v26.2d, #44
    bic  x28, x1, x2, ror #46
    bic  x29, x0, x1, ror #30
    bic  v9.16b, v27.16b, v23.16b
    eor  v26.16b, v2.16b, v14.16b
    eor  v0.16b, v0.16b, v9.16b
    bic  x30, x4, x0, ror #3
    eor  x0, x26, x0, ror #51
    shl  v2.2d, v26.2d, #61
    bic  v9.16b, v6.16b, v27.16b
    sri  v2.2d, v26.2d, #3
    eor  x4, x27, x4, ror #49
    eor  x3, x28, x3, ror #47
    eor  v23.16b, v23.16b, v9.16b
    bic  v27.16b, v21.16b, v25.16b
    eor  v26.16b, v24.16b, v14.16b
    eor  x2, x29, x2, ror #12
    eor  x1, x30, x1, ror #33
    eor  v27.16b, v5.16b, v27.16b
    shl  v24.2d, v26.2d, #6
    bic  v6.16b, v4.16b, v21.16b
    movz x26, #0xa
    movk x26, #0x8000, lsl #16
    sri  v24.2d, v26.2d, #58
    eor  v6.16b, v25.16b, v6.16b
    eor  v26.16b, v7.16b, v22.16b
    eor  x0, x0, x26, ror #10
    bic  x26, x24, x25, ror #27
    bic  v9.16b, v2.16b, v4.16b
    shl  v7.2d, v26.2d, #25
    eor  v21.16b, v21.16b, v9.16b
    bic  x27, x23, x24, ror #1
    bic  x28, x22, x23, ror #1
    sri  v7.2d, v26.2d, #39
    bic  v9.16b, v5.16b, v2.16b
    eor  v26.16b, v10.16b, v29.16b
    bic  x29, x21, x22, ror #54
    bic  x30, x25, x21, ror #45
    eor  v4.16b, v4.16b, v9.16b
    shl  v10.2d, v26.2d, #8
    bic  v9.16b, v25.16b, v5.16b
    eor  x21, x26, x21, ror #8
    eor  x25, x27, x25, ror #28
    sri  v10.2d, v26.2d, #56
    eor  v2.16b, v2.16b, v9.16b
    bic  v5.16b, v7.16b, v24.16b
    eor  x24, x28, x24, ror #2
    eor  x23, x29, x23, ror #55
    eor  v26.16b, v19.16b, v29.16b
    eor  v5.16b, v17.16b, v5.16b
    shl  v19.2d, v26.2d, #27
    eor  x22, x30, x22, ror #35
    bic  x26, x19, x20, ror #42
    bic  v25.16b, v10.16b, v7.16b
    sri  v19.2d, v26.2d, #37
    eor  v25.16b, v24.16b, v25.16b
    bic  x27, x17, x19, ror #36
    bic  x28, x16, x17, ror #54
    eor  v26.16b, v31.16b, v14.16b
    bic  v9.16b, v13.16b, v10.16b
    shl  v31.2d, v26.2d, #15
    bic  x29, x15, x16, ror #6
    bic  x30, x20, x15, ror #54
    eor  v7.16b, v7.16b, v9.16b
    sri  v31.2d, v26.2d, #49
    bic  v9.16b, v17.16b, v13.16b
    eor  x15, x26, x15, ror #32
    eor  x20, x27, x20, ror #14
    eor  v26.16b, v3.16b, v22.16b
    eor  v10.16b, v10.16b, v9.16b
    shl  v3.2d, v26.2d, #56
    eor  x19, x28, x19, ror #26
    eor  x17, x29, x17, ror #60
    bic  v9.16b, v24.16b, v17.16b
    sri  v3.2d, v26.2d, #8
    eor  v13.16b, v13.16b, v9.16b
    eor  x16, x30, x16, ror #60
    bic  x26, x13, x14, ror #61
    bic  v17.16b, v28.16b, v1.16b
    eor  v26.16b, v8.16b, v14.16b
    eor  v17.16b, v19.16b, v17.16b
    bic  x27, x12, x13, ror #54
    bic  x28, x11, x12
    shl  v8.2d, v26.2d, #62
    bic  v24.16b, v31.16b, v28.16b
    sri  v8.2d, v26.2d, #2
    bic  x29, x10, x11, ror #24
    bic  x30, x14, x10, ror #53
    eor  v24.16b, v1.16b, v24.16b
    eor  v26.16b, v20.16b, v22.16b
    bic  v9.16b, v3.16b, v31.16b
    eor  x10, x26, x10, ror #50
    eor  x14, x27, x14, ror #51
    shl  v20.2d, v26.2d, #55
    eor  v28.16b, v28.16b, v9.16b
    sri  v20.2d, v26.2d, #9
    eor  x13, x28, x13, ror #54
    eor  x12, x29, x12, ror #24
    bic  v9.16b, v19.16b, v3.16b
    eor  v26.16b, v12.16b, v29.16b
    eor  v31.16b, v31.16b, v9.16b
    eor  x11, x30, x11, ror #13
    bic  x26, x8, x9, ror #37
    shl  v12.2d, v26.2d, #39
    bic  v9.16b, v1.16b, v19.16b
    sri  v12.2d, v26.2d, #25
    bic  x27, x7, x8, ror #46
    bic  x28, x6, x7, ror #48
    eor  v3.16b, v3.16b, v9.16b
    bic  v19.16b, v12.16b, v20.16b
    eor  v19.16b, v8.16b, v19.16b
    bic  x29, x5, x6, ror #45
    bic  x30, x9, x5, ror #16
    bic  v1.16b, v18.16b, v12.16b
    eor  v1.16b, v20.16b, v1.16b
    bic  v9.16b, v15.16b, v18.16b
    eor  x5, x26, x5, ror #53
    eor  x9, x27, x9, ror #19
    eor  v12.16b, v12.16b, v9.16b
    bic  v9.16b, v8.16b, v15.16b
    eor  v18.16b, v18.16b, v9.16b
    eor  x8, x28, x8, ror #30
    eor  x7, x29, x7, ror #29
    bic  v9.16b, v20.16b, v8.16b
    eor  v15.16b, v15.16b, v9.16b
    eor  x6, x30, x6, ror #61
    ldr  x26, [sp, #168]
    ld1r {v8.2d}, [x26], #8
    eor  v30.16b, v30.16b, v8.16b
    str  x26, [sp, #168]
    /* Round 12 */
    eor  v8.16b, v11.16b, v6.16b
    eor  v22.16b, v23.16b, v2.16b
    eor  v8.16b, v8.16b, v25.16b
    eor  x26, x21, x15, ror #11
    eor  x27, x4, x25, ror #48
    eor  v22.16b, v22.16b, v13.16b
    eor  v8.16b, v8.16b, v24.16b
    eor  v22.16b, v22.16b, v3.16b
    eor  x28, x3, x24, ror #29
    eor  x29, x2, x23, ror #5
    eor  v8.16b, v8.16b, v1.16b
    eor  v22.16b, v22.16b, v15.16b
    eor  v26.16b, v16.16b, v21.16b
    eor  x30, x1, x22, ror #27
    eor  x26, x26, x10, ror #34
    shl  v9.2d, v8.2d, #1
    eor  v29.16b, v0.16b, v4.16b
    sri  v9.2d, v8.2d, #63
    eor  x27, x27, x20, ror #24
    eor  x28, x28, x19, ror #16
    eor  v26.16b, v26.16b, v7.16b
    eor  v9.16b, v9.16b, v22.16b
    eor  v29.16b, v29.16b, v10.16b
    eor  x29, x29, x17, ror #40
    eor  x30, x30, x16, ror #53
    eor  v26.16b, v26.16b, v28.16b
    eor  v29.16b, v29.16b, v31.16b
    eor  v26.16b, v26.16b, v12.16b
    eor  x26, x26, x5, ror #8
    eor  x27, x27, x14, ror #29
    eor  v29.16b, v29.16b, v18.16b
    eor  v20.16b, v27.16b, v5.16b
    shl  v14.2d, v22.2d, #1
    eor  x28, x28, x13, ror #11
    eor  x29, x29, x12, ror #17
    eor  v20.16b, v20.16b, v17.16b
    sri  v14.2d, v22.2d, #63
    eor  v20.16b, v20.16b, v19.16b
    eor  x30, x30, x11, ror #31
    eor  x26, x26, x0, ror #16
    eor  v14.16b, v14.16b, v26.16b
    eor  v20.16b, v20.16b, v30.16b
    shl  v22.2d, v26.2d, #1
    eor  x27, x27, x9, ror #11
    eor  x28, x28, x8, ror #9
    eor  v30.16b, v30.16b, v9.16b
    sri  v22.2d, v26.2d, #63
    eor  v22.16b, v22.16b, v20.16b
    eor  x29, x29, x7, ror #58
    eor  x30, x30, x6, ror #45
    shl  v26.2d, v20.2d, #1
    sri  v26.2d, v20.2d, #63
    eor  v26.16b, v26.16b, v29.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #14
    shl  v20.2d, v29.2d, #1
    sri  v20.2d, v29.2d, #63
    eor  v20.16b, v20.16b, v8.16b
    eor  x0, x26, x0, ror #16
    eor  x21, x26, x21
    eor  v8.16b, v27.16b, v9.16b
    shl  v27.2d, v8.2d, #36
    sri  v27.2d, v8.2d, #28
    eor  x15, x26, x15, ror #11
    eor  x10, x26, x10, ror #34
    eor  v8.16b, v5.16b, v9.16b
    shl  v5.2d, v8.2d, #3
    sri  v5.2d, v8.2d, #61
    eor  x5, x26, x5, ror #8
    eor  x26, x27, x29, ror #51
    eor  v8.16b, v17.16b, v9.16b
    shl  v17.2d, v8.2d, #41
    sri  v17.2d, v8.2d, #23
    ldr  x27, [sp, #176]
    eor  x3, x26, x3, ror #18
    eor  v8.16b, v19.16b, v9.16b
    shl  v19.2d, v8.2d, #18
    sri  v19.2d, v8.2d, #46
    eor  x24, x26, x24, ror #47
    eor  x19, x26, x19, ror #34
    eor  v8.16b, v11.16b, v22.16b
    shl  v11.2d, v8.2d, #1
    sri  v11.2d, v8.2d, #63
    eor  x13, x26, x13, ror #29
    eor  x8, x26, x8, ror #27
    eor  v8.16b, v6.16b, v22.16b
    shl  v6.2d, v8.2d, #44
    sri  v6.2d, v8.2d, #20
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  v8.16b, v25.16b, v22.16b
    shl  v25.2d, v8.2d, #10
    sri  v25.2d, v8.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x4, x26, x4, ror #15
    eor  v8.16b, v24.16b, v22.16b
    shl  v24.2d, v8.2d, #45
    sri  v24.2d, v8.2d, #19
    eor  x1, x29, x1, ror #61
    eor  x2, x30, x2, ror #34
    eor  v8.16b, v1.16b, v22.16b
    shl  v1.2d, v8.2d, #2
    sri  v1.2d, v8.2d, #62
    eor  x25, x26, x25, ror #63
    eor  x22, x29, x22, ror #24
    eor  v8.16b, v7.16b, v20.16b
    shl  v7.2d, v8.2d, #43
    sri  v7.2d, v8.2d, #21
    eor  x23, x30, x23, ror #39
    eor  x20, x26, x20, ror #39
    eor  v8.16b, v31.16b, v14.16b
    shl  v31.2d, v8.2d, #21
    sri  v31.2d, v8.2d, #43
    eor  x16, x29, x16, ror #50
    eor  x17, x30, x17, ror #10
    eor  v8.16b, v15.16b, v26.16b
    shl  v15.2d, v8.2d, #14
    sri  v15.2d, v8.2d, #50
    eor  x14, x26, x14, ror #44
    eor  x11, x29, x11, ror #28
    bic  v29.16b, v7.16b, v6.16b
    eor  v8.16b, v0.16b, v14.16b
    eor  v29.16b, v30.16b, v29.16b
    eor  x12, x30, x12, ror #51
    eor  x9, x26, x9, ror #26
    shl  v0.2d, v8.2d, #28
    bic  v9.16b, v31.16b, v7.16b
    sri  v0.2d, v8.2d, #36
    eor  x6, x29, x6, ror #42
    eor  x7, x30, x7, ror #28
    eor  v9.16b, v6.16b, v9.16b
    eor  v8.16b, v2.16b, v26.16b
    bic  v22.16b, v15.16b, v31.16b
    bic  x26, x19, x25, ror #48
    bic  x27, x12, x19, ror #24
    shl  v2.2d, v8.2d, #20
    eor  v7.16b, v7.16b, v22.16b
    sri  v2.2d, v8.2d, #44
    bic  x28, x6, x12, ror #23
    bic  x29, x0, x6, ror #53
    bic  v22.16b, v30.16b, v15.16b
    eor  v8.16b, v12.16b, v20.16b
    eor  v31.16b, v31.16b, v22.16b
    bic  x30, x25, x0, ror #44
    eor  x0, x26, x0, ror #28
    shl  v12.2d, v8.2d, #61
    bic  v22.16b, v6.16b, v30.16b
    sri  v12.2d, v8.2d, #3
    eor  x25, x27, x25, ror #8
    eor  x19, x28, x19, ror #47
    eor  v15.16b, v15.16b, v22.16b
    bic  v30.16b, v5.16b, v2.16b
    eor  v8.16b, v21.16b, v20.16b
    eor  x12, x29, x12, ror #12
    eor  x6, x30, x6, ror #33
    eor  v30.16b, v0.16b, v30.16b
    shl  v21.2d, v8.2d, #6
    bic  v6.16b, v24.16b, v5.16b
    movz x26, #0x808b
    movk x26, #0x8000, lsl #16
    sri  v21.2d, v8.2d, #58
    eor  v6.16b, v2.16b, v6.16b
    eor  v8.16b, v10.16b, v14.16b
    eor  x0, x0, x26, ror #54
    bic  x26, x15, x22, ror #50
    bic  v22.16b, v12.16b, v24.16b
    shl  v10.2d, v8.2d, #25
    eor  v5.16b, v5.16b, v22.16b
    bic  x27, x14, x15, ror #42
    bic  x28, x8, x14, ror #1
    sri  v10.2d, v8.2d, #39
    bic  v22.16b, v0.16b, v12.16b
    eor  v8.16b, v3.16b, v26.16b
    bic  x29, x2, x8, ror #13
    bic  x30, x22, x2, ror #22
    eor  v24.16b, v24.16b, v22.16b
    shl  v3.2d, v8.2d, #8
    bic  v22.16b, v2.16b, v0.16b
    eor  x2, x26, x2, ror #8
    eor  x22, x27, x22, ror #28
    sri  v3.2d, v8.2d, #56
    eor  v12.16b, v12.16b, v22.16b
    bic  v0.16b, v10.16b, v21.16b
    eor  x15, x28, x15, ror #43
    eor  x14, x29, x14, ror #14
    eor  v8.16b, v23.16b, v26.16b
    eor  v0.16b, v11.16b, v0.16b
    shl  v23.2d, v8.2d, #27
    eor  x8, x30, x8, ror #35
    bic  x26, x17, x24, ror #1
    bic  v2.16b, v3.16b, v10.16b
    sri  v23.2d, v8.2d, #37
    eor  v2.16b, v21.16b, v2.16b
    bic  x27, x11, x17, ror #13
    bic  x28, x5, x11, ror #13
    eor  v8.16b, v28.16b, v20.16b
    bic  v22.16b, v19.16b, v3.16b
    shl  v28.2d, v8.2d, #15
    bic  x29, x4, x5, ror #47
    bic  x30, x24, x4, ror #54
    eor  v10.16b, v10.16b, v22.16b
    sri  v28.2d, v8.2d, #49
    bic  v22.16b, v11.16b, v19.16b
    eor  x4, x26, x4, ror #55
    eor  x24, x27, x24, ror #14
    eor  v8.16b, v18.16b, v14.16b
    eor  v3.16b, v3.16b, v22.16b
    shl  v18.2d, v8.2d, #56
    eor  x17, x28, x17, ror #26
    eor  x11, x29, x11, ror #60
    bic  v22.16b, v21.16b, v11.16b
    sri  v18.2d, v8.2d, #8
    eor  v19.16b, v19.16b, v22.16b
    eor  x5, x30, x5, ror #37
    bic  x26, x20, x21, ror #38
    bic  v11.16b, v25.16b, v27.16b
    eor  v8.16b, v16.16b, v20.16b
    eor  v11.16b, v23.16b, v11.16b
    bic  x27, x13, x20, ror #54
    bic  x28, x7, x13, ror #23
    shl  v16.2d, v8.2d, #62
    bic  v21.16b, v28.16b, v25.16b
    sri  v16.2d, v8.2d, #2
    bic  x29, x1, x7, ror #1
    bic  x30, x21, x1, ror #12
    eor  v21.16b, v27.16b, v21.16b
    eor  v8.16b, v4.16b, v14.16b
    bic  v22.16b, v18.16b, v28.16b
    eor  x1, x26, x1, ror #50
    eor  x21, x27, x21, ror #28
    shl  v4.2d, v8.2d, #55
    eor  v25.16b, v25.16b, v22.16b
    sri  v4.2d, v8.2d, #9
    eor  x20, x28, x20, ror #13
    eor  x13, x29, x13, ror #24
    bic  v22.16b, v23.16b, v18.16b
    eor  v8.16b, v13.16b, v26.16b
    eor  v28.16b, v28.16b, v22.16b
    eor  x7, x30, x7, ror #13
    bic  x26, x16, x23, ror #14
    shl  v13.2d, v8.2d, #39
    bic  v22.16b, v27.16b, v23.16b
    sri  v13.2d, v8.2d, #25
    bic  x27, x10, x16, ror #5
    bic  x28, x9, x10, ror #25
    eor  v18.16b, v18.16b, v22.16b
    bic  v23.16b, v13.16b, v4.16b
    eor  v23.16b, v16.16b, v23.16b
    bic  x29, x3, x9, ror #45
    bic  x30, x23, x3, ror #39
    bic  v27.16b, v17.16b, v13.16b
    eor  v27.16b, v4.16b, v27.16b
    bic  v22.16b, v1.16b, v17.16b
    eor  x3, x26, x3, ror #53
    eor  x23, x27, x23, ror #19
    eor  v13.16b, v13.16b, v22.16b
    bic  v22.16b, v16.16b, v1.16b
    eor  v17.16b, v17.16b, v22.16b
    eor  x16, x28, x16, ror #30
    eor  x10, x29, x10, ror #6
    bic  v22.16b, v4.16b, v16.16b
    eor  v1.16b, v1.16b, v22.16b
    eor  x9, x30, x9, ror #20
    ldr  x26, [sp, #168]
    ld1r {v16.2d}, [x26], #8
    eor  v29.16b, v29.16b, v16.16b
    str  x26, [sp, #168]
    /* Round 13 */
    eor  v16.16b, v9.16b, v6.16b
    eor  v14.16b, v15.16b, v12.16b
    eor  v16.16b, v16.16b, v2.16b
    eor  x26, x2, x4, ror #11
    eor  x27, x25, x22, ror #7
    eor  v14.16b, v14.16b, v19.16b
    eor  v16.16b, v16.16b, v21.16b
    eor  v14.16b, v14.16b, v18.16b
    eor  x28, x19, x15, ror #29
    eor  x29, x12, x14, ror #5
    eor  v16.16b, v16.16b, v27.16b
    eor  v14.16b, v14.16b, v1.16b
    eor  v8.16b, v7.16b, v5.16b
    eor  x30, x6, x8, ror #27
    eor  x26, x26, x1, ror #57
    shl  v22.2d, v16.2d, #1
    eor  v26.16b, v31.16b, v24.16b
    sri  v22.2d, v16.2d, #63
    eor  x27, x27, x24, ror #47
    eor  x28, x28, x17, ror #57
    eor  v8.16b, v8.16b, v10.16b
    eor  v22.16b, v22.16b, v14.16b
    eor  v26.16b, v26.16b, v3.16b
    eor  x29, x29, x11, ror #63
    eor  x30, x30, x5, ror #53
    eor  v8.16b, v8.16b, v25.16b
    eor  v26.16b, v26.16b, v28.16b
    eor  v8.16b, v8.16b, v13.16b
    eor  x26, x26, x3, ror #31
    eor  x27, x27, x21, ror #52
    eor  v26.16b, v26.16b, v17.16b
    eor  v4.16b, v30.16b, v0.16b
    shl  v20.2d, v14.2d, #1
    eor  x28, x28, x20, ror #52
    eor  x29, x29, x13, ror #40
    eor  v4.16b, v4.16b, v11.16b
    sri  v20.2d, v14.2d, #63
    eor  v4.16b, v4.16b, v23.16b
    eor  x30, x30, x7, ror #8
    eor  x26, x26, x0, ror #39
    eor  v20.16b, v20.16b, v8.16b
    eor  v4.16b, v4.16b, v29.16b
    shl  v14.2d, v8.2d, #1
    eor  x27, x27, x23, ror #11
    eor  x28, x28, x16, ror #9
    eor  v29.16b, v29.16b, v22.16b
    sri  v14.2d, v8.2d, #63
    eor  v14.16b, v14.16b, v4.16b
    eor  x29, x29, x10, ror #17
    eor  x30, x30, x9, ror #22
    shl  v8.2d, v4.2d, #1
    sri  v8.2d, v4.2d, #63
    eor  v8.16b, v8.16b, v26.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #55
    shl  v4.2d, v26.2d, #1
    sri  v4.2d, v26.2d, #63
    eor  v4.16b, v4.16b, v16.16b
    eor  x0, x26, x0, ror #16
    eor  x2, x26, x2, ror #41
    eor  v16.16b, v30.16b, v22.16b
    shl  v30.2d, v16.2d, #36
    sri  v30.2d, v16.2d, #28
    eor  x4, x26, x4, ror #52
    eor  x1, x26, x1, ror #34
    eor  v16.16b, v0.16b, v22.16b
    shl  v0.2d, v16.2d, #3
    sri  v0.2d, v16.2d, #61
    eor  x3, x26, x3, ror #8
    eor  x26, x27, x29, ror #51
    eor  v16.16b, v11.16b, v22.16b
    shl  v11.2d, v16.2d, #41
    sri  v11.2d, v16.2d, #23
    ldr  x27, [sp, #176]
    eor  x19, x26, x19, ror #41
    eor  v16.16b, v23.16b, v22.16b
    shl  v23.2d, v16.2d, #18
    sri  v23.2d, v16.2d, #46
    eor  x15, x26, x15, ror #6
    eor  x17, x26, x17, ror #34
    eor  v16.16b, v9.16b, v14.16b
    shl  v9.2d, v16.2d, #1
    sri  v9.2d, v16.2d, #63
    eor  x20, x26, x20, ror #29
    eor  x16, x26, x16, ror #50
    eor  v16.16b, v6.16b, v14.16b
    shl  v6.2d, v16.2d, #44
    sri  v6.2d, v16.2d, #20
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  v16.16b, v2.16b, v14.16b
    shl  v2.2d, v16.2d, #10
    sri  v2.2d, v16.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x25, x26, x25, ror #15
    eor  v16.16b, v21.16b, v14.16b
    shl  v21.2d, v16.2d, #45
    sri  v21.2d, v16.2d, #19
    eor  x6, x29, x6, ror #20
    eor  x12, x30, x12, ror #11
    eor  v16.16b, v27.16b, v14.16b
    shl  v27.2d, v16.2d, #2
    sri  v27.2d, v16.2d, #62
    eor  x22, x26, x22, ror #22
    eor  x8, x29, x8, ror #47
    eor  v16.16b, v10.16b, v4.16b
    shl  v10.2d, v16.2d, #43
    sri  v10.2d, v16.2d, #21
    eor  x14, x30, x14, ror #16
    eor  x24, x26, x24, ror #62
    eor  v16.16b, v28.16b, v20.16b
    shl  v28.2d, v16.2d, #21
    sri  v28.2d, v16.2d, #43
    eor  x5, x29, x5, ror #9
    eor  x11, x30, x11, ror #10
    eor  v16.16b, v1.16b, v8.16b
    shl  v1.2d, v16.2d, #14
    sri  v1.2d, v16.2d, #50
    eor  x21, x26, x21, ror #3
    eor  x7, x29, x7, ror #28
    bic  v26.16b, v10.16b, v6.16b
    eor  v16.16b, v31.16b, v20.16b
    eor  v26.16b, v29.16b, v26.16b
    eor  x13, x30, x13, ror #51
    eor  x23, x26, x23, ror #26
    shl  v31.2d, v16.2d, #28
    bic  v22.16b, v28.16b, v10.16b
    sri  v31.2d, v16.2d, #36
    eor  x9, x29, x9, ror #42
    eor  x10, x30, x10, ror #28
    eor  v22.16b, v6.16b, v22.16b
    eor  v16.16b, v12.16b, v8.16b
    bic  v14.16b, v1.16b, v28.16b
    bic  x26, x17, x22, ror #48
    bic  x27, x13, x17, ror #1
    shl  v12.2d, v16.2d, #20
    eor  v10.16b, v10.16b, v14.16b
    sri  v12.2d, v16.2d, #44
    bic  x28, x9, x13, ror #46
    bic  x29, x0, x9, ror #30
    bic  v14.16b, v29.16b, v1.16b
    eor  v16.16b, v13.16b, v4.16b
    eor  v28.16b, v28.16b, v14.16b
    bic  x30, x22, x0, ror #3
    eor  x0, x26, x0, ror #51
    shl  v13.2d, v16.2d, #61
    bic  v14.16b, v6.16b, v29.16b
    sri  v13.2d, v16.2d, #3
    eor  x22, x27, x22, ror #49
    eor  x17, x28, x17, ror #47
    eor  v1.16b, v1.16b, v14.16b
    bic  v29.16b, v0.16b, v12.16b
    eor  v16.16b, v5.16b, v4.16b
    eor  x13, x29, x13, ror #12
    eor  x9, x30, x9, ror #33
    eor  v29.16b, v31.16b, v29.16b
    shl  v5.2d, v16.2d, #6
    bic  v6.16b, v21.16b, v0.16b
    movz x26, #0x8b
    movk x26, #0x8000, lsl #48
    sri  v5.2d, v16.2d, #58
    eor  v6.16b, v12.16b, v6.16b
    eor  v16.16b, v3.16b, v20.16b
    eor  x0, x0, x26, ror #57
    bic  x26, x4, x8, ror #27
    bic  v14.16b, v13.16b, v21.16b
    shl  v3.2d, v16.2d, #25
    eor  v0.16b, v0.16b, v14.16b
    bic  x27, x21, x4, ror #1
    bic  x28, x16, x21, ror #1
    sri  v3.2d, v16.2d, #39
    bic  v14.16b, v31.16b, v13.16b
    eor  v16.16b, v18.16b, v8.16b
    bic  x29, x12, x16, ror #54
    bic  x30, x8, x12, ror #45
    eor  v21.16b, v21.16b, v14.16b
    shl  v18.2d, v16.2d, #8
    bic  v14.16b, v12.16b, v31.16b
    eor  x12, x26, x12, ror #8
    eor  x8, x27, x8, ror #28
    sri  v18.2d, v16.2d, #56
    eor  v13.16b, v13.16b, v14.16b
    bic  v31.16b, v3.16b, v5.16b
    eor  x4, x28, x4, ror #2
    eor  x21, x29, x21, ror #55
    eor  v16.16b, v15.16b, v8.16b
    eor  v31.16b, v9.16b, v31.16b
    shl  v15.2d, v16.2d, #27
    eor  x16, x30, x16, ror #35
    bic  x26, x11, x15, ror #42
    bic  v12.16b, v18.16b, v3.16b
    sri  v15.2d, v16.2d, #37
    eor  v12.16b, v5.16b, v12.16b
    bic  x27, x7, x11, ror #36
    bic  x28, x3, x7, ror #54
    eor  v16.16b, v25.16b, v4.16b
    bic  v14.16b, v23.16b, v18.16b
    shl  v25.2d, v16.2d, #15
    bic  x29, x25, x3, ror #6
    bic  x30, x15, x25, ror #54
    eor  v3.16b, v3.16b, v14.16b
    sri  v25.2d, v16.2d, #49
    bic  v14.16b, v9.16b, v23.16b
    eor  x25, x26, x25, ror #32
    eor  x15, x27, x15, ror #14
    eor  v16.16b, v17.16b, v20.16b
    eor  v18.16b, v18.16b, v14.16b
    shl  v17.2d, v16.2d, #56
    eor  x11, x28, x11, ror #26
    eor  x7, x29, x7, ror #60
    bic  v14.16b, v5.16b, v9.16b
    sri  v17.2d, v16.2d, #8
    eor  v23.16b, v23.16b, v14.16b
    eor  x3, x30, x3, ror #60
    bic  x26, x24, x2, ror #61
    bic  v9.16b, v2.16b, v30.16b
    eor  v16.16b, v7.16b, v4.16b
    eor  v9.16b, v15.16b, v9.16b
    bic  x27, x20, x24, ror #54
    bic  x28, x10, x20
    shl  v7.2d, v16.2d, #62
    bic  v5.16b, v25.16b, v2.16b
    sri  v7.2d, v16.2d, #2
    bic  x29, x6, x10, ror #24
    bic  x30, x2, x6, ror #53
    eor  v5.16b, v30.16b, v5.16b
    eor  v16.16b, v24.16b, v20.16b
    bic  v14.16b, v17.16b, v25.16b
    eor  x6, x26, x6, ror #50
    eor  x2, x27, x2, ror #51
    shl  v24.2d, v16.2d, #55
    eor  v2.16b, v2.16b, v14.16b
    sri  v24.2d, v16.2d, #9
    eor  x24, x28, x24, ror #54
    eor  x20, x29, x20, ror #24
    bic  v14.16b, v15.16b, v17.16b
    eor  v16.16b, v19.16b, v8.16b
    eor  v25.16b, v25.16b, v14.16b
    eor  x10, x30, x10, ror #13
    bic  x26, x5, x14, ror #37
    shl  v19.2d, v16.2d, #39
    bic  v14.16b, v30.16b, v15.16b
    sri  v19.2d, v16.2d, #25
    bic  x27, x1, x5, ror #46
    bic  x28, x23, x1, ror #48
    eor  v17.16b, v17.16b, v14.16b
    bic  v15.16b, v19.16b, v24.16b
    eor  v15.16b, v7.16b, v15.16b
    bic  x29, x19, x23, ror #45
    bic  x30, x14, x19, ror #16
    bic  v30.16b, v11.16b, v19.16b
    eor  v30.16b, v24.16b, v30.16b
    bic  v14.16b, v27.16b, v11.16b
    eor  x19, x26, x19, ror #53
    eor  x14, x27, x14, ror #19
    eor  v19.16b, v19.16b, v14.16b
    bic  v14.16b, v7.16b, v27.16b
    eor  v11.16b, v11.16b, v14.16b
    eor  x5, x28, x5, ror #30
    eor  x1, x29, x1, ror #29
    bic  v14.16b, v24.16b, v7.16b
    eor  v27.16b, v27.16b, v14.16b
    eor  x23, x30, x23, ror #61
    ldr  x26, [sp, #168]
    ld1r {v7.2d}, [x26], #8
    eor  v26.16b, v26.16b, v7.16b
    str  x26, [sp, #168]
    /* Round 14 */
    eor  v7.16b, v22.16b, v6.16b
    eor  v20.16b, v1.16b, v13.16b
    eor  v7.16b, v7.16b, v12.16b
    eor  x26, x12, x25, ror #11
    eor  x27, x22, x8, ror #48
    eor  v20.16b, v20.16b, v23.16b
    eor  v7.16b, v7.16b, v5.16b
    eor  v20.16b, v20.16b, v17.16b
    eor  x28, x17, x4, ror #29
    eor  x29, x13, x21, ror #5
    eor  v7.16b, v7.16b, v30.16b
    eor  v20.16b, v20.16b, v27.16b
    eor  v16.16b, v10.16b, v0.16b
    eor  x30, x9, x16, ror #27
    eor  x26, x26, x6, ror #34
    shl  v14.2d, v7.2d, #1
    eor  v8.16b, v28.16b, v21.16b
    sri  v14.2d, v7.2d, #63
    eor  x27, x27, x15, ror #24
    eor  x28, x28, x11, ror #16
    eor  v16.16b, v16.16b, v3.16b
    eor  v14.16b, v14.16b, v20.16b
    eor  v8.16b, v8.16b, v18.16b
    eor  x29, x29, x7, ror #40
    eor  x30, x30, x3, ror #53
    eor  v16.16b, v16.16b, v2.16b
    eor  v8.16b, v8.16b, v25.16b
    eor  v16.16b, v16.16b, v19.16b
    eor  x26, x26, x19, ror #8
    eor  x27, x27, x2, ror #29
    eor  v8.16b, v8.16b, v11.16b
    eor  v24.16b, v29.16b, v31.16b
    shl  v4.2d, v20.2d, #1
    eor  x28, x28, x24, ror #11
    eor  x29, x29, x20, ror #17
    eor  v24.16b, v24.16b, v9.16b
    sri  v4.2d, v20.2d, #63
    eor  v24.16b, v24.16b, v15.16b
    eor  x30, x30, x10, ror #31
    eor  x26, x26, x0, ror #16
    eor  v4.16b, v4.16b, v16.16b
    eor  v24.16b, v24.16b, v26.16b
    shl  v20.2d, v16.2d, #1
    eor  x27, x27, x14, ror #11
    eor  x28, x28, x5, ror #9
    eor  v26.16b, v26.16b, v14.16b
    sri  v20.2d, v16.2d, #63
    eor  v20.16b, v20.16b, v24.16b
    eor  x29, x29, x1, ror #58
    eor  x30, x30, x23, ror #45
    shl  v16.2d, v24.2d, #1
    sri  v16.2d, v24.2d, #63
    eor  v16.16b, v16.16b, v8.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #14
    shl  v24.2d, v8.2d, #1
    sri  v24.2d, v8.2d, #63
    eor  v24.16b, v24.16b, v7.16b
    eor  x0, x26, x0, ror #16
    eor  x12, x26, x12
    eor  v7.16b, v29.16b, v14.16b
    shl  v29.2d, v7.2d, #36
    sri  v29.2d, v7.2d, #28
    eor  x25, x26, x25, ror #11
    eor  x6, x26, x6, ror #34
    eor  v7.16b, v31.16b, v14.16b
    shl  v31.2d, v7.2d, #3
    sri  v31.2d, v7.2d, #61
    eor  x19, x26, x19, ror #8
    eor  x26, x27, x29, ror #51
    eor  v7.16b, v9.16b, v14.16b
    shl  v9.2d, v7.2d, #41
    sri  v9.2d, v7.2d, #23
    ldr  x27, [sp, #176]
    eor  x17, x26, x17, ror #18
    eor  v7.16b, v15.16b, v14.16b
    shl  v15.2d, v7.2d, #18
    sri  v15.2d, v7.2d, #46
    eor  x4, x26, x4, ror #47
    eor  x11, x26, x11, ror #34
    eor  v7.16b, v22.16b, v20.16b
    shl  v22.2d, v7.2d, #1
    sri  v22.2d, v7.2d, #63
    eor  x24, x26, x24, ror #29
    eor  x5, x26, x5, ror #27
    eor  v7.16b, v6.16b, v20.16b
    shl  v6.2d, v7.2d, #44
    sri  v6.2d, v7.2d, #20
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  v7.16b, v12.16b, v20.16b
    shl  v12.2d, v7.2d, #10
    sri  v12.2d, v7.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x22, x26, x22, ror #15
    eor  v7.16b, v5.16b, v20.16b
    shl  v5.2d, v7.2d, #45
    sri  v5.2d, v7.2d, #19
    eor  x9, x29, x9, ror #61
    eor  x13, x30, x13, ror #34
    eor  v7.16b, v30.16b, v20.16b
    shl  v30.2d, v7.2d, #2
    sri  v30.2d, v7.2d, #62
    eor  x8, x26, x8, ror #63
    eor  x16, x29, x16, ror #24
    eor  v7.16b, v3.16b, v24.16b
    shl  v3.2d, v7.2d, #43
    sri  v3.2d, v7.2d, #21
    eor  x21, x30, x21, ror #39
    eor  x15, x26, x15, ror #39
    eor  v7.16b, v25.16b, v4.16b
    shl  v25.2d, v7.2d, #21
    sri  v25.2d, v7.2d, #43
    eor  x3, x29, x3, ror #50
    eor  x7, x30, x7, ror #10
    eor  v7.16b, v27.16b, v16.16b
    shl  v27.2d, v7.2d, #14
    sri  v27.2d, v7.2d, #50
    eor  x2, x26, x2, ror #44
    eor  x10, x29, x10, ror #28
    bic  v8.16b, v3.16b, v6.16b
    eor  v7.16b, v28.16b, v4.16b
    eor  v8.16b, v26.16b, v8.16b
    eor  x20, x30, x20, ror #51
    eor  x14, x26, x14, ror #26
    shl  v28.2d, v7.2d, #28
    bic  v14.16b, v25.16b, v3.16b
    sri  v28.2d, v7.2d, #36
    eor  x23, x29, x23, ror #42
    eor  x1, x30, x1, ror #28
    eor  v14.16b, v6.16b, v14.16b
    eor  v7.16b, v13.16b, v16.16b
    bic  v20.16b, v27.16b, v25.16b
    bic  x26, x11, x8, ror #48
    bic  x27, x20, x11, ror #24
    shl  v13.2d, v7.2d, #20
    eor  v3.16b, v3.16b, v20.16b
    sri  v13.2d, v7.2d, #44
    bic  x28, x23, x20, ror #23
    bic  x29, x0, x23, ror #53
    bic  v20.16b, v26.16b, v27.16b
    eor  v7.16b, v19.16b, v24.16b
    eor  v25.16b, v25.16b, v20.16b
    bic  x30, x8, x0, ror #44
    eor  x0, x26, x0, ror #28
    shl  v19.2d, v7.2d, #61
    bic  v20.16b, v6.16b, v26.16b
    sri  v19.2d, v7.2d, #3
    eor  x8, x27, x8, ror #8
    eor  x11, x28, x11, ror #47
    eor  v27.16b, v27.16b, v20.16b
    bic  v26.16b, v31.16b, v13.16b
    eor  v7.16b, v0.16b, v24.16b
    eor  x20, x29, x20, ror #12
    eor  x23, x30, x23, ror #33
    eor  v26.16b, v28.16b, v26.16b
    shl  v0.2d, v7.2d, #6
    bic  v6.16b, v5.16b, v31.16b
    movz x26, #0x8089
    movk x26, #0x8000, lsl #48
    sri  v0.2d, v7.2d, #58
    eor  v6.16b, v13.16b, v6.16b
    eor  v7.16b, v18.16b, v4.16b
    eor  x0, x0, x26, ror #37
    bic  x26, x25, x16, ror #50
    bic  v20.16b, v19.16b, v5.16b
    shl  v18.2d, v7.2d, #25
    eor  v31.16b, v31.16b, v20.16b
    bic  x27, x2, x25, ror #42
    bic  x28, x5, x2, ror #1
    sri  v18.2d, v7.2d, #39
    bic  v20.16b, v28.16b, v19.16b
    eor  v7.16b, v17.16b, v16.16b
    bic  x29, x13, x5, ror #13
    bic  x30, x16, x13, ror #22
    eor  v5.16b, v5.16b, v20.16b
    shl  v17.2d, v7.2d, #8
    bic  v20.16b, v13.16b, v28.16b
    eor  x13, x26, x13, ror #8
    eor  x16, x27, x16, ror #28
    sri  v17.2d, v7.2d, #56
    eor  v19.16b, v19.16b, v20.16b
    bic  v28.16b, v18.16b, v0.16b
    eor  x25, x28, x25, ror #43
    eor  x2, x29, x2, ror #14
    eor  v7.16b, v1.16b, v16.16b
    eor  v28.16b, v22.16b, v28.16b
    shl  v1.2d, v7.2d, #27
    eor  x5, x30, x5, ror #35
    bic  x26, x7, x4, ror #1
    bic  v13.16b, v17.16b, v18.16b
    sri  v1.2d, v7.2d, #37
    eor  v13.16b, v0.16b, v13.16b
    bic  x27, x10, x7, ror #13
    bic  x28, x19, x10, ror #13
    eor  v7.16b, v2.16b, v24.16b
    bic  v20.16b, v15.16b, v17.16b
    shl  v2.2d, v7.2d, #15
    bic  x29, x22, x19, ror #47
    bic  x30, x4, x22, ror #54
    eor  v18.16b, v18.16b, v20.16b
    sri  v2.2d, v7.2d, #49
    bic  v20.16b, v22.16b, v15.16b
    eor  x22, x26, x22, ror #55
    eor  x4, x27, x4, ror #14
    eor  v7.16b, v11.16b, v4.16b
    eor  v17.16b, v17.16b, v20.16b
    shl  v11.2d, v7.2d, #56
    eor  x7, x28, x7, ror #26
    eor  x10, x29, x10, ror #60
    bic  v20.16b, v0.16b, v22.16b
    sri  v11.2d, v7.2d, #8
    eor  v15.16b, v15.16b, v20.16b
    eor  x19, x30, x19, ror #37
    bic  x26, x15, x12, ror #38
    bic  v22.16b, v12.16b, v29.16b
    eor  v7.16b, v10.16b, v24.16b
    eor  v22.16b, v1.16b, v22.16b
    bic  x27, x24, x15, ror #54
    bic  x28, x1, x24, ror #23
    shl  v10.2d, v7.2d, #62
    bic  v0.16b, v2.16b, v12.16b
    sri  v10.2d, v7.2d, #2
    bic  x29, x9, x1, ror #1
    bic  x30, x12, x9, ror #12
    eor  v0.16b, v29.16b, v0.16b
    eor  v7.16b, v21.16b, v4.16b
    bic  v20.16b, v11.16b, v2.16b
    eor  x9, x26, x9, ror #50
    eor  x12, x27, x12, ror #28
    shl  v21.2d, v7.2d, #55
    eor  v12.16b, v12.16b, v20.16b
    sri  v21.2d, v7.2d, #9
    eor  x15, x28, x15, ror #13
    eor  x24, x29, x24, ror #24
    bic  v20.16b, v1.16b, v11.16b
    eor  v7.16b, v23.16b, v16.16b
    eor  v2.16b, v2.16b, v20.16b
    eor  x1, x30, x1, ror #13
    bic  x26, x3, x21, ror #14
    shl  v23.2d, v7.2d, #39
    bic  v20.16b, v29.16b, v1.16b
    sri  v23.2d, v7.2d, #25
    bic  x27, x6, x3, ror #5
    bic  x28, x14, x6, ror #25
    eor  v11.16b, v11.16b, v20.16b
    bic  v1.16b, v23.16b, v21.16b
    eor  v1.16b, v10.16b, v1.16b
    bic  x29, x17, x14, ror #45
    bic  x30, x21, x17, ror #39
    bic  v29.16b, v9.16b, v23.16b
    eor  v29.16b, v21.16b, v29.16b
    bic  v20.16b, v30.16b, v9.16b
    eor  x17, x26, x17, ror #53
    eor  x21, x27, x21, ror #19
    eor  v23.16b, v23.16b, v20.16b
    bic  v20.16b, v10.16b, v30.16b
    eor  v9.16b, v9.16b, v20.16b
    eor  x3, x28, x3, ror #30
    eor  x6, x29, x6, ror #6
    bic  v20.16b, v21.16b, v10.16b
    eor  v30.16b, v30.16b, v20.16b
    eor  x14, x30, x14, ror #20
    ldr  x26, [sp, #168]
    ld1r {v10.2d}, [x26], #8
    eor  v8.16b, v8.16b, v10.16b
    str  x26, [sp, #168]
    /* Round 15 */
    eor  v10.16b, v14.16b, v6.16b
    eor  v4.16b, v27.16b, v19.16b
    eor  v10.16b, v10.16b, v13.16b
    eor  x26, x13, x22, ror #11
    eor  x27, x8, x16, ror #7
    eor  v4.16b, v4.16b, v15.16b
    eor  v10.16b, v10.16b, v0.16b
    eor  v4.16b, v4.16b, v11.16b
    eor  x28, x11, x25, ror #29
    eor  x29, x20, x2, ror #5
    eor  v10.16b, v10.16b, v29.16b
    eor  v4.16b, v4.16b, v30.16b
    eor  v7.16b, v3.16b, v31.16b
    eor  x30, x23, x5, ror #27
    eor  x26, x26, x9, ror #57
    shl  v20.2d, v10.2d, #1
    eor  v16.16b, v25.16b, v5.16b
    sri  v20.2d, v10.2d, #63
    eor  x27, x27, x4, ror #47
    eor  x28, x28, x7, ror #57
    eor  v7.16b, v7.16b, v18.16b
    eor  v20.16b, v20.16b, v4.16b
    eor  v16.16b, v16.16b, v17.16b
    eor  x29, x29, x10, ror #63
    eor  x30, x30, x19, ror #53
    eor  v7.16b, v7.16b, v12.16b
    eor  v16.16b, v16.16b, v2.16b
    eor  v7.16b, v7.16b, v23.16b
    eor  x26, x26, x17, ror #31
    eor  x27, x27, x12, ror #52
    eor  v16.16b, v16.16b, v9.16b
    eor  v21.16b, v26.16b, v28.16b
    shl  v24.2d, v4.2d, #1
    eor  x28, x28, x15, ror #52
    eor  x29, x29, x24, ror #40
    eor  v21.16b, v21.16b, v22.16b
    sri  v24.2d, v4.2d, #63
    eor  v21.16b, v21.16b, v1.16b
    eor  x30, x30, x1, ror #8
    eor  x26, x26, x0, ror #39
    eor  v24.16b, v24.16b, v7.16b
    eor  v21.16b, v21.16b, v8.16b
    shl  v4.2d, v7.2d, #1
    eor  x27, x27, x21, ror #11
    eor  x28, x28, x3, ror #9
    eor  v8.16b, v8.16b, v20.16b
    sri  v4.2d, v7.2d, #63
    eor  v4.16b, v4.16b, v21.16b
    eor  x29, x29, x6, ror #17
    eor  x30, x30, x14, ror #22
    shl  v7.2d, v21.2d, #1
    sri  v7.2d, v21.2d, #63
    eor  v7.16b, v7.16b, v16.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #55
    shl  v21.2d, v16.2d, #1
    sri  v21.2d, v16.2d, #63
    eor  v21.16b, v21.16b, v10.16b
    eor  x0, x26, x0, ror #16
    eor  x13, x26, x13, ror #41
    eor  v10.16b, v26.16b, v20.16b
    shl  v26.2d, v10.2d, #36
    sri  v26.2d, v10.2d, #28
    eor  x22, x26, x22, ror #52
    eor  x9, x26, x9, ror #34
    eor  v10.16b, v28.16b, v20.16b
    shl  v28.2d, v10.2d, #3
    sri  v28.2d, v10.2d, #61
    eor  x17, x26, x17, ror #8
    eor  x26, x27, x29, ror #51
    eor  v10.16b, v22.16b, v20.16b
    shl  v22.2d, v10.2d, #41
    sri  v22.2d, v10.2d, #23
    ldr  x27, [sp, #176]
    eor  x11, x26, x11, ror #41
    eor  v10.16b, v1.16b, v20.16b
    shl  v1.2d, v10.2d, #18
    sri  v1.2d, v10.2d, #46
    eor  x25, x26, x25, ror #6
    eor  x7, x26, x7, ror #34
    eor  v10.16b, v14.16b, v4.16b
    shl  v14.2d, v10.2d, #1
    sri  v14.2d, v10.2d, #63
    eor  x15, x26, x15, ror #29
    eor  x3, x26, x3, ror #50
    eor  v10.16b, v6.16b, v4.16b
    shl  v6.2d, v10.2d, #44
    sri  v6.2d, v10.2d, #20
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  v10.16b, v13.16b, v4.16b
    shl  v13.2d, v10.2d, #10
    sri  v13.2d, v10.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x8, x26, x8, ror #15
    eor  v10.16b, v0.16b, v4.16b
    shl  v0.2d, v10.2d, #45
    sri  v0.2d, v10.2d, #19
    eor  x23, x29, x23, ror #20
    eor  x20, x30, x20, ror #11
    eor  v10.16b, v29.16b, v4.16b
    shl  v29.2d, v10.2d, #2
    sri  v29.2d, v10.2d, #62
    eor  x16, x26, x16, ror #22
    eor  x5, x29, x5, ror #47
    eor  v10.16b, v18.16b, v21.16b
    shl  v18.2d, v10.2d, #43
    sri  v18.2d, v10.2d, #21
    eor  x2, x30, x2, ror #16
    eor  x4, x26, x4, ror #62
    eor  v10.16b, v2.16b, v24.16b
    shl  v2.2d, v10.2d, #21
    sri  v2.2d, v10.2d, #43
    eor  x19, x29, x19, ror #9
    eor  x10, x30, x10, ror #10
    eor  v10.16b, v30.16b, v7.16b
    shl  v30.2d, v10.2d, #14
    sri  v30.2d, v10.2d, #50
    eor  x12, x26, x12, ror #3
    eor  x1, x29, x1, ror #28
    bic  v16.16b, v18.16b, v6.16b
    eor  v10.16b, v25.16b, v24.16b
    eor  v16.16b, v8.16b, v16.16b
    eor  x24, x30, x24, ror #51
    eor  x21, x26, x21, ror #26
    shl  v25.2d, v10.2d, #28
    bic  v20.16b, v2.16b, v18.16b
    sri  v25.2d, v10.2d, #36
    eor  x14, x29, x14, ror #42
    eor  x6, x30, x6, ror #28
    eor  v20.16b, v6.16b, v20.16b
    eor  v10.16b, v19.16b, v7.16b
    bic  v4.16b, v30.16b, v2.16b
    bic  x26, x7, x16, ror #48
    bic  x27, x24, x7, ror #1
    shl  v19.2d, v10.2d, #20
    eor  v18.16b, v18.16b, v4.16b
    sri  v19.2d, v10.2d, #44
    bic  x28, x14, x24, ror #46
    bic  x29, x0, x14, ror #30
    bic  v4.16b, v8.16b, v30.16b
    eor  v10.16b, v23.16b, v21.16b
    eor  v2.16b, v2.16b, v4.16b
    bic  x30, x16, x0, ror #3
    eor  x0, x26, x0, ror #51
    shl  v23.2d, v10.2d, #61
    bic  v4.16b, v6.16b, v8.16b
    sri  v23.2d, v10.2d, #3
    eor  x16, x27, x16, ror #49
    eor  x7, x28, x7, ror #47
    eor  v30.16b, v30.16b, v4.16b
    bic  v8.16b, v28.16b, v19.16b
    eor  v10.16b, v31.16b, v21.16b
    eor  x24, x29, x24, ror #12
    eor  x14, x30, x14, ror #33
    eor  v8.16b, v25.16b, v8.16b
    shl  v31.2d, v10.2d, #6
    bic  v6.16b, v0.16b, v28.16b
    movz x26, #0x8003
    movk x26, #0x8000, lsl #48
    sri  v31.2d, v10.2d, #58
    eor  v6.16b, v19.16b, v6.16b
    eor  v10.16b, v17.16b, v24.16b
    eor  x0, x0, x26, ror #40
    bic  x26, x22, x5, ror #27
    bic  v4.16b, v23.16b, v0.16b
    shl  v17.2d, v10.2d, #25
    eor  v28.16b, v28.16b, v4.16b
    bic  x27, x12, x22, ror #1
    bic  x28, x3, x12, ror #1
    sri  v17.2d, v10.2d, #39
    bic  v4.16b, v25.16b, v23.16b
    eor  v10.16b, v11.16b, v7.16b
    bic  x29, x20, x3, ror #54
    bic  x30, x5, x20, ror #45
    eor  v0.16b, v0.16b, v4.16b
    shl  v11.2d, v10.2d, #8
    bic  v4.16b, v19.16b, v25.16b
    eor  x20, x26, x20, ror #8
    eor  x5, x27, x5, ror #28
    sri  v11.2d, v10.2d, #56
    eor  v23.16b, v23.16b, v4.16b
    bic  v25.16b, v17.16b, v31.16b
    eor  x22, x28, x22, ror #2
    eor  x12, x29, x12, ror #55
    eor  v10.16b, v27.16b, v7.16b
    eor  v25.16b, v14.16b, v25.16b
    shl  v27.2d, v10.2d, #27
    eor  x3, x30, x3, ror #35
    bic  x26, x10, x25, ror #42
    bic  v19.16b, v11.16b, v17.16b
    sri  v27.2d, v10.2d, #37
    eor  v19.16b, v31.16b, v19.16b
    bic  x27, x1, x10, ror #36
    bic  x28, x17, x1, ror #54
    eor  v10.16b, v12.16b, v21.16b
    bic  v4.16b, v1.16b, v11.16b
    shl  v12.2d, v10.2d, #15
    bic  x29, x8, x17, ror #6
    bic  x30, x25, x8, ror #54
    eor  v17.16b, v17.16b, v4.16b
    sri  v12.2d, v10.2d, #49
    bic  v4.16b, v14.16b, v1.16b
    eor  x8, x26, x8, ror #32
    eor  x25, x27, x25, ror #14
    eor  v10.16b, v9.16b, v24.16b
    eor  v11.16b, v11.16b, v4.16b
    shl  v9.2d, v10.2d, #56
    eor  x10, x28, x10, ror #26
    eor  x1, x29, x1, ror #60
    bic  v4.16b, v31.16b, v14.16b
    sri  v9.2d, v10.2d, #8
    eor  v1.16b, v1.16b, v4.16b
    eor  x17, x30, x17, ror #60
    bic  x26, x4, x13, ror #61
    bic  v14.16b, v13.16b, v26.16b
    eor  v10.16b, v3.16b, v21.16b
    eor  v14.16b, v27.16b, v14.16b
    bic  x27, x15, x4, ror #54
    bic  x28, x6, x15
    shl  v3.2d, v10.2d, #62
    bic  v31.16b, v12.16b, v13.16b
    sri  v3.2d, v10.2d, #2
    bic  x29, x23, x6, ror #24
    bic  x30, x13, x23, ror #53
    eor  v31.16b, v26.16b, v31.16b
    eor  v10.16b, v5.16b, v24.16b
    bic  v4.16b, v9.16b, v12.16b
    eor  x23, x26, x23, ror #50
    eor  x13, x27, x13, ror #51
    shl  v5.2d, v10.2d, #55
    eor  v13.16b, v13.16b, v4.16b
    sri  v5.2d, v10.2d, #9
    eor  x4, x28, x4, ror #54
    eor  x15, x29, x15, ror #24
    bic  v4.16b, v27.16b, v9.16b
    eor  v10.16b, v15.16b, v7.16b
    eor  v12.16b, v12.16b, v4.16b
    eor  x6, x30, x6, ror #13
    bic  x26, x19, x2, ror #37
    shl  v15.2d, v10.2d, #39
    bic  v4.16b, v26.16b, v27.16b
    sri  v15.2d, v10.2d, #25
    bic  x27, x9, x19, ror #46
    bic  x28, x21, x9, ror #48
    eor  v9.16b, v9.16b, v4.16b
    bic  v27.16b, v15.16b, v5.16b
    eor  v27.16b, v3.16b, v27.16b
    bic  x29, x11, x21, ror #45
    bic  x30, x2, x11, ror #16
    bic  v26.16b, v22.16b, v15.16b
    eor  v26.16b, v5.16b, v26.16b
    bic  v4.16b, v29.16b, v22.16b
    eor  x11, x26, x11, ror #53
    eor  x2, x27, x2, ror #19
    eor  v15.16b, v15.16b, v4.16b
    bic  v4.16b, v3.16b, v29.16b
    eor  v22.16b, v22.16b, v4.16b
    eor  x19, x28, x19, ror #30
    eor  x9, x29, x9, ror #29
    bic  v4.16b, v5.16b, v3.16b
    eor  v29.16b, v29.16b, v4.16b
    eor  x21, x30, x21, ror #61
    ldr  x26, [sp, #168]
    ld1r {v3.2d}, [x26], #8
    eor  v16.16b, v16.16b, v3.16b
    str  x26, [sp, #168]
    /* Round 16 */
    eor  v3.16b, v20.16b, v6.16b
    eor  v24.16b, v30.16b, v23.16b
    eor  v3.16b, v3.16b, v19.16b
    eor  x26, x20, x8, ror #11
    eor  x27, x16, x5, ror #48
    eor  v24.16b, v24.16b, v1.16b
    eor  v3.16b, v3.16b, v31.16b
    eor  v24.16b, v24.16b, v9.16b
    eor  x28, x7, x22, ror #29
    eor  x29, x24, x12, ror #5
    eor  v3.16b, v3.16b, v26.16b
    eor  v24.16b, v24.16b, v29.16b
    eor  v10.16b, v18.16b, v28.16b
    eor  x30, x14, x3, ror #27
    eor  x26, x26, x23, ror #34
    shl  v4.2d, v3.2d, #1
    eor  v7.16b, v2.16b, v0.16b
    sri  v4.2d, v3.2d, #63
    eor  x27, x27, x25, ror #24
    eor  x28, x28, x10, ror #16
    eor  v10.16b, v10.16b, v17.16b
    eor  v4.16b, v4.16b, v24.16b
    eor  v7.16b, v7.16b, v11.16b
    eor  x29, x29, x1, ror #40
    eor  x30, x30, x17, ror #53
    eor  v10.16b, v10.16b, v13.16b
    eor  v7.16b, v7.16b, v12.16b
    eor  v10.16b, v10.16b, v15.16b
    eor  x26, x26, x11, ror #8
    eor  x27, x27, x13, ror #29
    eor  v7.16b, v7.16b, v22.16b
    eor  v5.16b, v8.16b, v25.16b
    shl  v21.2d, v24.2d, #1
    eor  x28, x28, x4, ror #11
    eor  x29, x29, x15, ror #17
    eor  v5.16b, v5.16b, v14.16b
    sri  v21.2d, v24.2d, #63
    eor  v5.16b, v5.16b, v27.16b
    eor  x30, x30, x6, ror #31
    eor  x26, x26, x0, ror #16
    eor  v21.16b, v21.16b, v10.16b
    eor  v5.16b, v5.16b, v16.16b
    shl  v24.2d, v10.2d, #1
    eor  x27, x27, x2, ror #11
    eor  x28, x28, x19, ror #9
    eor  v16.16b, v16.16b, v4.16b
    sri  v24.2d, v10.2d, #63
    eor  v24.16b, v24.16b, v5.16b
    eor  x29, x29, x9, ror #58
    eor  x30, x30, x21, ror #45
    shl  v10.2d, v5.2d, #1
    sri  v10.2d, v5.2d, #63
    eor  v10.16b, v10.16b, v7.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #14
    shl  v5.2d, v7.2d, #1
    sri  v5.2d, v7.2d, #63
    eor  v5.16b, v5.16b, v3.16b
    eor  x0, x26, x0, ror #16
    eor  x20, x26, x20
    eor  v3.16b, v8.16b, v4.16b
    shl  v8.2d, v3.2d, #36
    sri  v8.2d, v3.2d, #28
    eor  x8, x26, x8, ror #11
    eor  x23, x26, x23, ror #34
    eor  v3.16b, v25.16b, v4.16b
    shl  v25.2d, v3.2d, #3
    sri  v25.2d, v3.2d, #61
    eor  x11, x26, x11, ror #8
    eor  x26, x27, x29, ror #51
    eor  v3.16b, v14.16b, v4.16b
    shl  v14.2d, v3.2d, #41
    sri  v14.2d, v3.2d, #23
    ldr  x27, [sp, #176]
    eor  x7, x26, x7, ror #18
    eor  v3.16b, v27.16b, v4.16b
    shl  v27.2d, v3.2d, #18
    sri  v27.2d, v3.2d, #46
    eor  x22, x26, x22, ror #47
    eor  x10, x26, x10, ror #34
    eor  v3.16b, v20.16b, v24.16b
    shl  v20.2d, v3.2d, #1
    sri  v20.2d, v3.2d, #63
    eor  x4, x26, x4, ror #29
    eor  x19, x26, x19, ror #27
    eor  v3.16b, v6.16b, v24.16b
    shl  v6.2d, v3.2d, #44
    sri  v6.2d, v3.2d, #20
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  v3.16b, v19.16b, v24.16b
    shl  v19.2d, v3.2d, #10
    sri  v19.2d, v3.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x16, x26, x16, ror #15
    eor  v3.16b, v31.16b, v24.16b
    shl  v31.2d, v3.2d, #45
    sri  v31.2d, v3.2d, #19
    eor  x14, x29, x14, ror #61
    eor  x24, x30, x24, ror #34
    eor  v3.16b, v26.16b, v24.16b
    shl  v26.2d, v3.2d, #2
    sri  v26.2d, v3.2d, #62
    eor  x5, x26, x5, ror #63
    eor  x3, x29, x3, ror #24
    eor  v3.16b, v17.16b, v5.16b
    shl  v17.2d, v3.2d, #43
    sri  v17.2d, v3.2d, #21
    eor  x12, x30, x12, ror #39
    eor  x25, x26, x25, ror #39
    eor  v3.16b, v12.16b, v21.16b
    shl  v12.2d, v3.2d, #21
    sri  v12.2d, v3.2d, #43
    eor  x17, x29, x17, ror #50
    eor  x1, x30, x1, ror #10
    eor  v3.16b, v29.16b, v10.16b
    shl  v29.2d, v3.2d, #14
    sri  v29.2d, v3.2d, #50
    eor  x13, x26, x13, ror #44
    eor  x6, x29, x6, ror #28
    bic  v7.16b, v17.16b, v6.16b
    eor  v3.16b, v2.16b, v21.16b
    eor  v7.16b, v16.16b, v7.16b
    eor  x15, x30, x15, ror #51
    eor  x2, x26, x2, ror #26
    shl  v2.2d, v3.2d, #28
    bic  v4.16b, v12.16b, v17.16b
    sri  v2.2d, v3.2d, #36
    eor  x21, x29, x21, ror #42
    eor  x9, x30, x9, ror #28
    eor  v4.16b, v6.16b, v4.16b
    eor  v3.16b, v23.16b, v10.16b
    bic  v24.16b, v29.16b, v12.16b
    bic  x26, x10, x5, ror #48
    bic  x27, x15, x10, ror #24
    shl  v23.2d, v3.2d, #20
    eor  v17.16b, v17.16b, v24.16b
    sri  v23.2d, v3.2d, #44
    bic  x28, x21, x15, ror #23
    bic  x29, x0, x21, ror #53
    bic  v24.16b, v16.16b, v29.16b
    eor  v3.16b, v15.16b, v5.16b
    eor  v12.16b, v12.16b, v24.16b
    bic  x30, x5, x0, ror #44
    eor  x0, x26, x0, ror #28
    shl  v15.2d, v3.2d, #61
    bic  v24.16b, v6.16b, v16.16b
    sri  v15.2d, v3.2d, #3
    eor  x5, x27, x5, ror #8
    eor  x10, x28, x10, ror #47
    eor  v29.16b, v29.16b, v24.16b
    bic  v16.16b, v25.16b, v23.16b
    eor  v3.16b, v28.16b, v5.16b
    eor  x15, x29, x15, ror #12
    eor  x21, x30, x21, ror #33
    eor  v16.16b, v2.16b, v16.16b
    shl  v28.2d, v3.2d, #6
    bic  v6.16b, v31.16b, v25.16b
    movz x26, #0x8002
    movk x26, #0x8000, lsl #48
    sri  v28.2d, v3.2d, #58
    eor  v6.16b, v23.16b, v6.16b
    eor  v3.16b, v11.16b, v21.16b
    eor  x0, x0, x26, ror #20
    bic  x26, x8, x3, ror #50
    bic  v24.16b, v15.16b, v31.16b
    shl  v11.2d, v3.2d, #25
    eor  v25.16b, v25.16b, v24.16b
    bic  x27, x13, x8, ror #42
    bic  x28, x19, x13, ror #1
    sri  v11.2d, v3.2d, #39
    bic  v24.16b, v2.16b, v15.16b
    eor  v3.16b, v9.16b, v10.16b
    bic  x29, x24, x19, ror #13
    bic  x30, x3, x24, ror #22
    eor  v31.16b, v31.16b, v24.16b
    shl  v9.2d, v3.2d, #8
    bic  v24.16b, v23.16b, v2.16b
    eor  x24, x26, x24, ror #8
    eor  x3, x27, x3, ror #28
    sri  v9.2d, v3.2d, #56
    eor  v15.16b, v15.16b, v24.16b
    bic  v2.16b, v11.16b, v28.16b
    eor  x8, x28, x8, ror #43
    eor  x13, x29, x13, ror #14
    eor  v3.16b, v30.16b, v10.16b
    eor  v2.16b, v20.16b, v2.16b
    shl  v30.2d, v3.2d, #27
    eor  x19, x30, x19, ror #35
    bic  x26, x1, x22, ror #1
    bic  v23.16b, v9.16b, v11.16b
    sri  v30.2d, v3.2d, #37
    eor  v23.16b, v28.16b, v23.16b
    bic  x27, x6, x1, ror #13
    bic  x28, x11, x6, ror #13
    eor  v3.16b, v13.16b, v5.16b
    bic  v24.16b, v27.16b, v9.16b
    shl  v13.2d, v3.2d, #15
    bic  x29, x16, x11, ror #47
    bic  x30, x22, x16, ror #54
    eor  v11.16b, v11.16b, v24.16b
    sri  v13.2d, v3.2d, #49
    bic  v24.16b, v20.16b, v27.16b
    eor  x16, x26, x16, ror #55
    eor  x22, x27, x22, ror #14
    eor  v3.16b, v22.16b, v21.16b
    eor  v9.16b, v9.16b, v24.16b
    shl  v22.2d, v3.2d, #56
    eor  x1, x28, x1, ror #26
    eor  x6, x29, x6, ror #60
    bic  v24.16b, v28.16b, v20.16b
    sri  v22.2d, v3.2d, #8
    eor  v27.16b, v27.16b, v24.16b
    eor  x11, x30, x11, ror #37
    bic  x26, x25, x20, ror #38
    bic  v20.16b, v19.16b, v8.16b
    eor  v3.16b, v18.16b, v5.16b
    eor  v20.16b, v30.16b, v20.16b
    bic  x27, x4, x25, ror #54
    bic  x28, x9, x4, ror #23
    shl  v18.2d, v3.2d, #62
    bic  v28.16b, v13.16b, v19.16b
    sri  v18.2d, v3.2d, #2
    bic  x29, x14, x9, ror #1
    bic  x30, x20, x14, ror #12
    eor  v28.16b, v8.16b, v28.16b
    eor  v3.16b, v0.16b, v21.16b
    bic  v24.16b, v22.16b, v13.16b
    eor  x14, x26, x14, ror #50
    eor  x20, x27, x20, ror #28
    shl  v0.2d, v3.2d, #55
    eor  v19.16b, v19.16b, v24.16b
    sri  v0.2d, v3.2d, #9
    eor  x25, x28, x25, ror #13
    eor  x4, x29, x4, ror #24
    bic  v24.16b, v30.16b, v22.16b
    eor  v3.16b, v1.16b, v10.16b
    eor  v13.16b, v13.16b, v24.16b
    eor  x9, x30, x9, ror #13
    bic  x26, x17, x12, ror #14
    shl  v1.2d, v3.2d, #39
    bic  v24.16b, v8.16b, v30.16b
    sri  v1.2d, v3.2d, #25
    bic  x27, x23, x17, ror #5
    bic  x28, x2, x23, ror #25
    eor  v22.16b, v22.16b, v24.16b
    bic  v30.16b, v1.16b, v0.16b
    eor  v30.16b, v18.16b, v30.16b
    bic  x29, x7, x2, ror #45
    bic  x30, x12, x7, ror #39
    bic  v8.16b, v14.16b, v1.16b
    eor  v8.16b, v0.16b, v8.16b
    bic  v24.16b, v26.16b, v14.16b
    eor  x7, x26, x7, ror #53
    eor  x12, x27, x12, ror #19
    eor  v1.16b, v1.16b, v24.16b
    bic  v24.16b, v18.16b, v26.16b
    eor  v14.16b, v14.16b, v24.16b
    eor  x17, x28, x17, ror #30
    eor  x23, x29, x23, ror #6
    bic  v24.16b, v0.16b, v18.16b
    eor  v26.16b, v26.16b, v24.16b
    eor  x2, x30, x2, ror #20
    ldr  x26, [sp, #168]
    ld1r {v18.2d}, [x26], #8
    eor  v7.16b, v7.16b, v18.16b
    str  x26, [sp, #168]
    /* Round 17 */
    eor  v18.16b, v4.16b, v6.16b
    eor  v21.16b, v29.16b, v15.16b
    eor  v18.16b, v18.16b, v23.16b
    eor  x26, x24, x16, ror #11
    eor  x27, x5, x3, ror #7
    eor  v21.16b, v21.16b, v27.16b
    eor  v18.16b, v18.16b, v28.16b
    eor  v21.16b, v21.16b, v22.16b
    eor  x28, x10, x8, ror #29
    eor  x29, x15, x13, ror #5
    eor  v18.16b, v18.16b, v8.16b
    eor  v21.16b, v21.16b, v26.16b
    eor  v3.16b, v17.16b, v25.16b
    eor  x30, x21, x19, ror #27
    eor  x26, x26, x14, ror #57
    shl  v24.2d, v18.2d, #1
    eor  v10.16b, v12.16b, v31.16b
    sri  v24.2d, v18.2d, #63
    eor  x27, x27, x22, ror #47
    eor  x28, x28, x1, ror #57
    eor  v3.16b, v3.16b, v11.16b
    eor  v24.16b, v24.16b, v21.16b
    eor  v10.16b, v10.16b, v9.16b
    eor  x29, x29, x6, ror #63
    eor  x30, x30, x11, ror #53
    eor  v3.16b, v3.16b, v19.16b
    eor  v10.16b, v10.16b, v13.16b
    eor  v3.16b, v3.16b, v1.16b
    eor  x26, x26, x7, ror #31
    eor  x27, x27, x20, ror #52
    eor  v10.16b, v10.16b, v14.16b
    eor  v0.16b, v16.16b, v2.16b
    shl  v5.2d, v21.2d, #1
    eor  x28, x28, x25, ror #52
    eor  x29, x29, x4, ror #40
    eor  v0.16b, v0.16b, v20.16b
    sri  v5.2d, v21.2d, #63
    eor  v0.16b, v0.16b, v30.16b
    eor  x30, x30, x9, ror #8
    eor  x26, x26, x0, ror #39
    eor  v5.16b, v5.16b, v3.16b
    eor  v0.16b, v0.16b, v7.16b
    shl  v21.2d, v3.2d, #1
    eor  x27, x27, x12, ror #11
    eor  x28, x28, x17, ror #9
    eor  v7.16b, v7.16b, v24.16b
    sri  v21.2d, v3.2d, #63
    eor  v21.16b, v21.16b, v0.16b
    eor  x29, x29, x23, ror #17
    eor  x30, x30, x2, ror #22
    shl  v3.2d, v0.2d, #1
    sri  v3.2d, v0.2d, #63
    eor  v3.16b, v3.16b, v10.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #55
    shl  v0.2d, v10.2d, #1
    sri  v0.2d, v10.2d, #63
    eor  v0.16b, v0.16b, v18.16b
    eor  x0, x26, x0, ror #16
    eor  x24, x26, x24, ror #41
    eor  v18.16b, v16.16b, v24.16b
    shl  v16.2d, v18.2d, #36
    sri  v16.2d, v18.2d, #28
    eor  x16, x26, x16, ror #52
    eor  x14, x26, x14, ror #34
    eor  v18.16b, v2.16b, v24.16b
    shl  v2.2d, v18.2d, #3
    sri  v2.2d, v18.2d, #61
    eor  x7, x26, x7, ror #8
    eor  x26, x27, x29, ror #51
    eor  v18.16b, v20.16b, v24.16b
    shl  v20.2d, v18.2d, #41
    sri  v20.2d, v18.2d, #23
    ldr  x27, [sp, #176]
    eor  x10, x26, x10, ror #41
    eor  v18.16b, v30.16b, v24.16b
    shl  v30.2d, v18.2d, #18
    sri  v30.2d, v18.2d, #46
    eor  x8, x26, x8, ror #6
    eor  x1, x26, x1, ror #34
    eor  v18.16b, v4.16b, v21.16b
    shl  v4.2d, v18.2d, #1
    sri  v4.2d, v18.2d, #63
    eor  x25, x26, x25, ror #29
    eor  x17, x26, x17, ror #50
    eor  v18.16b, v6.16b, v21.16b
    shl  v6.2d, v18.2d, #44
    sri  v6.2d, v18.2d, #20
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  v18.16b, v23.16b, v21.16b
    shl  v23.2d, v18.2d, #10
    sri  v23.2d, v18.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x5, x26, x5, ror #15
    eor  v18.16b, v28.16b, v21.16b
    shl  v28.2d, v18.2d, #45
    sri  v28.2d, v18.2d, #19
    eor  x21, x29, x21, ror #20
    eor  x15, x30, x15, ror #11
    eor  v18.16b, v8.16b, v21.16b
    shl  v8.2d, v18.2d, #2
    sri  v8.2d, v18.2d, #62
    eor  x3, x26, x3, ror #22
    eor  x19, x29, x19, ror #47
    eor  v18.16b, v11.16b, v0.16b
    shl  v11.2d, v18.2d, #43
    sri  v11.2d, v18.2d, #21
    eor  x13, x30, x13, ror #16
    eor  x22, x26, x22, ror #62
    eor  v18.16b, v13.16b, v5.16b
    shl  v13.2d, v18.2d, #21
    sri  v13.2d, v18.2d, #43
    eor  x11, x29, x11, ror #9
    eor  x6, x30, x6, ror #10
    eor  v18.16b, v26.16b, v3.16b
    shl  v26.2d, v18.2d, #14
    sri  v26.2d, v18.2d, #50
    eor  x20, x26, x20, ror #3
    eor  x9, x29, x9, ror #28
    bic  v10.16b, v11.16b, v6.16b
    eor  v18.16b, v12.16b, v5.16b
    eor  v10.16b, v7.16b, v10.16b
    eor  x4, x30, x4, ror #51
    eor  x12, x26, x12, ror #26
    shl  v12.2d, v18.2d, #28
    bic  v24.16b, v13.16b, v11.16b
    sri  v12.2d, v18.2d, #36
    eor  x2, x29, x2, ror #42
    eor  x23, x30, x23, ror #28
    eor  v24.16b, v6.16b, v24.16b
    eor  v18.16b, v15.16b, v3.16b
    bic  v21.16b, v26.16b, v13.16b
    bic  x26, x1, x3, ror #48
    bic  x27, x4, x1, ror #1
    shl  v15.2d, v18.2d, #20
    eor  v11.16b, v11.16b, v21.16b
    sri  v15.2d, v18.2d, #44
    bic  x28, x2, x4, ror #46
    bic  x29, x0, x2, ror #30
    bic  v21.16b, v7.16b, v26.16b
    eor  v18.16b, v1.16b, v0.16b
    eor  v13.16b, v13.16b, v21.16b
    bic  x30, x3, x0, ror #3
    eor  x0, x26, x0, ror #51
    shl  v1.2d, v18.2d, #61
    bic  v21.16b, v6.16b, v7.16b
    sri  v1.2d, v18.2d, #3
    eor  x3, x27, x3, ror #49
    eor  x1, x28, x1, ror #47
    eor  v26.16b, v26.16b, v21.16b
    bic  v7.16b, v2.16b, v15.16b
    eor  v18.16b, v25.16b, v0.16b
    eor  x4, x29, x4, ror #12
    eor  x2, x30, x2, ror #33
    eor  v7.16b, v12.16b, v7.16b
    shl  v25.2d, v18.2d, #6
    bic  v6.16b, v28.16b, v2.16b
    movz x26, #0x80
    movk x26, #0x8000, lsl #48
    sri  v25.2d, v18.2d, #58
    eor  v6.16b, v15.16b, v6.16b
    eor  v18.16b, v9.16b, v5.16b
    eor  x0, x0, x26, ror #23
    bic  x26, x16, x19, ror #27
    bic  v21.16b, v1.16b, v28.16b
    shl  v9.2d, v18.2d, #25
    eor  v2.16b, v2.16b, v21.16b
    bic  x27, x20, x16, ror #1
    bic  x28, x17, x20, ror #1
    sri  v9.2d, v18.2d, #39
    bic  v21.16b, v12.16b, v1.16b
    eor  v18.16b, v22.16b, v3.16b
    bic  x29, x15, x17, ror #54
    bic  x30, x19, x15, ror #45
    eor  v28.16b, v28.16b, v21.16b
    shl  v22.2d, v18.2d, #8
    bic  v21.16b, v15.16b, v12.16b
    eor  x15, x26, x15, ror #8
    eor  x19, x27, x19, ror #28
    sri  v22.2d, v18.2d, #56
    eor  v1.16b, v1.16b, v21.16b
    bic  v12.16b, v9.16b, v25.16b
    eor  x16, x28, x16, ror #2
    eor  x20, x29, x20, ror #55
    eor  v18.16b, v29.16b, v3.16b
    eor  v12.16b, v4.16b, v12.16b
    shl  v29.2d, v18.2d, #27
    eor  x17, x30, x17, ror #35
    bic  x26, x6, x8, ror #42
    bic  v15.16b, v22.16b, v9.16b
    sri  v29.2d, v18.2d, #37
    eor  v15.16b, v25.16b, v15.16b
    bic  x27, x9, x6, ror #36
    bic  x28, x7, x9, ror #54
    eor  v18.16b, v19.16b, v0.16b
    bic  v21.16b, v30.16b, v22.16b
    shl  v19.2d, v18.2d, #15
    bic  x29, x5, x7, ror #6
    bic  x30, x8, x5, ror #54
    eor  v9.16b, v9.16b, v21.16b
    sri  v19.2d, v18.2d, #49
    bic  v21.16b, v4.16b, v30.16b
    eor  x5, x26, x5, ror #32
    eor  x8, x27, x8, ror #14
    eor  v18.16b, v14.16b, v5.16b
    eor  v22.16b, v22.16b, v21.16b
    shl  v14.2d, v18.2d, #56
    eor  x6, x28, x6, ror #26
    eor  x9, x29, x9, ror #60
    bic  v21.16b, v25.16b, v4.16b
    sri  v14.2d, v18.2d, #8
    eor  v30.16b, v30.16b, v21.16b
    eor  x7, x30, x7, ror #60
    bic  x26, x22, x24, ror #61
    bic  v4.16b, v23.16b, v16.16b
    eor  v18.16b, v17.16b, v0.16b
    eor  v4.16b, v29.16b, v4.16b
    bic  x27, x25, x22, ror #54
    bic  x28, x23, x25
    shl  v17.2d, v18.2d, #62
    bic  v25.16b, v19.16b, v23.16b
    sri  v17.2d, v18.2d, #2
    bic  x29, x21, x23, ror #24
    bic  x30, x24, x21, ror #53
    eor  v25.16b, v16.16b, v25.16b
    eor  v18.16b, v31.16b, v5.16b
    bic  v21.16b, v14.16b, v19.16b
    eor  x21, x26, x21, ror #50
    eor  x24, x27, x24, ror #51
    shl  v31.2d, v18.2d, #55
    eor  v23.16b, v23.16b, v21.16b
    sri  v31.2d, v18.2d, #9
    eor  x22, x28, x22, ror #54
    eor  x25, x29, x25, ror #24
    bic  v21.16b, v29.16b, v14.16b
    eor  v18.16b, v27.16b, v3.16b
    eor  v19.16b, v19.16b, v21.16b
    eor  x23, x30, x23, ror #13
    bic  x26, x11, x13, ror #37
    shl  v27.2d, v18.2d, #39
    bic  v21.16b, v16.16b, v29.16b
    sri  v27.2d, v18.2d, #25
    bic  x27, x14, x11, ror #46
    bic  x28, x12, x14, ror #48
    eor  v14.16b, v14.16b, v21.16b
    bic  v29.16b, v27.16b, v31.16b
    eor  v29.16b, v17.16b, v29.16b
    bic  x29, x10, x12, ror #45
    bic  x30, x13, x10, ror #16
    bic  v16.16b, v20.16b, v27.16b
    eor  v16.16b, v31.16b, v16.16b
    bic  v21.16b, v8.16b, v20.16b
    eor  x10, x26, x10, ror #53
    eor  x13, x27, x13, ror #19
    eor  v27.16b, v27.16b, v21.16b
    bic  v21.16b, v17.16b, v8.16b
    eor  v20.16b, v20.16b, v21.16b
    eor  x11, x28, x11, ror #30
    eor  x14, x29, x14, ror #29
    bic  v21.16b, v31.16b, v17.16b
    eor  v8.16b, v8.16b, v21.16b
    eor  x12, x30, x12, ror #61
    ldr  x26, [sp, #168]
    ld1r {v17.2d}, [x26], #8
    eor  v10.16b, v10.16b, v17.16b
    str  x26, [sp, #168]
    /* Round 18 */
    eor  v17.16b, v24.16b, v6.16b
    eor  v5.16b, v26.16b, v1.16b
    eor  v17.16b, v17.16b, v15.16b
    eor  x26, x15, x5, ror #11
    eor  x27, x3, x19, ror #48
    eor  v5.16b, v5.16b, v30.16b
    eor  v17.16b, v17.16b, v25.16b
    eor  v5.16b, v5.16b, v14.16b
    eor  x28, x1, x16, ror #29
    eor  x29, x4, x20, ror #5
    eor  v17.16b, v17.16b, v16.16b
    eor  v5.16b, v5.16b, v8.16b
    eor  v18.16b, v11.16b, v2.16b
    eor  x30, x2, x17, ror #27
    eor  x26, x26, x21, ror #34
    shl  v21.2d, v17.2d, #1
    eor  v3.16b, v13.16b, v28.16b
    sri  v21.2d, v17.2d, #63
    eor  x27, x27, x8, ror #24
    eor  x28, x28, x6, ror #16
    eor  v18.16b, v18.16b, v9.16b
    eor  v21.16b, v21.16b, v5.16b
    eor  v3.16b, v3.16b, v22.16b
    eor  x29, x29, x9, ror #40
    eor  x30, x30, x7, ror #53
    eor  v18.16b, v18.16b, v23.16b
    eor  v3.16b, v3.16b, v19.16b
    eor  v18.16b, v18.16b, v27.16b
    eor  x26, x26, x10, ror #8
    eor  x27, x27, x24, ror #29
    eor  v3.16b, v3.16b, v20.16b
    eor  v31.16b, v7.16b, v12.16b
    shl  v0.2d, v5.2d, #1
    eor  x28, x28, x22, ror #11
    eor  x29, x29, x25, ror #17
    eor  v31.16b, v31.16b, v4.16b
    sri  v0.2d, v5.2d, #63
    eor  v31.16b, v31.16b, v29.16b
    eor  x30, x30, x23, ror #31
    eor  x26, x26, x0, ror #16
    eor  v0.16b, v0.16b, v18.16b
    eor  v31.16b, v31.16b, v10.16b
    shl  v5.2d, v18.2d, #1
    eor  x27, x27, x13, ror #11
    eor  x28, x28, x11, ror #9
    eor  v10.16b, v10.16b, v21.16b
    sri  v5.2d, v18.2d, #63
    eor  v5.16b, v5.16b, v31.16b
    eor  x29, x29, x14, ror #58
    eor  x30, x30, x12, ror #45
    shl  v18.2d, v31.2d, #1
    sri  v18.2d, v31.2d, #63
    eor  v18.16b, v18.16b, v3.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #14
    shl  v31.2d, v3.2d, #1
    sri  v31.2d, v3.2d, #63
    eor  v31.16b, v31.16b, v17.16b
    eor  x0, x26, x0, ror #16
    eor  x15, x26, x15
    eor  v17.16b, v7.16b, v21.16b
    shl  v7.2d, v17.2d, #36
    sri  v7.2d, v17.2d, #28
    eor  x5, x26, x5, ror #11
    eor  x21, x26, x21, ror #34
    eor  v17.16b, v12.16b, v21.16b
    shl  v12.2d, v17.2d, #3
    sri  v12.2d, v17.2d, #61
    eor  x10, x26, x10, ror #8
    eor  x26, x27, x29, ror #51
    eor  v17.16b, v4.16b, v21.16b
    shl  v4.2d, v17.2d, #41
    sri  v4.2d, v17.2d, #23
    ldr  x27, [sp, #176]
    eor  x1, x26, x1, ror #18
    eor  v17.16b, v29.16b, v21.16b
    shl  v29.2d, v17.2d, #18
    sri  v29.2d, v17.2d, #46
    eor  x16, x26, x16, ror #47
    eor  x6, x26, x6, ror #34
    eor  v17.16b, v24.16b, v5.16b
    shl  v24.2d, v17.2d, #1
    sri  v24.2d, v17.2d, #63
    eor  x22, x26, x22, ror #29
    eor  x11, x26, x11, ror #27
    eor  v17.16b, v6.16b, v5.16b
    shl  v6.2d, v17.2d, #44
    sri  v6.2d, v17.2d, #20
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  v17.16b, v15.16b, v5.16b
    shl  v15.2d, v17.2d, #10
    sri  v15.2d, v17.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x3, x26, x3, ror #15
    eor  v17.16b, v25.16b, v5.16b
    shl  v25.2d, v17.2d, #45
    sri  v25.2d, v17.2d, #19
    eor  x2, x29, x2, ror #61
    eor  x4, x30, x4, ror #34
    eor  v17.16b, v16.16b, v5.16b
    shl  v16.2d, v17.2d, #2
    sri  v16.2d, v17.2d, #62
    eor  x19, x26, x19, ror #63
    eor  x17, x29, x17, ror #24
    eor  v17.16b, v9.16b, v31.16b
    shl  v9.2d, v17.2d, #43
    sri  v9.2d, v17.2d, #21
    eor  x20, x30, x20, ror #39
    eor  x8, x26, x8, ror #39
    eor  v17.16b, v19.16b, v0.16b
    shl  v19.2d, v17.2d, #21
    sri  v19.2d, v17.2d, #43
    eor  x7, x29, x7, ror #50
    eor  x9, x30, x9, ror #10
    eor  v17.16b, v8.16b, v18.16b
    shl  v8.2d, v17.2d, #14
    sri  v8.2d, v17.2d, #50
    eor  x24, x26, x24, ror #44
    eor  x23, x29, x23, ror #28
    bic  v3.16b, v9.16b, v6.16b
    eor  v17.16b, v13.16b, v0.16b
    eor  v3.16b, v10.16b, v3.16b
    eor  x25, x30, x25, ror #51
    eor  x13, x26, x13, ror #26
    shl  v13.2d, v17.2d, #28
    bic  v21.16b, v19.16b, v9.16b
    sri  v13.2d, v17.2d, #36
    eor  x12, x29, x12, ror #42
    eor  x14, x30, x14, ror #28
    eor  v21.16b, v6.16b, v21.16b
    eor  v17.16b, v1.16b, v18.16b
    bic  v5.16b, v8.16b, v19.16b
    bic  x26, x6, x19, ror #48
    bic  x27, x25, x6, ror #24
    shl  v1.2d, v17.2d, #20
    eor  v9.16b, v9.16b, v5.16b
    sri  v1.2d, v17.2d, #44
    bic  x28, x12, x25, ror #23
    bic  x29, x0, x12, ror #53
    bic  v5.16b, v10.16b, v8.16b
    eor  v17.16b, v27.16b, v31.16b
    eor  v19.16b, v19.16b, v5.16b
    bic  x30, x19, x0, ror #44
    eor  x0, x26, x0, ror #28
    shl  v27.2d, v17.2d, #61
    bic  v5.16b, v6.16b, v10.16b
    sri  v27.2d, v17.2d, #3
    eor  x19, x27, x19, ror #8
    eor  x6, x28, x6, ror #47
    eor  v8.16b, v8.16b, v5.16b
    bic  v10.16b, v12.16b, v1.16b
    eor  v17.16b, v2.16b, v31.16b
    eor  x25, x29, x25, ror #12
    eor  x12, x30, x12, ror #33
    eor  v10.16b, v13.16b, v10.16b
    shl  v2.2d, v17.2d, #6
    bic  v6.16b, v25.16b, v12.16b
    movz x26, #0x800a
    eor  x0, x0, x26, ror #3
    sri  v2.2d, v17.2d, #58
    eor  v6.16b, v1.16b, v6.16b
    eor  v17.16b, v22.16b, v0.16b
    bic  x26, x5, x17, ror #50
    bic  x27, x24, x5, ror #42
    bic  v5.16b, v27.16b, v25.16b
    shl  v22.2d, v17.2d, #25
    eor  v12.16b, v12.16b, v5.16b
    bic  x28, x11, x24, ror #1
    bic  x29, x4, x11, ror #13
    sri  v22.2d, v17.2d, #39
    bic  v5.16b, v13.16b, v27.16b
    eor  v17.16b, v14.16b, v18.16b
    bic  x30, x17, x4, ror #22
    eor  x4, x26, x4, ror #8
    eor  v25.16b, v25.16b, v5.16b
    shl  v14.2d, v17.2d, #8
    bic  v5.16b, v1.16b, v13.16b
    eor  x17, x27, x17, ror #28
    eor  x5, x28, x5, ror #43
    sri  v14.2d, v17.2d, #56
    eor  v27.16b, v27.16b, v5.16b
    bic  v13.16b, v22.16b, v2.16b
    eor  x24, x29, x24, ror #14
    eor  x11, x30, x11, ror #35
    eor  v17.16b, v26.16b, v18.16b
    eor  v13.16b, v24.16b, v13.16b
    shl  v26.2d, v17.2d, #27
    bic  x26, x9, x16, ror #1
    bic  x27, x23, x9, ror #13
    bic  v1.16b, v14.16b, v22.16b
    sri  v26.2d, v17.2d, #37
    eor  v1.16b, v2.16b, v1.16b
    bic  x28, x10, x23, ror #13
    bic  x29, x3, x10, ror #47
    eor  v17.16b, v23.16b, v31.16b
    bic  v5.16b, v29.16b, v14.16b
    shl  v23.2d, v17.2d, #15
    bic  x30, x16, x3, ror #54
    eor  x3, x26, x3, ror #55
    eor  v22.16b, v22.16b, v5.16b
    sri  v23.2d, v17.2d, #49
    bic  v5.16b, v24.16b, v29.16b
    eor  x16, x27, x16, ror #14
    eor  x9, x28, x9, ror #26
    eor  v17.16b, v20.16b, v0.16b
    eor  v14.16b, v14.16b, v5.16b
    shl  v20.2d, v17.2d, #56
    eor  x23, x29, x23, ror #60
    eor  x10, x30, x10, ror #37
    bic  v5.16b, v2.16b, v24.16b
    sri  v20.2d, v17.2d, #8
    eor  v29.16b, v29.16b, v5.16b
    bic  x26, x8, x15, ror #38
    bic  x27, x22, x8, ror #54
    bic  v24.16b, v15.16b, v7.16b
    eor  v17.16b, v11.16b, v31.16b
    eor  v24.16b, v26.16b, v24.16b
    bic  x28, x14, x22, ror #23
    bic  x29, x2, x14, ror #1
    shl  v11.2d, v17.2d, #62
    bic  v2.16b, v23.16b, v15.16b
    sri  v11.2d, v17.2d, #2
    bic  x30, x15, x2, ror #12
    eor  x2, x26, x2, ror #50
    eor  v2.16b, v7.16b, v2.16b
    eor  v17.16b, v28.16b, v0.16b
    bic  v5.16b, v20.16b, v23.16b
    eor  x15, x27, x15, ror #28
    eor  x8, x28, x8, ror #13
    shl  v28.2d, v17.2d, #55
    eor  v15.16b, v15.16b, v5.16b
    sri  v28.2d, v17.2d, #9
    eor  x22, x29, x22, ror #24
    eor  x14, x30, x14, ror #13
    bic  v5.16b, v26.16b, v20.16b
    eor  v17.16b, v30.16b, v18.16b
    eor  v23.16b, v23.16b, v5.16b
    bic  x26, x7, x20, ror #14
    bic  x27, x21, x7, ror #5
    shl  v30.2d, v17.2d, #39
    bic  v5.16b, v7.16b, v26.16b
    sri  v30.2d, v17.2d, #25
    bic  x28, x13, x21, ror #25
    bic  x29, x1, x13, ror #45
    eor  v20.16b, v20.16b, v5.16b
    bic  v26.16b, v30.16b, v28.16b
    eor  v26.16b, v11.16b, v26.16b
    bic  x30, x20, x1, ror #39
    eor  x1, x26, x1, ror #53
    bic  v7.16b, v4.16b, v30.16b
    eor  v7.16b, v28.16b, v7.16b
    bic  v5.16b, v16.16b, v4.16b
    eor  x20, x27, x20, ror #19
    eor  x7, x28, x7, ror #30
    eor  v30.16b, v30.16b, v5.16b
    bic  v5.16b, v11.16b, v16.16b
    eor  v4.16b, v4.16b, v5.16b
    eor  x21, x29, x21, ror #6
    eor  x13, x30, x13, ror #20
    bic  v5.16b, v28.16b, v11.16b
    eor  v16.16b, v16.16b, v5.16b
    ldr  x26, [sp, #168]
    ld1r {v11.2d}, [x26], #8
    eor  v3.16b, v3.16b, v11.16b
    str  x26, [sp, #168]
    /* Round 19 */
    eor  v11.16b, v21.16b, v6.16b
    eor  v0.16b, v8.16b, v27.16b
    eor  v11.16b, v11.16b, v1.16b
    eor  x26, x4, x3, ror #11
    eor  x27, x19, x17, ror #7
    eor  v0.16b, v0.16b, v29.16b
    eor  v11.16b, v11.16b, v2.16b
    eor  v0.16b, v0.16b, v20.16b
    eor  x28, x6, x5, ror #29
    eor  x29, x25, x24, ror #5
    eor  v11.16b, v11.16b, v7.16b
    eor  v0.16b, v0.16b, v16.16b
    eor  v17.16b, v9.16b, v12.16b
    eor  x30, x12, x11, ror #27
    eor  x26, x26, x2, ror #57
    shl  v5.2d, v11.2d, #1
    eor  v18.16b, v19.16b, v25.16b
    sri  v5.2d, v11.2d, #63
    eor  x27, x27, x16, ror #47
    eor  x28, x28, x9, ror #57
    eor  v17.16b, v17.16b, v22.16b
    eor  v5.16b, v5.16b, v0.16b
    eor  v18.16b, v18.16b, v14.16b
    eor  x29, x29, x23, ror #63
    eor  x30, x30, x10, ror #53
    eor  v17.16b, v17.16b, v15.16b
    eor  v18.16b, v18.16b, v23.16b
    eor  v17.16b, v17.16b, v30.16b
    eor  x26, x26, x1, ror #31
    eor  x27, x27, x15, ror #52
    eor  v18.16b, v18.16b, v4.16b
    eor  v28.16b, v10.16b, v13.16b
    shl  v31.2d, v0.2d, #1
    eor  x28, x28, x8, ror #52
    eor  x29, x29, x22, ror #40
    eor  v28.16b, v28.16b, v24.16b
    sri  v31.2d, v0.2d, #63
    eor  v28.16b, v28.16b, v26.16b
    eor  x30, x30, x14, ror #8
    eor  x26, x26, x0, ror #39
    eor  v31.16b, v31.16b, v17.16b
    eor  v28.16b, v28.16b, v3.16b
    shl  v0.2d, v17.2d, #1
    eor  x27, x27, x20, ror #11
    eor  x28, x28, x7, ror #9
    eor  v3.16b, v3.16b, v5.16b
    sri  v0.2d, v17.2d, #63
    eor  v0.16b, v0.16b, v28.16b
    eor  x29, x29, x21, ror #17
    eor  x30, x30, x13, ror #22
    shl  v17.2d, v28.2d, #1
    sri  v17.2d, v28.2d, #63
    eor  v17.16b, v17.16b, v18.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #55
    shl  v28.2d, v18.2d, #1
    sri  v28.2d, v18.2d, #63
    eor  v28.16b, v28.16b, v11.16b
    eor  x0, x26, x0, ror #16
    eor  x4, x26, x4, ror #41
    eor  v11.16b, v10.16b, v5.16b
    shl  v10.2d, v11.2d, #36
    sri  v10.2d, v11.2d, #28
    eor  x3, x26, x3, ror #52
    eor  x2, x26, x2, ror #34
    eor  v11.16b, v13.16b, v5.16b
    shl  v13.2d, v11.2d, #3
    sri  v13.2d, v11.2d, #61
    eor  x1, x26, x1, ror #8
    eor  x26, x27, x29, ror #51
    eor  v11.16b, v24.16b, v5.16b
    shl  v24.2d, v11.2d, #41
    sri  v24.2d, v11.2d, #23
    ldr  x27, [sp, #176]
    eor  x6, x26, x6, ror #41
    eor  v11.16b, v26.16b, v5.16b
    shl  v26.2d, v11.2d, #18
    sri  v26.2d, v11.2d, #46
    eor  x5, x26, x5, ror #6
    eor  x9, x26, x9, ror #34
    eor  v11.16b, v21.16b, v0.16b
    shl  v21.2d, v11.2d, #1
    sri  v21.2d, v11.2d, #63
    eor  x8, x26, x8, ror #29
    eor  x7, x26, x7, ror #50
    eor  v11.16b, v6.16b, v0.16b
    shl  v6.2d, v11.2d, #44
    sri  v6.2d, v11.2d, #20
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  v11.16b, v1.16b, v0.16b
    shl  v1.2d, v11.2d, #10
    sri  v1.2d, v11.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x19, x26, x19, ror #15
    eor  v11.16b, v2.16b, v0.16b
    shl  v2.2d, v11.2d, #45
    sri  v2.2d, v11.2d, #19
    eor  x12, x29, x12, ror #20
    eor  x25, x30, x25, ror #11
    eor  v11.16b, v7.16b, v0.16b
    shl  v7.2d, v11.2d, #2
    sri  v7.2d, v11.2d, #62
    eor  x17, x26, x17, ror #22
    eor  x11, x29, x11, ror #47
    eor  v11.16b, v22.16b, v28.16b
    shl  v22.2d, v11.2d, #43
    sri  v22.2d, v11.2d, #21
    eor  x24, x30, x24, ror #16
    eor  x16, x26, x16, ror #62
    eor  v11.16b, v23.16b, v31.16b
    shl  v23.2d, v11.2d, #21
    sri  v23.2d, v11.2d, #43
    eor  x10, x29, x10, ror #9
    eor  x23, x30, x23, ror #10
    eor  v11.16b, v16.16b, v17.16b
    shl  v16.2d, v11.2d, #14
    sri  v16.2d, v11.2d, #50
    eor  x15, x26, x15, ror #3
    eor  x14, x29, x14, ror #28
    bic  v18.16b, v22.16b, v6.16b
    eor  v11.16b, v19.16b, v31.16b
    eor  v18.16b, v3.16b, v18.16b
    eor  x22, x30, x22, ror #51
    eor  x20, x26, x20, ror #26
    shl  v19.2d, v11.2d, #28
    bic  v5.16b, v23.16b, v22.16b
    sri  v19.2d, v11.2d, #36
    eor  x13, x29, x13, ror #42
    eor  x21, x30, x21, ror #28
    eor  v5.16b, v6.16b, v5.16b
    eor  v11.16b, v27.16b, v17.16b
    bic  v0.16b, v16.16b, v23.16b
    bic  x26, x9, x17, ror #48
    bic  x27, x22, x9, ror #1
    shl  v27.2d, v11.2d, #20
    eor  v22.16b, v22.16b, v0.16b
    sri  v27.2d, v11.2d, #44
    bic  x28, x13, x22, ror #46
    bic  x29, x0, x13, ror #30
    bic  v0.16b, v3.16b, v16.16b
    eor  v11.16b, v30.16b, v28.16b
    eor  v23.16b, v23.16b, v0.16b
    bic  x30, x17, x0, ror #3
    eor  x0, x26, x0, ror #51
    shl  v30.2d, v11.2d, #61
    bic  v0.16b, v6.16b, v3.16b
    sri  v30.2d, v11.2d, #3
    eor  x17, x27, x17, ror #49
    eor  x9, x28, x9, ror #47
    eor  v16.16b, v16.16b, v0.16b
    bic  v3.16b, v13.16b, v27.16b
    eor  v11.16b, v12.16b, v28.16b
    eor  x22, x29, x22, ror #12
    eor  x13, x30, x13, ror #33
    eor  v3.16b, v19.16b, v3.16b
    shl  v12.2d, v11.2d, #6
    bic  v6.16b, v2.16b, v13.16b
    movz x26, #0xa
    movk x26, #0x8000, lsl #16
    sri  v12.2d, v11.2d, #58
    eor  v6.16b, v27.16b, v6.16b
    eor  v11.16b, v14.16b, v31.16b
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #6
    bic  v0.16b, v30.16b, v2.16b
    shl  v14.2d, v11.2d, #25
    eor  v13.16b, v13.16b, v0.16b
    bic  x26, x3, x11, ror #27
    bic  x27, x15, x3, ror #1
    sri  v14.2d, v11.2d, #39
    bic  v0.16b, v19.16b, v30.16b
    eor  v11.16b, v20.16b, v17.16b
    bic  x28, x7, x15, ror #1
    bic  x29, x25, x7, ror #54
    eor  v2.16b, v2.16b, v0.16b
    shl  v20.2d, v11.2d, #8
    bic  v0.16b, v27.16b, v19.16b
    bic  x30, x11, x25, ror #45
    eor  x25, x26, x25, ror #8
    sri  v20.2d, v11.2d, #56
    eor  v30.16b, v30.16b, v0.16b
    bic  v19.16b, v14.16b, v12.16b
    eor  x11, x27, x11, ror #28
    eor  x3, x28, x3, ror #2
    eor  v11.16b, v8.16b, v17.16b
    eor  v19.16b, v21.16b, v19.16b
    shl  v8.2d, v11.2d, #27
    eor  x15, x29, x15, ror #55
    eor  x7, x30, x7, ror #35
    bic  v27.16b, v20.16b, v14.16b
    sri  v8.2d, v11.2d, #37
    eor  v27.16b, v12.16b, v27.16b
    bic  x26, x23, x5, ror #42
    bic  x27, x14, x23, ror #36
    eor  v11.16b, v15.16b, v28.16b
    bic  v0.16b, v26.16b, v20.16b
    shl  v15.2d, v11.2d, #15
    bic  x28, x1, x14, ror #54
    bic  x29, x19, x1, ror #6
    eor  v14.16b, v14.16b, v0.16b
    sri  v15.2d, v11.2d, #49
    bic  v0.16b, v21.16b, v26.16b
    bic  x30, x5, x19, ror #54
    eor  x19, x26, x19, ror #32
    eor  v11.16b, v4.16b, v31.16b
    eor  v20.16b, v20.16b, v0.16b
    shl  v4.2d, v11.2d, #56
    eor  x5, x27, x5, ror #14
    eor  x23, x28, x23, ror #26
    bic  v0.16b, v12.16b, v21.16b
    sri  v4.2d, v11.2d, #8
    eor  v26.16b, v26.16b, v0.16b
    eor  x14, x29, x14, ror #60
    eor  x1, x30, x1, ror #60
    bic  v21.16b, v1.16b, v10.16b
    eor  v11.16b, v9.16b, v28.16b
    eor  v21.16b, v8.16b, v21.16b
    bic  x26, x16, x4, ror #61
    bic  x27, x8, x16, ror #54
    shl  v9.2d, v11.2d, #62
    bic  v12.16b, v15.16b, v1.16b
    sri  v9.2d, v11.2d, #2
    bic  x28, x21, x8
    bic  x29, x12, x21, ror #24
    eor  v12.16b, v10.16b, v12.16b
    eor  v11.16b, v25.16b, v31.16b
    bic  v0.16b, v4.16b, v15.16b
    bic  x30, x4, x12, ror #53
    eor  x12, x26, x12, ror #50
    shl  v25.2d, v11.2d, #55
    eor  v1.16b, v1.16b, v0.16b
    sri  v25.2d, v11.2d, #9
    eor  x4, x27, x4, ror #51
    eor  x16, x28, x16, ror #54
    bic  v0.16b, v8.16b, v4.16b
    eor  v11.16b, v29.16b, v17.16b
    eor  v15.16b, v15.16b, v0.16b
    eor  x8, x29, x8, ror #24
    eor  x21, x30, x21, ror #13
    shl  v29.2d, v11.2d, #39
    bic  v0.16b, v10.16b, v8.16b
    sri  v29.2d, v11.2d, #25
    bic  x26, x10, x24, ror #37
    bic  x27, x2, x10, ror #46
    eor  v4.16b, v4.16b, v0.16b
    bic  v8.16b, v29.16b, v25.16b
    eor  v8.16b, v9.16b, v8.16b
    bic  x28, x20, x2, ror #48
    bic  x29, x6, x20, ror #45
    bic  v10.16b, v24.16b, v29.16b
    eor  v10.16b, v25.16b, v10.16b
    bic  v0.16b, v7.16b, v24.16b
    bic  x30, x24, x6, ror #16
    eor  x6, x26, x6, ror #53
    eor  v29.16b, v29.16b, v0.16b
    bic  v0.16b, v9.16b, v7.16b
    eor  v24.16b, v24.16b, v0.16b
    eor  x24, x27, x24, ror #19
    eor  x10, x28, x10, ror #30
    bic  v0.16b, v25.16b, v9.16b
    eor  v7.16b, v7.16b, v0.16b
    eor  x2, x29, x2, ror #29
    eor  x20, x30, x20, ror #61
    ldr  x26, [sp, #168]
    ld1r {v9.2d}, [x26], #8
    eor  v18.16b, v18.16b, v9.16b
    str  x26, [sp, #168]
    /* Round 20 */
    eor  v9.16b, v5.16b, v6.16b
    eor  v31.16b, v16.16b, v30.16b
    eor  v9.16b, v9.16b, v27.16b
    eor  x26, x25, x19, ror #11
    eor  x27, x17, x11, ror #48
    eor  v31.16b, v31.16b, v26.16b
    eor  v9.16b, v9.16b, v12.16b
    eor  v31.16b, v31.16b, v4.16b
    eor  x28, x9, x3, ror #29
    eor  x29, x22, x15, ror #5
    eor  v9.16b, v9.16b, v10.16b
    eor  v31.16b, v31.16b, v7.16b
    eor  v11.16b, v22.16b, v13.16b
    eor  x30, x13, x7, ror #27
    eor  x26, x26, x12, ror #34
    shl  v0.2d, v9.2d, #1
    eor  v17.16b, v23.16b, v2.16b
    sri  v0.2d, v9.2d, #63
    eor  x27, x27, x5, ror #24
    eor  x28, x28, x23, ror #16
    eor  v11.16b, v11.16b, v14.16b
    eor  v0.16b, v0.16b, v31.16b
    eor  v17.16b, v17.16b, v20.16b
    eor  x29, x29, x14, ror #40
    eor  x30, x30, x1, ror #53
    eor  v11.16b, v11.16b, v1.16b
    eor  v17.16b, v17.16b, v15.16b
    eor  v11.16b, v11.16b, v29.16b
    eor  x26, x26, x6, ror #8
    eor  x27, x27, x4, ror #29
    eor  v17.16b, v17.16b, v24.16b
    eor  v25.16b, v3.16b, v19.16b
    shl  v28.2d, v31.2d, #1
    eor  x28, x28, x16, ror #11
    eor  x29, x29, x8, ror #17
    eor  v25.16b, v25.16b, v21.16b
    sri  v28.2d, v31.2d, #63
    eor  v25.16b, v25.16b, v8.16b
    eor  x30, x30, x21, ror #31
    eor  x26, x26, x0, ror #16
    eor  v28.16b, v28.16b, v11.16b
    eor  v25.16b, v25.16b, v18.16b
    shl  v31.2d, v11.2d, #1
    eor  x27, x27, x24, ror #11
    eor  x28, x28, x10, ror #9
    eor  v18.16b, v18.16b, v0.16b
    sri  v31.2d, v11.2d, #63
    eor  v31.16b, v31.16b, v25.16b
    eor  x29, x29, x2, ror #58
    eor  x30, x30, x20, ror #45
    shl  v11.2d, v25.2d, #1
    sri  v11.2d, v25.2d, #63
    eor  v11.16b, v11.16b, v17.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #14
    shl  v25.2d, v17.2d, #1
    sri  v25.2d, v17.2d, #63
    eor  v25.16b, v25.16b, v9.16b
    eor  x0, x26, x0, ror #16
    eor  x25, x26, x25
    eor  v9.16b, v3.16b, v0.16b
    shl  v3.2d, v9.2d, #36
    sri  v3.2d, v9.2d, #28
    eor  x19, x26, x19, ror #11
    eor  x12, x26, x12, ror #34
    eor  v9.16b, v19.16b, v0.16b
    shl  v19.2d, v9.2d, #3
    sri  v19.2d, v9.2d, #61
    eor  x6, x26, x6, ror #8
    eor  x26, x27, x29, ror #51
    eor  v9.16b, v21.16b, v0.16b
    shl  v21.2d, v9.2d, #41
    sri  v21.2d, v9.2d, #23
    ldr  x27, [sp, #176]
    eor  x9, x26, x9, ror #18
    eor  v9.16b, v8.16b, v0.16b
    shl  v8.2d, v9.2d, #18
    sri  v8.2d, v9.2d, #46
    eor  x3, x26, x3, ror #47
    eor  x23, x26, x23, ror #34
    eor  v9.16b, v5.16b, v31.16b
    shl  v5.2d, v9.2d, #1
    sri  v5.2d, v9.2d, #63
    eor  x16, x26, x16, ror #29
    eor  x10, x26, x10, ror #27
    eor  v9.16b, v6.16b, v31.16b
    shl  v6.2d, v9.2d, #44
    sri  v6.2d, v9.2d, #20
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  v9.16b, v27.16b, v31.16b
    shl  v27.2d, v9.2d, #10
    sri  v27.2d, v9.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x17, x26, x17, ror #15
    eor  v9.16b, v12.16b, v31.16b
    shl  v12.2d, v9.2d, #45
    sri  v12.2d, v9.2d, #19
    eor  x13, x29, x13, ror #61
    eor  x22, x30, x22, ror #34
    eor  v9.16b, v10.16b, v31.16b
    shl  v10.2d, v9.2d, #2
    sri  v10.2d, v9.2d, #62
    eor  x11, x26, x11, ror #63
    eor  x7, x29, x7, ror #24
    eor  v9.16b, v14.16b, v25.16b
    shl  v14.2d, v9.2d, #43
    sri  v14.2d, v9.2d, #21
    eor  x15, x30, x15, ror #39
    eor  x5, x26, x5, ror #39
    eor  v9.16b, v15.16b, v28.16b
    shl  v15.2d, v9.2d, #21
    sri  v15.2d, v9.2d, #43
    eor  x1, x29, x1, ror #50
    eor  x14, x30, x14, ror #10
    eor  v9.16b, v7.16b, v11.16b
    shl  v7.2d, v9.2d, #14
    sri  v7.2d, v9.2d, #50
    eor  x4, x26, x4, ror #44
    eor  x21, x29, x21, ror #28
    bic  v17.16b, v14.16b, v6.16b
    eor  v9.16b, v23.16b, v28.16b
    eor  v17.16b, v18.16b, v17.16b
    eor  x8, x30, x8, ror #51
    eor  x24, x26, x24, ror #26
    shl  v23.2d, v9.2d, #28
    bic  v0.16b, v15.16b, v14.16b
    sri  v23.2d, v9.2d, #36
    eor  x20, x29, x20, ror #42
    eor  x2, x30, x2, ror #28
    eor  v0.16b, v6.16b, v0.16b
    eor  v9.16b, v30.16b, v11.16b
    bic  v31.16b, v7.16b, v15.16b
    bic  x26, x23, x11, ror #48
    bic  x27, x8, x23, ror #24
    shl  v30.2d, v9.2d, #20
    eor  v14.16b, v14.16b, v31.16b
    sri  v30.2d, v9.2d, #44
    bic  x28, x20, x8, ror #23
    bic  x29, x0, x20, ror #53
    bic  v31.16b, v18.16b, v7.16b
    eor  v9.16b, v29.16b, v25.16b
    eor  v15.16b, v15.16b, v31.16b
    bic  x30, x11, x0, ror #44
    eor  x0, x26, x0, ror #28
    shl  v29.2d, v9.2d, #61
    bic  v31.16b, v6.16b, v18.16b
    sri  v29.2d, v9.2d, #3
    eor  x11, x27, x11, ror #8
    eor  x23, x28, x23, ror #47
    eor  v7.16b, v7.16b, v31.16b
    bic  v18.16b, v19.16b, v30.16b
    eor  v9.16b, v13.16b, v25.16b
    eor  x8, x29, x8, ror #12
    eor  x20, x30, x20, ror #33
    eor  v18.16b, v23.16b, v18.16b
    shl  v13.2d, v9.2d, #6
    bic  v6.16b, v12.16b, v19.16b
    movz x26, #0x8081
    movk x26, #0x8000, lsl #16
    sri  v13.2d, v9.2d, #58
    eor  v6.16b, v30.16b, v6.16b
    eor  v9.16b, v20.16b, v28.16b
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #50
    bic  v31.16b, v29.16b, v12.16b
    shl  v20.2d, v9.2d, #25
    eor  v19.16b, v19.16b, v31.16b
    bic  x26, x19, x7, ror #50
    bic  x27, x4, x19, ror #42
    sri  v20.2d, v9.2d, #39
    bic  v31.16b, v23.16b, v29.16b
    eor  v9.16b, v4.16b, v11.16b
    bic  x28, x10, x4, ror #1
    bic  x29, x22, x10, ror #13
    eor  v12.16b, v12.16b, v31.16b
    shl  v4.2d, v9.2d, #8
    bic  v31.16b, v30.16b, v23.16b
    bic  x30, x7, x22, ror #22
    eor  x22, x26, x22, ror #8
    sri  v4.2d, v9.2d, #56
    eor  v29.16b, v29.16b, v31.16b
    bic  v23.16b, v20.16b, v13.16b
    eor  x7, x27, x7, ror #28
    eor  x19, x28, x19, ror #43
    eor  v9.16b, v16.16b, v11.16b
    eor  v23.16b, v5.16b, v23.16b
    shl  v16.2d, v9.2d, #27
    eor  x4, x29, x4, ror #14
    eor  x10, x30, x10, ror #35
    bic  v30.16b, v4.16b, v20.16b
    sri  v16.2d, v9.2d, #37
    eor  v30.16b, v13.16b, v30.16b
    bic  x26, x14, x3, ror #1
    bic  x27, x21, x14, ror #13
    eor  v9.16b, v1.16b, v25.16b
    bic  v31.16b, v8.16b, v4.16b
    shl  v1.2d, v9.2d, #15
    bic  x28, x6, x21, ror #13
    bic  x29, x17, x6, ror #47
    eor  v20.16b, v20.16b, v31.16b
    sri  v1.2d, v9.2d, #49
    bic  v31.16b, v5.16b, v8.16b
    bic  x30, x3, x17, ror #54
    eor  x17, x26, x17, ror #55
    eor  v9.16b, v24.16b, v28.16b
    eor  v4.16b, v4.16b, v31.16b
    shl  v24.2d, v9.2d, #56
    eor  x3, x27, x3, ror #14
    eor  x14, x28, x14, ror #26
    bic  v31.16b, v13.16b, v5.16b
    sri  v24.2d, v9.2d, #8
    eor  v8.16b, v8.16b, v31.16b
    eor  x21, x29, x21, ror #60
    eor  x6, x30, x6, ror #37
    bic  v5.16b, v27.16b, v3.16b
    eor  v9.16b, v22.16b, v25.16b
    eor  v5.16b, v16.16b, v5.16b
    bic  x26, x5, x25, ror #38
    bic  x27, x16, x5, ror #54
    shl  v22.2d, v9.2d, #62
    bic  v13.16b, v1.16b, v27.16b
    sri  v22.2d, v9.2d, #2
    bic  x28, x2, x16, ror #23
    bic  x29, x13, x2, ror #1
    eor  v13.16b, v3.16b, v13.16b
    eor  v9.16b, v2.16b, v28.16b
    bic  v31.16b, v24.16b, v1.16b
    bic  x30, x25, x13, ror #12
    eor  x13, x26, x13, ror #50
    shl  v2.2d, v9.2d, #55
    eor  v27.16b, v27.16b, v31.16b
    sri  v2.2d, v9.2d, #9
    eor  x25, x27, x25, ror #28
    eor  x5, x28, x5, ror #13
    bic  v31.16b, v16.16b, v24.16b
    eor  v9.16b, v26.16b, v11.16b
    eor  v1.16b, v1.16b, v31.16b
    eor  x16, x29, x16, ror #24
    eor  x2, x30, x2, ror #13
    shl  v26.2d, v9.2d, #39
    bic  v31.16b, v3.16b, v16.16b
    sri  v26.2d, v9.2d, #25
    bic  x26, x1, x15, ror #14
    bic  x27, x12, x1, ror #5
    eor  v24.16b, v24.16b, v31.16b
    bic  v16.16b, v26.16b, v2.16b
    eor  v16.16b, v22.16b, v16.16b
    bic  x28, x24, x12, ror #25
    bic  x29, x9, x24, ror #45
    bic  v3.16b, v21.16b, v26.16b
    eor  v3.16b, v2.16b, v3.16b
    bic  v31.16b, v10.16b, v21.16b
    bic  x30, x15, x9, ror #39
    eor  x9, x26, x9, ror #53
    eor  v26.16b, v26.16b, v31.16b
    bic  v31.16b, v22.16b, v10.16b
    eor  v21.16b, v21.16b, v31.16b
    eor  x15, x27, x15, ror #19
    eor  x1, x28, x1, ror #30
    bic  v31.16b, v2.16b, v22.16b
    eor  v10.16b, v10.16b, v31.16b
    eor  x12, x29, x12, ror #6
    eor  x24, x30, x24, ror #20
    ldr  x26, [sp, #168]
    ld1r {v22.2d}, [x26], #8
    eor  v17.16b, v17.16b, v22.16b
    str  x26, [sp, #168]
    /* Round 21 */
    eor  v22.16b, v0.16b, v6.16b
    eor  v28.16b, v7.16b, v29.16b
    eor  v22.16b, v22.16b, v30.16b
    eor  x26, x22, x17, ror #11
    eor  x27, x11, x7, ror #7
    eor  v28.16b, v28.16b, v8.16b
    eor  v22.16b, v22.16b, v13.16b
    eor  v28.16b, v28.16b, v24.16b
    eor  x28, x23, x19, ror #29
    eor  x29, x8, x4, ror #5
    eor  v22.16b, v22.16b, v3.16b
    eor  v28.16b, v28.16b, v10.16b
    eor  v9.16b, v14.16b, v19.16b
    eor  x30, x20, x10, ror #27
    eor  x26, x26, x13, ror #57
    shl  v31.2d, v22.2d, #1
    eor  v11.16b, v15.16b, v12.16b
    sri  v31.2d, v22.2d, #63
    eor  x27, x27, x3, ror #47
    eor  x28, x28, x14, ror #57
    eor  v9.16b, v9.16b, v20.16b
    eor  v31.16b, v31.16b, v28.16b
    eor  v11.16b, v11.16b, v4.16b
    eor  x29, x29, x21, ror #63
    eor  x30, x30, x6, ror #53
    eor  v9.16b, v9.16b, v27.16b
    eor  v11.16b, v11.16b, v1.16b
    eor  v9.16b, v9.16b, v26.16b
    eor  x26, x26, x9, ror #31
    eor  x27, x27, x25, ror #52
    eor  v11.16b, v11.16b, v21.16b
    eor  v2.16b, v18.16b, v23.16b
    shl  v25.2d, v28.2d, #1
    eor  x28, x28, x5, ror #52
    eor  x29, x29, x16, ror #40
    eor  v2.16b, v2.16b, v5.16b
    sri  v25.2d, v28.2d, #63
    eor  v2.16b, v2.16b, v16.16b
    eor  x30, x30, x2, ror #8
    eor  x26, x26, x0, ror #39
    eor  v25.16b, v25.16b, v9.16b
    eor  v2.16b, v2.16b, v17.16b
    shl  v28.2d, v9.2d, #1
    eor  x27, x27, x15, ror #11
    eor  x28, x28, x1, ror #9
    eor  v17.16b, v17.16b, v31.16b
    sri  v28.2d, v9.2d, #63
    eor  v28.16b, v28.16b, v2.16b
    eor  x29, x29, x12, ror #17
    eor  x30, x30, x24, ror #22
    shl  v9.2d, v2.2d, #1
    sri  v9.2d, v2.2d, #63
    eor  v9.16b, v9.16b, v11.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #55
    shl  v2.2d, v11.2d, #1
    sri  v2.2d, v11.2d, #63
    eor  v2.16b, v2.16b, v22.16b
    eor  x0, x26, x0, ror #16
    eor  x22, x26, x22, ror #41
    eor  v22.16b, v18.16b, v31.16b
    shl  v18.2d, v22.2d, #36
    sri  v18.2d, v22.2d, #28
    eor  x17, x26, x17, ror #52
    eor  x13, x26, x13, ror #34
    eor  v22.16b, v23.16b, v31.16b
    shl  v23.2d, v22.2d, #3
    sri  v23.2d, v22.2d, #61
    eor  x9, x26, x9, ror #8
    eor  x26, x27, x29, ror #51
    eor  v22.16b, v5.16b, v31.16b
    shl  v5.2d, v22.2d, #41
    sri  v5.2d, v22.2d, #23
    ldr  x27, [sp, #176]
    eor  x23, x26, x23, ror #41
    eor  v22.16b, v16.16b, v31.16b
    shl  v16.2d, v22.2d, #18
    sri  v16.2d, v22.2d, #46
    eor  x19, x26, x19, ror #6
    eor  x14, x26, x14, ror #34
    eor  v22.16b, v0.16b, v28.16b
    shl  v0.2d, v22.2d, #1
    sri  v0.2d, v22.2d, #63
    eor  x5, x26, x5, ror #29
    eor  x1, x26, x1, ror #50
    eor  v22.16b, v6.16b, v28.16b
    shl  v6.2d, v22.2d, #44
    sri  v6.2d, v22.2d, #20
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  v22.16b, v30.16b, v28.16b
    shl  v30.2d, v22.2d, #10
    sri  v30.2d, v22.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x11, x26, x11, ror #15
    eor  v22.16b, v13.16b, v28.16b
    shl  v13.2d, v22.2d, #45
    sri  v13.2d, v22.2d, #19
    eor  x20, x29, x20, ror #20
    eor  x8, x30, x8, ror #11
    eor  v22.16b, v3.16b, v28.16b
    shl  v3.2d, v22.2d, #2
    sri  v3.2d, v22.2d, #62
    eor  x7, x26, x7, ror #22
    eor  x10, x29, x10, ror #47
    eor  v22.16b, v20.16b, v2.16b
    shl  v20.2d, v22.2d, #43
    sri  v20.2d, v22.2d, #21
    eor  x4, x30, x4, ror #16
    eor  x3, x26, x3, ror #62
    eor  v22.16b, v1.16b, v25.16b
    shl  v1.2d, v22.2d, #21
    sri  v1.2d, v22.2d, #43
    eor  x6, x29, x6, ror #9
    eor  x21, x30, x21, ror #10
    eor  v22.16b, v10.16b, v9.16b
    shl  v10.2d, v22.2d, #14
    sri  v10.2d, v22.2d, #50
    eor  x25, x26, x25, ror #3
    eor  x2, x29, x2, ror #28
    bic  v11.16b, v20.16b, v6.16b
    eor  v22.16b, v15.16b, v25.16b
    eor  v11.16b, v17.16b, v11.16b
    eor  x16, x30, x16, ror #51
    eor  x15, x26, x15, ror #26
    shl  v15.2d, v22.2d, #28
    bic  v31.16b, v1.16b, v20.16b
    sri  v15.2d, v22.2d, #36
    eor  x24, x29, x24, ror #42
    eor  x12, x30, x12, ror #28
    eor  v31.16b, v6.16b, v31.16b
    eor  v22.16b, v29.16b, v9.16b
    bic  v28.16b, v10.16b, v1.16b
    bic  x26, x14, x7, ror #48
    bic  x27, x16, x14, ror #1
    shl  v29.2d, v22.2d, #20
    eor  v20.16b, v20.16b, v28.16b
    sri  v29.2d, v22.2d, #44
    bic  x28, x24, x16, ror #46
    bic  x29, x0, x24, ror #30
    bic  v28.16b, v17.16b, v10.16b
    eor  v22.16b, v26.16b, v2.16b
    eor  v1.16b, v1.16b, v28.16b
    bic  x30, x7, x0, ror #3
    eor  x0, x26, x0, ror #51
    shl  v26.2d, v22.2d, #61
    bic  v28.16b, v6.16b, v17.16b
    sri  v26.2d, v22.2d, #3
    eor  x7, x27, x7, ror #49
    eor  x14, x28, x14, ror #47
    eor  v10.16b, v10.16b, v28.16b
    bic  v17.16b, v23.16b, v29.16b
    eor  v22.16b, v19.16b, v2.16b
    eor  x16, x29, x16, ror #12
    eor  x24, x30, x24, ror #33
    eor  v17.16b, v15.16b, v17.16b
    shl  v19.2d, v22.2d, #6
    bic  v6.16b, v13.16b, v23.16b
    movz x26, #0x8080
    movk x26, #0x8000, lsl #48
    sri  v19.2d, v22.2d, #58
    eor  v6.16b, v29.16b, v6.16b
    eor  v22.16b, v4.16b, v25.16b
    eor  x0, x0, x26, ror #53
    bic  x26, x17, x10, ror #27
    bic  v28.16b, v26.16b, v13.16b
    shl  v4.2d, v22.2d, #25
    eor  v23.16b, v23.16b, v28.16b
    bic  x27, x25, x17, ror #1
    bic  x28, x1, x25, ror #1
    sri  v4.2d, v22.2d, #39
    bic  v28.16b, v15.16b, v26.16b
    eor  v22.16b, v24.16b, v9.16b
    bic  x29, x8, x1, ror #54
    bic  x30, x10, x8, ror #45
    eor  v13.16b, v13.16b, v28.16b
    shl  v24.2d, v22.2d, #8
    bic  v28.16b, v29.16b, v15.16b
    eor  x8, x26, x8, ror #8
    eor  x10, x27, x10, ror #28
    sri  v24.2d, v22.2d, #56
    eor  v26.16b, v26.16b, v28.16b
    bic  v15.16b, v4.16b, v19.16b
    eor  x17, x28, x17, ror #2
    eor  x25, x29, x25, ror #55
    eor  v22.16b, v7.16b, v9.16b
    eor  v15.16b, v0.16b, v15.16b
    shl  v7.2d, v22.2d, #27
    eor  x1, x30, x1, ror #35
    bic  x26, x21, x19, ror #42
    bic  v29.16b, v24.16b, v4.16b
    sri  v7.2d, v22.2d, #37
    eor  v29.16b, v19.16b, v29.16b
    bic  x27, x2, x21, ror #36
    bic  x28, x9, x2, ror #54
    eor  v22.16b, v27.16b, v2.16b
    bic  v28.16b, v16.16b, v24.16b
    shl  v27.2d, v22.2d, #15
    bic  x29, x11, x9, ror #6
    bic  x30, x19, x11, ror #54
    eor  v4.16b, v4.16b, v28.16b
    sri  v27.2d, v22.2d, #49
    bic  v28.16b, v0.16b, v16.16b
    eor  x11, x26, x11, ror #32
    eor  x19, x27, x19, ror #14
    eor  v22.16b, v21.16b, v25.16b
    eor  v24.16b, v24.16b, v28.16b
    shl  v21.2d, v22.2d, #56
    eor  x21, x28, x21, ror #26
    eor  x2, x29, x2, ror #60
    bic  v28.16b, v19.16b, v0.16b
    sri  v21.2d, v22.2d, #8
    eor  v16.16b, v16.16b, v28.16b
    eor  x9, x30, x9, ror #60
    bic  x26, x3, x22, ror #61
    bic  v0.16b, v30.16b, v18.16b
    eor  v22.16b, v14.16b, v2.16b
    eor  v0.16b, v7.16b, v0.16b
    bic  x27, x5, x3, ror #54
    bic  x28, x12, x5
    shl  v14.2d, v22.2d, #62
    bic  v19.16b, v27.16b, v30.16b
    sri  v14.2d, v22.2d, #2
    bic  x29, x20, x12, ror #24
    bic  x30, x22, x20, ror #53
    eor  v19.16b, v18.16b, v19.16b
    eor  v22.16b, v12.16b, v25.16b
    bic  v28.16b, v21.16b, v27.16b
    eor  x20, x26, x20, ror #50
    eor  x22, x27, x22, ror #51
    shl  v12.2d, v22.2d, #55
    eor  v30.16b, v30.16b, v28.16b
    sri  v12.2d, v22.2d, #9
    eor  x3, x28, x3, ror #54
    eor  x5, x29, x5, ror #24
    bic  v28.16b, v7.16b, v21.16b
    eor  v22.16b, v8.16b, v9.16b
    eor  v27.16b, v27.16b, v28.16b
    eor  x12, x30, x12, ror #13
    bic  x26, x6, x4, ror #37
    shl  v8.2d, v22.2d, #39
    bic  v28.16b, v18.16b, v7.16b
    sri  v8.2d, v22.2d, #25
    bic  x27, x13, x6, ror #46
    bic  x28, x15, x13, ror #48
    eor  v21.16b, v21.16b, v28.16b
    bic  v7.16b, v8.16b, v12.16b
    eor  v7.16b, v14.16b, v7.16b
    bic  x29, x23, x15, ror #45
    bic  x30, x4, x23, ror #16
    bic  v18.16b, v5.16b, v8.16b
    eor  v18.16b, v12.16b, v18.16b
    bic  v28.16b, v3.16b, v5.16b
    eor  x23, x26, x23, ror #53
    eor  x4, x27, x4, ror #19
    eor  v8.16b, v8.16b, v28.16b
    bic  v28.16b, v14.16b, v3.16b
    eor  v5.16b, v5.16b, v28.16b
    eor  x6, x28, x6, ror #30
    eor  x13, x29, x13, ror #29
    bic  v28.16b, v12.16b, v14.16b
    eor  v3.16b, v3.16b, v28.16b
    eor  x15, x30, x15, ror #61
    ldr  x26, [sp, #168]
    ld1r {v14.2d}, [x26], #8
    eor  v11.16b, v11.16b, v14.16b
    str  x26, [sp, #168]
    /* Round 22 */
    eor  v14.16b, v31.16b, v6.16b
    eor  v25.16b, v10.16b, v26.16b
    eor  v14.16b, v14.16b, v29.16b
    eor  x26, x8, x11, ror #11
    eor  x27, x7, x10, ror #48
    eor  v25.16b, v25.16b, v16.16b
    eor  v14.16b, v14.16b, v19.16b
    eor  v25.16b, v25.16b, v21.16b
    eor  x28, x14, x17, ror #29
    eor  x29, x16, x25, ror #5
    eor  v14.16b, v14.16b, v18.16b
    eor  v25.16b, v25.16b, v3.16b
    eor  v22.16b, v20.16b, v23.16b
    eor  x30, x24, x1, ror #27
    eor  x26, x26, x20, ror #34
    shl  v28.2d, v14.2d, #1
    eor  v9.16b, v1.16b, v13.16b
    sri  v28.2d, v14.2d, #63
    eor  x27, x27, x19, ror #24
    eor  x28, x28, x21, ror #16
    eor  v22.16b, v22.16b, v4.16b
    eor  v28.16b, v28.16b, v25.16b
    eor  v9.16b, v9.16b, v24.16b
    eor  x29, x29, x2, ror #40
    eor  x30, x30, x9, ror #53
    eor  v22.16b, v22.16b, v30.16b
    eor  v9.16b, v9.16b, v27.16b
    eor  v22.16b, v22.16b, v8.16b
    eor  x26, x26, x23, ror #8
    eor  x27, x27, x22, ror #29
    eor  v9.16b, v9.16b, v5.16b
    eor  v12.16b, v17.16b, v15.16b
    shl  v2.2d, v25.2d, #1
    eor  x28, x28, x3, ror #11
    eor  x29, x29, x5, ror #17
    eor  v12.16b, v12.16b, v0.16b
    sri  v2.2d, v25.2d, #63
    eor  v12.16b, v12.16b, v7.16b
    eor  x30, x30, x12, ror #31
    eor  x26, x26, x0, ror #16
    eor  v2.16b, v2.16b, v22.16b
    eor  v12.16b, v12.16b, v11.16b
    shl  v25.2d, v22.2d, #1
    eor  x27, x27, x4, ror #11
    eor  x28, x28, x6, ror #9
    eor  v11.16b, v11.16b, v28.16b
    sri  v25.2d, v22.2d, #63
    eor  v25.16b, v25.16b, v12.16b
    eor  x29, x29, x13, ror #58
    eor  x30, x30, x15, ror #45
    shl  v22.2d, v12.2d, #1
    sri  v22.2d, v12.2d, #63
    eor  v22.16b, v22.16b, v9.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #14
    shl  v12.2d, v9.2d, #1
    sri  v12.2d, v9.2d, #63
    eor  v12.16b, v12.16b, v14.16b
    eor  x0, x26, x0, ror #16
    eor  x8, x26, x8
    eor  v14.16b, v17.16b, v28.16b
    shl  v17.2d, v14.2d, #36
    sri  v17.2d, v14.2d, #28
    eor  x11, x26, x11, ror #11
    eor  x20, x26, x20, ror #34
    eor  v14.16b, v15.16b, v28.16b
    shl  v15.2d, v14.2d, #3
    sri  v15.2d, v14.2d, #61
    eor  x23, x26, x23, ror #8
    eor  x26, x27, x29, ror #51
    eor  v14.16b, v0.16b, v28.16b
    shl  v0.2d, v14.2d, #41
    sri  v0.2d, v14.2d, #23
    ldr  x27, [sp, #176]
    eor  x14, x26, x14, ror #18
    eor  v14.16b, v7.16b, v28.16b
    shl  v7.2d, v14.2d, #18
    sri  v7.2d, v14.2d, #46
    eor  x17, x26, x17, ror #47
    eor  x21, x26, x21, ror #34
    eor  v14.16b, v31.16b, v25.16b
    shl  v31.2d, v14.2d, #1
    sri  v31.2d, v14.2d, #63
    eor  x3, x26, x3, ror #29
    eor  x6, x26, x6, ror #27
    eor  v14.16b, v6.16b, v25.16b
    shl  v6.2d, v14.2d, #44
    sri  v6.2d, v14.2d, #20
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  v14.16b, v29.16b, v25.16b
    shl  v29.2d, v14.2d, #10
    sri  v29.2d, v14.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x7, x26, x7, ror #15
    eor  v14.16b, v19.16b, v25.16b
    shl  v19.2d, v14.2d, #45
    sri  v19.2d, v14.2d, #19
    eor  x24, x29, x24, ror #61
    eor  x16, x30, x16, ror #34
    eor  v14.16b, v18.16b, v25.16b
    shl  v18.2d, v14.2d, #2
    sri  v18.2d, v14.2d, #62
    eor  x10, x26, x10, ror #63
    eor  x1, x29, x1, ror #24
    eor  v14.16b, v4.16b, v12.16b
    shl  v4.2d, v14.2d, #43
    sri  v4.2d, v14.2d, #21
    eor  x25, x30, x25, ror #39
    eor  x19, x26, x19, ror #39
    eor  v14.16b, v27.16b, v2.16b
    shl  v27.2d, v14.2d, #21
    sri  v27.2d, v14.2d, #43
    eor  x9, x29, x9, ror #50
    eor  x2, x30, x2, ror #10
    eor  v14.16b, v3.16b, v22.16b
    shl  v3.2d, v14.2d, #14
    sri  v3.2d, v14.2d, #50
    eor  x22, x26, x22, ror #44
    eor  x12, x29, x12, ror #28
    bic  v9.16b, v4.16b, v6.16b
    eor  v14.16b, v1.16b, v2.16b
    eor  v9.16b, v11.16b, v9.16b
    eor  x5, x30, x5, ror #51
    eor  x4, x26, x4, ror #26
    shl  v1.2d, v14.2d, #28
    bic  v28.16b, v27.16b, v4.16b
    sri  v1.2d, v14.2d, #36
    eor  x15, x29, x15, ror #42
    eor  x13, x30, x13, ror #28
    eor  v28.16b, v6.16b, v28.16b
    eor  v14.16b, v26.16b, v22.16b
    bic  v25.16b, v3.16b, v27.16b
    bic  x26, x21, x10, ror #48
    bic  x27, x5, x21, ror #24
    shl  v26.2d, v14.2d, #20
    eor  v4.16b, v4.16b, v25.16b
    sri  v26.2d, v14.2d, #44
    bic  x28, x15, x5, ror #23
    bic  x29, x0, x15, ror #53
    bic  v25.16b, v11.16b, v3.16b
    eor  v14.16b, v8.16b, v12.16b
    eor  v27.16b, v27.16b, v25.16b
    bic  x30, x10, x0, ror #44
    eor  x0, x26, x0, ror #28
    shl  v8.2d, v14.2d, #61
    bic  v25.16b, v6.16b, v11.16b
    sri  v8.2d, v14.2d, #3
    eor  x10, x27, x10, ror #8
    eor  x21, x28, x21, ror #47
    eor  v3.16b, v3.16b, v25.16b
    bic  v11.16b, v15.16b, v26.16b
    eor  v14.16b, v23.16b, v12.16b
    eor  x5, x29, x5, ror #12
    eor  x15, x30, x15, ror #33
    eor  v11.16b, v1.16b, v11.16b
    shl  v23.2d, v14.2d, #6
    bic  v6.16b, v19.16b, v15.16b
    movz x26, #0x1
    movk x26, #0x8000, lsl #16
    sri  v23.2d, v14.2d, #58
    eor  v6.16b, v26.16b, v6.16b
    eor  v14.16b, v24.16b, v2.16b
    eor  x0, x0, x26, ror #33
    bic  x26, x11, x1, ror #50
    bic  v25.16b, v8.16b, v19.16b
    shl  v24.2d, v14.2d, #25
    eor  v15.16b, v15.16b, v25.16b
    bic  x27, x22, x11, ror #42
    bic  x28, x6, x22, ror #1
    sri  v24.2d, v14.2d, #39
    bic  v25.16b, v1.16b, v8.16b
    eor  v14.16b, v21.16b, v22.16b
    bic  x29, x16, x6, ror #13
    bic  x30, x1, x16, ror #22
    eor  v19.16b, v19.16b, v25.16b
    shl  v21.2d, v14.2d, #8
    bic  v25.16b, v26.16b, v1.16b
    eor  x16, x26, x16, ror #8
    eor  x1, x27, x1, ror #28
    sri  v21.2d, v14.2d, #56
    eor  v8.16b, v8.16b, v25.16b
    bic  v1.16b, v24.16b, v23.16b
    eor  x11, x28, x11, ror #43
    eor  x22, x29, x22, ror #14
    eor  v14.16b, v10.16b, v22.16b
    eor  v1.16b, v31.16b, v1.16b
    shl  v10.2d, v14.2d, #27
    eor  x6, x30, x6, ror #35
    bic  x26, x2, x17, ror #1
    bic  v26.16b, v21.16b, v24.16b
    sri  v10.2d, v14.2d, #37
    eor  v26.16b, v23.16b, v26.16b
    bic  x27, x12, x2, ror #13
    bic  x28, x23, x12, ror #13
    eor  v14.16b, v30.16b, v12.16b
    bic  v25.16b, v7.16b, v21.16b
    shl  v30.2d, v14.2d, #15
    bic  x29, x7, x23, ror #47
    bic  x30, x17, x7, ror #54
    eor  v24.16b, v24.16b, v25.16b
    sri  v30.2d, v14.2d, #49
    bic  v25.16b, v31.16b, v7.16b
    eor  x7, x26, x7, ror #55
    eor  x17, x27, x17, ror #14
    eor  v14.16b, v5.16b, v2.16b
    eor  v21.16b, v21.16b, v25.16b
    shl  v5.2d, v14.2d, #56
    eor  x2, x28, x2, ror #26
    eor  x12, x29, x12, ror #60
    bic  v25.16b, v23.16b, v31.16b
    sri  v5.2d, v14.2d, #8
    eor  v7.16b, v7.16b, v25.16b
    eor  x23, x30, x23, ror #37
    bic  x26, x19, x8, ror #38
    bic  v31.16b, v29.16b, v17.16b
    eor  v14.16b, v20.16b, v12.16b
    eor  v31.16b, v10.16b, v31.16b
    bic  x27, x3, x19, ror #54
    bic  x28, x13, x3, ror #23
    shl  v20.2d, v14.2d, #62
    bic  v23.16b, v30.16b, v29.16b
    sri  v20.2d, v14.2d, #2
    bic  x29, x24, x13, ror #1
    bic  x30, x8, x24, ror #12
    eor  v23.16b, v17.16b, v23.16b
    eor  v14.16b, v13.16b, v2.16b
    bic  v25.16b, v5.16b, v30.16b
    eor  x24, x26, x24, ror #50
    eor  x8, x27, x8, ror #28
    shl  v13.2d, v14.2d, #55
    eor  v29.16b, v29.16b, v25.16b
    sri  v13.2d, v14.2d, #9
    eor  x19, x28, x19, ror #13
    eor  x3, x29, x3, ror #24
    bic  v25.16b, v10.16b, v5.16b
    eor  v14.16b, v16.16b, v22.16b
    eor  v30.16b, v30.16b, v25.16b
    eor  x13, x30, x13, ror #13
    bic  x26, x9, x25, ror #14
    shl  v16.2d, v14.2d, #39
    bic  v25.16b, v17.16b, v10.16b
    sri  v16.2d, v14.2d, #25
    bic  x27, x20, x9, ror #5
    bic  x28, x4, x20, ror #25
    eor  v5.16b, v5.16b, v25.16b
    bic  v10.16b, v16.16b, v13.16b
    eor  v10.16b, v20.16b, v10.16b
    bic  x29, x14, x4, ror #45
    bic  x30, x25, x14, ror #39
    bic  v17.16b, v0.16b, v16.16b
    eor  v17.16b, v13.16b, v17.16b
    bic  v25.16b, v18.16b, v0.16b
    eor  x14, x26, x14, ror #53
    eor  x25, x27, x25, ror #19
    eor  v16.16b, v16.16b, v25.16b
    bic  v25.16b, v20.16b, v18.16b
    eor  v0.16b, v0.16b, v25.16b
    eor  x9, x28, x9, ror #30
    eor  x20, x29, x20, ror #6
    bic  v25.16b, v13.16b, v20.16b
    eor  v18.16b, v18.16b, v25.16b
    eor  x4, x30, x4, ror #20
    ldr  x26, [sp, #168]
    ld1r {v20.2d}, [x26], #8
    eor  v9.16b, v9.16b, v20.16b
    str  x26, [sp, #168]
    /* Round 23 */
    eor  v20.16b, v28.16b, v6.16b
    eor  v2.16b, v3.16b, v8.16b
    eor  v20.16b, v20.16b, v26.16b
    eor  x26, x16, x7, ror #11
    eor  x27, x10, x1, ror #7
    eor  v2.16b, v2.16b, v7.16b
    eor  v20.16b, v20.16b, v23.16b
    eor  v2.16b, v2.16b, v5.16b
    eor  x28, x21, x11, ror #29
    eor  x29, x5, x22, ror #5
    eor  v20.16b, v20.16b, v17.16b
    eor  v2.16b, v2.16b, v18.16b
    eor  v14.16b, v4.16b, v15.16b
    eor  x30, x15, x6, ror #27
    eor  x26, x26, x24, ror #57
    shl  v25.2d, v20.2d, #1
    eor  v22.16b, v27.16b, v19.16b
    sri  v25.2d, v20.2d, #63
    eor  x27, x27, x17, ror #47
    eor  x28, x28, x2, ror #57
    eor  v14.16b, v14.16b, v24.16b
    eor  v25.16b, v25.16b, v2.16b
    eor  v22.16b, v22.16b, v21.16b
    eor  x29, x29, x12, ror #63
    eor  x30, x30, x23, ror #53
    eor  v14.16b, v14.16b, v29.16b
    eor  v22.16b, v22.16b, v30.16b
    eor  v14.16b, v14.16b, v16.16b
    eor  x26, x26, x14, ror #31
    eor  x27, x27, x8, ror #52
    eor  v22.16b, v22.16b, v0.16b
    eor  v13.16b, v11.16b, v1.16b
    shl  v12.2d, v2.2d, #1
    eor  x28, x28, x19, ror #52
    eor  x29, x29, x3, ror #40
    eor  v13.16b, v13.16b, v31.16b
    sri  v12.2d, v2.2d, #63
    eor  v13.16b, v13.16b, v10.16b
    eor  x30, x30, x13, ror #8
    eor  x26, x26, x0, ror #39
    eor  v12.16b, v12.16b, v14.16b
    eor  v13.16b, v13.16b, v9.16b
    shl  v2.2d, v14.2d, #1
    eor  x27, x27, x25, ror #11
    eor  x28, x28, x9, ror #9
    eor  v9.16b, v9.16b, v25.16b
    sri  v2.2d, v14.2d, #63
    eor  v2.16b, v2.16b, v13.16b
    eor  x29, x29, x20, ror #17
    eor  x30, x30, x4, ror #22
    shl  v14.2d, v13.2d, #1
    sri  v14.2d, v13.2d, #63
    eor  v14.16b, v14.16b, v22.16b
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #55
    shl  v13.2d, v22.2d, #1
    sri  v13.2d, v22.2d, #63
    eor  v13.16b, v13.16b, v20.16b
    eor  x0, x26, x0, ror #16
    eor  x16, x26, x16, ror #41
    eor  v20.16b, v11.16b, v25.16b
    shl  v11.2d, v20.2d, #36
    sri  v11.2d, v20.2d, #28
    eor  x7, x26, x7, ror #52
    eor  x24, x26, x24, ror #34
    eor  v20.16b, v1.16b, v25.16b
    shl  v1.2d, v20.2d, #3
    sri  v1.2d, v20.2d, #61
    eor  x14, x26, x14, ror #8
    eor  x26, x27, x29, ror #51
    eor  v20.16b, v31.16b, v25.16b
    shl  v31.2d, v20.2d, #41
    sri  v31.2d, v20.2d, #23
    ldr  x27, [sp, #176]
    eor  x21, x26, x21, ror #41
    eor  v20.16b, v10.16b, v25.16b
    shl  v10.2d, v20.2d, #18
    sri  v10.2d, v20.2d, #46
    eor  x11, x26, x11, ror #6
    eor  x2, x26, x2, ror #34
    eor  v20.16b, v28.16b, v2.16b
    shl  v28.2d, v20.2d, #1
    sri  v28.2d, v20.2d, #63
    eor  x19, x26, x19, ror #29
    eor  x9, x26, x9, ror #50
    eor  v20.16b, v6.16b, v2.16b
    shl  v6.2d, v20.2d, #44
    sri  v6.2d, v20.2d, #20
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  v20.16b, v26.16b, v2.16b
    shl  v26.2d, v20.2d, #10
    sri  v26.2d, v20.2d, #54
    eor  x30, x28, x30, ror #30
    eor  x10, x26, x10, ror #15
    eor  v20.16b, v23.16b, v2.16b
    shl  v23.2d, v20.2d, #45
    sri  v23.2d, v20.2d, #19
    eor  x15, x29, x15, ror #20
    eor  x5, x30, x5, ror #11
    eor  v20.16b, v17.16b, v2.16b
    shl  v17.2d, v20.2d, #2
    sri  v17.2d, v20.2d, #62
    eor  x1, x26, x1, ror #22
    eor  x6, x29, x6, ror #47
    eor  v20.16b, v24.16b, v13.16b
    shl  v24.2d, v20.2d, #43
    sri  v24.2d, v20.2d, #21
    eor  x22, x30, x22, ror #16
    eor  x17, x26, x17, ror #62
    eor  v20.16b, v30.16b, v12.16b
    shl  v30.2d, v20.2d, #21
    sri  v30.2d, v20.2d, #43
    eor  x23, x29, x23, ror #9
    eor  x12, x30, x12, ror #10
    eor  v20.16b, v18.16b, v14.16b
    shl  v18.2d, v20.2d, #14
    sri  v18.2d, v20.2d, #50
    eor  x8, x26, x8, ror #3
    eor  x13, x29, x13, ror #28
    bic  v22.16b, v24.16b, v6.16b
    eor  v20.16b, v27.16b, v12.16b
    eor  v22.16b, v9.16b, v22.16b
    eor  x3, x30, x3, ror #51
    eor  x25, x26, x25, ror #26
    shl  v27.2d, v20.2d, #28
    bic  v25.16b, v30.16b, v24.16b
    sri  v27.2d, v20.2d, #36
    eor  x4, x29, x4, ror #42
    eor  x20, x30, x20, ror #28
    eor  v25.16b, v6.16b, v25.16b
    eor  v20.16b, v8.16b, v14.16b
    bic  v2.16b, v18.16b, v30.16b
    bic  x26, x2, x1, ror #48
    bic  x27, x3, x2, ror #1
    shl  v8.2d, v20.2d, #20
    eor  v24.16b, v24.16b, v2.16b
    sri  v8.2d, v20.2d, #44
    bic  x28, x4, x3, ror #46
    bic  x29, x0, x4, ror #30
    bic  v2.16b, v9.16b, v18.16b
    eor  v20.16b, v16.16b, v13.16b
    eor  v30.16b, v30.16b, v2.16b
    bic  x30, x1, x0, ror #3
    eor  x0, x26, x0, ror #51
    shl  v16.2d, v20.2d, #61
    bic  v2.16b, v6.16b, v9.16b
    sri  v16.2d, v20.2d, #3
    eor  x1, x27, x1, ror #49
    eor  x2, x28, x2, ror #47
    eor  v18.16b, v18.16b, v2.16b
    bic  v9.16b, v1.16b, v8.16b
    eor  v20.16b, v15.16b, v13.16b
    eor  x3, x29, x3, ror #12
    eor  x4, x30, x4, ror #33
    eor  v9.16b, v27.16b, v9.16b
    shl  v15.2d, v20.2d, #6
    bic  v6.16b, v23.16b, v1.16b
    movz x26, #0x8008
    movk x26, #0x8000, lsl #16
    sri  v15.2d, v20.2d, #58
    eor  v6.16b, v8.16b, v6.16b
    eor  v20.16b, v21.16b, v12.16b
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #36
    bic  v2.16b, v16.16b, v23.16b
    shl  v21.2d, v20.2d, #25
    eor  v1.16b, v1.16b, v2.16b
    bic  x26, x7, x6, ror #27
    bic  x27, x8, x7, ror #1
    sri  v21.2d, v20.2d, #39
    bic  v2.16b, v27.16b, v16.16b
    eor  v20.16b, v5.16b, v14.16b
    bic  x28, x9, x8, ror #1
    bic  x29, x5, x9, ror #54
    eor  v23.16b, v23.16b, v2.16b
    shl  v5.2d, v20.2d, #8
    bic  v2.16b, v8.16b, v27.16b
    bic  x30, x6, x5, ror #45
    eor  x5, x26, x5, ror #8
    sri  v5.2d, v20.2d, #56
    eor  v16.16b, v16.16b, v2.16b
    bic  v27.16b, v21.16b, v15.16b
    eor  x6, x27, x6, ror #28
    eor  x7, x28, x7, ror #2
    eor  v20.16b, v3.16b, v14.16b
    eor  v27.16b, v28.16b, v27.16b
    shl  v3.2d, v20.2d, #27
    eor  x8, x29, x8, ror #55
    eor  x9, x30, x9, ror #35
    bic  v8.16b, v5.16b, v21.16b
    sri  v3.2d, v20.2d, #37
    eor  v8.16b, v15.16b, v8.16b
    bic  x26, x12, x11, ror #42
    bic  x27, x13, x12, ror #36
    eor  v20.16b, v29.16b, v13.16b
    bic  v2.16b, v10.16b, v5.16b
    shl  v29.2d, v20.2d, #15
    bic  x28, x14, x13, ror #54
    bic  x29, x10, x14, ror #6
    eor  v21.16b, v21.16b, v2.16b
    sri  v29.2d, v20.2d, #49
    bic  v2.16b, v28.16b, v10.16b
    bic  x30, x11, x10, ror #54
    eor  x10, x26, x10, ror #32
    eor  v20.16b, v0.16b, v12.16b
    eor  v5.16b, v5.16b, v2.16b
    shl  v0.2d, v20.2d, #56
    eor  x11, x27, x11, ror #14
    eor  x12, x28, x12, ror #26
    bic  v2.16b, v15.16b, v28.16b
    sri  v0.2d, v20.2d, #8
    eor  v10.16b, v10.16b, v2.16b
    eor  x13, x29, x13, ror #60
    eor  x14, x30, x14, ror #60
    bic  v28.16b, v26.16b, v11.16b
    eor  v20.16b, v4.16b, v13.16b
    eor  v28.16b, v3.16b, v28.16b
    bic  x26, x17, x16, ror #61
    bic  x27, x19, x17, ror #54
    shl  v4.2d, v20.2d, #62
    bic  v15.16b, v29.16b, v26.16b
    sri  v4.2d, v20.2d, #2
    bic  x28, x20, x19
    bic  x29, x15, x20, ror #24
    eor  v15.16b, v11.16b, v15.16b
    eor  v20.16b, v19.16b, v12.16b
    bic  v2.16b, v0.16b, v29.16b
    bic  x30, x16, x15, ror #53
    eor  x15, x26, x15, ror #50
    shl  v19.2d, v20.2d, #55
    eor  v26.16b, v26.16b, v2.16b
    sri  v19.2d, v20.2d, #9
    eor  x16, x27, x16, ror #51
    eor  x17, x28, x17, ror #54
    bic  v2.16b, v3.16b, v0.16b
    eor  v20.16b, v7.16b, v14.16b
    eor  v29.16b, v29.16b, v2.16b
    eor  x19, x29, x19, ror #24
    eor  x20, x30, x20, ror #13
    shl  v7.2d, v20.2d, #39
    bic  v2.16b, v11.16b, v3.16b
    sri  v7.2d, v20.2d, #25
    bic  x26, x23, x22, ror #37
    bic  x27, x24, x23, ror #46
    eor  v0.16b, v0.16b, v2.16b
    bic  v3.16b, v7.16b, v19.16b
    eor  v3.16b, v4.16b, v3.16b
    bic  x28, x25, x24, ror #48
    bic  x29, x21, x25, ror #45
    bic  v11.16b, v31.16b, v7.16b
    eor  v11.16b, v19.16b, v11.16b
    bic  v2.16b, v17.16b, v31.16b
    bic  x30, x22, x21, ror #16
    eor  x21, x26, x21, ror #53
    eor  v7.16b, v7.16b, v2.16b
    bic  v2.16b, v4.16b, v17.16b
    eor  v31.16b, v31.16b, v2.16b
    eor  x22, x27, x22, ror #19
    eor  x23, x28, x23, ror #30
    bic  v2.16b, v19.16b, v4.16b
    eor  v17.16b, v17.16b, v2.16b
    eor  x24, x29, x24, ror #29
    eor  x25, x30, x25, ror #61
    ldr  x26, [sp, #168]
    ld1r {v4.2d}, [x26], #8
    eor  v22.16b, v22.16b, v4.16b
    str  x26, [sp, #168]
    mov  v2.16b, v24.16b
    mov  v4.16b, v18.16b
    mov  v12.16b, v21.16b
    mov  v13.16b, v5.16b
    mov  v5.16b, v9.16b
    mov  v9.16b, v16.16b
    mov  v14.16b, v10.16b
    mov  v10.16b, v27.16b
    mov  v16.16b, v15.16b
    mov  v15.16b, v28.16b
    mov  v18.16b, v29.16b
    mov  v19.16b, v0.16b
    mov  v0.16b, v22.16b
    mov  v20.16b, v3.16b
    mov  v3.16b, v30.16b
    mov  v21.16b, v11.16b
    mov  v11.16b, v8.16b
    mov  v8.16b, v23.16b
    mov  v22.16b, v7.16b
    mov  v7.16b, v1.16b
    mov  v1.16b, v25.16b
    mov  v23.16b, v31.16b
    mov  v24.16b, v17.16b
    mov  v17.16b, v26.16b
    ror  x0, x0, #28
    ror  x1, x1, #27
    ror  x2, x2, #45
    ror  x3, x3, #15
    ror  x4, x4, #12
    ror  x5, x5, #12
    ror  x6, x6, #11
    ror  x7, x7, #10
    ror  x8, x8, #20
    ror  x9, x9, #39
    ror  x10, x10, #23
    ror  x11, x11, #51
    ror  x12, x12, #61
    ror  x13, x13, #55
    ror  x14, x14, #1
    ror  x15, x15, #46
    ror  x16, x16, #56
    ror  x17, x17, #56
    ror  x19, x19, #32
    ror  x20, x20, #43
    ror  x21, x21, #20
    ror  x22, x22, #38
    ror  x23, x23, #54
    ror  x24, x24, #9
    ror  x25, x25, #57
    ldr  x27, [sp, #216]
    cbz  x27, .Lx3n_store_exit
    ldp  x28, x29, [sp, #192]
    ldr  w30, [sp, #184]
    cmp  w30, #136
    b.eq .Lx3n_sqv_x2s136
    b.lo .Lx3n_sqv_x2s72
    str  d20, [x28, #160]
    add  x26, x29, #160
    st1  {v20.d}[1], [x26]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x28, #48]
    str  q26, [x29, #48]
    zip1 v27.2d, v8.2d, v9.2d
    zip2 v28.2d, v8.2d, v9.2d
    str  q27, [x28, #64]
    str  q28, [x29, #64]
    zip1 v29.2d, v10.2d, v11.2d
    zip2 v30.2d, v10.2d, v11.2d
    str  q29, [x28, #80]
    str  q30, [x29, #80]
    zip1 v25.2d, v12.2d, v13.2d
    zip2 v26.2d, v12.2d, v13.2d
    str  q25, [x28, #96]
    str  q26, [x29, #96]
    zip1 v27.2d, v14.2d, v15.2d
    zip2 v28.2d, v14.2d, v15.2d
    str  q27, [x28, #112]
    str  q28, [x29, #112]
    zip1 v29.2d, v16.2d, v17.2d
    zip2 v30.2d, v16.2d, v17.2d
    str  q29, [x28, #128]
    str  q30, [x29, #128]
    zip1 v25.2d, v18.2d, v19.2d
    zip2 v26.2d, v18.2d, v19.2d
    str  q25, [x28, #144]
    str  q26, [x29, #144]
    zip1 v27.2d, v4.2d, v5.2d
    zip2 v28.2d, v4.2d, v5.2d
    str  q27, [x28, #32]
    str  q28, [x29, #32]
    zip1 v29.2d, v2.2d, v3.2d
    zip2 v30.2d, v2.2d, v3.2d
    str  q29, [x28, #16]
    str  q30, [x29, #16]
    zip1 v25.2d, v0.2d, v1.2d
    zip2 v26.2d, v0.2d, v1.2d
    str  q25, [x28, #0]
    str  q26, [x29, #0]
    b    .Lx3n_sq_s
.Lx3n_sqv_x2s136:
    str  d16, [x28, #128]
    add  x26, x29, #128
    st1  {v16.d}[1], [x26]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x28, #48]
    str  q26, [x29, #48]
    zip1 v27.2d, v8.2d, v9.2d
    zip2 v28.2d, v8.2d, v9.2d
    str  q27, [x28, #64]
    str  q28, [x29, #64]
    zip1 v29.2d, v10.2d, v11.2d
    zip2 v30.2d, v10.2d, v11.2d
    str  q29, [x28, #80]
    str  q30, [x29, #80]
    zip1 v25.2d, v12.2d, v13.2d
    zip2 v26.2d, v12.2d, v13.2d
    str  q25, [x28, #96]
    str  q26, [x29, #96]
    zip1 v27.2d, v14.2d, v15.2d
    zip2 v28.2d, v14.2d, v15.2d
    str  q27, [x28, #112]
    str  q28, [x29, #112]
    zip1 v29.2d, v4.2d, v5.2d
    zip2 v30.2d, v4.2d, v5.2d
    str  q29, [x28, #32]
    str  q30, [x29, #32]
    zip1 v25.2d, v2.2d, v3.2d
    zip2 v26.2d, v2.2d, v3.2d
    str  q25, [x28, #16]
    str  q26, [x29, #16]
    zip1 v27.2d, v0.2d, v1.2d
    zip2 v28.2d, v0.2d, v1.2d
    str  q27, [x28, #0]
    str  q28, [x29, #0]
    b    .Lx3n_sq_s
.Lx3n_sqv_x2s72:
    str  d8, [x28, #64]
    add  x26, x29, #64
    st1  {v8.d}[1], [x26]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x28, #48]
    str  q26, [x29, #48]
    zip1 v27.2d, v4.2d, v5.2d
    zip2 v28.2d, v4.2d, v5.2d
    str  q27, [x28, #32]
    str  q28, [x29, #32]
    zip1 v29.2d, v2.2d, v3.2d
    zip2 v30.2d, v2.2d, v3.2d
    str  q29, [x28, #16]
    str  q30, [x29, #16]
    zip1 v25.2d, v0.2d, v1.2d
    zip2 v26.2d, v0.2d, v1.2d
    str  q25, [x28, #0]
    str  q26, [x29, #0]
.Lx3n_sq_s:
    add  x28, x28, w30, uxtw
    add  x29, x29, w30, uxtw
    stp  x28, x29, [sp, #192]
    ldr  x28, [sp, #208]
    cmp  w30, #136
    b.eq .Lx3n_sqs_s136
    b.lo .Lx3n_sqs_s72
    stp  x0, x1, [x28, #0]
    stp  x2, x3, [x28, #16]
    stp  x4, x5, [x28, #32]
    stp  x6, x7, [x28, #48]
    stp  x8, x9, [x28, #64]
    stp  x10, x11, [x28, #80]
    stp  x12, x13, [x28, #96]
    stp  x14, x15, [x28, #112]
    stp  x16, x17, [x28, #128]
    stp  x19, x20, [x28, #144]
    str  x21, [x28, #160]
    b    .Lx3n_sq_adv
.Lx3n_sqs_s136:
    stp  x0, x1, [x28, #0]
    stp  x2, x3, [x28, #16]
    stp  x4, x5, [x28, #32]
    stp  x6, x7, [x28, #48]
    stp  x8, x9, [x28, #64]
    stp  x10, x11, [x28, #80]
    stp  x12, x13, [x28, #96]
    stp  x14, x15, [x28, #112]
    str  x16, [x28, #128]
    b    .Lx3n_sq_adv
.Lx3n_sqs_s72:
    stp  x0, x1, [x28, #0]
    stp  x2, x3, [x28, #16]
    stp  x4, x5, [x28, #32]
    stp  x6, x7, [x28, #48]
    str  x8, [x28, #64]
.Lx3n_sq_adv:
    add  x28, x28, w30, uxtw
    str  x28, [sp, #208]
    subs x27, x27, #1
    str  x27, [sp, #216]
    b.ne .Lx3n_perm

.Lx3n_store_exit:
    ldr  x30, [sp, #160]
    cbz  x30, .Lx3n_wipe_only
    stp  q0, q1, [x30, #0]
    stp  q2, q3, [x30, #32]
    stp  q4, q5, [x30, #64]
    stp  q6, q7, [x30, #96]
    stp  q8, q9, [x30, #128]
    stp  q10, q11, [x30, #160]
    stp  q12, q13, [x30, #192]
    stp  q14, q15, [x30, #224]
    stp  q16, q17, [x30, #256]
    stp  q18, q19, [x30, #288]
    stp  q20, q21, [x30, #320]
    stp  q22, q23, [x30, #352]
    str  q24, [x30, #384]
    add  x30, x30, #400
    stp  x0, x1, [x30, #0]
    stp  x2, x3, [x30, #16]
    stp  x4, x5, [x30, #32]
    stp  x6, x7, [x30, #48]
    stp  x8, x9, [x30, #64]
    stp  x10, x11, [x30, #80]
    stp  x12, x13, [x30, #96]
    stp  x14, x15, [x30, #112]
    stp  x16, x17, [x30, #128]
    stp  x19, x20, [x30, #144]
    stp  x21, x22, [x30, #160]
    stp  x23, x24, [x30, #176]
    str  x25, [x30, #192]
.Lx3n_wipe_only:
    stp  xzr, xzr, [sp, #160]
    stp  xzr, xzr, [sp, #176]
    stp  xzr, xzr, [sp, #192]
    stp  xzr, xzr, [sp, #208]
    ldp  d14, d15, [sp, #144]
    ldp  d12, d13, [sp, #128]
    ldp  d10, d11, [sp, #112]
    ldp  d8,  d9,  [sp, #96]
    stp  xzr, xzr, [sp, #144]
    stp  xzr, xzr, [sp, #128]
    stp  xzr, xzr, [sp, #112]
    stp  xzr, xzr, [sp, #96]
    ldp  x29, x30, [sp, #80]
    ldp  x27, x28, [sp, #64]
    ldp  x25, x26, [sp, #48]
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp], #224
    hint #29
    ret
.Lx3n_ret_nop:
    ret
TURKEY_ASM_END turkey_keccak_x3_squeeze_blocks_neon_arm64

TURKEY_ASM_RODATA
.p2align 4
.Lx3n_rc:
    .quad 0x0000000000000001
    .quad 0x0000000000008082
    .quad 0x800000000000808a
    .quad 0x8000000080008000
    .quad 0x000000000000808b
    .quad 0x0000000080000001
    .quad 0x8000000080008081
    .quad 0x8000000000008009
    .quad 0x000000000000008a
    .quad 0x0000000000000088
    .quad 0x0000000080008009
    .quad 0x000000008000000a
    .quad 0x000000008000808b
    .quad 0x800000000000008b
    .quad 0x8000000000008089
    .quad 0x8000000000008003
    .quad 0x8000000000008002
    .quad 0x8000000000000080
    .quad 0x000000000000800a
    .quad 0x800000008000000a
    .quad 0x8000000080008081
    .quad 0x8000000000008080
    .quad 0x0000000080000001
    .quad 0x8000000080008008

TURKEY_ASM_NOTES
