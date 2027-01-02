/*
 * keccak_sha3_arm64.S - Keccak-f[1600] and sponge loops with the ARMv8.2 SHA3 instructions,
 * 1-way, 2-way, and 3-way with one scalar stream (MIT OR Apache-2.0).
 *
 * Register map (1-way / 2-way):
 *   v0..v24  : 25 state lanes (d-lane for 1-way, 2d-interleaved for 2-way)
 *   v25..v31 : Theta C/D, round constant (v30), Chi scratch
 *   x9       : round counter (24..1)
 *   x10      : round-constant pointer
 *   x11..x17 : block loop pointers/counts
 * Register map (3-way):
 *   v0..v24           : 2-way interleaved vector state (streams 0 and 1)
 *   x0..x17, x19..x25 : scalar state (stream 2)
 *   [sp, #160..#216]  : loop pointers/counts + 1 C0 slot (wiped on exit)
 */

.arch armv8.2-a+sha3
#include "arm64_asm_abi.inc"

.macro KECCAK_SHA3_ARM64_ROUND
    eor3 v30.16b, v6.16b, v11.16b, v16.16b
    eor3 v25.16b, v8.16b, v13.16b, v18.16b
    eor3 v26.16b, v7.16b, v12.16b, v17.16b
    eor3 v28.16b, v9.16b, v14.16b, v19.16b
    eor3 v30.16b, v30.16b, v21.16b, v1.16b
    eor3 v25.16b, v25.16b, v23.16b, v3.16b
    eor3 v31.16b, v5.16b, v10.16b, v15.16b
    eor3 v28.16b, v28.16b, v24.16b, v4.16b
    rax1 v27.2d, v30.2d, v25.2d
    eor3 v26.16b, v26.16b, v22.16b, v2.16b
    rax1 v29.2d, v28.2d, v30.2d
    eor3 v31.16b, v31.16b, v20.16b, v0.16b
    rax1 v30.2d, v26.2d, v28.2d
    rax1 v28.2d, v31.2d, v26.2d
    rax1 v26.2d, v25.2d, v31.2d
    eor  v25.16b, v0.16b, v29.16b
    xar  v0.2d, v2.2d, v27.2d, #2
    xar  v2.2d, v12.2d, v27.2d, #21
    xar  v12.2d, v13.2d, v30.2d, #39
    xar  v13.2d, v19.2d, v26.2d, #56
    xar  v19.2d, v23.2d, v30.2d, #8
    xar  v23.2d, v15.2d, v29.2d, #23
    xar  v15.2d, v1.2d, v28.2d, #63
    xar  v1.2d, v8.2d, v30.2d, #9
    xar  v8.2d, v16.2d, v28.2d, #19
    xar  v16.2d, v7.2d, v27.2d, #58
    xar  v7.2d, v10.2d, v29.2d, #61
    xar  v10.2d, v3.2d, v30.2d, #36
    xar  v3.2d, v18.2d, v30.2d, #43
    ld1r {v30.2d}, [x10], #8
    xar  v31.2d, v6.2d, v28.2d, #20
    xar  v18.2d, v17.2d, v27.2d, #49
    xar  v17.2d, v11.2d, v28.2d, #54
    xar  v11.2d, v9.2d, v26.2d, #44
    xar  v9.2d, v22.2d, v27.2d, #3
    xar  v22.2d, v14.2d, v26.2d, #25
    xar  v14.2d, v20.2d, v29.2d, #46
    xar  v20.2d, v4.2d, v26.2d, #37
    xar  v4.2d, v24.2d, v26.2d, #50
    xar  v24.2d, v21.2d, v28.2d, #62
    xar  v21.2d, v5.2d, v29.2d, #28
    bcax v5.16b, v10.16b, v7.16b, v11.16b
    bcax v6.16b, v11.16b, v8.16b, v7.16b
    bcax v7.16b, v7.16b, v9.16b, v8.16b
    bcax v8.16b, v8.16b, v10.16b, v9.16b
    bcax v9.16b, v9.16b, v11.16b, v10.16b
    bcax v10.16b, v15.16b, v12.16b, v16.16b
    bcax v11.16b, v16.16b, v13.16b, v12.16b
    bcax v12.16b, v12.16b, v14.16b, v13.16b
    bcax v13.16b, v13.16b, v15.16b, v14.16b
    bcax v14.16b, v14.16b, v16.16b, v15.16b
    bcax v15.16b, v20.16b, v17.16b, v21.16b
    bcax v16.16b, v21.16b, v18.16b, v17.16b
    bcax v17.16b, v17.16b, v19.16b, v18.16b
    bcax v18.16b, v18.16b, v20.16b, v19.16b
    bcax v19.16b, v19.16b, v21.16b, v20.16b
    bcax v20.16b, v0.16b, v22.16b, v1.16b
    bcax v21.16b, v1.16b, v23.16b, v22.16b
    bcax v22.16b, v22.16b, v24.16b, v23.16b
    bcax v23.16b, v23.16b, v0.16b, v24.16b
    bcax v24.16b, v24.16b, v1.16b, v0.16b
    bcax v0.16b, v25.16b, v2.16b, v31.16b
    eor  v0.16b, v0.16b, v30.16b
    bcax v1.16b, v31.16b, v3.16b, v2.16b
    bcax v2.16b, v2.16b, v4.16b, v3.16b
    bcax v3.16b, v3.16b, v25.16b, v4.16b
    bcax v4.16b, v4.16b, v31.16b, v25.16b
.endm

.macro KECCAK_SHA3_ARM64_PERM24 lbl
    TURKEY_ASM_ADR_LOCAL x10, .Lsha3_arm64_rc
    mov  w9, #24
.p2align 4
\lbl:
    KECCAK_SHA3_ARM64_ROUND
    subs w9, w9, #1
    b.ne \lbl\()b
.endm

/* 1-way permute: turkey_keccak_f1600_sha3_arm64 */
TURKEY_ASM_FUNC turkey_keccak_f1600_sha3_arm64
    stp  d8,  d9,  [sp, #-64]!
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    ldp  d0, d1, [x0, #0]
    ldp  d2, d3, [x0, #16]
    ldp  d4, d5, [x0, #32]
    ldp  d6, d7, [x0, #48]
    ldp  d8, d9, [x0, #64]
    ldp  d10, d11, [x0, #80]
    ldp  d12, d13, [x0, #96]
    ldp  d14, d15, [x0, #112]
    ldp  d16, d17, [x0, #128]
    ldp  d18, d19, [x0, #144]
    ldp  d20, d21, [x0, #160]
    ldp  d22, d23, [x0, #176]
    ldr  d24, [x0, #192]
    KECCAK_SHA3_ARM64_PERM24 1
    stp  d0, d1, [x0, #0]
    stp  d2, d3, [x0, #16]
    stp  d4, d5, [x0, #32]
    stp  d6, d7, [x0, #48]
    stp  d8, d9, [x0, #64]
    stp  d10, d11, [x0, #80]
    stp  d12, d13, [x0, #96]
    stp  d14, d15, [x0, #112]
    stp  d16, d17, [x0, #128]
    stp  d18, d19, [x0, #144]
    stp  d20, d21, [x0, #160]
    stp  d22, d23, [x0, #176]
    str  d24, [x0, #192]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp,  sp,  #64
    ret
TURKEY_ASM_END turkey_keccak_f1600_sha3_arm64

/* 1-way absorb_blocks: turkey_keccak_absorb_blocks_sha3_arm64 */
TURKEY_ASM_FUNC turkey_keccak_absorb_blocks_sha3_arm64
    cbz  x3, .Lsha3_arm64_abs_nop
    stp  d8,  d9,  [sp, #-64]!
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    ldp  d0, d1, [x0, #0]
    ldp  d2, d3, [x0, #16]
    ldp  d4, d5, [x0, #32]
    ldp  d6, d7, [x0, #48]
    ldp  d8, d9, [x0, #64]
    ldp  d10, d11, [x0, #80]
    ldp  d12, d13, [x0, #96]
    ldp  d14, d15, [x0, #112]
    ldp  d16, d17, [x0, #128]
    ldp  d18, d19, [x0, #144]
    ldp  d20, d21, [x0, #160]
    ldp  d22, d23, [x0, #176]
    ldr  d24, [x0, #192]
.Lsha3_arm64_abs_blk:
    cmp  w1, #136
    b.eq .Lsha3_arm64_ab_a136
    b.lo .Lsha3_arm64_ab_a72
    ldr  d31, [x2, #160]
    eor  v20.16b, v20.16b, v31.16b
    ldp  d25, d26, [x2, #48]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  d27, d28, [x2, #64]
    eor  v8.16b, v8.16b, v27.16b
    eor  v9.16b, v9.16b, v28.16b
    ldp  d29, d30, [x2, #80]
    eor  v10.16b, v10.16b, v29.16b
    eor  v11.16b, v11.16b, v30.16b
    ldp  d25, d26, [x2, #96]
    eor  v12.16b, v12.16b, v25.16b
    eor  v13.16b, v13.16b, v26.16b
    ldp  d27, d28, [x2, #112]
    eor  v14.16b, v14.16b, v27.16b
    eor  v15.16b, v15.16b, v28.16b
    ldp  d29, d30, [x2, #128]
    eor  v16.16b, v16.16b, v29.16b
    eor  v17.16b, v17.16b, v30.16b
    ldp  d25, d26, [x2, #144]
    eor  v18.16b, v18.16b, v25.16b
    eor  v19.16b, v19.16b, v26.16b
    ldp  d27, d28, [x2, #32]
    eor  v4.16b, v4.16b, v27.16b
    eor  v5.16b, v5.16b, v28.16b
    ldp  d29, d30, [x2, #16]
    eor  v2.16b, v2.16b, v29.16b
    eor  v3.16b, v3.16b, v30.16b
    ldp  d25, d26, [x2, #0]
    eor  v0.16b, v0.16b, v25.16b
    eor  v1.16b, v1.16b, v26.16b
    b    .Lsha3_arm64_abs_p
.Lsha3_arm64_ab_a136:
    ldr  d31, [x2, #128]
    eor  v16.16b, v16.16b, v31.16b
    ldp  d25, d26, [x2, #48]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  d27, d28, [x2, #64]
    eor  v8.16b, v8.16b, v27.16b
    eor  v9.16b, v9.16b, v28.16b
    ldp  d29, d30, [x2, #80]
    eor  v10.16b, v10.16b, v29.16b
    eor  v11.16b, v11.16b, v30.16b
    ldp  d25, d26, [x2, #96]
    eor  v12.16b, v12.16b, v25.16b
    eor  v13.16b, v13.16b, v26.16b
    ldp  d27, d28, [x2, #112]
    eor  v14.16b, v14.16b, v27.16b
    eor  v15.16b, v15.16b, v28.16b
    ldp  d29, d30, [x2, #32]
    eor  v4.16b, v4.16b, v29.16b
    eor  v5.16b, v5.16b, v30.16b
    ldp  d25, d26, [x2, #16]
    eor  v2.16b, v2.16b, v25.16b
    eor  v3.16b, v3.16b, v26.16b
    ldp  d27, d28, [x2, #0]
    eor  v0.16b, v0.16b, v27.16b
    eor  v1.16b, v1.16b, v28.16b
    b    .Lsha3_arm64_abs_p
.Lsha3_arm64_ab_a72:
    ldr  d31, [x2, #64]
    eor  v8.16b, v8.16b, v31.16b
    ldp  d25, d26, [x2, #48]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  d27, d28, [x2, #32]
    eor  v4.16b, v4.16b, v27.16b
    eor  v5.16b, v5.16b, v28.16b
    ldp  d29, d30, [x2, #16]
    eor  v2.16b, v2.16b, v29.16b
    eor  v3.16b, v3.16b, v30.16b
    ldp  d25, d26, [x2, #0]
    eor  v0.16b, v0.16b, v25.16b
    eor  v1.16b, v1.16b, v26.16b
.Lsha3_arm64_abs_p:
    add  x2, x2, w1, uxtw
    KECCAK_SHA3_ARM64_PERM24 1
    subs x3, x3, #1
    b.ne .Lsha3_arm64_abs_blk
    stp  d0, d1, [x0, #0]
    stp  d2, d3, [x0, #16]
    stp  d4, d5, [x0, #32]
    stp  d6, d7, [x0, #48]
    stp  d8, d9, [x0, #64]
    stp  d10, d11, [x0, #80]
    stp  d12, d13, [x0, #96]
    stp  d14, d15, [x0, #112]
    stp  d16, d17, [x0, #128]
    stp  d18, d19, [x0, #144]
    stp  d20, d21, [x0, #160]
    stp  d22, d23, [x0, #176]
    str  d24, [x0, #192]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp,  sp,  #64
    ret
.Lsha3_arm64_abs_nop:
    ret
TURKEY_ASM_END turkey_keccak_absorb_blocks_sha3_arm64

/* 1-way oneshot: turkey_keccak_oneshot_sha3_arm64 */
TURKEY_ASM_FUNC turkey_keccak_oneshot_sha3_arm64
    stp  d8,  d9,  [sp, #-64]!
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    tbnz x2, #63, .Lsha3_arm64_os_short
    cbnz x2, .Lsha3_arm64_os_multi
    cmp  w0, #136
    b.eq .Lsha3_arm64_osl_l136
    b.lo .Lsha3_arm64_osl_l72
    ldp  d0, d1, [x3, #0]
    ldp  d2, d3, [x3, #16]
    ldp  d4, d5, [x3, #32]
    ldp  d6, d7, [x3, #48]
    ldp  d8, d9, [x3, #64]
    ldp  d10, d11, [x3, #80]
    ldp  d12, d13, [x3, #96]
    ldp  d14, d15, [x3, #112]
    ldp  d16, d17, [x3, #128]
    ldp  d18, d19, [x3, #144]
    ldr  d20, [x3, #160]
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    b    .Lsha3_arm64_os_sq_entry
.Lsha3_arm64_osl_l136:
    ldp  d0, d1, [x3, #0]
    ldp  d2, d3, [x3, #16]
    ldp  d4, d5, [x3, #32]
    ldp  d6, d7, [x3, #48]
    ldp  d8, d9, [x3, #64]
    ldp  d10, d11, [x3, #80]
    ldp  d12, d13, [x3, #96]
    ldp  d14, d15, [x3, #112]
    ldr  d16, [x3, #128]
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    b    .Lsha3_arm64_os_sq_entry
.Lsha3_arm64_osl_l72:
    ldp  d0, d1, [x3, #0]
    ldp  d2, d3, [x3, #16]
    ldp  d4, d5, [x3, #32]
    ldp  d6, d7, [x3, #48]
    ldr  d8, [x3, #64]
    movi v9.2d, #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0
    movi v16.2d, #0
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    b    .Lsha3_arm64_os_sq_entry
.Lsha3_arm64_os_short:
    ldp  d0, d1, [x3, #0]
    ldp  d2, d3, [x3, #16]
    ldp  d4, d5, [x3, #32]
    ldp  d6, d7, [x3, #48]
    ldr  d8, [x3, #64]
    movi v9.2d, #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0
    movi v16.2d, #0
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    mov  x15, #0x8000000000000000
    cmp  w0, #136
    b.ne .Lsha3_arm64_os_sh168
    fmov d16, x15
    b    .Lsha3_arm64_os_sq_entry
.Lsha3_arm64_os_sh168:
    fmov d20, x15
    b    .Lsha3_arm64_os_sq_entry
.Lsha3_arm64_os_multi:
    cmp  w0, #136
    b.eq .Lsha3_arm64_osm0_l136
    b.lo .Lsha3_arm64_osm0_l72
    ldp  d0, d1, [x1, #0]
    ldp  d2, d3, [x1, #16]
    ldp  d4, d5, [x1, #32]
    ldp  d6, d7, [x1, #48]
    ldp  d8, d9, [x1, #64]
    ldp  d10, d11, [x1, #80]
    ldp  d12, d13, [x1, #96]
    ldp  d14, d15, [x1, #112]
    ldp  d16, d17, [x1, #128]
    ldp  d18, d19, [x1, #144]
    ldr  d20, [x1, #160]
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    b    .Lsha3_arm64_os_in_p
.Lsha3_arm64_osm0_l136:
    ldp  d0, d1, [x1, #0]
    ldp  d2, d3, [x1, #16]
    ldp  d4, d5, [x1, #32]
    ldp  d6, d7, [x1, #48]
    ldp  d8, d9, [x1, #64]
    ldp  d10, d11, [x1, #80]
    ldp  d12, d13, [x1, #96]
    ldp  d14, d15, [x1, #112]
    ldr  d16, [x1, #128]
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    b    .Lsha3_arm64_os_in_p
.Lsha3_arm64_osm0_l72:
    ldp  d0, d1, [x1, #0]
    ldp  d2, d3, [x1, #16]
    ldp  d4, d5, [x1, #32]
    ldp  d6, d7, [x1, #48]
    ldr  d8, [x1, #64]
    movi v9.2d, #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0
    movi v16.2d, #0
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    b    .Lsha3_arm64_os_in_p
.Lsha3_arm64_os_in:
    cmp  w0, #136
    b.eq .Lsha3_arm64_osi_a136
    b.lo .Lsha3_arm64_osi_a72
    ldr  d31, [x1, #160]
    eor  v20.16b, v20.16b, v31.16b
    ldp  d25, d26, [x1, #48]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  d27, d28, [x1, #64]
    eor  v8.16b, v8.16b, v27.16b
    eor  v9.16b, v9.16b, v28.16b
    ldp  d29, d30, [x1, #80]
    eor  v10.16b, v10.16b, v29.16b
    eor  v11.16b, v11.16b, v30.16b
    ldp  d25, d26, [x1, #96]
    eor  v12.16b, v12.16b, v25.16b
    eor  v13.16b, v13.16b, v26.16b
    ldp  d27, d28, [x1, #112]
    eor  v14.16b, v14.16b, v27.16b
    eor  v15.16b, v15.16b, v28.16b
    ldp  d29, d30, [x1, #128]
    eor  v16.16b, v16.16b, v29.16b
    eor  v17.16b, v17.16b, v30.16b
    ldp  d25, d26, [x1, #144]
    eor  v18.16b, v18.16b, v25.16b
    eor  v19.16b, v19.16b, v26.16b
    ldp  d27, d28, [x1, #32]
    eor  v4.16b, v4.16b, v27.16b
    eor  v5.16b, v5.16b, v28.16b
    ldp  d29, d30, [x1, #16]
    eor  v2.16b, v2.16b, v29.16b
    eor  v3.16b, v3.16b, v30.16b
    ldp  d25, d26, [x1, #0]
    eor  v0.16b, v0.16b, v25.16b
    eor  v1.16b, v1.16b, v26.16b
    b    .Lsha3_arm64_os_in_p
.Lsha3_arm64_osi_a136:
    ldr  d31, [x1, #128]
    eor  v16.16b, v16.16b, v31.16b
    ldp  d25, d26, [x1, #48]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  d27, d28, [x1, #64]
    eor  v8.16b, v8.16b, v27.16b
    eor  v9.16b, v9.16b, v28.16b
    ldp  d29, d30, [x1, #80]
    eor  v10.16b, v10.16b, v29.16b
    eor  v11.16b, v11.16b, v30.16b
    ldp  d25, d26, [x1, #96]
    eor  v12.16b, v12.16b, v25.16b
    eor  v13.16b, v13.16b, v26.16b
    ldp  d27, d28, [x1, #112]
    eor  v14.16b, v14.16b, v27.16b
    eor  v15.16b, v15.16b, v28.16b
    ldp  d29, d30, [x1, #32]
    eor  v4.16b, v4.16b, v29.16b
    eor  v5.16b, v5.16b, v30.16b
    ldp  d25, d26, [x1, #16]
    eor  v2.16b, v2.16b, v25.16b
    eor  v3.16b, v3.16b, v26.16b
    ldp  d27, d28, [x1, #0]
    eor  v0.16b, v0.16b, v27.16b
    eor  v1.16b, v1.16b, v28.16b
    b    .Lsha3_arm64_os_in_p
.Lsha3_arm64_osi_a72:
    ldr  d31, [x1, #64]
    eor  v8.16b, v8.16b, v31.16b
    ldp  d25, d26, [x1, #48]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  d27, d28, [x1, #32]
    eor  v4.16b, v4.16b, v27.16b
    eor  v5.16b, v5.16b, v28.16b
    ldp  d29, d30, [x1, #16]
    eor  v2.16b, v2.16b, v29.16b
    eor  v3.16b, v3.16b, v30.16b
    ldp  d25, d26, [x1, #0]
    eor  v0.16b, v0.16b, v25.16b
    eor  v1.16b, v1.16b, v26.16b
.Lsha3_arm64_os_in_p:
    add  x1, x1, w0, uxtw
    KECCAK_SHA3_ARM64_PERM24 1
    subs x2, x2, #1
    b.ne .Lsha3_arm64_os_in
    cmp  w0, #136
    b.eq .Lsha3_arm64_oslast_a136
    b.lo .Lsha3_arm64_oslast_a72
    ldr  d31, [x3, #160]
    eor  v20.16b, v20.16b, v31.16b
    ldp  d25, d26, [x3, #48]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  d27, d28, [x3, #64]
    eor  v8.16b, v8.16b, v27.16b
    eor  v9.16b, v9.16b, v28.16b
    ldp  d29, d30, [x3, #80]
    eor  v10.16b, v10.16b, v29.16b
    eor  v11.16b, v11.16b, v30.16b
    ldp  d25, d26, [x3, #96]
    eor  v12.16b, v12.16b, v25.16b
    eor  v13.16b, v13.16b, v26.16b
    ldp  d27, d28, [x3, #112]
    eor  v14.16b, v14.16b, v27.16b
    eor  v15.16b, v15.16b, v28.16b
    ldp  d29, d30, [x3, #128]
    eor  v16.16b, v16.16b, v29.16b
    eor  v17.16b, v17.16b, v30.16b
    ldp  d25, d26, [x3, #144]
    eor  v18.16b, v18.16b, v25.16b
    eor  v19.16b, v19.16b, v26.16b
    ldp  d27, d28, [x3, #32]
    eor  v4.16b, v4.16b, v27.16b
    eor  v5.16b, v5.16b, v28.16b
    ldp  d29, d30, [x3, #16]
    eor  v2.16b, v2.16b, v29.16b
    eor  v3.16b, v3.16b, v30.16b
    ldp  d25, d26, [x3, #0]
    eor  v0.16b, v0.16b, v25.16b
    eor  v1.16b, v1.16b, v26.16b
    b    .Lsha3_arm64_os_sq_entry
.Lsha3_arm64_oslast_a136:
    ldr  d31, [x3, #128]
    eor  v16.16b, v16.16b, v31.16b
    ldp  d25, d26, [x3, #48]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  d27, d28, [x3, #64]
    eor  v8.16b, v8.16b, v27.16b
    eor  v9.16b, v9.16b, v28.16b
    ldp  d29, d30, [x3, #80]
    eor  v10.16b, v10.16b, v29.16b
    eor  v11.16b, v11.16b, v30.16b
    ldp  d25, d26, [x3, #96]
    eor  v12.16b, v12.16b, v25.16b
    eor  v13.16b, v13.16b, v26.16b
    ldp  d27, d28, [x3, #112]
    eor  v14.16b, v14.16b, v27.16b
    eor  v15.16b, v15.16b, v28.16b
    ldp  d29, d30, [x3, #32]
    eor  v4.16b, v4.16b, v29.16b
    eor  v5.16b, v5.16b, v30.16b
    ldp  d25, d26, [x3, #16]
    eor  v2.16b, v2.16b, v25.16b
    eor  v3.16b, v3.16b, v26.16b
    ldp  d27, d28, [x3, #0]
    eor  v0.16b, v0.16b, v27.16b
    eor  v1.16b, v1.16b, v28.16b
    b    .Lsha3_arm64_os_sq_entry
.Lsha3_arm64_oslast_a72:
    ldr  d31, [x3, #64]
    eor  v8.16b, v8.16b, v31.16b
    ldp  d25, d26, [x3, #48]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  d27, d28, [x3, #32]
    eor  v4.16b, v4.16b, v27.16b
    eor  v5.16b, v5.16b, v28.16b
    ldp  d29, d30, [x3, #16]
    eor  v2.16b, v2.16b, v29.16b
    eor  v3.16b, v3.16b, v30.16b
    ldp  d25, d26, [x3, #0]
    eor  v0.16b, v0.16b, v25.16b
    eor  v1.16b, v1.16b, v26.16b
.Lsha3_arm64_os_sq_entry:
    /* Squeeze loop shared by all output blocks */
    cbz  x5, .Lsha3_arm64_os_tail_only
.Lsha3_arm64_os_sq_loop:
    KECCAK_SHA3_ARM64_PERM24 2
    cmp  w0, #136
    b.eq .Lsha3_arm64_oss_s136
    b.lo .Lsha3_arm64_oss_s72
    str  d20, [x4, #160]
    stp  d6, d7, [x4, #48]
    stp  d8, d9, [x4, #64]
    stp  d10, d11, [x4, #80]
    stp  d12, d13, [x4, #96]
    stp  d14, d15, [x4, #112]
    stp  d16, d17, [x4, #128]
    stp  d18, d19, [x4, #144]
    stp  d4, d5, [x4, #32]
    stp  d2, d3, [x4, #16]
    stp  d0, d1, [x4, #0]
    b    .Lsha3_arm64_os_sq_adv
.Lsha3_arm64_oss_s136:
    str  d16, [x4, #128]
    stp  d6, d7, [x4, #48]
    stp  d8, d9, [x4, #64]
    stp  d10, d11, [x4, #80]
    stp  d12, d13, [x4, #96]
    stp  d14, d15, [x4, #112]
    stp  d4, d5, [x4, #32]
    stp  d2, d3, [x4, #16]
    stp  d0, d1, [x4, #0]
    b    .Lsha3_arm64_os_sq_adv
.Lsha3_arm64_oss_s72:
    str  d8, [x4, #64]
    stp  d6, d7, [x4, #48]
    stp  d4, d5, [x4, #32]
    stp  d2, d3, [x4, #16]
    stp  d0, d1, [x4, #0]
.Lsha3_arm64_os_sq_adv:
    add  x4, x4, w0, uxtw
    subs x5, x5, #1
    b.ne .Lsha3_arm64_os_sq_loop
    cbz  x7, .Lsha3_arm64_os_exit
.Lsha3_arm64_os_tail_only:
    cbz  x7, .Lsha3_arm64_os_exit
    KECCAK_SHA3_ARM64_PERM24 3
    cmp  x7, #2
    b.hi .Lsha3_arm64_os_tail_full
    stp  d0, d1, [x4, #0]
    stp  d2, d3, [x4, #16]
    b.lo .Lsha3_arm64_os_exit
    stp  d4, d5, [x4, #32]
    stp  d6, d7, [x4, #48]
    b    .Lsha3_arm64_os_exit
.Lsha3_arm64_os_tail_full:
    cmp  w0, #136
    b.eq .Lsha3_arm64_ostf_s136
    b.lo .Lsha3_arm64_ostf_s72
    str  d20, [x6, #160]
    stp  d6, d7, [x6, #48]
    stp  d8, d9, [x6, #64]
    stp  d10, d11, [x6, #80]
    stp  d12, d13, [x6, #96]
    stp  d14, d15, [x6, #112]
    stp  d16, d17, [x6, #128]
    stp  d18, d19, [x6, #144]
    stp  d4, d5, [x6, #32]
    stp  d2, d3, [x6, #16]
    stp  d0, d1, [x6, #0]
    b    .Lsha3_arm64_os_exit
.Lsha3_arm64_ostf_s136:
    str  d16, [x6, #128]
    stp  d6, d7, [x6, #48]
    stp  d8, d9, [x6, #64]
    stp  d10, d11, [x6, #80]
    stp  d12, d13, [x6, #96]
    stp  d14, d15, [x6, #112]
    stp  d4, d5, [x6, #32]
    stp  d2, d3, [x6, #16]
    stp  d0, d1, [x6, #0]
    b    .Lsha3_arm64_os_exit
.Lsha3_arm64_ostf_s72:
    str  d8, [x6, #64]
    stp  d6, d7, [x6, #48]
    stp  d4, d5, [x6, #32]
    stp  d2, d3, [x6, #16]
    stp  d0, d1, [x6, #0]
.Lsha3_arm64_os_exit:
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp,  sp,  #64
    ret
TURKEY_ASM_END turkey_keccak_oneshot_sha3_arm64

/* 2-way permute: turkey_keccak_f1600_x2_sha3_arm64 */
TURKEY_ASM_FUNC turkey_keccak_f1600_x2_sha3_arm64
    stp  d8,  d9,  [sp, #-64]!
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    ldp  q0, q1, [x0, #0]
    ldp  q2, q3, [x0, #32]
    ldp  q4, q5, [x0, #64]
    ldp  q6, q7, [x0, #96]
    ldp  q8, q9, [x0, #128]
    ldp  q10, q11, [x0, #160]
    ldp  q12, q13, [x0, #192]
    ldp  q14, q15, [x0, #224]
    ldp  q16, q17, [x0, #256]
    ldp  q18, q19, [x0, #288]
    ldp  q20, q21, [x0, #320]
    ldp  q22, q23, [x0, #352]
    ldr  q24, [x0, #384]
    KECCAK_SHA3_ARM64_PERM24 1
    stp  q0, q1, [x0, #0]
    stp  q2, q3, [x0, #32]
    stp  q4, q5, [x0, #64]
    stp  q6, q7, [x0, #96]
    stp  q8, q9, [x0, #128]
    stp  q10, q11, [x0, #160]
    stp  q12, q13, [x0, #192]
    stp  q14, q15, [x0, #224]
    stp  q16, q17, [x0, #256]
    stp  q18, q19, [x0, #288]
    stp  q20, q21, [x0, #320]
    stp  q22, q23, [x0, #352]
    str  q24, [x0, #384]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp,  sp,  #64
    ret
TURKEY_ASM_END turkey_keccak_f1600_x2_sha3_arm64

/* 2-way squeeze_blocks: turkey_keccak_x2_squeeze_blocks_sha3_arm64 */
TURKEY_ASM_FUNC turkey_keccak_x2_squeeze_blocks_sha3_arm64
    cbz  x4, .Lsha3_arm64_x2sq_nop
    stp  d8,  d9,  [sp, #-64]!
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    ldp  q0, q1, [x0, #0]
    ldp  q2, q3, [x0, #32]
    ldp  q4, q5, [x0, #64]
    ldp  q6, q7, [x0, #96]
    ldp  q8, q9, [x0, #128]
    ldp  q10, q11, [x0, #160]
    ldp  q12, q13, [x0, #192]
    ldp  q14, q15, [x0, #224]
    ldp  q16, q17, [x0, #256]
    ldp  q18, q19, [x0, #288]
    ldp  q20, q21, [x0, #320]
    ldp  q22, q23, [x0, #352]
    ldr  q24, [x0, #384]
.Lsha3_arm64_x2sq_loop:
    KECCAK_SHA3_ARM64_PERM24 1
    cmp  w1, #136
    b.eq .Lsha3_arm64_x2sq_x2s136
    b.lo .Lsha3_arm64_x2sq_x2s72
    str  d20, [x2, #160]
    add  x9, x3, #160
    st1  {v20.d}[1], [x9]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x2, #48]
    str  q26, [x3, #48]
    zip1 v27.2d, v8.2d, v9.2d
    zip2 v28.2d, v8.2d, v9.2d
    str  q27, [x2, #64]
    str  q28, [x3, #64]
    zip1 v29.2d, v10.2d, v11.2d
    zip2 v30.2d, v10.2d, v11.2d
    str  q29, [x2, #80]
    str  q30, [x3, #80]
    zip1 v25.2d, v12.2d, v13.2d
    zip2 v26.2d, v12.2d, v13.2d
    str  q25, [x2, #96]
    str  q26, [x3, #96]
    zip1 v27.2d, v14.2d, v15.2d
    zip2 v28.2d, v14.2d, v15.2d
    str  q27, [x2, #112]
    str  q28, [x3, #112]
    zip1 v29.2d, v16.2d, v17.2d
    zip2 v30.2d, v16.2d, v17.2d
    str  q29, [x2, #128]
    str  q30, [x3, #128]
    zip1 v25.2d, v18.2d, v19.2d
    zip2 v26.2d, v18.2d, v19.2d
    str  q25, [x2, #144]
    str  q26, [x3, #144]
    zip1 v27.2d, v4.2d, v5.2d
    zip2 v28.2d, v4.2d, v5.2d
    str  q27, [x2, #32]
    str  q28, [x3, #32]
    zip1 v29.2d, v2.2d, v3.2d
    zip2 v30.2d, v2.2d, v3.2d
    str  q29, [x2, #16]
    str  q30, [x3, #16]
    zip1 v25.2d, v0.2d, v1.2d
    zip2 v26.2d, v0.2d, v1.2d
    str  q25, [x2, #0]
    str  q26, [x3, #0]
    b    .Lsha3_arm64_x2sq_adv
.Lsha3_arm64_x2sq_x2s136:
    str  d16, [x2, #128]
    add  x9, x3, #128
    st1  {v16.d}[1], [x9]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x2, #48]
    str  q26, [x3, #48]
    zip1 v27.2d, v8.2d, v9.2d
    zip2 v28.2d, v8.2d, v9.2d
    str  q27, [x2, #64]
    str  q28, [x3, #64]
    zip1 v29.2d, v10.2d, v11.2d
    zip2 v30.2d, v10.2d, v11.2d
    str  q29, [x2, #80]
    str  q30, [x3, #80]
    zip1 v25.2d, v12.2d, v13.2d
    zip2 v26.2d, v12.2d, v13.2d
    str  q25, [x2, #96]
    str  q26, [x3, #96]
    zip1 v27.2d, v14.2d, v15.2d
    zip2 v28.2d, v14.2d, v15.2d
    str  q27, [x2, #112]
    str  q28, [x3, #112]
    zip1 v29.2d, v4.2d, v5.2d
    zip2 v30.2d, v4.2d, v5.2d
    str  q29, [x2, #32]
    str  q30, [x3, #32]
    zip1 v25.2d, v2.2d, v3.2d
    zip2 v26.2d, v2.2d, v3.2d
    str  q25, [x2, #16]
    str  q26, [x3, #16]
    zip1 v27.2d, v0.2d, v1.2d
    zip2 v28.2d, v0.2d, v1.2d
    str  q27, [x2, #0]
    str  q28, [x3, #0]
    b    .Lsha3_arm64_x2sq_adv
.Lsha3_arm64_x2sq_x2s72:
    str  d8, [x2, #64]
    add  x9, x3, #64
    st1  {v8.d}[1], [x9]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x2, #48]
    str  q26, [x3, #48]
    zip1 v27.2d, v4.2d, v5.2d
    zip2 v28.2d, v4.2d, v5.2d
    str  q27, [x2, #32]
    str  q28, [x3, #32]
    zip1 v29.2d, v2.2d, v3.2d
    zip2 v30.2d, v2.2d, v3.2d
    str  q29, [x2, #16]
    str  q30, [x3, #16]
    zip1 v25.2d, v0.2d, v1.2d
    zip2 v26.2d, v0.2d, v1.2d
    str  q25, [x2, #0]
    str  q26, [x3, #0]
.Lsha3_arm64_x2sq_adv:
    add  x2, x2, w1, uxtw
    add  x3, x3, w1, uxtw
    subs x4, x4, #1
    b.ne .Lsha3_arm64_x2sq_loop
    stp  q0, q1, [x0, #0]
    stp  q2, q3, [x0, #32]
    stp  q4, q5, [x0, #64]
    stp  q6, q7, [x0, #96]
    stp  q8, q9, [x0, #128]
    stp  q10, q11, [x0, #160]
    stp  q12, q13, [x0, #192]
    stp  q14, q15, [x0, #224]
    stp  q16, q17, [x0, #256]
    stp  q18, q19, [x0, #288]
    stp  q20, q21, [x0, #320]
    stp  q22, q23, [x0, #352]
    str  q24, [x0, #384]
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp,  sp,  #64
    ret
.Lsha3_arm64_x2sq_nop:
    ret
TURKEY_ASM_END turkey_keccak_x2_squeeze_blocks_sha3_arm64

/* 2-way oneshot: turkey_keccak_x2_oneshot_sha3_arm64 */
TURKEY_ASM_FUNC turkey_keccak_x2_oneshot_sha3_arm64
    stp  d8,  d9,  [sp, #-64]!
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    ldp  x1,  x2,  [x0, #0]
    ldp  x3,  x4,  [x0, #16]
    ldp  x6,  x7,  [x0, #32]
    ldr  x11, [x0, #48]
    ldr  x12, [x0, #72]
    tbnz x3, #63, .Lsha3_arm64_x2os_short
    cbnz x3, .Lsha3_arm64_x2os_multi
    cmp  w12, #136
    b.eq .Lsha3_arm64_x2osl_x2l136
    b.lo .Lsha3_arm64_x2osl_x2l72
    ldp  q0, q1, [x4, #0]
    ldp  q2, q3, [x4, #32]
    ldp  q4, q5, [x4, #64]
    ldp  q6, q7, [x4, #96]
    ldp  q8, q9, [x4, #128]
    ldp  q10, q11, [x4, #160]
    ldp  q12, q13, [x4, #192]
    ldp  q14, q15, [x4, #224]
    ldp  q16, q17, [x4, #256]
    ldp  q18, q19, [x4, #288]
    ldr  q20, [x4, #320]
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    b    .Lsha3_arm64_x2os_perm
.Lsha3_arm64_x2osl_x2l136:
    ldp  q0, q1, [x4, #0]
    ldp  q2, q3, [x4, #32]
    ldp  q4, q5, [x4, #64]
    ldp  q6, q7, [x4, #96]
    ldp  q8, q9, [x4, #128]
    ldp  q10, q11, [x4, #160]
    ldp  q12, q13, [x4, #192]
    ldp  q14, q15, [x4, #224]
    ldr  q16, [x4, #256]
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    b    .Lsha3_arm64_x2os_perm
.Lsha3_arm64_x2osl_x2l72:
    ldp  q0, q1, [x4, #0]
    ldp  q2, q3, [x4, #32]
    ldp  q4, q5, [x4, #64]
    ldp  q6, q7, [x4, #96]
    ldr  q8, [x4, #128]
    movi v9.2d, #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0
    movi v16.2d, #0
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    b    .Lsha3_arm64_x2os_perm
.Lsha3_arm64_x2os_short:
    ldp  q0, q1, [x4, #0]
    ldp  q2, q3, [x4, #32]
    ldp  q4, q5, [x4, #64]
    ldp  q6, q7, [x4, #96]
    ldr  q8, [x4, #128]
    movi v9.2d, #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0
    movi v16.2d, #0
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
    mov  x15, #0x8000000000000000
    cmp  w12, #136
    b.ne .Lsha3_arm64_x2os_sh168
    dup  v16.2d, x15
    b    .Lsha3_arm64_x2os_perm
.Lsha3_arm64_x2os_sh168:
    dup  v20.2d, x15
    b    .Lsha3_arm64_x2os_perm
.Lsha3_arm64_x2os_multi:
    movi v0.2d, #0
    movi v1.2d, #0
    movi v2.2d, #0
    movi v3.2d, #0
    movi v4.2d, #0
    movi v5.2d, #0
    movi v6.2d, #0
    movi v7.2d, #0
    movi v8.2d, #0
    movi v9.2d, #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0
    movi v16.2d, #0
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
.Lsha3_arm64_x2os_in:
    cmp  w12, #136
    b.eq .Lsha3_arm64_x2osi_x2a136
    b.lo .Lsha3_arm64_x2osi_x2a72
    ldp  d25, d26, [x1, #0]
    ldp  d27, d28, [x2, #0]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v0.16b, v0.16b, v29.16b
    eor  v1.16b, v1.16b, v30.16b
    ldp  d25, d26, [x1, #16]
    ldp  d27, d28, [x2, #16]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v2.16b, v2.16b, v29.16b
    eor  v3.16b, v3.16b, v30.16b
    ldp  d25, d26, [x1, #32]
    ldp  d27, d28, [x2, #32]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v4.16b, v4.16b, v29.16b
    eor  v5.16b, v5.16b, v30.16b
    ldp  d25, d26, [x1, #48]
    ldp  d27, d28, [x2, #48]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v6.16b, v6.16b, v29.16b
    eor  v7.16b, v7.16b, v30.16b
    ldp  d25, d26, [x1, #64]
    ldp  d27, d28, [x2, #64]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v8.16b, v8.16b, v29.16b
    eor  v9.16b, v9.16b, v30.16b
    ldp  d25, d26, [x1, #80]
    ldp  d27, d28, [x2, #80]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v10.16b, v10.16b, v29.16b
    eor  v11.16b, v11.16b, v30.16b
    ldp  d25, d26, [x1, #96]
    ldp  d27, d28, [x2, #96]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v12.16b, v12.16b, v29.16b
    eor  v13.16b, v13.16b, v30.16b
    ldp  d25, d26, [x1, #112]
    ldp  d27, d28, [x2, #112]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v14.16b, v14.16b, v29.16b
    eor  v15.16b, v15.16b, v30.16b
    ldp  d25, d26, [x1, #128]
    ldp  d27, d28, [x2, #128]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v16.16b, v16.16b, v29.16b
    eor  v17.16b, v17.16b, v30.16b
    ldp  d25, d26, [x1, #144]
    ldp  d27, d28, [x2, #144]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v18.16b, v18.16b, v29.16b
    eor  v19.16b, v19.16b, v30.16b
    ldr  d25, [x1, #160]
    ldr  d26, [x2, #160]
    zip1 v27.2d, v25.2d, v26.2d
    eor  v20.16b, v20.16b, v27.16b
    b    .Lsha3_arm64_x2os_in_p
.Lsha3_arm64_x2osi_x2a136:
    ldp  d25, d26, [x1, #0]
    ldp  d27, d28, [x2, #0]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v0.16b, v0.16b, v29.16b
    eor  v1.16b, v1.16b, v30.16b
    ldp  d25, d26, [x1, #16]
    ldp  d27, d28, [x2, #16]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v2.16b, v2.16b, v29.16b
    eor  v3.16b, v3.16b, v30.16b
    ldp  d25, d26, [x1, #32]
    ldp  d27, d28, [x2, #32]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v4.16b, v4.16b, v29.16b
    eor  v5.16b, v5.16b, v30.16b
    ldp  d25, d26, [x1, #48]
    ldp  d27, d28, [x2, #48]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v6.16b, v6.16b, v29.16b
    eor  v7.16b, v7.16b, v30.16b
    ldp  d25, d26, [x1, #64]
    ldp  d27, d28, [x2, #64]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v8.16b, v8.16b, v29.16b
    eor  v9.16b, v9.16b, v30.16b
    ldp  d25, d26, [x1, #80]
    ldp  d27, d28, [x2, #80]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v10.16b, v10.16b, v29.16b
    eor  v11.16b, v11.16b, v30.16b
    ldp  d25, d26, [x1, #96]
    ldp  d27, d28, [x2, #96]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v12.16b, v12.16b, v29.16b
    eor  v13.16b, v13.16b, v30.16b
    ldp  d25, d26, [x1, #112]
    ldp  d27, d28, [x2, #112]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v14.16b, v14.16b, v29.16b
    eor  v15.16b, v15.16b, v30.16b
    ldr  d25, [x1, #128]
    ldr  d26, [x2, #128]
    zip1 v27.2d, v25.2d, v26.2d
    eor  v16.16b, v16.16b, v27.16b
    b    .Lsha3_arm64_x2os_in_p
.Lsha3_arm64_x2osi_x2a72:
    ldp  d25, d26, [x1, #0]
    ldp  d27, d28, [x2, #0]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v0.16b, v0.16b, v29.16b
    eor  v1.16b, v1.16b, v30.16b
    ldp  d25, d26, [x1, #16]
    ldp  d27, d28, [x2, #16]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v2.16b, v2.16b, v29.16b
    eor  v3.16b, v3.16b, v30.16b
    ldp  d25, d26, [x1, #32]
    ldp  d27, d28, [x2, #32]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v4.16b, v4.16b, v29.16b
    eor  v5.16b, v5.16b, v30.16b
    ldp  d25, d26, [x1, #48]
    ldp  d27, d28, [x2, #48]
    zip1 v29.2d, v25.2d, v27.2d
    zip1 v30.2d, v26.2d, v28.2d
    eor  v6.16b, v6.16b, v29.16b
    eor  v7.16b, v7.16b, v30.16b
    ldr  d25, [x1, #64]
    ldr  d26, [x2, #64]
    zip1 v27.2d, v25.2d, v26.2d
    eor  v8.16b, v8.16b, v27.16b
.Lsha3_arm64_x2os_in_p:
    add  x1, x1, x12
    add  x2, x2, x12
    KECCAK_SHA3_ARM64_PERM24 1
    subs x3, x3, #1
    b.ne .Lsha3_arm64_x2os_in
    cmp  w12, #136
    b.eq .Lsha3_arm64_x2osla_x2ai136
    b.lo .Lsha3_arm64_x2osla_x2ai72
    ldp  q25, q26, [x4, #0]
    eor  v0.16b, v0.16b, v25.16b
    eor  v1.16b, v1.16b, v26.16b
    ldp  q25, q26, [x4, #32]
    eor  v2.16b, v2.16b, v25.16b
    eor  v3.16b, v3.16b, v26.16b
    ldp  q25, q26, [x4, #64]
    eor  v4.16b, v4.16b, v25.16b
    eor  v5.16b, v5.16b, v26.16b
    ldp  q25, q26, [x4, #96]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  q25, q26, [x4, #128]
    eor  v8.16b, v8.16b, v25.16b
    eor  v9.16b, v9.16b, v26.16b
    ldp  q25, q26, [x4, #160]
    eor  v10.16b, v10.16b, v25.16b
    eor  v11.16b, v11.16b, v26.16b
    ldp  q25, q26, [x4, #192]
    eor  v12.16b, v12.16b, v25.16b
    eor  v13.16b, v13.16b, v26.16b
    ldp  q25, q26, [x4, #224]
    eor  v14.16b, v14.16b, v25.16b
    eor  v15.16b, v15.16b, v26.16b
    ldp  q25, q26, [x4, #256]
    eor  v16.16b, v16.16b, v25.16b
    eor  v17.16b, v17.16b, v26.16b
    ldp  q25, q26, [x4, #288]
    eor  v18.16b, v18.16b, v25.16b
    eor  v19.16b, v19.16b, v26.16b
    ldr  q25, [x4, #320]
    eor  v20.16b, v20.16b, v25.16b
    b    .Lsha3_arm64_x2os_perm
.Lsha3_arm64_x2osla_x2ai136:
    ldp  q25, q26, [x4, #0]
    eor  v0.16b, v0.16b, v25.16b
    eor  v1.16b, v1.16b, v26.16b
    ldp  q25, q26, [x4, #32]
    eor  v2.16b, v2.16b, v25.16b
    eor  v3.16b, v3.16b, v26.16b
    ldp  q25, q26, [x4, #64]
    eor  v4.16b, v4.16b, v25.16b
    eor  v5.16b, v5.16b, v26.16b
    ldp  q25, q26, [x4, #96]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  q25, q26, [x4, #128]
    eor  v8.16b, v8.16b, v25.16b
    eor  v9.16b, v9.16b, v26.16b
    ldp  q25, q26, [x4, #160]
    eor  v10.16b, v10.16b, v25.16b
    eor  v11.16b, v11.16b, v26.16b
    ldp  q25, q26, [x4, #192]
    eor  v12.16b, v12.16b, v25.16b
    eor  v13.16b, v13.16b, v26.16b
    ldp  q25, q26, [x4, #224]
    eor  v14.16b, v14.16b, v25.16b
    eor  v15.16b, v15.16b, v26.16b
    ldr  q25, [x4, #256]
    eor  v16.16b, v16.16b, v25.16b
    b    .Lsha3_arm64_x2os_perm
.Lsha3_arm64_x2osla_x2ai72:
    ldp  q25, q26, [x4, #0]
    eor  v0.16b, v0.16b, v25.16b
    eor  v1.16b, v1.16b, v26.16b
    ldp  q25, q26, [x4, #32]
    eor  v2.16b, v2.16b, v25.16b
    eor  v3.16b, v3.16b, v26.16b
    ldp  q25, q26, [x4, #64]
    eor  v4.16b, v4.16b, v25.16b
    eor  v5.16b, v5.16b, v26.16b
    ldp  q25, q26, [x4, #96]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldr  q25, [x4, #128]
    eor  v8.16b, v8.16b, v25.16b
.Lsha3_arm64_x2os_perm:
    cbz  x11, .Lsha3_arm64_x2os_tchk
.Lsha3_arm64_x2os_sq:
    KECCAK_SHA3_ARM64_PERM24 2
    cmp  w12, #136
    b.eq .Lsha3_arm64_x2oss_x2s136
    b.lo .Lsha3_arm64_x2oss_x2s72
    str  d20, [x6, #160]
    add  x9, x7, #160
    st1  {v20.d}[1], [x9]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x6, #48]
    str  q26, [x7, #48]
    zip1 v27.2d, v8.2d, v9.2d
    zip2 v28.2d, v8.2d, v9.2d
    str  q27, [x6, #64]
    str  q28, [x7, #64]
    zip1 v29.2d, v10.2d, v11.2d
    zip2 v30.2d, v10.2d, v11.2d
    str  q29, [x6, #80]
    str  q30, [x7, #80]
    zip1 v25.2d, v12.2d, v13.2d
    zip2 v26.2d, v12.2d, v13.2d
    str  q25, [x6, #96]
    str  q26, [x7, #96]
    zip1 v27.2d, v14.2d, v15.2d
    zip2 v28.2d, v14.2d, v15.2d
    str  q27, [x6, #112]
    str  q28, [x7, #112]
    zip1 v29.2d, v16.2d, v17.2d
    zip2 v30.2d, v16.2d, v17.2d
    str  q29, [x6, #128]
    str  q30, [x7, #128]
    zip1 v25.2d, v18.2d, v19.2d
    zip2 v26.2d, v18.2d, v19.2d
    str  q25, [x6, #144]
    str  q26, [x7, #144]
    zip1 v27.2d, v4.2d, v5.2d
    zip2 v28.2d, v4.2d, v5.2d
    str  q27, [x6, #32]
    str  q28, [x7, #32]
    zip1 v29.2d, v2.2d, v3.2d
    zip2 v30.2d, v2.2d, v3.2d
    str  q29, [x6, #16]
    str  q30, [x7, #16]
    zip1 v25.2d, v0.2d, v1.2d
    zip2 v26.2d, v0.2d, v1.2d
    str  q25, [x6, #0]
    str  q26, [x7, #0]
    b    .Lsha3_arm64_x2os_sq_adv
.Lsha3_arm64_x2oss_x2s136:
    str  d16, [x6, #128]
    add  x9, x7, #128
    st1  {v16.d}[1], [x9]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x6, #48]
    str  q26, [x7, #48]
    zip1 v27.2d, v8.2d, v9.2d
    zip2 v28.2d, v8.2d, v9.2d
    str  q27, [x6, #64]
    str  q28, [x7, #64]
    zip1 v29.2d, v10.2d, v11.2d
    zip2 v30.2d, v10.2d, v11.2d
    str  q29, [x6, #80]
    str  q30, [x7, #80]
    zip1 v25.2d, v12.2d, v13.2d
    zip2 v26.2d, v12.2d, v13.2d
    str  q25, [x6, #96]
    str  q26, [x7, #96]
    zip1 v27.2d, v14.2d, v15.2d
    zip2 v28.2d, v14.2d, v15.2d
    str  q27, [x6, #112]
    str  q28, [x7, #112]
    zip1 v29.2d, v4.2d, v5.2d
    zip2 v30.2d, v4.2d, v5.2d
    str  q29, [x6, #32]
    str  q30, [x7, #32]
    zip1 v25.2d, v2.2d, v3.2d
    zip2 v26.2d, v2.2d, v3.2d
    str  q25, [x6, #16]
    str  q26, [x7, #16]
    zip1 v27.2d, v0.2d, v1.2d
    zip2 v28.2d, v0.2d, v1.2d
    str  q27, [x6, #0]
    str  q28, [x7, #0]
    b    .Lsha3_arm64_x2os_sq_adv
.Lsha3_arm64_x2oss_x2s72:
    str  d8, [x6, #64]
    add  x9, x7, #64
    st1  {v8.d}[1], [x9]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x6, #48]
    str  q26, [x7, #48]
    zip1 v27.2d, v4.2d, v5.2d
    zip2 v28.2d, v4.2d, v5.2d
    str  q27, [x6, #32]
    str  q28, [x7, #32]
    zip1 v29.2d, v2.2d, v3.2d
    zip2 v30.2d, v2.2d, v3.2d
    str  q29, [x6, #16]
    str  q30, [x7, #16]
    zip1 v25.2d, v0.2d, v1.2d
    zip2 v26.2d, v0.2d, v1.2d
    str  q25, [x6, #0]
    str  q26, [x7, #0]
.Lsha3_arm64_x2os_sq_adv:
    add  x6, x6, x12
    add  x7, x7, x12
    subs x11, x11, #1
    b.ne .Lsha3_arm64_x2os_sq
.Lsha3_arm64_x2os_tchk:
    ldp  x13, x14, [x0, #56]
    cbz  x13, .Lsha3_arm64_x2os_exit
    KECCAK_SHA3_ARM64_PERM24 3
    cmp  w12, #136
    b.eq .Lsha3_arm64_x2ost_x2s136
    b.lo .Lsha3_arm64_x2ost_x2s72
    str  d20, [x13, #160]
    add  x9, x14, #160
    st1  {v20.d}[1], [x9]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x13, #48]
    str  q26, [x14, #48]
    zip1 v27.2d, v8.2d, v9.2d
    zip2 v28.2d, v8.2d, v9.2d
    str  q27, [x13, #64]
    str  q28, [x14, #64]
    zip1 v29.2d, v10.2d, v11.2d
    zip2 v30.2d, v10.2d, v11.2d
    str  q29, [x13, #80]
    str  q30, [x14, #80]
    zip1 v25.2d, v12.2d, v13.2d
    zip2 v26.2d, v12.2d, v13.2d
    str  q25, [x13, #96]
    str  q26, [x14, #96]
    zip1 v27.2d, v14.2d, v15.2d
    zip2 v28.2d, v14.2d, v15.2d
    str  q27, [x13, #112]
    str  q28, [x14, #112]
    zip1 v29.2d, v16.2d, v17.2d
    zip2 v30.2d, v16.2d, v17.2d
    str  q29, [x13, #128]
    str  q30, [x14, #128]
    zip1 v25.2d, v18.2d, v19.2d
    zip2 v26.2d, v18.2d, v19.2d
    str  q25, [x13, #144]
    str  q26, [x14, #144]
    zip1 v27.2d, v4.2d, v5.2d
    zip2 v28.2d, v4.2d, v5.2d
    str  q27, [x13, #32]
    str  q28, [x14, #32]
    zip1 v29.2d, v2.2d, v3.2d
    zip2 v30.2d, v2.2d, v3.2d
    str  q29, [x13, #16]
    str  q30, [x14, #16]
    zip1 v25.2d, v0.2d, v1.2d
    zip2 v26.2d, v0.2d, v1.2d
    str  q25, [x13, #0]
    str  q26, [x14, #0]
    b    .Lsha3_arm64_x2os_exit
.Lsha3_arm64_x2ost_x2s136:
    str  d16, [x13, #128]
    add  x9, x14, #128
    st1  {v16.d}[1], [x9]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x13, #48]
    str  q26, [x14, #48]
    zip1 v27.2d, v8.2d, v9.2d
    zip2 v28.2d, v8.2d, v9.2d
    str  q27, [x13, #64]
    str  q28, [x14, #64]
    zip1 v29.2d, v10.2d, v11.2d
    zip2 v30.2d, v10.2d, v11.2d
    str  q29, [x13, #80]
    str  q30, [x14, #80]
    zip1 v25.2d, v12.2d, v13.2d
    zip2 v26.2d, v12.2d, v13.2d
    str  q25, [x13, #96]
    str  q26, [x14, #96]
    zip1 v27.2d, v14.2d, v15.2d
    zip2 v28.2d, v14.2d, v15.2d
    str  q27, [x13, #112]
    str  q28, [x14, #112]
    zip1 v29.2d, v4.2d, v5.2d
    zip2 v30.2d, v4.2d, v5.2d
    str  q29, [x13, #32]
    str  q30, [x14, #32]
    zip1 v25.2d, v2.2d, v3.2d
    zip2 v26.2d, v2.2d, v3.2d
    str  q25, [x13, #16]
    str  q26, [x14, #16]
    zip1 v27.2d, v0.2d, v1.2d
    zip2 v28.2d, v0.2d, v1.2d
    str  q27, [x13, #0]
    str  q28, [x14, #0]
    b    .Lsha3_arm64_x2os_exit
.Lsha3_arm64_x2ost_x2s72:
    str  d8, [x13, #64]
    add  x9, x14, #64
    st1  {v8.d}[1], [x9]
    zip1 v25.2d, v6.2d, v7.2d
    zip2 v26.2d, v6.2d, v7.2d
    str  q25, [x13, #48]
    str  q26, [x14, #48]
    zip1 v27.2d, v4.2d, v5.2d
    zip2 v28.2d, v4.2d, v5.2d
    str  q27, [x13, #32]
    str  q28, [x14, #32]
    zip1 v29.2d, v2.2d, v3.2d
    zip2 v30.2d, v2.2d, v3.2d
    str  q29, [x13, #16]
    str  q30, [x14, #16]
    zip1 v25.2d, v0.2d, v1.2d
    zip2 v26.2d, v0.2d, v1.2d
    str  q25, [x13, #0]
    str  q26, [x14, #0]
.Lsha3_arm64_x2os_exit:
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp,  sp,  #64
    ret
TURKEY_ASM_END turkey_keccak_x2_oneshot_sha3_arm64

/* Hash of two rate-136 inputs, state in registers: turkey_keccak_hash_pair_136_sha3_arm64 */
TURKEY_ASM_FUNC turkey_keccak_hash_pair_136_sha3_arm64
    stp  d8,  d9,  [sp, #-64]!
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    ldp  x1,  x2,  [x0, #0]
    ldp  x3,  x4,  [x0, #16]
    ldp  x5,  x6,  [x0, #32]
    ldp  x7,  x11, [x0, #48]
    ldr  x12, [x0, #64]
    cmp  x4, x12
    csel x13, x4, x12, hi
    add  x13, x13, #1
    mov  x14, #0
    movi v0.2d, #0
    movi v1.2d, #0
    movi v2.2d, #0
    movi v3.2d, #0
    movi v4.2d, #0
    movi v5.2d, #0
    movi v6.2d, #0
    movi v7.2d, #0
    movi v8.2d, #0
    movi v9.2d, #0
    movi v10.2d, #0
    movi v11.2d, #0
    movi v12.2d, #0
    movi v13.2d, #0
    movi v14.2d, #0
    movi v15.2d, #0
    movi v16.2d, #0
    movi v17.2d, #0
    movi v18.2d, #0
    movi v19.2d, #0
    movi v20.2d, #0
    movi v21.2d, #0
    movi v22.2d, #0
    movi v23.2d, #0
    movi v24.2d, #0
.Lsha3_arm64_p136_loop:
    cmp  x14, x4
    b.hi .Lsha3_arm64_p136_no0
    b.eq .Lsha3_arm64_p136_last0
    mov  x15, x1
    add  x1, x1, #136
    b    .Lsha3_arm64_p136_abs0
.Lsha3_arm64_p136_last0:
    mov  x15, x2
.Lsha3_arm64_p136_abs0:
    ldp  d25, d26, [x15, #0]
    eor  v0.16b, v0.16b, v25.16b
    eor  v1.16b, v1.16b, v26.16b
    ldp  d25, d26, [x15, #16]
    eor  v2.16b, v2.16b, v25.16b
    eor  v3.16b, v3.16b, v26.16b
    ldp  d25, d26, [x15, #32]
    eor  v4.16b, v4.16b, v25.16b
    eor  v5.16b, v5.16b, v26.16b
    ldp  d25, d26, [x15, #48]
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  d25, d26, [x15, #64]
    eor  v8.16b, v8.16b, v25.16b
    eor  v9.16b, v9.16b, v26.16b
    ldp  d25, d26, [x15, #80]
    eor  v10.16b, v10.16b, v25.16b
    eor  v11.16b, v11.16b, v26.16b
    ldp  d25, d26, [x15, #96]
    eor  v12.16b, v12.16b, v25.16b
    eor  v13.16b, v13.16b, v26.16b
    ldp  d25, d26, [x15, #112]
    eor  v14.16b, v14.16b, v25.16b
    eor  v15.16b, v15.16b, v26.16b
    ldr  d25, [x15, #128]
    eor  v16.16b, v16.16b, v25.16b
.Lsha3_arm64_p136_no0:
    cmp  x14, x12
    b.hi .Lsha3_arm64_p136_perm
    b.eq .Lsha3_arm64_p136_last1
    cbnz x14, .Lsha3_arm64_p136_mid1
    mov  x16, x5
    b    .Lsha3_arm64_p136_abs1
.Lsha3_arm64_p136_mid1:
    mov  x16, x6
    add  x6, x6, #136
    b    .Lsha3_arm64_p136_abs1
.Lsha3_arm64_p136_last1:
    mov  x16, x7
.Lsha3_arm64_p136_abs1:
    movi v27.2d, #0
    ldp  d25, d26, [x16, #0]
    zip1 v25.2d, v27.2d, v25.2d
    zip1 v26.2d, v27.2d, v26.2d
    eor  v0.16b, v0.16b, v25.16b
    eor  v1.16b, v1.16b, v26.16b
    ldp  d25, d26, [x16, #16]
    zip1 v25.2d, v27.2d, v25.2d
    zip1 v26.2d, v27.2d, v26.2d
    eor  v2.16b, v2.16b, v25.16b
    eor  v3.16b, v3.16b, v26.16b
    ldp  d25, d26, [x16, #32]
    zip1 v25.2d, v27.2d, v25.2d
    zip1 v26.2d, v27.2d, v26.2d
    eor  v4.16b, v4.16b, v25.16b
    eor  v5.16b, v5.16b, v26.16b
    ldp  d25, d26, [x16, #48]
    zip1 v25.2d, v27.2d, v25.2d
    zip1 v26.2d, v27.2d, v26.2d
    eor  v6.16b, v6.16b, v25.16b
    eor  v7.16b, v7.16b, v26.16b
    ldp  d25, d26, [x16, #64]
    zip1 v25.2d, v27.2d, v25.2d
    zip1 v26.2d, v27.2d, v26.2d
    eor  v8.16b, v8.16b, v25.16b
    eor  v9.16b, v9.16b, v26.16b
    ldp  d25, d26, [x16, #80]
    zip1 v25.2d, v27.2d, v25.2d
    zip1 v26.2d, v27.2d, v26.2d
    eor  v10.16b, v10.16b, v25.16b
    eor  v11.16b, v11.16b, v26.16b
    ldp  d25, d26, [x16, #96]
    zip1 v25.2d, v27.2d, v25.2d
    zip1 v26.2d, v27.2d, v26.2d
    eor  v12.16b, v12.16b, v25.16b
    eor  v13.16b, v13.16b, v26.16b
    ldp  d25, d26, [x16, #112]
    zip1 v25.2d, v27.2d, v25.2d
    zip1 v26.2d, v27.2d, v26.2d
    eor  v14.16b, v14.16b, v25.16b
    eor  v15.16b, v15.16b, v26.16b
    ldr  d25, [x16, #128]
    zip1 v25.2d, v27.2d, v25.2d
    eor  v16.16b, v16.16b, v25.16b
.Lsha3_arm64_p136_perm:
    KECCAK_SHA3_ARM64_PERM24 1
    cmp  x14, x4
    b.ne .Lsha3_arm64_p136_chk1
    stp  d0, d1, [x3, #0]
    stp  d2, d3, [x3, #16]
.Lsha3_arm64_p136_chk1:
    cmp  x14, x12
    b.ne .Lsha3_arm64_p136_next
    zip2 v25.2d, v0.2d, v1.2d
    zip2 v26.2d, v2.2d, v3.2d
    stp  q25, q26, [x11, #0]
.Lsha3_arm64_p136_next:
    add  x14, x14, #1
    cmp  x14, x13
    b.lo .Lsha3_arm64_p136_loop
    ldp  d14, d15, [sp, #48]
    ldp  d12, d13, [sp, #32]
    ldp  d10, d11, [sp, #16]
    ldp  d8,  d9,  [sp, #0]
    stp  xzr, xzr, [sp, #48]
    stp  xzr, xzr, [sp, #32]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #0]
    add  sp,  sp,  #64
    ret
TURKEY_ASM_END turkey_keccak_hash_pair_136_sha3_arm64

/* 3-way: two streams with SHA3 instructions, one scalar */
TURKEY_ASM_FUNC turkey_keccak_x3_permute_sha3_arm64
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
    b    .Lx3_sha3_arm64_load
TURKEY_ASM_END turkey_keccak_x3_permute_sha3_arm64

TURKEY_ASM_FUNC turkey_keccak_x3_squeeze_final_sha3_arm64
    cbz  x5, .Lx3_sha3_arm64_ret_nop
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
    b    .Lx3_sha3_arm64_load
TURKEY_ASM_END turkey_keccak_x3_squeeze_final_sha3_arm64

TURKEY_ASM_FUNC turkey_keccak_x3_squeeze_blocks_sha3_arm64
    cbz  x5, .Lx3_sha3_arm64_ret_nop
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
.Lx3_sha3_arm64_load:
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
.Lx3_sha3_arm64_perm:
    TURKEY_ASM_ADR_LOCAL x26, .Lsha3_arm64_rc
    str  x26, [sp, #168]
.p2align 4
.Lx3_sha3_arm64_round:
    eor3 v30.16b, v6.16b, v11.16b, v16.16b
    eor  x26, x0, x5
    eor  x27, x1, x6
    eor3 v25.16b, v8.16b, v13.16b, v18.16b
    eor  x28, x2, x7
    eor  x29, x3, x8
    eor3 v26.16b, v7.16b, v12.16b, v17.16b
    eor  x30, x4, x9
    eor  x26, x26, x10
    eor3 v28.16b, v9.16b, v14.16b, v19.16b
    eor  x27, x27, x11
    eor  x28, x28, x12
    eor3 v30.16b, v30.16b, v21.16b, v1.16b
    eor  x29, x29, x13
    eor  x30, x30, x14
    eor3 v25.16b, v25.16b, v23.16b, v3.16b
    eor  x26, x26, x15
    eor  x27, x27, x16
    eor3 v31.16b, v5.16b, v10.16b, v15.16b
    eor  x28, x28, x17
    eor  x29, x29, x19
    eor3 v28.16b, v28.16b, v24.16b, v4.16b
    eor  x30, x30, x20
    eor  x26, x26, x21
    rax1 v27.2d, v30.2d, v25.2d
    eor  x27, x27, x22
    eor  x28, x28, x23
    eor3 v26.16b, v26.16b, v22.16b, v2.16b
    eor  x29, x29, x24
    eor  x30, x30, x25
    rax1 v29.2d, v28.2d, v30.2d
    str  x26, [sp, #176]
    eor  x26, x30, x27, ror #63
    eor3 v31.16b, v31.16b, v20.16b, v0.16b
    eor  x0, x0, x26
    eor  x5, x5, x26
    rax1 v30.2d, v26.2d, v28.2d
    eor  x10, x10, x26
    eor  x15, x15, x26
    rax1 v28.2d, v31.2d, v26.2d
    eor  x21, x21, x26
    eor  x26, x27, x29, ror #63
    rax1 v26.2d, v25.2d, v31.2d
    ldr  x27, [sp, #176]
    eor  x2, x2, x26
    eor  v25.16b, v0.16b, v29.16b
    eor  x7, x7, x26
    eor  x12, x12, x26
    xar  v0.2d, v2.2d, v27.2d, #2
    eor  x17, x17, x26
    eor  x23, x23, x26
    xar  v2.2d, v12.2d, v27.2d, #21
    eor  x26, x27, x28, ror #63
    eor  x29, x29, x27, ror #63
    xar  v12.2d, v13.2d, v30.2d, #39
    eor  x30, x28, x30, ror #63
    eor  x1, x1, x26
    xar  v13.2d, v19.2d, v26.2d, #56
    eor  x4, x4, x29
    eor  x3, x3, x30
    xar  v19.2d, v23.2d, v30.2d, #8
    eor  x6, x6, x26
    eor  x9, x9, x29
    xar  v23.2d, v15.2d, v29.2d, #23
    eor  x8, x8, x30
    eor  x11, x11, x26
    xar  v15.2d, v1.2d, v28.2d, #63
    eor  x14, x14, x29
    eor  x13, x13, x30
    xar  v1.2d, v8.2d, v30.2d, #9
    eor  x16, x16, x26
    eor  x20, x20, x29
    xar  v8.2d, v16.2d, v28.2d, #19
    eor  x19, x19, x30
    eor  x22, x22, x26
    xar  v16.2d, v7.2d, v27.2d, #58
    eor  x25, x25, x29
    eor  x24, x24, x30
    xar  v7.2d, v10.2d, v29.2d, #61
    ror  x26, x1, #63
    ror  x1, x6, #20
    xar  v10.2d, v3.2d, v30.2d, #36
    ror  x6, x9, #44
    ror  x9, x23, #3
    xar  v3.2d, v18.2d, v30.2d, #43
    ror  x23, x14, #25
    ror  x14, x21, #46
    xar  v31.2d, v6.2d, v28.2d, #20
    ror  x21, x2, #2
    ror  x2, x12, #21
    xar  v18.2d, v17.2d, v27.2d, #49
    ror  x12, x13, #39
    ror  x13, x20, #56
    xar  v17.2d, v11.2d, v28.2d, #54
    ror  x20, x24, #8
    ror  x24, x15, #23
    xar  v11.2d, v9.2d, v26.2d, #44
    ror  x15, x4, #37
    ror  x4, x25, #50
    xar  v9.2d, v22.2d, v27.2d, #3
    ror  x25, x22, #62
    ror  x22, x8, #9
    xar  v22.2d, v14.2d, v26.2d, #25
    ror  x8, x16, #19
    ror  x16, x5, #28
    xar  v14.2d, v20.2d, v29.2d, #46
    ror  x5, x3, #36
    ror  x3, x19, #43
    xar  v20.2d, v4.2d, v26.2d, #37
    ror  x19, x17, #49
    ror  x17, x11, #54
    xar  v4.2d, v24.2d, v26.2d, #50
    ror  x11, x7, #58
    ror  x7, x10, #61
    xar  v24.2d, v21.2d, v28.2d, #62
    mov  x10, x26
    bic  x26, x2, x1
    xar  v21.2d, v5.2d, v29.2d, #28
    bic  x27, x3, x2
    bic  x28, x4, x3
    bcax v5.16b, v10.16b, v7.16b, v11.16b
    bic  x29, x0, x4
    bic  x30, x1, x0
    bcax v6.16b, v11.16b, v8.16b, v7.16b
    eor  x0, x0, x26
    eor  x1, x1, x27
    bcax v7.16b, v7.16b, v9.16b, v8.16b
    eor  x2, x2, x28
    eor  x3, x3, x29
    bcax v8.16b, v8.16b, v10.16b, v9.16b
    eor  x4, x4, x30
    bic  x26, x7, x6
    bcax v9.16b, v9.16b, v11.16b, v10.16b
    bic  x27, x8, x7
    bic  x28, x9, x8
    bcax v10.16b, v15.16b, v12.16b, v16.16b
    bic  x29, x5, x9
    bic  x30, x6, x5
    bcax v11.16b, v16.16b, v13.16b, v12.16b
    eor  x5, x5, x26
    eor  x6, x6, x27
    bcax v12.16b, v12.16b, v14.16b, v13.16b
    eor  x7, x7, x28
    eor  x8, x8, x29
    bcax v13.16b, v13.16b, v15.16b, v14.16b
    eor  x9, x9, x30
    bic  x26, x12, x11
    bcax v14.16b, v14.16b, v16.16b, v15.16b
    bic  x27, x13, x12
    bic  x28, x14, x13
    bcax v15.16b, v20.16b, v17.16b, v21.16b
    bic  x29, x10, x14
    bic  x30, x11, x10
    bcax v16.16b, v21.16b, v18.16b, v17.16b
    eor  x10, x10, x26
    eor  x11, x11, x27
    bcax v17.16b, v17.16b, v19.16b, v18.16b
    eor  x12, x12, x28
    eor  x13, x13, x29
    bcax v18.16b, v18.16b, v20.16b, v19.16b
    eor  x14, x14, x30
    bic  x26, x17, x16
    bcax v19.16b, v19.16b, v21.16b, v20.16b
    bic  x27, x19, x17
    bic  x28, x20, x19
    bcax v20.16b, v0.16b, v22.16b, v1.16b
    bic  x29, x15, x20
    bic  x30, x16, x15
    bcax v21.16b, v1.16b, v23.16b, v22.16b
    eor  x15, x15, x26
    eor  x16, x16, x27
    bcax v22.16b, v22.16b, v24.16b, v23.16b
    eor  x17, x17, x28
    eor  x19, x19, x29
    bcax v23.16b, v23.16b, v0.16b, v24.16b
    eor  x20, x20, x30
    bic  x26, x23, x22
    bcax v24.16b, v24.16b, v1.16b, v0.16b
    bic  x27, x24, x23
    bic  x28, x25, x24
    bcax v0.16b, v25.16b, v2.16b, v31.16b
    bic  x29, x21, x25
    bic  x30, x22, x21
    bcax v1.16b, v31.16b, v3.16b, v2.16b
    eor  x21, x21, x26
    eor  x22, x22, x27
    bcax v2.16b, v2.16b, v4.16b, v3.16b
    eor  x23, x23, x28
    eor  x24, x24, x29
    bcax v3.16b, v3.16b, v25.16b, v4.16b
    eor  x25, x25, x30
    bcax v4.16b, v4.16b, v31.16b, v25.16b
    ldr  x29, [sp, #168]
    ld1r {v29.2d}, [x29]
    ldr  x28, [x29], #8
    eor  v0.16b, v0.16b, v29.16b
    eor  x0, x0, x28
    str  x29, [sp, #168]
    ldr  x28, [x29]
    cbnz x28, .Lx3_sha3_arm64_round
    ldr  x27, [sp, #216]
    cbz  x27, .Lx3_sha3_arm64_store_exit
    ldp  x28, x29, [sp, #192]
    ldr  w30, [sp, #184]
    cmp  w30, #136
    b.eq .Lx3_sha3_arm64_sqv_x2s136
    b.lo .Lx3_sha3_arm64_sqv_x2s72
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
    b    .Lx3_sha3_arm64_sq_s
.Lx3_sha3_arm64_sqv_x2s136:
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
    b    .Lx3_sha3_arm64_sq_s
.Lx3_sha3_arm64_sqv_x2s72:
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
.Lx3_sha3_arm64_sq_s:
    add  x28, x28, w30, uxtw
    add  x29, x29, w30, uxtw
    stp  x28, x29, [sp, #192]
    ldr  x28, [sp, #208]
    cmp  w30, #136
    b.eq .Lx3_sha3_arm64_sqs_s136
    b.lo .Lx3_sha3_arm64_sqs_s72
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
    b    .Lx3_sha3_arm64_sq_adv
.Lx3_sha3_arm64_sqs_s136:
    stp  x0, x1, [x28, #0]
    stp  x2, x3, [x28, #16]
    stp  x4, x5, [x28, #32]
    stp  x6, x7, [x28, #48]
    stp  x8, x9, [x28, #64]
    stp  x10, x11, [x28, #80]
    stp  x12, x13, [x28, #96]
    stp  x14, x15, [x28, #112]
    str  x16, [x28, #128]
    b    .Lx3_sha3_arm64_sq_adv
.Lx3_sha3_arm64_sqs_s72:
    stp  x0, x1, [x28, #0]
    stp  x2, x3, [x28, #16]
    stp  x4, x5, [x28, #32]
    stp  x6, x7, [x28, #48]
    str  x8, [x28, #64]
.Lx3_sha3_arm64_sq_adv:
    add  x28, x28, w30, uxtw
    str  x28, [sp, #208]
    subs x27, x27, #1
    str  x27, [sp, #216]
    b.ne .Lx3_sha3_arm64_perm
.Lx3_sha3_arm64_store_exit:
    ldr  x30, [sp, #160]
    cbz  x30, .Lx3_sha3_arm64_wipe_only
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
.Lx3_sha3_arm64_wipe_only:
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
.Lx3_sha3_arm64_ret_nop:
    ret
TURKEY_ASM_END turkey_keccak_x3_squeeze_blocks_sha3_arm64

TURKEY_ASM_RODATA
.p2align 4
.Lsha3_arm64_rc:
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
    .quad 0x0000000000000000

TURKEY_ASM_NOTES
