/*
 * keccak_sve2_arm64.S - Keccak-f[1600] and sponge loops with the ARMv8.2 SHA3 and SVE2
 * instructions, 1-way and 2-way (MIT OR Apache-2.0).
 *
 * Register map (1-way / 2-way):
 *   v0..v24  : 25 state lanes (d-lane for 1-way, 2d-interleaved for 2-way)
 *   v25..v31 : Theta C/D, round constant (v30), Chi scratch
 *   x9       : round counter (24..1)
 *   x10      : round-constant pointer
 *   x11..x17 : block loop pointers/counts
 */

.arch armv8.2-a+sha3+sve2
#include "arm64_asm_abi.inc"

.macro KECCAK_SVE2_ROUND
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
    mov  v0.16b, v2.16b
    xar  z0.d, z0.d, z27.d, #2
    mov  v2.16b, v12.16b
    xar  z2.d, z2.d, z27.d, #21
    mov  v12.16b, v13.16b
    xar  z12.d, z12.d, z30.d, #39
    mov  v13.16b, v19.16b
    xar  z13.d, z13.d, z26.d, #56
    mov  v19.16b, v23.16b
    xar  z19.d, z19.d, z30.d, #8
    mov  v23.16b, v15.16b
    xar  z23.d, z23.d, z29.d, #23
    mov  v15.16b, v1.16b
    xar  z15.d, z15.d, z28.d, #63
    mov  v1.16b, v8.16b
    xar  z1.d, z1.d, z30.d, #9
    mov  v8.16b, v16.16b
    xar  z8.d, z8.d, z28.d, #19
    mov  v16.16b, v7.16b
    xar  z16.d, z16.d, z27.d, #58
    mov  v7.16b, v10.16b
    xar  z7.d, z7.d, z29.d, #61
    mov  v10.16b, v3.16b
    xar  z10.d, z10.d, z30.d, #36
    mov  v3.16b, v18.16b
    xar  z3.d, z3.d, z30.d, #43
    ld1r {v30.2d}, [x10], #8
    mov  v31.16b, v6.16b
    xar  z31.d, z31.d, z28.d, #20
    mov  v18.16b, v17.16b
    xar  z18.d, z18.d, z27.d, #49
    mov  v17.16b, v11.16b
    xar  z17.d, z17.d, z28.d, #54
    mov  v11.16b, v9.16b
    xar  z11.d, z11.d, z26.d, #44
    mov  v9.16b, v22.16b
    xar  z9.d, z9.d, z27.d, #3
    mov  v22.16b, v14.16b
    xar  z22.d, z22.d, z26.d, #25
    mov  v14.16b, v20.16b
    xar  z14.d, z14.d, z29.d, #46
    mov  v20.16b, v4.16b
    xar  z20.d, z20.d, z26.d, #37
    mov  v4.16b, v24.16b
    xar  z4.d, z4.d, z26.d, #50
    mov  v24.16b, v21.16b
    xar  z24.d, z24.d, z28.d, #62
    mov  v21.16b, v5.16b
    xar  z21.d, z21.d, z29.d, #28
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

.macro KECCAK_SVE2_PERM24 lbl
    TURKEY_ASM_ADR_LOCAL x10, .Lsve2_rc
    mov  w9, #24
.p2align 4
\lbl:
    KECCAK_SVE2_ROUND
    subs w9, w9, #1
    b.ne \lbl\()b
.endm

/* 1-way permute: turkey_keccak_f1600_sve2 */
TURKEY_ASM_FUNC turkey_keccak_f1600_sve2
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
    KECCAK_SVE2_PERM24 1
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
TURKEY_ASM_END turkey_keccak_f1600_sve2

/* 1-way absorb_blocks: turkey_keccak_absorb_blocks_sve2 */
TURKEY_ASM_FUNC turkey_keccak_absorb_blocks_sve2
    cbz  x3, .Lsve2_abs_nop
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
.Lsve2_abs_blk:
    cmp  w1, #136
    b.eq .Lsve2_ab_a136
    b.lo .Lsve2_ab_a72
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
    b    .Lsve2_abs_p
.Lsve2_ab_a136:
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
    b    .Lsve2_abs_p
.Lsve2_ab_a72:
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
.Lsve2_abs_p:
    add  x2, x2, w1, uxtw
    KECCAK_SVE2_PERM24 1
    subs x3, x3, #1
    b.ne .Lsve2_abs_blk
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
.Lsve2_abs_nop:
    ret
TURKEY_ASM_END turkey_keccak_absorb_blocks_sve2

/* 1-way oneshot: turkey_keccak_oneshot_sve2 */
TURKEY_ASM_FUNC turkey_keccak_oneshot_sve2
    stp  d8,  d9,  [sp, #-64]!
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    tbnz x2, #63, .Lsve2_os_short
    cbnz x2, .Lsve2_os_multi
    cmp  w0, #136
    b.eq .Lsve2_osl_l136
    b.lo .Lsve2_osl_l72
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
    b    .Lsve2_os_sq_entry
.Lsve2_osl_l136:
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
    b    .Lsve2_os_sq_entry
.Lsve2_osl_l72:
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
    b    .Lsve2_os_sq_entry
.Lsve2_os_short:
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
    b.ne .Lsve2_os_sh168
    fmov d16, x15
    b    .Lsve2_os_sq_entry
.Lsve2_os_sh168:
    fmov d20, x15
    b    .Lsve2_os_sq_entry
.Lsve2_os_multi:
    cmp  w0, #136
    b.eq .Lsve2_osm0_l136
    b.lo .Lsve2_osm0_l72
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
    b    .Lsve2_os_in_p
.Lsve2_osm0_l136:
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
    b    .Lsve2_os_in_p
.Lsve2_osm0_l72:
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
    b    .Lsve2_os_in_p
.Lsve2_os_in:
    cmp  w0, #136
    b.eq .Lsve2_osi_a136
    b.lo .Lsve2_osi_a72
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
    b    .Lsve2_os_in_p
.Lsve2_osi_a136:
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
    b    .Lsve2_os_in_p
.Lsve2_osi_a72:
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
.Lsve2_os_in_p:
    add  x1, x1, w0, uxtw
    KECCAK_SVE2_PERM24 1
    subs x2, x2, #1
    b.ne .Lsve2_os_in
    cmp  w0, #136
    b.eq .Lsve2_oslast_a136
    b.lo .Lsve2_oslast_a72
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
    b    .Lsve2_os_sq_entry
.Lsve2_oslast_a136:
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
    b    .Lsve2_os_sq_entry
.Lsve2_oslast_a72:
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
.Lsve2_os_sq_entry:
    /* Squeeze loop shared by all output blocks */
    cbz  x5, .Lsve2_os_tail_only
.Lsve2_os_sq_loop:
    KECCAK_SVE2_PERM24 2
    cmp  w0, #136
    b.eq .Lsve2_oss_s136
    b.lo .Lsve2_oss_s72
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
    b    .Lsve2_os_sq_adv
.Lsve2_oss_s136:
    str  d16, [x4, #128]
    stp  d6, d7, [x4, #48]
    stp  d8, d9, [x4, #64]
    stp  d10, d11, [x4, #80]
    stp  d12, d13, [x4, #96]
    stp  d14, d15, [x4, #112]
    stp  d4, d5, [x4, #32]
    stp  d2, d3, [x4, #16]
    stp  d0, d1, [x4, #0]
    b    .Lsve2_os_sq_adv
.Lsve2_oss_s72:
    str  d8, [x4, #64]
    stp  d6, d7, [x4, #48]
    stp  d4, d5, [x4, #32]
    stp  d2, d3, [x4, #16]
    stp  d0, d1, [x4, #0]
.Lsve2_os_sq_adv:
    add  x4, x4, w0, uxtw
    subs x5, x5, #1
    b.ne .Lsve2_os_sq_loop
    cbz  x7, .Lsve2_os_exit
.Lsve2_os_tail_only:
    cbz  x7, .Lsve2_os_exit
    KECCAK_SVE2_PERM24 3
    cmp  x7, #2
    b.hi .Lsve2_os_tail_full
    stp  d0, d1, [x4, #0]
    stp  d2, d3, [x4, #16]
    b.lo .Lsve2_os_exit
    stp  d4, d5, [x4, #32]
    stp  d6, d7, [x4, #48]
    b    .Lsve2_os_exit
.Lsve2_os_tail_full:
    cmp  w0, #136
    b.eq .Lsve2_ostf_s136
    b.lo .Lsve2_ostf_s72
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
    b    .Lsve2_os_exit
.Lsve2_ostf_s136:
    str  d16, [x6, #128]
    stp  d6, d7, [x6, #48]
    stp  d8, d9, [x6, #64]
    stp  d10, d11, [x6, #80]
    stp  d12, d13, [x6, #96]
    stp  d14, d15, [x6, #112]
    stp  d4, d5, [x6, #32]
    stp  d2, d3, [x6, #16]
    stp  d0, d1, [x6, #0]
    b    .Lsve2_os_exit
.Lsve2_ostf_s72:
    str  d8, [x6, #64]
    stp  d6, d7, [x6, #48]
    stp  d4, d5, [x6, #32]
    stp  d2, d3, [x6, #16]
    stp  d0, d1, [x6, #0]
.Lsve2_os_exit:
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
TURKEY_ASM_END turkey_keccak_oneshot_sve2

/* 2-way permute: turkey_keccak_f1600_x2_sve2 */
TURKEY_ASM_FUNC turkey_keccak_f1600_x2_sve2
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
    KECCAK_SVE2_PERM24 1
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
TURKEY_ASM_END turkey_keccak_f1600_x2_sve2

/* 2-way squeeze_blocks: turkey_keccak_x2_squeeze_blocks_sve2 */
TURKEY_ASM_FUNC turkey_keccak_x2_squeeze_blocks_sve2
    cbz  x4, .Lsve2_x2sq_nop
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
.Lsve2_x2sq_loop:
    KECCAK_SVE2_PERM24 1
    cmp  w1, #136
    b.eq .Lsve2_x2sq_x2s136
    b.lo .Lsve2_x2sq_x2s72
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
    b    .Lsve2_x2sq_adv
.Lsve2_x2sq_x2s136:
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
    b    .Lsve2_x2sq_adv
.Lsve2_x2sq_x2s72:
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
.Lsve2_x2sq_adv:
    add  x2, x2, w1, uxtw
    add  x3, x3, w1, uxtw
    subs x4, x4, #1
    b.ne .Lsve2_x2sq_loop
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
.Lsve2_x2sq_nop:
    ret
TURKEY_ASM_END turkey_keccak_x2_squeeze_blocks_sve2

/* 2-way oneshot: turkey_keccak_x2_oneshot_sve2 */
TURKEY_ASM_FUNC turkey_keccak_x2_oneshot_sve2
    stp  d8,  d9,  [sp, #-64]!
    stp  d10, d11, [sp, #16]
    stp  d12, d13, [sp, #32]
    stp  d14, d15, [sp, #48]
    ldp  x1,  x2,  [x0, #0]
    ldp  x3,  x4,  [x0, #16]
    ldp  x6,  x7,  [x0, #32]
    ldr  x11, [x0, #48]
    ldr  x12, [x0, #72]
    tbnz x3, #63, .Lsve2_x2os_short
    cbnz x3, .Lsve2_x2os_multi
    cmp  w12, #136
    b.eq .Lsve2_x2osl_x2l136
    b.lo .Lsve2_x2osl_x2l72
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
    b    .Lsve2_x2os_perm
.Lsve2_x2osl_x2l136:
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
    b    .Lsve2_x2os_perm
.Lsve2_x2osl_x2l72:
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
    b    .Lsve2_x2os_perm
.Lsve2_x2os_short:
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
    b.ne .Lsve2_x2os_sh168
    dup  v16.2d, x15
    b    .Lsve2_x2os_perm
.Lsve2_x2os_sh168:
    dup  v20.2d, x15
    b    .Lsve2_x2os_perm
.Lsve2_x2os_multi:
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
.Lsve2_x2os_in:
    cmp  w12, #136
    b.eq .Lsve2_x2osi_x2a136
    b.lo .Lsve2_x2osi_x2a72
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
    b    .Lsve2_x2os_in_p
.Lsve2_x2osi_x2a136:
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
    b    .Lsve2_x2os_in_p
.Lsve2_x2osi_x2a72:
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
.Lsve2_x2os_in_p:
    add  x1, x1, x12
    add  x2, x2, x12
    KECCAK_SVE2_PERM24 1
    subs x3, x3, #1
    b.ne .Lsve2_x2os_in
    cmp  w12, #136
    b.eq .Lsve2_x2osla_x2ai136
    b.lo .Lsve2_x2osla_x2ai72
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
    b    .Lsve2_x2os_perm
.Lsve2_x2osla_x2ai136:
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
    b    .Lsve2_x2os_perm
.Lsve2_x2osla_x2ai72:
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
.Lsve2_x2os_perm:
    cbz  x11, .Lsve2_x2os_tchk
.Lsve2_x2os_sq:
    KECCAK_SVE2_PERM24 2
    cmp  w12, #136
    b.eq .Lsve2_x2oss_x2s136
    b.lo .Lsve2_x2oss_x2s72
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
    b    .Lsve2_x2os_sq_adv
.Lsve2_x2oss_x2s136:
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
    b    .Lsve2_x2os_sq_adv
.Lsve2_x2oss_x2s72:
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
.Lsve2_x2os_sq_adv:
    add  x6, x6, x12
    add  x7, x7, x12
    subs x11, x11, #1
    b.ne .Lsve2_x2os_sq
.Lsve2_x2os_tchk:
    ldp  x13, x14, [x0, #56]
    cbz  x13, .Lsve2_x2os_exit
    KECCAK_SVE2_PERM24 3
    cmp  w12, #136
    b.eq .Lsve2_x2ost_x2s136
    b.lo .Lsve2_x2ost_x2s72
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
    b    .Lsve2_x2os_exit
.Lsve2_x2ost_x2s136:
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
    b    .Lsve2_x2os_exit
.Lsve2_x2ost_x2s72:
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
.Lsve2_x2os_exit:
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
TURKEY_ASM_END turkey_keccak_x2_oneshot_sve2

/* Hash of two rate-136 inputs, state in registers: turkey_keccak_hash_pair_136_sve2 */
TURKEY_ASM_FUNC turkey_keccak_hash_pair_136_sve2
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
.Lsve2_p136_loop:
    cmp  x14, x4
    b.hi .Lsve2_p136_no0
    b.eq .Lsve2_p136_last0
    mov  x15, x1
    add  x1, x1, #136
    b    .Lsve2_p136_abs0
.Lsve2_p136_last0:
    mov  x15, x2
.Lsve2_p136_abs0:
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
.Lsve2_p136_no0:
    cmp  x14, x12
    b.hi .Lsve2_p136_perm
    b.eq .Lsve2_p136_last1
    cbnz x14, .Lsve2_p136_mid1
    mov  x16, x5
    b    .Lsve2_p136_abs1
.Lsve2_p136_mid1:
    mov  x16, x6
    add  x6, x6, #136
    b    .Lsve2_p136_abs1
.Lsve2_p136_last1:
    mov  x16, x7
.Lsve2_p136_abs1:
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
.Lsve2_p136_perm:
    KECCAK_SVE2_PERM24 1
    cmp  x14, x4
    b.ne .Lsve2_p136_chk1
    stp  d0, d1, [x3, #0]
    stp  d2, d3, [x3, #16]
.Lsve2_p136_chk1:
    cmp  x14, x12
    b.ne .Lsve2_p136_next
    zip2 v25.2d, v0.2d, v1.2d
    zip2 v26.2d, v2.2d, v3.2d
    stp  q25, q26, [x11, #0]
.Lsve2_p136_next:
    add  x14, x14, #1
    cmp  x14, x13
    b.lo .Lsve2_p136_loop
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
TURKEY_ASM_END turkey_keccak_hash_pair_136_sve2

TURKEY_ASM_RODATA
.p2align 4
.Lsve2_rc:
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
