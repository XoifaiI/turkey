/*
 * keccak_x1_arm64.S - scalar Keccak-f[1600] for AArch64, with absorb and one-shot sponge loops
 * that keep the state in registers (MIT OR Apache-2.0).
 *
 * Rotations are folded into the operands of later instructions, and Pi is done by renaming
 * registers.
 *
 * Register map (24-round body):
 *   x0..x17, x19..x25 : 25 state lanes A[0..24]
 *   x26..x30          : Theta C/D and Chi scratch
 *   [sp, #96]         : C0 save slot inside rounds (wiped before return)
 *   [sp, #104..#168]  : block-loop pointers/counts (wiped before return)
 */

#include "arm64_asm_abi.inc"

/* turkey_keccak_f1600_arm64(uint64_t state[25]) */
TURKEY_ASM_FUNC turkey_keccak_f1600_arm64
    hint #25
    stp  x19, x20, [sp, #-176]!
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x25, x26, [sp, #48]
    stp  x27, x28, [sp, #64]
    stp  x29, x30, [sp, #80]
    str  x0,  [sp, #104]
    str  xzr, [sp, #168]
    mov  x30, x0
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
    b    .Lx1_perm
TURKEY_ASM_END turkey_keccak_f1600_arm64

/* turkey_keccak_absorb_blocks_arm64 */
TURKEY_ASM_FUNC turkey_keccak_absorb_blocks_arm64
    cbz  x3, .Lx1_ret_nop
    hint #25
    stp  x19, x20, [sp, #-176]!
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x25, x26, [sp, #48]
    stp  x27, x28, [sp, #64]
    stp  x29, x30, [sp, #80]
    stp  x0,  x2,  [sp, #104]
    stp  x3,  x1,  [sp, #120]
    mov  x26, #1
    str  x26, [sp, #168]
    mov  x30, x0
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
    b    .Lx1_absorb_blk
.Lx1_ret_nop:
    ret
TURKEY_ASM_END turkey_keccak_absorb_blocks_arm64

/* turkey_keccak_oneshot_arm64 */
TURKEY_ASM_FUNC turkey_keccak_oneshot_arm64
    hint #25
    stp  x19, x20, [sp, #-176]!
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x25, x26, [sp, #48]
    stp  x27, x28, [sp, #64]
    stp  x29, x30, [sp, #80]
    stp  x4,  x1,  [sp, #104]
    stp  x2,  x0,  [sp, #120]
    stp  x3,  x5,  [sp, #136]
    stp  x6,  x7,  [sp, #152]
    tbnz x2, #63, .Lx1_oneshot_short_in
    cbnz x2, .Lx1_oneshot_multi_in
    mov  x30, x3
    mov  w29, w0
    mov  x26, #3
    str  x26, [sp, #168]
    cmp  w29, #136
    b.eq .Lx1_os_l136
    b.lo .Lx1_os_l72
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
    ldr  x21, [x30, #160]
    mov  x22, xzr
    mov  x23, xzr
    mov  x24, xzr
    mov  x25, xzr
    b    .Lx1_perm
.Lx1_os_l136:
    ldp  x0, x1, [x30, #0]
    ldp  x2, x3, [x30, #16]
    ldp  x4, x5, [x30, #32]
    ldp  x6, x7, [x30, #48]
    ldp  x8, x9, [x30, #64]
    ldp  x10, x11, [x30, #80]
    ldp  x12, x13, [x30, #96]
    ldp  x14, x15, [x30, #112]
    ldr  x16, [x30, #128]
    mov  x17, xzr
    mov  x19, xzr
    mov  x20, xzr
    mov  x21, xzr
    mov  x22, xzr
    mov  x23, xzr
    mov  x24, xzr
    mov  x25, xzr
    b    .Lx1_perm
.Lx1_os_l72:
    ldp  x0, x1, [x30, #0]
    ldp  x2, x3, [x30, #16]
    ldp  x4, x5, [x30, #32]
    ldp  x6, x7, [x30, #48]
    ldr  x8, [x30, #64]
    mov  x9, xzr
    mov  x10, xzr
    mov  x11, xzr
    mov  x12, xzr
    mov  x13, xzr
    mov  x14, xzr
    mov  x15, xzr
    mov  x16, xzr
    mov  x17, xzr
    mov  x19, xzr
    mov  x20, xzr
    mov  x21, xzr
    mov  x22, xzr
    mov  x23, xzr
    mov  x24, xzr
    mov  x25, xzr
    b    .Lx1_perm

.Lx1_oneshot_short_in:
    mov  x30, x3
    mov  w29, w0
    mov  x26, #3
    str  x26, [sp, #168]
    ldp  x0, x1, [x30, #0]
    ldp  x2, x3, [x30, #16]
    ldp  x4, x5, [x30, #32]
    ldp  x6, x7, [x30, #48]
    ldr  x8, [x30, #64]
    mov  x9, xzr
    mov  x10, xzr
    mov  x11, xzr
    mov  x12, xzr
    mov  x13, xzr
    mov  x14, xzr
    mov  x15, xzr
    mov  x16, xzr
    mov  x17, xzr
    mov  x19, xzr
    mov  x20, xzr
    mov  x21, xzr
    mov  x22, xzr
    mov  x23, xzr
    mov  x24, xzr
    mov  x25, xzr
    mov  x26, #0x8000000000000000
    cmp  w29, #136
    b.ne .Lx1_short_168
    mov  x16, x26
    b    .Lx1_perm
.Lx1_short_168:
    mov  x21, x26
    b    .Lx1_perm

.Lx1_oneshot_multi_in:
    mov  x26, #2
    str  x26, [sp, #168]
    mov  x0, xzr
    mov  x1, xzr
    mov  x2, xzr
    mov  x3, xzr
    mov  x4, xzr
    mov  x5, xzr
    mov  x6, xzr
    mov  x7, xzr
    mov  x8, xzr
    mov  x9, xzr
    mov  x10, xzr
    mov  x11, xzr
    mov  x12, xzr
    mov  x13, xzr
    mov  x14, xzr
    mov  x15, xzr
    mov  x16, xzr
    mov  x17, xzr
    mov  x19, xzr
    mov  x20, xzr
    mov  x21, xzr
    mov  x22, xzr
    mov  x23, xzr
    mov  x24, xzr
    mov  x25, xzr

.Lx1_absorb_blk:
    ldr  x30, [sp, #112]
    ldr  w29, [sp, #128]
    cmp  w29, #136
    b.eq .Lx1_ab_a136
    b.lo .Lx1_ab_a72
    ldp  x26, x27, [x30, #0]
    eor  x0, x0, x26
    eor  x1, x1, x27
    ldp  x26, x27, [x30, #16]
    eor  x2, x2, x26
    eor  x3, x3, x27
    ldp  x26, x27, [x30, #32]
    eor  x4, x4, x26
    eor  x5, x5, x27
    ldp  x26, x27, [x30, #48]
    eor  x6, x6, x26
    eor  x7, x7, x27
    ldp  x26, x27, [x30, #64]
    eor  x8, x8, x26
    eor  x9, x9, x27
    ldp  x26, x27, [x30, #80]
    eor  x10, x10, x26
    eor  x11, x11, x27
    ldp  x26, x27, [x30, #96]
    eor  x12, x12, x26
    eor  x13, x13, x27
    ldp  x26, x27, [x30, #112]
    eor  x14, x14, x26
    eor  x15, x15, x27
    ldp  x26, x27, [x30, #128]
    eor  x16, x16, x26
    eor  x17, x17, x27
    ldp  x26, x27, [x30, #144]
    eor  x19, x19, x26
    eor  x20, x20, x27
    ldr  x26, [x30, #160]
    eor  x21, x21, x26
    b    .Lx1_absorb_adv
.Lx1_ab_a136:
    ldp  x26, x27, [x30, #0]
    eor  x0, x0, x26
    eor  x1, x1, x27
    ldp  x26, x27, [x30, #16]
    eor  x2, x2, x26
    eor  x3, x3, x27
    ldp  x26, x27, [x30, #32]
    eor  x4, x4, x26
    eor  x5, x5, x27
    ldp  x26, x27, [x30, #48]
    eor  x6, x6, x26
    eor  x7, x7, x27
    ldp  x26, x27, [x30, #64]
    eor  x8, x8, x26
    eor  x9, x9, x27
    ldp  x26, x27, [x30, #80]
    eor  x10, x10, x26
    eor  x11, x11, x27
    ldp  x26, x27, [x30, #96]
    eor  x12, x12, x26
    eor  x13, x13, x27
    ldp  x26, x27, [x30, #112]
    eor  x14, x14, x26
    eor  x15, x15, x27
    ldr  x26, [x30, #128]
    eor  x16, x16, x26
    b    .Lx1_absorb_adv
.Lx1_ab_a72:
    ldp  x26, x27, [x30, #0]
    eor  x0, x0, x26
    eor  x1, x1, x27
    ldp  x26, x27, [x30, #16]
    eor  x2, x2, x26
    eor  x3, x3, x27
    ldp  x26, x27, [x30, #32]
    eor  x4, x4, x26
    eor  x5, x5, x27
    ldp  x26, x27, [x30, #48]
    eor  x6, x6, x26
    eor  x7, x7, x27
    ldr  x26, [x30, #64]
    eor  x8, x8, x26
.Lx1_absorb_adv:
    add  x30, x30, w29, uxtw
    str  x30, [sp, #112]

.p2align 4
.Lx1_perm:
    /* Round 0 */
    eor  x26, x5, x10
    eor  x27, x1, x6
    eor  x28, x2, x7
    eor  x29, x3, x8
    eor  x30, x4, x9
    eor  x26, x26, x15
    eor  x27, x27, x11
    eor  x28, x28, x12
    eor  x29, x29, x13
    eor  x30, x30, x14
    eor  x26, x26, x21
    eor  x27, x27, x16
    eor  x28, x28, x17
    eor  x29, x29, x19
    eor  x30, x30, x20
    eor  x26, x26, x0
    eor  x27, x27, x22
    eor  x28, x28, x23
    eor  x29, x29, x24
    eor  x30, x30, x25
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #63
    eor  x0, x26, x0
    eor  x5, x26, x5
    eor  x10, x26, x10
    eor  x15, x26, x15
    eor  x21, x26, x21
    eor  x26, x27, x29, ror #63
    ldr  x27, [sp, #96]
    eor  x2, x26, x2
    eor  x7, x26, x7
    eor  x12, x26, x12
    eor  x17, x26, x17
    eor  x23, x26, x23
    eor  x26, x27, x28, ror #63
    eor  x29, x29, x27, ror #63
    eor  x30, x28, x30, ror #63
    eor  x1, x26, x1
    eor  x4, x29, x4
    eor  x3, x30, x3
    eor  x6, x26, x6
    eor  x9, x29, x9
    eor  x8, x30, x8
    eor  x11, x26, x11
    eor  x14, x29, x14
    eor  x13, x30, x13
    eor  x16, x26, x16
    eor  x20, x29, x20
    eor  x19, x30, x19
    eor  x22, x26, x22
    eor  x25, x29, x25
    eor  x24, x30, x24
    bic  x26, x12, x6, ror #63
    bic  x27, x19, x12, ror #42
    bic  x28, x25, x19, ror #57
    bic  x29, x0, x25, ror #50
    bic  x30, x6, x0, ror #44
    eor  x0, x26, x0, ror #43
    eor  x6, x27, x6, ror #41
    eor  x12, x28, x12, ror #35
    eor  x19, x29, x19, ror #43
    eor  x25, x30, x25, ror #30
    movz x26, #0x1
    eor  x0, x0, x26, ror #43
    bic  x26, x10, x9, ror #47
    bic  x27, x16, x10, ror #42
    bic  x28, x23, x16, ror #16
    bic  x29, x3, x23, ror #31
    bic  x30, x9, x3, ror #56
    eor  x3, x26, x3, ror #39
    eor  x9, x27, x9, ror #25
    eor  x10, x28, x10, ror #58
    eor  x16, x29, x16, ror #47
    eor  x23, x30, x23, ror #23
    bic  x26, x13, x7, ror #19
    bic  x27, x20, x13, ror #47
    bic  x28, x21, x20, ror #10
    bic  x29, x1, x21, ror #47
    bic  x30, x7, x1, ror #5
    eor  x1, x26, x1, ror #24
    eor  x7, x27, x7, ror #2
    eor  x13, x28, x13, ror #57
    eor  x20, x29, x20, ror #57
    eor  x21, x30, x21, ror #52
    bic  x26, x11, x5, ror #38
    bic  x27, x17, x11, ror #5
    bic  x28, x24, x17, ror #41
    bic  x29, x4, x24, ror #35
    bic  x30, x5, x4, ror #9
    eor  x4, x26, x4, ror #47
    eor  x5, x27, x5, ror #43
    eor  x11, x28, x11, ror #46
    eor  x17, x29, x17, ror #12
    eor  x24, x30, x24, ror #44
    bic  x26, x14, x8, ror #48
    bic  x27, x15, x14, ror #2
    bic  x28, x22, x15, ror #25
    bic  x29, x2, x22, ror #60
    bic  x30, x8, x2, ror #57
    eor  x2, x26, x2, ror #41
    eor  x8, x27, x8, ror #50
    eor  x14, x28, x14, ror #27
    eor  x15, x29, x15, ror #21
    eor  x22, x30, x22, ror #53
    /* Round 1 */
    eor  x26, x3, x1, ror #42
    eor  x27, x6, x9, ror #40
    eor  x28, x12, x10, ror #17
    eor  x29, x19, x16, ror #36
    eor  x30, x25, x23, ror #24
    eor  x26, x26, x4, ror #57
    eor  x27, x27, x7, ror #13
    eor  x28, x28, x13, ror #60
    eor  x29, x29, x20, ror #63
    eor  x30, x30, x21, ror #38
    eor  x26, x26, x2, ror #28
    eor  x27, x27, x5, ror #6
    eor  x28, x28, x11, ror #22
    eor  x29, x29, x17, ror #37
    eor  x30, x30, x24, ror #8
    eor  x26, x26, x0, ror #24
    eor  x27, x27, x8, ror #44
    eor  x28, x28, x14, ror #12
    eor  x29, x29, x15, ror #2
    eor  x30, x30, x22, ror #53
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #22
    eor  x0, x26, x0, ror #1
    eor  x3, x26, x3, ror #41
    eor  x1, x26, x1, ror #19
    eor  x4, x26, x4, ror #34
    eor  x2, x26, x2, ror #5
    eor  x26, x27, x29, ror #20
    ldr  x27, [sp, #96]
    eor  x12, x26, x12, ror #7
    eor  x10, x26, x10, ror #24
    eor  x13, x26, x13, ror #3
    eor  x11, x26, x11, ror #29
    eor  x14, x26, x14, ror #19
    eor  x26, x27, x28, ror #52
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #33
    eor  x6, x26, x6, ror #46
    eor  x25, x29, x25, ror #20
    eor  x19, x30, x19, ror #14
    eor  x9, x26, x9, ror #22
    eor  x23, x29, x23, ror #44
    eor  x16, x30, x16, ror #50
    eor  x7, x26, x7, ror #59
    eor  x21, x29, x21, ror #58
    eor  x20, x30, x20, ror #13
    eor  x5, x26, x5, ror #52
    eor  x24, x29, x24, ror #28
    eor  x17, x30, x17, ror #51
    eor  x8, x26, x8, ror #26
    eor  x22, x29, x22, ror #9
    eor  x15, x30, x15, ror #16
    bic  x26, x13, x9, ror #17
    bic  x27, x17, x13, ror #35
    bic  x28, x22, x17, ror #43
    bic  x29, x0, x22, ror #30
    bic  x30, x9, x0, ror #3
    eor  x0, x26, x0, ror #20
    eor  x9, x27, x9, ror #52
    eor  x13, x28, x13, ror #14
    eor  x17, x29, x17, ror #9
    eor  x22, x30, x22, ror #33
    movz x26, #0x8082
    eor  x0, x0, x26
    bic  x26, x1, x23, ror #27
    bic  x27, x5, x1, ror #1
    bic  x28, x14, x5, ror #34
    bic  x29, x19, x14, ror #24
    bic  x30, x23, x19, ror #42
    eor  x19, x26, x19, ror #5
    eor  x23, x27, x23, ror #28
    eor  x1, x28, x1, ror #35
    eor  x5, x29, x5, ror #58
    eor  x14, x30, x14, ror #2
    bic  x26, x20, x10, ror #12
    bic  x27, x24, x20, ror #33
    bic  x28, x2, x24, ror #54
    bic  x29, x6, x2, ror #6
    bic  x30, x10, x6, ror #23
    eor  x6, x26, x6, ror #35
    eor  x10, x27, x10, ror #45
    eor  x20, x28, x20, ror #23
    eor  x24, x29, x24, ror #60
    eor  x2, x30, x2, ror #29
    bic  x26, x7, x3, ror #61
    bic  x27, x11, x7, ror #23
    bic  x28, x15, x11, ror #34
    bic  x29, x25, x15, ror #21
    bic  x30, x3, x25, ror #53
    eor  x25, x26, x25, ror #50
    eor  x3, x27, x3, ror #20
    eor  x7, x28, x7, ror #57
    eor  x11, x29, x11, ror #55
    eor  x15, x30, x15, ror #10
    bic  x26, x21, x16, ror #34
    bic  x27, x4, x21, ror #46
    bic  x28, x8, x4, ror #48
    bic  x29, x12, x8, ror #14
    bic  x30, x16, x12, ror #50
    eor  x12, x26, x12, ror #20
    eor  x16, x27, x16, ror #16
    eor  x21, x28, x21, ror #30
    eor  x4, x29, x4, ror #62
    eor  x8, x30, x8
    /* Round 2 */
    eor  x26, x19, x6, ror #8
    eor  x27, x9, x23, ror #51
    eor  x28, x13, x1, ror #60
    eor  x29, x17, x5, ror #2
    eor  x30, x22, x14, ror #27
    eor  x26, x26, x25, ror #34
    eor  x27, x27, x10, ror #27
    eor  x28, x28, x20, ror #16
    eor  x29, x29, x24, ror #40
    eor  x30, x30, x2, ror #20
    eor  x26, x26, x12, ror #8
    eor  x27, x27, x3, ror #63
    eor  x28, x28, x7, ror #8
    eor  x29, x29, x11, ror #17
    eor  x30, x30, x15, ror #31
    eor  x26, x26, x0, ror #47
    eor  x27, x27, x16, ror #14
    eor  x28, x28, x21, ror #9
    eor  x29, x29, x4, ror #25
    eor  x30, x30, x8, ror #42
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #11
    eor  x0, x26, x0, ror #47
    eor  x19, x26, x19
    eor  x6, x26, x6, ror #8
    eor  x25, x26, x25, ror #34
    eor  x12, x26, x12, ror #8
    eor  x26, x27, x29, ror #54
    ldr  x27, [sp, #96]
    eor  x13, x26, x13, ror #21
    eor  x1, x26, x1, ror #17
    eor  x20, x26, x20, ror #37
    eor  x7, x26, x7, ror #29
    eor  x21, x26, x21, ror #30
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x9, x26, x9, ror #12
    eor  x22, x29, x22, ror #61
    eor  x17, x30, x17, ror #34
    eor  x23, x26, x23, ror #63
    eor  x14, x29, x14, ror #24
    eor  x5, x30, x5, ror #36
    eor  x10, x26, x10, ror #39
    eor  x2, x29, x2, ror #17
    eor  x24, x30, x24, ror #10
    eor  x3, x26, x3, ror #11
    eor  x15, x29, x15, ror #28
    eor  x11, x30, x11, ror #51
    eor  x16, x26, x16, ror #26
    eor  x8, x29, x8, ror #39
    eor  x4, x30, x4, ror #59
    bic  x26, x20, x23, ror #51
    bic  x27, x11, x20, ror #21
    bic  x28, x8, x11, ror #23
    bic  x29, x0, x8, ror #53
    bic  x30, x23, x0, ror #44
    eor  x0, x26, x0, ror #31
    eor  x23, x27, x23, ror #8
    eor  x20, x28, x20, ror #44
    eor  x11, x29, x11, ror #12
    eor  x8, x30, x8, ror #33
    movz x26, #0x808a
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #14
    bic  x26, x6, x14, ror #50
    bic  x27, x3, x6, ror #42
    bic  x28, x21, x3, ror #4
    bic  x29, x17, x21, ror #10
    bic  x30, x14, x17, ror #22
    eor  x17, x26, x17, ror #8
    eor  x14, x27, x14, ror #28
    eor  x6, x28, x6, ror #46
    eor  x3, x29, x3, ror #14
    eor  x21, x30, x21, ror #32
    bic  x26, x24, x1, ror #62
    bic  x27, x15, x24, ror #13
    bic  x28, x12, x15, ror #13
    bic  x29, x9, x12, ror #47
    bic  x30, x1, x9, ror #57
    eor  x9, x26, x9, ror #55
    eor  x1, x27, x1, ror #11
    eor  x24, x28, x24, ror #26
    eor  x15, x29, x15, ror #60
    eor  x12, x30, x12, ror #40
    bic  x26, x10, x19, ror #38
    bic  x27, x7, x10, ror #57
    bic  x28, x4, x7, ror #20
    bic  x29, x22, x4, ror #1
    bic  x30, x19, x22, ror #12
    eor  x22, x26, x22, ror #50
    eor  x19, x27, x19, ror #31
    eor  x10, x28, x10, ror #13
    eor  x7, x29, x7, ror #21
    eor  x4, x30, x4, ror #13
    bic  x26, x2, x5, ror #14
    bic  x27, x25, x2, ror #5
    bic  x28, x16, x25, ror #25
    bic  x29, x13, x16, ror #48
    bic  x30, x5, x13, ror #36
    eor  x13, x26, x13, ror #50
    eor  x5, x27, x5, ror #19
    eor  x2, x28, x2, ror #30
    eor  x25, x29, x25, ror #9
    eor  x16, x30, x16, ror #20
    /* Round 3 */
    eor  x26, x17, x9, ror #11
    eor  x27, x23, x14, ror #7
    eor  x28, x20, x6, ror #26
    eor  x29, x11, x3, ror #5
    eor  x30, x8, x21, ror #27
    eor  x26, x26, x22, ror #57
    eor  x27, x27, x1, ror #47
    eor  x28, x28, x24, ror #57
    eor  x29, x29, x15, ror #63
    eor  x30, x30, x12, ror #50
    eor  x26, x26, x13, ror #31
    eor  x27, x27, x19, ror #49
    eor  x28, x28, x10, ror #52
    eor  x29, x29, x7, ror #40
    eor  x30, x30, x4, ror #8
    eor  x26, x26, x0, ror #36
    eor  x27, x27, x5, ror #11
    eor  x28, x28, x2, ror #9
    eor  x29, x29, x25, ror #14
    eor  x30, x30, x16, ror #22
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #13
    eor  x17, x26, x17, ror #41
    eor  x9, x26, x9, ror #52
    eor  x22, x26, x22, ror #34
    eor  x13, x26, x13, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x20, x26, x20, ror #41
    eor  x6, x26, x6, ror #3
    eor  x24, x26, x24, ror #34
    eor  x10, x26, x10, ror #29
    eor  x2, x26, x2, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x23, x26, x23, ror #15
    eor  x8, x29, x8, ror #20
    eor  x11, x30, x11, ror #11
    eor  x14, x26, x14, ror #22
    eor  x21, x29, x21, ror #47
    eor  x3, x30, x3, ror #16
    eor  x1, x26, x1, ror #62
    eor  x12, x29, x12, ror #6
    eor  x15, x30, x15, ror #10
    eor  x19, x26, x19
    eor  x4, x29, x4, ror #28
    eor  x7, x30, x7, ror #51
    eor  x5, x26, x5, ror #26
    eor  x16, x29, x16, ror #42
    eor  x25, x30, x25, ror #25
    bic  x26, x24, x14, ror #48
    bic  x27, x7, x24, ror #1
    bic  x28, x16, x7, ror #46
    bic  x29, x0, x16, ror #30
    bic  x30, x14, x0, ror #3
    eor  x0, x26, x0, ror #51
    eor  x14, x27, x14, ror #49
    eor  x24, x28, x24, ror #47
    eor  x7, x29, x7, ror #12
    eor  x16, x30, x16, ror #33
    movz x26, #0x8000
    movk x26, #0x8000, lsl #16
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #14
    bic  x26, x9, x21, ror #27
    bic  x27, x19, x9, ror #1
    bic  x28, x2, x19, ror #1
    bic  x29, x11, x2, ror #54
    bic  x30, x21, x11, ror #45
    eor  x11, x26, x11, ror #8
    eor  x21, x27, x21, ror #28
    eor  x9, x28, x9, ror #2
    eor  x19, x29, x19, ror #55
    eor  x2, x30, x2, ror #35
    bic  x26, x15, x6, ror #42
    bic  x27, x4, x15, ror #36
    bic  x28, x13, x4, ror #54
    bic  x29, x23, x13, ror #6
    bic  x30, x6, x23, ror #54
    eor  x23, x26, x23, ror #32
    eor  x6, x27, x6, ror #14
    eor  x15, x28, x15, ror #26
    eor  x4, x29, x4, ror #60
    eor  x13, x30, x13, ror #60
    bic  x26, x1, x17, ror #61
    bic  x27, x10, x1, ror #54
    bic  x28, x25, x10
    bic  x29, x8, x25, ror #24
    bic  x30, x17, x8, ror #53
    eor  x8, x26, x8, ror #50
    eor  x17, x27, x17, ror #51
    eor  x1, x28, x1, ror #54
    eor  x10, x29, x10, ror #24
    eor  x25, x30, x25, ror #13
    bic  x26, x12, x3, ror #37
    bic  x27, x22, x12, ror #46
    bic  x28, x5, x22, ror #48
    bic  x29, x20, x5, ror #45
    bic  x30, x3, x20, ror #16
    eor  x20, x26, x20, ror #53
    eor  x3, x27, x3, ror #19
    eor  x12, x28, x12, ror #30
    eor  x22, x29, x22, ror #29
    eor  x5, x30, x5, ror #61
    /* Round 4 */
    eor  x26, x11, x23, ror #11
    eor  x27, x14, x21, ror #48
    eor  x28, x24, x9, ror #29
    eor  x29, x7, x19, ror #5
    eor  x30, x16, x2, ror #27
    eor  x26, x26, x8, ror #34
    eor  x27, x27, x6, ror #24
    eor  x28, x28, x15, ror #16
    eor  x29, x29, x4, ror #40
    eor  x30, x30, x13, ror #53
    eor  x26, x26, x20, ror #8
    eor  x27, x27, x17, ror #29
    eor  x28, x28, x1, ror #11
    eor  x29, x29, x10, ror #17
    eor  x30, x30, x25, ror #31
    eor  x26, x26, x0, ror #16
    eor  x27, x27, x3, ror #11
    eor  x28, x28, x12, ror #9
    eor  x29, x29, x22, ror #58
    eor  x30, x30, x5, ror #45
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x11, x26, x11
    eor  x23, x26, x23, ror #11
    eor  x8, x26, x8, ror #34
    eor  x20, x26, x20, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x24, x26, x24, ror #18
    eor  x9, x26, x9, ror #47
    eor  x15, x26, x15, ror #34
    eor  x1, x26, x1, ror #29
    eor  x12, x26, x12, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x14, x26, x14, ror #15
    eor  x16, x29, x16, ror #61
    eor  x7, x30, x7, ror #34
    eor  x21, x26, x21, ror #63
    eor  x2, x29, x2, ror #24
    eor  x19, x30, x19, ror #39
    eor  x6, x26, x6, ror #39
    eor  x13, x29, x13, ror #50
    eor  x4, x30, x4, ror #10
    eor  x17, x26, x17, ror #44
    eor  x25, x29, x25, ror #28
    eor  x10, x30, x10, ror #51
    eor  x3, x26, x3, ror #26
    eor  x5, x29, x5, ror #42
    eor  x22, x30, x22, ror #28
    bic  x26, x15, x21, ror #48
    bic  x27, x10, x15, ror #24
    bic  x28, x5, x10, ror #23
    bic  x29, x0, x5, ror #53
    bic  x30, x21, x0, ror #44
    eor  x0, x26, x0, ror #28
    eor  x21, x27, x21, ror #8
    eor  x15, x28, x15, ror #47
    eor  x10, x29, x10, ror #12
    eor  x5, x30, x5, ror #33
    movz x26, #0x808b
    eor  x0, x0, x26, ror #58
    bic  x26, x23, x2, ror #50
    bic  x27, x17, x23, ror #42
    bic  x28, x12, x17, ror #1
    bic  x29, x7, x12, ror #13
    bic  x30, x2, x7, ror #22
    eor  x7, x26, x7, ror #8
    eor  x2, x27, x2, ror #28
    eor  x23, x28, x23, ror #43
    eor  x17, x29, x17, ror #14
    eor  x12, x30, x12, ror #35
    bic  x26, x4, x9, ror #1
    bic  x27, x25, x4, ror #13
    bic  x28, x20, x25, ror #13
    bic  x29, x14, x20, ror #47
    bic  x30, x9, x14, ror #54
    eor  x14, x26, x14, ror #55
    eor  x9, x27, x9, ror #14
    eor  x4, x28, x4, ror #26
    eor  x25, x29, x25, ror #60
    eor  x20, x30, x20, ror #37
    bic  x26, x6, x11, ror #38
    bic  x27, x1, x6, ror #54
    bic  x28, x22, x1, ror #23
    bic  x29, x16, x22, ror #1
    bic  x30, x11, x16, ror #12
    eor  x16, x26, x16, ror #50
    eor  x11, x27, x11, ror #28
    eor  x6, x28, x6, ror #13
    eor  x1, x29, x1, ror #24
    eor  x22, x30, x22, ror #13
    bic  x26, x13, x19, ror #14
    bic  x27, x8, x13, ror #5
    bic  x28, x3, x8, ror #25
    bic  x29, x24, x3, ror #45
    bic  x30, x19, x24, ror #39
    eor  x24, x26, x24, ror #53
    eor  x19, x27, x19, ror #19
    eor  x13, x28, x13, ror #30
    eor  x8, x29, x8, ror #6
    eor  x3, x30, x3, ror #20
    /* Round 5 */
    eor  x26, x7, x14, ror #11
    eor  x27, x21, x2, ror #7
    eor  x28, x15, x23, ror #29
    eor  x29, x10, x17, ror #5
    eor  x30, x5, x12, ror #27
    eor  x26, x26, x16, ror #57
    eor  x27, x27, x9, ror #47
    eor  x28, x28, x4, ror #57
    eor  x29, x29, x25, ror #63
    eor  x30, x30, x20, ror #53
    eor  x26, x26, x24, ror #31
    eor  x27, x27, x11, ror #52
    eor  x28, x28, x6, ror #52
    eor  x29, x29, x1, ror #40
    eor  x30, x30, x22, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x19, ror #11
    eor  x28, x28, x13, ror #9
    eor  x29, x29, x8, ror #17
    eor  x30, x30, x3, ror #22
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x7, x26, x7, ror #41
    eor  x14, x26, x14, ror #52
    eor  x16, x26, x16, ror #34
    eor  x24, x26, x24, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x15, x26, x15, ror #41
    eor  x23, x26, x23, ror #6
    eor  x4, x26, x4, ror #34
    eor  x6, x26, x6, ror #29
    eor  x13, x26, x13, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x21, x26, x21, ror #15
    eor  x5, x29, x5, ror #20
    eor  x10, x30, x10, ror #11
    eor  x2, x26, x2, ror #22
    eor  x12, x29, x12, ror #47
    eor  x17, x30, x17, ror #16
    eor  x9, x26, x9, ror #62
    eor  x20, x29, x20, ror #9
    eor  x25, x30, x25, ror #10
    eor  x11, x26, x11, ror #3
    eor  x22, x29, x22, ror #28
    eor  x1, x30, x1, ror #51
    eor  x19, x26, x19, ror #26
    eor  x3, x29, x3, ror #42
    eor  x8, x30, x8, ror #28
    bic  x26, x4, x2, ror #48
    bic  x27, x1, x4, ror #1
    bic  x28, x3, x1, ror #46
    bic  x29, x0, x3, ror #30
    bic  x30, x2, x0, ror #3
    eor  x0, x26, x0, ror #51
    eor  x2, x27, x2, ror #49
    eor  x4, x28, x4, ror #47
    eor  x1, x29, x1, ror #12
    eor  x3, x30, x3, ror #33
    movz x26, #0x1
    movk x26, #0x8000, lsl #16
    eor  x0, x0, x26, ror #61
    bic  x26, x14, x12, ror #27
    bic  x27, x11, x14, ror #1
    bic  x28, x13, x11, ror #1
    bic  x29, x10, x13, ror #54
    bic  x30, x12, x10, ror #45
    eor  x10, x26, x10, ror #8
    eor  x12, x27, x12, ror #28
    eor  x14, x28, x14, ror #2
    eor  x11, x29, x11, ror #55
    eor  x13, x30, x13, ror #35
    bic  x26, x25, x23, ror #42
    bic  x27, x22, x25, ror #36
    bic  x28, x24, x22, ror #54
    bic  x29, x21, x24, ror #6
    bic  x30, x23, x21, ror #54
    eor  x21, x26, x21, ror #32
    eor  x23, x27, x23, ror #14
    eor  x25, x28, x25, ror #26
    eor  x22, x29, x22, ror #60
    eor  x24, x30, x24, ror #60
    bic  x26, x9, x7, ror #61
    bic  x27, x6, x9, ror #54
    bic  x28, x8, x6
    bic  x29, x5, x8, ror #24
    bic  x30, x7, x5, ror #53
    eor  x5, x26, x5, ror #50
    eor  x7, x27, x7, ror #51
    eor  x9, x28, x9, ror #54
    eor  x6, x29, x6, ror #24
    eor  x8, x30, x8, ror #13
    bic  x26, x20, x17, ror #37
    bic  x27, x16, x20, ror #46
    bic  x28, x19, x16, ror #48
    bic  x29, x15, x19, ror #45
    bic  x30, x17, x15, ror #16
    eor  x15, x26, x15, ror #53
    eor  x17, x27, x17, ror #19
    eor  x20, x28, x20, ror #30
    eor  x16, x29, x16, ror #29
    eor  x19, x30, x19, ror #61
    /* Round 6 */
    eor  x26, x10, x21, ror #11
    eor  x27, x2, x12, ror #48
    eor  x28, x4, x14, ror #29
    eor  x29, x1, x11, ror #5
    eor  x30, x3, x13, ror #27
    eor  x26, x26, x5, ror #34
    eor  x27, x27, x23, ror #24
    eor  x28, x28, x25, ror #16
    eor  x29, x29, x22, ror #40
    eor  x30, x30, x24, ror #53
    eor  x26, x26, x15, ror #8
    eor  x27, x27, x7, ror #29
    eor  x28, x28, x9, ror #11
    eor  x29, x29, x6, ror #17
    eor  x30, x30, x8, ror #31
    eor  x26, x26, x0, ror #16
    eor  x27, x27, x17, ror #11
    eor  x28, x28, x20, ror #9
    eor  x29, x29, x16, ror #58
    eor  x30, x30, x19, ror #45
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x10, x26, x10
    eor  x21, x26, x21, ror #11
    eor  x5, x26, x5, ror #34
    eor  x15, x26, x15, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x4, x26, x4, ror #18
    eor  x14, x26, x14, ror #47
    eor  x25, x26, x25, ror #34
    eor  x9, x26, x9, ror #29
    eor  x20, x26, x20, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x2, x26, x2, ror #15
    eor  x3, x29, x3, ror #61
    eor  x1, x30, x1, ror #34
    eor  x12, x26, x12, ror #63
    eor  x13, x29, x13, ror #24
    eor  x11, x30, x11, ror #39
    eor  x23, x26, x23, ror #39
    eor  x24, x29, x24, ror #50
    eor  x22, x30, x22, ror #10
    eor  x7, x26, x7, ror #44
    eor  x8, x29, x8, ror #28
    eor  x6, x30, x6, ror #51
    eor  x17, x26, x17, ror #26
    eor  x19, x29, x19, ror #42
    eor  x16, x30, x16, ror #28
    bic  x26, x25, x12, ror #48
    bic  x27, x6, x25, ror #24
    bic  x28, x19, x6, ror #23
    bic  x29, x0, x19, ror #53
    bic  x30, x12, x0, ror #44
    eor  x0, x26, x0, ror #28
    eor  x12, x27, x12, ror #8
    eor  x25, x28, x25, ror #47
    eor  x6, x29, x6, ror #12
    eor  x19, x30, x19, ror #33
    movz x26, #0x8081
    movk x26, #0x8000, lsl #16
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #41
    bic  x26, x21, x13, ror #50
    bic  x27, x7, x21, ror #42
    bic  x28, x20, x7, ror #1
    bic  x29, x1, x20, ror #13
    bic  x30, x13, x1, ror #22
    eor  x1, x26, x1, ror #8
    eor  x13, x27, x13, ror #28
    eor  x21, x28, x21, ror #43
    eor  x7, x29, x7, ror #14
    eor  x20, x30, x20, ror #35
    bic  x26, x22, x14, ror #1
    bic  x27, x8, x22, ror #13
    bic  x28, x15, x8, ror #13
    bic  x29, x2, x15, ror #47
    bic  x30, x14, x2, ror #54
    eor  x2, x26, x2, ror #55
    eor  x14, x27, x14, ror #14
    eor  x22, x28, x22, ror #26
    eor  x8, x29, x8, ror #60
    eor  x15, x30, x15, ror #37
    bic  x26, x23, x10, ror #38
    bic  x27, x9, x23, ror #54
    bic  x28, x16, x9, ror #23
    bic  x29, x3, x16, ror #1
    bic  x30, x10, x3, ror #12
    eor  x3, x26, x3, ror #50
    eor  x10, x27, x10, ror #28
    eor  x23, x28, x23, ror #13
    eor  x9, x29, x9, ror #24
    eor  x16, x30, x16, ror #13
    bic  x26, x24, x11, ror #14
    bic  x27, x5, x24, ror #5
    bic  x28, x17, x5, ror #25
    bic  x29, x4, x17, ror #45
    bic  x30, x11, x4, ror #39
    eor  x4, x26, x4, ror #53
    eor  x11, x27, x11, ror #19
    eor  x24, x28, x24, ror #30
    eor  x5, x29, x5, ror #6
    eor  x17, x30, x17, ror #20
    /* Round 7 */
    eor  x26, x1, x2, ror #11
    eor  x27, x12, x13, ror #7
    eor  x28, x25, x21, ror #29
    eor  x29, x6, x7, ror #5
    eor  x30, x19, x20, ror #27
    eor  x26, x26, x3, ror #57
    eor  x27, x27, x14, ror #47
    eor  x28, x28, x22, ror #57
    eor  x29, x29, x8, ror #63
    eor  x30, x30, x15, ror #53
    eor  x26, x26, x4, ror #31
    eor  x27, x27, x10, ror #52
    eor  x28, x28, x23, ror #52
    eor  x29, x29, x9, ror #40
    eor  x30, x30, x16, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x11, ror #11
    eor  x28, x28, x24, ror #9
    eor  x29, x29, x5, ror #17
    eor  x30, x30, x17, ror #22
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x1, x26, x1, ror #41
    eor  x2, x26, x2, ror #52
    eor  x3, x26, x3, ror #34
    eor  x4, x26, x4, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x25, x26, x25, ror #41
    eor  x21, x26, x21, ror #6
    eor  x22, x26, x22, ror #34
    eor  x23, x26, x23, ror #29
    eor  x24, x26, x24, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x12, x26, x12, ror #15
    eor  x19, x29, x19, ror #20
    eor  x6, x30, x6, ror #11
    eor  x13, x26, x13, ror #22
    eor  x20, x29, x20, ror #47
    eor  x7, x30, x7, ror #16
    eor  x14, x26, x14, ror #62
    eor  x15, x29, x15, ror #9
    eor  x8, x30, x8, ror #10
    eor  x10, x26, x10, ror #3
    eor  x16, x29, x16, ror #28
    eor  x9, x30, x9, ror #51
    eor  x11, x26, x11, ror #26
    eor  x17, x29, x17, ror #42
    eor  x5, x30, x5, ror #28
    bic  x26, x22, x13, ror #48
    bic  x27, x9, x22, ror #1
    bic  x28, x17, x9, ror #46
    bic  x29, x0, x17, ror #30
    bic  x30, x13, x0, ror #3
    eor  x0, x26, x0, ror #51
    eor  x13, x27, x13, ror #49
    eor  x22, x28, x22, ror #47
    eor  x9, x29, x9, ror #12
    eor  x17, x30, x17, ror #33
    movz x26, #0x8009
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #44
    bic  x26, x2, x20, ror #27
    bic  x27, x10, x2, ror #1
    bic  x28, x24, x10, ror #1
    bic  x29, x6, x24, ror #54
    bic  x30, x20, x6, ror #45
    eor  x6, x26, x6, ror #8
    eor  x20, x27, x20, ror #28
    eor  x2, x28, x2, ror #2
    eor  x10, x29, x10, ror #55
    eor  x24, x30, x24, ror #35
    bic  x26, x8, x21, ror #42
    bic  x27, x16, x8, ror #36
    bic  x28, x4, x16, ror #54
    bic  x29, x12, x4, ror #6
    bic  x30, x21, x12, ror #54
    eor  x12, x26, x12, ror #32
    eor  x21, x27, x21, ror #14
    eor  x8, x28, x8, ror #26
    eor  x16, x29, x16, ror #60
    eor  x4, x30, x4, ror #60
    bic  x26, x14, x1, ror #61
    bic  x27, x23, x14, ror #54
    bic  x28, x5, x23
    bic  x29, x19, x5, ror #24
    bic  x30, x1, x19, ror #53
    eor  x19, x26, x19, ror #50
    eor  x1, x27, x1, ror #51
    eor  x14, x28, x14, ror #54
    eor  x23, x29, x23, ror #24
    eor  x5, x30, x5, ror #13
    bic  x26, x15, x7, ror #37
    bic  x27, x3, x15, ror #46
    bic  x28, x11, x3, ror #48
    bic  x29, x25, x11, ror #45
    bic  x30, x7, x25, ror #16
    eor  x25, x26, x25, ror #53
    eor  x7, x27, x7, ror #19
    eor  x15, x28, x15, ror #30
    eor  x3, x29, x3, ror #29
    eor  x11, x30, x11, ror #61
    /* Round 8 */
    eor  x26, x6, x12, ror #11
    eor  x27, x13, x20, ror #48
    eor  x28, x22, x2, ror #29
    eor  x29, x9, x10, ror #5
    eor  x30, x17, x24, ror #27
    eor  x26, x26, x19, ror #34
    eor  x27, x27, x21, ror #24
    eor  x28, x28, x8, ror #16
    eor  x29, x29, x16, ror #40
    eor  x30, x30, x4, ror #53
    eor  x26, x26, x25, ror #8
    eor  x27, x27, x1, ror #29
    eor  x28, x28, x14, ror #11
    eor  x29, x29, x23, ror #17
    eor  x30, x30, x5, ror #31
    eor  x26, x26, x0, ror #16
    eor  x27, x27, x7, ror #11
    eor  x28, x28, x15, ror #9
    eor  x29, x29, x3, ror #58
    eor  x30, x30, x11, ror #45
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x6, x26, x6
    eor  x12, x26, x12, ror #11
    eor  x19, x26, x19, ror #34
    eor  x25, x26, x25, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x22, x26, x22, ror #18
    eor  x2, x26, x2, ror #47
    eor  x8, x26, x8, ror #34
    eor  x14, x26, x14, ror #29
    eor  x15, x26, x15, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x13, x26, x13, ror #15
    eor  x17, x29, x17, ror #61
    eor  x9, x30, x9, ror #34
    eor  x20, x26, x20, ror #63
    eor  x24, x29, x24, ror #24
    eor  x10, x30, x10, ror #39
    eor  x21, x26, x21, ror #39
    eor  x4, x29, x4, ror #50
    eor  x16, x30, x16, ror #10
    eor  x1, x26, x1, ror #44
    eor  x5, x29, x5, ror #28
    eor  x23, x30, x23, ror #51
    eor  x7, x26, x7, ror #26
    eor  x11, x29, x11, ror #42
    eor  x3, x30, x3, ror #28
    bic  x26, x8, x20, ror #48
    bic  x27, x23, x8, ror #24
    bic  x28, x11, x23, ror #23
    bic  x29, x0, x11, ror #53
    bic  x30, x20, x0, ror #44
    eor  x0, x26, x0, ror #28
    eor  x20, x27, x20, ror #8
    eor  x8, x28, x8, ror #47
    eor  x23, x29, x23, ror #12
    eor  x11, x30, x11, ror #33
    movz x26, #0x8a
    eor  x0, x0, x26, ror #24
    bic  x26, x12, x24, ror #50
    bic  x27, x1, x12, ror #42
    bic  x28, x15, x1, ror #1
    bic  x29, x9, x15, ror #13
    bic  x30, x24, x9, ror #22
    eor  x9, x26, x9, ror #8
    eor  x24, x27, x24, ror #28
    eor  x12, x28, x12, ror #43
    eor  x1, x29, x1, ror #14
    eor  x15, x30, x15, ror #35
    bic  x26, x16, x2, ror #1
    bic  x27, x5, x16, ror #13
    bic  x28, x25, x5, ror #13
    bic  x29, x13, x25, ror #47
    bic  x30, x2, x13, ror #54
    eor  x13, x26, x13, ror #55
    eor  x2, x27, x2, ror #14
    eor  x16, x28, x16, ror #26
    eor  x5, x29, x5, ror #60
    eor  x25, x30, x25, ror #37
    bic  x26, x21, x6, ror #38
    bic  x27, x14, x21, ror #54
    bic  x28, x3, x14, ror #23
    bic  x29, x17, x3, ror #1
    bic  x30, x6, x17, ror #12
    eor  x17, x26, x17, ror #50
    eor  x6, x27, x6, ror #28
    eor  x21, x28, x21, ror #13
    eor  x14, x29, x14, ror #24
    eor  x3, x30, x3, ror #13
    bic  x26, x4, x10, ror #14
    bic  x27, x19, x4, ror #5
    bic  x28, x7, x19, ror #25
    bic  x29, x22, x7, ror #45
    bic  x30, x10, x22, ror #39
    eor  x22, x26, x22, ror #53
    eor  x10, x27, x10, ror #19
    eor  x4, x28, x4, ror #30
    eor  x19, x29, x19, ror #6
    eor  x7, x30, x7, ror #20
    /* Round 9 */
    eor  x26, x9, x13, ror #11
    eor  x27, x20, x24, ror #7
    eor  x28, x8, x12, ror #29
    eor  x29, x23, x1, ror #5
    eor  x30, x11, x15, ror #27
    eor  x26, x26, x17, ror #57
    eor  x27, x27, x2, ror #47
    eor  x28, x28, x16, ror #57
    eor  x29, x29, x5, ror #63
    eor  x30, x30, x25, ror #53
    eor  x26, x26, x22, ror #31
    eor  x27, x27, x6, ror #52
    eor  x28, x28, x21, ror #52
    eor  x29, x29, x14, ror #40
    eor  x30, x30, x3, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x10, ror #11
    eor  x28, x28, x4, ror #9
    eor  x29, x29, x19, ror #17
    eor  x30, x30, x7, ror #22
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x9, x26, x9, ror #41
    eor  x13, x26, x13, ror #52
    eor  x17, x26, x17, ror #34
    eor  x22, x26, x22, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x8, x26, x8, ror #41
    eor  x12, x26, x12, ror #6
    eor  x16, x26, x16, ror #34
    eor  x21, x26, x21, ror #29
    eor  x4, x26, x4, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x20, x26, x20, ror #15
    eor  x11, x29, x11, ror #20
    eor  x23, x30, x23, ror #11
    eor  x24, x26, x24, ror #22
    eor  x15, x29, x15, ror #47
    eor  x1, x30, x1, ror #16
    eor  x2, x26, x2, ror #62
    eor  x25, x29, x25, ror #9
    eor  x5, x30, x5, ror #10
    eor  x6, x26, x6, ror #3
    eor  x3, x29, x3, ror #28
    eor  x14, x30, x14, ror #51
    eor  x10, x26, x10, ror #26
    eor  x7, x29, x7, ror #42
    eor  x19, x30, x19, ror #28
    bic  x26, x16, x24, ror #48
    bic  x27, x14, x16, ror #1
    bic  x28, x7, x14, ror #46
    bic  x29, x0, x7, ror #30
    bic  x30, x24, x0, ror #3
    eor  x0, x26, x0, ror #51
    eor  x24, x27, x24, ror #49
    eor  x16, x28, x16, ror #47
    eor  x14, x29, x14, ror #12
    eor  x7, x30, x7, ror #33
    movz x26, #0x88
    eor  x0, x0, x26, ror #27
    bic  x26, x13, x15, ror #27
    bic  x27, x6, x13, ror #1
    bic  x28, x4, x6, ror #1
    bic  x29, x23, x4, ror #54
    bic  x30, x15, x23, ror #45
    eor  x23, x26, x23, ror #8
    eor  x15, x27, x15, ror #28
    eor  x13, x28, x13, ror #2
    eor  x6, x29, x6, ror #55
    eor  x4, x30, x4, ror #35
    bic  x26, x5, x12, ror #42
    bic  x27, x3, x5, ror #36
    bic  x28, x22, x3, ror #54
    bic  x29, x20, x22, ror #6
    bic  x30, x12, x20, ror #54
    eor  x20, x26, x20, ror #32
    eor  x12, x27, x12, ror #14
    eor  x5, x28, x5, ror #26
    eor  x3, x29, x3, ror #60
    eor  x22, x30, x22, ror #60
    bic  x26, x2, x9, ror #61
    bic  x27, x21, x2, ror #54
    bic  x28, x19, x21
    bic  x29, x11, x19, ror #24
    bic  x30, x9, x11, ror #53
    eor  x11, x26, x11, ror #50
    eor  x9, x27, x9, ror #51
    eor  x2, x28, x2, ror #54
    eor  x21, x29, x21, ror #24
    eor  x19, x30, x19, ror #13
    bic  x26, x25, x1, ror #37
    bic  x27, x17, x25, ror #46
    bic  x28, x10, x17, ror #48
    bic  x29, x8, x10, ror #45
    bic  x30, x1, x8, ror #16
    eor  x8, x26, x8, ror #53
    eor  x1, x27, x1, ror #19
    eor  x25, x28, x25, ror #30
    eor  x17, x29, x17, ror #29
    eor  x10, x30, x10, ror #61
    /* Round 10 */
    eor  x26, x23, x20, ror #11
    eor  x27, x24, x15, ror #48
    eor  x28, x16, x13, ror #29
    eor  x29, x14, x6, ror #5
    eor  x30, x7, x4, ror #27
    eor  x26, x26, x11, ror #34
    eor  x27, x27, x12, ror #24
    eor  x28, x28, x5, ror #16
    eor  x29, x29, x3, ror #40
    eor  x30, x30, x22, ror #53
    eor  x26, x26, x8, ror #8
    eor  x27, x27, x9, ror #29
    eor  x28, x28, x2, ror #11
    eor  x29, x29, x21, ror #17
    eor  x30, x30, x19, ror #31
    eor  x26, x26, x0, ror #16
    eor  x27, x27, x1, ror #11
    eor  x28, x28, x25, ror #9
    eor  x29, x29, x17, ror #58
    eor  x30, x30, x10, ror #45
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x23, x26, x23
    eor  x20, x26, x20, ror #11
    eor  x11, x26, x11, ror #34
    eor  x8, x26, x8, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x16, x26, x16, ror #18
    eor  x13, x26, x13, ror #47
    eor  x5, x26, x5, ror #34
    eor  x2, x26, x2, ror #29
    eor  x25, x26, x25, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x24, x26, x24, ror #15
    eor  x7, x29, x7, ror #61
    eor  x14, x30, x14, ror #34
    eor  x15, x26, x15, ror #63
    eor  x4, x29, x4, ror #24
    eor  x6, x30, x6, ror #39
    eor  x12, x26, x12, ror #39
    eor  x22, x29, x22, ror #50
    eor  x3, x30, x3, ror #10
    eor  x9, x26, x9, ror #44
    eor  x19, x29, x19, ror #28
    eor  x21, x30, x21, ror #51
    eor  x1, x26, x1, ror #26
    eor  x10, x29, x10, ror #42
    eor  x17, x30, x17, ror #28
    bic  x26, x5, x15, ror #48
    bic  x27, x21, x5, ror #24
    bic  x28, x10, x21, ror #23
    bic  x29, x0, x10, ror #53
    bic  x30, x15, x0, ror #44
    eor  x0, x26, x0, ror #28
    eor  x15, x27, x15, ror #8
    eor  x5, x28, x5, ror #47
    eor  x21, x29, x21, ror #12
    eor  x10, x30, x10, ror #33
    movz x26, #0x8009
    movk x26, #0x8000, lsl #16
    eor  x0, x0, x26, ror #7
    bic  x26, x20, x4, ror #50
    bic  x27, x9, x20, ror #42
    bic  x28, x25, x9, ror #1
    bic  x29, x14, x25, ror #13
    bic  x30, x4, x14, ror #22
    eor  x14, x26, x14, ror #8
    eor  x4, x27, x4, ror #28
    eor  x20, x28, x20, ror #43
    eor  x9, x29, x9, ror #14
    eor  x25, x30, x25, ror #35
    bic  x26, x3, x13, ror #1
    bic  x27, x19, x3, ror #13
    bic  x28, x8, x19, ror #13
    bic  x29, x24, x8, ror #47
    bic  x30, x13, x24, ror #54
    eor  x24, x26, x24, ror #55
    eor  x13, x27, x13, ror #14
    eor  x3, x28, x3, ror #26
    eor  x19, x29, x19, ror #60
    eor  x8, x30, x8, ror #37
    bic  x26, x12, x23, ror #38
    bic  x27, x2, x12, ror #54
    bic  x28, x17, x2, ror #23
    bic  x29, x7, x17, ror #1
    bic  x30, x23, x7, ror #12
    eor  x7, x26, x7, ror #50
    eor  x23, x27, x23, ror #28
    eor  x12, x28, x12, ror #13
    eor  x2, x29, x2, ror #24
    eor  x17, x30, x17, ror #13
    bic  x26, x22, x6, ror #14
    bic  x27, x11, x22, ror #5
    bic  x28, x1, x11, ror #25
    bic  x29, x16, x1, ror #45
    bic  x30, x6, x16, ror #39
    eor  x16, x26, x16, ror #53
    eor  x6, x27, x6, ror #19
    eor  x22, x28, x22, ror #30
    eor  x11, x29, x11, ror #6
    eor  x1, x30, x1, ror #20
    /* Round 11 */
    eor  x26, x14, x24, ror #11
    eor  x27, x15, x4, ror #7
    eor  x28, x5, x20, ror #29
    eor  x29, x21, x9, ror #5
    eor  x30, x10, x25, ror #27
    eor  x26, x26, x7, ror #57
    eor  x27, x27, x13, ror #47
    eor  x28, x28, x3, ror #57
    eor  x29, x29, x19, ror #63
    eor  x30, x30, x8, ror #53
    eor  x26, x26, x16, ror #31
    eor  x27, x27, x23, ror #52
    eor  x28, x28, x12, ror #52
    eor  x29, x29, x2, ror #40
    eor  x30, x30, x17, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x6, ror #11
    eor  x28, x28, x22, ror #9
    eor  x29, x29, x11, ror #17
    eor  x30, x30, x1, ror #22
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x14, x26, x14, ror #41
    eor  x24, x26, x24, ror #52
    eor  x7, x26, x7, ror #34
    eor  x16, x26, x16, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x5, x26, x5, ror #41
    eor  x20, x26, x20, ror #6
    eor  x3, x26, x3, ror #34
    eor  x12, x26, x12, ror #29
    eor  x22, x26, x22, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x15, x26, x15, ror #15
    eor  x10, x29, x10, ror #20
    eor  x21, x30, x21, ror #11
    eor  x4, x26, x4, ror #22
    eor  x25, x29, x25, ror #47
    eor  x9, x30, x9, ror #16
    eor  x13, x26, x13, ror #62
    eor  x8, x29, x8, ror #9
    eor  x19, x30, x19, ror #10
    eor  x23, x26, x23, ror #3
    eor  x17, x29, x17, ror #28
    eor  x2, x30, x2, ror #51
    eor  x6, x26, x6, ror #26
    eor  x1, x29, x1, ror #42
    eor  x11, x30, x11, ror #28
    bic  x26, x3, x4, ror #48
    bic  x27, x2, x3, ror #1
    bic  x28, x1, x2, ror #46
    bic  x29, x0, x1, ror #30
    bic  x30, x4, x0, ror #3
    eor  x0, x26, x0, ror #51
    eor  x4, x27, x4, ror #49
    eor  x3, x28, x3, ror #47
    eor  x2, x29, x2, ror #12
    eor  x1, x30, x1, ror #33
    movz x26, #0xa
    movk x26, #0x8000, lsl #16
    eor  x0, x0, x26, ror #10
    bic  x26, x24, x25, ror #27
    bic  x27, x23, x24, ror #1
    bic  x28, x22, x23, ror #1
    bic  x29, x21, x22, ror #54
    bic  x30, x25, x21, ror #45
    eor  x21, x26, x21, ror #8
    eor  x25, x27, x25, ror #28
    eor  x24, x28, x24, ror #2
    eor  x23, x29, x23, ror #55
    eor  x22, x30, x22, ror #35
    bic  x26, x19, x20, ror #42
    bic  x27, x17, x19, ror #36
    bic  x28, x16, x17, ror #54
    bic  x29, x15, x16, ror #6
    bic  x30, x20, x15, ror #54
    eor  x15, x26, x15, ror #32
    eor  x20, x27, x20, ror #14
    eor  x19, x28, x19, ror #26
    eor  x17, x29, x17, ror #60
    eor  x16, x30, x16, ror #60
    bic  x26, x13, x14, ror #61
    bic  x27, x12, x13, ror #54
    bic  x28, x11, x12
    bic  x29, x10, x11, ror #24
    bic  x30, x14, x10, ror #53
    eor  x10, x26, x10, ror #50
    eor  x14, x27, x14, ror #51
    eor  x13, x28, x13, ror #54
    eor  x12, x29, x12, ror #24
    eor  x11, x30, x11, ror #13
    bic  x26, x8, x9, ror #37
    bic  x27, x7, x8, ror #46
    bic  x28, x6, x7, ror #48
    bic  x29, x5, x6, ror #45
    bic  x30, x9, x5, ror #16
    eor  x5, x26, x5, ror #53
    eor  x9, x27, x9, ror #19
    eor  x8, x28, x8, ror #30
    eor  x7, x29, x7, ror #29
    eor  x6, x30, x6, ror #61
    /* Round 12 */
    eor  x26, x21, x15, ror #11
    eor  x27, x4, x25, ror #48
    eor  x28, x3, x24, ror #29
    eor  x29, x2, x23, ror #5
    eor  x30, x1, x22, ror #27
    eor  x26, x26, x10, ror #34
    eor  x27, x27, x20, ror #24
    eor  x28, x28, x19, ror #16
    eor  x29, x29, x17, ror #40
    eor  x30, x30, x16, ror #53
    eor  x26, x26, x5, ror #8
    eor  x27, x27, x14, ror #29
    eor  x28, x28, x13, ror #11
    eor  x29, x29, x12, ror #17
    eor  x30, x30, x11, ror #31
    eor  x26, x26, x0, ror #16
    eor  x27, x27, x9, ror #11
    eor  x28, x28, x8, ror #9
    eor  x29, x29, x7, ror #58
    eor  x30, x30, x6, ror #45
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x21, x26, x21
    eor  x15, x26, x15, ror #11
    eor  x10, x26, x10, ror #34
    eor  x5, x26, x5, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x3, x26, x3, ror #18
    eor  x24, x26, x24, ror #47
    eor  x19, x26, x19, ror #34
    eor  x13, x26, x13, ror #29
    eor  x8, x26, x8, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x4, x26, x4, ror #15
    eor  x1, x29, x1, ror #61
    eor  x2, x30, x2, ror #34
    eor  x25, x26, x25, ror #63
    eor  x22, x29, x22, ror #24
    eor  x23, x30, x23, ror #39
    eor  x20, x26, x20, ror #39
    eor  x16, x29, x16, ror #50
    eor  x17, x30, x17, ror #10
    eor  x14, x26, x14, ror #44
    eor  x11, x29, x11, ror #28
    eor  x12, x30, x12, ror #51
    eor  x9, x26, x9, ror #26
    eor  x6, x29, x6, ror #42
    eor  x7, x30, x7, ror #28
    bic  x26, x19, x25, ror #48
    bic  x27, x12, x19, ror #24
    bic  x28, x6, x12, ror #23
    bic  x29, x0, x6, ror #53
    bic  x30, x25, x0, ror #44
    eor  x0, x26, x0, ror #28
    eor  x25, x27, x25, ror #8
    eor  x19, x28, x19, ror #47
    eor  x12, x29, x12, ror #12
    eor  x6, x30, x6, ror #33
    movz x26, #0x808b
    movk x26, #0x8000, lsl #16
    eor  x0, x0, x26, ror #54
    bic  x26, x15, x22, ror #50
    bic  x27, x14, x15, ror #42
    bic  x28, x8, x14, ror #1
    bic  x29, x2, x8, ror #13
    bic  x30, x22, x2, ror #22
    eor  x2, x26, x2, ror #8
    eor  x22, x27, x22, ror #28
    eor  x15, x28, x15, ror #43
    eor  x14, x29, x14, ror #14
    eor  x8, x30, x8, ror #35
    bic  x26, x17, x24, ror #1
    bic  x27, x11, x17, ror #13
    bic  x28, x5, x11, ror #13
    bic  x29, x4, x5, ror #47
    bic  x30, x24, x4, ror #54
    eor  x4, x26, x4, ror #55
    eor  x24, x27, x24, ror #14
    eor  x17, x28, x17, ror #26
    eor  x11, x29, x11, ror #60
    eor  x5, x30, x5, ror #37
    bic  x26, x20, x21, ror #38
    bic  x27, x13, x20, ror #54
    bic  x28, x7, x13, ror #23
    bic  x29, x1, x7, ror #1
    bic  x30, x21, x1, ror #12
    eor  x1, x26, x1, ror #50
    eor  x21, x27, x21, ror #28
    eor  x20, x28, x20, ror #13
    eor  x13, x29, x13, ror #24
    eor  x7, x30, x7, ror #13
    bic  x26, x16, x23, ror #14
    bic  x27, x10, x16, ror #5
    bic  x28, x9, x10, ror #25
    bic  x29, x3, x9, ror #45
    bic  x30, x23, x3, ror #39
    eor  x3, x26, x3, ror #53
    eor  x23, x27, x23, ror #19
    eor  x16, x28, x16, ror #30
    eor  x10, x29, x10, ror #6
    eor  x9, x30, x9, ror #20
    /* Round 13 */
    eor  x26, x2, x4, ror #11
    eor  x27, x25, x22, ror #7
    eor  x28, x19, x15, ror #29
    eor  x29, x12, x14, ror #5
    eor  x30, x6, x8, ror #27
    eor  x26, x26, x1, ror #57
    eor  x27, x27, x24, ror #47
    eor  x28, x28, x17, ror #57
    eor  x29, x29, x11, ror #63
    eor  x30, x30, x5, ror #53
    eor  x26, x26, x3, ror #31
    eor  x27, x27, x21, ror #52
    eor  x28, x28, x20, ror #52
    eor  x29, x29, x13, ror #40
    eor  x30, x30, x7, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x23, ror #11
    eor  x28, x28, x16, ror #9
    eor  x29, x29, x10, ror #17
    eor  x30, x30, x9, ror #22
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x2, x26, x2, ror #41
    eor  x4, x26, x4, ror #52
    eor  x1, x26, x1, ror #34
    eor  x3, x26, x3, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x19, x26, x19, ror #41
    eor  x15, x26, x15, ror #6
    eor  x17, x26, x17, ror #34
    eor  x20, x26, x20, ror #29
    eor  x16, x26, x16, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x25, x26, x25, ror #15
    eor  x6, x29, x6, ror #20
    eor  x12, x30, x12, ror #11
    eor  x22, x26, x22, ror #22
    eor  x8, x29, x8, ror #47
    eor  x14, x30, x14, ror #16
    eor  x24, x26, x24, ror #62
    eor  x5, x29, x5, ror #9
    eor  x11, x30, x11, ror #10
    eor  x21, x26, x21, ror #3
    eor  x7, x29, x7, ror #28
    eor  x13, x30, x13, ror #51
    eor  x23, x26, x23, ror #26
    eor  x9, x29, x9, ror #42
    eor  x10, x30, x10, ror #28
    bic  x26, x17, x22, ror #48
    bic  x27, x13, x17, ror #1
    bic  x28, x9, x13, ror #46
    bic  x29, x0, x9, ror #30
    bic  x30, x22, x0, ror #3
    eor  x0, x26, x0, ror #51
    eor  x22, x27, x22, ror #49
    eor  x17, x28, x17, ror #47
    eor  x13, x29, x13, ror #12
    eor  x9, x30, x9, ror #33
    movz x26, #0x8b
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #57
    bic  x26, x4, x8, ror #27
    bic  x27, x21, x4, ror #1
    bic  x28, x16, x21, ror #1
    bic  x29, x12, x16, ror #54
    bic  x30, x8, x12, ror #45
    eor  x12, x26, x12, ror #8
    eor  x8, x27, x8, ror #28
    eor  x4, x28, x4, ror #2
    eor  x21, x29, x21, ror #55
    eor  x16, x30, x16, ror #35
    bic  x26, x11, x15, ror #42
    bic  x27, x7, x11, ror #36
    bic  x28, x3, x7, ror #54
    bic  x29, x25, x3, ror #6
    bic  x30, x15, x25, ror #54
    eor  x25, x26, x25, ror #32
    eor  x15, x27, x15, ror #14
    eor  x11, x28, x11, ror #26
    eor  x7, x29, x7, ror #60
    eor  x3, x30, x3, ror #60
    bic  x26, x24, x2, ror #61
    bic  x27, x20, x24, ror #54
    bic  x28, x10, x20
    bic  x29, x6, x10, ror #24
    bic  x30, x2, x6, ror #53
    eor  x6, x26, x6, ror #50
    eor  x2, x27, x2, ror #51
    eor  x24, x28, x24, ror #54
    eor  x20, x29, x20, ror #24
    eor  x10, x30, x10, ror #13
    bic  x26, x5, x14, ror #37
    bic  x27, x1, x5, ror #46
    bic  x28, x23, x1, ror #48
    bic  x29, x19, x23, ror #45
    bic  x30, x14, x19, ror #16
    eor  x19, x26, x19, ror #53
    eor  x14, x27, x14, ror #19
    eor  x5, x28, x5, ror #30
    eor  x1, x29, x1, ror #29
    eor  x23, x30, x23, ror #61
    /* Round 14 */
    eor  x26, x12, x25, ror #11
    eor  x27, x22, x8, ror #48
    eor  x28, x17, x4, ror #29
    eor  x29, x13, x21, ror #5
    eor  x30, x9, x16, ror #27
    eor  x26, x26, x6, ror #34
    eor  x27, x27, x15, ror #24
    eor  x28, x28, x11, ror #16
    eor  x29, x29, x7, ror #40
    eor  x30, x30, x3, ror #53
    eor  x26, x26, x19, ror #8
    eor  x27, x27, x2, ror #29
    eor  x28, x28, x24, ror #11
    eor  x29, x29, x20, ror #17
    eor  x30, x30, x10, ror #31
    eor  x26, x26, x0, ror #16
    eor  x27, x27, x14, ror #11
    eor  x28, x28, x5, ror #9
    eor  x29, x29, x1, ror #58
    eor  x30, x30, x23, ror #45
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x12, x26, x12
    eor  x25, x26, x25, ror #11
    eor  x6, x26, x6, ror #34
    eor  x19, x26, x19, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x17, x26, x17, ror #18
    eor  x4, x26, x4, ror #47
    eor  x11, x26, x11, ror #34
    eor  x24, x26, x24, ror #29
    eor  x5, x26, x5, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x22, x26, x22, ror #15
    eor  x9, x29, x9, ror #61
    eor  x13, x30, x13, ror #34
    eor  x8, x26, x8, ror #63
    eor  x16, x29, x16, ror #24
    eor  x21, x30, x21, ror #39
    eor  x15, x26, x15, ror #39
    eor  x3, x29, x3, ror #50
    eor  x7, x30, x7, ror #10
    eor  x2, x26, x2, ror #44
    eor  x10, x29, x10, ror #28
    eor  x20, x30, x20, ror #51
    eor  x14, x26, x14, ror #26
    eor  x23, x29, x23, ror #42
    eor  x1, x30, x1, ror #28
    bic  x26, x11, x8, ror #48
    bic  x27, x20, x11, ror #24
    bic  x28, x23, x20, ror #23
    bic  x29, x0, x23, ror #53
    bic  x30, x8, x0, ror #44
    eor  x0, x26, x0, ror #28
    eor  x8, x27, x8, ror #8
    eor  x11, x28, x11, ror #47
    eor  x20, x29, x20, ror #12
    eor  x23, x30, x23, ror #33
    movz x26, #0x8089
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #37
    bic  x26, x25, x16, ror #50
    bic  x27, x2, x25, ror #42
    bic  x28, x5, x2, ror #1
    bic  x29, x13, x5, ror #13
    bic  x30, x16, x13, ror #22
    eor  x13, x26, x13, ror #8
    eor  x16, x27, x16, ror #28
    eor  x25, x28, x25, ror #43
    eor  x2, x29, x2, ror #14
    eor  x5, x30, x5, ror #35
    bic  x26, x7, x4, ror #1
    bic  x27, x10, x7, ror #13
    bic  x28, x19, x10, ror #13
    bic  x29, x22, x19, ror #47
    bic  x30, x4, x22, ror #54
    eor  x22, x26, x22, ror #55
    eor  x4, x27, x4, ror #14
    eor  x7, x28, x7, ror #26
    eor  x10, x29, x10, ror #60
    eor  x19, x30, x19, ror #37
    bic  x26, x15, x12, ror #38
    bic  x27, x24, x15, ror #54
    bic  x28, x1, x24, ror #23
    bic  x29, x9, x1, ror #1
    bic  x30, x12, x9, ror #12
    eor  x9, x26, x9, ror #50
    eor  x12, x27, x12, ror #28
    eor  x15, x28, x15, ror #13
    eor  x24, x29, x24, ror #24
    eor  x1, x30, x1, ror #13
    bic  x26, x3, x21, ror #14
    bic  x27, x6, x3, ror #5
    bic  x28, x14, x6, ror #25
    bic  x29, x17, x14, ror #45
    bic  x30, x21, x17, ror #39
    eor  x17, x26, x17, ror #53
    eor  x21, x27, x21, ror #19
    eor  x3, x28, x3, ror #30
    eor  x6, x29, x6, ror #6
    eor  x14, x30, x14, ror #20
    /* Round 15 */
    eor  x26, x13, x22, ror #11
    eor  x27, x8, x16, ror #7
    eor  x28, x11, x25, ror #29
    eor  x29, x20, x2, ror #5
    eor  x30, x23, x5, ror #27
    eor  x26, x26, x9, ror #57
    eor  x27, x27, x4, ror #47
    eor  x28, x28, x7, ror #57
    eor  x29, x29, x10, ror #63
    eor  x30, x30, x19, ror #53
    eor  x26, x26, x17, ror #31
    eor  x27, x27, x12, ror #52
    eor  x28, x28, x15, ror #52
    eor  x29, x29, x24, ror #40
    eor  x30, x30, x1, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x21, ror #11
    eor  x28, x28, x3, ror #9
    eor  x29, x29, x6, ror #17
    eor  x30, x30, x14, ror #22
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x13, x26, x13, ror #41
    eor  x22, x26, x22, ror #52
    eor  x9, x26, x9, ror #34
    eor  x17, x26, x17, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x11, x26, x11, ror #41
    eor  x25, x26, x25, ror #6
    eor  x7, x26, x7, ror #34
    eor  x15, x26, x15, ror #29
    eor  x3, x26, x3, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x8, x26, x8, ror #15
    eor  x23, x29, x23, ror #20
    eor  x20, x30, x20, ror #11
    eor  x16, x26, x16, ror #22
    eor  x5, x29, x5, ror #47
    eor  x2, x30, x2, ror #16
    eor  x4, x26, x4, ror #62
    eor  x19, x29, x19, ror #9
    eor  x10, x30, x10, ror #10
    eor  x12, x26, x12, ror #3
    eor  x1, x29, x1, ror #28
    eor  x24, x30, x24, ror #51
    eor  x21, x26, x21, ror #26
    eor  x14, x29, x14, ror #42
    eor  x6, x30, x6, ror #28
    bic  x26, x7, x16, ror #48
    bic  x27, x24, x7, ror #1
    bic  x28, x14, x24, ror #46
    bic  x29, x0, x14, ror #30
    bic  x30, x16, x0, ror #3
    eor  x0, x26, x0, ror #51
    eor  x16, x27, x16, ror #49
    eor  x7, x28, x7, ror #47
    eor  x24, x29, x24, ror #12
    eor  x14, x30, x14, ror #33
    movz x26, #0x8003
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #40
    bic  x26, x22, x5, ror #27
    bic  x27, x12, x22, ror #1
    bic  x28, x3, x12, ror #1
    bic  x29, x20, x3, ror #54
    bic  x30, x5, x20, ror #45
    eor  x20, x26, x20, ror #8
    eor  x5, x27, x5, ror #28
    eor  x22, x28, x22, ror #2
    eor  x12, x29, x12, ror #55
    eor  x3, x30, x3, ror #35
    bic  x26, x10, x25, ror #42
    bic  x27, x1, x10, ror #36
    bic  x28, x17, x1, ror #54
    bic  x29, x8, x17, ror #6
    bic  x30, x25, x8, ror #54
    eor  x8, x26, x8, ror #32
    eor  x25, x27, x25, ror #14
    eor  x10, x28, x10, ror #26
    eor  x1, x29, x1, ror #60
    eor  x17, x30, x17, ror #60
    bic  x26, x4, x13, ror #61
    bic  x27, x15, x4, ror #54
    bic  x28, x6, x15
    bic  x29, x23, x6, ror #24
    bic  x30, x13, x23, ror #53
    eor  x23, x26, x23, ror #50
    eor  x13, x27, x13, ror #51
    eor  x4, x28, x4, ror #54
    eor  x15, x29, x15, ror #24
    eor  x6, x30, x6, ror #13
    bic  x26, x19, x2, ror #37
    bic  x27, x9, x19, ror #46
    bic  x28, x21, x9, ror #48
    bic  x29, x11, x21, ror #45
    bic  x30, x2, x11, ror #16
    eor  x11, x26, x11, ror #53
    eor  x2, x27, x2, ror #19
    eor  x19, x28, x19, ror #30
    eor  x9, x29, x9, ror #29
    eor  x21, x30, x21, ror #61
    /* Round 16 */
    eor  x26, x20, x8, ror #11
    eor  x27, x16, x5, ror #48
    eor  x28, x7, x22, ror #29
    eor  x29, x24, x12, ror #5
    eor  x30, x14, x3, ror #27
    eor  x26, x26, x23, ror #34
    eor  x27, x27, x25, ror #24
    eor  x28, x28, x10, ror #16
    eor  x29, x29, x1, ror #40
    eor  x30, x30, x17, ror #53
    eor  x26, x26, x11, ror #8
    eor  x27, x27, x13, ror #29
    eor  x28, x28, x4, ror #11
    eor  x29, x29, x15, ror #17
    eor  x30, x30, x6, ror #31
    eor  x26, x26, x0, ror #16
    eor  x27, x27, x2, ror #11
    eor  x28, x28, x19, ror #9
    eor  x29, x29, x9, ror #58
    eor  x30, x30, x21, ror #45
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x20, x26, x20
    eor  x8, x26, x8, ror #11
    eor  x23, x26, x23, ror #34
    eor  x11, x26, x11, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x7, x26, x7, ror #18
    eor  x22, x26, x22, ror #47
    eor  x10, x26, x10, ror #34
    eor  x4, x26, x4, ror #29
    eor  x19, x26, x19, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x16, x26, x16, ror #15
    eor  x14, x29, x14, ror #61
    eor  x24, x30, x24, ror #34
    eor  x5, x26, x5, ror #63
    eor  x3, x29, x3, ror #24
    eor  x12, x30, x12, ror #39
    eor  x25, x26, x25, ror #39
    eor  x17, x29, x17, ror #50
    eor  x1, x30, x1, ror #10
    eor  x13, x26, x13, ror #44
    eor  x6, x29, x6, ror #28
    eor  x15, x30, x15, ror #51
    eor  x2, x26, x2, ror #26
    eor  x21, x29, x21, ror #42
    eor  x9, x30, x9, ror #28
    bic  x26, x10, x5, ror #48
    bic  x27, x15, x10, ror #24
    bic  x28, x21, x15, ror #23
    bic  x29, x0, x21, ror #53
    bic  x30, x5, x0, ror #44
    eor  x0, x26, x0, ror #28
    eor  x5, x27, x5, ror #8
    eor  x10, x28, x10, ror #47
    eor  x15, x29, x15, ror #12
    eor  x21, x30, x21, ror #33
    movz x26, #0x8002
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #20
    bic  x26, x8, x3, ror #50
    bic  x27, x13, x8, ror #42
    bic  x28, x19, x13, ror #1
    bic  x29, x24, x19, ror #13
    bic  x30, x3, x24, ror #22
    eor  x24, x26, x24, ror #8
    eor  x3, x27, x3, ror #28
    eor  x8, x28, x8, ror #43
    eor  x13, x29, x13, ror #14
    eor  x19, x30, x19, ror #35
    bic  x26, x1, x22, ror #1
    bic  x27, x6, x1, ror #13
    bic  x28, x11, x6, ror #13
    bic  x29, x16, x11, ror #47
    bic  x30, x22, x16, ror #54
    eor  x16, x26, x16, ror #55
    eor  x22, x27, x22, ror #14
    eor  x1, x28, x1, ror #26
    eor  x6, x29, x6, ror #60
    eor  x11, x30, x11, ror #37
    bic  x26, x25, x20, ror #38
    bic  x27, x4, x25, ror #54
    bic  x28, x9, x4, ror #23
    bic  x29, x14, x9, ror #1
    bic  x30, x20, x14, ror #12
    eor  x14, x26, x14, ror #50
    eor  x20, x27, x20, ror #28
    eor  x25, x28, x25, ror #13
    eor  x4, x29, x4, ror #24
    eor  x9, x30, x9, ror #13
    bic  x26, x17, x12, ror #14
    bic  x27, x23, x17, ror #5
    bic  x28, x2, x23, ror #25
    bic  x29, x7, x2, ror #45
    bic  x30, x12, x7, ror #39
    eor  x7, x26, x7, ror #53
    eor  x12, x27, x12, ror #19
    eor  x17, x28, x17, ror #30
    eor  x23, x29, x23, ror #6
    eor  x2, x30, x2, ror #20
    /* Round 17 */
    eor  x26, x24, x16, ror #11
    eor  x27, x5, x3, ror #7
    eor  x28, x10, x8, ror #29
    eor  x29, x15, x13, ror #5
    eor  x30, x21, x19, ror #27
    eor  x26, x26, x14, ror #57
    eor  x27, x27, x22, ror #47
    eor  x28, x28, x1, ror #57
    eor  x29, x29, x6, ror #63
    eor  x30, x30, x11, ror #53
    eor  x26, x26, x7, ror #31
    eor  x27, x27, x20, ror #52
    eor  x28, x28, x25, ror #52
    eor  x29, x29, x4, ror #40
    eor  x30, x30, x9, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x12, ror #11
    eor  x28, x28, x17, ror #9
    eor  x29, x29, x23, ror #17
    eor  x30, x30, x2, ror #22
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x24, x26, x24, ror #41
    eor  x16, x26, x16, ror #52
    eor  x14, x26, x14, ror #34
    eor  x7, x26, x7, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x10, x26, x10, ror #41
    eor  x8, x26, x8, ror #6
    eor  x1, x26, x1, ror #34
    eor  x25, x26, x25, ror #29
    eor  x17, x26, x17, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x5, x26, x5, ror #15
    eor  x21, x29, x21, ror #20
    eor  x15, x30, x15, ror #11
    eor  x3, x26, x3, ror #22
    eor  x19, x29, x19, ror #47
    eor  x13, x30, x13, ror #16
    eor  x22, x26, x22, ror #62
    eor  x11, x29, x11, ror #9
    eor  x6, x30, x6, ror #10
    eor  x20, x26, x20, ror #3
    eor  x9, x29, x9, ror #28
    eor  x4, x30, x4, ror #51
    eor  x12, x26, x12, ror #26
    eor  x2, x29, x2, ror #42
    eor  x23, x30, x23, ror #28
    bic  x26, x1, x3, ror #48
    bic  x27, x4, x1, ror #1
    bic  x28, x2, x4, ror #46
    bic  x29, x0, x2, ror #30
    bic  x30, x3, x0, ror #3
    eor  x0, x26, x0, ror #51
    eor  x3, x27, x3, ror #49
    eor  x1, x28, x1, ror #47
    eor  x4, x29, x4, ror #12
    eor  x2, x30, x2, ror #33
    movz x26, #0x80
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #23
    bic  x26, x16, x19, ror #27
    bic  x27, x20, x16, ror #1
    bic  x28, x17, x20, ror #1
    bic  x29, x15, x17, ror #54
    bic  x30, x19, x15, ror #45
    eor  x15, x26, x15, ror #8
    eor  x19, x27, x19, ror #28
    eor  x16, x28, x16, ror #2
    eor  x20, x29, x20, ror #55
    eor  x17, x30, x17, ror #35
    bic  x26, x6, x8, ror #42
    bic  x27, x9, x6, ror #36
    bic  x28, x7, x9, ror #54
    bic  x29, x5, x7, ror #6
    bic  x30, x8, x5, ror #54
    eor  x5, x26, x5, ror #32
    eor  x8, x27, x8, ror #14
    eor  x6, x28, x6, ror #26
    eor  x9, x29, x9, ror #60
    eor  x7, x30, x7, ror #60
    bic  x26, x22, x24, ror #61
    bic  x27, x25, x22, ror #54
    bic  x28, x23, x25
    bic  x29, x21, x23, ror #24
    bic  x30, x24, x21, ror #53
    eor  x21, x26, x21, ror #50
    eor  x24, x27, x24, ror #51
    eor  x22, x28, x22, ror #54
    eor  x25, x29, x25, ror #24
    eor  x23, x30, x23, ror #13
    bic  x26, x11, x13, ror #37
    bic  x27, x14, x11, ror #46
    bic  x28, x12, x14, ror #48
    bic  x29, x10, x12, ror #45
    bic  x30, x13, x10, ror #16
    eor  x10, x26, x10, ror #53
    eor  x13, x27, x13, ror #19
    eor  x11, x28, x11, ror #30
    eor  x14, x29, x14, ror #29
    eor  x12, x30, x12, ror #61
    /* Round 18 */
    eor  x26, x15, x5, ror #11
    eor  x27, x3, x19, ror #48
    eor  x28, x1, x16, ror #29
    eor  x29, x4, x20, ror #5
    eor  x30, x2, x17, ror #27
    eor  x26, x26, x21, ror #34
    eor  x27, x27, x8, ror #24
    eor  x28, x28, x6, ror #16
    eor  x29, x29, x9, ror #40
    eor  x30, x30, x7, ror #53
    eor  x26, x26, x10, ror #8
    eor  x27, x27, x24, ror #29
    eor  x28, x28, x22, ror #11
    eor  x29, x29, x25, ror #17
    eor  x30, x30, x23, ror #31
    eor  x26, x26, x0, ror #16
    eor  x27, x27, x13, ror #11
    eor  x28, x28, x11, ror #9
    eor  x29, x29, x14, ror #58
    eor  x30, x30, x12, ror #45
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x15, x26, x15
    eor  x5, x26, x5, ror #11
    eor  x21, x26, x21, ror #34
    eor  x10, x26, x10, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x1, x26, x1, ror #18
    eor  x16, x26, x16, ror #47
    eor  x6, x26, x6, ror #34
    eor  x22, x26, x22, ror #29
    eor  x11, x26, x11, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x3, x26, x3, ror #15
    eor  x2, x29, x2, ror #61
    eor  x4, x30, x4, ror #34
    eor  x19, x26, x19, ror #63
    eor  x17, x29, x17, ror #24
    eor  x20, x30, x20, ror #39
    eor  x8, x26, x8, ror #39
    eor  x7, x29, x7, ror #50
    eor  x9, x30, x9, ror #10
    eor  x24, x26, x24, ror #44
    eor  x23, x29, x23, ror #28
    eor  x25, x30, x25, ror #51
    eor  x13, x26, x13, ror #26
    eor  x12, x29, x12, ror #42
    eor  x14, x30, x14, ror #28
    bic  x26, x6, x19, ror #48
    bic  x27, x25, x6, ror #24
    bic  x28, x12, x25, ror #23
    bic  x29, x0, x12, ror #53
    bic  x30, x19, x0, ror #44
    eor  x0, x26, x0, ror #28
    eor  x19, x27, x19, ror #8
    eor  x6, x28, x6, ror #47
    eor  x25, x29, x25, ror #12
    eor  x12, x30, x12, ror #33
    movz x26, #0x800a
    eor  x0, x0, x26, ror #3
    bic  x26, x5, x17, ror #50
    bic  x27, x24, x5, ror #42
    bic  x28, x11, x24, ror #1
    bic  x29, x4, x11, ror #13
    bic  x30, x17, x4, ror #22
    eor  x4, x26, x4, ror #8
    eor  x17, x27, x17, ror #28
    eor  x5, x28, x5, ror #43
    eor  x24, x29, x24, ror #14
    eor  x11, x30, x11, ror #35
    bic  x26, x9, x16, ror #1
    bic  x27, x23, x9, ror #13
    bic  x28, x10, x23, ror #13
    bic  x29, x3, x10, ror #47
    bic  x30, x16, x3, ror #54
    eor  x3, x26, x3, ror #55
    eor  x16, x27, x16, ror #14
    eor  x9, x28, x9, ror #26
    eor  x23, x29, x23, ror #60
    eor  x10, x30, x10, ror #37
    bic  x26, x8, x15, ror #38
    bic  x27, x22, x8, ror #54
    bic  x28, x14, x22, ror #23
    bic  x29, x2, x14, ror #1
    bic  x30, x15, x2, ror #12
    eor  x2, x26, x2, ror #50
    eor  x15, x27, x15, ror #28
    eor  x8, x28, x8, ror #13
    eor  x22, x29, x22, ror #24
    eor  x14, x30, x14, ror #13
    bic  x26, x7, x20, ror #14
    bic  x27, x21, x7, ror #5
    bic  x28, x13, x21, ror #25
    bic  x29, x1, x13, ror #45
    bic  x30, x20, x1, ror #39
    eor  x1, x26, x1, ror #53
    eor  x20, x27, x20, ror #19
    eor  x7, x28, x7, ror #30
    eor  x21, x29, x21, ror #6
    eor  x13, x30, x13, ror #20
    /* Round 19 */
    eor  x26, x4, x3, ror #11
    eor  x27, x19, x17, ror #7
    eor  x28, x6, x5, ror #29
    eor  x29, x25, x24, ror #5
    eor  x30, x12, x11, ror #27
    eor  x26, x26, x2, ror #57
    eor  x27, x27, x16, ror #47
    eor  x28, x28, x9, ror #57
    eor  x29, x29, x23, ror #63
    eor  x30, x30, x10, ror #53
    eor  x26, x26, x1, ror #31
    eor  x27, x27, x15, ror #52
    eor  x28, x28, x8, ror #52
    eor  x29, x29, x22, ror #40
    eor  x30, x30, x14, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x20, ror #11
    eor  x28, x28, x7, ror #9
    eor  x29, x29, x21, ror #17
    eor  x30, x30, x13, ror #22
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x4, x26, x4, ror #41
    eor  x3, x26, x3, ror #52
    eor  x2, x26, x2, ror #34
    eor  x1, x26, x1, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x6, x26, x6, ror #41
    eor  x5, x26, x5, ror #6
    eor  x9, x26, x9, ror #34
    eor  x8, x26, x8, ror #29
    eor  x7, x26, x7, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x19, x26, x19, ror #15
    eor  x12, x29, x12, ror #20
    eor  x25, x30, x25, ror #11
    eor  x17, x26, x17, ror #22
    eor  x11, x29, x11, ror #47
    eor  x24, x30, x24, ror #16
    eor  x16, x26, x16, ror #62
    eor  x10, x29, x10, ror #9
    eor  x23, x30, x23, ror #10
    eor  x15, x26, x15, ror #3
    eor  x14, x29, x14, ror #28
    eor  x22, x30, x22, ror #51
    eor  x20, x26, x20, ror #26
    eor  x13, x29, x13, ror #42
    eor  x21, x30, x21, ror #28
    bic  x26, x9, x17, ror #48
    bic  x27, x22, x9, ror #1
    bic  x28, x13, x22, ror #46
    bic  x29, x0, x13, ror #30
    bic  x30, x17, x0, ror #3
    eor  x0, x26, x0, ror #51
    eor  x17, x27, x17, ror #49
    eor  x9, x28, x9, ror #47
    eor  x22, x29, x22, ror #12
    eor  x13, x30, x13, ror #33
    movz x26, #0xa
    movk x26, #0x8000, lsl #16
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #6
    bic  x26, x3, x11, ror #27
    bic  x27, x15, x3, ror #1
    bic  x28, x7, x15, ror #1
    bic  x29, x25, x7, ror #54
    bic  x30, x11, x25, ror #45
    eor  x25, x26, x25, ror #8
    eor  x11, x27, x11, ror #28
    eor  x3, x28, x3, ror #2
    eor  x15, x29, x15, ror #55
    eor  x7, x30, x7, ror #35
    bic  x26, x23, x5, ror #42
    bic  x27, x14, x23, ror #36
    bic  x28, x1, x14, ror #54
    bic  x29, x19, x1, ror #6
    bic  x30, x5, x19, ror #54
    eor  x19, x26, x19, ror #32
    eor  x5, x27, x5, ror #14
    eor  x23, x28, x23, ror #26
    eor  x14, x29, x14, ror #60
    eor  x1, x30, x1, ror #60
    bic  x26, x16, x4, ror #61
    bic  x27, x8, x16, ror #54
    bic  x28, x21, x8
    bic  x29, x12, x21, ror #24
    bic  x30, x4, x12, ror #53
    eor  x12, x26, x12, ror #50
    eor  x4, x27, x4, ror #51
    eor  x16, x28, x16, ror #54
    eor  x8, x29, x8, ror #24
    eor  x21, x30, x21, ror #13
    bic  x26, x10, x24, ror #37
    bic  x27, x2, x10, ror #46
    bic  x28, x20, x2, ror #48
    bic  x29, x6, x20, ror #45
    bic  x30, x24, x6, ror #16
    eor  x6, x26, x6, ror #53
    eor  x24, x27, x24, ror #19
    eor  x10, x28, x10, ror #30
    eor  x2, x29, x2, ror #29
    eor  x20, x30, x20, ror #61
    /* Round 20 */
    eor  x26, x25, x19, ror #11
    eor  x27, x17, x11, ror #48
    eor  x28, x9, x3, ror #29
    eor  x29, x22, x15, ror #5
    eor  x30, x13, x7, ror #27
    eor  x26, x26, x12, ror #34
    eor  x27, x27, x5, ror #24
    eor  x28, x28, x23, ror #16
    eor  x29, x29, x14, ror #40
    eor  x30, x30, x1, ror #53
    eor  x26, x26, x6, ror #8
    eor  x27, x27, x4, ror #29
    eor  x28, x28, x16, ror #11
    eor  x29, x29, x8, ror #17
    eor  x30, x30, x21, ror #31
    eor  x26, x26, x0, ror #16
    eor  x27, x27, x24, ror #11
    eor  x28, x28, x10, ror #9
    eor  x29, x29, x2, ror #58
    eor  x30, x30, x20, ror #45
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x25, x26, x25
    eor  x19, x26, x19, ror #11
    eor  x12, x26, x12, ror #34
    eor  x6, x26, x6, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x9, x26, x9, ror #18
    eor  x3, x26, x3, ror #47
    eor  x23, x26, x23, ror #34
    eor  x16, x26, x16, ror #29
    eor  x10, x26, x10, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x17, x26, x17, ror #15
    eor  x13, x29, x13, ror #61
    eor  x22, x30, x22, ror #34
    eor  x11, x26, x11, ror #63
    eor  x7, x29, x7, ror #24
    eor  x15, x30, x15, ror #39
    eor  x5, x26, x5, ror #39
    eor  x1, x29, x1, ror #50
    eor  x14, x30, x14, ror #10
    eor  x4, x26, x4, ror #44
    eor  x21, x29, x21, ror #28
    eor  x8, x30, x8, ror #51
    eor  x24, x26, x24, ror #26
    eor  x20, x29, x20, ror #42
    eor  x2, x30, x2, ror #28
    bic  x26, x23, x11, ror #48
    bic  x27, x8, x23, ror #24
    bic  x28, x20, x8, ror #23
    bic  x29, x0, x20, ror #53
    bic  x30, x11, x0, ror #44
    eor  x0, x26, x0, ror #28
    eor  x11, x27, x11, ror #8
    eor  x23, x28, x23, ror #47
    eor  x8, x29, x8, ror #12
    eor  x20, x30, x20, ror #33
    movz x26, #0x8081
    movk x26, #0x8000, lsl #16
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #50
    bic  x26, x19, x7, ror #50
    bic  x27, x4, x19, ror #42
    bic  x28, x10, x4, ror #1
    bic  x29, x22, x10, ror #13
    bic  x30, x7, x22, ror #22
    eor  x22, x26, x22, ror #8
    eor  x7, x27, x7, ror #28
    eor  x19, x28, x19, ror #43
    eor  x4, x29, x4, ror #14
    eor  x10, x30, x10, ror #35
    bic  x26, x14, x3, ror #1
    bic  x27, x21, x14, ror #13
    bic  x28, x6, x21, ror #13
    bic  x29, x17, x6, ror #47
    bic  x30, x3, x17, ror #54
    eor  x17, x26, x17, ror #55
    eor  x3, x27, x3, ror #14
    eor  x14, x28, x14, ror #26
    eor  x21, x29, x21, ror #60
    eor  x6, x30, x6, ror #37
    bic  x26, x5, x25, ror #38
    bic  x27, x16, x5, ror #54
    bic  x28, x2, x16, ror #23
    bic  x29, x13, x2, ror #1
    bic  x30, x25, x13, ror #12
    eor  x13, x26, x13, ror #50
    eor  x25, x27, x25, ror #28
    eor  x5, x28, x5, ror #13
    eor  x16, x29, x16, ror #24
    eor  x2, x30, x2, ror #13
    bic  x26, x1, x15, ror #14
    bic  x27, x12, x1, ror #5
    bic  x28, x24, x12, ror #25
    bic  x29, x9, x24, ror #45
    bic  x30, x15, x9, ror #39
    eor  x9, x26, x9, ror #53
    eor  x15, x27, x15, ror #19
    eor  x1, x28, x1, ror #30
    eor  x12, x29, x12, ror #6
    eor  x24, x30, x24, ror #20
    /* Round 21 */
    eor  x26, x22, x17, ror #11
    eor  x27, x11, x7, ror #7
    eor  x28, x23, x19, ror #29
    eor  x29, x8, x4, ror #5
    eor  x30, x20, x10, ror #27
    eor  x26, x26, x13, ror #57
    eor  x27, x27, x3, ror #47
    eor  x28, x28, x14, ror #57
    eor  x29, x29, x21, ror #63
    eor  x30, x30, x6, ror #53
    eor  x26, x26, x9, ror #31
    eor  x27, x27, x25, ror #52
    eor  x28, x28, x5, ror #52
    eor  x29, x29, x16, ror #40
    eor  x30, x30, x2, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x15, ror #11
    eor  x28, x28, x1, ror #9
    eor  x29, x29, x12, ror #17
    eor  x30, x30, x24, ror #22
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x22, x26, x22, ror #41
    eor  x17, x26, x17, ror #52
    eor  x13, x26, x13, ror #34
    eor  x9, x26, x9, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x23, x26, x23, ror #41
    eor  x19, x26, x19, ror #6
    eor  x14, x26, x14, ror #34
    eor  x5, x26, x5, ror #29
    eor  x1, x26, x1, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x11, x26, x11, ror #15
    eor  x20, x29, x20, ror #20
    eor  x8, x30, x8, ror #11
    eor  x7, x26, x7, ror #22
    eor  x10, x29, x10, ror #47
    eor  x4, x30, x4, ror #16
    eor  x3, x26, x3, ror #62
    eor  x6, x29, x6, ror #9
    eor  x21, x30, x21, ror #10
    eor  x25, x26, x25, ror #3
    eor  x2, x29, x2, ror #28
    eor  x16, x30, x16, ror #51
    eor  x15, x26, x15, ror #26
    eor  x24, x29, x24, ror #42
    eor  x12, x30, x12, ror #28
    bic  x26, x14, x7, ror #48
    bic  x27, x16, x14, ror #1
    bic  x28, x24, x16, ror #46
    bic  x29, x0, x24, ror #30
    bic  x30, x7, x0, ror #3
    eor  x0, x26, x0, ror #51
    eor  x7, x27, x7, ror #49
    eor  x14, x28, x14, ror #47
    eor  x16, x29, x16, ror #12
    eor  x24, x30, x24, ror #33
    movz x26, #0x8080
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #53
    bic  x26, x17, x10, ror #27
    bic  x27, x25, x17, ror #1
    bic  x28, x1, x25, ror #1
    bic  x29, x8, x1, ror #54
    bic  x30, x10, x8, ror #45
    eor  x8, x26, x8, ror #8
    eor  x10, x27, x10, ror #28
    eor  x17, x28, x17, ror #2
    eor  x25, x29, x25, ror #55
    eor  x1, x30, x1, ror #35
    bic  x26, x21, x19, ror #42
    bic  x27, x2, x21, ror #36
    bic  x28, x9, x2, ror #54
    bic  x29, x11, x9, ror #6
    bic  x30, x19, x11, ror #54
    eor  x11, x26, x11, ror #32
    eor  x19, x27, x19, ror #14
    eor  x21, x28, x21, ror #26
    eor  x2, x29, x2, ror #60
    eor  x9, x30, x9, ror #60
    bic  x26, x3, x22, ror #61
    bic  x27, x5, x3, ror #54
    bic  x28, x12, x5
    bic  x29, x20, x12, ror #24
    bic  x30, x22, x20, ror #53
    eor  x20, x26, x20, ror #50
    eor  x22, x27, x22, ror #51
    eor  x3, x28, x3, ror #54
    eor  x5, x29, x5, ror #24
    eor  x12, x30, x12, ror #13
    bic  x26, x6, x4, ror #37
    bic  x27, x13, x6, ror #46
    bic  x28, x15, x13, ror #48
    bic  x29, x23, x15, ror #45
    bic  x30, x4, x23, ror #16
    eor  x23, x26, x23, ror #53
    eor  x4, x27, x4, ror #19
    eor  x6, x28, x6, ror #30
    eor  x13, x29, x13, ror #29
    eor  x15, x30, x15, ror #61
    /* Round 22 */
    eor  x26, x8, x11, ror #11
    eor  x27, x7, x10, ror #48
    eor  x28, x14, x17, ror #29
    eor  x29, x16, x25, ror #5
    eor  x30, x24, x1, ror #27
    eor  x26, x26, x20, ror #34
    eor  x27, x27, x19, ror #24
    eor  x28, x28, x21, ror #16
    eor  x29, x29, x2, ror #40
    eor  x30, x30, x9, ror #53
    eor  x26, x26, x23, ror #8
    eor  x27, x27, x22, ror #29
    eor  x28, x28, x3, ror #11
    eor  x29, x29, x5, ror #17
    eor  x30, x30, x12, ror #31
    eor  x26, x26, x0, ror #16
    eor  x27, x27, x4, ror #11
    eor  x28, x28, x6, ror #9
    eor  x29, x29, x13, ror #58
    eor  x30, x30, x15, ror #45
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #14
    eor  x0, x26, x0, ror #16
    eor  x8, x26, x8
    eor  x11, x26, x11, ror #11
    eor  x20, x26, x20, ror #34
    eor  x23, x26, x23, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x14, x26, x14, ror #18
    eor  x17, x26, x17, ror #47
    eor  x21, x26, x21, ror #34
    eor  x3, x26, x3, ror #29
    eor  x6, x26, x6, ror #27
    eor  x26, x27, x28, ror #32
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x7, x26, x7, ror #15
    eor  x24, x29, x24, ror #61
    eor  x16, x30, x16, ror #34
    eor  x10, x26, x10, ror #63
    eor  x1, x29, x1, ror #24
    eor  x25, x30, x25, ror #39
    eor  x19, x26, x19, ror #39
    eor  x9, x29, x9, ror #50
    eor  x2, x30, x2, ror #10
    eor  x22, x26, x22, ror #44
    eor  x12, x29, x12, ror #28
    eor  x5, x30, x5, ror #51
    eor  x4, x26, x4, ror #26
    eor  x15, x29, x15, ror #42
    eor  x13, x30, x13, ror #28
    bic  x26, x21, x10, ror #48
    bic  x27, x5, x21, ror #24
    bic  x28, x15, x5, ror #23
    bic  x29, x0, x15, ror #53
    bic  x30, x10, x0, ror #44
    eor  x0, x26, x0, ror #28
    eor  x10, x27, x10, ror #8
    eor  x21, x28, x21, ror #47
    eor  x5, x29, x5, ror #12
    eor  x15, x30, x15, ror #33
    movz x26, #0x1
    movk x26, #0x8000, lsl #16
    eor  x0, x0, x26, ror #33
    bic  x26, x11, x1, ror #50
    bic  x27, x22, x11, ror #42
    bic  x28, x6, x22, ror #1
    bic  x29, x16, x6, ror #13
    bic  x30, x1, x16, ror #22
    eor  x16, x26, x16, ror #8
    eor  x1, x27, x1, ror #28
    eor  x11, x28, x11, ror #43
    eor  x22, x29, x22, ror #14
    eor  x6, x30, x6, ror #35
    bic  x26, x2, x17, ror #1
    bic  x27, x12, x2, ror #13
    bic  x28, x23, x12, ror #13
    bic  x29, x7, x23, ror #47
    bic  x30, x17, x7, ror #54
    eor  x7, x26, x7, ror #55
    eor  x17, x27, x17, ror #14
    eor  x2, x28, x2, ror #26
    eor  x12, x29, x12, ror #60
    eor  x23, x30, x23, ror #37
    bic  x26, x19, x8, ror #38
    bic  x27, x3, x19, ror #54
    bic  x28, x13, x3, ror #23
    bic  x29, x24, x13, ror #1
    bic  x30, x8, x24, ror #12
    eor  x24, x26, x24, ror #50
    eor  x8, x27, x8, ror #28
    eor  x19, x28, x19, ror #13
    eor  x3, x29, x3, ror #24
    eor  x13, x30, x13, ror #13
    bic  x26, x9, x25, ror #14
    bic  x27, x20, x9, ror #5
    bic  x28, x4, x20, ror #25
    bic  x29, x14, x4, ror #45
    bic  x30, x25, x14, ror #39
    eor  x14, x26, x14, ror #53
    eor  x25, x27, x25, ror #19
    eor  x9, x28, x9, ror #30
    eor  x20, x29, x20, ror #6
    eor  x4, x30, x4, ror #20
    /* Round 23 */
    eor  x26, x16, x7, ror #11
    eor  x27, x10, x1, ror #7
    eor  x28, x21, x11, ror #29
    eor  x29, x5, x22, ror #5
    eor  x30, x15, x6, ror #27
    eor  x26, x26, x24, ror #57
    eor  x27, x27, x17, ror #47
    eor  x28, x28, x2, ror #57
    eor  x29, x29, x12, ror #63
    eor  x30, x30, x23, ror #53
    eor  x26, x26, x14, ror #31
    eor  x27, x27, x8, ror #52
    eor  x28, x28, x19, ror #52
    eor  x29, x29, x3, ror #40
    eor  x30, x30, x13, ror #8
    eor  x26, x26, x0, ror #39
    eor  x27, x27, x25, ror #11
    eor  x28, x28, x9, ror #9
    eor  x29, x29, x20, ror #17
    eor  x30, x30, x4, ror #22
    str  x26, [sp, #96]
    eor  x26, x30, x27, ror #55
    eor  x0, x26, x0, ror #16
    eor  x16, x26, x16, ror #41
    eor  x7, x26, x7, ror #52
    eor  x24, x26, x24, ror #34
    eor  x14, x26, x14, ror #8
    eor  x26, x27, x29, ror #51
    ldr  x27, [sp, #96]
    eor  x21, x26, x21, ror #41
    eor  x11, x26, x11, ror #6
    eor  x2, x26, x2, ror #34
    eor  x19, x26, x19, ror #29
    eor  x9, x26, x9, ror #50
    eor  x26, x27, x28, ror #55
    eor  x29, x29, x27, ror #60
    eor  x30, x28, x30, ror #30
    eor  x10, x26, x10, ror #15
    eor  x15, x29, x15, ror #20
    eor  x5, x30, x5, ror #11
    eor  x1, x26, x1, ror #22
    eor  x6, x29, x6, ror #47
    eor  x22, x30, x22, ror #16
    eor  x17, x26, x17, ror #62
    eor  x23, x29, x23, ror #9
    eor  x12, x30, x12, ror #10
    eor  x8, x26, x8, ror #3
    eor  x13, x29, x13, ror #28
    eor  x3, x30, x3, ror #51
    eor  x25, x26, x25, ror #26
    eor  x4, x29, x4, ror #42
    eor  x20, x30, x20, ror #28
    bic  x26, x2, x1, ror #48
    bic  x27, x3, x2, ror #1
    bic  x28, x4, x3, ror #46
    bic  x29, x0, x4, ror #30
    bic  x30, x1, x0, ror #3
    eor  x0, x26, x0, ror #51
    eor  x1, x27, x1, ror #49
    eor  x2, x28, x2, ror #47
    eor  x3, x29, x3, ror #12
    eor  x4, x30, x4, ror #33
    movz x26, #0x8008
    movk x26, #0x8000, lsl #16
    movk x26, #0x8000, lsl #48
    eor  x0, x0, x26, ror #36
    bic  x26, x7, x6, ror #27
    bic  x27, x8, x7, ror #1
    bic  x28, x9, x8, ror #1
    bic  x29, x5, x9, ror #54
    bic  x30, x6, x5, ror #45
    eor  x5, x26, x5, ror #8
    eor  x6, x27, x6, ror #28
    eor  x7, x28, x7, ror #2
    eor  x8, x29, x8, ror #55
    eor  x9, x30, x9, ror #35
    bic  x26, x12, x11, ror #42
    bic  x27, x13, x12, ror #36
    bic  x28, x14, x13, ror #54
    bic  x29, x10, x14, ror #6
    bic  x30, x11, x10, ror #54
    eor  x10, x26, x10, ror #32
    eor  x11, x27, x11, ror #14
    eor  x12, x28, x12, ror #26
    eor  x13, x29, x13, ror #60
    eor  x14, x30, x14, ror #60
    bic  x26, x17, x16, ror #61
    bic  x27, x19, x17, ror #54
    bic  x28, x20, x19
    bic  x29, x15, x20, ror #24
    bic  x30, x16, x15, ror #53
    eor  x15, x26, x15, ror #50
    eor  x16, x27, x16, ror #51
    eor  x17, x28, x17, ror #54
    eor  x19, x29, x19, ror #24
    eor  x20, x30, x20, ror #13
    bic  x26, x23, x22, ror #37
    bic  x27, x24, x23, ror #46
    bic  x28, x25, x24, ror #48
    bic  x29, x21, x25, ror #45
    bic  x30, x22, x21, ror #16
    eor  x21, x26, x21, ror #53
    eor  x22, x27, x22, ror #19
    eor  x23, x28, x23, ror #30
    eor  x24, x29, x24, ror #29
    eor  x25, x30, x25, ror #61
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
    ldr  x26, [sp, #168]
    cbz  x26, .Lx1_store_state
    cmp  x26, #3
    b.eq .Lx1_oneshot_squeeze
    b.hi .Lx1_oneshot_tail
    ldr  x27, [sp, #120]
    subs x27, x27, #1
    str  x27, [sp, #120]
    b.ne .Lx1_absorb_blk
    cmp  x26, #1
    b.eq .Lx1_store_state
    ldr  x28, [sp, #136]
    str  x28, [sp, #112]
    mov  x26, #3
    str  x26, [sp, #168]
    b    .Lx1_absorb_blk

.Lx1_oneshot_squeeze:
    ldr  x27, [sp, #144]
    cbz  x27, .Lx1_oneshot_tail
    ldr  x30, [sp, #104]
    ldr  w29, [sp, #128]
    cmp  w29, #136
    b.eq .Lx1_sq_s136
    b.lo .Lx1_sq_s72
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
    str  x21, [x30, #160]
    b    .Lx1_sq_adv
.Lx1_sq_s136:
    stp  x0, x1, [x30, #0]
    stp  x2, x3, [x30, #16]
    stp  x4, x5, [x30, #32]
    stp  x6, x7, [x30, #48]
    stp  x8, x9, [x30, #64]
    stp  x10, x11, [x30, #80]
    stp  x12, x13, [x30, #96]
    stp  x14, x15, [x30, #112]
    str  x16, [x30, #128]
    b    .Lx1_sq_adv
.Lx1_sq_s72:
    stp  x0, x1, [x30, #0]
    stp  x2, x3, [x30, #16]
    stp  x4, x5, [x30, #32]
    stp  x6, x7, [x30, #48]
    str  x8, [x30, #64]
.Lx1_sq_adv:
    add  x30, x30, w29, uxtw
    str  x30, [sp, #104]
    subs x27, x27, #1
    str  x27, [sp, #144]
    b.ne .Lx1_perm
    ldr  x28, [sp, #160]
    cbz  x28, .Lx1_done_wipe
    mov  x26, #4
    str  x26, [sp, #168]
    b    .Lx1_perm

.Lx1_oneshot_tail:
    ldr  x28, [sp, #160]
    cbz  x28, .Lx1_done_wipe
    cmp  x28, #2
    b.hi .Lx1_tail_full
    ldr  x30, [sp, #104]
    stp  x0, x1, [x30, #0]
    stp  x2, x3, [x30, #16]
    b.lo .Lx1_done_wipe
    stp  x4, x5, [x30, #32]
    stp  x6, x7, [x30, #48]
    b    .Lx1_done_wipe

.Lx1_tail_full:
    ldr  x30, [sp, #152]
    ldr  w29, [sp, #128]
    cmp  w29, #136
    b.eq .Lx1_tf_s136
    b.lo .Lx1_tf_s72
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
    str  x21, [x30, #160]
    b    .Lx1_done_wipe
.Lx1_tf_s136:
    stp  x0, x1, [x30, #0]
    stp  x2, x3, [x30, #16]
    stp  x4, x5, [x30, #32]
    stp  x6, x7, [x30, #48]
    stp  x8, x9, [x30, #64]
    stp  x10, x11, [x30, #80]
    stp  x12, x13, [x30, #96]
    stp  x14, x15, [x30, #112]
    str  x16, [x30, #128]
    b    .Lx1_done_wipe
.Lx1_tf_s72:
    stp  x0, x1, [x30, #0]
    stp  x2, x3, [x30, #16]
    stp  x4, x5, [x30, #32]
    stp  x6, x7, [x30, #48]
    str  x8, [x30, #64]
    b    .Lx1_done_wipe

.Lx1_store_state:
    ldr  x30, [sp, #104]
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

.Lx1_done_wipe:
    stp  xzr, xzr, [sp, #96]
    stp  xzr, xzr, [sp, #112]
    stp  xzr, xzr, [sp, #128]
    stp  xzr, xzr, [sp, #144]
    stp  xzr, xzr, [sp, #160]
    ldp  x29, x30, [sp, #80]
    ldp  x27, x28, [sp, #64]
    ldp  x25, x26, [sp, #48]
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp], #176
    hint #29
    ret
TURKEY_ASM_END turkey_keccak_oneshot_arm64

TURKEY_ASM_NOTES
