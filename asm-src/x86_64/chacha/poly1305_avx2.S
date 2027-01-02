/*
 * poly1305_avx2.S - Poly1305 in radix 2^26 with AVX2, 8 blocks per iteration
 * (MIT OR Apache-2.0).
 *
 * Exports:
 *   turkey_poly1305_blocks_avx2_asm(const turkey_poly_avx2_args_t *a)
 *
 * Lane order, from in-lane vpunpcklqdq/vpunpckhqdq: the 4 qword lanes hold blocks
 * [b0, b2, b1, b3] and fold_tbl holds powers [r^4, r^2, r^3, r^1].
 *
 * Register map:
 *   ymm0..4   : ha0..4 (4-way accumulator A, radix 2^26)
 *   ymm5..9   : hb0..4 (4-way accumulator B, radix 2^26)
 *   ymm10..14 : product limbs d0..4 / message limbs m0..4
 *   ymm15     : scratch / mask26
 *   r10       : b_out[5], r11: data, rdx: nchunks4
 *   rcx       : r8_tbl, r8: r4_tbl, r9: fold_tbl
 *
 * The stack holds only the Win64 xmm6..xmm15 saves (160 B), wiped before return.
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
.p2align 5
.L_mask26_v:
    .quad 0x03ffffff, 0x03ffffff, 0x03ffffff, 0x03ffffff
.L_hibit24_v:
    .quad 0x01000000, 0x01000000, 0x01000000, 0x01000000

/*
 * Load 4 x 16 B blocks at ptr into m0..m4 (lanes [b0, b2, b1, b3]).
 * Uses ymm14, ymm15 as temps (clobbers ymm14, ymm15).
 */
.macro LOAD4_INIT ptr, m0, m1, m2, m3, m4
    vmovdqu      0(\ptr), %ymm15
    vmovdqu     32(\ptr), %ymm14
    vpunpcklqdq %ymm14, %ymm15, %ymm\m0
    vpunpckhqdq %ymm14, %ymm15, %ymm14
    vpsrlq      $26, %ymm\m0, %ymm\m1
    vpsrlq      $52, %ymm\m0, %ymm\m2
    vpand       .L_mask26_v(%rip), %ymm\m0, %ymm\m0
    vpand       .L_mask26_v(%rip), %ymm\m1, %ymm\m1
    vpsllq      $12, %ymm14, %ymm15
    vpor        %ymm15, %ymm\m2, %ymm\m2
    vpand       .L_mask26_v(%rip), %ymm\m2, %ymm\m2
    vpsrlq      $14, %ymm14, %ymm\m3
    vpand       .L_mask26_v(%rip), %ymm\m3, %ymm\m3
    vpsrlq      $40, %ymm14, %ymm\m4
    vpor        .L_hibit24_v(%rip), %ymm\m4, %ymm\m4
.endm

/* Load 4 x 16 B blocks at ptr and add into h0..h4 (clobbers ymm10..15). */
.macro LOAD4_ADD ptr, h0, h1, h2, h3, h4
    vmovdqu      0(\ptr), %ymm15
    vmovdqu     32(\ptr), %ymm14
    vpunpcklqdq %ymm14, %ymm15, %ymm10
    vpunpckhqdq %ymm14, %ymm15, %ymm14
    vpsrlq      $26, %ymm10, %ymm11
    vpsrlq      $52, %ymm10, %ymm12
    vpand       .L_mask26_v(%rip), %ymm10, %ymm10
    vpaddq      %ymm10, %ymm\h0, %ymm\h0
    vpand       .L_mask26_v(%rip), %ymm11, %ymm11
    vpaddq      %ymm11, %ymm\h1, %ymm\h1
    vpsllq      $12, %ymm14, %ymm15
    vpor        %ymm15, %ymm12, %ymm12
    vpand       .L_mask26_v(%rip), %ymm12, %ymm12
    vpaddq      %ymm12, %ymm\h2, %ymm\h2
    vpsrlq      $14, %ymm14, %ymm13
    vpand       .L_mask26_v(%rip), %ymm13, %ymm13
    vpaddq      %ymm13, %ymm\h3, %ymm\h3
    vpsrlq      $40, %ymm14, %ymm14
    vpor        .L_hibit24_v(%rip), %ymm14, %ymm14
    vpaddq      %ymm14, %ymm\h4, %ymm\h4
.endm

/* 4-way radix-2^26 multiply: ymm10..14 = (h0..h4) * tbl (r0..4 at 0..128, s1..4 at 160..256). */
.macro MUL_R26_4WAY h0, h1, h2, h3, h4, tbl
    vpmuludq   0(\tbl), %ymm\h0, %ymm10; vpmuludq  32(\tbl), %ymm\h0, %ymm11
    vpmuludq  64(\tbl), %ymm\h0, %ymm12; vpmuludq  96(\tbl), %ymm\h0, %ymm13
    vpmuludq 128(\tbl), %ymm\h0, %ymm14

    vpmuludq 256(\tbl), %ymm\h1, %ymm15; vpaddq %ymm15, %ymm10, %ymm10
    vpmuludq   0(\tbl), %ymm\h1, %ymm15; vpaddq %ymm15, %ymm11, %ymm11
    vpmuludq  32(\tbl), %ymm\h1, %ymm15; vpaddq %ymm15, %ymm12, %ymm12
    vpmuludq  64(\tbl), %ymm\h1, %ymm15; vpaddq %ymm15, %ymm13, %ymm13
    vpmuludq  96(\tbl), %ymm\h1, %ymm15; vpaddq %ymm15, %ymm14, %ymm14

    vpmuludq 224(\tbl), %ymm\h2, %ymm15; vpaddq %ymm15, %ymm10, %ymm10
    vpmuludq 256(\tbl), %ymm\h2, %ymm15; vpaddq %ymm15, %ymm11, %ymm11
    vpmuludq   0(\tbl), %ymm\h2, %ymm15; vpaddq %ymm15, %ymm12, %ymm12
    vpmuludq  32(\tbl), %ymm\h2, %ymm15; vpaddq %ymm15, %ymm13, %ymm13
    vpmuludq  64(\tbl), %ymm\h2, %ymm15; vpaddq %ymm15, %ymm14, %ymm14

    vpmuludq 192(\tbl), %ymm\h3, %ymm15; vpaddq %ymm15, %ymm10, %ymm10
    vpmuludq 224(\tbl), %ymm\h3, %ymm15; vpaddq %ymm15, %ymm11, %ymm11
    vpmuludq 256(\tbl), %ymm\h3, %ymm15; vpaddq %ymm15, %ymm12, %ymm12
    vpmuludq   0(\tbl), %ymm\h3, %ymm15; vpaddq %ymm15, %ymm13, %ymm13
    vpmuludq  32(\tbl), %ymm\h3, %ymm15; vpaddq %ymm15, %ymm14, %ymm14

    vpmuludq 160(\tbl), %ymm\h4, %ymm15; vpaddq %ymm15, %ymm10, %ymm10
    vpmuludq 192(\tbl), %ymm\h4, %ymm15; vpaddq %ymm15, %ymm11, %ymm11
    vpmuludq 224(\tbl), %ymm\h4, %ymm15; vpaddq %ymm15, %ymm12, %ymm12
    vpmuludq 256(\tbl), %ymm\h4, %ymm15; vpaddq %ymm15, %ymm13, %ymm13
    vpmuludq   0(\tbl), %ymm\h4, %ymm15; vpaddq %ymm15, %ymm14, %ymm14
.endm

/* Parallel carry propagation: ymm10..14 -> h0..h4 (< 2^26 + 320). */
.macro CARRY_R26_EXACT h0, h1, h2, h3, h4
    vmovdqa .L_mask26_v(%rip), %ymm15
    /* Stage 1: d0 -> d1 and d3 -> d4 in parallel. */
    vpsrlq  $26, %ymm10, %ymm\h0; vpand %ymm15, %ymm10, %ymm10
    vpsrlq  $26, %ymm13, %ymm\h3; vpand %ymm15, %ymm13, %ymm13
    vpaddq  %ymm\h0, %ymm11, %ymm11
    vpaddq  %ymm\h3, %ymm14, %ymm14
    /* Stage 2: d1 -> d2 and d4 -> d0 (+5*c4) in parallel. */
    vpsrlq  $26, %ymm11, %ymm\h1; vpand %ymm15, %ymm11, %ymm11
    vpsrlq  $26, %ymm14, %ymm\h4; vpand %ymm15, %ymm14, %ymm14
    vpaddq  %ymm\h1, %ymm12, %ymm12
    vpsllq  $2, %ymm\h4, %ymm\h0; vpaddq %ymm\h4, %ymm\h0, %ymm\h0
    vpaddq  %ymm\h0, %ymm10, %ymm10
    /* Stage 3: d2 -> d3 and d0 -> d1 in parallel. */
    vpsrlq  $26, %ymm12, %ymm\h0; vpand %ymm15, %ymm12, %ymm\h2
    vpaddq  %ymm\h0, %ymm13, %ymm13
    vpsrlq  $26, %ymm10, %ymm\h1; vpand %ymm15, %ymm10, %ymm\h0
    vpaddq  %ymm\h1, %ymm11, %ymm\h1
    /* Stage 4: small carry d3 -> h4 (c3' < 64). */
    vpsrlq  $26, %ymm13, %ymm\h4; vpand %ymm15, %ymm13, %ymm\h3
    vpaddq  %ymm\h4, %ymm14, %ymm\h4
.endm

/* Horizontal sum of 4 qwords in ymm\src -> store at off(\dst) (clobbers xmm\tmp). */
.macro HSUM4_STORE src, tmp, dst, off
    vextracti128 $1, %ymm\src, %xmm\tmp
    vpaddq  %xmm\tmp, %xmm\src, %xmm\tmp
    vpshufd $0xee, %xmm\tmp, %xmm\src
    vpaddq  %xmm\src, %xmm\tmp, %xmm\tmp
    vmovq   %xmm\tmp, \off(\dst)
.endm

/*
 * void turkey_poly1305_blocks_avx2_asm(const turkey_poly_avx2_args_t *a)
 * Struct offsets:
 *   +0: b_out[5], +8: init_h[5], +16: data, +24: nchunks4 (>=1),
 *   +32: r4_tbl, +40: r8_tbl, +48: fold_tbl
 */
FUNC_BEGIN(turkey_poly1305_blocks_avx2_asm)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    movq     0(ARG1), %r10          /* b_out    */
    movq     8(ARG1), %rax          /* init_h   */
    movq    16(ARG1), %r11          /* data     */
    movq    24(ARG1), %rdx          /* nchunks4 */
    movq    32(ARG1), %r8           /* r4_tbl   */
    movq    48(ARG1), %r9           /* fold_tbl */
    movq    40(ARG1), %rcx          /* r8_tbl   */

    /* Load first 4 blocks into ha (ymm0..4) and inject init_h[0..4] into lane 0. */
    LOAD4_INIT %r11, 0, 1, 2, 3, 4
    vmovq    0(%rax), %xmm10; vpaddq %ymm10, %ymm0, %ymm0
    vmovq    8(%rax), %xmm11; vpaddq %ymm11, %ymm1, %ymm1
    vmovq   16(%rax), %xmm12; vpaddq %ymm12, %ymm2, %ymm2
    vmovq   24(%rax), %xmm13; vpaddq %ymm13, %ymm3, %ymm3
    vmovq   32(%rax), %xmm14; vpaddq %ymm14, %ymm4, %ymm4
    addq    $64, %r11
    decq    %rdx
    jz      .L_p2_fold

    /* nchunks4 >= 2: 8-way dual accumulator (ha=ymm0..4, hb=ymm5..9). */
    LOAD4_INIT %r11, 5, 6, 7, 8, 9
    addq    $64, %r11
    decq    %rdx
    cmpq    $2, %rdx
    jb      .L_p2_combine

.p2align 5
.L_p2_loop8:
    MUL_R26_4WAY 0, 1, 2, 3, 4, %rcx
    CARRY_R26_EXACT 0, 1, 2, 3, 4
    LOAD4_ADD %r11, 0, 1, 2, 3, 4

    leaq    64(%r11), %rax
    MUL_R26_4WAY 5, 6, 7, 8, 9, %rcx
    CARRY_R26_EXACT 5, 6, 7, 8, 9
    LOAD4_ADD %rax, 5, 6, 7, 8, 9

    addq    $128, %r11
    subq    $2, %rdx
    cmpq    $2, %rdx
    jae     .L_p2_loop8

.L_p2_combine:
    /* ha = carry(ha * r^4) + hb */
    MUL_R26_4WAY 0, 1, 2, 3, 4, %r8
    CARRY_R26_EXACT 0, 1, 2, 3, 4
    vpaddq  %ymm5, %ymm0, %ymm0
    vpaddq  %ymm6, %ymm1, %ymm1
    vpaddq  %ymm7, %ymm2, %ymm2
    vpaddq  %ymm8, %ymm3, %ymm3
    vpaddq  %ymm9, %ymm4, %ymm4

    /* Optional odd trailing 4-block chunk. */
    testq   %rdx, %rdx
    jz      .L_p2_fold
    MUL_R26_4WAY 0, 1, 2, 3, 4, %r8
    CARRY_R26_EXACT 0, 1, 2, 3, 4
    LOAD4_ADD %r11, 0, 1, 2, 3, 4

.L_p2_fold:
    MUL_R26_4WAY 0, 1, 2, 3, 4, %r9
    HSUM4_STORE 10, 15, %r10,  0
    HSUM4_STORE 11, 15, %r10,  8
    HSUM4_STORE 12, 15, %r10, 16
    HSUM4_STORE 13, 15, %r10, 24
    HSUM4_STORE 14, 15, %r10, 32

#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    vpxor   %ymm0, %ymm0, %ymm0
    vmovdqu %ymm0,   0(%rsp)
    vmovdqu %ymm0,  32(%rsp)
    vmovdqu %ymm0,  64(%rsp)
    vmovdqu %ymm0,  96(%rsp)
    vmovdqu %ymm0, 128(%rsp)
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_poly1305_blocks_avx2_asm)

NOTE_GNU_STACK
