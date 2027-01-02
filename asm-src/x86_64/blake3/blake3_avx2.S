/*
 * blake3_avx2.S - BLAKE3 compression and hashing of chunks and parents with AVX2
 * (MIT OR Apache-2.0).
 *
 * Secrets on the stack, all wiped before return:
 *   - 1-way XMM (compress, compress_blocks, 1 chunk, 1 parent): none; no vzeroupper needed.
 *   - 2-way YMM (2 chunks, 2 parents): none.
 *   - 4-way, 2 interleaved YMM states: 192B for 3..4 chunks (mB2..3 + cvA/cvB),
 *     64B for 3..4 parents (mB2..3).
 *   - 8-way YMM (5 or more chunks, 5 or more parents): 640B (m[0..15] + 4 swap slots).
 *
 * Register map (horizontal, 1-way XMM / 2-way YMM):
 *   v0..v3         : working rows r0..r3
 *   v4..v7         : scheduled message rows m0..m3
 *   v8..v9         : running cv0, cv1; v10 = IV; v11 = base row3
 *   v12, v13       : ROT16, ROT8 masks; v14, v15 = scratch
 *
 * Register map (horizontal, 4-way):
 *   ymm0..ymm3     : state A rows; ymm4..ymm7 : state B rows
 *   ymm8..ymm11    : message A; ymm14..ymm15 + 0/32(%rsp) : message B
 *   ymm12..ymm13   : shift and schedule scratch
 *
 * Register map (vertical, 8-way):
 *   ymm0..ymm7     : cv[0..7] between blocks, working state v[0..7] in rounds
 *   ymm8..ymm11    : working state v[8..11] (and transpose scratch)
 *   ymm12..ymm13   : active pair (v12,v13) or (v14,v15)
 *   ymm14..ymm15   : shift temporaries
 *   %r11, %r12     : disp8 bases for m[0..7], m[8..15]; %r13 = spills/meta base
 */

#include "x86_asm_abi.inc"

#if ABI_WIN64
#define FRAME_X1    168
#define XMM_OFF_X1    0
#define FRAME_Y2    256
#define XMM_OFF_Y2   64
#define FRAME_Y4    448
#define XMM_OFF_Y4  288
#define FRAME_Y8    960
#define XMM_OFF_Y8  768
#else
#define FRAME_Y2     64
#define FRAME_Y4    288
#define FRAME_Y8    768
#endif

/* Horizontal G on 1-way XMM or 2-way YMM (v12=ROT16, v13=ROT8, v14=temp). */
.macro B3_HG_AVX2 reg, mx, my
    vpaddd      \mx, %\reg\()0, %\reg\()0
    vpaddd      %\reg\()1, %\reg\()0, %\reg\()0
    vpxor       %\reg\()0, %\reg\()3, %\reg\()3
    vpshufb     %\reg\()12, %\reg\()3, %\reg\()3
    vpaddd      %\reg\()3, %\reg\()2, %\reg\()2
    vpxor       %\reg\()2, %\reg\()1, %\reg\()1
    vpsrld      $12, %\reg\()1, %\reg\()14
    vpslld      $20, %\reg\()1, %\reg\()1
    vpxor       %\reg\()14, %\reg\()1, %\reg\()1
    vpaddd      \my, %\reg\()0, %\reg\()0
    vpaddd      %\reg\()1, %\reg\()0, %\reg\()0
    vpxor       %\reg\()0, %\reg\()3, %\reg\()3
    vpshufb     %\reg\()13, %\reg\()3, %\reg\()3
    vpaddd      %\reg\()3, %\reg\()2, %\reg\()2
    vpxor       %\reg\()2, %\reg\()1, %\reg\()1
    vpsrld      $7, %\reg\()1, %\reg\()14
    vpslld      $25, %\reg\()1, %\reg\()1
    vpxor       %\reg\()14, %\reg\()1, %\reg\()1
.endm

.macro B3_HROUND_AVX2 reg, do_sched
    B3_HG_AVX2  \reg, %\reg\()4, %\reg\()5
    vpshufd     $0x93, %\reg\()0, %\reg\()0
    vpshufd     $0x4E, %\reg\()3, %\reg\()3
    vpshufd     $0x39, %\reg\()2, %\reg\()2
    B3_HG_AVX2  \reg, %\reg\()6, %\reg\()7
    vpshufd     $0x39, %\reg\()0, %\reg\()0
    vpshufd     $0x4E, %\reg\()3, %\reg\()3
    vpshufd     $0x93, %\reg\()2, %\reg\()2
.if \do_sched
    vshufps     $0xD6, %\reg\()5, %\reg\()4, %\reg\()14
    vpshufd     $0x0F, %\reg\()4, %\reg\()4
    vshufps     $0xFA, %\reg\()7, %\reg\()6, %\reg\()15
    vpblendd    $0xAA, %\reg\()15, %\reg\()4, %\reg\()4
    vpunpcklqdq %\reg\()5, %\reg\()7, %\reg\()15
    vpblendd    $0x88, %\reg\()6, %\reg\()15, %\reg\()15
    vpunpckhdq  %\reg\()7, %\reg\()5, %\reg\()7
    vpunpckldq  %\reg\()7, %\reg\()6, %\reg\()7
    vmovdqa     %\reg\()4, %\reg\()5
    vpshufd     $0x39, %\reg\()14, %\reg\()4
    vpshufd     $0x78, %\reg\()15, %\reg\()6
    vpshufd     $0x1E, %\reg\()7, %\reg\()7
.endif
.endm

/* Schedule raw block rows in v4..v7 and run all 7 horizontal rounds. */
.macro B3_H7ROUNDS_AVX2 reg
    vshufps     $0x88, %\reg\()5, %\reg\()4, %\reg\()14
    vshufps     $0xDD, %\reg\()5, %\reg\()4, %\reg\()5
    vmovdqa     %\reg\()14, %\reg\()4
    vshufps     $0x88, %\reg\()7, %\reg\()6, %\reg\()14
    vshufps     $0xDD, %\reg\()7, %\reg\()6, %\reg\()7
    vpshufd     $0x93, %\reg\()14, %\reg\()6
    vpshufd     $0x93, %\reg\()7, %\reg\()7
    B3_HROUND_AVX2 \reg, 1
    B3_HROUND_AVX2 \reg, 1
    B3_HROUND_AVX2 \reg, 1
    B3_HROUND_AVX2 \reg, 1
    B3_HROUND_AVX2 \reg, 1
    B3_HROUND_AVX2 \reg, 1
    B3_HROUND_AVX2 \reg, 0
.endm

/* 4-way 2xYMM interleaved horizontal round (mA in ymm8..11, mB in ymm14..15 + 0/32(%rsp)). */
.macro B3_Y4_ROUND_AVX2 do_sched
    vpaddd      %ymm8,  %ymm0, %ymm0
    vpaddd      %ymm14, %ymm4, %ymm4
    vpaddd      %ymm1,  %ymm0, %ymm0
    vpaddd      %ymm5,  %ymm4, %ymm4
    vpxor       %ymm0,  %ymm3, %ymm3
    vpxor       %ymm4,  %ymm7, %ymm7
    vpshufb     .L_b3_rot16(%rip), %ymm3, %ymm3
    vpshufb     .L_b3_rot16(%rip), %ymm7, %ymm7
    vpaddd      %ymm9,  %ymm0, %ymm0
    vpaddd      %ymm15, %ymm4, %ymm4
    vpaddd      %ymm3,  %ymm2, %ymm2
    vpaddd      %ymm7,  %ymm6, %ymm6
    vpxor       %ymm2,  %ymm1, %ymm1
    vpxor       %ymm6,  %ymm5, %ymm5
    vpsrld      $12, %ymm1, %ymm12
    vpslld      $20, %ymm1, %ymm1
    vpsrld      $12, %ymm5, %ymm13
    vpslld      $20, %ymm5, %ymm5
    vpxor       %ymm12, %ymm1, %ymm1
    vpxor       %ymm13, %ymm5, %ymm5
    vpaddd      %ymm1,  %ymm0, %ymm0
    vpaddd      %ymm5,  %ymm4, %ymm4
    vpxor       %ymm0,  %ymm3, %ymm3
    vpxor       %ymm4,  %ymm7, %ymm7
    vpshufb     .L_b3_rot8(%rip), %ymm3, %ymm3
    vpshufb     .L_b3_rot8(%rip), %ymm7, %ymm7
    vpaddd      %ymm3,  %ymm2, %ymm2
    vpaddd      %ymm7,  %ymm6, %ymm6
    vpxor       %ymm2,  %ymm1, %ymm1
    vpxor       %ymm6,  %ymm5, %ymm5
    vpsrld      $7, %ymm1, %ymm12
    vpslld      $25, %ymm1, %ymm1
    vpsrld      $7, %ymm5, %ymm13
    vpslld      $25, %ymm5, %ymm5
    vpxor       %ymm12, %ymm1, %ymm1
    vpxor       %ymm13, %ymm5, %ymm5
    vpshufd     $0x93, %ymm0, %ymm0
    vpshufd     $0x4E, %ymm3, %ymm3
    vpshufd     $0x39, %ymm2, %ymm2
    vpshufd     $0x93, %ymm4, %ymm4
    vpshufd     $0x4E, %ymm7, %ymm7
    vpshufd     $0x39, %ymm6, %ymm6

    vpaddd      %ymm10,  %ymm0, %ymm0
    vpaddd      0(%rsp), %ymm4, %ymm4
    vpaddd      %ymm1,   %ymm0, %ymm0
    vpaddd      %ymm5,   %ymm4, %ymm4
    vpxor       %ymm0,   %ymm3, %ymm3
    vpxor       %ymm4,   %ymm7, %ymm7
    vpshufb     .L_b3_rot16(%rip), %ymm3, %ymm3
    vpshufb     .L_b3_rot16(%rip), %ymm7, %ymm7
    vpaddd      %ymm11,   %ymm0, %ymm0
    vpaddd      32(%rsp), %ymm4, %ymm4
    vpaddd      %ymm3,    %ymm2, %ymm2
    vpaddd      %ymm7,    %ymm6, %ymm6
    vpxor       %ymm2,    %ymm1, %ymm1
    vpxor       %ymm6,    %ymm5, %ymm5
    vpsrld      $12, %ymm1, %ymm12
    vpslld      $20, %ymm1, %ymm1
    vpsrld      $12, %ymm5, %ymm13
    vpslld      $20, %ymm5, %ymm5
    vpxor       %ymm12, %ymm1, %ymm1
    vpxor       %ymm13, %ymm5, %ymm5
    vpaddd      %ymm1,  %ymm0, %ymm0
    vpaddd      %ymm5,  %ymm4, %ymm4
    vpxor       %ymm0,  %ymm3, %ymm3
    vpxor       %ymm4,  %ymm7, %ymm7
.if \do_sched
    vshufps     $0xD6, %ymm9, %ymm8, %ymm12
    vpshufb     .L_b3_rot8(%rip), %ymm3, %ymm3
    vpshufd     $0x0F, %ymm8, %ymm8
    vpshufb     .L_b3_rot8(%rip), %ymm7, %ymm7
    vshufps     $0xFA, %ymm11, %ymm10, %ymm13
    vpaddd      %ymm3, %ymm2, %ymm2
    vpblendd    $0xAA, %ymm13, %ymm8, %ymm8
    vpaddd      %ymm7, %ymm6, %ymm6
    vpunpcklqdq %ymm9, %ymm11, %ymm13
    vpxor       %ymm2, %ymm1, %ymm1
    vpblendd    $0x88, %ymm10, %ymm13, %ymm13
    vpxor       %ymm6, %ymm5, %ymm5
    vpunpckhdq  %ymm11, %ymm9, %ymm11
    vpunpckldq  %ymm11, %ymm10, %ymm11
    vmovdqa     %ymm8, %ymm9
    vpshufd     $0x39, %ymm12, %ymm8
    vpshufd     $0x78, %ymm13, %ymm10
    vpshufd     $0x1E, %ymm11, %ymm11

    vpsrld      $7, %ymm1, %ymm12
    vpslld      $25, %ymm1, %ymm1
    vpsrld      $7, %ymm5, %ymm13
    vpslld      $25, %ymm5, %ymm5
    vpxor       %ymm12, %ymm1, %ymm1
    vpxor       %ymm13, %ymm5, %ymm5

    vshufps     $0xD6, %ymm15, %ymm14, %ymm12
    vpshufd     $0x39, %ymm0, %ymm0
    vpshufd     $0x0F, %ymm14, %ymm14
    vpshufd     $0x4E, %ymm3, %ymm3
    vmovdqa     0(%rsp), %ymm13
    vpshufd     $0x93, %ymm2, %ymm2
    vshufps     $0xFA, 32(%rsp), %ymm13, %ymm13
    vpshufd     $0x39, %ymm4, %ymm4
    vpblendd    $0xAA, %ymm13, %ymm14, %ymm14
    vpshufd     $0x4E, %ymm7, %ymm7
    vmovdqa     32(%rsp), %ymm13
    vpshufd     $0x93, %ymm6, %ymm6
    vpunpcklqdq %ymm15, %ymm13, %ymm13
    vpblendd    $0x88, 0(%rsp), %ymm13, %ymm13
    vpshufd     $0x78, %ymm13, %ymm13
    vpunpckhdq  32(%rsp), %ymm15, %ymm15
    vmovdqa     %ymm13, 32(%rsp)
    vmovdqa     0(%rsp), %ymm13
    vpunpckldq  %ymm15, %ymm13, %ymm15
    vpshufd     $0x1E, %ymm15, %ymm15
    vmovdqa     32(%rsp), %ymm13
    vmovdqa     %ymm15, 32(%rsp)
    vmovdqa     %ymm13, 0(%rsp)
    vmovdqa     %ymm14, %ymm15
    vpshufd     $0x39, %ymm12, %ymm14
.else
    vpshufb     .L_b3_rot8(%rip), %ymm3, %ymm3
    vpshufb     .L_b3_rot8(%rip), %ymm7, %ymm7
    vpaddd      %ymm3, %ymm2, %ymm2
    vpaddd      %ymm7, %ymm6, %ymm6
    vpxor       %ymm2, %ymm1, %ymm1
    vpxor       %ymm6, %ymm5, %ymm5
    vpsrld      $7, %ymm1, %ymm12
    vpslld      $25, %ymm1, %ymm1
    vpsrld      $7, %ymm5, %ymm13
    vpslld      $25, %ymm5, %ymm5
    vpxor       %ymm12, %ymm1, %ymm1
    vpxor       %ymm13, %ymm5, %ymm5
    vpshufd     $0x39, %ymm0, %ymm0
    vpshufd     $0x4E, %ymm3, %ymm3
    vpshufd     $0x93, %ymm2, %ymm2
    vpshufd     $0x39, %ymm4, %ymm4
    vpshufd     $0x4E, %ymm7, %ymm7
    vpshufd     $0x93, %ymm6, %ymm6
.endif
.endm

/* 8-way YMM vertical 2-column G pair (m0..7 at disp8(%r11), m8..15 at disp8(%r12)). */
.macro B3_Y8_GPAIR a0,b0,c0,d0, mx0,my0, a1,b1,c1,d1, mx1,my1
    vpaddd      \mx0, %ymm\a0, %ymm\a0
    vpaddd      \mx1, %ymm\a1, %ymm\a1
    vpaddd      %ymm\b0, %ymm\a0, %ymm\a0
    vpaddd      %ymm\b1, %ymm\a1, %ymm\a1
    vpxor       %ymm\a0, %ymm\d0, %ymm\d0
    vpxor       %ymm\a1, %ymm\d1, %ymm\d1
    vpshufb     .L_b3_rot16(%rip), %ymm\d0, %ymm\d0
    vpshufb     .L_b3_rot16(%rip), %ymm\d1, %ymm\d1
    vpaddd      \my0, %ymm\a0, %ymm\a0
    vpaddd      \my1, %ymm\a1, %ymm\a1
    vpaddd      %ymm\d0, %ymm\c0, %ymm\c0
    vpaddd      %ymm\d1, %ymm\c1, %ymm\c1
    vpxor       %ymm\c0, %ymm\b0, %ymm\b0
    vpxor       %ymm\c1, %ymm\b1, %ymm\b1
    vpsrld      $12, %ymm\b0, %ymm14
    vpslld      $20, %ymm\b0, %ymm\b0
    vpsrld      $12, %ymm\b1, %ymm15
    vpslld      $20, %ymm\b1, %ymm\b1
    vpxor       %ymm14, %ymm\b0, %ymm\b0
    vpxor       %ymm15, %ymm\b1, %ymm\b1
    vpaddd      %ymm\b0, %ymm\a0, %ymm\a0
    vpaddd      %ymm\b1, %ymm\a1, %ymm\a1
    vpxor       %ymm\a0, %ymm\d0, %ymm\d0
    vpxor       %ymm\a1, %ymm\d1, %ymm\d1
    vpshufb     .L_b3_rot8(%rip), %ymm\d0, %ymm\d0
    vpshufb     .L_b3_rot8(%rip), %ymm\d1, %ymm\d1
    vpaddd      %ymm\d0, %ymm\c0, %ymm\c0
    vpaddd      %ymm\d1, %ymm\c1, %ymm\c1
    vpxor       %ymm\c0, %ymm\b0, %ymm\b0
    vpxor       %ymm\c1, %ymm\b1, %ymm\b1
    vpsrld      $7, %ymm\b0, %ymm14
    vpslld      $25, %ymm\b0, %ymm\b0
    vpsrld      $7, %ymm\b1, %ymm15
    vpslld      $25, %ymm\b1, %ymm\b1
    vpxor       %ymm14, %ymm\b0, %ymm\b0
    vpxor       %ymm15, %ymm\b1, %ymm\b1
.endm

/* One 8-way vertical round (2 pair swaps, disp8 memory operands). */
.macro B3_Y8_ROUND m0,m1,m2,m3,m4,m5,m6,m7, m8,m9,m10,m11,m12,m13,m14,m15
    B3_Y8_GPAIR 0,4,8,12,  \m0,\m1,   1,5,9,13,  \m2,\m3
    vmovdqa     %ymm12,  -64(%r13)
    vmovdqa     %ymm13,  -32(%r13)
    vmovdqa     -128(%r13), %ymm12
    vmovdqa      -96(%r13), %ymm13
    B3_Y8_GPAIR 2,6,10,12, \m4,\m5,   3,7,11,13, \m6,\m7
    B3_Y8_GPAIR 0,5,10,13, \m8,\m9,   3,4,9,12,  \m14,\m15
    vmovdqa     %ymm12, -128(%r13)
    vmovdqa     %ymm13,  -96(%r13)
    vmovdqa      -64(%r13), %ymm12
    vmovdqa      -32(%r13), %ymm13
    B3_Y8_GPAIR 1,6,11,12, \m10,\m11, 2,7,8,13,  \m12,\m13
.endm

/* All 7 vertical 8-way rounds + final CV fold directly into ymm0..ymm7. */
.macro B3_Y8_7ROUNDS
    B3_Y8_ROUND -128(%r11),-96(%r11),-64(%r11),-32(%r11), 0(%r11),32(%r11),64(%r11),96(%r11), \
                -128(%r12),-96(%r12),-64(%r12),-32(%r12), 0(%r12),32(%r12),64(%r12),96(%r12)
    B3_Y8_ROUND  -64(%r11), 64(%r11),-32(%r11),-64(%r12),96(%r11),-128(%r11),0(%r11),32(%r12), \
                 -96(%r11),-32(%r12),  0(%r12), 32(%r11),-96(%r12), 64(%r12),96(%r12),-128(%r12)
    B3_Y8_ROUND  -32(%r11),  0(%r11),-64(%r12),  0(%r12),32(%r12),-64(%r11),96(%r11), 64(%r12), \
                  64(%r11), 32(%r11),-96(%r12),-128(%r11),-32(%r12),96(%r12),-128(%r12),-96(%r11)
    B3_Y8_ROUND  -64(%r12), 96(%r11),  0(%r12),-96(%r12),64(%r12),-32(%r11),32(%r12), 96(%r12), \
                   0(%r11),-128(%r11),-32(%r12),-64(%r11),32(%r11),-128(%r12),-96(%r11),64(%r11)
    B3_Y8_ROUND    0(%r12), 32(%r12),-96(%r12),-32(%r12),96(%r12),-64(%r12),64(%r12),-128(%r12), \
                  96(%r11),-64(%r11), 32(%r11),-32(%r11),-128(%r11),-96(%r11),64(%r11), 0(%r11)
    B3_Y8_ROUND  -96(%r12), 64(%r12),-32(%r12), 32(%r11),-128(%r12),0(%r12),96(%r12),-96(%r11), \
                  32(%r12),-32(%r11),-128(%r11),-64(%r12),-64(%r11),64(%r11),0(%r11), 96(%r11)
    B3_Y8_ROUND  -32(%r12), 96(%r12), 32(%r11),-128(%r11),-96(%r11),-96(%r12),-128(%r12),64(%r11), \
                  64(%r12),-64(%r12),-64(%r11),  0(%r12),-32(%r11), 0(%r11),96(%r11), 32(%r12)
    vpxor       %ymm8,  %ymm0, %ymm0
    vpxor       %ymm9,  %ymm1, %ymm1
    vpxor       %ymm10, %ymm2, %ymm2
    vpxor       %ymm11, %ymm3, %ymm3
    vpxor       %ymm12, %ymm4, %ymm4
    vpxor       %ymm13, %ymm5, %ymm5
    vpxor       -128(%r13), %ymm6, %ymm6
    vpxor        -96(%r13), %ymm7, %ymm7
.endm

/* 8-register transpose in ymm8..ymm15 (keeps cv[0..7] in ymm0..ymm7). */
.macro B3_TRANSPOSE_Y8_AVX2 base, p5, p6, p7, stride, off, d0,d1,d2,d3
    vmovdqu     (0*\stride + \off)(\base), %xmm8
    vinserti128 $1, (4*\stride + \off)(\base), %ymm8, %ymm8
    vmovdqu     (1*\stride + \off)(\base), %xmm9
    vinserti128 $1, \off(\p5), %ymm9, %ymm9
    vmovdqu     (2*\stride + \off)(\base), %xmm10
    vinserti128 $1, \off(\p6), %ymm10, %ymm10
    vmovdqu     (3*\stride + \off)(\base), %xmm11
    vinserti128 $1, \off(\p7), %ymm11, %ymm11
    vpunpckldq  %ymm9,  %ymm8,  %ymm12
    vpunpckhdq  %ymm9,  %ymm8,  %ymm13
    vpunpckldq  %ymm11, %ymm10, %ymm14
    vpunpckhdq  %ymm11, %ymm10, %ymm15
    vpunpcklqdq %ymm14, %ymm12, %ymm8
    vpunpckhqdq %ymm14, %ymm12, %ymm9
    vpunpcklqdq %ymm15, %ymm13, %ymm10
    vpunpckhqdq %ymm15, %ymm13, %ymm11
    vmovdqa     %ymm8,  \d0
    vmovdqa     %ymm9,  \d1
    vmovdqa     %ymm10, \d2
    vmovdqa     %ymm11, \d3
.endm

/* Store 5..8 transposed CVs from ymm0..ymm7 into dst (cnt_reg >= 5). */
.macro B3_STORE_CV_Y8_AVX2 dst, cnt_reg, lbl
    vpunpckldq  %ymm1, %ymm0, %ymm8
    vpunpckhdq  %ymm1, %ymm0, %ymm9
    vpunpckldq  %ymm3, %ymm2, %ymm10
    vpunpckhdq  %ymm3, %ymm2, %ymm11
    vpunpcklqdq %ymm10, %ymm8,  %ymm12
    vpunpckhqdq %ymm10, %ymm8,  %ymm13
    vpunpcklqdq %ymm11, %ymm9,  %ymm14
    vpunpckhqdq %ymm11, %ymm9,  %ymm15

    vpunpckldq  %ymm5, %ymm4, %ymm8
    vpunpckhdq  %ymm5, %ymm4, %ymm9
    vpunpckldq  %ymm7, %ymm6, %ymm10
    vpunpckhdq  %ymm7, %ymm6, %ymm11
    vpunpcklqdq %ymm10, %ymm8,  %ymm0
    vpunpckhqdq %ymm10, %ymm8,  %ymm1
    vpunpcklqdq %ymm11, %ymm9,  %ymm2
    vpunpckhqdq %ymm11, %ymm9,  %ymm3

    vmovdqu     %xmm12,   0(\dst)
    vmovdqu     %xmm0,   16(\dst)
    vmovdqu     %xmm13,  32(\dst)
    vmovdqu     %xmm1,   48(\dst)
    vmovdqu     %xmm14,  64(\dst)
    vmovdqu     %xmm2,   80(\dst)
    vmovdqu     %xmm15,  96(\dst)
    vmovdqu     %xmm3,  112(\dst)
    vextracti128 $1, %ymm12, 128(\dst)
    vextracti128 $1, %ymm0,  144(\dst)
    cmpq        $6, \cnt_reg
    jb          \lbl
    vextracti128 $1, %ymm13, 160(\dst)
    vextracti128 $1, %ymm1,  176(\dst)
    cmpq        $7, \cnt_reg
    jb          \lbl
    vextracti128 $1, %ymm14, 192(\dst)
    vextracti128 $1, %ymm2,  208(\dst)
    cmpq        $8, \cnt_reg
    jb          \lbl
    vextracti128 $1, %ymm15, 224(\dst)
    vextracti128 $1, %ymm3,  240(\dst)
\lbl:
.endm

RODATA_SECTION
.p2align 6
.L_b3_iv:
    .long 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
.L_b3_64:
    .long 64
.L_b3_signbit:
    .long 0x80000000
.p2align 5
.L_b3_seq8:
    .long 0, 1, 2, 3, 4, 5, 6, 7
.p2align 5
.L_b3_rot16:
    .byte 2, 3, 0, 1,  6, 7, 4, 5,  10, 11, 8, 9,  14, 15, 12, 13
    .byte 2, 3, 0, 1,  6, 7, 4, 5,  10, 11, 8, 9,  14, 15, 12, 13
.p2align 5
.L_b3_rot8:
    .byte 1, 2, 3, 0,  5, 6, 7, 4,  9, 10, 11, 8,  13, 14, 15, 12
    .byte 1, 2, 3, 0,  5, 6, 7, 4,  9, 10, 11, 8,  13, 14, 15, 12

/*
 * void turkey_blake3_compress_avx2(
 *     uint32_t out[16], const uint32_t cv[8], const uint8_t block[64],
 *     uint64_t counter, uint32_t block_len, uint32_t flags)
 */
FUNC_BEGIN(turkey_blake3_compress_avx2)
#if ABI_WIN64
    movl        40(%rsp), %r10d
    movl        48(%rsp), %r11d
    subq        $FRAME_X1, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_X1
#else
    movl        %r8d, %r10d
    movl        %r9d, %r11d
#endif
    vmovdqu      0(ARG2), %xmm8
    vmovdqu     16(ARG2), %xmm9
    vmovdqa     %xmm8, %xmm0
    vmovdqa     %xmm9, %xmm1
    vmovdqa     .L_b3_iv(%rip), %xmm2
    vmovq       ARG4, %xmm3
    vpinsrd     $2, %r10d, %xmm3, %xmm3
    vpinsrd     $3, %r11d, %xmm3, %xmm3
    vmovdqa     .L_b3_rot16(%rip), %xmm12
    vmovdqa     .L_b3_rot8(%rip),  %xmm13

    vmovdqu      0(ARG3), %xmm4
    vmovdqu     16(ARG3), %xmm5
    vmovdqu     32(ARG3), %xmm6
    vmovdqu     48(ARG3), %xmm7

    B3_H7ROUNDS_AVX2 xmm

    vpxor       %xmm2, %xmm0, %xmm0
    vpxor       %xmm3, %xmm1, %xmm1
    vpxor       %xmm8, %xmm2, %xmm2
    vpxor       %xmm9, %xmm3, %xmm3
    vmovdqu     %xmm0,  0(ARG1)
    vmovdqu     %xmm1, 16(ARG1)
    vmovdqu     %xmm2, 32(ARG1)
    vmovdqu     %xmm3, 48(ARG1)
#if ABI_WIN64
    RESTORE_XMMS_WIN64 XMM_OFF_X1
    WIPE_XMMS_WIN64 XMM_OFF_X1
    addq        $FRAME_X1, %rsp
#endif
    ret
FUNC_END(turkey_blake3_compress_avx2)

/*
 * void turkey_blake3_compress_blocks_avx2(
 *     uint32_t cv[8], const uint8_t *blocks, size_t num_blocks,
 *     uint64_t counter, uint32_t flags, uint32_t start_flag, uint32_t end_flag)
 */
FUNC_BEGIN(turkey_blake3_compress_blocks_avx2)
    testq       ARG3, ARG3
    jz          .L_cb2_ret
#if ABI_WIN64
    movl        40(%rsp), %r10d
    movl        48(%rsp), %r11d
    movl        56(%rsp), %eax
    pushq       %rdi
    pushq       %rsi
    subq        $FRAME_X1, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_X1
    movq        %rcx, %rdi
    movq        %rdx, %rsi
    movq        %r8,  %rdx
    movq        %r9,  %rcx
    movl        %r10d, %r8d
    movl        %r11d, %r9d
    movl        %eax,  %r10d
#else
    movl        8(%rsp), %r10d
#endif
    vmovdqu      0(%rdi), %xmm8
    vmovdqu     16(%rdi), %xmm9
    vmovdqa     .L_b3_iv(%rip), %xmm10
    vmovdqa     .L_b3_rot16(%rip), %xmm12
    vmovdqa     .L_b3_rot8(%rip),  %xmm13
    vmovq       %rcx, %xmm11
    movl        $64, %eax
    vpinsrd     $2, %eax, %xmm11, %xmm11

    xorl        %eax, %eax
    leaq        -1(%rdx), %r11

.p2align 5
.L_cb2_blk:
    movl        %r8d, %ecx
    movl        %ecx, %edx
    orl         %r9d, %edx
    testq       %rax, %rax
    cmoveq      %rdx, %rcx
    movl        %ecx, %edx
    orl         %r10d, %edx
    cmpq        %r11, %rax
    cmoveq      %rdx, %rcx

    vpinsrd     $3, %ecx, %xmm11, %xmm3
    vmovdqa     %xmm8,  %xmm0
    vmovdqa     %xmm9,  %xmm1
    vmovdqa     %xmm10, %xmm2
    vmovdqu      0(%rsi), %xmm4
    vmovdqu     16(%rsi), %xmm5
    vmovdqu     32(%rsi), %xmm6
    vmovdqu     48(%rsi), %xmm7

    B3_H7ROUNDS_AVX2 xmm

    vpxor       %xmm2, %xmm0, %xmm8
    vpxor       %xmm3, %xmm1, %xmm9
    addq        $64, %rsi
    incq        %rax
    cmpq        %r11, %rax
    jbe         .L_cb2_blk

    vmovdqu     %xmm8,  0(%rdi)
    vmovdqu     %xmm9, 16(%rdi)
#if ABI_WIN64
    RESTORE_XMMS_WIN64 XMM_OFF_X1
    WIPE_XMMS_WIN64 XMM_OFF_X1
    addq        $FRAME_X1, %rsp
    popq        %rsi
    popq        %rdi
#endif
.L_cb2_ret:
    ret
FUNC_END(turkey_blake3_compress_blocks_avx2)

/*
 * void turkey_blake3_hash_chunks_avx2(
 *     uint32_t *out_cvs, const uint8_t *chunks, size_t num_chunks,
 *     const uint32_t key[8], uint64_t start_counter, uint32_t flags)
 */
FUNC_BEGIN(turkey_blake3_hash_chunks_avx2)
    testq       ARG3, ARG3
    jz          .L_hc2_ret

    pushq       %rbp
    movq        %rsp, %rbp
    pushq       %rbx
    pushq       %r12
    pushq       %r13
    pushq       %r14
    pushq       %r15
#if ABI_WIN64
    pushq       %rdi
    pushq       %rsi
    movq        %rcx, %rdi              /* out_cvs */
    movq        %rdx, %rsi              /* chunks */
    movq        %r8,  %rdx              /* num_chunks */
    movq        %r9,  %rcx              /* key */
    movq        48(%rbp), %r8           /* start_counter */
    movl        56(%rbp), %r9d          /* flags */
#endif
    cmpq        $5, %rdx
    jb          .L_hc2_small

    /* 5 or more chunks: 8-way YMM loop (cv[0..7] stay in ymm0..7) */
    andq        $-32, %rsp
    subq        $FRAME_Y8, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_Y8

    movq        %rdi, 728(%rsp)         /* out_cvs */
    movq        %rsi, 736(%rsp)         /* chunks */
    movq        %rdx, %r14              /* num_chunks */
    movq        %rcx, %r15              /* key */
    movq        %r8,  744(%rsp)         /* start_counter */

    leaq        128(%rsp), %r11         /* disp8 base for m[0..7] */
    leaq        384(%rsp), %r12         /* disp8 base for m[8..15] */
    leaq        640(%rsp), %r13         /* -128..-32 spills, 0..63 clo/chi, 64..72 flags */

    movl        %r9d, %eax
    orl         $1, %eax
    movl        %eax, 64(%r13)
    movl        %r9d, 68(%r13)
    movl        %r9d, %eax
    orl         $2, %eax
    movl        %eax, 72(%r13)

.p2align 5
.L_hc2_y8_batch:
    movq        744(%rsp), %r8
    vmovd       %r8d, %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpaddd      .L_b3_seq8(%rip), %ymm0, %ymm1
    vmovdqa     %ymm1, 0(%r13)
    vpbroadcastd .L_b3_signbit(%rip), %ymm2
    vpxor       %ymm2, %ymm0, %ymm0
    vpxor       %ymm2, %ymm1, %ymm1
    vpcmpgtd    %ymm1, %ymm0, %ymm0
    movq        %r8, %rax
    shrq        $32, %rax
    vmovd       %eax, %xmm3
    vpbroadcastd %xmm3, %ymm3
    vpsubd      %ymm0, %ymm3, %ymm3
    vmovdqa     %ymm3, 32(%r13)

    movq        736(%rsp), %rcx         /* rcx = chunks */
    movq        $8, %rax
    cmpq        %rax, %r14
    cmovbq      %r14, %rax              /* take = min(r14, 8) */
    movq        %rax, 80(%r13)

    leaq        5120(%rcx), %rdi
    cmpq        $6, %rax
    cmovbq      %rcx, %rdi
    leaq        6144(%rcx), %rsi
    cmpq        $7, %rax
    cmovbq      %rcx, %rsi
    leaq        7168(%rcx), %rdx
    cmpq        $8, %rax
    cmovbq      %rcx, %rdx

    vpbroadcastd  0(%r15), %ymm0
    vpbroadcastd  4(%r15), %ymm1
    vpbroadcastd  8(%r15), %ymm2
    vpbroadcastd 12(%r15), %ymm3
    vpbroadcastd 16(%r15), %ymm4
    vpbroadcastd 20(%r15), %ymm5
    vpbroadcastd 24(%r15), %ymm6
    vpbroadcastd 28(%r15), %ymm7
    xorl        %ebx, %ebx

.p2align 5
.L_hc2_y8_blk:
    leaq        (%rcx,%rbx), %rax
    leaq        (%rdi,%rbx), %r8
    leaq        (%rsi,%rbx), %r9
    leaq        (%rdx,%rbx), %r10
    B3_TRANSPOSE_Y8_AVX2 %rax,%r8,%r9,%r10, 1024,  0, -128(%r11),-96(%r11),-64(%r11),-32(%r11)
    B3_TRANSPOSE_Y8_AVX2 %rax,%r8,%r9,%r10, 1024, 16,    0(%r11), 32(%r11), 64(%r11), 96(%r11)
    B3_TRANSPOSE_Y8_AVX2 %rax,%r8,%r9,%r10, 1024, 32, -128(%r12),-96(%r12),-64(%r12),-32(%r12)
    B3_TRANSPOSE_Y8_AVX2 %rax,%r8,%r9,%r10, 1024, 48,    0(%r12), 32(%r12), 64(%r12), 96(%r12)

    leaq        68(%r13), %r9
    leaq        64(%r13), %r10
    testl       %ebx, %ebx
    cmoveq      %r10, %r9
    leaq        72(%r13), %r10
    cmpl        $960, %ebx
    cmoveq      %r10, %r9

    vpbroadcastd (.L_b3_iv +  0)(%rip), %ymm8
    vpbroadcastd (.L_b3_iv +  4)(%rip), %ymm9
    vpbroadcastd (.L_b3_iv +  8)(%rip), %ymm10
    vpbroadcastd (.L_b3_iv + 12)(%rip), %ymm11
    vmovdqa      0(%r13), %ymm12
    vmovdqa     32(%r13), %ymm13
    vpbroadcastd .L_b3_64(%rip), %ymm14
    vmovdqa     %ymm14, -128(%r13)
    vpbroadcastd (%r9), %ymm15
    vmovdqa     %ymm15,  -96(%r13)

    B3_Y8_7ROUNDS

    addl        $64, %ebx
    cmpl        $1024, %ebx
    jne         .L_hc2_y8_blk

    movq        728(%rsp), %rax         /* out_cvs */
    movq        80(%r13), %r9           /* take */
    B3_STORE_CV_Y8_AVX2 %rax, %r9, .L_hc2_y8_stored

    movq        %r9, %rax
    shlq        $5, %rax
    addq        %rax, 728(%rsp)
    movq        %r9, %rax
    shlq        $10, %rax
    addq        %rax, 736(%rsp)
    addq        %r9, 744(%rsp)
    subq        %r9, %r14
    cmpq        $5, %r14
    jae         .L_hc2_y8_batch

    /* Wipe m[0..15] and the 4 spill slots, 640B (0..639(%rsp)). */
    vpxor       %ymm0, %ymm0, %ymm0
    movq        %rsp, %rax
    leaq        640(%rsp), %rbx
.L_hc2_y8_wipe:
    vmovdqa     %ymm0,  0(%rax)
    vmovdqa     %ymm0, 32(%rax)
    vmovdqa     %ymm0, 64(%rax)
    vmovdqa     %ymm0, 96(%rax)
    addq        $128, %rax
    cmpq        %rbx, %rax
    jne         .L_hc2_y8_wipe
    vzeroupper

    movq        728(%rsp), %rdi
    movq        736(%rsp), %rsi
    movq        %r14, %rdx
    movq        %r15, %rcx
    movq        744(%rsp), %r8
    movl        68(%r13), %r9d
    RESTORE_XMMS_WIN64 XMM_OFF_Y8
    WIPE_XMMS_WIN64 XMM_OFF_Y8
    addq        $FRAME_Y8, %rsp
    testq       %rdx, %rdx
    jz          .L_hc2_epilogue

    /* 1..4 chunks */
.L_hc2_small:
    cmpq        $3, %rdx
    jae         .L_hc2_y4
    cmpq        $2, %rdx
    je          .L_hc2_y2

    /* 1 chunk (XMM, no secrets on the stack, no vzeroupper). */
#if ABI_WIN64
    andq        $-16, %rsp
    subq        $160, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_X1
#endif
    vmovdqu      0(%rcx), %xmm8
    vmovdqu     16(%rcx), %xmm9
    vmovdqa     .L_b3_iv(%rip), %xmm10
    vmovdqa     .L_b3_rot16(%rip), %xmm12
    vmovdqa     .L_b3_rot8(%rip),  %xmm13
    vmovq       %r8, %xmm11
    movl        $64, %eax
    vpinsrd     $2, %eax, %xmm11, %xmm11
    xorl        %ebx, %ebx
.p2align 5
.L_hc2_x1_blk:
    movl        %r9d, %eax
    movl        %eax, %r10d
    orl         $1, %r10d
    testl       %ebx, %ebx
    cmovel      %r10d, %eax
    movl        %eax, %r10d
    orl         $2, %r10d
    cmpl        $960, %ebx
    cmovel      %r10d, %eax
    vpinsrd     $3, %eax, %xmm11, %xmm3
    vmovdqa     %xmm8,  %xmm0
    vmovdqa     %xmm9,  %xmm1
    vmovdqa     %xmm10, %xmm2
    vmovdqu      0(%rsi,%rbx), %xmm4
    vmovdqu     16(%rsi,%rbx), %xmm5
    vmovdqu     32(%rsi,%rbx), %xmm6
    vmovdqu     48(%rsi,%rbx), %xmm7
    B3_H7ROUNDS_AVX2 xmm
    vpxor       %xmm2, %xmm0, %xmm8
    vpxor       %xmm3, %xmm1, %xmm9
    addl        $64, %ebx
    cmpl        $1024, %ebx
    jne         .L_hc2_x1_blk
    vmovdqu     %xmm8,  0(%rdi)
    vmovdqu     %xmm9, 16(%rdi)
#if ABI_WIN64
    RESTORE_XMMS_WIN64 XMM_OFF_X1
    WIPE_XMMS_WIN64 XMM_OFF_X1
#endif
    jmp         .L_hc2_epilogue

    /* 2 chunks (YMM, no secrets on the stack). */
.p2align 5
.L_hc2_y2:
    andq        $-32, %rsp
    subq        $FRAME_Y2, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_Y2
    movq        %r8, 0(%rsp)
    movl        $64, 8(%rsp)
    movl        $0, 12(%rsp)
    leaq        1(%r8), %rax
    movq        %rax, 16(%rsp)
    movl        $64, 24(%rsp)
    movl        $0, 28(%rsp)
    vmovdqa     0(%rsp), %ymm11
    vbroadcasti128  0(%rcx), %ymm8
    vbroadcasti128 16(%rcx), %ymm9
    vbroadcasti128 .L_b3_iv(%rip), %ymm10
    vmovdqa     .L_b3_rot16(%rip), %ymm12
    vmovdqa     .L_b3_rot8(%rip),  %ymm13
    xorl        %ebx, %ebx
.p2align 5
.L_hc2_y2_blk:
    leaq        (%rsi,%rbx), %rax
    vmovdqu       0(%rax), %xmm4
    vinserti128 $1, 1024(%rax), %ymm4, %ymm4
    vmovdqu      16(%rax), %xmm5
    vinserti128 $1, 1040(%rax), %ymm5, %ymm5
    vmovdqu      32(%rax), %xmm6
    vinserti128 $1, 1056(%rax), %ymm6, %ymm6
    vmovdqu      48(%rax), %xmm7
    vinserti128 $1, 1072(%rax), %ymm7, %ymm7
    movl        %r9d, %r10d
    movl        %r9d, %r11d
    orl         $1, %r11d
    testl       %ebx, %ebx
    cmovel      %r11d, %r10d
    movl        %r10d, %r11d
    orl         $2, %r11d
    cmpl        $960, %ebx
    cmovel      %r11d, %r10d
    vmovd       %r10d, %xmm3
    vpbroadcastd %xmm3, %ymm3
    vpblendd    $0x88, %ymm3, %ymm11, %ymm3
    vmovdqa     %ymm8,  %ymm0
    vmovdqa     %ymm9,  %ymm1
    vmovdqa     %ymm10, %ymm2
    B3_H7ROUNDS_AVX2 ymm
    vpxor       %ymm2, %ymm0, %ymm8
    vpxor       %ymm3, %ymm1, %ymm9
    addl        $64, %ebx
    cmpl        $1024, %ebx
    jne         .L_hc2_y2_blk
    vmovdqu     %xmm8,  0(%rdi)
    vmovdqu     %xmm9, 16(%rdi)
    vextracti128 $1, %ymm8, 32(%rdi)
    vextracti128 $1, %ymm9, 48(%rdi)
    vzeroupper
    RESTORE_XMMS_WIN64 XMM_OFF_Y2
    WIPE_XMMS_WIN64 XMM_OFF_Y2
    jmp         .L_hc2_epilogue

    /* 3 or 4 chunks (2 interleaved YMM states, 192B of secrets on the stack, wiped). */
.p2align 5
.L_hc2_y4:
    andq        $-32, %rsp
    subq        $FRAME_Y4, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_Y4

    movq        %r8, 192(%rsp)
    movl        $64, 200(%rsp)
    movl        $0,  204(%rsp)
    leaq        1(%r8), %rax
    movq        %rax, 208(%rsp)
    movl        $64, 216(%rsp)
    movl        $0,  220(%rsp)
    leaq        2(%r8), %rax
    movq        %rax, 224(%rsp)
    movl        $64, 232(%rsp)
    movl        $0,  236(%rsp)
    leaq        3(%r8), %rax
    movq        %rax, 240(%rsp)
    movl        $64, 248(%rsp)
    movl        $0,  252(%rsp)

    vbroadcasti128  0(%rcx), %ymm0
    vmovdqa     %ymm0,  64(%rsp)
    vmovdqa     %ymm0, 128(%rsp)
    vbroadcasti128 16(%rcx), %ymm1
    vmovdqa     %ymm1,  96(%rsp)
    vmovdqa     %ymm1, 160(%rsp)

    movl        %r9d, %eax
    orl         $1, %eax
    movl        %eax, 256(%rsp)
    movl        %r9d, 260(%rsp)
    movl        %r9d, %eax
    orl         $2, %eax
    movl        %eax, 264(%rsp)

    leaq        3072(%rsi), %r12
    cmpq        $4, %rdx
    cmovbq      %rsi, %r12
    xorl        %ebx, %ebx

.p2align 5
.L_hc2_y4_blk:
    leaq        (%rsi,%rbx), %rax
    leaq        (%r12,%rbx), %rcx
    vmovdqu     2048(%rax), %xmm8
    vinserti128 $1,  0(%rcx), %ymm8, %ymm8
    vmovdqu     2064(%rax), %xmm9
    vinserti128 $1, 16(%rcx), %ymm9, %ymm9
    vmovdqu     2080(%rax), %xmm10
    vinserti128 $1, 32(%rcx), %ymm10, %ymm10
    vmovdqu     2096(%rax), %xmm11
    vinserti128 $1, 48(%rcx), %ymm11, %ymm11
    vshufps     $0x88, %ymm9,  %ymm8,  %ymm14
    vshufps     $0xDD, %ymm9,  %ymm8,  %ymm15
    vshufps     $0x88, %ymm11, %ymm10, %ymm12
    vshufps     $0xDD, %ymm11, %ymm10, %ymm13
    vpshufd     $0x93, %ymm12, %ymm12
    vmovdqa     %ymm12,  0(%rsp)
    vpshufd     $0x93, %ymm13, %ymm13
    vmovdqa     %ymm13, 32(%rsp)

    vmovdqu       0(%rax), %xmm8
    vinserti128 $1, 1024(%rax), %ymm8, %ymm8
    vmovdqu      16(%rax), %xmm9
    vinserti128 $1, 1040(%rax), %ymm9, %ymm9
    vmovdqu      32(%rax), %xmm10
    vinserti128 $1, 1056(%rax), %ymm10, %ymm10
    vmovdqu      48(%rax), %xmm11
    vinserti128 $1, 1072(%rax), %ymm11, %ymm11
    vshufps     $0x88, %ymm9,  %ymm8,  %ymm12
    vshufps     $0xDD, %ymm9,  %ymm8,  %ymm9
    vmovdqa     %ymm12, %ymm8
    vshufps     $0x88, %ymm11, %ymm10, %ymm12
    vshufps     $0xDD, %ymm11, %ymm10, %ymm11
    vpshufd     $0x93, %ymm12, %ymm10
    vpshufd     $0x93, %ymm11, %ymm11

    leaq        260(%rsp), %r9
    leaq        256(%rsp), %r10
    testl       %ebx, %ebx
    cmoveq      %r10, %r9
    leaq        264(%rsp), %r10
    cmpl        $960, %ebx
    cmoveq      %r10, %r9
    vpbroadcastd (%r9), %ymm12
    vmovdqa      64(%rsp), %ymm0
    vmovdqa      96(%rsp), %ymm1
    vbroadcasti128 .L_b3_iv(%rip), %ymm2
    vpblendd    $0x77, 192(%rsp), %ymm12, %ymm3
    vmovdqa     128(%rsp), %ymm4
    vmovdqa     160(%rsp), %ymm5
    vmovdqa     %ymm2, %ymm6
    vpblendd    $0x77, 224(%rsp), %ymm12, %ymm7

    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 0

    vpxor       %ymm2, %ymm0, %ymm0
    vmovdqa     %ymm0,  64(%rsp)
    vpxor       %ymm3, %ymm1, %ymm1
    vmovdqa     %ymm1,  96(%rsp)
    vpxor       %ymm6, %ymm4, %ymm4
    vmovdqa     %ymm4, 128(%rsp)
    vpxor       %ymm7, %ymm5, %ymm5
    vmovdqa     %ymm5, 160(%rsp)
    addl        $64, %ebx
    cmpl        $1024, %ebx
    jne         .L_hc2_y4_blk

    vmovdqu     %xmm0,  0(%rdi)
    vmovdqu     %xmm1, 16(%rdi)
    vextracti128 $1, %ymm0, 32(%rdi)
    vextracti128 $1, %ymm1, 48(%rdi)
    vmovdqu     %xmm4, 64(%rdi)
    vmovdqu     %xmm5, 80(%rdi)
    cmpq        $4, %rdx
    jb          .L_hc2_y4_wipe
    vextracti128 $1, %ymm4,  96(%rdi)
    vextracti128 $1, %ymm5, 112(%rdi)

.L_hc2_y4_wipe:
    /* Wipe mB2..3 + cvA/cvB, 192B (0..191(%rsp)). */
    vpxor       %ymm0, %ymm0, %ymm0
    vmovdqa     %ymm0,   0(%rsp)
    vmovdqa     %ymm0,  32(%rsp)
    vmovdqa     %ymm0,  64(%rsp)
    vmovdqa     %ymm0,  96(%rsp)
    vmovdqa     %ymm0, 128(%rsp)
    vmovdqa     %ymm0, 160(%rsp)
    vzeroupper
    RESTORE_XMMS_WIN64 XMM_OFF_Y4
    WIPE_XMMS_WIN64 XMM_OFF_Y4

.L_hc2_epilogue:
#if ABI_WIN64
    leaq        -56(%rbp), %rsp
    popq        %rsi
    popq        %rdi
#else
    leaq        -40(%rbp), %rsp
#endif
    popq        %r15
    popq        %r14
    popq        %r13
    popq        %r12
    popq        %rbx
    popq        %rbp
.L_hc2_ret:
    ret
FUNC_END(turkey_blake3_hash_chunks_avx2)

/*
 * void turkey_blake3_hash_parents_avx2(
 *     uint32_t *out_cvs, const uint32_t *child_cvs, size_t num_parents,
 *     const uint32_t key[8], uint32_t flags)
 */
FUNC_BEGIN(turkey_blake3_hash_parents_avx2)
    testq       ARG3, ARG3
    jz          .L_hp2_ret

    pushq       %rbp
    movq        %rsp, %rbp
    pushq       %rbx
    pushq       %r12
    pushq       %r13
    pushq       %r14
    pushq       %r15
#if ABI_WIN64
    pushq       %rdi
    pushq       %rsi
    movq        %rcx, %rdi
    movq        %rdx, %rsi
    movq        %r8,  %rdx
    movq        %r9,  %rcx
    movl        48(%rbp), %r8d
#endif
    orl         $4, %r8d                /* flags | BLAKE3_FLAG_PARENT */
    cmpq        $5, %rdx
    jb          .L_hp2_small

    andq        $-32, %rsp
    subq        $FRAME_Y8, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_Y8

    movq        %rdi, 728(%rsp)
    movq        %rsi, 736(%rsp)
    movq        %rdx, %r14
    movq        %rcx, %r15
    leaq        128(%rsp), %r11
    leaq        384(%rsp), %r12
    leaq        640(%rsp), %r13
    movl        %r8d, 68(%r13)

.p2align 5
.L_hp2_y8:
    movq        736(%rsp), %rcx
    movq        $8, %rax
    cmpq        %rax, %r14
    cmovbq      %r14, %rax
    movq        %rax, 80(%r13)
    leaq        320(%rcx), %rdi
    cmpq        $6, %rax
    cmovbq      %rcx, %rdi
    leaq        384(%rcx), %rsi
    cmpq        $7, %rax
    cmovbq      %rcx, %rsi
    leaq        448(%rcx), %rdx
    cmpq        $8, %rax
    cmovbq      %rcx, %rdx

    B3_TRANSPOSE_Y8_AVX2 %rcx,%rdi,%rsi,%rdx, 64,  0, -128(%r11),-96(%r11),-64(%r11),-32(%r11)
    B3_TRANSPOSE_Y8_AVX2 %rcx,%rdi,%rsi,%rdx, 64, 16,    0(%r11), 32(%r11), 64(%r11), 96(%r11)
    B3_TRANSPOSE_Y8_AVX2 %rcx,%rdi,%rsi,%rdx, 64, 32, -128(%r12),-96(%r12),-64(%r12),-32(%r12)
    B3_TRANSPOSE_Y8_AVX2 %rcx,%rdi,%rsi,%rdx, 64, 48,    0(%r12), 32(%r12), 64(%r12), 96(%r12)

    vpbroadcastd  0(%r15), %ymm0
    vpbroadcastd  4(%r15), %ymm1
    vpbroadcastd  8(%r15), %ymm2
    vpbroadcastd 12(%r15), %ymm3
    vpbroadcastd 16(%r15), %ymm4
    vpbroadcastd 20(%r15), %ymm5
    vpbroadcastd 24(%r15), %ymm6
    vpbroadcastd 28(%r15), %ymm7
    vpbroadcastd (.L_b3_iv +  0)(%rip), %ymm8
    vpbroadcastd (.L_b3_iv +  4)(%rip), %ymm9
    vpbroadcastd (.L_b3_iv +  8)(%rip), %ymm10
    vpbroadcastd (.L_b3_iv + 12)(%rip), %ymm11
    vpxor       %ymm12, %ymm12, %ymm12
    vpxor       %ymm13, %ymm13, %ymm13
    vpbroadcastd .L_b3_64(%rip), %ymm14
    vmovdqa     %ymm14, -128(%r13)
    vpbroadcastd 68(%r13), %ymm15
    vmovdqa     %ymm15,  -96(%r13)

    B3_Y8_7ROUNDS

    movq        728(%rsp), %rax
    movq        80(%r13), %r9
    B3_STORE_CV_Y8_AVX2 %rax, %r9, .L_hp2_y8_stored
    movq        %r9, %rax
    shlq        $5, %rax
    addq        %rax, 728(%rsp)
    movq        %r9, %rax
    shlq        $6, %rax
    addq        %rax, 736(%rsp)
    subq        %r9, %r14
    cmpq        $5, %r14
    jae         .L_hp2_y8

    vpxor       %ymm0, %ymm0, %ymm0
    movq        %rsp, %rax
    leaq        640(%rsp), %rbx
.L_hp2_y8_wipe:
    vmovdqa     %ymm0,  0(%rax)
    vmovdqa     %ymm0, 32(%rax)
    vmovdqa     %ymm0, 64(%rax)
    vmovdqa     %ymm0, 96(%rax)
    addq        $128, %rax
    cmpq        %rbx, %rax
    jne         .L_hp2_y8_wipe
    vzeroupper

    movq        728(%rsp), %rdi
    movq        736(%rsp), %rsi
    movq        %r14, %rdx
    movq        %r15, %rcx
    movl        68(%r13), %r8d
    RESTORE_XMMS_WIN64 XMM_OFF_Y8
    WIPE_XMMS_WIN64 XMM_OFF_Y8
    addq        $FRAME_Y8, %rsp
    testq       %rdx, %rdx
    jz          .L_hp2_epilogue

.L_hp2_small:
    cmpq        $3, %rdx
    jae         .L_hp2_y4
    cmpq        $2, %rdx
    je          .L_hp2_y2

    /* 1 parent (XMM, no secrets on the stack, no vzeroupper). */
#if ABI_WIN64
    andq        $-16, %rsp
    subq        $160, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_X1
#endif
    vmovdqu      0(%rcx), %xmm0
    vmovdqu     16(%rcx), %xmm1
    vmovdqa     .L_b3_iv(%rip), %xmm2
    vpxor       %xmm3, %xmm3, %xmm3
    movl        $64, %eax
    vpinsrd     $2, %eax, %xmm3, %xmm3
    vpinsrd     $3, %r8d, %xmm3, %xmm3
    vmovdqa     .L_b3_rot16(%rip), %xmm12
    vmovdqa     .L_b3_rot8(%rip),  %xmm13
    vmovdqu      0(%rsi), %xmm4
    vmovdqu     16(%rsi), %xmm5
    vmovdqu     32(%rsi), %xmm6
    vmovdqu     48(%rsi), %xmm7
    B3_H7ROUNDS_AVX2 xmm
    vpxor       %xmm2, %xmm0, %xmm0
    vpxor       %xmm3, %xmm1, %xmm1
    vmovdqu     %xmm0,  0(%rdi)
    vmovdqu     %xmm1, 16(%rdi)
#if ABI_WIN64
    RESTORE_XMMS_WIN64 XMM_OFF_X1
    WIPE_XMMS_WIN64 XMM_OFF_X1
#endif
    jmp         .L_hp2_epilogue

.L_hp2_y2:
    andq        $-32, %rsp
    subq        $FRAME_Y2, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_Y2
    vbroadcasti128  0(%rcx), %ymm0
    vbroadcasti128 16(%rcx), %ymm1
    vbroadcasti128 .L_b3_iv(%rip), %ymm2
    vpxor       %xmm3, %xmm3, %xmm3
    movl        $64, %eax
    vpinsrd     $2, %eax, %xmm3, %xmm3
    vpinsrd     $3, %r8d, %xmm3, %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vmovdqa     .L_b3_rot16(%rip), %ymm12
    vmovdqa     .L_b3_rot8(%rip),  %ymm13
    vmovdqu      0(%rsi), %xmm4
    vinserti128 $1,  64(%rsi), %ymm4, %ymm4
    vmovdqu     16(%rsi), %xmm5
    vinserti128 $1,  80(%rsi), %ymm5, %ymm5
    vmovdqu     32(%rsi), %xmm6
    vinserti128 $1,  96(%rsi), %ymm6, %ymm6
    vmovdqu     48(%rsi), %xmm7
    vinserti128 $1, 112(%rsi), %ymm7, %ymm7
    B3_H7ROUNDS_AVX2 ymm
    vpxor       %ymm2, %ymm0, %ymm0
    vpxor       %ymm3, %ymm1, %ymm1
    vmovdqu     %xmm0,  0(%rdi)
    vmovdqu     %xmm1, 16(%rdi)
    vextracti128 $1, %ymm0, 32(%rdi)
    vextracti128 $1, %ymm1, 48(%rdi)
    vzeroupper
    RESTORE_XMMS_WIN64 XMM_OFF_Y2
    WIPE_XMMS_WIN64 XMM_OFF_Y2
    jmp         .L_hp2_epilogue

.L_hp2_y4:
    andq        $-32, %rsp
    subq        $FRAME_Y4, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_Y4
    leaq        192(%rsi), %r12
    cmpq        $4, %rdx
    cmovbq      %rsi, %r12

    vmovdqu     128(%rsi), %xmm8
    vinserti128 $1,  0(%r12), %ymm8, %ymm8
    vmovdqu     144(%rsi), %xmm9
    vinserti128 $1, 16(%r12), %ymm9, %ymm9
    vmovdqu     160(%rsi), %xmm10
    vinserti128 $1, 32(%r12), %ymm10, %ymm10
    vmovdqu     176(%rsi), %xmm11
    vinserti128 $1, 48(%r12), %ymm11, %ymm11
    vshufps     $0x88, %ymm9,  %ymm8,  %ymm14
    vshufps     $0xDD, %ymm9,  %ymm8,  %ymm15
    vshufps     $0x88, %ymm11, %ymm10, %ymm12
    vshufps     $0xDD, %ymm11, %ymm10, %ymm13
    vpshufd     $0x93, %ymm12, %ymm12
    vmovdqa     %ymm12,  0(%rsp)
    vpshufd     $0x93, %ymm13, %ymm13
    vmovdqa     %ymm13, 32(%rsp)

    vmovdqu       0(%rsi), %xmm8
    vinserti128 $1,  64(%rsi), %ymm8, %ymm8
    vmovdqu      16(%rsi), %xmm9
    vinserti128 $1,  80(%rsi), %ymm9, %ymm9
    vmovdqu      32(%rsi), %xmm10
    vinserti128 $1,  96(%rsi), %ymm10, %ymm10
    vmovdqu      48(%rsi), %xmm11
    vinserti128 $1, 112(%rsi), %ymm11, %ymm11
    vshufps     $0x88, %ymm9,  %ymm8,  %ymm12
    vshufps     $0xDD, %ymm9,  %ymm8,  %ymm9
    vmovdqa     %ymm12, %ymm8
    vshufps     $0x88, %ymm11, %ymm10, %ymm12
    vshufps     $0xDD, %ymm11, %ymm10, %ymm11
    vpshufd     $0x93, %ymm12, %ymm10
    vpshufd     $0x93, %ymm11, %ymm11

    vbroadcasti128  0(%rcx), %ymm0
    vbroadcasti128 16(%rcx), %ymm1
    vbroadcasti128 .L_b3_iv(%rip), %ymm2
    vpxor       %xmm3, %xmm3, %xmm3
    movl        $64, %eax
    vpinsrd     $2, %eax, %xmm3, %xmm3
    vpinsrd     $3, %r8d, %xmm3, %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vmovdqa     %ymm0, %ymm4
    vmovdqa     %ymm1, %ymm5
    vmovdqa     %ymm2, %ymm6
    vmovdqa     %ymm3, %ymm7

    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 1
    B3_Y4_ROUND_AVX2 0

    vpxor       %ymm2, %ymm0, %ymm0
    vpxor       %ymm3, %ymm1, %ymm1
    vpxor       %ymm6, %ymm4, %ymm4
    vpxor       %ymm7, %ymm5, %ymm5
    vmovdqu     %xmm0,  0(%rdi)
    vmovdqu     %xmm1, 16(%rdi)
    vextracti128 $1, %ymm0, 32(%rdi)
    vextracti128 $1, %ymm1, 48(%rdi)
    vmovdqu     %xmm4, 64(%rdi)
    vmovdqu     %xmm5, 80(%rdi)
    cmpq        $4, %rdx
    jb          .L_hp2_y4_wipe
    vextracti128 $1, %ymm4,  96(%rdi)
    vextracti128 $1, %ymm5, 112(%rdi)

.L_hp2_y4_wipe:
    vpxor       %ymm0, %ymm0, %ymm0
    vmovdqa     %ymm0,  0(%rsp)
    vmovdqa     %ymm0, 32(%rsp)
    vzeroupper
    RESTORE_XMMS_WIN64 XMM_OFF_Y4
    WIPE_XMMS_WIN64 XMM_OFF_Y4

.L_hp2_epilogue:
#if ABI_WIN64
    leaq        -56(%rbp), %rsp
    popq        %rsi
    popq        %rdi
#else
    leaq        -40(%rbp), %rsp
#endif
    popq        %r15
    popq        %r14
    popq        %r13
    popq        %r12
    popq        %rbx
    popq        %rbp
.L_hp2_ret:
    ret
FUNC_END(turkey_blake3_hash_parents_avx2)

NOTE_GNU_STACK
