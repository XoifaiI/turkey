/*
 * blake3_avx512.S - BLAKE3 compression and hashing of chunks and parents with AVX-512F/VL/DQ
 * (MIT OR Apache-2.0).
 *
 * No secrets are written to the stack; it holds only counters, flags and the Win64 xmm6..15
 * saves. The 1/2/3/4-way paths use only registers 16..31, so they save no xmm registers on
 * Win64 and need no vzeroupper.
 *
 * Register map (horizontal 1/2/4-way, reg prefix xmm/ymm/zmm):
 *   v16..v17       : running chaining value cv0, cv1
 *   v18            : BLAKE3 IV[0..3]
 *   v20..v23       : working rows r0..r3
 *   v24..v27       : scheduled message rows m0..m3
 *   v19, v28, v31  : schedule temporaries; v30 = base row3; k1=0xAAAA, k2=0x8888
 *
 * Register map (vertical 8-way YMM / 16-way ZMM):
 *   v0..v7         : cv[0..7] between blocks, working state v[0..7] in rounds
 *   v8..v15        : transpose scratch between blocks, working state v[8..15]
 *   v16..v31       : transposed message words m[0..15]
 */

#include "x86_asm_abi.inc"

#if ABI_WIN64
#define FRAME_VERT  384
#define XMM_OFF_V   192
#else
#define FRAME_VERT  192
#endif

/* Horizontal G on 4 lanes per 128-bit slice (reg = xmm, ymm, or zmm). */
.macro B3_HG_512 reg, mx, my
    vpaddd      \mx, %\reg\()20, %\reg\()20
    vpaddd      %\reg\()21, %\reg\()20, %\reg\()20
    vpxord      %\reg\()20, %\reg\()23, %\reg\()23
    vprord      $16, %\reg\()23, %\reg\()23
    vpaddd      %\reg\()23, %\reg\()22, %\reg\()22
    vpxord      %\reg\()22, %\reg\()21, %\reg\()21
    vprord      $12, %\reg\()21, %\reg\()21
    vpaddd      \my, %\reg\()20, %\reg\()20
    vpaddd      %\reg\()21, %\reg\()20, %\reg\()20
    vpxord      %\reg\()20, %\reg\()23, %\reg\()23
    vprord      $8, %\reg\()23, %\reg\()23
    vpaddd      %\reg\()23, %\reg\()22, %\reg\()22
    vpxord      %\reg\()22, %\reg\()21, %\reg\()21
    vprord      $7, %\reg\()21, %\reg\()21
.endm

/* One horizontal round with optional interleaved next-round message schedule. */
.macro B3_HROUND_512 reg, do_sched
    B3_HG_512   \reg, %\reg\()24, %\reg\()25
.if \do_sched
    vshufps     $0xD6, %\reg\()25, %\reg\()24, %\reg\()19
    vpshufd     $0x0F, %\reg\()24, %\reg\()24
    vpshufd     $0x93, %\reg\()20, %\reg\()20
    vpshufd     $0x4E, %\reg\()23, %\reg\()23
    vpshufd     $0x39, %\reg\()22, %\reg\()22
    vshufps     $0xFA, %\reg\()27, %\reg\()26, %\reg\()31
    vmovdqa32   %\reg\()31, %\reg\()24{%k1}
    vpunpcklqdq %\reg\()25, %\reg\()27, %\reg\()31
    vmovdqa32   %\reg\()26, %\reg\()31{%k2}
    vpunpckhdq  %\reg\()27, %\reg\()25, %\reg\()28
    vpunpckldq  %\reg\()28, %\reg\()26, %\reg\()28
    vmovdqa32   %\reg\()24, %\reg\()25
    vpshufd     $0x39, %\reg\()19, %\reg\()24
    B3_HG_512   \reg, %\reg\()26, %\reg\()27
    vpshufd     $0x78, %\reg\()31, %\reg\()26
    vpshufd     $0x1E, %\reg\()28, %\reg\()27
    vpshufd     $0x39, %\reg\()20, %\reg\()20
    vpshufd     $0x4E, %\reg\()23, %\reg\()23
    vpshufd     $0x93, %\reg\()22, %\reg\()22
.else
    vpshufd     $0x93, %\reg\()20, %\reg\()20
    vpshufd     $0x4E, %\reg\()23, %\reg\()23
    vpshufd     $0x39, %\reg\()22, %\reg\()22
    B3_HG_512   \reg, %\reg\()26, %\reg\()27
    vpshufd     $0x39, %\reg\()20, %\reg\()20
    vpshufd     $0x4E, %\reg\()23, %\reg\()23
    vpshufd     $0x93, %\reg\()22, %\reg\()22
.endif
.endm

/* Schedule raw block rows in v24..v27 and run all 7 BLAKE3 horizontal rounds. */
.macro B3_H7ROUNDS_512 reg
    vshufps     $0x88, %\reg\()25, %\reg\()24, %\reg\()19
    vshufps     $0xDD, %\reg\()25, %\reg\()24, %\reg\()25
    vmovdqa32   %\reg\()19, %\reg\()24
    vshufps     $0x88, %\reg\()27, %\reg\()26, %\reg\()19
    vshufps     $0xDD, %\reg\()27, %\reg\()26, %\reg\()27
    vpshufd     $0x93, %\reg\()19, %\reg\()26
    vpshufd     $0x93, %\reg\()27, %\reg\()27
    B3_HROUND_512 \reg, 1
    B3_HROUND_512 \reg, 1
    B3_HROUND_512 \reg, 1
    B3_HROUND_512 \reg, 1
    B3_HROUND_512 \reg, 1
    B3_HROUND_512 \reg, 1
    B3_HROUND_512 \reg, 0
.endm

/* Vertical half-G on all 4 columns/diagonals (reg = ymm or zmm). */
.macro B3_VHALFG_512 reg, b0,b1,b2,b3, c0,c1,c2,c3, d0,d1,d2,d3, m0,m1,m2,m3, rd, rb
    vpaddd      %\reg\()\m0, %\reg\()0, %\reg\()0
    vpaddd      %\reg\()\m1, %\reg\()1, %\reg\()1
    vpaddd      %\reg\()\m2, %\reg\()2, %\reg\()2
    vpaddd      %\reg\()\m3, %\reg\()3, %\reg\()3
    vpaddd      %\reg\()\b0, %\reg\()0, %\reg\()0
    vpaddd      %\reg\()\b1, %\reg\()1, %\reg\()1
    vpaddd      %\reg\()\b2, %\reg\()2, %\reg\()2
    vpaddd      %\reg\()\b3, %\reg\()3, %\reg\()3
    vpxord      %\reg\()0, %\reg\()\d0, %\reg\()\d0
    vpxord      %\reg\()1, %\reg\()\d1, %\reg\()\d1
    vpxord      %\reg\()2, %\reg\()\d2, %\reg\()\d2
    vpxord      %\reg\()3, %\reg\()\d3, %\reg\()\d3
    vprord      $\rd, %\reg\()\d0, %\reg\()\d0
    vprord      $\rd, %\reg\()\d1, %\reg\()\d1
    vprord      $\rd, %\reg\()\d2, %\reg\()\d2
    vprord      $\rd, %\reg\()\d3, %\reg\()\d3
    vpaddd      %\reg\()\d0, %\reg\()\c0, %\reg\()\c0
    vpaddd      %\reg\()\d1, %\reg\()\c1, %\reg\()\c1
    vpaddd      %\reg\()\d2, %\reg\()\c2, %\reg\()\c2
    vpaddd      %\reg\()\d3, %\reg\()\c3, %\reg\()\c3
    vpxord      %\reg\()\c0, %\reg\()\b0, %\reg\()\b0
    vpxord      %\reg\()\c1, %\reg\()\b1, %\reg\()\b1
    vpxord      %\reg\()\c2, %\reg\()\b2, %\reg\()\b2
    vpxord      %\reg\()\c3, %\reg\()\b3, %\reg\()\b3
    vprord      $\rb, %\reg\()\b0, %\reg\()\b0
    vprord      $\rb, %\reg\()\b1, %\reg\()\b1
    vprord      $\rb, %\reg\()\b2, %\reg\()\b2
    vprord      $\rb, %\reg\()\b3, %\reg\()\b3
.endm

/* One vertical round (message words in v16..v31). */
.macro B3_VROUND_512 reg, i0,i1,i2,i3,i4,i5,i6,i7, i8,i9,i10,i11,i12,i13,i14,i15
    B3_VHALFG_512 \reg, 4,5,6,7, 8,9,10,11, 12,13,14,15, \i0,\i2,\i4,\i6, 16, 12
    B3_VHALFG_512 \reg, 4,5,6,7, 8,9,10,11, 12,13,14,15, \i1,\i3,\i5,\i7,  8,  7
    B3_VHALFG_512 \reg, 5,6,7,4, 10,11,8,9, 15,12,13,14, \i8,\i10,\i12,\i14, 16, 12
    B3_VHALFG_512 \reg, 5,6,7,4, 10,11,8,9, 15,12,13,14, \i9,\i11,\i13,\i15,  8,  7
.endm

/* All 7 vertical BLAKE3 rounds + final CV XOR fold into v0..v7. */
.macro B3_V7ROUNDS_512 reg
    B3_VROUND_512 \reg, 16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    B3_VROUND_512 \reg, 18,22,19,26,23,16,20,29,17,27,28,21,25,30,31,24
    B3_VROUND_512 \reg, 19,20,26,28,29,18,23,30,22,21,25,16,27,31,24,17
    B3_VROUND_512 \reg, 26,23,28,25,30,19,29,31,20,16,27,18,21,24,17,22
    B3_VROUND_512 \reg, 28,29,25,27,31,26,30,24,23,18,21,19,16,17,22,20
    B3_VROUND_512 \reg, 25,30,27,21,24,28,31,17,29,19,16,26,18,22,20,23
    B3_VROUND_512 \reg, 27,31,21,16,17,25,24,22,30,26,18,28,19,20,23,29
    vpxord      %\reg\()8,  %\reg\()0, %\reg\()0
    vpxord      %\reg\()9,  %\reg\()1, %\reg\()1
    vpxord      %\reg\()10, %\reg\()2, %\reg\()2
    vpxord      %\reg\()11, %\reg\()3, %\reg\()3
    vpxord      %\reg\()12, %\reg\()4, %\reg\()4
    vpxord      %\reg\()13, %\reg\()5, %\reg\()5
    vpxord      %\reg\()14, %\reg\()6, %\reg\()6
    vpxord      %\reg\()15, %\reg\()7, %\reg\()7
.endm

/* Transpose 8 words x 16 inputs from base/base_hi (stride S, byte offset OFF) -> zmm(DB..DB+7). */
.macro B3_TRANSPOSE_Z16_HALF base, base_hi, stride, off, d0,d1,d2,d3,d4,d5,d6,d7
    vmovdqu     (0*\stride + \off)(\base), %ymm8
    vinserti64x4 $1, (4*\stride + \off)(\base), %zmm8, %zmm8
    vmovdqu     (1*\stride + \off)(\base), %ymm9
    vinserti64x4 $1, (5*\stride + \off)(\base), %zmm9, %zmm9
    vmovdqu     (2*\stride + \off)(\base), %ymm10
    vinserti64x4 $1, (6*\stride + \off)(\base), %zmm10, %zmm10
    vmovdqu     (3*\stride + \off)(\base), %ymm11
    vinserti64x4 $1, (7*\stride + \off)(\base), %zmm11, %zmm11

    vmovdqu     (0*\stride + \off)(\base_hi), %ymm12
    vinserti64x4 $1, (4*\stride + \off)(\base_hi), %zmm12, %zmm12
    vmovdqu     (1*\stride + \off)(\base_hi), %ymm13
    vinserti64x4 $1, (5*\stride + \off)(\base_hi), %zmm13, %zmm13
    vmovdqu     (2*\stride + \off)(\base_hi), %ymm14
    vinserti64x4 $1, (6*\stride + \off)(\base_hi), %zmm14, %zmm14
    vmovdqu     (3*\stride + \off)(\base_hi), %ymm15
    vinserti64x4 $1, (7*\stride + \off)(\base_hi), %zmm15, %zmm15

    vpunpckldq  %zmm9,  %zmm8,  %zmm\d0
    vpunpckhdq  %zmm9,  %zmm8,  %zmm\d1
    vpunpckldq  %zmm11, %zmm10, %zmm\d2
    vpunpckhdq  %zmm11, %zmm10, %zmm\d3
    vpunpcklqdq %zmm\d2, %zmm\d0, %zmm8
    vpunpckhqdq %zmm\d2, %zmm\d0, %zmm9
    vpunpcklqdq %zmm\d3, %zmm\d1, %zmm10
    vpunpckhqdq %zmm\d3, %zmm\d1, %zmm11

    vpunpckldq  %zmm13, %zmm12, %zmm\d0
    vpunpckhdq  %zmm13, %zmm12, %zmm\d1
    vpunpckldq  %zmm15, %zmm14, %zmm\d2
    vpunpckhdq  %zmm15, %zmm14, %zmm\d3
    vpunpcklqdq %zmm\d2, %zmm\d0, %zmm12
    vpunpckhqdq %zmm\d2, %zmm\d0, %zmm13
    vpunpcklqdq %zmm\d3, %zmm\d1, %zmm14
    vpunpckhqdq %zmm\d3, %zmm\d1, %zmm15

    vshufi32x4  $0x88, %zmm12, %zmm8,  %zmm\d0
    vshufi32x4  $0xDD, %zmm12, %zmm8,  %zmm\d4
    vshufi32x4  $0x88, %zmm13, %zmm9,  %zmm\d1
    vshufi32x4  $0xDD, %zmm13, %zmm9,  %zmm\d5
    vshufi32x4  $0x88, %zmm14, %zmm10, %zmm\d2
    vshufi32x4  $0xDD, %zmm14, %zmm10, %zmm\d6
    vshufi32x4  $0x88, %zmm15, %zmm11, %zmm\d3
    vshufi32x4  $0xDD, %zmm15, %zmm11, %zmm\d7
.endm

/* Transpose 8 words x (9..15) inputs (0..8 valid at base, 9..14 via p9..p14, 15=base). */
.macro B3_TX_Z16T_HALF base, p9,p10,p11,p12,p13,p14, idx, off, d0,d1,d2,d3,d4,d5,d6,d7
    vmovdqu      (0*1024 + \off)(\base), %ymm8
    vinserti64x4 $1, (4*1024 + \off)(\base), %zmm8, %zmm8
    vmovdqu      (1*1024 + \off)(\base), %ymm9
    vinserti64x4 $1, (5*1024 + \off)(\base), %zmm9, %zmm9
    vmovdqu      (2*1024 + \off)(\base), %ymm10
    vinserti64x4 $1, (6*1024 + \off)(\base), %zmm10, %zmm10
    vmovdqu      (3*1024 + \off)(\base), %ymm11
    vinserti64x4 $1, (7*1024 + \off)(\base), %zmm11, %zmm11

    vmovdqu      (8*1024 + \off)(\base), %ymm12
    vinserti64x4 $1, \off(\p12,\idx), %zmm12, %zmm12
    vmovdqu      \off(\p9,\idx), %ymm13
    vinserti64x4 $1, \off(\p13,\idx), %zmm13, %zmm13
    vmovdqu      \off(\p10,\idx), %ymm14
    vinserti64x4 $1, \off(\p14,\idx), %zmm14, %zmm14
    vmovdqu      \off(\p11,\idx), %ymm15
    vinserti64x4 $1, \off(\base), %zmm15, %zmm15

    vpunpckldq  %zmm9,  %zmm8,  %zmm\d0
    vpunpckhdq  %zmm9,  %zmm8,  %zmm\d1
    vpunpckldq  %zmm11, %zmm10, %zmm\d2
    vpunpckhdq  %zmm11, %zmm10, %zmm\d3
    vpunpcklqdq %zmm\d2, %zmm\d0, %zmm8
    vpunpckhqdq %zmm\d2, %zmm\d0, %zmm9
    vpunpcklqdq %zmm\d3, %zmm\d1, %zmm10
    vpunpckhqdq %zmm\d3, %zmm\d1, %zmm11

    vpunpckldq  %zmm13, %zmm12, %zmm\d0
    vpunpckhdq  %zmm13, %zmm12, %zmm\d1
    vpunpckldq  %zmm15, %zmm14, %zmm\d2
    vpunpckhdq  %zmm15, %zmm14, %zmm\d3
    vpunpcklqdq %zmm\d2, %zmm\d0, %zmm12
    vpunpckhqdq %zmm\d2, %zmm\d0, %zmm13
    vpunpcklqdq %zmm\d3, %zmm\d1, %zmm14
    vpunpckhqdq %zmm\d3, %zmm\d1, %zmm15

    vshufi32x4  $0x88, %zmm12, %zmm8,  %zmm\d0
    vshufi32x4  $0xDD, %zmm12, %zmm8,  %zmm\d4
    vshufi32x4  $0x88, %zmm13, %zmm9,  %zmm\d1
    vshufi32x4  $0xDD, %zmm13, %zmm9,  %zmm\d5
    vshufi32x4  $0x88, %zmm14, %zmm10, %zmm\d2
    vshufi32x4  $0xDD, %zmm14, %zmm10, %zmm\d6
    vshufi32x4  $0x88, %zmm15, %zmm11, %zmm\d3
    vshufi32x4  $0xDD, %zmm15, %zmm11, %zmm\d7
.endm

/* Store 9..15 transposed CVs from zmm0..zmm7 into dst (no stack buffer). */
.macro B3_STORE_CV_Z16_TAIL dst, cnt_reg, lbl
    vpunpckldq  %zmm1, %zmm0, %zmm8
    vpunpckhdq  %zmm1, %zmm0, %zmm9
    vpunpckldq  %zmm3, %zmm2, %zmm10
    vpunpckhdq  %zmm3, %zmm2, %zmm11
    vpunpcklqdq %zmm10, %zmm8,  %zmm12
    vpunpckhqdq %zmm10, %zmm8,  %zmm13
    vpunpcklqdq %zmm11, %zmm9,  %zmm14
    vpunpckhqdq %zmm11, %zmm9,  %zmm15

    vpunpckldq  %zmm5, %zmm4, %zmm8
    vpunpckhdq  %zmm5, %zmm4, %zmm9
    vpunpckldq  %zmm7, %zmm6, %zmm10
    vpunpckhdq  %zmm7, %zmm6, %zmm11
    vpunpcklqdq %zmm10, %zmm8,  %zmm0
    vpunpckhqdq %zmm10, %zmm8,  %zmm1
    vpunpcklqdq %zmm11, %zmm9,  %zmm2
    vpunpckhqdq %zmm11, %zmm9,  %zmm3

    vmovdqu     %xmm12,   0(\dst)
    vmovdqu     %xmm0,   16(\dst)
    vmovdqu     %xmm13,  32(\dst)
    vmovdqu     %xmm1,   48(\dst)
    vmovdqu     %xmm14,  64(\dst)
    vmovdqu     %xmm2,   80(\dst)
    vmovdqu     %xmm15,  96(\dst)
    vmovdqu     %xmm3,  112(\dst)
    vextracti32x4 $1, %zmm12, 128(\dst)
    vextracti32x4 $1, %zmm0,  144(\dst)
    vextracti32x4 $1, %zmm13, 160(\dst)
    vextracti32x4 $1, %zmm1,  176(\dst)
    vextracti32x4 $1, %zmm14, 192(\dst)
    vextracti32x4 $1, %zmm2,  208(\dst)
    vextracti32x4 $1, %zmm15, 224(\dst)
    vextracti32x4 $1, %zmm3,  240(\dst)
    vextracti32x4 $2, %zmm12, 256(\dst)
    vextracti32x4 $2, %zmm0,  272(\dst)
    cmpq        $10, \cnt_reg
    jb          \lbl
    vextracti32x4 $2, %zmm13, 288(\dst)
    vextracti32x4 $2, %zmm1,  304(\dst)
    cmpq        $11, \cnt_reg
    jb          \lbl
    vextracti32x4 $2, %zmm14, 320(\dst)
    vextracti32x4 $2, %zmm2,  336(\dst)
    cmpq        $12, \cnt_reg
    jb          \lbl
    vextracti32x4 $2, %zmm15, 352(\dst)
    vextracti32x4 $2, %zmm3,  368(\dst)
    cmpq        $13, \cnt_reg
    jb          \lbl
    vextracti32x4 $3, %zmm12, 384(\dst)
    vextracti32x4 $3, %zmm0,  400(\dst)
    cmpq        $14, \cnt_reg
    jb          \lbl
    vextracti32x4 $3, %zmm13, 416(\dst)
    vextracti32x4 $3, %zmm1,  432(\dst)
    cmpq        $15, \cnt_reg
    jb          \lbl
    vextracti32x4 $3, %zmm14, 448(\dst)
    vextracti32x4 $3, %zmm2,  464(\dst)
\lbl:
.endm

/* Store 16 transposed CVs from zmm0..zmm7 into dst (512B). */
.macro B3_STORE_CV_Z16 dst
    vpunpckldq  %zmm1, %zmm0, %zmm8
    vpunpckhdq  %zmm1, %zmm0, %zmm9
    vpunpckldq  %zmm3, %zmm2, %zmm10
    vpunpckhdq  %zmm3, %zmm2, %zmm11
    vpunpcklqdq %zmm10, %zmm8,  %zmm12
    vpunpckhqdq %zmm10, %zmm8,  %zmm13
    vpunpcklqdq %zmm11, %zmm9,  %zmm14
    vpunpckhqdq %zmm11, %zmm9,  %zmm15
    vmovdqu     %xmm12,   0(\dst)
    vmovdqu     %xmm13,  32(\dst)
    vmovdqu     %xmm14,  64(\dst)
    vmovdqu     %xmm15,  96(\dst)
    vextracti32x4 $1, %zmm12, 128(\dst)
    vextracti32x4 $1, %zmm13, 160(\dst)
    vextracti32x4 $1, %zmm14, 192(\dst)
    vextracti32x4 $1, %zmm15, 224(\dst)
    vextracti32x4 $2, %zmm12, 256(\dst)
    vextracti32x4 $2, %zmm13, 288(\dst)
    vextracti32x4 $2, %zmm14, 320(\dst)
    vextracti32x4 $2, %zmm15, 352(\dst)
    vextracti32x4 $3, %zmm12, 384(\dst)
    vextracti32x4 $3, %zmm13, 416(\dst)
    vextracti32x4 $3, %zmm14, 448(\dst)
    vextracti32x4 $3, %zmm15, 480(\dst)

    vpunpckldq  %zmm5, %zmm4, %zmm8
    vpunpckhdq  %zmm5, %zmm4, %zmm9
    vpunpckldq  %zmm7, %zmm6, %zmm10
    vpunpckhdq  %zmm7, %zmm6, %zmm11
    vpunpcklqdq %zmm10, %zmm8,  %zmm12
    vpunpckhqdq %zmm10, %zmm8,  %zmm13
    vpunpcklqdq %zmm11, %zmm9,  %zmm14
    vpunpckhqdq %zmm11, %zmm9,  %zmm15
    vmovdqu     %xmm12,  16(\dst)
    vmovdqu     %xmm13,  48(\dst)
    vmovdqu     %xmm14,  80(\dst)
    vmovdqu     %xmm15, 112(\dst)
    vextracti32x4 $1, %zmm12, 144(\dst)
    vextracti32x4 $1, %zmm13, 176(\dst)
    vextracti32x4 $1, %zmm14, 208(\dst)
    vextracti32x4 $1, %zmm15, 240(\dst)
    vextracti32x4 $2, %zmm12, 272(\dst)
    vextracti32x4 $2, %zmm13, 304(\dst)
    vextracti32x4 $2, %zmm14, 336(\dst)
    vextracti32x4 $2, %zmm15, 368(\dst)
    vextracti32x4 $3, %zmm12, 400(\dst)
    vextracti32x4 $3, %zmm13, 432(\dst)
    vextracti32x4 $3, %zmm14, 464(\dst)
    vextracti32x4 $3, %zmm15, 496(\dst)
.endm

/* Transpose 4 words x 8 inputs (0..4 at stride S, 5..7 via p5,p6,p7) -> ymm(d0..d3). */
.macro B3_TRANSPOSE_Y8_GRP base, p5, p6, p7, stride, off, d0,d1,d2,d3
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
    vpunpcklqdq %ymm14, %ymm12, %ymm\d0
    vpunpckhqdq %ymm14, %ymm12, %ymm\d1
    vpunpcklqdq %ymm15, %ymm13, %ymm\d2
    vpunpckhqdq %ymm15, %ymm13, %ymm\d3
.endm

/* Store 5..8 transposed CVs from ymm0..ymm7 into dst (count in cnt_reg >= 5). */
.macro B3_STORE_CV_Y8 dst, cnt_reg, lbl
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

    /* Chunks 0..4 are always valid when count >= 5. */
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
.L_b3_1:
    .long 1
.L_b3_16:
    .long 16
.p2align 6
.L_b3_seq16:
    .long 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15

/*
 * void turkey_blake3_compress_avx512(
 *     uint32_t out[16], const uint32_t cv[8], const uint8_t block[64],
 *     uint64_t counter, uint32_t block_len, uint32_t flags)
 */
FUNC_BEGIN(turkey_blake3_compress_avx512)
#if ABI_WIN64
    movl        40(%rsp), %r10d
    movl        48(%rsp), %r11d
#else
    movl        %r8d, %r10d
    movl        %r9d, %r11d
#endif
    movl        $0xAAAA, %eax
    kmovw       %eax, %k1
    movl        $0x8888, %eax
    kmovw       %eax, %k2

    vmovdqu32    0(ARG2), %xmm16
    vmovdqu32   16(ARG2), %xmm17
    vmovdqa32   %xmm16, %xmm20
    vmovdqa32   %xmm17, %xmm21
    vmovdqa32   .L_b3_iv(%rip), %xmm22
    vmovq       ARG4, %xmm23
    vpinsrd     $2, %r10d, %xmm23, %xmm23
    vpinsrd     $3, %r11d, %xmm23, %xmm23

    vmovdqu32    0(ARG3), %xmm24
    vmovdqu32   16(ARG3), %xmm25
    vmovdqu32   32(ARG3), %xmm26
    vmovdqu32   48(ARG3), %xmm27

    B3_H7ROUNDS_512 xmm

    vpxord      %xmm22, %xmm20, %xmm20
    vpxord      %xmm23, %xmm21, %xmm21
    vpxord      %xmm16, %xmm22, %xmm22
    vpxord      %xmm17, %xmm23, %xmm23
    vmovdqu32   %xmm20,  0(ARG1)
    vmovdqu32   %xmm21, 16(ARG1)
    vmovdqu32   %xmm22, 32(ARG1)
    vmovdqu32   %xmm23, 48(ARG1)
    ret
FUNC_END(turkey_blake3_compress_avx512)

/*
 * void turkey_blake3_compress_blocks_avx512(
 *     uint32_t cv[8], const uint8_t *blocks, size_t num_blocks,
 *     uint64_t counter, uint32_t flags, uint32_t start_flag, uint32_t end_flag)
 */
FUNC_BEGIN(turkey_blake3_compress_blocks_avx512)
    testq       ARG3, ARG3
    jz          .L_cb512_ret
#if ABI_WIN64
    movl        40(%rsp), %r10d         /* flags */
    movl        48(%rsp), %r11d         /* start_flag */
    movl        56(%rsp), %eax          /* end_flag */
    pushq       %rbx
    pushq       %rsi
    pushq       %rdi
    movq        %rcx, %rdi              /* cv */
    movq        %rdx, %rsi              /* blocks */
    movq        %r8,  %rdx              /* num_blocks */
    movq        %r9,  %rcx              /* counter */
    movl        %r10d, %r8d             /* flags */
    movl        %r11d, %r9d             /* start_flag */
    movl        %eax,  %r10d            /* end_flag */
#else
    movl        8(%rsp), %r10d          /* end_flag */
#endif
    movl        $0xAAAA, %eax
    kmovw       %eax, %k1
    movl        $0x8888, %eax
    kmovw       %eax, %k2

    vmovdqu32    0(%rdi), %xmm16
    vmovdqu32   16(%rdi), %xmm17
    vmovdqa32   .L_b3_iv(%rip), %xmm18
    vmovq       %rcx, %xmm30
    movl        $64, %eax
    vpinsrd     $2, %eax, %xmm30, %xmm30

    xorl        %eax, %eax
    leaq        -1(%rdx), %r11

.p2align 5
.L_cb512_blk:
    movl        %r8d, %ecx
    movl        %ecx, %edx
    orl         %r9d, %edx
    testq       %rax, %rax
    cmoveq      %rdx, %rcx
    movl        %ecx, %edx
    orl         %r10d, %edx
    cmpq        %r11, %rax
    cmoveq      %rdx, %rcx

    vpinsrd     $3, %ecx, %xmm30, %xmm23
    vmovdqa32   %xmm16, %xmm20
    vmovdqa32   %xmm17, %xmm21
    vmovdqa32   %xmm18, %xmm22
    vmovdqu32    0(%rsi), %xmm24
    vmovdqu32   16(%rsi), %xmm25
    vmovdqu32   32(%rsi), %xmm26
    vmovdqu32   48(%rsi), %xmm27

    B3_H7ROUNDS_512 xmm

    vpxord      %xmm22, %xmm20, %xmm16
    vpxord      %xmm23, %xmm21, %xmm17
    addq        $64, %rsi
    incq        %rax
    cmpq        %r11, %rax
    jbe         .L_cb512_blk

    vmovdqu32   %xmm16,  0(%rdi)
    vmovdqu32   %xmm17, 16(%rdi)
#if ABI_WIN64
    popq        %rdi
    popq        %rsi
    popq        %rbx
#endif
.L_cb512_ret:
    ret
FUNC_END(turkey_blake3_compress_blocks_avx512)

/*
 * void turkey_blake3_hash_chunks_avx512(
 *     uint32_t *out_cvs, const uint8_t *chunks, size_t num_chunks,
 *     const uint32_t key[8], uint64_t start_counter, uint32_t flags)
 */
FUNC_BEGIN(turkey_blake3_hash_chunks_avx512)
    testq       ARG3, ARG3
    jz          .L_hc512_ret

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
    /* Canonical regs: rdi=out_cvs, rsi=chunks, rdx=num_chunks, rcx=key, r8=ctr, r9d=flags */
    cmpq        $5, %rdx
    jb          .L_hc512_small

    /* 5 or more chunks: 64B-aligned frame for 16-way ZMM and 8-way YMM */
    andq        $-64, %rsp
    subq        $FRAME_VERT, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_V

    movq        %rdi, %r12              /* r12 = out_cvs */
    movq        %rsi, %r13              /* r13 = chunks */
    movq        %rdx, %r14              /* r14 = num_chunks */
    movq        %rcx, %r15              /* r15 = key */
    movq        %r8,  144(%rsp)         /* public start_counter */
    movl        %r9d, %eax
    orl         $1, %eax
    movl        %eax, 128(%rsp)         /* flags | CHUNK_START */
    movl        %r9d, 132(%rsp)         /* flags */
    movl        %r9d, %eax
    orl         $2, %eax
    movl        %eax, 136(%rsp)         /* flags | CHUNK_END */

    cmpq        $16, %r14
    jb          .L_hc512_z16_tail_check

    /* Compute initial clo[0..15] and chi[0..15] once for 16-way ZMM batches. */
    vpbroadcastd %r8d, %zmm8
    vpaddd      .L_b3_seq16(%rip), %zmm8, %zmm9
    vpcmpud     $1, %zmm8, %zmm9, %k1
    movq        %r8, %rax
    shrq        $32, %rax
    vpbroadcastd %eax, %zmm10
    vpaddd      .L_b3_1(%rip){1to16}, %zmm10, %zmm10{%k1}
    vmovdqa32   %zmm9,   0(%rsp)
    vmovdqa32   %zmm10, 64(%rsp)

.p2align 5
.L_hc512_z16_batch:
    vpbroadcastd  0(%r15), %zmm0
    vpbroadcastd  4(%r15), %zmm1
    vpbroadcastd  8(%r15), %zmm2
    vpbroadcastd 12(%r15), %zmm3
    vpbroadcastd 16(%r15), %zmm4
    vpbroadcastd 20(%r15), %zmm5
    vpbroadcastd 24(%r15), %zmm6
    vpbroadcastd 28(%r15), %zmm7
    xorl        %ebx, %ebx

.p2align 5
.L_hc512_z16_blk:
    leaq        (%r13,%rbx), %rax
    leaq        8192(%rax), %r9
    B3_TRANSPOSE_Z16_HALF %rax, %r9, 1024,  0, 16,17,18,19,20,21,22,23
    B3_TRANSPOSE_Z16_HALF %rax, %r9, 1024, 32, 24,25,26,27,28,29,30,31

    leaq        132(%rsp), %r9
    leaq        128(%rsp), %r10
    testl       %ebx, %ebx
    cmoveq      %r10, %r9
    leaq        136(%rsp), %r10
    cmpl        $960, %ebx
    cmoveq      %r10, %r9

    vpbroadcastd (.L_b3_iv +  0)(%rip), %zmm8
    vpbroadcastd (.L_b3_iv +  4)(%rip), %zmm9
    vpbroadcastd (.L_b3_iv +  8)(%rip), %zmm10
    vpbroadcastd (.L_b3_iv + 12)(%rip), %zmm11
    vmovdqa32    0(%rsp), %zmm12
    vmovdqa32   64(%rsp), %zmm13
    vpbroadcastd .L_b3_64(%rip), %zmm14
    vpbroadcastd (%r9), %zmm15

    B3_V7ROUNDS_512 zmm

    addl        $64, %ebx
    cmpl        $1024, %ebx
    jne         .L_hc512_z16_blk

    B3_STORE_CV_Z16 %r12
    addq        $512, %r12
    addq        $16384, %r13
    addq        $16, 144(%rsp)
    subq        $16, %r14
    cmpq        $16, %r14
    jb          .L_hc512_z16_tail_check

    vmovdqa32    0(%rsp), %zmm8
    vpaddd      .L_b3_16(%rip){1to16}, %zmm8, %zmm9
    vpcmpud     $1, %zmm8, %zmm9, %k1
    vmovdqa32   %zmm9,  0(%rsp)
    vmovdqa32   64(%rsp), %zmm10
    vpaddd      .L_b3_1(%rip){1to16}, %zmm10, %zmm10{%k1}
    vmovdqa32   %zmm10, 64(%rsp)
    jmp         .L_hc512_z16_batch

    /* 9..15 chunks: one 16-way ZMM pass (pointers 9..14 are clamped, lane 15 is unused). */
.L_hc512_z16_tail_check:
    cmpq        $9, %r14
    jb          .L_hc512_y8_prep

    movq        144(%rsp), %r8
    vpbroadcastd %r8d, %zmm8
    vpaddd      .L_b3_seq16(%rip), %zmm8, %zmm9
    vpcmpud     $1, %zmm8, %zmm9, %k1
    movq        %r8, %rax
    shrq        $32, %rax
    vpbroadcastd %eax, %zmm10
    vpaddd      .L_b3_1(%rip){1to16}, %zmm10, %zmm10{%k1}
    vmovdqa32   %zmm9,   0(%rsp)
    vmovdqa32   %zmm10, 64(%rsp)

    leaq         9216(%r13), %rdi
    cmpq        $10, %r14
    cmovbq      %r13, %rdi
    leaq        10240(%r13), %rsi
    cmpq        $11, %r14
    cmovbq      %r13, %rsi
    leaq        11264(%r13), %rdx
    cmpq        $12, %r14
    cmovbq      %r13, %rdx
    leaq        12288(%r13), %rcx
    cmpq        $13, %r14
    cmovbq      %r13, %rcx
    leaq        13312(%r13), %r8
    cmpq        $14, %r14
    cmovbq      %r13, %r8
    leaq        14336(%r13), %r9
    cmpq        $15, %r14
    cmovbq      %r13, %r9

    vpbroadcastd  0(%r15), %zmm0
    vpbroadcastd  4(%r15), %zmm1
    vpbroadcastd  8(%r15), %zmm2
    vpbroadcastd 12(%r15), %zmm3
    vpbroadcastd 16(%r15), %zmm4
    vpbroadcastd 20(%r15), %zmm5
    vpbroadcastd 24(%r15), %zmm6
    vpbroadcastd 28(%r15), %zmm7
    xorl        %ebx, %ebx

.p2align 5
.L_hc512_z16_tail_blk:
    leaq        (%r13,%rbx), %rax
    B3_TX_Z16T_HALF %rax,%rdi,%rsi,%rdx,%rcx,%r8,%r9,%rbx,  0, 16,17,18,19,20,21,22,23
    B3_TX_Z16T_HALF %rax,%rdi,%rsi,%rdx,%rcx,%r8,%r9,%rbx, 32, 24,25,26,27,28,29,30,31

    leaq        132(%rsp), %r10
    leaq        128(%rsp), %r11
    testl       %ebx, %ebx
    cmoveq      %r11, %r10
    leaq        136(%rsp), %r11
    cmpl        $960, %ebx
    cmoveq      %r11, %r10

    vpbroadcastd (.L_b3_iv +  0)(%rip), %zmm8
    vpbroadcastd (.L_b3_iv +  4)(%rip), %zmm9
    vpbroadcastd (.L_b3_iv +  8)(%rip), %zmm10
    vpbroadcastd (.L_b3_iv + 12)(%rip), %zmm11
    vmovdqa32    0(%rsp), %zmm12
    vmovdqa32   64(%rsp), %zmm13
    vpbroadcastd .L_b3_64(%rip), %zmm14
    vpbroadcastd (%r10), %zmm15

    B3_V7ROUNDS_512 zmm

    addl        $64, %ebx
    cmpl        $1024, %ebx
    jne         .L_hc512_z16_tail_blk

    B3_STORE_CV_Z16_TAIL %r12, %r14, .L_hc512_z16t_stored
    xorl        %r14d, %r14d
    jmp         .L_hc512_vert_exit

.L_hc512_y8_prep:
    cmpq        $5, %r14
    jb          .L_hc512_vert_exit

.p2align 5
.L_hc512_y8_batch:
    movq        144(%rsp), %r8
    vpbroadcastd %r8d, %ymm8
    vpaddd      .L_b3_seq16(%rip), %ymm8, %ymm9
    vpcmpud     $1, %ymm8, %ymm9, %k1
    movq        %r8, %rax
    shrq        $32, %rax
    vpbroadcastd %eax, %ymm10
    vpaddd      .L_b3_1(%rip){1to8}, %ymm10, %ymm10{%k1}
    vmovdqa32   %ymm9,   0(%rsp)
    vmovdqa32   %ymm10, 32(%rsp)

    /* Clamp chunk 5, 6, 7 pointers to chunks[0] when r14 < 6/7/8. */
    movq        $8, %r11
    cmpq        %r11, %r14
    cmovbq      %r14, %r11              /* take = min(r14, 8) */
    movq        %r11, 152(%rsp)

    leaq        5120(%r13), %rdi
    cmpq        $6, %r11
    cmovbq      %r13, %rdi
    leaq        6144(%r13), %rsi
    cmpq        $7, %r11
    cmovbq      %r13, %rsi
    leaq        7168(%r13), %rdx
    cmpq        $8, %r11
    cmovbq      %r13, %rdx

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
.L_hc512_y8_blk:
    leaq        (%r13,%rbx), %rax
    leaq        (%rdi,%rbx), %r8
    leaq        (%rsi,%rbx), %r9
    leaq        (%rdx,%rbx), %r10
    B3_TRANSPOSE_Y8_GRP %rax, %r8, %r9, %r10, 1024,  0, 16,17,18,19
    B3_TRANSPOSE_Y8_GRP %rax, %r8, %r9, %r10, 1024, 16, 20,21,22,23
    B3_TRANSPOSE_Y8_GRP %rax, %r8, %r9, %r10, 1024, 32, 24,25,26,27
    B3_TRANSPOSE_Y8_GRP %rax, %r8, %r9, %r10, 1024, 48, 28,29,30,31

    leaq        132(%rsp), %r9
    leaq        128(%rsp), %r10
    testl       %ebx, %ebx
    cmoveq      %r10, %r9
    leaq        136(%rsp), %r10
    cmpl        $960, %ebx
    cmoveq      %r10, %r9

    vpbroadcastd (.L_b3_iv +  0)(%rip), %ymm8
    vpbroadcastd (.L_b3_iv +  4)(%rip), %ymm9
    vpbroadcastd (.L_b3_iv +  8)(%rip), %ymm10
    vpbroadcastd (.L_b3_iv + 12)(%rip), %ymm11
    vmovdqa32    0(%rsp), %ymm12
    vmovdqa32   32(%rsp), %ymm13
    vpbroadcastd .L_b3_64(%rip), %ymm14
    vpbroadcastd (%r9), %ymm15

    B3_V7ROUNDS_512 ymm

    addl        $64, %ebx
    cmpl        $1024, %ebx
    jne         .L_hc512_y8_blk

    movq        152(%rsp), %r11
    B3_STORE_CV_Y8 %r12, %r11, .L_hc512_y8_stored

    movq        %r11, %rax
    shlq        $5, %rax
    addq        %rax, %r12
    movq        %r11, %rax
    shlq        $10, %rax
    addq        %rax, %r13
    addq        %r11, 144(%rsp)
    subq        %r11, %r14
    cmpq        $5, %r14
    jae         .L_hc512_y8_batch

.L_hc512_vert_exit:
    vzeroupper
    movq        %r12, %rdi
    movq        %r13, %rsi
    movq        %r14, %rdx
    movq        %r15, %rcx
    movq        144(%rsp), %r8
    movl        132(%rsp), %r9d
    RESTORE_XMMS_WIN64 XMM_OFF_V
    WIPE_XMMS_WIN64 XMM_OFF_V
    addq        $FRAME_VERT, %rsp
    testq       %rdx, %rdx
    jz          .L_hc512_epilogue

    /* 1..4 chunks: registers 16..31 only */
.L_hc512_small:
    movl        $0xAAAA, %eax
    kmovw       %eax, %k1
    movl        $0x8888, %eax
    kmovw       %eax, %k2

    cmpq        $3, %rdx
    jae         .L_hc512_z4
    cmpq        $2, %rdx
    je          .L_hc512_y2

    /* 1 chunk (16 blocks in xmm16..31). */
    vmovdqu32    0(%rcx), %xmm16
    vmovdqu32   16(%rcx), %xmm17
    vmovdqa32   .L_b3_iv(%rip), %xmm18
    vmovq       %r8, %xmm30
    movl        $64, %eax
    vpinsrd     $2, %eax, %xmm30, %xmm30
    xorl        %ebx, %ebx
.p2align 5
.L_hc512_x1_blk:
    movl        %r9d, %eax
    movl        %eax, %r10d
    orl         $1, %r10d
    testl       %ebx, %ebx
    cmovel      %r10d, %eax
    movl        %eax, %r10d
    orl         $2, %r10d
    cmpl        $960, %ebx
    cmovel      %r10d, %eax
    vpinsrd     $3, %eax, %xmm30, %xmm23
    vmovdqa32   %xmm16, %xmm20
    vmovdqa32   %xmm17, %xmm21
    vmovdqa32   %xmm18, %xmm22
    vmovdqu32    0(%rsi,%rbx), %xmm24
    vmovdqu32   16(%rsi,%rbx), %xmm25
    vmovdqu32   32(%rsi,%rbx), %xmm26
    vmovdqu32   48(%rsi,%rbx), %xmm27
    B3_H7ROUNDS_512 xmm
    vpxord      %xmm22, %xmm20, %xmm16
    vpxord      %xmm23, %xmm21, %xmm17
    addl        $64, %ebx
    cmpl        $1024, %ebx
    jne         .L_hc512_x1_blk
    vmovdqu32   %xmm16,  0(%rdi)
    vmovdqu32   %xmm17, 16(%rdi)
    jmp         .L_hc512_epilogue

    /* 2 chunks (16 blocks in ymm16..31). */
.p2align 5
.L_hc512_y2:
    vbroadcasti32x4  0(%rcx), %ymm16
    vbroadcasti32x4 16(%rcx), %ymm17
    vbroadcasti32x4 .L_b3_iv(%rip), %ymm18
    subq        $32, %rsp
    movq        %r8, 0(%rsp)
    movl        $64, 8(%rsp)
    movl        $0, 12(%rsp)
    leaq        1(%r8), %rax
    movq        %rax, 16(%rsp)
    movl        $64, 24(%rsp)
    movl        $0, 28(%rsp)
    vmovdqu32   0(%rsp), %ymm30
    addq        $32, %rsp
    xorl        %ebx, %ebx
.p2align 5
.L_hc512_y2_blk:
    leaq        (%rsi,%rbx), %rax
    vmovdqu32     0(%rax), %xmm24
    vinserti32x4 $1, 1024(%rax), %ymm24, %ymm24
    vmovdqu32    16(%rax), %xmm25
    vinserti32x4 $1, 1040(%rax), %ymm25, %ymm25
    vmovdqu32    32(%rax), %xmm26
    vinserti32x4 $1, 1056(%rax), %ymm26, %ymm26
    vmovdqu32    48(%rax), %xmm27
    vinserti32x4 $1, 1072(%rax), %ymm27, %ymm27

    movl        %r9d, %r10d
    movl        %r9d, %r11d
    orl         $1, %r11d
    testl       %ebx, %ebx
    cmovel      %r11d, %r10d
    movl        %r10d, %r11d
    orl         $2, %r11d
    cmpl        $960, %ebx
    cmovel      %r11d, %r10d
    vpbroadcastd %r10d, %ymm23
    vpblendmd   %ymm23, %ymm30, %ymm23{%k2}
    vmovdqa32   %ymm16, %ymm20
    vmovdqa32   %ymm17, %ymm21
    vmovdqa32   %ymm18, %ymm22
    B3_H7ROUNDS_512 ymm
    vpxord      %ymm22, %ymm20, %ymm16
    vpxord      %ymm23, %ymm21, %ymm17
    addl        $64, %ebx
    cmpl        $1024, %ebx
    jne         .L_hc512_y2_blk
    vmovdqu32   %xmm16,  0(%rdi)
    vmovdqu32   %xmm17, 16(%rdi)
    vextracti32x4 $1, %ymm16, 32(%rdi)
    vextracti32x4 $1, %ymm17, 48(%rdi)
    jmp         .L_hc512_epilogue

    /* 3 or 4 chunks (16 blocks in zmm16..31). */
.p2align 5
.L_hc512_z4:
    vbroadcasti32x4  0(%rcx), %zmm16
    vbroadcasti32x4 16(%rcx), %zmm17
    vbroadcasti32x4 .L_b3_iv(%rip), %zmm18
    subq        $64, %rsp
    movq        %r8, 0(%rsp)
    movl        $64, 8(%rsp)
    movl        $0, 12(%rsp)
    leaq        1(%r8), %rax
    movq        %rax, 16(%rsp)
    movl        $64, 24(%rsp)
    movl        $0, 28(%rsp)
    leaq        2(%r8), %rax
    movq        %rax, 32(%rsp)
    movl        $64, 40(%rsp)
    movl        $0, 44(%rsp)
    leaq        3(%r8), %rax
    movq        %rax, 48(%rsp)
    movl        $64, 56(%rsp)
    movl        $0, 60(%rsp)
    vmovdqu32   0(%rsp), %zmm30
    addq        $64, %rsp

    leaq        3072(%rsi), %r12
    cmpq        $4, %rdx
    cmovbq      %rsi, %r12              /* clamp chunk 3 to chunk 0 when count == 3 */
    xorl        %ebx, %ebx

.p2align 5
.L_hc512_z4_blk:
    leaq        (%rsi,%rbx), %rax
    leaq        (%r12,%rbx), %rcx
    vmovdqu32     0(%rax), %xmm24
    vinserti32x4 $1, 1024(%rax), %ymm24, %ymm24
    vmovdqu32   2048(%rax), %xmm19
    vinserti32x4 $1,    0(%rcx), %ymm19, %ymm19
    vinserti64x4 $1, %ymm19, %zmm24, %zmm24

    vmovdqu32    16(%rax), %xmm25
    vinserti32x4 $1, 1040(%rax), %ymm25, %ymm25
    vmovdqu32   2064(%rax), %xmm19
    vinserti32x4 $1,   16(%rcx), %ymm19, %ymm19
    vinserti64x4 $1, %ymm19, %zmm25, %zmm25

    vmovdqu32    32(%rax), %xmm26
    vinserti32x4 $1, 1056(%rax), %ymm26, %ymm26
    vmovdqu32   2080(%rax), %xmm19
    vinserti32x4 $1,   32(%rcx), %ymm19, %ymm19
    vinserti64x4 $1, %ymm19, %zmm26, %zmm26

    vmovdqu32    48(%rax), %xmm27
    vinserti32x4 $1, 1072(%rax), %ymm27, %ymm27
    vmovdqu32   2096(%rax), %xmm19
    vinserti32x4 $1,   48(%rcx), %ymm19, %ymm19
    vinserti64x4 $1, %ymm19, %zmm27, %zmm27

    movl        %r9d, %r10d
    movl        %r9d, %r11d
    orl         $1, %r11d
    testl       %ebx, %ebx
    cmovel      %r11d, %r10d
    movl        %r10d, %r11d
    orl         $2, %r11d
    cmpl        $960, %ebx
    cmovel      %r11d, %r10d
    vpbroadcastd %r10d, %zmm23
    vpblendmd   %zmm23, %zmm30, %zmm23{%k2}
    vmovdqa32   %zmm16, %zmm20
    vmovdqa32   %zmm17, %zmm21
    vmovdqa32   %zmm18, %zmm22
    B3_H7ROUNDS_512 zmm
    vpxord      %zmm22, %zmm20, %zmm16
    vpxord      %zmm23, %zmm21, %zmm17
    addl        $64, %ebx
    cmpl        $1024, %ebx
    jne         .L_hc512_z4_blk

    vmovdqu32   %xmm16,  0(%rdi)
    vmovdqu32   %xmm17, 16(%rdi)
    vextracti32x4 $1, %zmm16, 32(%rdi)
    vextracti32x4 $1, %zmm17, 48(%rdi)
    vextracti32x4 $2, %zmm16, 64(%rdi)
    vextracti32x4 $2, %zmm17, 80(%rdi)
    cmpq        $4, %rdx
    jb          .L_hc512_epilogue
    vextracti32x4 $3, %zmm16, 96(%rdi)
    vextracti32x4 $3, %zmm17, 112(%rdi)

.L_hc512_epilogue:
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
.L_hc512_ret:
    ret
FUNC_END(turkey_blake3_hash_chunks_avx512)

/*
 * void turkey_blake3_hash_parents_avx512(
 *     uint32_t *out_cvs, const uint32_t *child_cvs, size_t num_parents,
 *     const uint32_t key[8], uint32_t flags)
 */
FUNC_BEGIN(turkey_blake3_hash_parents_avx512)
    testq       ARG3, ARG3
    jz          .L_hp512_ret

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
    movq        %rdx, %rsi              /* child_cvs */
    movq        %r8,  %rdx              /* num_parents */
    movq        %r9,  %rcx              /* key */
    movl        48(%rbp), %r8d          /* flags */
#endif
    orl         $4, %r8d                /* flags | BLAKE3_FLAG_PARENT */
    cmpq        $5, %rdx
    jb          .L_hp512_small

    andq        $-64, %rsp
    subq        $FRAME_VERT, %rsp
    SAVE_XMMS_WIN64 XMM_OFF_V

    movq        %rdi, %r12              /* out_cvs */
    movq        %rsi, %r13              /* child_cvs */
    movq        %rdx, %r14              /* num_parents */
    movq        %rcx, %r15              /* key */
    movl        %r8d, 132(%rsp)         /* pflags */

.p2align 5
.L_hp512_z16:
    cmpq        $16, %r14
    jb          .L_hp512_y8
    leaq        512(%r13), %r9
    B3_TRANSPOSE_Z16_HALF %r13, %r9, 64,  0, 16,17,18,19,20,21,22,23
    B3_TRANSPOSE_Z16_HALF %r13, %r9, 64, 32, 24,25,26,27,28,29,30,31

    vpbroadcastd  0(%r15), %zmm0
    vpbroadcastd  4(%r15), %zmm1
    vpbroadcastd  8(%r15), %zmm2
    vpbroadcastd 12(%r15), %zmm3
    vpbroadcastd 16(%r15), %zmm4
    vpbroadcastd 20(%r15), %zmm5
    vpbroadcastd 24(%r15), %zmm6
    vpbroadcastd 28(%r15), %zmm7
    vpbroadcastd (.L_b3_iv +  0)(%rip), %zmm8
    vpbroadcastd (.L_b3_iv +  4)(%rip), %zmm9
    vpbroadcastd (.L_b3_iv +  8)(%rip), %zmm10
    vpbroadcastd (.L_b3_iv + 12)(%rip), %zmm11
    vpxord      %zmm12, %zmm12, %zmm12
    vpxord      %zmm13, %zmm13, %zmm13
    vpbroadcastd .L_b3_64(%rip), %zmm14
    vpbroadcastd 132(%rsp), %zmm15

    B3_V7ROUNDS_512 zmm
    B3_STORE_CV_Z16 %r12
    addq        $512, %r12
    addq        $1024, %r13
    subq        $16, %r14
    jmp         .L_hp512_z16

.p2align 5
.L_hp512_y8:
    cmpq        $5, %r14
    jb          .L_hp512_vert_exit
    movq        $8, %r11
    cmpq        %r11, %r14
    cmovbq      %r14, %r11
    leaq        320(%r13), %rdi
    cmpq        $6, %r11
    cmovbq      %r13, %rdi
    leaq        384(%r13), %rsi
    cmpq        $7, %r11
    cmovbq      %r13, %rsi
    leaq        448(%r13), %rdx
    cmpq        $8, %r11
    cmovbq      %r13, %rdx

    B3_TRANSPOSE_Y8_GRP %r13, %rdi, %rsi, %rdx, 64,  0, 16,17,18,19
    B3_TRANSPOSE_Y8_GRP %r13, %rdi, %rsi, %rdx, 64, 16, 20,21,22,23
    B3_TRANSPOSE_Y8_GRP %r13, %rdi, %rsi, %rdx, 64, 32, 24,25,26,27
    B3_TRANSPOSE_Y8_GRP %r13, %rdi, %rsi, %rdx, 64, 48, 28,29,30,31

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
    vpxord      %ymm12, %ymm12, %ymm12
    vpxord      %ymm13, %ymm13, %ymm13
    vpbroadcastd .L_b3_64(%rip), %ymm14
    vpbroadcastd 132(%rsp), %ymm15

    B3_V7ROUNDS_512 ymm
    B3_STORE_CV_Y8 %r12, %r11, .L_hp512_y8_stored
    movq        %r11, %rax
    shlq        $5, %rax
    addq        %rax, %r12
    movq        %r11, %rax
    shlq        $6, %rax
    addq        %rax, %r13
    subq        %r11, %r14
    jmp         .L_hp512_y8

.L_hp512_vert_exit:
    vzeroupper
    movq        %r12, %rdi
    movq        %r13, %rsi
    movq        %r14, %rdx
    movq        %r15, %rcx
    movl        132(%rsp), %r8d
    RESTORE_XMMS_WIN64 XMM_OFF_V
    WIPE_XMMS_WIN64 XMM_OFF_V
    addq        $FRAME_VERT, %rsp
    testq       %rdx, %rdx
    jz          .L_hp512_epilogue

.L_hp512_small:
    movl        $0xAAAA, %eax
    kmovw       %eax, %k1
    movl        $0x8888, %eax
    kmovw       %eax, %k2
    vpxord      %xmm23, %xmm23, %xmm23
    movl        $64, %eax
    vpinsrd     $2, %eax, %xmm23, %xmm23
    vpinsrd     $3, %r8d, %xmm23, %xmm23

    cmpq        $3, %rdx
    jae         .L_hp512_z4
    cmpq        $2, %rdx
    je          .L_hp512_y2

    /* 1 parent (xmm16..31). */
    vmovdqu32    0(%rcx), %xmm20
    vmovdqu32   16(%rcx), %xmm21
    vmovdqa32   .L_b3_iv(%rip), %xmm22
    vmovdqu32    0(%rsi), %xmm24
    vmovdqu32   16(%rsi), %xmm25
    vmovdqu32   32(%rsi), %xmm26
    vmovdqu32   48(%rsi), %xmm27
    B3_H7ROUNDS_512 xmm
    vpxord      %xmm22, %xmm20, %xmm20
    vpxord      %xmm23, %xmm21, %xmm21
    vmovdqu32   %xmm20,  0(%rdi)
    vmovdqu32   %xmm21, 16(%rdi)
    jmp         .L_hp512_epilogue

.L_hp512_y2:
    vbroadcasti32x4  0(%rcx), %ymm20
    vbroadcasti32x4 16(%rcx), %ymm21
    vbroadcasti32x4 .L_b3_iv(%rip), %ymm22
    vinserti32x4 $1, %xmm23, %ymm23, %ymm23
    vmovdqu32    0(%rsi), %xmm24
    vinserti32x4 $1,  64(%rsi), %ymm24, %ymm24
    vmovdqu32   16(%rsi), %xmm25
    vinserti32x4 $1,  80(%rsi), %ymm25, %ymm25
    vmovdqu32   32(%rsi), %xmm26
    vinserti32x4 $1,  96(%rsi), %ymm26, %ymm26
    vmovdqu32   48(%rsi), %xmm27
    vinserti32x4 $1, 112(%rsi), %ymm27, %ymm27
    B3_H7ROUNDS_512 ymm
    vpxord      %ymm22, %ymm20, %ymm20
    vpxord      %ymm23, %ymm21, %ymm21
    vmovdqu32   %xmm20,  0(%rdi)
    vmovdqu32   %xmm21, 16(%rdi)
    vextracti32x4 $1, %ymm20, 32(%rdi)
    vextracti32x4 $1, %ymm21, 48(%rdi)
    jmp         .L_hp512_epilogue

.L_hp512_z4:
    vbroadcasti32x4  0(%rcx), %zmm20
    vbroadcasti32x4 16(%rcx), %zmm21
    vbroadcasti32x4 .L_b3_iv(%rip), %zmm22
    vinserti32x4 $1, %xmm23, %ymm23, %ymm23
    vinserti64x4 $1, %ymm23, %zmm23, %zmm23
    leaq        192(%rsi), %r12
    cmpq        $4, %rdx
    cmovbq      %rsi, %r12

    vmovdqu32     0(%rsi), %xmm24
    vinserti32x4 $1,  64(%rsi), %ymm24, %ymm24
    vmovdqu32   128(%rsi), %xmm19
    vinserti32x4 $1,   0(%r12), %ymm19, %ymm19
    vinserti64x4 $1, %ymm19, %zmm24, %zmm24

    vmovdqu32    16(%rsi), %xmm25
    vinserti32x4 $1,  80(%rsi), %ymm25, %ymm25
    vmovdqu32   144(%rsi), %xmm19
    vinserti32x4 $1,  16(%r12), %ymm19, %ymm19
    vinserti64x4 $1, %ymm19, %zmm25, %zmm25

    vmovdqu32    32(%rsi), %xmm26
    vinserti32x4 $1,  96(%rsi), %ymm26, %ymm26
    vmovdqu32   160(%rsi), %xmm19
    vinserti32x4 $1,  32(%r12), %ymm19, %ymm19
    vinserti64x4 $1, %ymm19, %zmm26, %zmm26

    vmovdqu32    48(%rsi), %xmm27
    vinserti32x4 $1, 112(%rsi), %ymm27, %ymm27
    vmovdqu32   176(%rsi), %xmm19
    vinserti32x4 $1,  48(%r12), %ymm19, %ymm19
    vinserti64x4 $1, %ymm19, %zmm27, %zmm27

    B3_H7ROUNDS_512 zmm
    vpxord      %zmm22, %zmm20, %zmm20
    vpxord      %zmm23, %zmm21, %zmm21
    vmovdqu32   %xmm20,  0(%rdi)
    vmovdqu32   %xmm21, 16(%rdi)
    vextracti32x4 $1, %zmm20, 32(%rdi)
    vextracti32x4 $1, %zmm21, 48(%rdi)
    vextracti32x4 $2, %zmm20, 64(%rdi)
    vextracti32x4 $2, %zmm21, 80(%rdi)
    cmpq        $4, %rdx
    jb          .L_hp512_epilogue
    vextracti32x4 $3, %zmm20, 96(%rdi)
    vextracti32x4 $3, %zmm21, 112(%rdi)

.L_hp512_epilogue:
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
.L_hp512_ret:
    ret
FUNC_END(turkey_blake3_hash_parents_avx512)

NOTE_GNU_STACK
