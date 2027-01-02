/*
 * chacha20_avx2.S - ChaCha20, HChaCha20 and interleaved ChaCha20-Poly1305 with AVX2
 * (MIT OR Apache-2.0).
 *
 * Exports:
 *   turkey_chacha20_block_avx2           (1 block, xmm0..xmm5, no stack)
 *   turkey_hchacha20_avx2                (xmm0..xmm5, no stack)
 *   turkey_chacha20_otk_xor_avx2         (OTK + 1..448 B XOR; 64 B uses no stack)
 *   turkey_chacha20_otk_ks_avx2          (OTK + 1..448 B keystream)
 *   turkey_chacha20_ks_avx2              (64..512 B keystream in whole blocks)
 *   turkey_chacha20_xor_avx2             (XOR of any length)
 *   turkey_chacha20_seal_stitch_avx2_asm (512 B x n512 interleaved with scalar Poly1305)
 *
 * The 8-block code keeps all 16 state words in ymm0..15. Only a0 is spilled, around the
 * rotations by 16/12 and 8/7, so that its register can hold the shuffle masks and serve as the
 * shift temporary.
 *
 * Every stack scratch and Win64 xmm save area is wiped before return.
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
.p2align 5
.L_sigma:
    .long 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
.p2align 5
.L_seq8:
    .long 0, 1, 2, 3, 4, 5, 6, 7
.p2align 5
.L_rot16:
    .byte 2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13
    .byte 2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13
.p2align 5
.L_rot8:
    .byte 3,0,1,2, 7,4,5,6, 11,8,9,10, 15,12,13,14
    .byte 3,0,1,2, 7,4,5,6, 11,8,9,10, 15,12,13,14
.p2align 5
.L_ctr_y2:
    .long 0, 0, 0, 0, 1, 0, 0, 0
.L_ctr_y2_p2:
    .long 2, 0, 0, 0, 3, 0, 0, 0
.L_ctr_y2_p4:
    .long 4, 0, 0, 0, 5, 0, 0, 0

/* 1-block (xmm0..5) and 2-block (ymm0..5) row rounds */
/* Uses only registers 0..5, so nothing is saved on Win64. */
.macro HROUND_A1 reg
    vpaddd  %\reg\()1, %\reg\()0, %\reg\()0
    vpxor   %\reg\()0, %\reg\()3, %\reg\()3
    vpshufb %\reg\()5, %\reg\()3, %\reg\()3
    vpaddd  %\reg\()3, %\reg\()2, %\reg\()2
    vpxor   %\reg\()2, %\reg\()1, %\reg\()1
    vpslld  $12, %\reg\()1, %\reg\()4
    vpsrld  $20, %\reg\()1, %\reg\()1
    vpxor   %\reg\()4, %\reg\()1, %\reg\()1
    vpaddd  %\reg\()1, %\reg\()0, %\reg\()0
    vpxor   %\reg\()0, %\reg\()3, %\reg\()3
    vpshufb .L_rot8(%rip), %\reg\()3, %\reg\()3
    vpaddd  %\reg\()3, %\reg\()2, %\reg\()2
    vpxor   %\reg\()2, %\reg\()1, %\reg\()1
    vpslld  $7, %\reg\()1, %\reg\()4
    vpsrld  $25, %\reg\()1, %\reg\()1
    vpxor   %\reg\()4, %\reg\()1, %\reg\()1
.endm

.macro HDROUND_A1 reg
    HROUND_A1 \reg
    vpshufd $0x39, %\reg\()1, %\reg\()1
    vpshufd $0x4e, %\reg\()2, %\reg\()2
    vpshufd $0x93, %\reg\()3, %\reg\()3
    HROUND_A1 \reg
    vpshufd $0x93, %\reg\()1, %\reg\()1
    vpshufd $0x4e, %\reg\()2, %\reg\()2
    vpshufd $0x39, %\reg\()3, %\reg\()3
.endm

/* 4-block (2x2-blk ymm0..7, rot16=ymm13, rot8=ymm14, tmp=ymm15). */
.macro HROUND_A2
    vpaddd  %ymm1, %ymm0, %ymm0; vpaddd  %ymm5, %ymm4, %ymm4
    vpxor   %ymm0, %ymm3, %ymm3; vpxor   %ymm4, %ymm7, %ymm7
    vpshufb %ymm13,%ymm3, %ymm3; vpshufb %ymm13,%ymm7, %ymm7
    vpaddd  %ymm3, %ymm2, %ymm2; vpaddd  %ymm7, %ymm6, %ymm6
    vpxor   %ymm2, %ymm1, %ymm1; vpxor   %ymm6, %ymm5, %ymm5
    vpslld  $(12), %ymm1, %ymm15;  vpsrld  $(20), %ymm1, %ymm1; vpxor %ymm15, %ymm1, %ymm1
    vpslld  $(12), %ymm5, %ymm15;  vpsrld  $(20), %ymm5, %ymm5; vpxor %ymm15, %ymm5, %ymm5
    vpaddd  %ymm1, %ymm0, %ymm0; vpaddd  %ymm5, %ymm4, %ymm4
    vpxor   %ymm0, %ymm3, %ymm3; vpxor   %ymm4, %ymm7, %ymm7
    vpshufb %ymm14,%ymm3, %ymm3; vpshufb %ymm14,%ymm7, %ymm7
    vpaddd  %ymm3, %ymm2, %ymm2; vpaddd  %ymm7, %ymm6, %ymm6
    vpxor   %ymm2, %ymm1, %ymm1; vpxor   %ymm6, %ymm5, %ymm5
    vpslld  $(7), %ymm1, %ymm15;   vpsrld  $(25), %ymm1, %ymm1; vpxor %ymm15, %ymm1, %ymm1
    vpslld  $(7), %ymm5, %ymm15;   vpsrld  $(25), %ymm5, %ymm5; vpxor %ymm15, %ymm5, %ymm5
.endm

.macro HDROUND_A2
    HROUND_A2
    vpshufd $(0x39), %ymm1, %ymm1; vpshufd $(0x4e), %ymm2, %ymm2; vpshufd $(0x93), %ymm3, %ymm3
    vpshufd $(0x39), %ymm5, %ymm5; vpshufd $(0x4e), %ymm6, %ymm6; vpshufd $(0x93), %ymm7, %ymm7
    HROUND_A2
    vpshufd $(0x93), %ymm1, %ymm1; vpshufd $(0x4e), %ymm2, %ymm2; vpshufd $(0x39), %ymm3, %ymm3
    vpshufd $(0x93), %ymm5, %ymm5; vpshufd $(0x4e), %ymm6, %ymm6; vpshufd $(0x39), %ymm7, %ymm7
.endm

/* 6-block (3x2-blk ymm0..11, rot16=ymm12, rot8=ymm13, temps=ymm14..15). */
.macro HROUND_A3
    vpaddd  %ymm1, %ymm0, %ymm0; vpaddd  %ymm5, %ymm4, %ymm4; vpaddd  %ymm9,  %ymm8,  %ymm8
    vpxor   %ymm0, %ymm3, %ymm3; vpxor   %ymm4, %ymm7, %ymm7; vpxor   %ymm8,  %ymm11, %ymm11
    vpshufb %ymm12,%ymm3, %ymm3; vpshufb %ymm12,%ymm7, %ymm7; vpshufb %ymm12, %ymm11, %ymm11
    vpaddd  %ymm3, %ymm2, %ymm2; vpaddd  %ymm7, %ymm6, %ymm6; vpaddd  %ymm11, %ymm10, %ymm10
    vpxor   %ymm2, %ymm1, %ymm1; vpxor   %ymm6, %ymm5, %ymm5; vpxor   %ymm10, %ymm9,  %ymm9
    vpslld  $(12), %ymm1, %ymm14;  vpsrld  $(20), %ymm1, %ymm1;   vpxor   %ymm14, %ymm1,  %ymm1
    vpslld  $(12), %ymm5, %ymm15;  vpsrld  $(20), %ymm5, %ymm5;   vpxor   %ymm15, %ymm5,  %ymm5
    vpslld  $(12), %ymm9, %ymm14;  vpsrld  $(20), %ymm9, %ymm9;   vpxor   %ymm14, %ymm9,  %ymm9
    vpaddd  %ymm1, %ymm0, %ymm0; vpaddd  %ymm5, %ymm4, %ymm4; vpaddd  %ymm9,  %ymm8,  %ymm8
    vpxor   %ymm0, %ymm3, %ymm3; vpxor   %ymm4, %ymm7, %ymm7; vpxor   %ymm8,  %ymm11, %ymm11
    vpshufb %ymm13,%ymm3, %ymm3; vpshufb %ymm13,%ymm7, %ymm7; vpshufb %ymm13, %ymm11, %ymm11
    vpaddd  %ymm3, %ymm2, %ymm2; vpaddd  %ymm7, %ymm6, %ymm6; vpaddd  %ymm11, %ymm10, %ymm10
    vpxor   %ymm2, %ymm1, %ymm1; vpxor   %ymm6, %ymm5, %ymm5; vpxor   %ymm10, %ymm9,  %ymm9
    vpslld  $(7), %ymm1, %ymm14;   vpsrld  $(25), %ymm1, %ymm1;   vpxor   %ymm14, %ymm1,  %ymm1
    vpslld  $(7), %ymm5, %ymm15;   vpsrld  $(25), %ymm5, %ymm5;   vpxor   %ymm15, %ymm5,  %ymm5
    vpslld  $(7), %ymm9, %ymm14;   vpsrld  $(25), %ymm9, %ymm9;   vpxor   %ymm14, %ymm9,  %ymm9
.endm

.macro HDROUND_A3
    HROUND_A3
    vpshufd $(0x39),%ymm1,%ymm1; vpshufd $(0x4e),%ymm2,%ymm2; vpshufd $(0x93),%ymm3,%ymm3
    vpshufd $(0x39),%ymm5,%ymm5; vpshufd $(0x4e),%ymm6,%ymm6; vpshufd $(0x93),%ymm7,%ymm7
    vpshufd $(0x39),%ymm9,%ymm9; vpshufd $(0x4e),%ymm10,%ymm10; vpshufd $(0x93),%ymm11,%ymm11
    HROUND_A3
    vpshufd $(0x93),%ymm1,%ymm1; vpshufd $(0x4e),%ymm2,%ymm2; vpshufd $(0x39),%ymm3,%ymm3
    vpshufd $(0x93),%ymm5,%ymm5; vpshufd $(0x4e),%ymm6,%ymm6; vpshufd $(0x39),%ymm7,%ymm7
    vpshufd $(0x93),%ymm9,%ymm9; vpshufd $(0x4e),%ymm10,%ymm10; vpshufd $(0x39),%ymm11,%ymm11
.endm

/* Store 2 horizontal blocks (r0..r3) to dst + off (128 B). */
.macro STORE_H2 r0, r1, r2, r3, dst, off
    vmovdqu %xmm\r0, (\off +   0)(\dst)
    vmovdqu %xmm\r1, (\off +  16)(\dst)
    vmovdqu %xmm\r2, (\off +  32)(\dst)
    vmovdqu %xmm\r3, (\off +  48)(\dst)
    vextracti128 $1, %ymm\r0, (\off +  64)(\dst)
    vextracti128 $1, %ymm\r1, (\off +  80)(\dst)
    vextracti128 $1, %ymm\r2, (\off +  96)(\dst)
    vextracti128 $1, %ymm\r3, (\off + 112)(\dst)
.endm

/* 8-block (512 B) vertical macros */
/* 0(%rsp) is a 32 B spill slot for a0 around rot16/rot12 and rot8/rot7. */
.macro QR4_AVX2_ROTL a0,a1,a2,a3, b0,b1,b2,b3, c0,c1,c2,c3, d0,d1,d2,d3
    vpaddd  %ymm\b1, %ymm\a1, %ymm\a1; vpaddd  %ymm\b2, %ymm\a2, %ymm\a2
    vpaddd  %ymm\b3, %ymm\a3, %ymm\a3; vpaddd  %ymm\b0, %ymm\a0, %ymm\a0
    vpxor   %ymm\a1, %ymm\d1, %ymm\d1; vpxor   %ymm\a2, %ymm\d2, %ymm\d2
    vpxor   %ymm\a3, %ymm\d3, %ymm\d3; vpxor   %ymm\a0, %ymm\d0, %ymm\d0
    vmovdqa %ymm\a0, 0(%rsp)
    vmovdqa .L_rot16(%rip), %ymm\a0
    vpshufb %ymm\a0, %ymm\d1, %ymm\d1; vpshufb %ymm\a0, %ymm\d2, %ymm\d2
    vpshufb %ymm\a0, %ymm\d3, %ymm\d3; vpshufb %ymm\a0, %ymm\d0, %ymm\d0
    vpaddd  %ymm\d1, %ymm\c1, %ymm\c1; vpaddd  %ymm\d2, %ymm\c2, %ymm\c2
    vpaddd  %ymm\d3, %ymm\c3, %ymm\c3; vpaddd  %ymm\d0, %ymm\c0, %ymm\c0
    vpxor   %ymm\c1, %ymm\b1, %ymm\b1; vpxor   %ymm\c2, %ymm\b2, %ymm\b2
    vpxor   %ymm\c3, %ymm\b3, %ymm\b3; vpxor   %ymm\c0, %ymm\b0, %ymm\b0
    vpslld  $12, %ymm\b1, %ymm\a0; vpsrld $20, %ymm\b1, %ymm\b1; vpxor %ymm\a0, %ymm\b1, %ymm\b1
    vpslld  $12, %ymm\b2, %ymm\a0; vpsrld $20, %ymm\b2, %ymm\b2; vpxor %ymm\a0, %ymm\b2, %ymm\b2
    vpslld  $12, %ymm\b3, %ymm\a0; vpsrld $20, %ymm\b3, %ymm\b3; vpxor %ymm\a0, %ymm\b3, %ymm\b3
    vpslld  $12, %ymm\b0, %ymm\a0; vpsrld $20, %ymm\b0, %ymm\b0; vpxor %ymm\a0, %ymm\b0, %ymm\b0
    vmovdqa 0(%rsp), %ymm\a0
    vpaddd  %ymm\b1, %ymm\a1, %ymm\a1; vpaddd  %ymm\b2, %ymm\a2, %ymm\a2
    vpaddd  %ymm\b3, %ymm\a3, %ymm\a3; vpaddd  %ymm\b0, %ymm\a0, %ymm\a0
    vpxor   %ymm\a1, %ymm\d1, %ymm\d1; vpxor   %ymm\a2, %ymm\d2, %ymm\d2
    vpxor   %ymm\a3, %ymm\d3, %ymm\d3; vpxor   %ymm\a0, %ymm\d0, %ymm\d0
    vmovdqa %ymm\a0, 0(%rsp)
    vmovdqa .L_rot8(%rip), %ymm\a0
    vpshufb %ymm\a0, %ymm\d1, %ymm\d1; vpshufb %ymm\a0, %ymm\d2, %ymm\d2
    vpshufb %ymm\a0, %ymm\d3, %ymm\d3; vpshufb %ymm\a0, %ymm\d0, %ymm\d0
    vpaddd  %ymm\d1, %ymm\c1, %ymm\c1; vpaddd  %ymm\d2, %ymm\c2, %ymm\c2
    vpaddd  %ymm\d3, %ymm\c3, %ymm\c3; vpaddd  %ymm\d0, %ymm\c0, %ymm\c0
    vpxor   %ymm\c1, %ymm\b1, %ymm\b1; vpxor   %ymm\c2, %ymm\b2, %ymm\b2
    vpxor   %ymm\c3, %ymm\b3, %ymm\b3; vpxor   %ymm\c0, %ymm\b0, %ymm\b0
    vpslld  $7, %ymm\b1, %ymm\a0; vpsrld $25, %ymm\b1, %ymm\b1; vpxor %ymm\a0, %ymm\b1, %ymm\b1
    vpslld  $7, %ymm\b2, %ymm\a0; vpsrld $25, %ymm\b2, %ymm\b2; vpxor %ymm\a0, %ymm\b2, %ymm\b2
    vpslld  $7, %ymm\b3, %ymm\a0; vpsrld $25, %ymm\b3, %ymm\b3; vpxor %ymm\a0, %ymm\b3, %ymm\b3
    vpslld  $7, %ymm\b0, %ymm\a0; vpsrld $25, %ymm\b0, %ymm\b0; vpxor %ymm\a0, %ymm\b0, %ymm\b0
    vmovdqa 0(%rsp), %ymm\a0
.endm

/* 32-byte transpose + XOR (src -> dst) for 8 blocks. Clobbers ymm12..15. */
.macro Y8_TX32_XOR a0,a1,a2,a3, b0,b1,b2,b3, boff, src, dst
    vpunpckldq  %ymm\a1, %ymm\a0, %ymm12; vpunpckhdq  %ymm\a1, %ymm\a0, %ymm13
    vpunpckldq  %ymm\a3, %ymm\a2, %ymm14; vpunpckhdq  %ymm\a3, %ymm\a2, %ymm15
    vpunpcklqdq %ymm14,  %ymm12,  %ymm\a0; vpunpckhqdq %ymm14,  %ymm12,  %ymm\a1
    vpunpcklqdq %ymm15,  %ymm13,  %ymm\a2; vpunpckhqdq %ymm15,  %ymm13,  %ymm\a3
    vpunpckldq  %ymm\b1, %ymm\b0, %ymm12; vpunpckhdq  %ymm\b1, %ymm\b0, %ymm13
    vpunpckldq  %ymm\b3, %ymm\b2, %ymm14; vpunpckhdq  %ymm\b3, %ymm\b2, %ymm15
    vpunpcklqdq %ymm14,  %ymm12,  %ymm\b0; vpunpckhqdq %ymm14,  %ymm12,  %ymm\b1
    vpunpcklqdq %ymm15,  %ymm13,  %ymm\b2; vpunpckhqdq %ymm15,  %ymm13,  %ymm\b3
    vperm2i128 $0x20, %ymm\b0, %ymm\a0, %ymm12; vperm2i128 $0x31, %ymm\b0, %ymm\a0, %ymm13
    vperm2i128 $0x20, %ymm\b1, %ymm\a1, %ymm14; vperm2i128 $0x31, %ymm\b1, %ymm\a1, %ymm15
    vpxor (0 * 64 + \boff)(\src), %ymm12, %ymm12; vmovdqu %ymm12, (0 * 64 + \boff)(\dst)
    vpxor (4 * 64 + \boff)(\src), %ymm13, %ymm13; vmovdqu %ymm13, (4 * 64 + \boff)(\dst)
    vpxor (1 * 64 + \boff)(\src), %ymm14, %ymm14; vmovdqu %ymm14, (1 * 64 + \boff)(\dst)
    vpxor (5 * 64 + \boff)(\src), %ymm15, %ymm15; vmovdqu %ymm15, (5 * 64 + \boff)(\dst)
    vperm2i128 $0x20, %ymm\b2, %ymm\a2, %ymm12; vperm2i128 $0x31, %ymm\b2, %ymm\a2, %ymm13
    vperm2i128 $0x20, %ymm\b3, %ymm\a3, %ymm14; vperm2i128 $0x31, %ymm\b3, %ymm\a3, %ymm15
    vpxor (2 * 64 + \boff)(\src), %ymm12, %ymm12; vmovdqu %ymm12, (2 * 64 + \boff)(\dst)
    vpxor (6 * 64 + \boff)(\src), %ymm13, %ymm13; vmovdqu %ymm13, (6 * 64 + \boff)(\dst)
    vpxor (3 * 64 + \boff)(\src), %ymm14, %ymm14; vmovdqu %ymm14, (3 * 64 + \boff)(\dst)
    vpxor (7 * 64 + \boff)(\src), %ymm15, %ymm15; vmovdqu %ymm15, (7 * 64 + \boff)(\dst)
.endm

/* 32-byte transpose + direct KS store (-> dst) for 8 blocks. Clobbers ymm12..15. */
.macro Y8_TX32_KS a0,a1,a2,a3, b0,b1,b2,b3, boff, dst
    vpunpckldq  %ymm\a1, %ymm\a0, %ymm12; vpunpckhdq  %ymm\a1, %ymm\a0, %ymm13
    vpunpckldq  %ymm\a3, %ymm\a2, %ymm14; vpunpckhdq  %ymm\a3, %ymm\a2, %ymm15
    vpunpcklqdq %ymm14,  %ymm12,  %ymm\a0; vpunpckhqdq %ymm14,  %ymm12,  %ymm\a1
    vpunpcklqdq %ymm15,  %ymm13,  %ymm\a2; vpunpckhqdq %ymm15,  %ymm13,  %ymm\a3
    vpunpckldq  %ymm\b1, %ymm\b0, %ymm12; vpunpckhdq  %ymm\b1, %ymm\b0, %ymm13
    vpunpckldq  %ymm\b3, %ymm\b2, %ymm14; vpunpckhdq  %ymm\b3, %ymm\b2, %ymm15
    vpunpcklqdq %ymm14,  %ymm12,  %ymm\b0; vpunpckhqdq %ymm14,  %ymm12,  %ymm\b1
    vpunpcklqdq %ymm15,  %ymm13,  %ymm\b2; vpunpckhqdq %ymm15,  %ymm13,  %ymm\b3
    vperm2i128 $0x20, %ymm\b0, %ymm\a0, %ymm12; vperm2i128 $0x31, %ymm\b0, %ymm\a0, %ymm13
    vperm2i128 $0x20, %ymm\b1, %ymm\a1, %ymm14; vperm2i128 $0x31, %ymm\b1, %ymm\a1, %ymm15
    vmovdqu %ymm12, (0 * 64 + \boff)(\dst); vmovdqu %ymm13, (4 * 64 + \boff)(\dst)
    vmovdqu %ymm14, (1 * 64 + \boff)(\dst); vmovdqu %ymm15, (5 * 64 + \boff)(\dst)
    vperm2i128 $0x20, %ymm\b2, %ymm\a2, %ymm12; vperm2i128 $0x31, %ymm\b2, %ymm\a2, %ymm13
    vperm2i128 $0x20, %ymm\b3, %ymm\a3, %ymm14; vperm2i128 $0x31, %ymm\b3, %ymm\a3, %ymm15
    vmovdqu %ymm12, (2 * 64 + \boff)(\dst); vmovdqu %ymm13, (6 * 64 + \boff)(\dst)
    vmovdqu %ymm14, (3 * 64 + \boff)(\dst); vmovdqu %ymm15, (7 * 64 + \boff)(\dst)
.endm

/* Broadcast initial 8-block state into ymm0..15 from kptr, ctr_mem, nptr. */
.macro Y8_LOAD_STATE kptr, ctr_mem, nptr
    vpbroadcastd (.L_sigma + 0)(%rip),  %ymm0
    vpbroadcastd (.L_sigma + 4)(%rip),  %ymm1
    vpbroadcastd (.L_sigma + 8)(%rip),  %ymm2
    vpbroadcastd (.L_sigma + 12)(%rip), %ymm3
    vpbroadcastd  0(\kptr), %ymm4;  vpbroadcastd  4(\kptr), %ymm5
    vpbroadcastd  8(\kptr), %ymm6;  vpbroadcastd 12(\kptr), %ymm7
    vpbroadcastd 16(\kptr), %ymm8;  vpbroadcastd 20(\kptr), %ymm9
    vpbroadcastd 24(\kptr), %ymm10; vpbroadcastd 28(\kptr), %ymm11
    vpbroadcastd \ctr_mem,  %ymm12; vpaddd .L_seq8(%rip), %ymm12, %ymm12
    vpbroadcastd  0(\nptr), %ymm13
    vpbroadcastd  4(\nptr), %ymm14
    vpbroadcastd  8(\nptr), %ymm15
.endm

/* Add initial state to x0..x7 (first half of epilogue; saves x12..x15 at 0..96(%rsp)). */
.macro Y8_ADD_LO kptr
    vmovdqa %ymm12,  0(%rsp); vmovdqa %ymm13, 32(%rsp)
    vmovdqa %ymm14, 64(%rsp); vmovdqa %ymm15, 96(%rsp)
    vpbroadcastd (.L_sigma + 0)(%rip),  %ymm12; vpaddd %ymm12, %ymm0, %ymm0
    vpbroadcastd (.L_sigma + 4)(%rip),  %ymm13; vpaddd %ymm13, %ymm1, %ymm1
    vpbroadcastd (.L_sigma + 8)(%rip),  %ymm14; vpaddd %ymm14, %ymm2, %ymm2
    vpbroadcastd (.L_sigma + 12)(%rip), %ymm15; vpaddd %ymm15, %ymm3, %ymm3
    vpbroadcastd  0(\kptr), %ymm12; vpaddd %ymm12, %ymm4, %ymm4
    vpbroadcastd  4(\kptr), %ymm13; vpaddd %ymm13, %ymm5, %ymm5
    vpbroadcastd  8(\kptr), %ymm14; vpaddd %ymm14, %ymm6, %ymm6
    vpbroadcastd 12(\kptr), %ymm15; vpaddd %ymm15, %ymm7, %ymm7
.endm

/* Add initial state to x8..x11 and x12..x15 (reloaded from 0..96(%rsp) into ymm0..3). */
.macro Y8_ADD_HI kptr, ctr_mem, nptr
    vmovdqa  0(%rsp), %ymm0; vmovdqa 32(%rsp), %ymm1
    vmovdqa 64(%rsp), %ymm2; vmovdqa 96(%rsp), %ymm3
    vpbroadcastd 16(\kptr), %ymm12; vpaddd %ymm12, %ymm8,  %ymm8
    vpbroadcastd 20(\kptr), %ymm13; vpaddd %ymm13, %ymm9,  %ymm9
    vpbroadcastd 24(\kptr), %ymm14; vpaddd %ymm14, %ymm10, %ymm10
    vpbroadcastd 28(\kptr), %ymm15; vpaddd %ymm15, %ymm11, %ymm11
    vpbroadcastd \ctr_mem,  %ymm12; vpaddd .L_seq8(%rip), %ymm12, %ymm12
    vpaddd       %ymm12,    %ymm0,  %ymm0
    vpbroadcastd  0(\nptr), %ymm13; vpaddd %ymm13, %ymm1, %ymm1
    vpbroadcastd  4(\nptr), %ymm14; vpaddd %ymm14, %ymm2, %ymm2
    vpbroadcastd  8(\nptr), %ymm15; vpaddd %ymm15, %ymm3, %ymm3
.endm

/*
 * Single scalar radix-2^64 Poly1305 step (mulx): h(r8..r10) = (h + m) * r(r11..r13).
 * Reads 16 B block from off(%rbx). Clobbers rax, rdx, rbp, r14, r15.
 */
.macro P64_S1 off
    addq    (\off + 0)(%rbx), %r8
    adcq    (\off + 8)(%rbx), %r9
    adcq    $1, %r10
    movq    %r8, %rdx
    mulxq   %r11, %rax, %rbp
    movq    %r9, %rdx
    mulxq   %r13, %r14, %r15
    movq    %r8, %rdx
    mulxq   %r12, %r8, %rdx
    addq    %rax, %r14
    adcq    %rbp, %r15
    movq    %r9, %rax
    xchgq   %rax, %rdx
    mulxq   %r11, %rdx, %rbp
    addq    %r8, %rdx
    adcq    %rax, %rbp
    movq    %r10, %r9
    imulq   %r13, %r9
    addq    %rdx, %r9
    adcq    $0, %rbp
    imulq   %r11, %r10
    addq    %r15, %r9
    adcq    %rbp, %r10
    movq    %r10, %rdx
    andq    $-4, %rdx
    movq    %r10, %r8
    shrq    $2, %r8
    addq    %rdx, %r8
    andl    $3, %r10d
    addq    %r14, %r8
    adcq    $0, %r9
    adcq    $0, %r10
.endm

/* Conditional scalar Poly1305 step for public remaining block count at 176(%rsp). */
.macro P64_S1_MAYBE
    cmpq    $(0), 176(%rsp)
    je      99f
    decq    176(%rsp)
    P64_S1  0
    addq    $(16), %rbx
99:
.endm

/*
 * AVX2 byte-exact XOR: dst(%r11) = src(%rdx) ^ ks(%rax) for len(%rcx) bytes.
 * Clobbers ymm0, ymm1, rax, rcx, rdx, r11, r10.
 */
.macro XOR_TAIL_BYTES
81:
    cmpq    $(32), %rcx
    jb      82f
    vmovdqu (%rdx), %ymm0
    vpxor   (%rax), %ymm0, %ymm0
    vmovdqu %ymm0, (%r11)
    addq    $(32), %rdx; addq $(32), %rax; addq $(32), %r11; subq $(32), %rcx
    jmp     81b
82:
    cmpq    $(16), %rcx
    jb      83f
    vmovdqu (%rdx), %xmm0
    vpxor   (%rax), %xmm0, %xmm0
    vmovdqu %xmm0, (%r11)
    addq    $(16), %rdx; addq $(16), %rax; addq $(16), %r11; subq $(16), %rcx
83:
    cmpq    $(8), %rcx
    jb      84f
    movq    (%rdx), %r10
    xorq    (%rax), %r10
    movq    %r10, (%r11)
    addq    $(8), %rdx; addq $(8), %rax; addq $(8), %r11; subq $(8), %rcx
84:
    testq   %rcx, %rcx
    jz      85f
    movzbq  (%rdx), %r10
    xorb    (%rax), %r10b
    movb    %r10b, (%r11)
    incq    %rdx; incq %rax; incq %r11; decq %rcx
    jmp     84b
85:
    xorl    %r10d, %r10d
.endm

/* Byte-exact copy: dst(%r11) = ks(%rax) for len(%rcx) bytes. */
.macro COPY_TAIL_BYTES
86:
    cmpq    $(32), %rcx
    jb      87f
    vmovdqu (%rax), %ymm0
    vmovdqu %ymm0, (%r11)
    addq    $(32), %rax; addq $(32), %r11; subq $(32), %rcx
    jmp     86b
87:
    cmpq    $(16), %rcx
    jb      88f
    vmovdqu (%rax), %xmm0
    vmovdqu %xmm0, (%r11)
    addq    $(16), %rax; addq $(16), %r11; subq $(16), %rcx
88:
    cmpq    $(8), %rcx
    jb      89f
    movq    (%rax), %r10
    movq    %r10, (%r11)
    addq    $(8), %rax; addq $(8), %r11; subq $(8), %rcx
89:
    testq   %rcx, %rcx
    jz      90f
    movb    (%rax), %r10b
    movb    %r10b, (%r11)
    incq    %rax; incq %r11; decq %rcx
    jmp     89b
90:
    xorl    %r10d, %r10d
.endm

/* Zero n_ymm * 32 B starting at base(%rsp) using ymm0 (already zeroed). */
.macro ZERO_STACK_YMM base, count
    .set _off, \base
    .rept \count
    vmovdqa %ymm0, _off(%rsp)
    .set _off, _off + 32
    .endr
.endm

/*
 * void turkey_chacha20_block_avx2(out[64], key[32], ctr, nonce[12])
 * xmm0..xmm5 only: no stack, no Win64 saves, no vzeroupper.
 */
FUNC_BEGIN(turkey_chacha20_block_avx2)
    vmovdqu .L_sigma(%rip), %xmm0
    vmovdqu  0(ARG2), %xmm1
    vmovdqu 16(ARG2), %xmm2
#if ABI_WIN64
    vmovd   %r8d, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
#else
    vmovd   %edx, %xmm3
    vpinsrd $1, 0(%rcx), %xmm3, %xmm3
    vpinsrd $2, 4(%rcx), %xmm3, %xmm3
    vpinsrd $3, 8(%rcx), %xmm3, %xmm3
#endif
    vmovdqa .L_rot16(%rip), %xmm5
    movl    $10, %eax
.p2align 4
1:
    HDROUND_A1 xmm
    decl    %eax
    jnz     1b
    vpaddd  .L_sigma(%rip), %xmm0, %xmm0
    vpaddd   0(ARG2), %xmm1, %xmm1
    vpaddd  16(ARG2), %xmm2, %xmm2
#if ABI_WIN64
    vmovd   %r8d, %xmm4
    vpinsrd $1, 0(%r9), %xmm4, %xmm4
    vpinsrd $2, 4(%r9), %xmm4, %xmm4
    vpinsrd $3, 8(%r9), %xmm4, %xmm4
#else
    vmovd   %edx, %xmm4
    vpinsrd $1, 0(%rcx), %xmm4, %xmm4
    vpinsrd $2, 4(%rcx), %xmm4, %xmm4
    vpinsrd $3, 8(%rcx), %xmm4, %xmm4
#endif
    vpaddd  %xmm4, %xmm3, %xmm3
    vmovdqu %xmm0,  0(ARG1)
    vmovdqu %xmm1, 16(ARG1)
    vmovdqu %xmm2, 32(ARG1)
    vmovdqu %xmm3, 48(ARG1)
    ret
FUNC_END(turkey_chacha20_block_avx2)

/*
 * void turkey_hchacha20_avx2(out[32], key[32], nonce16[16])
 * xmm0..xmm5 only: no stack, no Win64 saves, no vzeroupper.
 */
FUNC_BEGIN(turkey_hchacha20_avx2)
    vmovdqu .L_sigma(%rip), %xmm0
    vmovdqu  0(ARG2), %xmm1
    vmovdqu 16(ARG2), %xmm2
    vmovdqu  0(ARG3), %xmm3
    vmovdqa .L_rot16(%rip), %xmm5
    movl    $10, %eax
.p2align 4
1:
    HDROUND_A1 xmm
    decl    %eax
    jnz     1b
    vmovdqu %xmm0,  0(ARG1)
    vmovdqu %xmm3, 16(ARG1)
    ret
FUNC_END(turkey_hchacha20_avx2)

/*
 * size_t turkey_chacha20_ks_avx2(ks, len, key[32], ctr, nonce[12])
 * Writes whole blocks (64/128/256/384/512 B, at least min(len, 512)).
 */
FUNC_BEGIN(turkey_chacha20_ks_avx2)
#if ABI_WIN64
    movq    %rcx, %r11              /* ks    */
    movq    %rdx, %rcx              /* len   */
    movl    %r9d, %r10d             /* ctr   */
    movq    40(%rsp), %r9           /* nonce */
    /* r8 = key already in place */
#else
    movq    %rdi, %r11              /* ks    */
    movl    %ecx, %r10d             /* ctr   */
    movq    %rsi, %rcx              /* len   */
    movq    %r8,  %r9               /* nonce */
    movq    %rdx, %r8               /* key   */
#endif
    cmpq    $384, %rcx
    ja      .L_a2_ks_8
    cmpq    $256, %rcx
    ja      .L_a2_ks_6
    cmpq    $128, %rcx
    ja      .L_a2_ks_4
    cmpq    $64, %rcx
    ja      .L_a2_ks_2

    /* 1 block -> 64 B (ymm0..5 only -> no Win64 saves, no stack). */
    vmovdqu .L_sigma(%rip), %xmm0
    vmovdqu  0(%r8), %xmm1
    vmovdqu 16(%r8), %xmm2
    vmovd   %r10d, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
    vmovdqa .L_rot16(%rip), %xmm5
    movl    $10, %eax
.p2align 4
1:
    HDROUND_A1 xmm
    decl    %eax
    jnz     1b
    vpaddd  .L_sigma(%rip), %xmm0, %xmm0
    vpaddd   0(%r8), %xmm1, %xmm1
    vpaddd  16(%r8), %xmm2, %xmm2
    vmovd   %r10d, %xmm4
    vpinsrd $1, 0(%r9), %xmm4, %xmm4
    vpinsrd $2, 4(%r9), %xmm4, %xmm4
    vpinsrd $3, 8(%r9), %xmm4, %xmm4
    vpaddd  %xmm4, %xmm3, %xmm3
    vmovdqu %xmm0,  0(%r11); vmovdqu %xmm1, 16(%r11)
    vmovdqu %xmm2, 32(%r11); vmovdqu %xmm3, 48(%r11)
    movl    $64, %eax
    ret

.p2align 4
.L_a2_ks_2:
    /* 2 blocks -> 128 B (ymm0..5 only -> no Win64 saves, no stack). */
    vbroadcasti128 .L_sigma(%rip), %ymm0
    vbroadcasti128  0(%r8), %ymm1
    vbroadcasti128 16(%r8), %ymm2
    vmovd   %r10d, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vpaddd  .L_ctr_y2(%rip), %ymm3, %ymm3
    vmovdqa .L_rot16(%rip), %ymm5
    movl    $10, %eax
.p2align 4
2:
    HDROUND_A1 ymm
    decl    %eax
    jnz     2b
    vbroadcasti128 .L_sigma(%rip), %ymm4; vpaddd %ymm4, %ymm0, %ymm0
    vbroadcasti128  0(%r8), %ymm4;        vpaddd %ymm4, %ymm1, %ymm1
    vbroadcasti128 16(%r8), %ymm4;        vpaddd %ymm4, %ymm2, %ymm2
    vmovd   %r10d, %xmm4
    vpinsrd $1, 0(%r9), %xmm4, %xmm4
    vpinsrd $2, 4(%r9), %xmm4, %xmm4
    vpinsrd $3, 8(%r9), %xmm4, %xmm4
    vinserti128 $1, %xmm4, %ymm4, %ymm4
    vpaddd  .L_ctr_y2(%rip), %ymm4, %ymm4
    vpaddd  %ymm4, %ymm3, %ymm3
    STORE_H2 0, 1, 2, 3, %r11, 0
    vzeroupper
    movl    $128, %eax
    ret

.p2align 4
.L_a2_ks_4:
    /* 4 blocks -> 256 B (2x2-blk ymm0..15). */
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    vbroadcasti128 .L_sigma(%rip), %ymm8
    vbroadcasti128  0(%r8), %ymm9
    vbroadcasti128 16(%r8), %ymm10
    vmovd   %r10d, %xmm11
    vpinsrd $1, 0(%r9), %xmm11, %xmm11
    vpinsrd $2, 4(%r9), %xmm11, %xmm11
    vpinsrd $3, 8(%r9), %xmm11, %xmm11
    vinserti128 $1, %xmm11, %ymm11, %ymm11
    vpaddd  .L_ctr_y2_p2(%rip), %ymm11, %ymm12
    vpaddd  .L_ctr_y2(%rip),    %ymm11, %ymm11
    vmovdqa .L_rot16(%rip), %ymm13
    vmovdqa .L_rot8(%rip),  %ymm14
    vmovdqa %ymm8,  %ymm0; vmovdqa %ymm9,  %ymm1; vmovdqa %ymm10, %ymm2; vmovdqa %ymm11, %ymm3
    vmovdqa %ymm8,  %ymm4; vmovdqa %ymm9,  %ymm5; vmovdqa %ymm10, %ymm6; vmovdqa %ymm12, %ymm7
    movl    $10, %eax
.p2align 4
3:
    HDROUND_A2
    decl    %eax
    jnz     3b
    vpaddd  %ymm8,  %ymm0, %ymm0; vpaddd %ymm9,  %ymm1, %ymm1
    vpaddd  %ymm10, %ymm2, %ymm2; vpaddd %ymm11, %ymm3, %ymm3
    vpaddd  %ymm8,  %ymm4, %ymm4; vpaddd %ymm9,  %ymm5, %ymm5
    vpaddd  %ymm10, %ymm6, %ymm6; vpaddd %ymm12, %ymm7, %ymm7
    STORE_H2 0, 1, 2, 3, %r11, 0
    STORE_H2 4, 5, 6, 7, %r11, 128
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    vpxor   %ymm0, %ymm0, %ymm0
    vmovdqu %ymm0,   0(%rsp); vmovdqu %ymm0,  32(%rsp); vmovdqu %ymm0,  64(%rsp)
    vmovdqu %ymm0,  96(%rsp); vmovdqu %ymm0, 128(%rsp)
    addq    $168, %rsp
#endif
    vzeroupper
    movl    $256, %eax
    ret

.p2align 4
.L_a2_ks_6:
    /* 6 blocks -> 384 B (3x2-blk ymm0..15). */
    pushq   %rbp
    movq    %rsp, %rbp
    andq    $-32, %rsp
#if ABI_WIN64
    subq    $288, %rsp              /* 0..95: d0..d2, 96..255: Win64 xmm6..15 */
    SAVE_XMMS_WIN64 96
#else
    subq    $96, %rsp               /* 0..95: d0..d2 */
#endif
    vbroadcasti128 .L_sigma(%rip), %ymm0; vmovdqa %ymm0, %ymm4; vmovdqa %ymm0, %ymm8
    vbroadcasti128  0(%r8), %ymm1;        vmovdqa %ymm1, %ymm5; vmovdqa %ymm1, %ymm9
    vbroadcasti128 16(%r8), %ymm2;        vmovdqa %ymm2, %ymm6; vmovdqa %ymm2, %ymm10
    vmovd   %r10d, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vpaddd  .L_ctr_y2_p2(%rip), %ymm3, %ymm7
    vpaddd  .L_ctr_y2_p4(%rip), %ymm3, %ymm11
    vpaddd  .L_ctr_y2(%rip),    %ymm3, %ymm3
    vmovdqa %ymm3,  0(%rsp); vmovdqa %ymm7, 32(%rsp); vmovdqa %ymm11, 64(%rsp)
    vmovdqa .L_rot16(%rip), %ymm12
    vmovdqa .L_rot8(%rip),  %ymm13
    movl    $10, %eax
.p2align 4
4:
    HDROUND_A3
    decl    %eax
    jnz     4b
    vbroadcasti128 .L_sigma(%rip), %ymm14
    vpaddd  %ymm14, %ymm0, %ymm0; vpaddd %ymm14, %ymm4, %ymm4; vpaddd %ymm14, %ymm8,  %ymm8
    vbroadcasti128  0(%r8), %ymm14
    vpaddd  %ymm14, %ymm1, %ymm1; vpaddd %ymm14, %ymm5, %ymm5; vpaddd %ymm14, %ymm9,  %ymm9
    vbroadcasti128 16(%r8), %ymm14
    vpaddd  %ymm14, %ymm2, %ymm2; vpaddd %ymm14, %ymm6, %ymm6; vpaddd %ymm14, %ymm10, %ymm10
    vpaddd   0(%rsp), %ymm3,  %ymm3
    vpaddd  32(%rsp), %ymm7,  %ymm7
    vpaddd  64(%rsp), %ymm11, %ymm11
    STORE_H2 0, 1,  2,  3, %r11,   0
    STORE_H2 4, 5,  6,  7, %r11, 128
    STORE_H2 8, 9, 10, 11, %r11, 256
#if ABI_WIN64
    RESTORE_XMMS_WIN64 96
#endif
    vpxor   %ymm0, %ymm0, %ymm0
#if ABI_WIN64
    ZERO_STACK_YMM 0, 8
#else
    ZERO_STACK_YMM 0, 3
#endif
    vzeroupper
    movq    %rbp, %rsp
    popq    %rbp
    movl    $384, %eax
    ret

.p2align 4
.L_a2_ks_8:
    /* 8 blocks -> 512 B (vertical). */
    pushq   %rbp
    movq    %rsp, %rbp
    andq    $-32, %rsp
#if ABI_WIN64
    subq    $320, %rsp              /* 0..127: spill/save, 128: ctr, 160..319: Win64 xmms */
    SAVE_XMMS_WIN64 160
#else
    subq    $160, %rsp
#endif
    movl    %r10d, 128(%rsp)
    Y8_LOAD_STATE %r8, 128(%rsp), %r9
    movl    $10, %eax
.p2align 4
5:
    QR4_AVX2_ROTL 0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15
    QR4_AVX2_ROTL 0,1,2,3, 5,6,7,4, 10,11,8,9, 15,12,13,14
    decl    %eax
    jnz     5b
    Y8_ADD_LO %r8
    Y8_TX32_KS 0,1,2,3, 4,5,6,7, 0, %r11
    Y8_ADD_HI %r8, 128(%rsp), %r9
    Y8_TX32_KS 8,9,10,11, 0,1,2,3, 32, %r11
#if ABI_WIN64
    RESTORE_XMMS_WIN64 160
#endif
    vpxor   %ymm0, %ymm0, %ymm0
#if ABI_WIN64
    ZERO_STACK_YMM 0, 10
#else
    ZERO_STACK_YMM 0, 5
#endif
    vzeroupper
    movq    %rbp, %rsp
    popq    %rbp
    movl    $512, %eax
    ret
FUNC_END(turkey_chacha20_ks_avx2)

/*
 * void turkey_chacha20_otk_xor_avx2(otk[32], out, in, len, key[32], nonce[12])
 * Supports 1 <= len <= 448. Exactly 64 B uses no stack and no Win64 saves.
 */
FUNC_BEGIN(turkey_chacha20_otk_xor_avx2)
#if ABI_WIN64
    movq    %rcx, %r10              /* otk   */
    movq    %rdx, %r11              /* out   */
    movq    %r8,  %rdx              /* in    */
    movq    %r9,  %rcx              /* len   */
    movq    40(%rsp), %r8           /* key   */
    movq    48(%rsp), %r9           /* nonce */
#else
    movq    %rdi, %r10              /* otk   */
    movq    %rsi, %r11              /* out   */
    /* rdx=in, rcx=len, r8=key, r9=nonce */
#endif
    cmpq    $64, %rcx
    ja      .L_a2_ox_gt64

    /* 1..64 B: 2-block horizontal ymm0..5 (no Win64 saves). */
    vbroadcasti128 .L_sigma(%rip), %ymm0
    vbroadcasti128  0(%r8), %ymm1
    vbroadcasti128 16(%r8), %ymm2
    xorl    %eax, %eax
    vmovd   %eax, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vpaddd  .L_ctr_y2(%rip), %ymm3, %ymm3
    vmovdqa .L_rot16(%rip), %ymm5
    movl    $10, %eax
.p2align 4
1:
    HDROUND_A1 ymm
    decl    %eax
    jnz     1b
    vbroadcasti128 .L_sigma(%rip), %ymm4; vpaddd %ymm4, %ymm0, %ymm0
    vbroadcasti128  0(%r8), %ymm4;        vpaddd %ymm4, %ymm1, %ymm1
    vbroadcasti128 16(%r8), %ymm4;        vpaddd %ymm4, %ymm2, %ymm2
    xorl    %eax, %eax
    vmovd   %eax, %xmm4
    vpinsrd $1, 0(%r9), %xmm4, %xmm4
    vpinsrd $2, 4(%r9), %xmm4, %xmm4
    vpinsrd $3, 8(%r9), %xmm4, %xmm4
    vinserti128 $1, %xmm4, %ymm4, %ymm4
    vpaddd  .L_ctr_y2(%rip), %ymm4, %ymm4
    vpaddd  %ymm4, %ymm3, %ymm3
    /* Block 0 low 32 B -> otk */
    vmovdqu %xmm0,  0(%r10)
    vmovdqu %xmm1, 16(%r10)
    cmpq    $64, %rcx
    jne     .L_a2_ox_lt64
    /* Exactly 64 B: XOR straight from the registers, no stack. */
    vextracti128 $1, %ymm0, %xmm4; vpxor  0(%rdx), %xmm4, %xmm4; vmovdqu %xmm4,  0(%r11)
    vextracti128 $1, %ymm1, %xmm5; vpxor 16(%rdx), %xmm5, %xmm5; vmovdqu %xmm5, 16(%r11)
    vextracti128 $1, %ymm2, %xmm4; vpxor 32(%rdx), %xmm4, %xmm4; vmovdqu %xmm4, 32(%r11)
    vextracti128 $1, %ymm3, %xmm5; vpxor 48(%rdx), %xmm5, %xmm5; vmovdqu %xmm5, 48(%r11)
    vzeroupper
    ret

.L_a2_ox_lt64:
    subq    $72, %rsp
    vextracti128 $1, %ymm0,  0(%rsp)
    vextracti128 $1, %ymm1, 16(%rsp)
    vextracti128 $1, %ymm2, 32(%rsp)
    vextracti128 $1, %ymm3, 48(%rsp)
    movq    %rsp, %rax
    XOR_TAIL_BYTES
    vpxor   %ymm0, %ymm0, %ymm0
    vmovdqu %ymm0,  0(%rsp)
    vmovdqu %ymm0, 32(%rsp)
    addq    $72, %rsp
    vzeroupper
    ret

.p2align 4
.L_a2_ox_gt64:
    /* 65..448 B: generate 4/6/8 blocks into stack ks[0..511], copy otk, XOR, wipe. */
    pushq   %rbp
    movq    %rsp, %rbp
    andq    $-32, %rsp
#if ABI_WIN64
    subq    $832, %rsp              /* 0..127: scratch, 128..639: ks[512], 640..799: xmms */
    SAVE_XMMS_WIN64 640
#else
    subq    $640, %rsp              /* 0..127: scratch, 128..639: ks[512] */
#endif
    cmpq    $320, %rcx
    ja      .L_a2_ox_8
    cmpq    $192, %rcx
    ja      .L_a2_ox_6

    /* 65..192 B: 4 blocks (2x2-blk). */
    vbroadcasti128 .L_sigma(%rip), %ymm8
    vbroadcasti128  0(%r8), %ymm9
    vbroadcasti128 16(%r8), %ymm10
    xorl    %eax, %eax
    vmovd   %eax, %xmm11
    vpinsrd $1, 0(%r9), %xmm11, %xmm11
    vpinsrd $2, 4(%r9), %xmm11, %xmm11
    vpinsrd $3, 8(%r9), %xmm11, %xmm11
    vinserti128 $1, %xmm11, %ymm11, %ymm11
    vpaddd  .L_ctr_y2_p2(%rip), %ymm11, %ymm12
    vpaddd  .L_ctr_y2(%rip),    %ymm11, %ymm11
    vmovdqa .L_rot16(%rip), %ymm13
    vmovdqa .L_rot8(%rip),  %ymm14
    vmovdqa %ymm8,  %ymm0; vmovdqa %ymm9,  %ymm1; vmovdqa %ymm10, %ymm2; vmovdqa %ymm11, %ymm3
    vmovdqa %ymm8,  %ymm4; vmovdqa %ymm9,  %ymm5; vmovdqa %ymm10, %ymm6; vmovdqa %ymm12, %ymm7
    movl    $10, %eax
.p2align 4
2:
    HDROUND_A2
    decl    %eax
    jnz     2b
    vpaddd  %ymm8,  %ymm0, %ymm0; vpaddd %ymm9,  %ymm1, %ymm1
    vpaddd  %ymm10, %ymm2, %ymm2; vpaddd %ymm11, %ymm3, %ymm3
    vpaddd  %ymm8,  %ymm4, %ymm4; vpaddd %ymm9,  %ymm5, %ymm5
    vpaddd  %ymm10, %ymm6, %ymm6; vpaddd %ymm12, %ymm7, %ymm7
    vmovdqu %xmm0,  0(%r10); vmovdqu %xmm1, 16(%r10)
    vextracti128 $1, %ymm0, 128(%rsp); vextracti128 $1, %ymm1, 144(%rsp)
    vextracti128 $1, %ymm2, 160(%rsp); vextracti128 $1, %ymm3, 176(%rsp)
    STORE_H2 4, 5, 6, 7, %rsp, 192
    leaq    128(%rsp), %rax
    XOR_TAIL_BYTES
    jmp     .L_a2_ox_wipe

.p2align 4
.L_a2_ox_6:
    /* 193..320 B: 6 blocks (3x2-blk). */
    vbroadcasti128 .L_sigma(%rip), %ymm0; vmovdqa %ymm0, %ymm4; vmovdqa %ymm0, %ymm8
    vbroadcasti128  0(%r8), %ymm1;        vmovdqa %ymm1, %ymm5; vmovdqa %ymm1, %ymm9
    vbroadcasti128 16(%r8), %ymm2;        vmovdqa %ymm2, %ymm6; vmovdqa %ymm2, %ymm10
    xorl    %eax, %eax
    vmovd   %eax, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vpaddd  .L_ctr_y2_p2(%rip), %ymm3, %ymm7
    vpaddd  .L_ctr_y2_p4(%rip), %ymm3, %ymm11
    vpaddd  .L_ctr_y2(%rip),    %ymm3, %ymm3
    vmovdqa %ymm3,  0(%rsp); vmovdqa %ymm7, 32(%rsp); vmovdqa %ymm11, 64(%rsp)
    vmovdqa .L_rot16(%rip), %ymm12
    vmovdqa .L_rot8(%rip),  %ymm13
    movl    $10, %eax
.p2align 4
3:
    HDROUND_A3
    decl    %eax
    jnz     3b
    vbroadcasti128 .L_sigma(%rip), %ymm14
    vpaddd  %ymm14, %ymm0, %ymm0; vpaddd %ymm14, %ymm4, %ymm4; vpaddd %ymm14, %ymm8,  %ymm8
    vbroadcasti128  0(%r8), %ymm14
    vpaddd  %ymm14, %ymm1, %ymm1; vpaddd %ymm14, %ymm5, %ymm5; vpaddd %ymm14, %ymm9,  %ymm9
    vbroadcasti128 16(%r8), %ymm14
    vpaddd  %ymm14, %ymm2, %ymm2; vpaddd %ymm14, %ymm6, %ymm6; vpaddd %ymm14, %ymm10, %ymm10
    vpaddd   0(%rsp), %ymm3,  %ymm3
    vpaddd  32(%rsp), %ymm7,  %ymm7
    vpaddd  64(%rsp), %ymm11, %ymm11
    vmovdqu %xmm0,  0(%r10); vmovdqu %xmm1, 16(%r10)
    /* len > 192 -> blocks 1, 2, 3 (192 B) are XORed straight from the registers. */
    vextracti128 $1, %ymm0, %xmm14; vpxor   0(%rdx), %xmm14, %xmm14; vmovdqu %xmm14,   0(%r11)
    vextracti128 $1, %ymm1, %xmm15; vpxor  16(%rdx), %xmm15, %xmm15; vmovdqu %xmm15,  16(%r11)
    vextracti128 $1, %ymm2, %xmm14; vpxor  32(%rdx), %xmm14, %xmm14; vmovdqu %xmm14,  32(%r11)
    vextracti128 $1, %ymm3, %xmm15; vpxor  48(%rdx), %xmm15, %xmm15; vmovdqu %xmm15,  48(%r11)
    vpxor  64(%rdx), %xmm4, %xmm14; vmovdqu %xmm14,  64(%r11)
    vpxor  80(%rdx), %xmm5, %xmm15; vmovdqu %xmm15,  80(%r11)
    vpxor  96(%rdx), %xmm6, %xmm14; vmovdqu %xmm14,  96(%r11)
    vpxor 112(%rdx), %xmm7, %xmm15; vmovdqu %xmm15, 112(%r11)
    vextracti128 $1, %ymm4, %xmm14; vpxor 128(%rdx), %xmm14, %xmm14; vmovdqu %xmm14, 128(%r11)
    vextracti128 $1, %ymm5, %xmm15; vpxor 144(%rdx), %xmm15, %xmm15; vmovdqu %xmm15, 144(%r11)
    vextracti128 $1, %ymm6, %xmm14; vpxor 160(%rdx), %xmm14, %xmm14; vmovdqu %xmm14, 160(%r11)
    vextracti128 $1, %ymm7, %xmm15; vpxor 176(%rdx), %xmm15, %xmm15; vmovdqu %xmm15, 176(%r11)
    addq    $192, %rdx; addq $192, %r11; subq $192, %rcx
    cmpq    $64, %rcx
    jb      .L_a2_ox_6_tail
    vpxor   0(%rdx), %xmm8,  %xmm14; vmovdqu %xmm14,  0(%r11)
    vpxor  16(%rdx), %xmm9,  %xmm15; vmovdqu %xmm15, 16(%r11)
    vpxor  32(%rdx), %xmm10, %xmm14; vmovdqu %xmm14, 32(%r11)
    vpxor  48(%rdx), %xmm11, %xmm15; vmovdqu %xmm15, 48(%r11)
    subq    $64, %rcx
    jz      .L_a2_ox_6_wipe_fast
    addq    $64, %rdx; addq $64, %r11
    vextracti128 $1, %ymm8,  128(%rsp); vextracti128 $1, %ymm9,  144(%rsp)
    vextracti128 $1, %ymm10, 160(%rsp); vextracti128 $1, %ymm11, 176(%rsp)
    leaq    128(%rsp), %rax
    XOR_TAIL_BYTES
    jmp     .L_a2_ox_wipe
.L_a2_ox_6_tail:
    vmovdqu %xmm8,  128(%rsp); vmovdqu %xmm9,  144(%rsp)
    vmovdqu %xmm10, 160(%rsp); vmovdqu %xmm11, 176(%rsp)
    leaq    128(%rsp), %rax
    XOR_TAIL_BYTES
    jmp     .L_a2_ox_wipe
.L_a2_ox_6_wipe_fast:
#if ABI_WIN64
    RESTORE_XMMS_WIN64 640
#endif
    vpxor   %ymm0, %ymm0, %ymm0
    ZERO_STACK_YMM 0, 3
#if ABI_WIN64
    ZERO_STACK_YMM 640, 5
#endif
    vzeroupper
    movq    %rbp, %rsp
    popq    %rbp
    ret

.p2align 4
.L_a2_ox_8:
    /* 321..448 B: 8 blocks (4-col vertical) into 128..639(%rsp). */
    vpbroadcastd (.L_sigma + 0)(%rip),  %ymm0
    vpbroadcastd (.L_sigma + 4)(%rip),  %ymm1
    vpbroadcastd (.L_sigma + 8)(%rip),  %ymm2
    vpbroadcastd (.L_sigma + 12)(%rip), %ymm3
    vpbroadcastd  0(%r8), %ymm4;  vpbroadcastd  4(%r8), %ymm5
    vpbroadcastd  8(%r8), %ymm6;  vpbroadcastd 12(%r8), %ymm7
    vpbroadcastd 16(%r8), %ymm8;  vpbroadcastd 20(%r8), %ymm9
    vpbroadcastd 24(%r8), %ymm10; vpbroadcastd 28(%r8), %ymm11
    vmovdqa .L_seq8(%rip), %ymm12
    vpbroadcastd  0(%r9), %ymm13; vpbroadcastd 4(%r9), %ymm14; vpbroadcastd 8(%r9), %ymm15
    movl    $10, %eax
.p2align 4
4:
    QR4_AVX2_ROTL 0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15
    QR4_AVX2_ROTL 0,1,2,3, 5,6,7,4, 10,11,8,9, 15,12,13,14
    decl    %eax
    jnz     4b
    leaq    128(%rsp), %rax
    Y8_ADD_LO %r8
    Y8_TX32_KS 0,1,2,3, 4,5,6,7, 0, %rax
    vmovdqa  0(%rsp), %ymm0; vmovdqa 32(%rsp), %ymm1
    vmovdqa 64(%rsp), %ymm2; vmovdqa 96(%rsp), %ymm3
    vpbroadcastd 16(%r8), %ymm12; vpaddd %ymm12, %ymm8,  %ymm8
    vpbroadcastd 20(%r8), %ymm13; vpaddd %ymm13, %ymm9,  %ymm9
    vpbroadcastd 24(%r8), %ymm14; vpaddd %ymm14, %ymm10, %ymm10
    vpbroadcastd 28(%r8), %ymm15; vpaddd %ymm15, %ymm11, %ymm11
    vpaddd  .L_seq8(%rip), %ymm0, %ymm0
    vpbroadcastd  0(%r9), %ymm13; vpaddd %ymm13, %ymm1, %ymm1
    vpbroadcastd  4(%r9), %ymm14; vpaddd %ymm14, %ymm2, %ymm2
    vpbroadcastd  8(%r9), %ymm15; vpaddd %ymm15, %ymm3, %ymm3
    Y8_TX32_KS 8,9,10,11, 0,1,2,3, 32, %rax
    vmovdqu 128(%rsp), %ymm0
    vmovdqu %ymm0, (%r10)           /* block 0 low 32 B -> otk */
    leaq    192(%rsp), %rax
    XOR_TAIL_BYTES

.L_a2_ox_wipe:
#if ABI_WIN64
    RESTORE_XMMS_WIN64 640
#endif
    vpxor   %ymm0, %ymm0, %ymm0
#if ABI_WIN64
    ZERO_STACK_YMM 0, 25
#else
    ZERO_STACK_YMM 0, 20
#endif
    vzeroupper
    movq    %rbp, %rsp
    popq    %rbp
    ret
FUNC_END(turkey_chacha20_otk_xor_avx2)

/*
 * void turkey_chacha20_otk_ks_avx2(otk[32], ks_out, len, key[32], nonce[12])
 * Supports 1 <= len <= 448.
 */
FUNC_BEGIN(turkey_chacha20_otk_ks_avx2)
#if ABI_WIN64
    movq    %rcx, %r10              /* otk    */
    movq    %rdx, %r11              /* ks_out */
    movq    %r8,  %rcx              /* len    */
    movq    %r9,  %r8               /* key    */
    movq    40(%rsp), %r9           /* nonce  */
#else
    movq    %rdi, %r10              /* otk    */
    movq    %rsi, %r11              /* ks_out */
    movq    %r8,  %r9               /* nonce  */
    movq    %rcx, %r8               /* key    */
    movq    %rdx, %rcx              /* len    */
#endif
    cmpq    $64, %rcx
    ja      .L_a2_ok_gt64

    /* 1..64 B: 2-block horizontal ymm0..5 (no Win64 saves). */
    vbroadcasti128 .L_sigma(%rip), %ymm0
    vbroadcasti128  0(%r8), %ymm1
    vbroadcasti128 16(%r8), %ymm2
    xorl    %eax, %eax
    vmovd   %eax, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vpaddd  .L_ctr_y2(%rip), %ymm3, %ymm3
    vmovdqa .L_rot16(%rip), %ymm5
    movl    $10, %eax
.p2align 4
1:
    HDROUND_A1 ymm
    decl    %eax
    jnz     1b
    vbroadcasti128 .L_sigma(%rip), %ymm4; vpaddd %ymm4, %ymm0, %ymm0
    vbroadcasti128  0(%r8), %ymm4;        vpaddd %ymm4, %ymm1, %ymm1
    vbroadcasti128 16(%r8), %ymm4;        vpaddd %ymm4, %ymm2, %ymm2
    xorl    %eax, %eax
    vmovd   %eax, %xmm4
    vpinsrd $1, 0(%r9), %xmm4, %xmm4
    vpinsrd $2, 4(%r9), %xmm4, %xmm4
    vpinsrd $3, 8(%r9), %xmm4, %xmm4
    vinserti128 $1, %xmm4, %ymm4, %ymm4
    vpaddd  .L_ctr_y2(%rip), %ymm4, %ymm4
    vpaddd  %ymm4, %ymm3, %ymm3
    vmovdqu %xmm0,  0(%r10)
    vmovdqu %xmm1, 16(%r10)
    cmpq    $64, %rcx
    jne     .L_a2_ok_lt64
    vextracti128 $1, %ymm0,  0(%r11)
    vextracti128 $1, %ymm1, 16(%r11)
    vextracti128 $1, %ymm2, 32(%r11)
    vextracti128 $1, %ymm3, 48(%r11)
    vzeroupper
    ret

.L_a2_ok_lt64:
    subq    $72, %rsp
    vextracti128 $1, %ymm0,  0(%rsp)
    vextracti128 $1, %ymm1, 16(%rsp)
    vextracti128 $1, %ymm2, 32(%rsp)
    vextracti128 $1, %ymm3, 48(%rsp)
    movq    %rsp, %rax
    COPY_TAIL_BYTES
    vpxor   %ymm0, %ymm0, %ymm0
    vmovdqu %ymm0,  0(%rsp)
    vmovdqu %ymm0, 32(%rsp)
    addq    $72, %rsp
    vzeroupper
    ret

.p2align 4
.L_a2_ok_gt64:
    pushq   %rbp
    movq    %rsp, %rbp
    andq    $-32, %rsp
#if ABI_WIN64
    subq    $832, %rsp
    SAVE_XMMS_WIN64 640
#else
    subq    $640, %rsp
#endif
    cmpq    $320, %rcx
    ja      .L_a2_ok_8
    cmpq    $192, %rcx
    ja      .L_a2_ok_6

    vbroadcasti128 .L_sigma(%rip), %ymm8
    vbroadcasti128  0(%r8), %ymm9
    vbroadcasti128 16(%r8), %ymm10
    xorl    %eax, %eax
    vmovd   %eax, %xmm11
    vpinsrd $1, 0(%r9), %xmm11, %xmm11
    vpinsrd $2, 4(%r9), %xmm11, %xmm11
    vpinsrd $3, 8(%r9), %xmm11, %xmm11
    vinserti128 $1, %xmm11, %ymm11, %ymm11
    vpaddd  .L_ctr_y2_p2(%rip), %ymm11, %ymm12
    vpaddd  .L_ctr_y2(%rip),    %ymm11, %ymm11
    vmovdqa .L_rot16(%rip), %ymm13
    vmovdqa .L_rot8(%rip),  %ymm14
    vmovdqa %ymm8,  %ymm0; vmovdqa %ymm9,  %ymm1; vmovdqa %ymm10, %ymm2; vmovdqa %ymm11, %ymm3
    vmovdqa %ymm8,  %ymm4; vmovdqa %ymm9,  %ymm5; vmovdqa %ymm10, %ymm6; vmovdqa %ymm12, %ymm7
    movl    $10, %eax
.p2align 4
2:
    HDROUND_A2
    decl    %eax
    jnz     2b
    vpaddd  %ymm8,  %ymm0, %ymm0; vpaddd %ymm9,  %ymm1, %ymm1
    vpaddd  %ymm10, %ymm2, %ymm2; vpaddd %ymm11, %ymm3, %ymm3
    vpaddd  %ymm8,  %ymm4, %ymm4; vpaddd %ymm9,  %ymm5, %ymm5
    vpaddd  %ymm10, %ymm6, %ymm6; vpaddd %ymm12, %ymm7, %ymm7
    vmovdqu %xmm0,  0(%r10); vmovdqu %xmm1, 16(%r10)
    vextracti128 $1, %ymm0, 128(%rsp); vextracti128 $1, %ymm1, 144(%rsp)
    vextracti128 $1, %ymm2, 160(%rsp); vextracti128 $1, %ymm3, 176(%rsp)
    STORE_H2 4, 5, 6, 7, %rsp, 192
    leaq    128(%rsp), %rax
    COPY_TAIL_BYTES
    jmp     .L_a2_ok_wipe

.p2align 4
.L_a2_ok_6:
    vbroadcasti128 .L_sigma(%rip), %ymm0; vmovdqa %ymm0, %ymm4; vmovdqa %ymm0, %ymm8
    vbroadcasti128  0(%r8), %ymm1;        vmovdqa %ymm1, %ymm5; vmovdqa %ymm1, %ymm9
    vbroadcasti128 16(%r8), %ymm2;        vmovdqa %ymm2, %ymm6; vmovdqa %ymm2, %ymm10
    xorl    %eax, %eax
    vmovd   %eax, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vpaddd  .L_ctr_y2_p2(%rip), %ymm3, %ymm7
    vpaddd  .L_ctr_y2_p4(%rip), %ymm3, %ymm11
    vpaddd  .L_ctr_y2(%rip),    %ymm3, %ymm3
    vmovdqa %ymm3,  0(%rsp); vmovdqa %ymm7, 32(%rsp); vmovdqa %ymm11, 64(%rsp)
    vmovdqa .L_rot16(%rip), %ymm12
    vmovdqa .L_rot8(%rip),  %ymm13
    movl    $10, %eax
.p2align 4
3:
    HDROUND_A3
    decl    %eax
    jnz     3b
    vbroadcasti128 .L_sigma(%rip), %ymm14
    vpaddd  %ymm14, %ymm0, %ymm0; vpaddd %ymm14, %ymm4, %ymm4; vpaddd %ymm14, %ymm8,  %ymm8
    vbroadcasti128  0(%r8), %ymm14
    vpaddd  %ymm14, %ymm1, %ymm1; vpaddd %ymm14, %ymm5, %ymm5; vpaddd %ymm14, %ymm9,  %ymm9
    vbroadcasti128 16(%r8), %ymm14
    vpaddd  %ymm14, %ymm2, %ymm2; vpaddd %ymm14, %ymm6, %ymm6; vpaddd %ymm14, %ymm10, %ymm10
    vpaddd   0(%rsp), %ymm3,  %ymm3
    vpaddd  32(%rsp), %ymm7,  %ymm7
    vpaddd  64(%rsp), %ymm11, %ymm11
    vmovdqu %xmm0,  0(%r10); vmovdqu %xmm1, 16(%r10)
    /* len > 192 -> blocks 1, 2, 3 (192 B) are stored straight to ks_out. */
    vextracti128 $1, %ymm0,   0(%r11); vextracti128 $1, %ymm1,  16(%r11)
    vextracti128 $1, %ymm2,  32(%r11); vextracti128 $1, %ymm3,  48(%r11)
    STORE_H2 4, 5, 6, 7, %r11, 64
    addq    $192, %r11; subq $192, %rcx
    cmpq    $64, %rcx
    jb      .L_a2_ok_6_tail
    vmovdqu %xmm8,   0(%r11); vmovdqu %xmm9,  16(%r11)
    vmovdqu %xmm10, 32(%r11); vmovdqu %xmm11, 48(%r11)
    subq    $64, %rcx
    jz      .L_a2_ok_6_wipe_fast
    addq    $64, %r11
    vextracti128 $1, %ymm8,  128(%rsp); vextracti128 $1, %ymm9,  144(%rsp)
    vextracti128 $1, %ymm10, 160(%rsp); vextracti128 $1, %ymm11, 176(%rsp)
    leaq    128(%rsp), %rax
    COPY_TAIL_BYTES
    jmp     .L_a2_ok_wipe
.L_a2_ok_6_tail:
    vmovdqu %xmm8,  128(%rsp); vmovdqu %xmm9,  144(%rsp)
    vmovdqu %xmm10, 160(%rsp); vmovdqu %xmm11, 176(%rsp)
    leaq    128(%rsp), %rax
    COPY_TAIL_BYTES
    jmp     .L_a2_ok_wipe
.L_a2_ok_6_wipe_fast:
#if ABI_WIN64
    RESTORE_XMMS_WIN64 640
#endif
    vpxor   %ymm0, %ymm0, %ymm0
    ZERO_STACK_YMM 0, 3
#if ABI_WIN64
    ZERO_STACK_YMM 640, 5
#endif
    vzeroupper
    movq    %rbp, %rsp
    popq    %rbp
    ret

.p2align 4
.L_a2_ok_8:
    vpbroadcastd (.L_sigma + 0)(%rip),  %ymm0
    vpbroadcastd (.L_sigma + 4)(%rip),  %ymm1
    vpbroadcastd (.L_sigma + 8)(%rip),  %ymm2
    vpbroadcastd (.L_sigma + 12)(%rip), %ymm3
    vpbroadcastd  0(%r8), %ymm4;  vpbroadcastd  4(%r8), %ymm5
    vpbroadcastd  8(%r8), %ymm6;  vpbroadcastd 12(%r8), %ymm7
    vpbroadcastd 16(%r8), %ymm8;  vpbroadcastd 20(%r8), %ymm9
    vpbroadcastd 24(%r8), %ymm10; vpbroadcastd 28(%r8), %ymm11
    vmovdqa .L_seq8(%rip), %ymm12
    vpbroadcastd  0(%r9), %ymm13; vpbroadcastd 4(%r9), %ymm14; vpbroadcastd 8(%r9), %ymm15
    movl    $10, %eax
.p2align 4
4:
    QR4_AVX2_ROTL 0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15
    QR4_AVX2_ROTL 0,1,2,3, 5,6,7,4, 10,11,8,9, 15,12,13,14
    decl    %eax
    jnz     4b
    leaq    128(%rsp), %rax
    Y8_ADD_LO %r8
    Y8_TX32_KS 0,1,2,3, 4,5,6,7, 0, %rax
    vmovdqa  0(%rsp), %ymm0; vmovdqa 32(%rsp), %ymm1
    vmovdqa 64(%rsp), %ymm2; vmovdqa 96(%rsp), %ymm3
    vpbroadcastd 16(%r8), %ymm12; vpaddd %ymm12, %ymm8,  %ymm8
    vpbroadcastd 20(%r8), %ymm13; vpaddd %ymm13, %ymm9,  %ymm9
    vpbroadcastd 24(%r8), %ymm14; vpaddd %ymm14, %ymm10, %ymm10
    vpbroadcastd 28(%r8), %ymm15; vpaddd %ymm15, %ymm11, %ymm11
    vpaddd  .L_seq8(%rip), %ymm0, %ymm0
    vpbroadcastd  0(%r9), %ymm13; vpaddd %ymm13, %ymm1, %ymm1
    vpbroadcastd  4(%r9), %ymm14; vpaddd %ymm14, %ymm2, %ymm2
    vpbroadcastd  8(%r9), %ymm15; vpaddd %ymm15, %ymm3, %ymm3
    Y8_TX32_KS 8,9,10,11, 0,1,2,3, 32, %rax
    vmovdqu 128(%rsp), %ymm0
    vmovdqu %ymm0, (%r10)
    leaq    192(%rsp), %rax
    COPY_TAIL_BYTES

.L_a2_ok_wipe:
#if ABI_WIN64
    RESTORE_XMMS_WIN64 640
#endif
    vpxor   %ymm0, %ymm0, %ymm0
#if ABI_WIN64
    ZERO_STACK_YMM 0, 25
#else
    ZERO_STACK_YMM 0, 20
#endif
    vzeroupper
    movq    %rbp, %rsp
    popq    %rbp
    ret
FUNC_END(turkey_chacha20_otk_ks_avx2)

/* void turkey_chacha20_xor_avx2(out, in, len, key[32], ctr, nonce[12]) */
FUNC_BEGIN(turkey_chacha20_xor_avx2)
#if ABI_WIN64
    movq    %rcx, %r11              /* out   */
    movq    %r8,  %rcx              /* len   */
    movq    %r9,  %r10              /* key   */
    movl    40(%rsp), %r8d          /* ctr   */
    movq    48(%rsp), %r9           /* nonce */
    /* rdx = in */
#else
    movq    %rdi, %r11              /* out   */
    movq    %rcx, %r10              /* key   */
    movq    %rdx, %rcx              /* len   */
    movq    %rsi, %rdx              /* in    */
    /* r8d = ctr, r9 = nonce */
#endif
    testq   %rcx, %rcx
    jz      .L_a2_xor_ret

    /* Fast 1..64 B path (xmm0..5 only -> no Win64 XMM saves). */
    cmpq    $64, %rcx
    ja      .L_a2_xor_gt64
    vmovdqu .L_sigma(%rip), %xmm0
    vmovdqu  0(%r10), %xmm1
    vmovdqu 16(%r10), %xmm2
    vmovd   %r8d, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
    vmovdqa .L_rot16(%rip), %xmm5
    movl    $10, %eax
.p2align 4
1:
    HDROUND_A1 xmm
    decl    %eax
    jnz     1b
    vpaddd  .L_sigma(%rip), %xmm0, %xmm0
    vpaddd   0(%r10), %xmm1, %xmm1
    vpaddd  16(%r10), %xmm2, %xmm2
    vmovd   %r8d, %xmm4
    vpinsrd $1, 0(%r9), %xmm4, %xmm4
    vpinsrd $2, 4(%r9), %xmm4, %xmm4
    vpinsrd $3, 8(%r9), %xmm4, %xmm4
    vpaddd  %xmm4, %xmm3, %xmm3
    cmpq    $64, %rcx
    jne     .L_a2_xor_lt64
    vpxor    0(%rdx), %xmm0, %xmm0; vmovdqu %xmm0,  0(%r11)
    vpxor   16(%rdx), %xmm1, %xmm1; vmovdqu %xmm1, 16(%r11)
    vpxor   32(%rdx), %xmm2, %xmm2; vmovdqu %xmm2, 32(%r11)
    vpxor   48(%rdx), %xmm3, %xmm3; vmovdqu %xmm3, 48(%r11)
.L_a2_xor_ret:
    ret

.L_a2_xor_lt64:
    subq    $72, %rsp
    vmovdqu %xmm0,  0(%rsp); vmovdqu %xmm1, 16(%rsp)
    vmovdqu %xmm2, 32(%rsp); vmovdqu %xmm3, 48(%rsp)
    movq    %rsp, %rax
    XOR_TAIL_BYTES
    vpxor   %ymm0, %ymm0, %ymm0
    vmovdqu %ymm0,  0(%rsp)
    vmovdqu %ymm0, 32(%rsp)
    addq    $72, %rsp
    vzeroupper
    ret

.p2align 5
.L_a2_xor_gt64:
    /*
     * Stack layout (32 B aligned):
     *   0..127(%rsp): spill/save (a0, x12..15)
     * 128..159(%rsp): 128 = ctr (uint32_t)
     * 160..671(%rsp): ks[512] (only used when tail 1..511 B remains)
     * 672..831(%rsp): Win64 xmm6..xmm15 save area
     */
    pushq   %rbp
    movq    %rsp, %rbp
    andq    $-32, %rsp
#if ABI_WIN64
    subq    $832, %rsp
    SAVE_XMMS_WIN64 672
#else
    subq    $672, %rsp
#endif
    movl    %r8d, 128(%rsp)
    cmpq    $512, %rcx
    jb      .L_a2_xor_tail

.p2align 5
.L_a2_xor_loop8:
    Y8_LOAD_STATE %r10, 128(%rsp), %r9
    movl    $10, %eax
.p2align 5
2:
    QR4_AVX2_ROTL 0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15
    QR4_AVX2_ROTL 0,1,2,3, 5,6,7,4, 10,11,8,9, 15,12,13,14
    decl    %eax
    jnz     2b
    Y8_ADD_LO %r10
    Y8_TX32_XOR 0,1,2,3, 4,5,6,7, 0, %rdx, %r11
    Y8_ADD_HI %r10, 128(%rsp), %r9
    Y8_TX32_XOR 8,9,10,11, 0,1,2,3, 32, %rdx, %r11
    addl    $8, 128(%rsp)
    addq    $512, %rdx
    addq    $512, %r11
    subq    $512, %rcx
    cmpq    $512, %rcx
    jae     .L_a2_xor_loop8

    testq   %rcx, %rcx
    jnz     .L_a2_xor_tail
    /* Exact multiple of 512 B: only 0..159 (and Win64 672..831) was written. */
#if ABI_WIN64
    RESTORE_XMMS_WIN64 672
#endif
    vpxor   %ymm0, %ymm0, %ymm0
    ZERO_STACK_YMM 0, 5
#if ABI_WIN64
    ZERO_STACK_YMM 672, 5
#endif
    vzeroupper
    movq    %rbp, %rsp
    popq    %rbp
    ret

.p2align 4
.L_a2_xor_tail:
    /* 1..511 B tail: compute 1/2/4/6/8 blocks into 160(%rsp), XOR, wipe all. */
    movl    128(%rsp), %r8d
    cmpq    $384, %rcx
    ja      .L_a2_xt_8
    cmpq    $256, %rcx
    ja      .L_a2_xt_6
    cmpq    $128, %rcx
    ja      .L_a2_xt_4
    cmpq    $64, %rcx
    ja      .L_a2_xt_2

    /* 1..64 B */
    vmovdqu .L_sigma(%rip), %xmm0
    vmovdqu  0(%r10), %xmm1
    vmovdqu 16(%r10), %xmm2
    vmovd   %r8d, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
    vmovdqa .L_rot16(%rip), %xmm5
    movl    $10, %eax
.p2align 4
3:
    HDROUND_A1 xmm
    decl    %eax
    jnz     3b
    vpaddd  .L_sigma(%rip), %xmm0, %xmm0
    vpaddd   0(%r10), %xmm1, %xmm1
    vpaddd  16(%r10), %xmm2, %xmm2
    vmovd   %r8d, %xmm4
    vpinsrd $1, 0(%r9), %xmm4, %xmm4
    vpinsrd $2, 4(%r9), %xmm4, %xmm4
    vpinsrd $3, 8(%r9), %xmm4, %xmm4
    vpaddd  %xmm4, %xmm3, %xmm3
    cmpq    $64, %rcx
    jne     .L_a2_xt_1_partial
    vpxor    0(%rdx), %xmm0, %xmm0; vmovdqu %xmm0,  0(%r11)
    vpxor   16(%rdx), %xmm1, %xmm1; vmovdqu %xmm1, 16(%r11)
    vpxor   32(%rdx), %xmm2, %xmm2; vmovdqu %xmm2, 32(%r11)
    vpxor   48(%rdx), %xmm3, %xmm3; vmovdqu %xmm3, 48(%r11)
#if ABI_WIN64
    RESTORE_XMMS_WIN64 672
#endif
    vpxor   %ymm0, %ymm0, %ymm0
    ZERO_STACK_YMM 0, 5
#if ABI_WIN64
    ZERO_STACK_YMM 672, 5
#endif
    vzeroupper
    movq    %rbp, %rsp
    popq    %rbp
    ret
.L_a2_xt_1_partial:
    vmovdqu %xmm0, 160(%rsp); vmovdqu %xmm1, 176(%rsp)
    vmovdqu %xmm2, 192(%rsp); vmovdqu %xmm3, 208(%rsp)
    jmp     .L_a2_xt_apply

.p2align 4
.L_a2_xt_2:
    /* 65..128 B */
    vbroadcasti128 .L_sigma(%rip), %ymm0
    vbroadcasti128  0(%r10), %ymm1
    vbroadcasti128 16(%r10), %ymm2
    vmovd   %r8d, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vpaddd  .L_ctr_y2(%rip), %ymm3, %ymm3
    vmovdqa .L_rot16(%rip), %ymm5
    movl    $10, %eax
.p2align 4
4:
    HDROUND_A1 ymm
    decl    %eax
    jnz     4b
    vbroadcasti128 .L_sigma(%rip), %ymm4; vpaddd %ymm4, %ymm0, %ymm0
    vbroadcasti128  0(%r10), %ymm4;       vpaddd %ymm4, %ymm1, %ymm1
    vbroadcasti128 16(%r10), %ymm4;       vpaddd %ymm4, %ymm2, %ymm2
    vmovd   %r8d, %xmm4
    vpinsrd $1, 0(%r9), %xmm4, %xmm4
    vpinsrd $2, 4(%r9), %xmm4, %xmm4
    vpinsrd $3, 8(%r9), %xmm4, %xmm4
    vinserti128 $1, %xmm4, %ymm4, %ymm4
    vpaddd  .L_ctr_y2(%rip), %ymm4, %ymm4
    vpaddd  %ymm4, %ymm3, %ymm3
    STORE_H2 0, 1, 2, 3, %rsp, 160
    jmp     .L_a2_xt_apply

.p2align 4
.L_a2_xt_4:
    /* 129..256 B */
    vbroadcasti128 .L_sigma(%rip), %ymm8
    vbroadcasti128  0(%r10), %ymm9
    vbroadcasti128 16(%r10), %ymm10
    vmovd   %r8d, %xmm11
    vpinsrd $1, 0(%r9), %xmm11, %xmm11
    vpinsrd $2, 4(%r9), %xmm11, %xmm11
    vpinsrd $3, 8(%r9), %xmm11, %xmm11
    vinserti128 $1, %xmm11, %ymm11, %ymm11
    vpaddd  .L_ctr_y2_p2(%rip), %ymm11, %ymm12
    vpaddd  .L_ctr_y2(%rip),    %ymm11, %ymm11
    vmovdqa .L_rot16(%rip), %ymm13
    vmovdqa .L_rot8(%rip),  %ymm14
    vmovdqa %ymm8,  %ymm0; vmovdqa %ymm9,  %ymm1; vmovdqa %ymm10, %ymm2; vmovdqa %ymm11, %ymm3
    vmovdqa %ymm8,  %ymm4; vmovdqa %ymm9,  %ymm5; vmovdqa %ymm10, %ymm6; vmovdqa %ymm12, %ymm7
    movl    $10, %eax
.p2align 4
5:
    HDROUND_A2
    decl    %eax
    jnz     5b
    vpaddd  %ymm8,  %ymm0, %ymm0; vpaddd %ymm9,  %ymm1, %ymm1
    vpaddd  %ymm10, %ymm2, %ymm2; vpaddd %ymm11, %ymm3, %ymm3
    vpaddd  %ymm8,  %ymm4, %ymm4; vpaddd %ymm9,  %ymm5, %ymm5
    vpaddd  %ymm10, %ymm6, %ymm6; vpaddd %ymm12, %ymm7, %ymm7
    STORE_H2 0, 1, 2, 3, %rsp, 160
    STORE_H2 4, 5, 6, 7, %rsp, 288
    jmp     .L_a2_xt_apply

.p2align 4
.L_a2_xt_6:
    /* 193..384 B (here 257..384 B) */
    vbroadcasti128 .L_sigma(%rip), %ymm0; vmovdqa %ymm0, %ymm4; vmovdqa %ymm0, %ymm8
    vbroadcasti128  0(%r10), %ymm1;       vmovdqa %ymm1, %ymm5; vmovdqa %ymm1, %ymm9
    vbroadcasti128 16(%r10), %ymm2;       vmovdqa %ymm2, %ymm6; vmovdqa %ymm2, %ymm10
    vmovd   %r8d, %xmm3
    vpinsrd $1, 0(%r9), %xmm3, %xmm3
    vpinsrd $2, 4(%r9), %xmm3, %xmm3
    vpinsrd $3, 8(%r9), %xmm3, %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vpaddd  .L_ctr_y2_p2(%rip), %ymm3, %ymm7
    vpaddd  .L_ctr_y2_p4(%rip), %ymm3, %ymm11
    vpaddd  .L_ctr_y2(%rip),    %ymm3, %ymm3
    vmovdqa %ymm3,  0(%rsp); vmovdqa %ymm7, 32(%rsp); vmovdqa %ymm11, 64(%rsp)
    vmovdqa .L_rot16(%rip), %ymm12
    vmovdqa .L_rot8(%rip),  %ymm13
    movl    $10, %eax
.p2align 4
6:
    HDROUND_A3
    decl    %eax
    jnz     6b
    vbroadcasti128 .L_sigma(%rip), %ymm14
    vpaddd  %ymm14, %ymm0, %ymm0; vpaddd %ymm14, %ymm4, %ymm4; vpaddd %ymm14, %ymm8,  %ymm8
    vbroadcasti128  0(%r10), %ymm14
    vpaddd  %ymm14, %ymm1, %ymm1; vpaddd %ymm14, %ymm5, %ymm5; vpaddd %ymm14, %ymm9,  %ymm9
    vbroadcasti128 16(%r10), %ymm14
    vpaddd  %ymm14, %ymm2, %ymm2; vpaddd %ymm14, %ymm6, %ymm6; vpaddd %ymm14, %ymm10, %ymm10
    vpaddd   0(%rsp), %ymm3,  %ymm3
    vpaddd  32(%rsp), %ymm7,  %ymm7
    vpaddd  64(%rsp), %ymm11, %ymm11
    STORE_H2 0, 1,  2,  3, %rsp, 160
    STORE_H2 4, 5,  6,  7, %rsp, 288
    STORE_H2 8, 9, 10, 11, %rsp, 416
    jmp     .L_a2_xt_apply

.p2align 4
.L_a2_xt_8:
    /* 385..511 B */
    Y8_LOAD_STATE %r10, 128(%rsp), %r9
    movl    $10, %eax
.p2align 4
7:
    QR4_AVX2_ROTL 0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15
    QR4_AVX2_ROTL 0,1,2,3, 5,6,7,4, 10,11,8,9, 15,12,13,14
    decl    %eax
    jnz     7b
    leaq    160(%rsp), %rax
    Y8_ADD_LO %r10
    Y8_TX32_KS 0,1,2,3, 4,5,6,7, 0, %rax
    Y8_ADD_HI %r10, 128(%rsp), %r9
    Y8_TX32_KS 8,9,10,11, 0,1,2,3, 32, %rax

.L_a2_xt_apply:
    leaq    160(%rsp), %rax
    XOR_TAIL_BYTES
#if ABI_WIN64
    RESTORE_XMMS_WIN64 672
#endif
    vpxor   %ymm0, %ymm0, %ymm0
#if ABI_WIN64
    ZERO_STACK_YMM 0, 26
#else
    ZERO_STACK_YMM 0, 21
#endif
    vzeroupper
    movq    %rbp, %rsp
    popq    %rbp
    ret
FUNC_END(turkey_chacha20_xor_avx2)

/*
 * void turkey_chacha20_seal_stitch_avx2_asm(const turkey_avx2_stitch_args_t *a)
 * Struct offsets:
 *   +0: out, +8: in (NULL => KS mode), +16: n512 (>=1), +24: key, +32: nonce,
 *   +40: mac[6] (h0,h1,h2,r0,r1,s1), +48: mac_src, +56: mac_blocks, +64: ctr
 *
 * Register map inside stitched loop:
 *   rdi=out, rsi=in (or 0), rbx=mac_src, rcx=round counter / key ptr,
 *   r8..r10=h0..h2, r11..r13=r0,r1,s1, rax/rdx/rbp/r14/r15=P64_S1 temps.
 */
FUNC_BEGIN(turkey_chacha20_seal_stitch_avx2_asm)
    SAVE_GPRS
    movq    %rsp, %rbp
    andq    $-32, %rsp
#if ABI_WIN64
    subq    $352, %rsp              /* 0..191: state/locals, 192..351: Win64 xmms */
    SAVE_XMMS_WIN64 192
#else
    subq    $192, %rsp
#endif
    movq    %rbp, 136(%rsp)         /* save unaligned rsp (P64_S1 clobbers rbp) */
    movq    ARG1, %r10
    movq     0(%r10), %rdi          /* out        */
    movq     8(%r10), %rsi          /* in (or 0)  */
    movq    16(%r10), %rax; movq %rax, 168(%rsp) /* n512       */
    movq    24(%r10), %rax; movq %rax, 152(%rsp) /* key        */
    movq    32(%r10), %rax; movq %rax, 160(%rsp) /* nonce      */
    movq    40(%r10), %rax; movq %rax, 144(%rsp) /* mac ptr    */
    movq    48(%r10), %rbx          /* mac_src    */
    movq    56(%r10), %rdx; movq %rdx, 176(%rsp) /* mac_blocks */
    movl    64(%r10), %edx; movl %edx, 128(%rsp) /* ctr        */

    movq     0(%rax), %r8;  movq  8(%rax), %r9;  movq 16(%rax), %r10
    movq    24(%rax), %r11; movq 32(%rax), %r12; movq 40(%rax), %r13

.p2align 5
.L_st_outer:
    movq    152(%rsp), %rcx
    movq    160(%rsp), %rax
    Y8_LOAD_STATE %rcx, 128(%rsp), %rax
    cmpq    $32, 176(%rsp)
    jb      .L_st_partial

    /* 32 or more Poly1305 blocks ready: loop without per-step checks. */
    subq    $32, 176(%rsp)
    movl    $10, %ecx
.p2align 5
.L_st_fast_r:
    QR4_AVX2_ROTL 0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15
    P64_S1  0
    P64_S1  16
    QR4_AVX2_ROTL 0,1,2,3, 5,6,7,4, 10,11,8,9, 15,12,13,14
    P64_S1  32
    addq    $48, %rbx
    decl    %ecx
    jnz     .L_st_fast_r

    P64_S1  0
    movq    152(%rsp), %rcx
    Y8_ADD_LO %rcx
    testq   %rsi, %rsi
    jz      .L_st_fast_ks
    Y8_TX32_XOR 0,1,2,3, 4,5,6,7, 0, %rsi, %rdi
    P64_S1  16
    addq    $32, %rbx
    movq    160(%rsp), %rax
    Y8_ADD_HI %rcx, 128(%rsp), %rax
    Y8_TX32_XOR 8,9,10,11, 0,1,2,3, 32, %rsi, %rdi
    addq    $512, %rsi
    jmp     .L_st_next

.L_st_fast_ks:
    Y8_TX32_KS 0,1,2,3, 4,5,6,7, 0, %rdi
    P64_S1  16
    addq    $32, %rbx
    movq    160(%rsp), %rax
    Y8_ADD_HI %rcx, 128(%rsp), %rax
    Y8_TX32_KS 8,9,10,11, 0,1,2,3, 32, %rdi
    jmp     .L_st_next

.p2align 4
.L_st_partial:
    /* 0..31 Poly1305 blocks left (public count at 176(%rsp)). */
    movl    $10, %ecx
.p2align 4
.L_st_part_r:
    QR4_AVX2_ROTL 0,1,2,3, 4,5,6,7, 8,9,10,11, 12,13,14,15
    P64_S1_MAYBE
    P64_S1_MAYBE
    QR4_AVX2_ROTL 0,1,2,3, 5,6,7,4, 10,11,8,9, 15,12,13,14
    P64_S1_MAYBE
    decl    %ecx
    jnz     .L_st_part_r

    P64_S1_MAYBE
    movq    152(%rsp), %rcx
    Y8_ADD_LO %rcx
    testq   %rsi, %rsi
    jz      .L_st_part_ks
    Y8_TX32_XOR 0,1,2,3, 4,5,6,7, 0, %rsi, %rdi
    P64_S1_MAYBE
    movq    160(%rsp), %rax
    Y8_ADD_HI %rcx, 128(%rsp), %rax
    Y8_TX32_XOR 8,9,10,11, 0,1,2,3, 32, %rsi, %rdi
    addq    $512, %rsi
    jmp     .L_st_next

.L_st_part_ks:
    Y8_TX32_KS 0,1,2,3, 4,5,6,7, 0, %rdi
    P64_S1_MAYBE
    movq    160(%rsp), %rax
    Y8_ADD_HI %rcx, 128(%rsp), %rax
    Y8_TX32_KS 8,9,10,11, 0,1,2,3, 32, %rdi

.L_st_next:
    addl    $8, 128(%rsp)
    addq    $512, %rdi
    decq    168(%rsp)
    jnz     .L_st_outer

    /* Store updated h[0..2] back to mac and clear secret volatile GPRs. */
    movq    144(%rsp), %rax
    movq    %r8,   0(%rax)
    movq    %r9,   8(%rax)
    movq    %r10, 16(%rax)
    xorl    %r8d,  %r8d
    xorl    %r9d,  %r9d
    xorl    %r10d, %r10d
    xorl    %r11d, %r11d

    /* Restore Win64 XMMs, save orig_rsp to %rax, wipe the entire stack frame. */
#if ABI_WIN64
    RESTORE_XMMS_WIN64 192
#endif
    movq    136(%rsp), %rax
    vpxor   %ymm0, %ymm0, %ymm0
#if ABI_WIN64
    ZERO_STACK_YMM 0, 11
#else
    ZERO_STACK_YMM 0, 6
#endif
    vzeroupper
    movq    %rax, %rsp
    RESTORE_GPRS
    ret
FUNC_END(turkey_chacha20_seal_stitch_avx2_asm)

NOTE_GNU_STACK

