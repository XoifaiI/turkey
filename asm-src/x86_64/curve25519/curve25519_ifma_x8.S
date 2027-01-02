/*
 * curve25519_ifma_x8.S - 8-way batch X25519, batch Ed25519 point decoding and 8-window Pippenger
 * MSM with AVX-512 IFMA (MIT OR Apache-2.0).
 *
 * Stack frames are wiped before return.
 *
 * Register conventions:
 *   %zmm0..4   : primary fe8 operand a / accumulator
 *   %zmm5..9   : secondary fe8 operand b
 *   %zmm10..26 : Z8_FE_MUL / Z8_FE_SQR scratch
 *   %zmm27..31 : fe8 preserved by Z8_FE_MUL (DA, AA, c, g)
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
    .p2align 6
.Lmask51:
    .quad 0x0007ffffffffffff
.Lmask63:
    .quad 0x7fffffffffffffff
.Lclamp0:
    .quad 0xfffffffffffffff8
.Lclamp3:
    .quad 0x4000000000000000
.Lc1:
    .quad 1
.Lc4:
    .quad 4
.Lc19:
    .quad 19
.Lc38:
    .quad 38
.La24:
    .quad 121665
.Lp4_0:
    .quad 0x001fffffffffffb4
.Lp4_1:
    .quad 0x001ffffffffffffc
.Lp0:
    .quad 0xffffffffffffffed
.Lp12:
    .quad 0xffffffffffffffff
.Lfe_d_0:
    .quad 0x00034dca135978a3
.Lfe_d_1:
    .quad 0x0001a8283b156ebd
.Lfe_d_2:
    .quad 0x0005e7a26001c029
.Lfe_d_3:
    .quad 0x000739c663a03cbb
.Lfe_d_4:
    .quad 0x00052036cee2b6ff
.Lsqrtm1_0:
    .quad 0x00061b274a0ea0b0
.Lsqrtm1_1:
    .quad 0x0000d5a5fc8f189d
.Lsqrtm1_2:
    .quad 0x0007ef5e9cbd0c60
.Lsqrtm1_3:
    .quad 0x00078595a6804c9e
.Lsqrtm1_4:
    .quad 0x0002b8324804fc1d
.L2d_0:
    .quad 0x00069b9426b2f159
.L2d_1:
    .quad 0x00035050762add7a
.L2d_2:
    .quad 0x0003cf44c0038052
.L2d_3:
    .quad 0x0006738cc7407977
.L2d_4:
    .quad 0x0002406d9dc56dff

/* 12-step addition-chain tables: (n_sqr, mul_slot_or_255, save_slot_or_255) */
.Lchain_inv:
    .byte 1, 255, 1
    .byte 2, 0, 2
    .byte 0, 1, 3
    .byte 1, 2, 4
    .byte 5, 4, 5
    .byte 10, 5, 6
    .byte 20, 6, 7
    .byte 10, 5, 7
    .byte 50, 7, 6
    .byte 100, 6, 5
    .byte 50, 7, 255
    .byte 5, 3, 255
.Lchain_pow22523:
    .byte 1, 255, 1
    .byte 2, 0, 2
    .byte 0, 1, 3
    .byte 1, 2, 4
    .byte 5, 4, 5
    .byte 10, 5, 6
    .byte 20, 6, 7
    .byte 10, 5, 7
    .byte 50, 7, 6
    .byte 100, 6, 5
    .byte 50, 7, 255
    .byte 2, 0, 255

.macro SAVE_WIN64_XMMS off
#if ABI_WIN64
    vmovdqu %xmm6, (\off + 0)(%rsp)
    vmovdqu %xmm7, (\off + 16)(%rsp)
    vmovdqu %xmm8, (\off + 32)(%rsp)
    vmovdqu %xmm9, (\off + 48)(%rsp)
    vmovdqu %xmm10, (\off + 64)(%rsp)
    vmovdqu %xmm11, (\off + 80)(%rsp)
    vmovdqu %xmm12, (\off + 96)(%rsp)
    vmovdqu %xmm13, (\off + 112)(%rsp)
    vmovdqu %xmm14, (\off + 128)(%rsp)
    vmovdqu %xmm15, (\off + 144)(%rsp)
#endif
.endm

.macro RESTORE_WIPE_WIN64_XMMS off
#if ABI_WIN64
    vmovdqu (\off + 0)(%rsp), %xmm6
    vmovdqu (\off + 16)(%rsp), %xmm7
    vmovdqu (\off + 32)(%rsp), %xmm8
    vmovdqu (\off + 48)(%rsp), %xmm9
    vmovdqu (\off + 64)(%rsp), %xmm10
    vmovdqu (\off + 80)(%rsp), %xmm11
    vmovdqu (\off + 96)(%rsp), %xmm12
    vmovdqu (\off + 112)(%rsp), %xmm13
    vmovdqu (\off + 128)(%rsp), %xmm14
    vmovdqu (\off + 144)(%rsp), %xmm15
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqu %xmm0, (\off + 0)(%rsp)
    vmovdqu %xmm0, (\off + 16)(%rsp)
    vmovdqu %xmm0, (\off + 32)(%rsp)
    vmovdqu %xmm0, (\off + 48)(%rsp)
    vmovdqu %xmm0, (\off + 64)(%rsp)
    vmovdqu %xmm0, (\off + 80)(%rsp)
    vmovdqu %xmm0, (\off + 96)(%rsp)
    vmovdqu %xmm0, (\off + 112)(%rsp)
    vmovdqu %xmm0, (\off + 128)(%rsp)
    vmovdqu %xmm0, (\off + 144)(%rsp)
#endif
.endm

.macro Z8_FE_MUL o0, o1, o2, o3, o4
    vpxor   %xmm14, %xmm14, %xmm14
    vpmadd52luq %zmm9, %zmm0, %zmm14
    vpxord  %xmm19, %xmm19, %xmm19
    vpmadd52huq %zmm9, %zmm0, %zmm19
    vpxord  %xmm24, %xmm24, %xmm24
    vpmadd52luq %zmm9, %zmm1, %zmm24
    vpxord  %xmm20, %xmm20, %xmm20
    vpmadd52huq %zmm9, %zmm1, %zmm20
    vpxor   %xmm13, %xmm13, %xmm13
    vpmadd52luq %zmm8, %zmm0, %zmm13
    vpxord  %xmm18, %xmm18, %xmm18
    vpmadd52huq %zmm8, %zmm0, %zmm18
    vpmadd52luq %zmm8, %zmm1, %zmm14
    vpmadd52huq %zmm8, %zmm1, %zmm19
    vpmadd52luq %zmm8, %zmm2, %zmm24
    vpmadd52huq %zmm8, %zmm2, %zmm20
    vpmadd52luq %zmm7, %zmm1, %zmm13
    vpmadd52huq %zmm7, %zmm1, %zmm18
    vpxor   %xmm12, %xmm12, %xmm12
    vpmadd52luq %zmm7, %zmm0, %zmm12
    vpxord  %xmm17, %xmm17, %xmm17
    vpmadd52huq %zmm7, %zmm0, %zmm17
    vpxor   %xmm15, %xmm15, %xmm15
    vpmadd52huq %zmm5, %zmm0, %zmm15
    vpmadd52luq %zmm7, %zmm2, %zmm14
    vpmadd52huq %zmm7, %zmm2, %zmm19
    vpmadd52luq %zmm7, %zmm3, %zmm24
    vpmadd52huq %zmm7, %zmm3, %zmm20
    vpmadd52luq %zmm6, %zmm2, %zmm13
    vpmadd52huq %zmm6, %zmm2, %zmm18
    vpmadd52luq %zmm6, %zmm1, %zmm12
    vpmadd52huq %zmm6, %zmm1, %zmm17
    vpxord  %xmm25, %xmm25, %xmm25
    vpmadd52luq %zmm9, %zmm2, %zmm25
    vpxord  %xmm21, %xmm21, %xmm21
    vpmadd52huq %zmm9, %zmm2, %zmm21
    vpmadd52luq %zmm6, %zmm3, %zmm14
    vpmadd52huq %zmm6, %zmm3, %zmm19
    vpmadd52luq %zmm6, %zmm4, %zmm24
    vpmadd52huq %zmm6, %zmm4, %zmm20
    vpmadd52luq %zmm5, %zmm3, %zmm13
    vpmadd52huq %zmm5, %zmm3, %zmm18
    vpmadd52luq %zmm5, %zmm2, %zmm12
    vpmadd52huq %zmm5, %zmm2, %zmm17
    vpmadd52luq %zmm8, %zmm3, %zmm25
    vpmadd52huq %zmm8, %zmm3, %zmm21
    vpaddq  %zmm15, %zmm15, %zmm11
    vpmadd52luq %zmm6, %zmm0, %zmm11
    vpxord  %xmm16, %xmm16, %xmm16
    vpmadd52huq %zmm6, %zmm0, %zmm16
    vpmadd52luq %zmm5, %zmm4, %zmm14
    vpmadd52huq %zmm5, %zmm4, %zmm19
    vpmadd52luq %zmm7, %zmm4, %zmm25
    vpmadd52huq %zmm7, %zmm4, %zmm21
    vpmadd52luq %zmm5, %zmm1, %zmm11
    vpmadd52huq %zmm5, %zmm1, %zmm16
    vpxord  %xmm26, %xmm26, %xmm26
    vpmadd52luq %zmm9, %zmm3, %zmm26
    vpxord  %xmm22, %xmm22, %xmm22
    vpmadd52huq %zmm9, %zmm3, %zmm22
    vpaddq  %zmm19, %zmm19, %zmm19
    vpaddq  %zmm24, %zmm19, %zmm19
    vpmullq .Lc19(%rip){1to8}, %zmm19, %zmm10
    vpaddq  %zmm20, %zmm20, %zmm20
    vpaddq  %zmm25, %zmm20, %zmm20
    vpmullq .Lc19(%rip){1to8}, %zmm20, %zmm20
    vpaddq  %zmm20, %zmm11, %zmm11
    vpmadd52luq %zmm8, %zmm4, %zmm26
    vpmadd52huq %zmm8, %zmm4, %zmm22
    vpxord  %xmm23, %xmm23, %xmm23
    vpmadd52huq %zmm9, %zmm4, %zmm23
    vpmadd52luq %zmm5, %zmm0, %zmm10
    vpaddq  %zmm21, %zmm21, %zmm21
    vpaddq  %zmm26, %zmm21, %zmm21
    vpmullq .Lc19(%rip){1to8}, %zmm21, %zmm21
    vpaddq  %zmm16, %zmm16, %zmm16
    vpaddq  %zmm21, %zmm16, %zmm16
    vpaddq  %zmm16, %zmm12, %zmm12
    vpaddq  %zmm22, %zmm22, %zmm22
    vpmadd52luq %zmm9, %zmm4, %zmm22
    vpmullq .Lc19(%rip){1to8}, %zmm22, %zmm22
    vpaddq  %zmm17, %zmm17, %zmm17
    vpaddq  %zmm22, %zmm17, %zmm17
    vpaddq  %zmm17, %zmm13, %zmm13
    vpmullq .Lc38(%rip){1to8}, %zmm23, %zmm23
    vpaddq  %zmm18, %zmm18, %zmm18
    vpaddq  %zmm23, %zmm18, %zmm18
    vpaddq  %zmm18, %zmm14, %zmm14
    vpsrlq  $51, %zmm10, %zmm15
    vpandq  .Lmask51(%rip){1to8}, %zmm10, \o0
    vpsrlq  $51, %zmm11, %zmm16
    vpandq  .Lmask51(%rip){1to8}, %zmm11, \o1
    vpsrlq  $51, %zmm12, %zmm17
    vpandq  .Lmask51(%rip){1to8}, %zmm12, \o2
    vpsrlq  $51, %zmm13, %zmm18
    vpandq  .Lmask51(%rip){1to8}, %zmm13, \o3
    vpsrlq  $51, %zmm14, %zmm19
    vpandq  .Lmask51(%rip){1to8}, %zmm14, \o4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm19, \o0
    vpaddq  %zmm15, \o1, \o1
    vpaddq  %zmm16, \o2, \o2
    vpaddq  %zmm17, \o3, \o3
    vpaddq  %zmm18, \o4, \o4
.endm

.macro Z8_FE_MUL_B27 o0, o1, o2, o3, o4
    vpxor   %xmm14, %xmm14, %xmm14
    vpmadd52luq %zmm31, %zmm0, %zmm14
    vpxord  %xmm19, %xmm19, %xmm19
    vpmadd52huq %zmm31, %zmm0, %zmm19
    vpxord  %xmm24, %xmm24, %xmm24
    vpmadd52luq %zmm31, %zmm1, %zmm24
    vpxord  %xmm20, %xmm20, %xmm20
    vpmadd52huq %zmm31, %zmm1, %zmm20
    vpxor   %xmm13, %xmm13, %xmm13
    vpmadd52luq %zmm30, %zmm0, %zmm13
    vpxord  %xmm18, %xmm18, %xmm18
    vpmadd52huq %zmm30, %zmm0, %zmm18
    vpmadd52luq %zmm30, %zmm1, %zmm14
    vpmadd52huq %zmm30, %zmm1, %zmm19
    vpmadd52luq %zmm30, %zmm2, %zmm24
    vpmadd52huq %zmm30, %zmm2, %zmm20
    vpmadd52luq %zmm29, %zmm1, %zmm13
    vpmadd52huq %zmm29, %zmm1, %zmm18
    vpxor   %xmm12, %xmm12, %xmm12
    vpmadd52luq %zmm29, %zmm0, %zmm12
    vpxord  %xmm17, %xmm17, %xmm17
    vpmadd52huq %zmm29, %zmm0, %zmm17
    vpxor   %xmm15, %xmm15, %xmm15
    vpmadd52huq %zmm27, %zmm0, %zmm15
    vpmadd52luq %zmm29, %zmm2, %zmm14
    vpmadd52huq %zmm29, %zmm2, %zmm19
    vpmadd52luq %zmm29, %zmm3, %zmm24
    vpmadd52huq %zmm29, %zmm3, %zmm20
    vpmadd52luq %zmm28, %zmm2, %zmm13
    vpmadd52huq %zmm28, %zmm2, %zmm18
    vpmadd52luq %zmm28, %zmm1, %zmm12
    vpmadd52huq %zmm28, %zmm1, %zmm17
    vpxord  %xmm25, %xmm25, %xmm25
    vpmadd52luq %zmm31, %zmm2, %zmm25
    vpxord  %xmm21, %xmm21, %xmm21
    vpmadd52huq %zmm31, %zmm2, %zmm21
    vpmadd52luq %zmm28, %zmm3, %zmm14
    vpmadd52huq %zmm28, %zmm3, %zmm19
    vpmadd52luq %zmm28, %zmm4, %zmm24
    vpmadd52huq %zmm28, %zmm4, %zmm20
    vpmadd52luq %zmm27, %zmm3, %zmm13
    vpmadd52huq %zmm27, %zmm3, %zmm18
    vpmadd52luq %zmm27, %zmm2, %zmm12
    vpmadd52huq %zmm27, %zmm2, %zmm17
    vpmadd52luq %zmm30, %zmm3, %zmm25
    vpmadd52huq %zmm30, %zmm3, %zmm21
    vpaddq  %zmm15, %zmm15, %zmm11
    vpmadd52luq %zmm28, %zmm0, %zmm11
    vpxord  %xmm16, %xmm16, %xmm16
    vpmadd52huq %zmm28, %zmm0, %zmm16
    vpmadd52luq %zmm27, %zmm4, %zmm14
    vpmadd52huq %zmm27, %zmm4, %zmm19
    vpmadd52luq %zmm29, %zmm4, %zmm25
    vpmadd52huq %zmm29, %zmm4, %zmm21
    vpmadd52luq %zmm27, %zmm1, %zmm11
    vpmadd52huq %zmm27, %zmm1, %zmm16
    vpxord  %xmm26, %xmm26, %xmm26
    vpmadd52luq %zmm31, %zmm3, %zmm26
    vpxord  %xmm22, %xmm22, %xmm22
    vpmadd52huq %zmm31, %zmm3, %zmm22
    vpaddq  %zmm19, %zmm19, %zmm19
    vpaddq  %zmm24, %zmm19, %zmm19
    vpmullq .Lc19(%rip){1to8}, %zmm19, %zmm10
    vpaddq  %zmm20, %zmm20, %zmm20
    vpaddq  %zmm25, %zmm20, %zmm20
    vpmullq .Lc19(%rip){1to8}, %zmm20, %zmm20
    vpaddq  %zmm20, %zmm11, %zmm11
    vpmadd52luq %zmm30, %zmm4, %zmm26
    vpmadd52huq %zmm30, %zmm4, %zmm22
    vpxord  %xmm23, %xmm23, %xmm23
    vpmadd52huq %zmm31, %zmm4, %zmm23
    vpmadd52luq %zmm27, %zmm0, %zmm10
    vpaddq  %zmm21, %zmm21, %zmm21
    vpaddq  %zmm26, %zmm21, %zmm21
    vpmullq .Lc19(%rip){1to8}, %zmm21, %zmm21
    vpaddq  %zmm16, %zmm16, %zmm16
    vpaddq  %zmm21, %zmm16, %zmm16
    vpaddq  %zmm16, %zmm12, %zmm12
    vpaddq  %zmm22, %zmm22, %zmm22
    vpmadd52luq %zmm31, %zmm4, %zmm22
    vpmullq .Lc19(%rip){1to8}, %zmm22, %zmm22
    vpaddq  %zmm17, %zmm17, %zmm17
    vpaddq  %zmm22, %zmm17, %zmm17
    vpaddq  %zmm17, %zmm13, %zmm13
    vpmullq .Lc38(%rip){1to8}, %zmm23, %zmm23
    vpaddq  %zmm18, %zmm18, %zmm18
    vpaddq  %zmm23, %zmm18, %zmm18
    vpaddq  %zmm18, %zmm14, %zmm14
    vpsrlq  $51, %zmm10, %zmm15
    vpandq  .Lmask51(%rip){1to8}, %zmm10, \o0
    vpsrlq  $51, %zmm11, %zmm16
    vpandq  .Lmask51(%rip){1to8}, %zmm11, \o1
    vpsrlq  $51, %zmm12, %zmm17
    vpandq  .Lmask51(%rip){1to8}, %zmm12, \o2
    vpsrlq  $51, %zmm13, %zmm18
    vpandq  .Lmask51(%rip){1to8}, %zmm13, \o3
    vpsrlq  $51, %zmm14, %zmm19
    vpandq  .Lmask51(%rip){1to8}, %zmm14, \o4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm19, \o0
    vpaddq  %zmm15, \o1, \o1
    vpaddq  %zmm16, \o2, \o2
    vpaddq  %zmm17, \o3, \o3
    vpaddq  %zmm18, \o4, \o4
.endm

.macro Z8_FE_SQR o0, o1, o2, o3, o4
    vpxor   %xmm9, %xmm9, %xmm9
    vpmadd52luq %zmm4, %zmm0, %zmm9
    vpxor   %xmm14, %xmm14, %xmm14
    vpmadd52huq %zmm4, %zmm0, %zmm14
    vpxor   %xmm8, %xmm8, %xmm8
    vpmadd52luq %zmm3, %zmm0, %zmm8
    vpxor   %xmm13, %xmm13, %xmm13
    vpmadd52huq %zmm3, %zmm0, %zmm13
    vpxord  %xmm19, %xmm19, %xmm19
    vpmadd52luq %zmm4, %zmm1, %zmm19
    vpxor   %xmm15, %xmm15, %xmm15
    vpmadd52huq %zmm4, %zmm1, %zmm15
    vpxor   %xmm7, %xmm7, %xmm7
    vpmadd52luq %zmm2, %zmm0, %zmm7
    vpxor   %xmm12, %xmm12, %xmm12
    vpmadd52huq %zmm2, %zmm0, %zmm12
    vpxord  %xmm20, %xmm20, %xmm20
    vpmadd52luq %zmm4, %zmm2, %zmm20
    vpxord  %xmm16, %xmm16, %xmm16
    vpmadd52huq %zmm4, %zmm2, %zmm16
    vpxor   %xmm6, %xmm6, %xmm6
    vpmadd52luq %zmm1, %zmm0, %zmm6
    vpxor   %xmm11, %xmm11, %xmm11
    vpmadd52huq %zmm1, %zmm0, %zmm11
    vpxord  %xmm21, %xmm21, %xmm21
    vpmadd52luq %zmm4, %zmm3, %zmm21
    vpxord  %xmm17, %xmm17, %xmm17
    vpmadd52huq %zmm4, %zmm3, %zmm17
    vpxor   %xmm10, %xmm10, %xmm10
    vpmadd52huq %zmm0, %zmm0, %zmm10
    vpxord  %xmm18, %xmm18, %xmm18
    vpmadd52huq %zmm4, %zmm4, %zmm18
    vpmadd52luq %zmm3, %zmm1, %zmm9
    vpmadd52huq %zmm3, %zmm1, %zmm14
    vpmadd52luq %zmm2, %zmm1, %zmm8
    vpmadd52huq %zmm2, %zmm1, %zmm13
    vpmadd52luq %zmm3, %zmm2, %zmm19
    vpmadd52huq %zmm3, %zmm2, %zmm15
    vpaddq  %zmm7, %zmm7, %zmm7
    vpaddq  %zmm12, %zmm12, %zmm12
    vpaddq  %zmm20, %zmm20, %zmm20
    vpaddq  %zmm16, %zmm16, %zmm16
    vpsllq  $2, %zmm17, %zmm17
    vpmadd52luq %zmm4, %zmm4, %zmm17
    vpmullq .Lc38(%rip){1to8}, %zmm18, %zmm18
    vpmadd52luq %zmm1, %zmm1, %zmm7
    vpmadd52huq %zmm1, %zmm1, %zmm12
    vpmadd52luq %zmm3, %zmm3, %zmm20
    vpmadd52huq %zmm3, %zmm3, %zmm16
    vpaddq  %zmm9, %zmm9, %zmm9
    vpaddq  %zmm14, %zmm14, %zmm14
    vpmullq .Lc19(%rip){1to8}, %zmm17, %zmm17
    vpmadd52luq %zmm2, %zmm2, %zmm9
    vpmadd52huq %zmm2, %zmm2, %zmm14
    vpaddq  %zmm19, %zmm14, %zmm14
    vpmullq .Lc38(%rip){1to8}, %zmm14, %zmm5
    vpmadd52luq %zmm0, %zmm0, %zmm5
    vpaddq  %zmm6, %zmm10, %zmm6
    vpaddq  %zmm6, %zmm6, %zmm6
    vpsllq  $2, %zmm15, %zmm15
    vpaddq  %zmm20, %zmm15, %zmm15
    vpmullq .Lc19(%rip){1to8}, %zmm15, %zmm15
    vpaddq  %zmm15, %zmm6, %zmm6
    vpsllq  $2, %zmm11, %zmm11
    vpaddq  %zmm21, %zmm16, %zmm16
    vpmullq .Lc38(%rip){1to8}, %zmm16, %zmm16
    vpaddq  %zmm11, %zmm16, %zmm16
    vpaddq  %zmm16, %zmm7, %zmm7
    vpaddq  %zmm8, %zmm12, %zmm8
    vpaddq  %zmm8, %zmm8, %zmm8
    vpaddq  %zmm17, %zmm8, %zmm8
    vpsllq  $2, %zmm13, %zmm13
    vpaddq  %zmm18, %zmm13, %zmm13
    vpaddq  %zmm13, %zmm9, %zmm9
    vpsrlq  $51, %zmm5, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm5, \o0
    vpsrlq  $51, %zmm6, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm6, \o1
    vpsrlq  $51, %zmm7, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm7, \o2
    vpsrlq  $51, %zmm8, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm8, \o3
    vpsrlq  $51, %zmm9, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm9, \o4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, \o0
    vpaddq  %zmm10, \o1, \o1
    vpaddq  %zmm11, \o2, \o2
    vpaddq  %zmm12, \o3, \o3
    vpaddq  %zmm13, \o4, \o4
.endm

.macro Z8_FE_SQR_A22 o0, o1, o2, o3, o4
    vpxor   %xmm9, %xmm9, %xmm9
    vpmadd52luq %zmm26, %zmm22, %zmm9
    vpxor   %xmm14, %xmm14, %xmm14
    vpmadd52huq %zmm26, %zmm22, %zmm14
    vpxor   %xmm8, %xmm8, %xmm8
    vpmadd52luq %zmm25, %zmm22, %zmm8
    vpxor   %xmm13, %xmm13, %xmm13
    vpmadd52huq %zmm25, %zmm22, %zmm13
    vpxord  %xmm19, %xmm19, %xmm19
    vpmadd52luq %zmm26, %zmm23, %zmm19
    vpxor   %xmm15, %xmm15, %xmm15
    vpmadd52huq %zmm26, %zmm23, %zmm15
    vpxor   %xmm7, %xmm7, %xmm7
    vpmadd52luq %zmm24, %zmm22, %zmm7
    vpxor   %xmm12, %xmm12, %xmm12
    vpmadd52huq %zmm24, %zmm22, %zmm12
    vpxord  %xmm20, %xmm20, %xmm20
    vpmadd52luq %zmm26, %zmm24, %zmm20
    vpxord  %xmm16, %xmm16, %xmm16
    vpmadd52huq %zmm26, %zmm24, %zmm16
    vpxor   %xmm6, %xmm6, %xmm6
    vpmadd52luq %zmm23, %zmm22, %zmm6
    vpxor   %xmm11, %xmm11, %xmm11
    vpmadd52huq %zmm23, %zmm22, %zmm11
    vpxord  %xmm21, %xmm21, %xmm21
    vpmadd52luq %zmm26, %zmm25, %zmm21
    vpxord  %xmm17, %xmm17, %xmm17
    vpmadd52huq %zmm26, %zmm25, %zmm17
    vpxor   %xmm10, %xmm10, %xmm10
    vpmadd52huq %zmm22, %zmm22, %zmm10
    vpxord  %xmm18, %xmm18, %xmm18
    vpmadd52huq %zmm26, %zmm26, %zmm18
    vpmadd52luq %zmm25, %zmm23, %zmm9
    vpmadd52huq %zmm25, %zmm23, %zmm14
    vpmadd52luq %zmm24, %zmm23, %zmm8
    vpmadd52huq %zmm24, %zmm23, %zmm13
    vpmadd52luq %zmm25, %zmm24, %zmm19
    vpmadd52huq %zmm25, %zmm24, %zmm15
    vpaddq  %zmm7, %zmm7, %zmm7
    vpaddq  %zmm12, %zmm12, %zmm12
    vpaddq  %zmm20, %zmm20, %zmm20
    vpaddq  %zmm16, %zmm16, %zmm16
    vpsllq  $2, %zmm17, %zmm17
    vpmadd52luq %zmm26, %zmm26, %zmm17
    vpmullq .Lc38(%rip){1to8}, %zmm18, %zmm18
    vpmadd52luq %zmm23, %zmm23, %zmm7
    vpmadd52huq %zmm23, %zmm23, %zmm12
    vpmadd52luq %zmm25, %zmm25, %zmm20
    vpmadd52huq %zmm25, %zmm25, %zmm16
    vpaddq  %zmm9, %zmm9, %zmm9
    vpaddq  %zmm14, %zmm14, %zmm14
    vpmullq .Lc19(%rip){1to8}, %zmm17, %zmm17
    vpmadd52luq %zmm24, %zmm24, %zmm9
    vpmadd52huq %zmm24, %zmm24, %zmm14
    vpaddq  %zmm19, %zmm14, %zmm14
    vpmullq .Lc38(%rip){1to8}, %zmm14, %zmm5
    vpmadd52luq %zmm22, %zmm22, %zmm5
    vpaddq  %zmm6, %zmm10, %zmm6
    vpaddq  %zmm6, %zmm6, %zmm6
    vpsllq  $2, %zmm15, %zmm15
    vpaddq  %zmm20, %zmm15, %zmm15
    vpmullq .Lc19(%rip){1to8}, %zmm15, %zmm15
    vpaddq  %zmm15, %zmm6, %zmm6
    vpsllq  $2, %zmm11, %zmm11
    vpaddq  %zmm21, %zmm16, %zmm16
    vpmullq .Lc38(%rip){1to8}, %zmm16, %zmm16
    vpaddq  %zmm11, %zmm16, %zmm16
    vpaddq  %zmm16, %zmm7, %zmm7
    vpaddq  %zmm8, %zmm12, %zmm8
    vpaddq  %zmm8, %zmm8, %zmm8
    vpaddq  %zmm17, %zmm8, %zmm8
    vpsllq  $2, %zmm13, %zmm13
    vpaddq  %zmm18, %zmm13, %zmm13
    vpaddq  %zmm13, %zmm9, %zmm9
    vpsrlq  $51, %zmm5, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm5, \o0
    vpsrlq  $51, %zmm6, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm6, \o1
    vpsrlq  $51, %zmm7, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm7, \o2
    vpsrlq  $51, %zmm8, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm8, \o3
    vpsrlq  $51, %zmm9, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm9, \o4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, \o0
    vpaddq  %zmm10, \o1, \o1
    vpaddq  %zmm11, \o2, \o2
    vpaddq  %zmm12, \o3, \o3
    vpaddq  %zmm13, \o4, \o4
.endm

.macro LOAD_8X4_TRANSPOSE ptrs, off
    movq    0(\ptrs), %rax
    vmovdqu \off(%rax), %ymm10
    movq    16(\ptrs), %rax
    vinserti64x4 $1, \off(%rax), %zmm10, %zmm10
    movq    8(\ptrs), %rax
    vmovdqu \off(%rax), %ymm11
    movq    24(\ptrs), %rax
    vinserti64x4 $1, \off(%rax), %zmm11, %zmm11
    movq    32(\ptrs), %rax
    vmovdqu \off(%rax), %ymm12
    movq    48(\ptrs), %rax
    vinserti64x4 $1, \off(%rax), %zmm12, %zmm12
    movq    40(\ptrs), %rax
    vmovdqu \off(%rax), %ymm13
    movq    56(\ptrs), %rax
    vinserti64x4 $1, \off(%rax), %zmm13, %zmm13
    vpunpcklqdq %zmm11, %zmm10, %zmm14
    vpunpckhqdq %zmm11, %zmm10, %zmm15
    vpunpcklqdq %zmm13, %zmm12, %zmm16
    vpunpckhqdq %zmm13, %zmm12, %zmm17
    vshufi64x2  $0x88, %zmm16, %zmm14, %zmm10
    vshufi64x2  $0x88, %zmm17, %zmm15, %zmm11
    vshufi64x2  $0xDD, %zmm16, %zmm14, %zmm12
    vshufi64x2  $0xDD, %zmm17, %zmm15, %zmm13
.endm

.macro Z8_CANON_PACK
    vpsrlq  $(51), %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpsrlq  $(51), %zmm1, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpaddq  %zmm10, %zmm2, %zmm2
    vpsrlq  $(51), %zmm2, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpaddq  %zmm10, %zmm3, %zmm3
    vpsrlq  $(51), %zmm3, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpaddq  %zmm10, %zmm4, %zmm4
    vpsrlq  $(51), %zmm4, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm10, %zmm0
    vpsrlq  $(51), %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpsrlq  $(51), %zmm1, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpaddq  %zmm10, %zmm2, %zmm2
    vpsrlq  $(51), %zmm2, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpaddq  %zmm10, %zmm3, %zmm3
    vpsrlq  $(51), %zmm3, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpaddq  %zmm10, %zmm4, %zmm4
    vpaddq  .Lc19(%rip){1to8}, %zmm0, %zmm11
    vpsrlq  $(51), %zmm11, %zmm11
    vpaddq  %zmm1, %zmm11, %zmm11
    vpsrlq  $(51), %zmm11, %zmm11
    vpaddq  %zmm2, %zmm11, %zmm11
    vpsrlq  $(51), %zmm11, %zmm11
    vpaddq  %zmm3, %zmm11, %zmm11
    vpsrlq  $(51), %zmm11, %zmm11
    vpaddq  %zmm4, %zmm11, %zmm11
    vpsrlq  $(51), %zmm11, %zmm11
    vpmadd52luq .Lc19(%rip){1to8}, %zmm11, %zmm0
    vpsrlq  $(51), %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpsrlq  $(51), %zmm1, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpaddq  %zmm10, %zmm2, %zmm2
    vpsrlq  $(51), %zmm2, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpaddq  %zmm10, %zmm3, %zmm3
    vpsrlq  $(51), %zmm3, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpaddq  %zmm10, %zmm4, %zmm4
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpsllq  $(51), %zmm1, %zmm10
    vporq   %zmm0, %zmm10, %zmm10
    vpsrlq  $(13), %zmm1, %zmm11
    vpsllq  $(38), %zmm2, %zmm14
    vporq   %zmm14, %zmm11, %zmm11
    vpsrlq  $(26), %zmm2, %zmm12
    vpsllq  $(25), %zmm3, %zmm14
    vporq   %zmm14, %zmm12, %zmm12
    vpsrlq  $(39), %zmm3, %zmm13
    vpsllq  $(12), %zmm4, %zmm14
    vporq   %zmm14, %zmm13, %zmm13
.endm

.macro TRANSPOSE_W10_13_TO_Z10_13
    vpunpcklqdq %zmm11, %zmm10, %zmm14
    vpunpckhqdq %zmm11, %zmm10, %zmm15
    vpunpcklqdq %zmm13, %zmm12, %zmm16
    vpunpckhqdq %zmm13, %zmm12, %zmm17
    vshufi64x2  $(0x44), %zmm16, %zmm14, %zmm10
    vshufi64x2  $(0xD8), %zmm10, %zmm10, %zmm10
    vshufi64x2  $(0x44), %zmm17, %zmm15, %zmm11
    vshufi64x2  $(0xD8), %zmm11, %zmm11, %zmm11
    vshufi64x2  $(0xEE), %zmm16, %zmm14, %zmm12
    vshufi64x2  $(0xD8), %zmm12, %zmm12, %zmm12
    vshufi64x2  $(0xEE), %zmm17, %zmm15, %zmm13
    vshufi64x2  $(0xD8), %zmm13, %zmm13, %zmm13
.endm

.macro Z8_ADD_CHAIN_LOOP lbl_pfx
    movl    $12, %r8d
\lbl_pfx\()_step:
    movzbl  0(%r12), %ecx
    testl   %ecx, %ecx
    jz      \lbl_pfx\()_nomore_sqr
\lbl_pfx\()_sqr:
    Z8_FE_SQR %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    decl    %ecx
    jnz     \lbl_pfx\()_sqr
\lbl_pfx\()_nomore_sqr:
    movzbl  1(%r12), %eax
    cmpl    $255, %eax
    je      \lbl_pfx\()_no_mul
    leaq    (%rax, %rax, 4), %rax
    shlq    $6, %rax
    addq    %r13, %rax
    vmovdqa64 0(%rax), %zmm5
    vmovdqa64 64(%rax), %zmm6
    vmovdqa64 128(%rax), %zmm7
    vmovdqa64 192(%rax), %zmm8
    vmovdqa64 256(%rax), %zmm9
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
\lbl_pfx\()_no_mul:
    movzbl  2(%r12), %eax
    cmpl    $255, %eax
    je      \lbl_pfx\()_no_save
    leaq    (%rax, %rax, 4), %rax
    shlq    $6, %rax
    addq    %r13, %rax
    vmovdqa64 %zmm0, 0(%rax)
    vmovdqa64 %zmm1, 64(%rax)
    vmovdqa64 %zmm2, 128(%rax)
    vmovdqa64 %zmm3, 192(%rax)
    vmovdqa64 %zmm4, 256(%rax)
\lbl_pfx\()_no_save:
    addq    $3, %r12
    decl    %r8d
    jnz     \lbl_pfx\()_step
.endm

FUNC_BEGIN(turkey_x25519_scalarmul_x8_ifma)
    SAVE_GPRS
    movq    %rsp, %rbp
    subq    $3072, %rsp
    andq    $-64, %rsp
    SAVE_WIN64_XMMS 2880
#if ABI_WIN64
    movq    %rcx, %rbx
    movq    %rdx, %r14
    movq    %r8, %r15
#else
    movq    %rdi, %rbx
    movq    %rsi, %r14
    movq    %rdx, %r15
#endif

    /* Load, transpose, and RFC 7748 clamp sk[0..7] -> kw[0..3] at 2560(%rsp). */
    LOAD_8X4_TRANSPOSE %r14, 0
    vpandq  .Lclamp0(%rip){1to8}, %zmm10, %zmm10
    vpandq  .Lmask63(%rip){1to8}, %zmm13, %zmm13
    vporq   .Lclamp3(%rip){1to8}, %zmm13, %zmm13
    vmovdqa64 %zmm10, 2560(%rsp)
    vmovdqa64 %zmm11, 2624(%rsp)
    vmovdqa64 %zmm12, 2688(%rsp)
    vmovdqa64 %zmm13, 2752(%rsp)

    /* Load, transpose, mask bit 255, and unpack u[0..7] -> x1(0) and x3(960). */
    LOAD_8X4_TRANSPOSE %r15, 0
    vpandq  .Lmask63(%rip){1to8}, %zmm13, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm10, %zmm0
    vpsrlq  $51, %zmm10, %zmm1
    vpsllq  $13, %zmm11, %zmm14
    vporq   %zmm14, %zmm1, %zmm1
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $38, %zmm11, %zmm2
    vpsllq  $26, %zmm12, %zmm14
    vporq   %zmm14, %zmm2, %zmm2
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $25, %zmm12, %zmm3
    vpsllq  $39, %zmm13, %zmm14
    vporq   %zmm14, %zmm3, %zmm3
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $12, %zmm13, %zmm4
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vmovdqa64 %zmm0, 0(%rsp)
    vmovdqa64 %zmm1, 64(%rsp)
    vmovdqa64 %zmm2, 128(%rsp)
    vmovdqa64 %zmm3, 192(%rsp)
    vmovdqa64 %zmm4, 256(%rsp)
    vmovdqa64 %zmm0, 960(%rsp)
    vmovdqa64 %zmm1, 1024(%rsp)
    vmovdqa64 %zmm2, 1088(%rsp)
    vmovdqa64 %zmm3, 1152(%rsp)
    vmovdqa64 %zmm4, 1216(%rsp)
    vpbroadcastq .Lc1(%rip), %zmm0
    vpxor   %xmm1, %xmm1, %xmm1
    vmovdqa64 %zmm0, 320(%rsp)
    vmovdqa64 %zmm1, 384(%rsp)
    vmovdqa64 %zmm1, 448(%rsp)
    vmovdqa64 %zmm1, 512(%rsp)
    vmovdqa64 %zmm1, 576(%rsp)
    vmovdqa64 %zmm1, 640(%rsp)
    vmovdqa64 %zmm1, 704(%rsp)
    vmovdqa64 %zmm1, 768(%rsp)
    vmovdqa64 %zmm1, 832(%rsp)
    vmovdqa64 %zmm1, 896(%rsp)
    vmovdqa64 %zmm0, 1280(%rsp)
    vmovdqa64 %zmm1, 1344(%rsp)
    vmovdqa64 %zmm1, 1408(%rsp)
    vmovdqa64 %zmm1, 1472(%rsp)
    vmovdqa64 %zmm1, 1536(%rsp)
    vmovdqa64 %zmm1, 2816(%rsp)

    movl    $254, %ecx
    .p2align 5
.Lx8_ladder_loop:
    movl    %ecx, %eax
    shrl    $6, %eax
    shll    $6, %eax
    movl    %ecx, %edx
    andl    $63, %edx
    vmovd   %edx, %xmm20
    vmovdqa64 2560(%rsp, %rax), %zmm21
    vpsrlq  %xmm20, %zmm21, %zmm21
    vpandq  .Lc1(%rip){1to8}, %zmm21, %zmm21
    vpxorq  2816(%rsp), %zmm21, %zmm22
    vmovdqa64 %zmm21, 2816(%rsp)
    vpxord  %xmm23, %xmm23, %xmm23
    vpsubq  %zmm22, %zmm23, %zmm25

    /* cswap(x2,x3) and cswap(z2,z3) with vpternlogq $0xB8. */
    vmovdqa64 320(%rsp), %zmm0
    vmovdqa64 384(%rsp), %zmm1
    vmovdqa64 448(%rsp), %zmm2
    vmovdqa64 512(%rsp), %zmm3
    vmovdqa64 576(%rsp), %zmm4
    vmovdqa64 960(%rsp), %zmm5
    vmovdqa64 1024(%rsp), %zmm6
    vmovdqa64 1088(%rsp), %zmm7
    vmovdqa64 1152(%rsp), %zmm8
    vmovdqa64 1216(%rsp), %zmm9
    vmovdqa64 %zmm0, %zmm10
    vpternlogq $0xB8, %zmm5, %zmm25, %zmm0
    vpternlogq $0xB8, %zmm10, %zmm25, %zmm5
    vmovdqa64 %zmm1, %zmm11
    vpternlogq $0xB8, %zmm6, %zmm25, %zmm1
    vpternlogq $0xB8, %zmm11, %zmm25, %zmm6
    vmovdqa64 %zmm2, %zmm12
    vpternlogq $0xB8, %zmm7, %zmm25, %zmm2
    vpternlogq $0xB8, %zmm12, %zmm25, %zmm7
    vmovdqa64 %zmm3, %zmm13
    vpternlogq $0xB8, %zmm8, %zmm25, %zmm3
    vpternlogq $0xB8, %zmm13, %zmm25, %zmm8
    vmovdqa64 %zmm4, %zmm14
    vpternlogq $0xB8, %zmm9, %zmm25, %zmm4
    vpternlogq $0xB8, %zmm14, %zmm25, %zmm9
    vmovdqa64 640(%rsp), %zmm10
    vmovdqa64 704(%rsp), %zmm11
    vmovdqa64 768(%rsp), %zmm12
    vmovdqa64 832(%rsp), %zmm13
    vmovdqa64 896(%rsp), %zmm14
    vmovdqa64 1280(%rsp), %zmm15
    vmovdqa64 1344(%rsp), %zmm16
    vmovdqa64 1408(%rsp), %zmm17
    vmovdqa64 1472(%rsp), %zmm18
    vmovdqa64 1536(%rsp), %zmm19
    vmovdqa64 %zmm10, %zmm20
    vpternlogq $0xB8, %zmm15, %zmm25, %zmm10
    vpternlogq $0xB8, %zmm20, %zmm25, %zmm15
    vmovdqa64 %zmm11, %zmm21
    vpternlogq $0xB8, %zmm16, %zmm25, %zmm11
    vpternlogq $0xB8, %zmm21, %zmm25, %zmm16
    vmovdqa64 %zmm12, %zmm22
    vpternlogq $0xB8, %zmm17, %zmm25, %zmm12
    vpternlogq $0xB8, %zmm22, %zmm25, %zmm17
    vmovdqa64 %zmm13, %zmm23
    vpternlogq $0xB8, %zmm18, %zmm25, %zmm13
    vpternlogq $0xB8, %zmm23, %zmm25, %zmm18
    vmovdqa64 %zmm14, %zmm24
    vpternlogq $0xB8, %zmm19, %zmm25, %zmm14
    vpternlogq $0xB8, %zmm24, %zmm25, %zmm19
    vpaddq  .Lp4_0(%rip){1to8}, %zmm0, %zmm25
    vpsubq  %zmm10, %zmm25, %zmm20
    vpaddq  .Lp4_1(%rip){1to8}, %zmm1, %zmm26
    vpsubq  %zmm11, %zmm26, %zmm21
    vpaddq  .Lp4_1(%rip){1to8}, %zmm2, %zmm27
    vpsubq  %zmm12, %zmm27, %zmm22
    vpaddq  .Lp4_1(%rip){1to8}, %zmm3, %zmm28
    vpsubq  %zmm13, %zmm28, %zmm23
    vpaddq  .Lp4_1(%rip){1to8}, %zmm4, %zmm29
    vpsubq  %zmm14, %zmm29, %zmm24
    vpsrlq  $51, %zmm20, %zmm25
    vpandq  .Lmask51(%rip){1to8}, %zmm20, %zmm20
    vpsrlq  $51, %zmm21, %zmm26
    vpandq  .Lmask51(%rip){1to8}, %zmm21, %zmm21
    vpsrlq  $51, %zmm22, %zmm27
    vpandq  .Lmask51(%rip){1to8}, %zmm22, %zmm22
    vpsrlq  $51, %zmm23, %zmm28
    vpandq  .Lmask51(%rip){1to8}, %zmm23, %zmm23
    vpsrlq  $51, %zmm24, %zmm29
    vpandq  .Lmask51(%rip){1to8}, %zmm24, %zmm24
    vpmadd52luq .Lc19(%rip){1to8}, %zmm29, %zmm20
    vpaddq  %zmm25, %zmm21, %zmm21
    vpaddq  %zmm26, %zmm22, %zmm22
    vpaddq  %zmm27, %zmm23, %zmm23
    vpaddq  %zmm28, %zmm24, %zmm24
    vmovdqa64 %zmm20, 1920(%rsp)
    vmovdqa64 %zmm21, 1984(%rsp)
    vmovdqa64 %zmm22, 2048(%rsp)
    vmovdqa64 %zmm23, 2112(%rsp)
    vmovdqa64 %zmm24, 2176(%rsp)
    vpaddq  %zmm10, %zmm0, %zmm0
    vpaddq  %zmm11, %zmm1, %zmm1
    vpaddq  %zmm12, %zmm2, %zmm2
    vpaddq  %zmm13, %zmm3, %zmm3
    vpaddq  %zmm14, %zmm4, %zmm4
    vpsrlq  $51, %zmm0, %zmm20
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm21
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm22
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm23
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm24
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm24, %zmm0
    vpaddq  %zmm20, %zmm1, %zmm1
    vpaddq  %zmm21, %zmm2, %zmm2
    vpaddq  %zmm22, %zmm3, %zmm3
    vpaddq  %zmm23, %zmm4, %zmm4
    vmovdqa64 %zmm0, 1600(%rsp)
    vmovdqa64 %zmm1, 1664(%rsp)
    vmovdqa64 %zmm2, 1728(%rsp)
    vmovdqa64 %zmm3, 1792(%rsp)
    vmovdqa64 %zmm4, 1856(%rsp)
    vpaddq  %zmm15, %zmm5, %zmm10
    vpaddq  %zmm16, %zmm6, %zmm11
    vpaddq  %zmm17, %zmm7, %zmm12
    vpaddq  %zmm18, %zmm8, %zmm13
    vpaddq  %zmm19, %zmm9, %zmm14
    vpsrlq  $51, %zmm10, %zmm20
    vpandq  .Lmask51(%rip){1to8}, %zmm10, %zmm10
    vpsrlq  $51, %zmm11, %zmm21
    vpandq  .Lmask51(%rip){1to8}, %zmm11, %zmm11
    vpsrlq  $51, %zmm12, %zmm22
    vpandq  .Lmask51(%rip){1to8}, %zmm12, %zmm12
    vpsrlq  $51, %zmm13, %zmm23
    vpandq  .Lmask51(%rip){1to8}, %zmm13, %zmm13
    vpsrlq  $51, %zmm14, %zmm24
    vpandq  .Lmask51(%rip){1to8}, %zmm14, %zmm14
    vpmadd52luq .Lc19(%rip){1to8}, %zmm24, %zmm10
    vpaddq  %zmm20, %zmm11, %zmm11
    vpaddq  %zmm21, %zmm12, %zmm12
    vpaddq  %zmm22, %zmm13, %zmm13
    vpaddq  %zmm23, %zmm14, %zmm14
    vmovdqa64 %zmm10, 2240(%rsp)
    vmovdqa64 %zmm11, 2304(%rsp)
    vmovdqa64 %zmm12, 2368(%rsp)
    vmovdqa64 %zmm13, 2432(%rsp)
    vmovdqa64 %zmm14, 2496(%rsp)
    vpaddq  .Lp4_0(%rip){1to8}, %zmm5, %zmm20
    vpsubq  %zmm15, %zmm20, %zmm5
    vpaddq  .Lp4_1(%rip){1to8}, %zmm6, %zmm21
    vpsubq  %zmm16, %zmm21, %zmm6
    vpaddq  .Lp4_1(%rip){1to8}, %zmm7, %zmm22
    vpsubq  %zmm17, %zmm22, %zmm7
    vpaddq  .Lp4_1(%rip){1to8}, %zmm8, %zmm23
    vpsubq  %zmm18, %zmm23, %zmm8
    vpaddq  .Lp4_1(%rip){1to8}, %zmm9, %zmm24
    vpsubq  %zmm19, %zmm24, %zmm9
    vpsrlq  $51, %zmm5, %zmm20
    vpandq  .Lmask51(%rip){1to8}, %zmm5, %zmm5
    vpsrlq  $51, %zmm6, %zmm21
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm6
    vpsrlq  $51, %zmm7, %zmm22
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm7
    vpsrlq  $51, %zmm8, %zmm23
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm8
    vpsrlq  $51, %zmm9, %zmm24
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm9
    vpmadd52luq .Lc19(%rip){1to8}, %zmm24, %zmm5
    vpaddq  %zmm20, %zmm6, %zmm6
    vpaddq  %zmm21, %zmm7, %zmm7
    vpaddq  %zmm22, %zmm8, %zmm8
    vpaddq  %zmm23, %zmm9, %zmm9
    Z8_FE_MUL %zmm27, %zmm28, %zmm29, %zmm30, %zmm31
    vmovdqa64 2240(%rsp), %zmm0
    vmovdqa64 2304(%rsp), %zmm1
    vmovdqa64 2368(%rsp), %zmm2
    vmovdqa64 2432(%rsp), %zmm3
    vmovdqa64 2496(%rsp), %zmm4
    vmovdqa64 1920(%rsp), %zmm5
    vmovdqa64 1984(%rsp), %zmm6
    vmovdqa64 2048(%rsp), %zmm7
    vmovdqa64 2112(%rsp), %zmm8
    vmovdqa64 2176(%rsp), %zmm9
    Z8_FE_MUL %zmm5, %zmm6, %zmm7, %zmm8, %zmm9
    vpaddq  .Lp4_0(%rip){1to8}, %zmm27, %zmm10
    vpsubq  %zmm5, %zmm10, %zmm22
    vpaddq  .Lp4_1(%rip){1to8}, %zmm28, %zmm11
    vpsubq  %zmm6, %zmm11, %zmm23
    vpaddq  .Lp4_1(%rip){1to8}, %zmm29, %zmm12
    vpsubq  %zmm7, %zmm12, %zmm24
    vpaddq  .Lp4_1(%rip){1to8}, %zmm30, %zmm13
    vpsubq  %zmm8, %zmm13, %zmm25
    vpaddq  .Lp4_1(%rip){1to8}, %zmm31, %zmm14
    vpsubq  %zmm9, %zmm14, %zmm26
    vpsrlq  $51, %zmm22, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm22, %zmm22
    vpsrlq  $51, %zmm23, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm23, %zmm23
    vpsrlq  $51, %zmm24, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm24, %zmm24
    vpsrlq  $51, %zmm25, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm25, %zmm25
    vpsrlq  $51, %zmm26, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm26, %zmm26
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm22
    vpaddq  %zmm10, %zmm23, %zmm23
    vpaddq  %zmm11, %zmm24, %zmm24
    vpaddq  %zmm12, %zmm25, %zmm25
    vpaddq  %zmm13, %zmm26, %zmm26
    vpaddq  %zmm5, %zmm27, %zmm0
    vpaddq  %zmm6, %zmm28, %zmm1
    vpaddq  %zmm7, %zmm29, %zmm2
    vpaddq  %zmm8, %zmm30, %zmm3
    vpaddq  %zmm9, %zmm31, %zmm4
    vpsrlq  $51, %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpaddq  %zmm11, %zmm2, %zmm2
    vpaddq  %zmm12, %zmm3, %zmm3
    vpaddq  %zmm13, %zmm4, %zmm4
    Z8_FE_SQR %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 960(%rsp)
    vmovdqa64 %zmm1, 1024(%rsp)
    vmovdqa64 %zmm2, 1088(%rsp)
    vmovdqa64 %zmm3, 1152(%rsp)
    vmovdqa64 %zmm4, 1216(%rsp)
    Z8_FE_SQR_A22 %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 0(%rsp), %zmm5
    vmovdqa64 64(%rsp), %zmm6
    vmovdqa64 128(%rsp), %zmm7
    vmovdqa64 192(%rsp), %zmm8
    vmovdqa64 256(%rsp), %zmm9
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 1280(%rsp)
    vmovdqa64 %zmm1, 1344(%rsp)
    vmovdqa64 %zmm2, 1408(%rsp)
    vmovdqa64 %zmm3, 1472(%rsp)
    vmovdqa64 %zmm4, 1536(%rsp)
    vmovdqa64 1600(%rsp), %zmm0
    vmovdqa64 1664(%rsp), %zmm1
    vmovdqa64 1728(%rsp), %zmm2
    vmovdqa64 1792(%rsp), %zmm3
    vmovdqa64 1856(%rsp), %zmm4
    Z8_FE_SQR %zmm27, %zmm28, %zmm29, %zmm30, %zmm31
    vmovdqa64 1920(%rsp), %zmm0
    vmovdqa64 1984(%rsp), %zmm1
    vmovdqa64 2048(%rsp), %zmm2
    vmovdqa64 2112(%rsp), %zmm3
    vmovdqa64 2176(%rsp), %zmm4
    Z8_FE_SQR %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    Z8_FE_MUL_B27 %zmm5, %zmm6, %zmm7, %zmm8, %zmm9
    vmovdqa64 %zmm5, 320(%rsp)
    vmovdqa64 %zmm6, 384(%rsp)
    vmovdqa64 %zmm7, 448(%rsp)
    vmovdqa64 %zmm8, 512(%rsp)
    vmovdqa64 %zmm9, 576(%rsp)
    vpaddq  .Lp4_0(%rip){1to8}, %zmm27, %zmm5
    vpsubq  %zmm0, %zmm5, %zmm0
    vpaddq  .Lp4_1(%rip){1to8}, %zmm28, %zmm6
    vpsubq  %zmm1, %zmm6, %zmm1
    vpaddq  .Lp4_1(%rip){1to8}, %zmm29, %zmm7
    vpsubq  %zmm2, %zmm7, %zmm2
    vpaddq  .Lp4_1(%rip){1to8}, %zmm30, %zmm8
    vpsubq  %zmm3, %zmm8, %zmm3
    vpaddq  .Lp4_1(%rip){1to8}, %zmm31, %zmm9
    vpsubq  %zmm4, %zmm9, %zmm4
    vpsrlq  $51, %zmm0, %zmm5
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm6
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm7
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm8
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm9
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm9, %zmm0
    vpaddq  %zmm5, %zmm1, %zmm1
    vpaddq  %zmm6, %zmm2, %zmm2
    vpaddq  %zmm7, %zmm3, %zmm3
    vpaddq  %zmm8, %zmm4, %zmm4
    vpxor   %xmm5, %xmm5, %xmm5
    vpmadd52luq .La24(%rip){1to8}, %zmm0, %zmm5
    vpxor   %xmm10, %xmm10, %xmm10
    vpmadd52huq .La24(%rip){1to8}, %zmm0, %zmm10
    vpxor   %xmm6, %xmm6, %xmm6
    vpmadd52luq .La24(%rip){1to8}, %zmm1, %zmm6
    vpxor   %xmm11, %xmm11, %xmm11
    vpmadd52huq .La24(%rip){1to8}, %zmm1, %zmm11
    vpxor   %xmm7, %xmm7, %xmm7
    vpmadd52luq .La24(%rip){1to8}, %zmm2, %zmm7
    vpxor   %xmm12, %xmm12, %xmm12
    vpmadd52huq .La24(%rip){1to8}, %zmm2, %zmm12
    vpxor   %xmm8, %xmm8, %xmm8
    vpmadd52luq .La24(%rip){1to8}, %zmm3, %zmm8
    vpxor   %xmm13, %xmm13, %xmm13
    vpmadd52huq .La24(%rip){1to8}, %zmm3, %zmm13
    vpxor   %xmm9, %xmm9, %xmm9
    vpmadd52luq .La24(%rip){1to8}, %zmm4, %zmm9
    vpxor   %xmm14, %xmm14, %xmm14
    vpmadd52huq .La24(%rip){1to8}, %zmm4, %zmm14
    vpmadd52luq .Lc38(%rip){1to8}, %zmm14, %zmm5
    vpaddq  %zmm10, %zmm10, %zmm15
    vpaddq  %zmm15, %zmm6, %zmm6
    vpaddq  %zmm11, %zmm11, %zmm15
    vpaddq  %zmm15, %zmm7, %zmm7
    vpaddq  %zmm12, %zmm12, %zmm15
    vpaddq  %zmm15, %zmm8, %zmm8
    vpaddq  %zmm13, %zmm13, %zmm15
    vpaddq  %zmm15, %zmm9, %zmm9
    vpaddq  %zmm27, %zmm5, %zmm5
    vpaddq  %zmm28, %zmm6, %zmm6
    vpaddq  %zmm29, %zmm7, %zmm7
    vpaddq  %zmm30, %zmm8, %zmm8
    vpaddq  %zmm31, %zmm9, %zmm9
    vpsrlq  $51, %zmm5, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm5, %zmm5
    vpsrlq  $51, %zmm6, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm6
    vpsrlq  $51, %zmm7, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm7
    vpsrlq  $51, %zmm8, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm8
    vpsrlq  $51, %zmm9, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm9
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm5
    vpaddq  %zmm10, %zmm6, %zmm6
    vpaddq  %zmm11, %zmm7, %zmm7
    vpaddq  %zmm12, %zmm8, %zmm8
    vpaddq  %zmm13, %zmm9, %zmm9
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 640(%rsp)
    vmovdqa64 %zmm1, 704(%rsp)
    vmovdqa64 %zmm2, 768(%rsp)
    vmovdqa64 %zmm3, 832(%rsp)
    vmovdqa64 %zmm4, 896(%rsp)
    subl    $1, %ecx
    jns     .Lx8_ladder_loop

    /* Final cswap using prev_swap via vpternlogq $0xB8; x2 in zmm27..31, z2 in zmm0..4. */
    vpxord  %xmm23, %xmm23, %xmm23
    vpsubq  2816(%rsp), %zmm23, %zmm22
    vmovdqa64 320(%rsp), %zmm27
    vmovdqa64 384(%rsp), %zmm28
    vmovdqa64 448(%rsp), %zmm29
    vmovdqa64 512(%rsp), %zmm30
    vmovdqa64 576(%rsp), %zmm31
    vmovdqa64 960(%rsp), %zmm5
    vmovdqa64 1024(%rsp), %zmm6
    vmovdqa64 1088(%rsp), %zmm7
    vmovdqa64 1152(%rsp), %zmm8
    vmovdqa64 1216(%rsp), %zmm9
    vpternlogq $0xB8, %zmm5, %zmm22, %zmm27
    vpternlogq $0xB8, %zmm6, %zmm22, %zmm28
    vpternlogq $0xB8, %zmm7, %zmm22, %zmm29
    vpternlogq $0xB8, %zmm8, %zmm22, %zmm30
    vpternlogq $0xB8, %zmm9, %zmm22, %zmm31
    vmovdqa64 640(%rsp), %zmm0
    vmovdqa64 704(%rsp), %zmm1
    vmovdqa64 768(%rsp), %zmm2
    vmovdqa64 832(%rsp), %zmm3
    vmovdqa64 896(%rsp), %zmm4
    vmovdqa64 1280(%rsp), %zmm5
    vmovdqa64 1344(%rsp), %zmm6
    vmovdqa64 1408(%rsp), %zmm7
    vmovdqa64 1472(%rsp), %zmm8
    vmovdqa64 1536(%rsp), %zmm9
    vpternlogq $0xB8, %zmm5, %zmm22, %zmm0
    vpternlogq $0xB8, %zmm6, %zmm22, %zmm1
    vpternlogq $0xB8, %zmm7, %zmm22, %zmm2
    vpternlogq $0xB8, %zmm8, %zmm22, %zmm3
    vpternlogq $0xB8, %zmm9, %zmm22, %zmm4
    vmovdqa64 %zmm0, 0(%rsp)
    vmovdqa64 %zmm1, 64(%rsp)
    vmovdqa64 %zmm2, 128(%rsp)
    vmovdqa64 %zmm3, 192(%rsp)
    vmovdqa64 %zmm4, 256(%rsp)
    leaq    .Lchain_inv(%rip), %r12
    movq    %rsp, %r13
    Z8_ADD_CHAIN_LOOP .Lx8_inv
    /* Final res = z2^(p-2) (zmm0..4) * x2 (zmm27..31) -> zmm0..4 */
    Z8_FE_MUL_B27 %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    Z8_CANON_PACK
    TRANSPOSE_W10_13_TO_Z10_13
    movq    0(%rbx), %rax
    vmovdqu %ymm10, (%rax)
    movq    16(%rbx), %rax
    vextracti64x4 $1, %zmm10, (%rax)
    movq    8(%rbx), %rax
    vmovdqu %ymm11, (%rax)
    movq    24(%rbx), %rax
    vextracti64x4 $1, %zmm11, (%rax)
    movq    32(%rbx), %rax
    vmovdqu %ymm12, (%rax)
    movq    48(%rbx), %rax
    vextracti64x4 $1, %zmm12, (%rax)
    movq    40(%rbx), %rax
    vmovdqu %ymm13, (%rax)
    movq    56(%rbx), %rax
    vextracti64x4 $1, %zmm13, (%rax)

    /* Wipe entire 2880 B secret stack frame before ret. */
    vpxor   %xmm0, %xmm0, %xmm0
    xorl    %eax, %eax
.Lx8_wipe:
    vmovdqa64 %zmm0, (%rsp, %rax)
    addq    $64, %rax
    cmpq    $2880, %rax
    jb      .Lx8_wipe
    RESTORE_WIPE_WIN64_XMMS 2880
    vzeroupper
    movq    %rbp, %rsp
    RESTORE_GPRS
    ret
FUNC_END(turkey_x25519_scalarmul_x8_ifma)

FUNC_BEGIN(turkey_ed25519_decode_x8_ifma)
    SAVE_GPRS
    movq    %rsp, %rbp
    subq    $3648, %rsp
    andq    $-64, %rsp
    SAVE_WIN64_XMMS 3456
#if ABI_WIN64
    movq    %rcx, %rbx
    movq    %rdx, %r14
    movq    %r8, %r15
#else
    movq    %rdi, %rbx
    movq    %rsi, %r14
    movq    %rdx, %r15
#endif

    /* Load & transpose enc[0..7] -> w0..w3 in zmm10..13; extract sign bit & canonical y < p. */
    LOAD_8X4_TRANSPOSE %r15, 0
    /* sign_mask = bit 63 of w3 -> %k4 (8-bit mask in %r10d). */
    vpmovq2m %zmm13, %k4
    kmovw   %k4, %r10d
    vpandq  .Lmask63(%rip){1to8}, %zmm13, %zmm13
    /* Save y words transposed (w0..w3) at 3200(%rsp). */
    vmovdqa64 %zmm10, 3200(%rsp)
    vmovdqa64 %zmm11, 3264(%rsp)
    vmovdqa64 %zmm12, 3328(%rsp)
    vmovdqa64 %zmm13, 3392(%rsp)
    /* Check canonical y < p = 2^255 - 19: ge_p = (w3==mask63 & w2==~0 & w1==~0 & w0>=p0). */
    vpcmpeqq .Lmask63(%rip){1to8}, %zmm13, %k1
    vpcmpeqq .Lp12(%rip){1to8}, %zmm12, %k2
    kandb   %k2, %k1, %k1
    vpcmpeqq .Lp12(%rip){1to8}, %zmm11, %k2
    kandb   %k2, %k1, %k1
    vpcmpuq $5, .Lp0(%rip){1to8}, %zmm10, %k2
    kandb   %k2, %k1, %k1
    knotb   %k1, %k1
    kmovw   %k1, %r11d

    /* Unpack y -> zmm0..4, y2 = y^2 -> zmm0..4. */
    vpandq  .Lmask51(%rip){1to8}, %zmm10, %zmm0
    vpsrlq  $51, %zmm10, %zmm1
    vpsllq  $13, %zmm11, %zmm14
    vporq   %zmm14, %zmm1, %zmm1
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $38, %zmm11, %zmm2
    vpsllq  $26, %zmm12, %zmm14
    vporq   %zmm14, %zmm2, %zmm2
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $25, %zmm12, %zmm3
    vpsllq  $39, %zmm13, %zmm14
    vporq   %zmm14, %zmm3, %zmm3
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $12, %zmm13, %zmm4
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    Z8_FE_SQR %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vpbroadcastq .Lc1(%rip), %zmm5
    vpxor   %xmm6, %xmm6, %xmm6
    vpxor   %xmm7, %xmm7, %xmm7
    vpxor   %xmm8, %xmm8, %xmm8
    vpxor   %xmm9, %xmm9, %xmm9
    vpaddq  .Lp4_0(%rip){1to8}, %zmm0, %zmm15
    vpsubq  %zmm5, %zmm15, %zmm10
    vpaddq  .Lp4_1(%rip){1to8}, %zmm1, %zmm16
    vpsubq  %zmm6, %zmm16, %zmm11
    vpaddq  .Lp4_1(%rip){1to8}, %zmm2, %zmm17
    vpsubq  %zmm7, %zmm17, %zmm12
    vpaddq  .Lp4_1(%rip){1to8}, %zmm3, %zmm18
    vpsubq  %zmm8, %zmm18, %zmm13
    vpaddq  .Lp4_1(%rip){1to8}, %zmm4, %zmm19
    vpsubq  %zmm9, %zmm19, %zmm14
    vpsrlq  $51, %zmm10, %zmm15
    vpandq  .Lmask51(%rip){1to8}, %zmm10, %zmm10
    vpsrlq  $51, %zmm11, %zmm16
    vpandq  .Lmask51(%rip){1to8}, %zmm11, %zmm11
    vpsrlq  $51, %zmm12, %zmm17
    vpandq  .Lmask51(%rip){1to8}, %zmm12, %zmm12
    vpsrlq  $51, %zmm13, %zmm18
    vpandq  .Lmask51(%rip){1to8}, %zmm13, %zmm13
    vpsrlq  $51, %zmm14, %zmm19
    vpandq  .Lmask51(%rip){1to8}, %zmm14, %zmm14
    vpmadd52luq .Lc19(%rip){1to8}, %zmm19, %zmm10
    vpaddq  %zmm15, %zmm11, %zmm11
    vpaddq  %zmm16, %zmm12, %zmm12
    vpaddq  %zmm17, %zmm13, %zmm13
    vpaddq  %zmm18, %zmm14, %zmm14
    vmovdqa64 %zmm10, 2560(%rsp)
    vmovdqa64 %zmm11, 2624(%rsp)
    vmovdqa64 %zmm12, 2688(%rsp)
    vmovdqa64 %zmm13, 2752(%rsp)
    vmovdqa64 %zmm14, 2816(%rsp)
    vpbroadcastq .Lfe_d_0(%rip), %zmm5
    vpbroadcastq .Lfe_d_1(%rip), %zmm6
    vpbroadcastq .Lfe_d_2(%rip), %zmm7
    vpbroadcastq .Lfe_d_3(%rip), %zmm8
    vpbroadcastq .Lfe_d_4(%rip), %zmm9
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vpbroadcastq .Lc1(%rip), %zmm5
    vpxor   %xmm6, %xmm6, %xmm6
    vpxor   %xmm7, %xmm7, %xmm7
    vpxor   %xmm8, %xmm8, %xmm8
    vpxor   %xmm9, %xmm9, %xmm9
    vpaddq  %zmm5, %zmm0, %zmm27
    vpaddq  %zmm6, %zmm1, %zmm28
    vpaddq  %zmm7, %zmm2, %zmm29
    vpaddq  %zmm8, %zmm3, %zmm30
    vpaddq  %zmm9, %zmm4, %zmm31
    vpsrlq  $51, %zmm27, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm27, %zmm27
    vpsrlq  $51, %zmm28, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm28, %zmm28
    vpsrlq  $51, %zmm29, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm29, %zmm29
    vpsrlq  $51, %zmm30, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm30, %zmm30
    vpsrlq  $51, %zmm31, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm31, %zmm31
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm27
    vpaddq  %zmm10, %zmm28, %zmm28
    vpaddq  %zmm11, %zmm29, %zmm29
    vpaddq  %zmm12, %zmm30, %zmm30
    vpaddq  %zmm13, %zmm31, %zmm31
    vmovdqa64 %zmm27, 2880(%rsp)
    vmovdqa64 %zmm28, 2944(%rsp)
    vmovdqa64 %zmm29, 3008(%rsp)
    vmovdqa64 %zmm30, 3072(%rsp)
    vmovdqa64 %zmm31, 3136(%rsp)
    vmovdqa64 %zmm27, %zmm0
    vmovdqa64 %zmm28, %zmm1
    vmovdqa64 %zmm29, %zmm2
    vmovdqa64 %zmm30, %zmm3
    vmovdqa64 %zmm31, %zmm4
    Z8_FE_SQR %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    Z8_FE_MUL_B27 %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 320(%rsp)
    vmovdqa64 %zmm1, 384(%rsp)
    vmovdqa64 %zmm2, 448(%rsp)
    vmovdqa64 %zmm3, 512(%rsp)
    vmovdqa64 %zmm4, 576(%rsp)
    Z8_FE_SQR %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    Z8_FE_MUL_B27 %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 2560(%rsp), %zmm5
    vmovdqa64 2624(%rsp), %zmm6
    vmovdqa64 2688(%rsp), %zmm7
    vmovdqa64 2752(%rsp), %zmm8
    vmovdqa64 2816(%rsp), %zmm9
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 0(%rsp)
    vmovdqa64 %zmm1, 64(%rsp)
    vmovdqa64 %zmm2, 128(%rsp)
    vmovdqa64 %zmm3, 192(%rsp)
    vmovdqa64 %zmm4, 256(%rsp)
    vmovdqa64 320(%rsp), %zmm0
    vmovdqa64 384(%rsp), %zmm1
    vmovdqa64 448(%rsp), %zmm2
    vmovdqa64 512(%rsp), %zmm3
    vmovdqa64 576(%rsp), %zmm4
    vmovdqa64 2560(%rsp), %zmm5
    vmovdqa64 2624(%rsp), %zmm6
    vmovdqa64 2688(%rsp), %zmm7
    vmovdqa64 2752(%rsp), %zmm8
    vmovdqa64 2816(%rsp), %zmm9
    Z8_FE_MUL %zmm27, %zmm28, %zmm29, %zmm30, %zmm31
    vmovdqa64 0(%rsp), %zmm0
    vmovdqa64 64(%rsp), %zmm1
    vmovdqa64 128(%rsp), %zmm2
    vmovdqa64 192(%rsp), %zmm3
    vmovdqa64 256(%rsp), %zmm4
    leaq    .Lchain_pow22523(%rip), %r12
    movq    %rsp, %r13
    Z8_ADD_CHAIN_LOOP .Ldec_pow
    /* Candidate x = t(0..4) * uv3(27..31) -> 27..31 */
    Z8_FE_MUL_B27 %zmm27, %zmm28, %zmm29, %zmm30, %zmm31
    vmovdqa64 %zmm27, %zmm0
    vmovdqa64 %zmm28, %zmm1
    vmovdqa64 %zmm29, %zmm2
    vmovdqa64 %zmm30, %zmm3
    vmovdqa64 %zmm31, %zmm4
    Z8_FE_SQR %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 2880(%rsp), %zmm5
    vmovdqa64 2944(%rsp), %zmm6
    vmovdqa64 3008(%rsp), %zmm7
    vmovdqa64 3072(%rsp), %zmm8
    vmovdqa64 3136(%rsp), %zmm9
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 0(%rsp)
    vmovdqa64 %zmm1, 64(%rsp)
    vmovdqa64 %zmm2, 128(%rsp)
    vmovdqa64 %zmm3, 192(%rsp)
    vmovdqa64 %zmm4, 256(%rsp)
    vmovdqa64 2560(%rsp), %zmm5
    vmovdqa64 2624(%rsp), %zmm6
    vmovdqa64 2688(%rsp), %zmm7
    vmovdqa64 2752(%rsp), %zmm8
    vmovdqa64 2816(%rsp), %zmm9
    vpaddq  .Lp4_0(%rip){1to8}, %zmm0, %zmm10
    vpsubq  %zmm5, %zmm10, %zmm0
    vpaddq  .Lp4_1(%rip){1to8}, %zmm1, %zmm11
    vpsubq  %zmm6, %zmm11, %zmm1
    vpaddq  .Lp4_1(%rip){1to8}, %zmm2, %zmm12
    vpsubq  %zmm7, %zmm12, %zmm2
    vpaddq  .Lp4_1(%rip){1to8}, %zmm3, %zmm13
    vpsubq  %zmm8, %zmm13, %zmm3
    vpaddq  .Lp4_1(%rip){1to8}, %zmm4, %zmm14
    vpsubq  %zmm9, %zmm14, %zmm4
    vpsrlq  $51, %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpaddq  %zmm11, %zmm2, %zmm2
    vpaddq  %zmm12, %zmm3, %zmm3
    vpaddq  %zmm13, %zmm4, %zmm4
    Z8_CANON_PACK
    vporq   %zmm11, %zmm10, %zmm10
    vporq   %zmm13, %zmm12, %zmm12
    vporq   %zmm12, %zmm10, %zmm10
    vpxor   %xmm14, %xmm14, %xmm14
    vpcmpeqq %zmm14, %zmm10, %k1
    vmovdqa64 0(%rsp), %zmm0
    vmovdqa64 64(%rsp), %zmm1
    vmovdqa64 128(%rsp), %zmm2
    vmovdqa64 192(%rsp), %zmm3
    vmovdqa64 256(%rsp), %zmm4
    vmovdqa64 2560(%rsp), %zmm5
    vmovdqa64 2624(%rsp), %zmm6
    vmovdqa64 2688(%rsp), %zmm7
    vmovdqa64 2752(%rsp), %zmm8
    vmovdqa64 2816(%rsp), %zmm9
    vpaddq  %zmm5, %zmm0, %zmm0
    vpaddq  %zmm6, %zmm1, %zmm1
    vpaddq  %zmm7, %zmm2, %zmm2
    vpaddq  %zmm8, %zmm3, %zmm3
    vpaddq  %zmm9, %zmm4, %zmm4
    vpsrlq  $51, %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpaddq  %zmm11, %zmm2, %zmm2
    vpaddq  %zmm12, %zmm3, %zmm3
    vpaddq  %zmm13, %zmm4, %zmm4
    Z8_CANON_PACK
    vporq   %zmm11, %zmm10, %zmm10
    vporq   %zmm13, %zmm12, %zmm12
    vporq   %zmm12, %zmm10, %zmm10
    vpxor   %xmm14, %xmm14, %xmm14
    vpcmpeqq %zmm14, %zmm10, %k2
    korb    %k2, %k1, %k3
    /* x_alt = x(27..31) * sqrt(-1) -> 0..4; blend under m_ok2 (%k2) into 0..4. */
    vpbroadcastq .Lsqrtm1_0(%rip), %zmm0
    vpbroadcastq .Lsqrtm1_1(%rip), %zmm1
    vpbroadcastq .Lsqrtm1_2(%rip), %zmm2
    vpbroadcastq .Lsqrtm1_3(%rip), %zmm3
    vpbroadcastq .Lsqrtm1_4(%rip), %zmm4
    Z8_FE_MUL_B27 %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, %zmm27{%k2}
    vmovdqa64 %zmm1, %zmm28{%k2}
    vmovdqa64 %zmm2, %zmm29{%k2}
    vmovdqa64 %zmm3, %zmm30{%k2}
    vmovdqa64 %zmm4, %zmm31{%k2}
    vmovdqa64 %zmm27, %zmm0
    vmovdqa64 %zmm28, %zmm1
    vmovdqa64 %zmm29, %zmm2
    vmovdqa64 %zmm30, %zmm3
    vmovdqa64 %zmm31, %zmm4
    Z8_CANON_PACK
    /* x_words are in zmm10..13. Check x == 0, sign flip, and ok_out[0..7]. */
    vporq   %zmm11, %zmm10, %zmm14
    vporq   %zmm13, %zmm12, %zmm15
    vporq   %zmm15, %zmm14, %zmm14
    vpxor   %xmm15, %xmm15, %xmm15
    vpcmpeqq %zmm15, %zmm14, %k5
    kmovw   %r10d, %k4
    kandb   %k4, %k5, %k5
    knotb   %k5, %k5
    kmovw   %r11d, %k6
    kandb   %k3, %k6, %k6
    kandb   %k5, %k6, %k6
    kmovw   %k6, %r8d
    /* Store x_words transposed at 0(%rsp)..192(%rsp), y_words already at 3200(%rsp). */
    TRANSPOSE_W10_13_TO_Z10_13
    vmovdqa64 %zmm10, 0(%rsp)
    vmovdqa64 %zmm11, 64(%rsp)
    vmovdqa64 %zmm12, 128(%rsp)
    vmovdqa64 %zmm13, 192(%rsp)
    vmovdqa64 3200(%rsp), %zmm10
    vmovdqa64 3264(%rsp), %zmm11
    vmovdqa64 3328(%rsp), %zmm12
    vmovdqa64 3392(%rsp), %zmm13
    TRANSPOSE_W10_13_TO_Z10_13
    vmovdqa64 %zmm10, 256(%rsp)
    vmovdqa64 %zmm11, 320(%rsp)
    vmovdqa64 %zmm12, 384(%rsp)
    vmovdqa64 %zmm13, 448(%rsp)

    /* Per-lane finish (8 public points): negate x mod p if parity != sign, else copy. */
    /* Map lane 0..7 -> byte offset in 0(%rsp): 0:0, 1:64, 2:32, 3:96, 4:128, 5:192, 6:160, 7:224 */
    movq    $0xffffffffffffffed, %r12
    movq    $0xffffffffffffffff, %r13
    movq    $0x7fffffffffffffff, %r15
    btl     $0, %r8d
    jnc     .Ldec_fail_0
    movb    $1, 0(%r14)
    movq    0(%rsp), %rax
    movq    8(%rsp), %rcx
    movq    16(%rsp), %rdx
    movq    24(%rsp), %r9
    movl    %r10d, %esi
    shrl    $0, %esi
    xorl    %eax, %esi
    testl   $1, %esi
    jz      .Ldec_store_0
    /* Negate x mod p (0 < x < p guaranteed when parity != sign). */
    movq    %r12, %rsi
    subq    %rax, %rsi
    movq    %rsi, %rax
    movq    %r13, %rsi
    sbbq    %rcx, %rsi
    movq    %rsi, %rcx
    movq    %r13, %rsi
    sbbq    %rdx, %rsi
    movq    %rsi, %rdx
    movq    %r15, %rsi
    sbbq    %r9, %rsi
    movq    %rsi, %r9
.Ldec_store_0:
    movq    %rax, 0(%rbx)
    movq    %rcx, 8(%rbx)
    movq    %rdx, 16(%rbx)
    movq    %r9, 24(%rbx)
    vmovdqa 256(%rsp), %ymm0
    vmovdqu %ymm0, 32(%rbx)
    jmp     .Ldec_next_0
.Ldec_fail_0:
    movb    $0, 0(%r14)
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqu64 %zmm0, 0(%rbx)
.Ldec_next_0:
    btl     $1, %r8d
    jnc     .Ldec_fail_1
    movb    $1, 1(%r14)
    movq    64(%rsp), %rax
    movq    72(%rsp), %rcx
    movq    80(%rsp), %rdx
    movq    88(%rsp), %r9
    movl    %r10d, %esi
    shrl    $1, %esi
    xorl    %eax, %esi
    testl   $1, %esi
    jz      .Ldec_store_1
    /* Negate x mod p (0 < x < p guaranteed when parity != sign). */
    movq    %r12, %rsi
    subq    %rax, %rsi
    movq    %rsi, %rax
    movq    %r13, %rsi
    sbbq    %rcx, %rsi
    movq    %rsi, %rcx
    movq    %r13, %rsi
    sbbq    %rdx, %rsi
    movq    %rsi, %rdx
    movq    %r15, %rsi
    sbbq    %r9, %rsi
    movq    %rsi, %r9
.Ldec_store_1:
    movq    %rax, 64(%rbx)
    movq    %rcx, 72(%rbx)
    movq    %rdx, 80(%rbx)
    movq    %r9, 88(%rbx)
    vmovdqa 320(%rsp), %ymm0
    vmovdqu %ymm0, 96(%rbx)
    jmp     .Ldec_next_1
.Ldec_fail_1:
    movb    $0, 1(%r14)
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqu64 %zmm0, 64(%rbx)
.Ldec_next_1:
    btl     $2, %r8d
    jnc     .Ldec_fail_2
    movb    $1, 2(%r14)
    movq    32(%rsp), %rax
    movq    40(%rsp), %rcx
    movq    48(%rsp), %rdx
    movq    56(%rsp), %r9
    movl    %r10d, %esi
    shrl    $2, %esi
    xorl    %eax, %esi
    testl   $1, %esi
    jz      .Ldec_store_2
    /* Negate x mod p (0 < x < p guaranteed when parity != sign). */
    movq    %r12, %rsi
    subq    %rax, %rsi
    movq    %rsi, %rax
    movq    %r13, %rsi
    sbbq    %rcx, %rsi
    movq    %rsi, %rcx
    movq    %r13, %rsi
    sbbq    %rdx, %rsi
    movq    %rsi, %rdx
    movq    %r15, %rsi
    sbbq    %r9, %rsi
    movq    %rsi, %r9
.Ldec_store_2:
    movq    %rax, 128(%rbx)
    movq    %rcx, 136(%rbx)
    movq    %rdx, 144(%rbx)
    movq    %r9, 152(%rbx)
    vmovdqa 288(%rsp), %ymm0
    vmovdqu %ymm0, 160(%rbx)
    jmp     .Ldec_next_2
.Ldec_fail_2:
    movb    $0, 2(%r14)
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqu64 %zmm0, 128(%rbx)
.Ldec_next_2:
    btl     $3, %r8d
    jnc     .Ldec_fail_3
    movb    $1, 3(%r14)
    movq    96(%rsp), %rax
    movq    104(%rsp), %rcx
    movq    112(%rsp), %rdx
    movq    120(%rsp), %r9
    movl    %r10d, %esi
    shrl    $3, %esi
    xorl    %eax, %esi
    testl   $1, %esi
    jz      .Ldec_store_3
    /* Negate x mod p (0 < x < p guaranteed when parity != sign). */
    movq    %r12, %rsi
    subq    %rax, %rsi
    movq    %rsi, %rax
    movq    %r13, %rsi
    sbbq    %rcx, %rsi
    movq    %rsi, %rcx
    movq    %r13, %rsi
    sbbq    %rdx, %rsi
    movq    %rsi, %rdx
    movq    %r15, %rsi
    sbbq    %r9, %rsi
    movq    %rsi, %r9
.Ldec_store_3:
    movq    %rax, 192(%rbx)
    movq    %rcx, 200(%rbx)
    movq    %rdx, 208(%rbx)
    movq    %r9, 216(%rbx)
    vmovdqa 352(%rsp), %ymm0
    vmovdqu %ymm0, 224(%rbx)
    jmp     .Ldec_next_3
.Ldec_fail_3:
    movb    $0, 3(%r14)
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqu64 %zmm0, 192(%rbx)
.Ldec_next_3:
    btl     $4, %r8d
    jnc     .Ldec_fail_4
    movb    $1, 4(%r14)
    movq    128(%rsp), %rax
    movq    136(%rsp), %rcx
    movq    144(%rsp), %rdx
    movq    152(%rsp), %r9
    movl    %r10d, %esi
    shrl    $4, %esi
    xorl    %eax, %esi
    testl   $1, %esi
    jz      .Ldec_store_4
    /* Negate x mod p (0 < x < p guaranteed when parity != sign). */
    movq    %r12, %rsi
    subq    %rax, %rsi
    movq    %rsi, %rax
    movq    %r13, %rsi
    sbbq    %rcx, %rsi
    movq    %rsi, %rcx
    movq    %r13, %rsi
    sbbq    %rdx, %rsi
    movq    %rsi, %rdx
    movq    %r15, %rsi
    sbbq    %r9, %rsi
    movq    %rsi, %r9
.Ldec_store_4:
    movq    %rax, 256(%rbx)
    movq    %rcx, 264(%rbx)
    movq    %rdx, 272(%rbx)
    movq    %r9, 280(%rbx)
    vmovdqa 384(%rsp), %ymm0
    vmovdqu %ymm0, 288(%rbx)
    jmp     .Ldec_next_4
.Ldec_fail_4:
    movb    $0, 4(%r14)
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqu64 %zmm0, 256(%rbx)
.Ldec_next_4:
    btl     $5, %r8d
    jnc     .Ldec_fail_5
    movb    $1, 5(%r14)
    movq    192(%rsp), %rax
    movq    200(%rsp), %rcx
    movq    208(%rsp), %rdx
    movq    216(%rsp), %r9
    movl    %r10d, %esi
    shrl    $5, %esi
    xorl    %eax, %esi
    testl   $1, %esi
    jz      .Ldec_store_5
    /* Negate x mod p (0 < x < p guaranteed when parity != sign). */
    movq    %r12, %rsi
    subq    %rax, %rsi
    movq    %rsi, %rax
    movq    %r13, %rsi
    sbbq    %rcx, %rsi
    movq    %rsi, %rcx
    movq    %r13, %rsi
    sbbq    %rdx, %rsi
    movq    %rsi, %rdx
    movq    %r15, %rsi
    sbbq    %r9, %rsi
    movq    %rsi, %r9
.Ldec_store_5:
    movq    %rax, 320(%rbx)
    movq    %rcx, 328(%rbx)
    movq    %rdx, 336(%rbx)
    movq    %r9, 344(%rbx)
    vmovdqa 448(%rsp), %ymm0
    vmovdqu %ymm0, 352(%rbx)
    jmp     .Ldec_next_5
.Ldec_fail_5:
    movb    $0, 5(%r14)
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqu64 %zmm0, 320(%rbx)
.Ldec_next_5:
    btl     $6, %r8d
    jnc     .Ldec_fail_6
    movb    $1, 6(%r14)
    movq    160(%rsp), %rax
    movq    168(%rsp), %rcx
    movq    176(%rsp), %rdx
    movq    184(%rsp), %r9
    movl    %r10d, %esi
    shrl    $6, %esi
    xorl    %eax, %esi
    testl   $1, %esi
    jz      .Ldec_store_6
    /* Negate x mod p (0 < x < p guaranteed when parity != sign). */
    movq    %r12, %rsi
    subq    %rax, %rsi
    movq    %rsi, %rax
    movq    %r13, %rsi
    sbbq    %rcx, %rsi
    movq    %rsi, %rcx
    movq    %r13, %rsi
    sbbq    %rdx, %rsi
    movq    %rsi, %rdx
    movq    %r15, %rsi
    sbbq    %r9, %rsi
    movq    %rsi, %r9
.Ldec_store_6:
    movq    %rax, 384(%rbx)
    movq    %rcx, 392(%rbx)
    movq    %rdx, 400(%rbx)
    movq    %r9, 408(%rbx)
    vmovdqa 416(%rsp), %ymm0
    vmovdqu %ymm0, 416(%rbx)
    jmp     .Ldec_next_6
.Ldec_fail_6:
    movb    $0, 6(%r14)
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqu64 %zmm0, 384(%rbx)
.Ldec_next_6:
    btl     $7, %r8d
    jnc     .Ldec_fail_7
    movb    $1, 7(%r14)
    movq    224(%rsp), %rax
    movq    232(%rsp), %rcx
    movq    240(%rsp), %rdx
    movq    248(%rsp), %r9
    movl    %r10d, %esi
    shrl    $7, %esi
    xorl    %eax, %esi
    testl   $1, %esi
    jz      .Ldec_store_7
    /* Negate x mod p (0 < x < p guaranteed when parity != sign). */
    movq    %r12, %rsi
    subq    %rax, %rsi
    movq    %rsi, %rax
    movq    %r13, %rsi
    sbbq    %rcx, %rsi
    movq    %rsi, %rcx
    movq    %r13, %rsi
    sbbq    %rdx, %rsi
    movq    %rsi, %rdx
    movq    %r15, %rsi
    sbbq    %r9, %rsi
    movq    %rsi, %r9
.Ldec_store_7:
    movq    %rax, 448(%rbx)
    movq    %rcx, 456(%rbx)
    movq    %rdx, 464(%rbx)
    movq    %r9, 472(%rbx)
    vmovdqa 480(%rsp), %ymm0
    vmovdqu %ymm0, 480(%rbx)
    jmp     .Ldec_next_7
.Ldec_fail_7:
    movb    $0, 7(%r14)
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqu64 %zmm0, 448(%rbx)
.Ldec_next_7:
    /* Wipe the stack frame. */
    vpxor   %xmm0, %xmm0, %xmm0
    xorl    %eax, %eax
.Ldec_wipe:
    vmovdqa64 %zmm0, (%rsp, %rax)
    addq    $64, %rax
    cmpq    $3456, %rax
    jb      .Ldec_wipe
    RESTORE_WIPE_WIN64_XMMS 3456
    vzeroupper
    movq    %rbp, %rsp
    RESTORE_GPRS
    ret
FUNC_END(turkey_ed25519_decode_x8_ifma)

FUNC_BEGIN(turkey_ed25519_pippenger_from_niels8_ifma)
    SAVE_GPRS
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_WIN64_XMMS 0
    movq    %rcx, %rbx
    movq    %rdx, %r14
    kmovw   %r8d, %k1
#else
    movq    %rdi, %rbx
    movq    %rsi, %r14
    kmovw   %edx, %k1
#endif

    /* Load ypx (+0) -> zmm20..23, ymx (+32) -> zmm10..13, swap under sub_mask (%k1). */
    LOAD_8X4_TRANSPOSE %r14, 0
    vmovdqa64 %zmm10, %zmm20
    vmovdqa64 %zmm11, %zmm21
    vmovdqa64 %zmm12, %zmm22
    vmovdqa64 %zmm13, %zmm23
    LOAD_8X4_TRANSPOSE %r14, 32
    vmovdqa64 %zmm20, %zmm14
    vmovdqa64 %zmm10, %zmm20{%k1}
    vmovdqa64 %zmm14, %zmm10{%k1}
    vmovdqa64 %zmm21, %zmm15
    vmovdqa64 %zmm11, %zmm21{%k1}
    vmovdqa64 %zmm15, %zmm11{%k1}
    vmovdqa64 %zmm22, %zmm16
    vmovdqa64 %zmm12, %zmm22{%k1}
    vmovdqa64 %zmm16, %zmm12{%k1}
    vmovdqa64 %zmm23, %zmm17
    vmovdqa64 %zmm13, %zmm23{%k1}
    vmovdqa64 %zmm17, %zmm13{%k1}
    vpandq  .Lmask51(%rip){1to8}, %zmm20, %zmm27
    vpsrlq  $51, %zmm20, %zmm28
    vpsllq  $13, %zmm21, %zmm14
    vporq   %zmm14, %zmm28, %zmm28
    vpandq  .Lmask51(%rip){1to8}, %zmm28, %zmm28
    vpsrlq  $38, %zmm21, %zmm29
    vpsllq  $26, %zmm22, %zmm14
    vporq   %zmm14, %zmm29, %zmm29
    vpandq  .Lmask51(%rip){1to8}, %zmm29, %zmm29
    vpsrlq  $25, %zmm22, %zmm30
    vpsllq  $39, %zmm23, %zmm14
    vporq   %zmm14, %zmm30, %zmm30
    vpandq  .Lmask51(%rip){1to8}, %zmm30, %zmm30
    vpsrlq  $12, %zmm23, %zmm31
    vpandq  .Lmask51(%rip){1to8}, %zmm31, %zmm31
    vpandq  .Lmask51(%rip){1to8}, %zmm10, %zmm5
    vpsrlq  $51, %zmm10, %zmm6
    vpsllq  $13, %zmm11, %zmm14
    vporq   %zmm14, %zmm6, %zmm6
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm6
    vpsrlq  $38, %zmm11, %zmm7
    vpsllq  $26, %zmm12, %zmm14
    vporq   %zmm14, %zmm7, %zmm7
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm7
    vpsrlq  $25, %zmm12, %zmm8
    vpsllq  $39, %zmm13, %zmm14
    vporq   %zmm14, %zmm8, %zmm8
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm8
    vpsrlq  $12, %zmm13, %zmm9
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm9
    vpaddq  .Lp4_0(%rip){1to8}, %zmm27, %zmm10
    vpsubq  %zmm5, %zmm10, %zmm0
    vpaddq  .Lp4_1(%rip){1to8}, %zmm28, %zmm11
    vpsubq  %zmm6, %zmm11, %zmm1
    vpaddq  .Lp4_1(%rip){1to8}, %zmm29, %zmm12
    vpsubq  %zmm7, %zmm12, %zmm2
    vpaddq  .Lp4_1(%rip){1to8}, %zmm30, %zmm13
    vpsubq  %zmm8, %zmm13, %zmm3
    vpaddq  .Lp4_1(%rip){1to8}, %zmm31, %zmm14
    vpsubq  %zmm9, %zmm14, %zmm4
    vpsrlq  $51, %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpaddq  %zmm11, %zmm2, %zmm2
    vpaddq  %zmm12, %zmm3, %zmm3
    vpaddq  %zmm13, %zmm4, %zmm4
    vpaddq  %zmm0, %zmm0, %zmm10
    vpaddq  %zmm1, %zmm1, %zmm11
    vpaddq  %zmm2, %zmm2, %zmm12
    vpaddq  %zmm3, %zmm3, %zmm13
    vpaddq  %zmm4, %zmm4, %zmm14
    vpsrlq  $51, %zmm10, %zmm15
    vpandq  .Lmask51(%rip){1to8}, %zmm10, %zmm10
    vpsrlq  $51, %zmm11, %zmm16
    vpandq  .Lmask51(%rip){1to8}, %zmm11, %zmm11
    vpsrlq  $51, %zmm12, %zmm17
    vpandq  .Lmask51(%rip){1to8}, %zmm12, %zmm12
    vpsrlq  $51, %zmm13, %zmm18
    vpandq  .Lmask51(%rip){1to8}, %zmm13, %zmm13
    vpsrlq  $51, %zmm14, %zmm19
    vpandq  .Lmask51(%rip){1to8}, %zmm14, %zmm14
    vpmadd52luq .Lc19(%rip){1to8}, %zmm19, %zmm10
    vpaddq  %zmm15, %zmm11, %zmm11
    vpaddq  %zmm16, %zmm12, %zmm12
    vpaddq  %zmm17, %zmm13, %zmm13
    vpaddq  %zmm18, %zmm14, %zmm14
    vmovdqa64 %zmm10, 0(%rbx)
    vmovdqa64 %zmm11, 64(%rbx)
    vmovdqa64 %zmm12, 128(%rbx)
    vmovdqa64 %zmm13, 192(%rbx)
    vmovdqa64 %zmm14, 256(%rbx)
    vpaddq  %zmm5, %zmm27, %zmm5
    vpaddq  %zmm6, %zmm28, %zmm6
    vpaddq  %zmm7, %zmm29, %zmm7
    vpaddq  %zmm8, %zmm30, %zmm8
    vpaddq  %zmm9, %zmm31, %zmm9
    vpsrlq  $51, %zmm5, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm5, %zmm5
    vpsrlq  $51, %zmm6, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm6
    vpsrlq  $51, %zmm7, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm7
    vpsrlq  $51, %zmm8, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm8
    vpsrlq  $51, %zmm9, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm9
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm5
    vpaddq  %zmm10, %zmm6, %zmm6
    vpaddq  %zmm11, %zmm7, %zmm7
    vpaddq  %zmm12, %zmm8, %zmm8
    vpaddq  %zmm13, %zmm9, %zmm9
    vpaddq  %zmm5, %zmm5, %zmm10
    vpaddq  %zmm6, %zmm6, %zmm11
    vpaddq  %zmm7, %zmm7, %zmm12
    vpaddq  %zmm8, %zmm8, %zmm13
    vpaddq  %zmm9, %zmm9, %zmm14
    vpsrlq  $51, %zmm10, %zmm15
    vpandq  .Lmask51(%rip){1to8}, %zmm10, %zmm10
    vpsrlq  $51, %zmm11, %zmm16
    vpandq  .Lmask51(%rip){1to8}, %zmm11, %zmm11
    vpsrlq  $51, %zmm12, %zmm17
    vpandq  .Lmask51(%rip){1to8}, %zmm12, %zmm12
    vpsrlq  $51, %zmm13, %zmm18
    vpandq  .Lmask51(%rip){1to8}, %zmm13, %zmm13
    vpsrlq  $51, %zmm14, %zmm19
    vpandq  .Lmask51(%rip){1to8}, %zmm14, %zmm14
    vpmadd52luq .Lc19(%rip){1to8}, %zmm19, %zmm10
    vpaddq  %zmm15, %zmm11, %zmm11
    vpaddq  %zmm16, %zmm12, %zmm12
    vpaddq  %zmm17, %zmm13, %zmm13
    vpaddq  %zmm18, %zmm14, %zmm14
    vmovdqa64 %zmm10, 320(%rbx)
    vmovdqa64 %zmm11, 384(%rbx)
    vmovdqa64 %zmm12, 448(%rbx)
    vmovdqa64 %zmm13, 512(%rbx)
    vmovdqa64 %zmm14, 576(%rbx)
    vpbroadcastq .Lc4(%rip), %zmm10
    vpxor   %xmm11, %xmm11, %xmm11
    vmovdqa64 %zmm10, 640(%rbx)
    vmovdqa64 %zmm11, 704(%rbx)
    vmovdqa64 %zmm11, 768(%rbx)
    vmovdqa64 %zmm11, 832(%rbx)
    vmovdqa64 %zmm11, 896(%rbx)
    /* acc.t = x0(0..4) * y0(5..9) -> store 960(%rbx). */
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 960(%rbx)
    vmovdqa64 %zmm1, 1024(%rbx)
    vmovdqa64 %zmm2, 1088(%rbx)
    vmovdqa64 %zmm3, 1152(%rbx)
    vmovdqa64 %zmm4, 1216(%rbx)
    RESTORE_WIPE_WIN64_XMMS 0
#if ABI_WIN64
    addq    $168, %rsp
#endif
    vzeroupper
    RESTORE_GPRS
    ret
FUNC_END(turkey_ed25519_pippenger_from_niels8_ifma)

FUNC_BEGIN(turkey_ed25519_pippenger_add_niels8_ifma)
    SAVE_GPRS
    movq    %rsp, %rbp
    subq    $1472, %rsp
    andq    $-64, %rsp
    SAVE_WIN64_XMMS 1280
#if ABI_WIN64
    movq    %rcx, %rbx
    movq    %rdx, %r14
    kmovw   %r8d, %k1
    kmovw   %r9d, %k2
#else
    movq    %rdi, %rbx
    movq    %rsi, %r14
    kmovw   %edx, %k1
    kmovw   %ecx, %k2
#endif

    /* Fused load_niels8(ypx, ymx) + swap under sub_mask (%k1). */
    LOAD_8X4_TRANSPOSE %r14, 0
    vmovdqa64 %zmm10, %zmm20
    vmovdqa64 %zmm11, %zmm21
    vmovdqa64 %zmm12, %zmm22
    vmovdqa64 %zmm13, %zmm23
    LOAD_8X4_TRANSPOSE %r14, 32
    vmovdqa64 %zmm20, %zmm14
    vmovdqa64 %zmm10, %zmm20{%k1}
    vmovdqa64 %zmm14, %zmm10{%k1}
    vmovdqa64 %zmm21, %zmm15
    vmovdqa64 %zmm11, %zmm21{%k1}
    vmovdqa64 %zmm15, %zmm11{%k1}
    vmovdqa64 %zmm22, %zmm16
    vmovdqa64 %zmm12, %zmm22{%k1}
    vmovdqa64 %zmm16, %zmm12{%k1}
    vmovdqa64 %zmm23, %zmm17
    vmovdqa64 %zmm13, %zmm23{%k1}
    vmovdqa64 %zmm17, %zmm13{%k1}
    vpandq  .Lmask51(%rip){1to8}, %zmm20, %zmm0
    vpsrlq  $51, %zmm20, %zmm1
    vpsllq  $13, %zmm21, %zmm14
    vporq   %zmm14, %zmm1, %zmm1
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $38, %zmm21, %zmm2
    vpsllq  $26, %zmm22, %zmm14
    vporq   %zmm14, %zmm2, %zmm2
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $25, %zmm22, %zmm3
    vpsllq  $39, %zmm23, %zmm14
    vporq   %zmm14, %zmm3, %zmm3
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $12, %zmm23, %zmm4
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vmovdqa64 %zmm0, 960(%rsp)
    vmovdqa64 %zmm1, 1024(%rsp)
    vmovdqa64 %zmm2, 1088(%rsp)
    vmovdqa64 %zmm3, 1152(%rsp)
    vmovdqa64 %zmm4, 1216(%rsp)
    vpandq  .Lmask51(%rip){1to8}, %zmm10, %zmm5
    vpsrlq  $51, %zmm10, %zmm6
    vpsllq  $13, %zmm11, %zmm14
    vporq   %zmm14, %zmm6, %zmm6
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm6
    vpsrlq  $38, %zmm11, %zmm7
    vpsllq  $26, %zmm12, %zmm14
    vporq   %zmm14, %zmm7, %zmm7
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm7
    vpsrlq  $25, %zmm12, %zmm8
    vpsllq  $39, %zmm13, %zmm14
    vporq   %zmm14, %zmm8, %zmm8
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm8
    vpsrlq  $12, %zmm13, %zmm9
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm9
    vmovdqa64 320(%rbx), %zmm10
    vmovdqa64 384(%rbx), %zmm11
    vmovdqa64 448(%rbx), %zmm12
    vmovdqa64 512(%rbx), %zmm13
    vmovdqa64 576(%rbx), %zmm14
    vmovdqa64 0(%rbx), %zmm15
    vmovdqa64 64(%rbx), %zmm16
    vmovdqa64 128(%rbx), %zmm17
    vmovdqa64 192(%rbx), %zmm18
    vmovdqa64 256(%rbx), %zmm19
    vpaddq  .Lp4_0(%rip){1to8}, %zmm10, %zmm20
    vpsubq  %zmm15, %zmm20, %zmm0
    vpaddq  .Lp4_1(%rip){1to8}, %zmm11, %zmm21
    vpsubq  %zmm16, %zmm21, %zmm1
    vpaddq  .Lp4_1(%rip){1to8}, %zmm12, %zmm22
    vpsubq  %zmm17, %zmm22, %zmm2
    vpaddq  .Lp4_1(%rip){1to8}, %zmm13, %zmm23
    vpsubq  %zmm18, %zmm23, %zmm3
    vpaddq  .Lp4_1(%rip){1to8}, %zmm14, %zmm24
    vpsubq  %zmm19, %zmm24, %zmm4
    vpsrlq  $51, %zmm0, %zmm20
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm21
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm22
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm23
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm24
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm24, %zmm0
    vpaddq  %zmm20, %zmm1, %zmm1
    vpaddq  %zmm21, %zmm2, %zmm2
    vpaddq  %zmm22, %zmm3, %zmm3
    vpaddq  %zmm23, %zmm4, %zmm4
    Z8_FE_MUL %zmm27, %zmm28, %zmm29, %zmm30, %zmm31
    vmovdqa64 320(%rbx), %zmm10
    vmovdqa64 384(%rbx), %zmm11
    vmovdqa64 448(%rbx), %zmm12
    vmovdqa64 512(%rbx), %zmm13
    vmovdqa64 576(%rbx), %zmm14
    vmovdqa64 0(%rbx), %zmm15
    vmovdqa64 64(%rbx), %zmm16
    vmovdqa64 128(%rbx), %zmm17
    vmovdqa64 192(%rbx), %zmm18
    vmovdqa64 256(%rbx), %zmm19
    vpaddq  %zmm15, %zmm10, %zmm0
    vpaddq  %zmm16, %zmm11, %zmm1
    vpaddq  %zmm17, %zmm12, %zmm2
    vpaddq  %zmm18, %zmm13, %zmm3
    vpaddq  %zmm19, %zmm14, %zmm4
    vpsrlq  $51, %zmm0, %zmm20
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm21
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm22
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm23
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm24
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm24, %zmm0
    vpaddq  %zmm20, %zmm1, %zmm1
    vpaddq  %zmm21, %zmm2, %zmm2
    vpaddq  %zmm22, %zmm3, %zmm3
    vpaddq  %zmm23, %zmm4, %zmm4
    vmovdqa64 960(%rsp), %zmm5
    vmovdqa64 1024(%rsp), %zmm6
    vmovdqa64 1088(%rsp), %zmm7
    vmovdqa64 1152(%rsp), %zmm8
    vmovdqa64 1216(%rsp), %zmm9
    Z8_FE_MUL %zmm5, %zmm6, %zmm7, %zmm8, %zmm9
    vpaddq  .Lp4_0(%rip){1to8}, %zmm5, %zmm10
    vpsubq  %zmm27, %zmm10, %zmm0
    vpaddq  .Lp4_1(%rip){1to8}, %zmm6, %zmm11
    vpsubq  %zmm28, %zmm11, %zmm1
    vpaddq  .Lp4_1(%rip){1to8}, %zmm7, %zmm12
    vpsubq  %zmm29, %zmm12, %zmm2
    vpaddq  .Lp4_1(%rip){1to8}, %zmm8, %zmm13
    vpsubq  %zmm30, %zmm13, %zmm3
    vpaddq  .Lp4_1(%rip){1to8}, %zmm9, %zmm14
    vpsubq  %zmm31, %zmm14, %zmm4
    vpsrlq  $51, %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpaddq  %zmm11, %zmm2, %zmm2
    vpaddq  %zmm12, %zmm3, %zmm3
    vpaddq  %zmm13, %zmm4, %zmm4
    vmovdqa64 %zmm0, 0(%rsp)
    vmovdqa64 %zmm1, 64(%rsp)
    vmovdqa64 %zmm2, 128(%rsp)
    vmovdqa64 %zmm3, 192(%rsp)
    vmovdqa64 %zmm4, 256(%rsp)
    vpaddq  %zmm27, %zmm5, %zmm0
    vpaddq  %zmm28, %zmm6, %zmm1
    vpaddq  %zmm29, %zmm7, %zmm2
    vpaddq  %zmm30, %zmm8, %zmm3
    vpaddq  %zmm31, %zmm9, %zmm4
    vpsrlq  $51, %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpaddq  %zmm11, %zmm2, %zmm2
    vpaddq  %zmm12, %zmm3, %zmm3
    vpaddq  %zmm13, %zmm4, %zmm4
    vmovdqa64 %zmm0, 640(%rsp)
    vmovdqa64 %zmm1, 704(%rsp)
    vmovdqa64 %zmm2, 768(%rsp)
    vmovdqa64 %zmm3, 832(%rsp)
    vmovdqa64 %zmm4, 896(%rsp)
    LOAD_8X4_TRANSPOSE %r14, 64
    vpandq  .Lmask51(%rip){1to8}, %zmm10, %zmm5
    vpsrlq  $51, %zmm10, %zmm6
    vpsllq  $13, %zmm11, %zmm14
    vporq   %zmm14, %zmm6, %zmm6
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm6
    vpsrlq  $38, %zmm11, %zmm7
    vpsllq  $26, %zmm12, %zmm14
    vporq   %zmm14, %zmm7, %zmm7
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm7
    vpsrlq  $25, %zmm12, %zmm8
    vpsllq  $39, %zmm13, %zmm14
    vporq   %zmm14, %zmm8, %zmm8
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm8
    vpsrlq  $12, %zmm13, %zmm9
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm9
    vmovdqa64 960(%rbx), %zmm0
    vmovdqa64 1024(%rbx), %zmm1
    vmovdqa64 1088(%rbx), %zmm2
    vmovdqa64 1152(%rbx), %zmm3
    vmovdqa64 1216(%rbx), %zmm4
    Z8_FE_MUL %zmm27, %zmm28, %zmm29, %zmm30, %zmm31
    vmovdqa64 640(%rbx), %zmm0
    vmovdqa64 704(%rbx), %zmm1
    vmovdqa64 768(%rbx), %zmm2
    vmovdqa64 832(%rbx), %zmm3
    vmovdqa64 896(%rbx), %zmm4
    vpaddq  %zmm0, %zmm0, %zmm0
    vpaddq  %zmm1, %zmm1, %zmm1
    vpaddq  %zmm2, %zmm2, %zmm2
    vpaddq  %zmm3, %zmm3, %zmm3
    vpaddq  %zmm4, %zmm4, %zmm4
    vpsrlq  $51, %zmm0, %zmm5
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm6
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm7
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm8
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm9
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm9, %zmm0
    vpaddq  %zmm5, %zmm1, %zmm1
    vpaddq  %zmm6, %zmm2, %zmm2
    vpaddq  %zmm7, %zmm3, %zmm3
    vpaddq  %zmm8, %zmm4, %zmm4
    vpaddq  .Lp4_0(%rip){1to8}, %zmm0, %zmm15
    vpsubq  %zmm27, %zmm15, %zmm5
    vpaddq  .Lp4_1(%rip){1to8}, %zmm1, %zmm16
    vpsubq  %zmm28, %zmm16, %zmm6
    vpaddq  .Lp4_1(%rip){1to8}, %zmm2, %zmm17
    vpsubq  %zmm29, %zmm17, %zmm7
    vpaddq  .Lp4_1(%rip){1to8}, %zmm3, %zmm18
    vpsubq  %zmm30, %zmm18, %zmm8
    vpaddq  .Lp4_1(%rip){1to8}, %zmm4, %zmm19
    vpsubq  %zmm31, %zmm19, %zmm9
    vpsrlq  $51, %zmm5, %zmm15
    vpandq  .Lmask51(%rip){1to8}, %zmm5, %zmm5
    vpsrlq  $51, %zmm6, %zmm16
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm6
    vpsrlq  $51, %zmm7, %zmm17
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm7
    vpsrlq  $51, %zmm8, %zmm18
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm8
    vpsrlq  $51, %zmm9, %zmm19
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm9
    vpmadd52luq .Lc19(%rip){1to8}, %zmm19, %zmm5
    vpaddq  %zmm15, %zmm6, %zmm6
    vpaddq  %zmm16, %zmm7, %zmm7
    vpaddq  %zmm17, %zmm8, %zmm8
    vpaddq  %zmm18, %zmm9, %zmm9
    vpaddq  %zmm27, %zmm0, %zmm10
    vpaddq  %zmm28, %zmm1, %zmm11
    vpaddq  %zmm29, %zmm2, %zmm12
    vpaddq  %zmm30, %zmm3, %zmm13
    vpaddq  %zmm31, %zmm4, %zmm14
    vpsrlq  $51, %zmm10, %zmm15
    vpandq  .Lmask51(%rip){1to8}, %zmm10, %zmm10
    vpsrlq  $51, %zmm11, %zmm16
    vpandq  .Lmask51(%rip){1to8}, %zmm11, %zmm11
    vpsrlq  $51, %zmm12, %zmm17
    vpandq  .Lmask51(%rip){1to8}, %zmm12, %zmm12
    vpsrlq  $51, %zmm13, %zmm18
    vpandq  .Lmask51(%rip){1to8}, %zmm13, %zmm13
    vpsrlq  $51, %zmm14, %zmm19
    vpandq  .Lmask51(%rip){1to8}, %zmm14, %zmm14
    vpmadd52luq .Lc19(%rip){1to8}, %zmm19, %zmm10
    vpaddq  %zmm15, %zmm11, %zmm11
    vpaddq  %zmm16, %zmm12, %zmm12
    vpaddq  %zmm17, %zmm13, %zmm13
    vpaddq  %zmm18, %zmm14, %zmm14
    vmovdqa64 %zmm10, %zmm27
    vmovdqa64 %zmm5, %zmm27{%k1}
    vmovdqa64 %zmm10, %zmm5{%k1}
    vmovdqa64 %zmm11, %zmm28
    vmovdqa64 %zmm6, %zmm28{%k1}
    vmovdqa64 %zmm11, %zmm6{%k1}
    vmovdqa64 %zmm12, %zmm29
    vmovdqa64 %zmm7, %zmm29{%k1}
    vmovdqa64 %zmm12, %zmm7{%k1}
    vmovdqa64 %zmm13, %zmm30
    vmovdqa64 %zmm8, %zmm30{%k1}
    vmovdqa64 %zmm13, %zmm8{%k1}
    vmovdqa64 %zmm14, %zmm31
    vmovdqa64 %zmm9, %zmm31{%k1}
    vmovdqa64 %zmm14, %zmm9{%k1}
    vmovdqa64 %zmm5, 320(%rsp)
    vmovdqa64 %zmm6, 384(%rsp)
    vmovdqa64 %zmm7, 448(%rsp)
    vmovdqa64 %zmm8, 512(%rsp)
    vmovdqa64 %zmm9, 576(%rsp)
    vmovdqa64 0(%rsp), %zmm0
    vmovdqa64 64(%rsp), %zmm1
    vmovdqa64 128(%rsp), %zmm2
    vmovdqa64 192(%rsp), %zmm3
    vmovdqa64 256(%rsp), %zmm4
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 0(%rbx){%k2}
    vmovdqa64 %zmm1, 64(%rbx){%k2}
    vmovdqa64 %zmm2, 128(%rbx){%k2}
    vmovdqa64 %zmm3, 192(%rbx){%k2}
    vmovdqa64 %zmm4, 256(%rbx){%k2}
    vmovdqa64 640(%rsp), %zmm0
    vmovdqa64 704(%rsp), %zmm1
    vmovdqa64 768(%rsp), %zmm2
    vmovdqa64 832(%rsp), %zmm3
    vmovdqa64 896(%rsp), %zmm4
    Z8_FE_MUL_B27 %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 320(%rbx){%k2}
    vmovdqa64 %zmm1, 384(%rbx){%k2}
    vmovdqa64 %zmm2, 448(%rbx){%k2}
    vmovdqa64 %zmm3, 512(%rbx){%k2}
    vmovdqa64 %zmm4, 576(%rbx){%k2}
    vmovdqa64 320(%rsp), %zmm0
    vmovdqa64 384(%rsp), %zmm1
    vmovdqa64 448(%rsp), %zmm2
    vmovdqa64 512(%rsp), %zmm3
    vmovdqa64 576(%rsp), %zmm4
    Z8_FE_MUL_B27 %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 640(%rbx){%k2}
    vmovdqa64 %zmm1, 704(%rbx){%k2}
    vmovdqa64 %zmm2, 768(%rbx){%k2}
    vmovdqa64 %zmm3, 832(%rbx){%k2}
    vmovdqa64 %zmm4, 896(%rbx){%k2}
    vmovdqa64 0(%rsp), %zmm0
    vmovdqa64 64(%rsp), %zmm1
    vmovdqa64 128(%rsp), %zmm2
    vmovdqa64 192(%rsp), %zmm3
    vmovdqa64 256(%rsp), %zmm4
    vmovdqa64 640(%rsp), %zmm5
    vmovdqa64 704(%rsp), %zmm6
    vmovdqa64 768(%rsp), %zmm7
    vmovdqa64 832(%rsp), %zmm8
    vmovdqa64 896(%rsp), %zmm9
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 960(%rbx){%k2}
    vmovdqa64 %zmm1, 1024(%rbx){%k2}
    vmovdqa64 %zmm2, 1088(%rbx){%k2}
    vmovdqa64 %zmm3, 1152(%rbx){%k2}
    vmovdqa64 %zmm4, 1216(%rbx){%k2}
    vpxor   %xmm0, %xmm0, %xmm0
    xorl    %eax, %eax
.Laddn_wipe:
    vmovdqa64 %zmm0, (%rsp, %rax)
    addq    $64, %rax
    cmpq    $1280, %rax
    jb      .Laddn_wipe
    RESTORE_WIPE_WIN64_XMMS 1280
    vzeroupper
    movq    %rbp, %rsp
    RESTORE_GPRS
    ret
FUNC_END(turkey_ed25519_pippenger_add_niels8_ifma)

FUNC_BEGIN(turkey_ed25519_pippenger_triangle8_ifma)
    SAVE_GPRS
    movq    %rsp, %rbp
    subq    $3712, %rsp
    andq    $-64, %rsp
    SAVE_WIN64_XMMS 3520
#if ABI_WIN64
    movq    %rcx, %rbx
    movq    %rdx, %r12
    movq    %r8, %r13
    movq    %r9, %r14
    movq    104(%rbp), %r15
#else
    movq    %rdi, %rbx
    movq    %rsi, %r12
    movq    %rdx, %r13
    movq    %rcx, %r14
    movq    %r8, %r15
#endif

    /* Initialize running (0) and win_sum (1280) to identity (0, 1, 1, 0). */
    vpxor   %xmm0, %xmm0, %xmm0
    xorl    %eax, %eax
.Ltri_zero:
    vmovdqa64 %zmm0, (%rsp, %rax)
    addq    $64, %rax
    cmpq    $2560, %rax
    jb      .Ltri_zero
    vpbroadcastq .Lc1(%rip), %zmm1
    vmovdqa64 %zmm1, 320(%rsp)
    vmovdqa64 %zmm1, 640(%rsp)
    vmovdqa64 %zmm1, 1600(%rsp)
    vmovdqa64 %zmm1, 1920(%rsp)

    xorl    %r11d, %r11d
    movl    $15, %ecx
    .p2align 5
.Ltri_loop:
    /* Compute active_b mask for b_slot (%ecx) across lanes 0..n_wins-1. */
    xorl    %esi, %esi
    xorl    %eax, %eax
    movl    %ecx, %edx
.Ltri_scan_cnt:
    cmpq    %r15, %rax
    jae     .Ltri_scan_done
    cmpb    $0, (%r14, %rdx)
    je      .Ltri_cnt_zero
    btsl    %eax, %esi
.Ltri_cnt_zero:
    addl    $16, %edx
    incl    %eax
    jmp     .Ltri_scan_cnt
.Ltri_scan_done:
    testl   %esi, %esi
    jz      .Ltri_phase2
    orl     %esi, %r11d
    /* Phase 0: running (%rsp) += bkt[b_slot] under active_b (%esi). */
    movq    %rsp, %r8
    movl    %ecx, %eax
    imulq   $1280, %rax, %rax
    leaq    (%r13, %rax), %r9
    kmovw   %esi, %k2
    xorl    %r10d, %r10d
    jmp     .Ltri_ep8_add

.Ltri_phase2:
    testl   %r11d, %r11d
    jz      .Ltri_next_slot
    /* Phase 1: win_sum (1280+%rsp) += running (%rsp) under seen (%r11d). */
    leaq    1280(%rsp), %r8
    movq    %rsp, %r9
    kmovw   %r11d, %k2
    movl    $1, %r10d

    /* Complete extended + extended addition (8M, HWCD-2008), shared by both phases: */
    /* %r8 = p1 (in/out), %r9 = p2 (masked load on %k2), %k2 = active_mask */
.Ltri_ep8_add:
    vmovdqa64 320(%r8), %zmm10
    vmovdqa64 384(%r8), %zmm11
    vmovdqa64 448(%r8), %zmm12
    vmovdqa64 512(%r8), %zmm13
    vmovdqa64 576(%r8), %zmm14
    vmovdqa64 0(%r8), %zmm15
    vmovdqa64 64(%r8), %zmm16
    vmovdqa64 128(%r8), %zmm17
    vmovdqa64 192(%r8), %zmm18
    vmovdqa64 256(%r8), %zmm19
    vpaddq  .Lp4_0(%rip){1to8}, %zmm10, %zmm20
    vpsubq  %zmm15, %zmm20, %zmm0
    vpaddq  .Lp4_1(%rip){1to8}, %zmm11, %zmm21
    vpsubq  %zmm16, %zmm21, %zmm1
    vpaddq  .Lp4_1(%rip){1to8}, %zmm12, %zmm22
    vpsubq  %zmm17, %zmm22, %zmm2
    vpaddq  .Lp4_1(%rip){1to8}, %zmm13, %zmm23
    vpsubq  %zmm18, %zmm23, %zmm3
    vpaddq  .Lp4_1(%rip){1to8}, %zmm14, %zmm24
    vpsubq  %zmm19, %zmm24, %zmm4
    vpsrlq  $51, %zmm0, %zmm20
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm21
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm22
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm23
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm24
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm24, %zmm0
    vpaddq  %zmm20, %zmm1, %zmm1
    vpaddq  %zmm21, %zmm2, %zmm2
    vpaddq  %zmm22, %zmm3, %zmm3
    vpaddq  %zmm23, %zmm4, %zmm4
    vmovdqa64 320(%r9), %zmm10{%k2}{z}
    vmovdqa64 0(%r9), %zmm15{%k2}{z}
    vmovdqa64 384(%r9), %zmm11{%k2}{z}
    vmovdqa64 64(%r9), %zmm16{%k2}{z}
    vmovdqa64 448(%r9), %zmm12{%k2}{z}
    vmovdqa64 128(%r9), %zmm17{%k2}{z}
    vmovdqa64 512(%r9), %zmm13{%k2}{z}
    vmovdqa64 192(%r9), %zmm18{%k2}{z}
    vmovdqa64 576(%r9), %zmm14{%k2}{z}
    vmovdqa64 256(%r9), %zmm19{%k2}{z}
    vpaddq  .Lp4_0(%rip){1to8}, %zmm10, %zmm20
    vpsubq  %zmm15, %zmm20, %zmm5
    vpaddq  .Lp4_1(%rip){1to8}, %zmm11, %zmm21
    vpsubq  %zmm16, %zmm21, %zmm6
    vpaddq  .Lp4_1(%rip){1to8}, %zmm12, %zmm22
    vpsubq  %zmm17, %zmm22, %zmm7
    vpaddq  .Lp4_1(%rip){1to8}, %zmm13, %zmm23
    vpsubq  %zmm18, %zmm23, %zmm8
    vpaddq  .Lp4_1(%rip){1to8}, %zmm14, %zmm24
    vpsubq  %zmm19, %zmm24, %zmm9
    vpsrlq  $51, %zmm5, %zmm20
    vpandq  .Lmask51(%rip){1to8}, %zmm5, %zmm5
    vpsrlq  $51, %zmm6, %zmm21
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm6
    vpsrlq  $51, %zmm7, %zmm22
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm7
    vpsrlq  $51, %zmm8, %zmm23
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm8
    vpsrlq  $51, %zmm9, %zmm24
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm9
    vpmadd52luq .Lc19(%rip){1to8}, %zmm24, %zmm5
    vpaddq  %zmm20, %zmm6, %zmm6
    vpaddq  %zmm21, %zmm7, %zmm7
    vpaddq  %zmm22, %zmm8, %zmm8
    vpaddq  %zmm23, %zmm9, %zmm9
    Z8_FE_MUL %zmm27, %zmm28, %zmm29, %zmm30, %zmm31
    vmovdqa64 320(%r8), %zmm10
    vmovdqa64 384(%r8), %zmm11
    vmovdqa64 448(%r8), %zmm12
    vmovdqa64 512(%r8), %zmm13
    vmovdqa64 576(%r8), %zmm14
    vmovdqa64 0(%r8), %zmm15
    vmovdqa64 64(%r8), %zmm16
    vmovdqa64 128(%r8), %zmm17
    vmovdqa64 192(%r8), %zmm18
    vmovdqa64 256(%r8), %zmm19
    vpaddq  %zmm15, %zmm10, %zmm0
    vpaddq  %zmm16, %zmm11, %zmm1
    vpaddq  %zmm17, %zmm12, %zmm2
    vpaddq  %zmm18, %zmm13, %zmm3
    vpaddq  %zmm19, %zmm14, %zmm4
    vpsrlq  $51, %zmm0, %zmm20
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm21
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm22
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm23
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm24
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm24, %zmm0
    vpaddq  %zmm20, %zmm1, %zmm1
    vpaddq  %zmm21, %zmm2, %zmm2
    vpaddq  %zmm22, %zmm3, %zmm3
    vpaddq  %zmm23, %zmm4, %zmm4
    vmovdqa64 320(%r9), %zmm10{%k2}{z}
    vmovdqa64 0(%r9), %zmm15{%k2}{z}
    vmovdqa64 384(%r9), %zmm11{%k2}{z}
    vmovdqa64 64(%r9), %zmm16{%k2}{z}
    vmovdqa64 448(%r9), %zmm12{%k2}{z}
    vmovdqa64 128(%r9), %zmm17{%k2}{z}
    vmovdqa64 512(%r9), %zmm13{%k2}{z}
    vmovdqa64 192(%r9), %zmm18{%k2}{z}
    vmovdqa64 576(%r9), %zmm14{%k2}{z}
    vmovdqa64 256(%r9), %zmm19{%k2}{z}
    vpaddq  %zmm15, %zmm10, %zmm5
    vpaddq  %zmm16, %zmm11, %zmm6
    vpaddq  %zmm17, %zmm12, %zmm7
    vpaddq  %zmm18, %zmm13, %zmm8
    vpaddq  %zmm19, %zmm14, %zmm9
    vpsrlq  $51, %zmm5, %zmm20
    vpandq  .Lmask51(%rip){1to8}, %zmm5, %zmm5
    vpsrlq  $51, %zmm6, %zmm21
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm6
    vpsrlq  $51, %zmm7, %zmm22
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm7
    vpsrlq  $51, %zmm8, %zmm23
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm8
    vpsrlq  $51, %zmm9, %zmm24
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm9
    vpmadd52luq .Lc19(%rip){1to8}, %zmm24, %zmm5
    vpaddq  %zmm20, %zmm6, %zmm6
    vpaddq  %zmm21, %zmm7, %zmm7
    vpaddq  %zmm22, %zmm8, %zmm8
    vpaddq  %zmm23, %zmm9, %zmm9
    Z8_FE_MUL %zmm5, %zmm6, %zmm7, %zmm8, %zmm9
    vpaddq  .Lp4_0(%rip){1to8}, %zmm5, %zmm10
    vpsubq  %zmm27, %zmm10, %zmm0
    vpaddq  .Lp4_1(%rip){1to8}, %zmm6, %zmm11
    vpsubq  %zmm28, %zmm11, %zmm1
    vpaddq  .Lp4_1(%rip){1to8}, %zmm7, %zmm12
    vpsubq  %zmm29, %zmm12, %zmm2
    vpaddq  .Lp4_1(%rip){1to8}, %zmm8, %zmm13
    vpsubq  %zmm30, %zmm13, %zmm3
    vpaddq  .Lp4_1(%rip){1to8}, %zmm9, %zmm14
    vpsubq  %zmm31, %zmm14, %zmm4
    vpsrlq  $51, %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpaddq  %zmm11, %zmm2, %zmm2
    vpaddq  %zmm12, %zmm3, %zmm3
    vpaddq  %zmm13, %zmm4, %zmm4
    vmovdqa64 %zmm0, 2560(%rsp)
    vmovdqa64 %zmm1, 2624(%rsp)
    vmovdqa64 %zmm2, 2688(%rsp)
    vmovdqa64 %zmm3, 2752(%rsp)
    vmovdqa64 %zmm4, 2816(%rsp)
    vpaddq  %zmm27, %zmm5, %zmm0
    vpaddq  %zmm28, %zmm6, %zmm1
    vpaddq  %zmm29, %zmm7, %zmm2
    vpaddq  %zmm30, %zmm8, %zmm3
    vpaddq  %zmm31, %zmm9, %zmm4
    vpsrlq  $51, %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpaddq  %zmm11, %zmm2, %zmm2
    vpaddq  %zmm12, %zmm3, %zmm3
    vpaddq  %zmm13, %zmm4, %zmm4
    vmovdqa64 %zmm0, 3200(%rsp)
    vmovdqa64 %zmm1, 3264(%rsp)
    vmovdqa64 %zmm2, 3328(%rsp)
    vmovdqa64 %zmm3, 3392(%rsp)
    vmovdqa64 %zmm4, 3456(%rsp)
    vmovdqa64 960(%r8), %zmm0
    vmovdqa64 1024(%r8), %zmm1
    vmovdqa64 1088(%r8), %zmm2
    vmovdqa64 1152(%r8), %zmm3
    vmovdqa64 1216(%r8), %zmm4
    vmovdqa64 960(%r9), %zmm5{%k2}{z}
    vmovdqa64 1024(%r9), %zmm6{%k2}{z}
    vmovdqa64 1088(%r9), %zmm7{%k2}{z}
    vmovdqa64 1152(%r9), %zmm8{%k2}{z}
    vmovdqa64 1216(%r9), %zmm9{%k2}{z}
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vpbroadcastq .L2d_0(%rip), %zmm5
    vpbroadcastq .L2d_1(%rip), %zmm6
    vpbroadcastq .L2d_2(%rip), %zmm7
    vpbroadcastq .L2d_3(%rip), %zmm8
    vpbroadcastq .L2d_4(%rip), %zmm9
    Z8_FE_MUL %zmm27, %zmm28, %zmm29, %zmm30, %zmm31
    vmovdqa64 640(%r8), %zmm0
    vmovdqa64 704(%r8), %zmm1
    vmovdqa64 768(%r8), %zmm2
    vmovdqa64 832(%r8), %zmm3
    vmovdqa64 896(%r8), %zmm4
    vmovdqa64 640(%r9), %zmm5{%k2}{z}
    vmovdqa64 704(%r9), %zmm6{%k2}{z}
    vmovdqa64 768(%r9), %zmm7{%k2}{z}
    vmovdqa64 832(%r9), %zmm8{%k2}{z}
    vmovdqa64 896(%r9), %zmm9{%k2}{z}
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vpaddq  %zmm0, %zmm0, %zmm0
    vpaddq  %zmm1, %zmm1, %zmm1
    vpaddq  %zmm2, %zmm2, %zmm2
    vpaddq  %zmm3, %zmm3, %zmm3
    vpaddq  %zmm4, %zmm4, %zmm4
    vpsrlq  $51, %zmm0, %zmm5
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $51, %zmm1, %zmm6
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $51, %zmm2, %zmm7
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $51, %zmm3, %zmm8
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $51, %zmm4, %zmm9
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm9, %zmm0
    vpaddq  %zmm5, %zmm1, %zmm1
    vpaddq  %zmm6, %zmm2, %zmm2
    vpaddq  %zmm7, %zmm3, %zmm3
    vpaddq  %zmm8, %zmm4, %zmm4
    vpaddq  .Lp4_0(%rip){1to8}, %zmm0, %zmm10
    vpsubq  %zmm27, %zmm10, %zmm5
    vpaddq  .Lp4_1(%rip){1to8}, %zmm1, %zmm11
    vpsubq  %zmm28, %zmm11, %zmm6
    vpaddq  .Lp4_1(%rip){1to8}, %zmm2, %zmm12
    vpsubq  %zmm29, %zmm12, %zmm7
    vpaddq  .Lp4_1(%rip){1to8}, %zmm3, %zmm13
    vpsubq  %zmm30, %zmm13, %zmm8
    vpaddq  .Lp4_1(%rip){1to8}, %zmm4, %zmm14
    vpsubq  %zmm31, %zmm14, %zmm9
    vpsrlq  $51, %zmm5, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm5, %zmm5
    vpsrlq  $51, %zmm6, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm6
    vpsrlq  $51, %zmm7, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm7
    vpsrlq  $51, %zmm8, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm8
    vpsrlq  $51, %zmm9, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm9
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm5
    vpaddq  %zmm10, %zmm6, %zmm6
    vpaddq  %zmm11, %zmm7, %zmm7
    vpaddq  %zmm12, %zmm8, %zmm8
    vpaddq  %zmm13, %zmm9, %zmm9
    vpaddq  %zmm27, %zmm0, %zmm27
    vpaddq  %zmm28, %zmm1, %zmm28
    vpaddq  %zmm29, %zmm2, %zmm29
    vpaddq  %zmm30, %zmm3, %zmm30
    vpaddq  %zmm31, %zmm4, %zmm31
    vpsrlq  $51, %zmm27, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm27, %zmm27
    vpsrlq  $51, %zmm28, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm28, %zmm28
    vpsrlq  $51, %zmm29, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm29, %zmm29
    vpsrlq  $51, %zmm30, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm30, %zmm30
    vpsrlq  $51, %zmm31, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm31, %zmm31
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm27
    vpaddq  %zmm10, %zmm28, %zmm28
    vpaddq  %zmm11, %zmm29, %zmm29
    vpaddq  %zmm12, %zmm30, %zmm30
    vpaddq  %zmm13, %zmm31, %zmm31
    vmovdqa64 %zmm5, 2880(%rsp)
    vmovdqa64 %zmm6, 2944(%rsp)
    vmovdqa64 %zmm7, 3008(%rsp)
    vmovdqa64 %zmm8, 3072(%rsp)
    vmovdqa64 %zmm9, 3136(%rsp)
    vmovdqa64 2560(%rsp), %zmm0
    vmovdqa64 2624(%rsp), %zmm1
    vmovdqa64 2688(%rsp), %zmm2
    vmovdqa64 2752(%rsp), %zmm3
    vmovdqa64 2816(%rsp), %zmm4
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 0(%r8){%k2}
    vmovdqa64 %zmm1, 64(%r8){%k2}
    vmovdqa64 %zmm2, 128(%r8){%k2}
    vmovdqa64 %zmm3, 192(%r8){%k2}
    vmovdqa64 %zmm4, 256(%r8){%k2}
    vmovdqa64 3200(%rsp), %zmm0
    vmovdqa64 3264(%rsp), %zmm1
    vmovdqa64 3328(%rsp), %zmm2
    vmovdqa64 3392(%rsp), %zmm3
    vmovdqa64 3456(%rsp), %zmm4
    Z8_FE_MUL_B27 %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 320(%r8){%k2}
    vmovdqa64 %zmm1, 384(%r8){%k2}
    vmovdqa64 %zmm2, 448(%r8){%k2}
    vmovdqa64 %zmm3, 512(%r8){%k2}
    vmovdqa64 %zmm4, 576(%r8){%k2}
    vmovdqa64 2880(%rsp), %zmm0
    vmovdqa64 2944(%rsp), %zmm1
    vmovdqa64 3008(%rsp), %zmm2
    vmovdqa64 3072(%rsp), %zmm3
    vmovdqa64 3136(%rsp), %zmm4
    Z8_FE_MUL_B27 %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 640(%r8){%k2}
    vmovdqa64 %zmm1, 704(%r8){%k2}
    vmovdqa64 %zmm2, 768(%r8){%k2}
    vmovdqa64 %zmm3, 832(%r8){%k2}
    vmovdqa64 %zmm4, 896(%r8){%k2}
    vmovdqa64 2560(%rsp), %zmm0
    vmovdqa64 2624(%rsp), %zmm1
    vmovdqa64 2688(%rsp), %zmm2
    vmovdqa64 2752(%rsp), %zmm3
    vmovdqa64 2816(%rsp), %zmm4
    vmovdqa64 3200(%rsp), %zmm5
    vmovdqa64 3264(%rsp), %zmm6
    vmovdqa64 3328(%rsp), %zmm7
    vmovdqa64 3392(%rsp), %zmm8
    vmovdqa64 3456(%rsp), %zmm9
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vmovdqa64 %zmm0, 960(%r8){%k2}
    vmovdqa64 %zmm1, 1024(%r8){%k2}
    vmovdqa64 %zmm2, 1088(%r8){%k2}
    vmovdqa64 %zmm3, 1152(%r8){%k2}
    vmovdqa64 %zmm4, 1216(%r8){%k2}
    testl   %r10d, %r10d
    jz      .Ltri_phase2
.Ltri_next_slot:
    subl    $1, %ecx
    jns     .Ltri_loop

    /* Canonicalize & store win_sum (1280+%rsp) coords 0..3 into win_sums_out[8][16]. */
    /* Store win_has_out[0..7]: 1 iff lane < n_wins && ((seen >> lane) & 1). */
    xorl    %eax, %eax
.Ltri_has_loop:
    movb    $0, (%r12, %rax)
    cmpq    %r15, %rax
    jae     .Ltri_has_next
    btl     %eax, %r11d
    jnc     .Ltri_has_next
    movb    $1, (%r12, %rax)
.Ltri_has_next:
    incl    %eax
    cmpl    $8, %eax
    jb      .Ltri_has_loop

    /* For each coord c = 0..3 (X, Y, Z, T): pack & transpose win_sum[c] -> win_sums_out. */
    xorl    %ecx, %ecx
.Ltri_coord_loop:
    movl    %ecx, %eax
    imulq   $320, %rax, %rax
    leaq    1280(%rsp, %rax), %r8
    vmovdqa64 0(%r8), %zmm0
    vmovdqa64 64(%r8), %zmm1
    vmovdqa64 128(%r8), %zmm2
    vmovdqa64 192(%r8), %zmm3
    vmovdqa64 256(%r8), %zmm4
    Z8_CANON_PACK
    TRANSPOSE_W10_13_TO_Z10_13
    /* Store lane L coord c at win_sums_out + L*128 + c*32. */
    movl    %ecx, %eax
    shll    $5, %eax
    leaq    (%rbx, %rax), %r9
    vmovdqu %ymm10, 0(%r9)
    vextracti64x4 $1, %zmm10, 256(%r9)
    vmovdqu %ymm11, 128(%r9)
    vextracti64x4 $1, %zmm11, 384(%r9)
    vmovdqu %ymm12, 512(%r9)
    vextracti64x4 $1, %zmm12, 768(%r9)
    vmovdqu %ymm13, 640(%r9)
    vextracti64x4 $1, %zmm13, 896(%r9)
    incl    %ecx
    cmpl    $4, %ecx
    jb      .Ltri_coord_loop

    vpxor   %xmm0, %xmm0, %xmm0
    xorl    %eax, %eax
.Ltri_wipe:
    vmovdqa64 %zmm0, (%rsp, %rax)
    addq    $64, %rax
    cmpq    $3520, %rax
    jb      .Ltri_wipe
    RESTORE_WIPE_WIN64_XMMS 3520
    vzeroupper
    movq    %rbp, %rsp
    RESTORE_GPRS
    ret
FUNC_END(turkey_ed25519_pippenger_triangle8_ifma)

NOTE_GNU_STACK
