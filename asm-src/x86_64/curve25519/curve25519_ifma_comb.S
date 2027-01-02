/*
 * curve25519_ifma_comb.S - Edwards25519 comb multiplication with AVX-512 IFMA, two points per ZMM
 * (MIT OR Apache-2.0).
 *
 *   turkey_ed25519_comb4x4_mul_ct_ifma         : constant-time 4x4 signed comb
 *   turkey_ed25519_verify_comb_double_mul_ifma : 8x2 comb for B + 4x4 comb for -A,
 *                                                public inputs only
 *
 * The constant-time comb writes nothing to the stack except the Win64 xmm saves (168 B), wiped
 * before return.
 *
 * Register map:
 *   %zmm27..31 : 2-half extended accumulator acc = [X, Y, Z, T] x 2
 *   %zmm0..26  : table scan / niels2_to_cached / in-lane ep4x2_dbl and add_cached
 *   %k1..%k6   : fixed lane masks 0x11, 0x22, 0x33, 0x44, 0x55, 0x77; %k7 temp
 *   %r8..%r11  : recoded scalar words (constant-time comb; never on the stack)
 */

#include "x86_asm_abi.inc"

RODATA_SECTION
    .p2align 6
.Lmask51:
    .quad 0x0007ffffffffffff
.Lc19:
    .quad 19
.Lc38:
    .quad 38
.Lc1:
    .quad 1
.Lc2:
    .quad 2
.Lp4_0:
    .quad 0x001fffffffffffb4
.Lp4_1:
    .quad 0x001ffffffffffffc
.Lp2_0:
    .quad 0x000fffffffffffda
.Lp2_1:
    .quad 0x000ffffffffffffe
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
.Lc3:
    .quad 3
.Lc4:
    .quad 4
.Lc5:
    .quad 5
.Lc6:
    .quad 6
.Lc7:
    .quad 7
    .p2align 6
.Lwords01:
    .quad 0, 1, 8, 9, 4, 5, 12, 13
.Lwords23:
    .quad 2, 3, 10, 11, 6, 7, 14, 15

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

.macro Z8_EP_DBL
    knotb   %k6, %k7
    vpshufd $(0x4E), %zmm27, %zmm5
    vpaddq  %zmm27, %zmm5, %zmm5
    vmovdqa64 %zmm27, %zmm0
    vpermq  $(0x00), %zmm5, %zmm0{%k7}
    vpshufd $(0x4E), %zmm28, %zmm6
    vpaddq  %zmm28, %zmm6, %zmm6
    vmovdqa64 %zmm28, %zmm1
    vpermq  $(0x00), %zmm6, %zmm1{%k7}
    vpshufd $(0x4E), %zmm29, %zmm7
    vpaddq  %zmm29, %zmm7, %zmm7
    vmovdqa64 %zmm29, %zmm2
    vpermq  $(0x00), %zmm7, %zmm2{%k7}
    vpshufd $(0x4E), %zmm30, %zmm8
    vpaddq  %zmm30, %zmm8, %zmm8
    vmovdqa64 %zmm30, %zmm3
    vpermq  $(0x00), %zmm8, %zmm3{%k7}
    vpshufd $(0x4E), %zmm31, %zmm9
    vpaddq  %zmm31, %zmm9, %zmm9
    vmovdqa64 %zmm31, %zmm4
    vpermq  $(0x00), %zmm9, %zmm4{%k7}
    vpsrlq  $(51), %zmm0, %zmm5
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $(51), %zmm1, %zmm6
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $(51), %zmm2, %zmm7
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $(51), %zmm3, %zmm8
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $(51), %zmm4, %zmm9
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm9, %zmm0
    vpaddq  %zmm5, %zmm1, %zmm1
    vpaddq  %zmm6, %zmm2, %zmm2
    vpaddq  %zmm7, %zmm3, %zmm3
    vpaddq  %zmm8, %zmm4, %zmm4
    Z8_FE_SQR %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    knotb   %k2, %k7
    knotb   %k2, %k7
    vpermq  $(0x00), %zmm0, %zmm10
    vpermq  $(0x55), %zmm0, %zmm15
    vmovdqa64 %zmm0, %zmm5
    vpaddq  %zmm0, %zmm0, %zmm5{%k4}
    vmovdqa64 %zmm15, %zmm5{%k3}
    vpaddq  .Lp4_0(%rip){1to8}, %zmm5, %zmm5{%k7}
    vpermq  $(0x00), %zmm1, %zmm11
    vpermq  $(0x55), %zmm1, %zmm16
    vmovdqa64 %zmm1, %zmm6
    vpaddq  %zmm1, %zmm1, %zmm6{%k4}
    vmovdqa64 %zmm16, %zmm6{%k3}
    vpaddq  .Lp4_1(%rip){1to8}, %zmm6, %zmm6{%k7}
    vpermq  $(0x00), %zmm2, %zmm12
    vpermq  $(0x55), %zmm2, %zmm17
    vmovdqa64 %zmm2, %zmm7
    vpaddq  %zmm2, %zmm2, %zmm7{%k4}
    vmovdqa64 %zmm17, %zmm7{%k3}
    vpaddq  .Lp4_1(%rip){1to8}, %zmm7, %zmm7{%k7}
    vpermq  $(0x00), %zmm3, %zmm13
    vpermq  $(0x55), %zmm3, %zmm18
    vmovdqa64 %zmm3, %zmm8
    vpaddq  %zmm3, %zmm3, %zmm8{%k4}
    vmovdqa64 %zmm18, %zmm8{%k3}
    vpaddq  .Lp4_1(%rip){1to8}, %zmm8, %zmm8{%k7}
    vpermq  $(0x00), %zmm4, %zmm14
    vpermq  $(0x55), %zmm4, %zmm19
    vmovdqa64 %zmm4, %zmm9
    vpaddq  %zmm4, %zmm4, %zmm9{%k4}
    vmovdqa64 %zmm19, %zmm9{%k3}
    vpaddq  .Lp4_1(%rip){1to8}, %zmm9, %zmm9{%k7}
    korb    %k2, %k4, %k7
    vpaddq  %zmm10, %zmm5, %zmm5{%k7}
    vpaddq  %zmm11, %zmm6, %zmm6{%k7}
    vpaddq  %zmm12, %zmm7, %zmm7{%k7}
    vpaddq  %zmm13, %zmm8, %zmm8{%k7}
    vpaddq  %zmm14, %zmm9, %zmm9{%k7}
    knotb   %k3, %k7
    vpsubq  %zmm15, %zmm5, %zmm5{%k7}
    vpsubq  %zmm16, %zmm6, %zmm6{%k7}
    vpsubq  %zmm17, %zmm7, %zmm7{%k7}
    vpsubq  %zmm18, %zmm8, %zmm8{%k7}
    vpsubq  %zmm19, %zmm9, %zmm9{%k7}
    knotb   %k6, %k7
    korb    %k1, %k7, %k7
    vpsubq  %zmm10, %zmm5, %zmm5{%k7}
    vpsubq  %zmm11, %zmm6, %zmm6{%k7}
    vpsubq  %zmm12, %zmm7, %zmm7{%k7}
    vpsubq  %zmm13, %zmm8, %zmm8{%k7}
    vpsubq  %zmm14, %zmm9, %zmm9{%k7}
    vpsrlq  $(51), %zmm5, %zmm0
    vpandq  .Lmask51(%rip){1to8}, %zmm5, %zmm10
    vpsrlq  $(51), %zmm6, %zmm1
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm11
    vpsrlq  $(51), %zmm7, %zmm2
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm12
    vpsrlq  $(51), %zmm8, %zmm3
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm13
    vpsrlq  $(51), %zmm9, %zmm4
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm14
    vpmadd52luq .Lc19(%rip){1to8}, %zmm4, %zmm10
    vpaddq  %zmm0, %zmm11, %zmm11
    vpaddq  %zmm1, %zmm12, %zmm12
    vpaddq  %zmm2, %zmm13, %zmm13
    vpaddq  %zmm3, %zmm14, %zmm14
    vpermq  $(0xE3), %zmm10, %zmm0
    vpermq  $(0x46), %zmm10, %zmm5
    vpermq  $(0xE3), %zmm11, %zmm1
    vpermq  $(0x46), %zmm11, %zmm6
    vpermq  $(0xE3), %zmm12, %zmm2
    vpermq  $(0x46), %zmm12, %zmm7
    vpermq  $(0xE3), %zmm13, %zmm3
    vpermq  $(0x46), %zmm13, %zmm8
    vpermq  $(0xE3), %zmm14, %zmm4
    vpermq  $(0x46), %zmm14, %zmm9
    Z8_FE_MUL %zmm27, %zmm28, %zmm29, %zmm30, %zmm31
.endm

.macro Z8_EP_DIFF_SUM
    vpshufd $(0x4E), %zmm27, %zmm0
    vpaddq  %zmm27, %zmm0, %zmm10
    vmovdqa64 %zmm10, %zmm0{%k2}
    vpaddq  .Lp4_0(%rip){1to8}, %zmm0, %zmm0{%k1}
    vpsubq  %zmm27, %zmm0, %zmm0{%k1}
    vpshufd $(0x4E), %zmm28, %zmm1
    vpaddq  %zmm28, %zmm1, %zmm11
    vmovdqa64 %zmm11, %zmm1{%k2}
    vpaddq  .Lp4_1(%rip){1to8}, %zmm1, %zmm1{%k1}
    vpsubq  %zmm28, %zmm1, %zmm1{%k1}
    vpshufd $(0x4E), %zmm29, %zmm2
    vpaddq  %zmm29, %zmm2, %zmm12
    vmovdqa64 %zmm12, %zmm2{%k2}
    vpaddq  .Lp4_1(%rip){1to8}, %zmm2, %zmm2{%k1}
    vpsubq  %zmm29, %zmm2, %zmm2{%k1}
    vpshufd $(0x4E), %zmm30, %zmm3
    vpaddq  %zmm30, %zmm3, %zmm13
    vmovdqa64 %zmm13, %zmm3{%k2}
    vpaddq  .Lp4_1(%rip){1to8}, %zmm3, %zmm3{%k1}
    vpsubq  %zmm30, %zmm3, %zmm3{%k1}
    vpshufd $(0x4E), %zmm31, %zmm4
    vpaddq  %zmm31, %zmm4, %zmm14
    vmovdqa64 %zmm14, %zmm4{%k2}
    vpaddq  .Lp4_1(%rip){1to8}, %zmm4, %zmm4{%k1}
    vpsubq  %zmm31, %zmm4, %zmm4{%k1}
    vpsrlq  $(51), %zmm0, %zmm10
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm0
    vpsrlq  $(51), %zmm1, %zmm11
    vpandq  .Lmask51(%rip){1to8}, %zmm1, %zmm1
    vpsrlq  $(51), %zmm2, %zmm12
    vpandq  .Lmask51(%rip){1to8}, %zmm2, %zmm2
    vpsrlq  $(51), %zmm3, %zmm13
    vpandq  .Lmask51(%rip){1to8}, %zmm3, %zmm3
    vpsrlq  $(51), %zmm4, %zmm14
    vpandq  .Lmask51(%rip){1to8}, %zmm4, %zmm4
    vpmadd52luq .Lc19(%rip){1to8}, %zmm14, %zmm0
    vpaddq  %zmm10, %zmm1, %zmm1
    vpaddq  %zmm11, %zmm2, %zmm2
    vpaddq  %zmm12, %zmm3, %zmm3
    vpaddq  %zmm13, %zmm4, %zmm4
.endm

.macro Z8_EP_ADD_CACHED
    Z8_EP_DIFF_SUM
    Z8_FE_MUL %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    vpshufd $(0x4E), %zmm0, %zmm5
    vpaddq  %zmm0, %zmm5, %zmm10
    vpaddq  .Lp4_0(%rip){1to8}, %zmm5, %zmm5{%k5}
    vpsubq  %zmm0, %zmm5, %zmm5{%k5}
    vmovdqa64 %zmm5, %zmm10{%k5}
    vpshufd $(0x4E), %zmm1, %zmm6
    vpaddq  %zmm1, %zmm6, %zmm11
    vpaddq  .Lp4_1(%rip){1to8}, %zmm6, %zmm6{%k5}
    vpsubq  %zmm1, %zmm6, %zmm6{%k5}
    vmovdqa64 %zmm6, %zmm11{%k5}
    vpshufd $(0x4E), %zmm2, %zmm7
    vpaddq  %zmm2, %zmm7, %zmm12
    vpaddq  .Lp4_1(%rip){1to8}, %zmm7, %zmm7{%k5}
    vpsubq  %zmm2, %zmm7, %zmm7{%k5}
    vmovdqa64 %zmm7, %zmm12{%k5}
    vpshufd $(0x4E), %zmm3, %zmm8
    vpaddq  %zmm3, %zmm8, %zmm13
    vpaddq  .Lp4_1(%rip){1to8}, %zmm8, %zmm8{%k5}
    vpsubq  %zmm3, %zmm8, %zmm8{%k5}
    vmovdqa64 %zmm8, %zmm13{%k5}
    vpshufd $(0x4E), %zmm4, %zmm9
    vpaddq  %zmm4, %zmm9, %zmm14
    vpaddq  .Lp4_1(%rip){1to8}, %zmm9, %zmm9{%k5}
    vpsubq  %zmm4, %zmm9, %zmm9{%k5}
    vmovdqa64 %zmm9, %zmm14{%k5}
    vpsrlq  $(51), %zmm10, %zmm0
    vpandq  .Lmask51(%rip){1to8}, %zmm10, %zmm10
    vpsrlq  $(51), %zmm11, %zmm1
    vpandq  .Lmask51(%rip){1to8}, %zmm11, %zmm11
    vpsrlq  $(51), %zmm12, %zmm2
    vpandq  .Lmask51(%rip){1to8}, %zmm12, %zmm12
    vpsrlq  $(51), %zmm13, %zmm3
    vpandq  .Lmask51(%rip){1to8}, %zmm13, %zmm13
    vpsrlq  $(51), %zmm14, %zmm4
    vpandq  .Lmask51(%rip){1to8}, %zmm14, %zmm14
    vpmadd52luq .Lc19(%rip){1to8}, %zmm4, %zmm10
    vpaddq  %zmm0, %zmm11, %zmm11
    vpaddq  %zmm1, %zmm12, %zmm12
    vpaddq  %zmm2, %zmm13, %zmm13
    vpaddq  %zmm3, %zmm14, %zmm14
    vpermq  $(0x2C), %zmm10, %zmm0
    vpermq  $(0x76), %zmm10, %zmm5
    vpermq  $(0x2C), %zmm11, %zmm1
    vpermq  $(0x76), %zmm11, %zmm6
    vpermq  $(0x2C), %zmm12, %zmm2
    vpermq  $(0x76), %zmm12, %zmm7
    vpermq  $(0x2C), %zmm13, %zmm3
    vpermq  $(0x76), %zmm13, %zmm8
    vpermq  $(0x2C), %zmm14, %zmm4
    vpermq  $(0x76), %zmm14, %zmm9
    Z8_FE_MUL %zmm27, %zmm28, %zmm29, %zmm30, %zmm31
.endm

.macro Z8_EP_TO_CACHED
    Z8_EP_DIFF_SUM
    knotb   %k6, %k7
    vpbroadcastq .L2d_0(%rip), %zmm5{%k4}{z}
    vpbroadcastq .Lc1(%rip), %zmm5{%k3}
    vpbroadcastq .Lc2(%rip), %zmm5{%k7}
    vpbroadcastq .L2d_1(%rip), %zmm6{%k4}{z}
    vpbroadcastq .L2d_2(%rip), %zmm7{%k4}{z}
    vpbroadcastq .L2d_3(%rip), %zmm8{%k4}{z}
    vpbroadcastq .L2d_4(%rip), %zmm9{%k4}{z}
    Z8_FE_MUL %zmm5, %zmm6, %zmm7, %zmm8, %zmm9
.endm

.macro Z8_CANONICALIZE x0, x1, x2, x3, x4, t0, t1, t2, t3
    vpsrlq  $51, \x0, \t0
    vpandq  .Lmask51(%rip){1to8}, \x0, \x0
    vpaddq  \t0, \x1, \x1
    vpsrlq  $51, \x1, \t0
    vpandq  .Lmask51(%rip){1to8}, \x1, \x1
    vpaddq  \t0, \x2, \x2
    vpsrlq  $51, \x2, \t0
    vpandq  .Lmask51(%rip){1to8}, \x2, \x2
    vpaddq  \t0, \x3, \x3
    vpsrlq  $51, \x3, \t0
    vpandq  .Lmask51(%rip){1to8}, \x3, \x3
    vpaddq  \t0, \x4, \x4
    vpsrlq  $51, \x4, \t0
    vpandq  .Lmask51(%rip){1to8}, \x4, \x4
    vpmadd52luq .Lc19(%rip){1to8}, \t0, \x0
    vpsrlq  $51, \x0, \t0
    vpandq  .Lmask51(%rip){1to8}, \x0, \x0
    vpaddq  \t0, \x1, \x1
    vpsrlq  $51, \x1, \t0
    vpandq  .Lmask51(%rip){1to8}, \x1, \x1
    vpaddq  \t0, \x2, \x2
    vpsrlq  $51, \x2, \t0
    vpandq  .Lmask51(%rip){1to8}, \x2, \x2
    vpaddq  \t0, \x3, \x3
    vpsrlq  $51, \x3, \t0
    vpandq  .Lmask51(%rip){1to8}, \x3, \x3
    vpaddq  \t0, \x4, \x4
    vpaddq  .Lc19(%rip){1to8}, \x0, \t1
    vpsrlq  $51, \t1, \t1
    vpaddq  \x1, \t1, \t1
    vpsrlq  $51, \t1, \t1
    vpaddq  \x2, \t1, \t1
    vpsrlq  $51, \t1, \t1
    vpaddq  \x3, \t1, \t1
    vpsrlq  $51, \t1, \t1
    vpaddq  \x4, \t1, \t1
    vpsrlq  $51, \t1, \t1
    vpmadd52luq .Lc19(%rip){1to8}, \t1, \x0
    vpsrlq  $51, \x0, \t0
    vpandq  .Lmask51(%rip){1to8}, \x0, \x0
    vpaddq  \t0, \x1, \x1
    vpsrlq  $51, \x1, \t0
    vpandq  .Lmask51(%rip){1to8}, \x1, \x1
    vpaddq  \t0, \x2, \x2
    vpsrlq  $51, \x2, \t0
    vpandq  .Lmask51(%rip){1to8}, \x2, \x2
    vpaddq  \t0, \x3, \x3
    vpsrlq  $51, \x3, \t0
    vpandq  .Lmask51(%rip){1to8}, \x3, \x3
    vpaddq  \t0, \x4, \x4
    vpandq  .Lmask51(%rip){1to8}, \x4, \x4
.endm

.macro Z8_EP_FROM_CACHED_INIT
    vmovdqa64 %zmm5, %zmm0
    vmovdqa64 %zmm5, %zmm22
    vmovdqa64 %zmm6, %zmm1
    vmovdqa64 %zmm6, %zmm23
    vmovdqa64 %zmm7, %zmm2
    vmovdqa64 %zmm7, %zmm24
    vmovdqa64 %zmm8, %zmm3
    vmovdqa64 %zmm8, %zmm25
    vmovdqa64 %zmm9, %zmm4
    vmovdqa64 %zmm9, %zmm26
    Z8_FE_SQR %zmm0, %zmm1, %zmm2, %zmm3, %zmm4
    knotb   %k6, %k7
    vpshufd $(0x4E), %zmm22, %zmm10
    vpaddq  %zmm22, %zmm10, %zmm15
    vpaddq  .Lp4_0(%rip){1to8}, %zmm10, %zmm5
    vpsubq  %zmm22, %zmm5, %zmm5
    vmovdqa64 %zmm15, %zmm5{%k2}
    vpaddq  %zmm5, %zmm5, %zmm5
    vpermq  $(0x55), %zmm0, %zmm10
    vpermq  $(0x00), %zmm0, %zmm15
    vpaddq  .Lp4_0(%rip){1to8}, %zmm10, %zmm10
    vpsubq  %zmm15, %zmm10, %zmm10
    vmovdqa64 %zmm10, %zmm5{%k7}
    vpbroadcastq .Lc4(%rip), %zmm5{%k4}
    vpshufd $(0x4E), %zmm23, %zmm11
    vpaddq  %zmm23, %zmm11, %zmm16
    vpaddq  .Lp4_1(%rip){1to8}, %zmm11, %zmm6
    vpsubq  %zmm23, %zmm6, %zmm6
    vmovdqa64 %zmm16, %zmm6{%k2}
    vpaddq  %zmm6, %zmm6, %zmm6
    vpermq  $(0x55), %zmm1, %zmm11
    vpermq  $(0x00), %zmm1, %zmm16
    vpaddq  .Lp4_1(%rip){1to8}, %zmm11, %zmm11
    vpsubq  %zmm16, %zmm11, %zmm11
    vmovdqa64 %zmm11, %zmm6{%k7}
    vpxor   %xmm10, %xmm10, %xmm10
    vmovdqa64 %zmm10, %zmm6{%k4}
    vpshufd $(0x4E), %zmm24, %zmm12
    vpaddq  %zmm24, %zmm12, %zmm17
    vpaddq  .Lp4_1(%rip){1to8}, %zmm12, %zmm7
    vpsubq  %zmm24, %zmm7, %zmm7
    vmovdqa64 %zmm17, %zmm7{%k2}
    vpaddq  %zmm7, %zmm7, %zmm7
    vpermq  $(0x55), %zmm2, %zmm12
    vpermq  $(0x00), %zmm2, %zmm17
    vpaddq  .Lp4_1(%rip){1to8}, %zmm12, %zmm12
    vpsubq  %zmm17, %zmm12, %zmm12
    vmovdqa64 %zmm12, %zmm7{%k7}
    vpxor   %xmm10, %xmm10, %xmm10
    vmovdqa64 %zmm10, %zmm7{%k4}
    vpshufd $(0x4E), %zmm25, %zmm13
    vpaddq  %zmm25, %zmm13, %zmm18
    vpaddq  .Lp4_1(%rip){1to8}, %zmm13, %zmm8
    vpsubq  %zmm25, %zmm8, %zmm8
    vmovdqa64 %zmm18, %zmm8{%k2}
    vpaddq  %zmm8, %zmm8, %zmm8
    vpermq  $(0x55), %zmm3, %zmm13
    vpermq  $(0x00), %zmm3, %zmm18
    vpaddq  .Lp4_1(%rip){1to8}, %zmm13, %zmm13
    vpsubq  %zmm18, %zmm13, %zmm13
    vmovdqa64 %zmm13, %zmm8{%k7}
    vpxor   %xmm10, %xmm10, %xmm10
    vmovdqa64 %zmm10, %zmm8{%k4}
    vpshufd $(0x4E), %zmm26, %zmm14
    vpaddq  %zmm26, %zmm14, %zmm19
    vpaddq  .Lp4_1(%rip){1to8}, %zmm14, %zmm9
    vpsubq  %zmm26, %zmm9, %zmm9
    vmovdqa64 %zmm19, %zmm9{%k2}
    vpaddq  %zmm9, %zmm9, %zmm9
    vpermq  $(0x55), %zmm4, %zmm14
    vpermq  $(0x00), %zmm4, %zmm19
    vpaddq  .Lp4_1(%rip){1to8}, %zmm14, %zmm14
    vpsubq  %zmm19, %zmm14, %zmm14
    vmovdqa64 %zmm14, %zmm9{%k7}
    vpxor   %xmm10, %xmm10, %xmm10
    vmovdqa64 %zmm10, %zmm9{%k4}
    vpsrlq  $(51), %zmm5, %zmm0
    vpandq  .Lmask51(%rip){1to8}, %zmm5, %zmm27
    vpsrlq  $(51), %zmm6, %zmm1
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm28
    vpsrlq  $(51), %zmm7, %zmm2
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm29
    vpsrlq  $(51), %zmm8, %zmm3
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm30
    vpsrlq  $(51), %zmm9, %zmm4
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm31
    vpmadd52luq .Lc19(%rip){1to8}, %zmm4, %zmm27
    vpaddq  %zmm0, %zmm28, %zmm28
    vpaddq  %zmm1, %zmm29, %zmm29
    vpaddq  %zmm2, %zmm30, %zmm30
    vpaddq  %zmm3, %zmm31, %zmm31
.endm

.macro NIELS2_TO_CACHED
    vmovdqa64 %zmm10, %zmm11
    vpxorq  %zmm1, %zmm0, %zmm3
    vpandq  %zmm11, %zmm3, %zmm3
    vpxorq  %zmm3, %zmm1, %zmm4
    vpxorq  %zmm3, %zmm0, %zmm3
    vpunpcklqdq %zmm3, %zmm4, %zmm12
    vpunpckhqdq %zmm3, %zmm4, %zmm13
    vpxor   %xmm14, %xmm14, %xmm14
    vpunpcklqdq %zmm14, %zmm2, %zmm15
    vpunpckhqdq %zmm14, %zmm2, %zmm16
    vmovdqa64 .Lwords01(%rip), %zmm0
    vmovdqa64 .Lwords23(%rip), %zmm1
    vmovdqa64 %zmm0, %zmm2
    vmovdqa64 %zmm1, %zmm3
    vpermi2q %zmm15, %zmm12, %zmm0
    vpermi2q %zmm16, %zmm13, %zmm2
    vpermi2q %zmm15, %zmm12, %zmm1
    vpermi2q %zmm16, %zmm13, %zmm3
    vpandq  .Lmask51(%rip){1to8}, %zmm0, %zmm5
    vpsrlq  $(51), %zmm0, %zmm6
    vpsllq  $(13), %zmm2, %zmm12
    vporq   %zmm12, %zmm6, %zmm6
    vpandq  .Lmask51(%rip){1to8}, %zmm6, %zmm6
    vpsrlq  $(38), %zmm2, %zmm7
    vpsllq  $(26), %zmm1, %zmm12
    vporq   %zmm12, %zmm7, %zmm7
    vpandq  .Lmask51(%rip){1to8}, %zmm7, %zmm7
    vpsrlq  $(25), %zmm1, %zmm8
    vpsllq  $(39), %zmm3, %zmm12
    vporq   %zmm12, %zmm8, %zmm8
    vpandq  .Lmask51(%rip){1to8}, %zmm8, %zmm8
    vpsrlq  $(12), %zmm3, %zmm9
    vpandq  .Lmask51(%rip){1to8}, %zmm9, %zmm9
    vmovdqa64 %zmm11, %zmm11{%k4}{z}
    vpbroadcastq .Lp2_0(%rip), %zmm12
    vpbroadcastq .Lp2_1(%rip), %zmm13
    vpmovq2m %zmm11, %k7
    vpsubq  %zmm5, %zmm12, %zmm5{%k7}
    vpsubq  %zmm6, %zmm13, %zmm6{%k7}
    vpsubq  %zmm7, %zmm13, %zmm7{%k7}
    vpsubq  %zmm8, %zmm13, %zmm8{%k7}
    vpsubq  %zmm9, %zmm13, %zmm9{%k7}
    knotb   %k6, %k7
    vpbroadcastq .Lc2(%rip), %zmm5{%k7}
.endm

.macro COMB_DIGIT_PAIR w_lo, w_hi
    shrxq   %rcx, \w_lo, %rax
    pextq   %r15, %rax, %rax
    movq    %rax, %rdx
    shlq    $60, %rdx
    sarq    $63, %rdx
    notq    %rdx
    xorq    %rdx, %rax
    andl    $7, %eax
    vpbroadcastq %rax, %ymm11
    vpbroadcastq %rdx, %ymm10
    shrxq   %rcx, \w_hi, %rax
    pextq   %r15, %rax, %rax
    movq    %rax, %rdx
    shlq    $60, %rdx
    sarq    $63, %rdx
    notq    %rdx
    xorq    %rdx, %rax
    andl    $7, %eax
    vpbroadcastq %rax, %ymm12
    vpbroadcastq %rdx, %ymm13
    vinserti64x4 $1, %ymm12, %zmm11, %zmm11
    vinserti64x4 $1, %ymm13, %zmm10, %zmm10
.endm

.macro SEL_KBLEND lo_off, hi_off
    vmovdqu (\lo_off + 0)(%r14), %ymm0
    vinserti64x4 $1, (\hi_off + 0)(%r14), %zmm0, %zmm0
    vmovdqu (\lo_off + 32)(%r14), %ymm1
    vinserti64x4 $1, (\hi_off + 32)(%r14), %zmm1, %zmm1
    vmovdqu (\lo_off + 64)(%r14), %ymm2
    vinserti64x4 $1, (\hi_off + 64)(%r14), %zmm2, %zmm2
    vpcmpeqq .Lc1(%rip){1to8}, %zmm11, %k7
    vmovdqu (\lo_off + 96)(%r14), %ymm3
    vinserti64x4 $1, (\hi_off + 96)(%r14), %zmm3, %zmm3
    vmovdqu (\lo_off + 128)(%r14), %ymm4
    vinserti64x4 $1, (\hi_off + 128)(%r14), %zmm4, %zmm4
    vmovdqu (\lo_off + 160)(%r14), %ymm5
    vinserti64x4 $1, (\hi_off + 160)(%r14), %zmm5, %zmm5
    vmovdqa64 %zmm3, %zmm0{%k7}
    vmovdqa64 %zmm4, %zmm1{%k7}
    vmovdqa64 %zmm5, %zmm2{%k7}
    vpcmpeqq .Lc2(%rip){1to8}, %zmm11, %k7
    vmovdqu (\lo_off + 192)(%r14), %ymm3
    vinserti64x4 $1, (\hi_off + 192)(%r14), %zmm3, %zmm3
    vmovdqu (\lo_off + 224)(%r14), %ymm4
    vinserti64x4 $1, (\hi_off + 224)(%r14), %zmm4, %zmm4
    vmovdqu (\lo_off + 256)(%r14), %ymm5
    vinserti64x4 $1, (\hi_off + 256)(%r14), %zmm5, %zmm5
    vmovdqa64 %zmm3, %zmm0{%k7}
    vmovdqa64 %zmm4, %zmm1{%k7}
    vmovdqa64 %zmm5, %zmm2{%k7}
    vpcmpeqq .Lc3(%rip){1to8}, %zmm11, %k7
    vmovdqu (\lo_off + 288)(%r14), %ymm3
    vinserti64x4 $1, (\hi_off + 288)(%r14), %zmm3, %zmm3
    vmovdqu (\lo_off + 320)(%r14), %ymm4
    vinserti64x4 $1, (\hi_off + 320)(%r14), %zmm4, %zmm4
    vmovdqu (\lo_off + 352)(%r14), %ymm5
    vinserti64x4 $1, (\hi_off + 352)(%r14), %zmm5, %zmm5
    vmovdqa64 %zmm3, %zmm0{%k7}
    vmovdqa64 %zmm4, %zmm1{%k7}
    vmovdqa64 %zmm5, %zmm2{%k7}
    vpcmpeqq .Lc4(%rip){1to8}, %zmm11, %k7
    vmovdqu (\lo_off + 384)(%r14), %ymm3
    vinserti64x4 $1, (\hi_off + 384)(%r14), %zmm3, %zmm3
    vmovdqu (\lo_off + 416)(%r14), %ymm4
    vinserti64x4 $1, (\hi_off + 416)(%r14), %zmm4, %zmm4
    vmovdqu (\lo_off + 448)(%r14), %ymm5
    vinserti64x4 $1, (\hi_off + 448)(%r14), %zmm5, %zmm5
    vmovdqa64 %zmm3, %zmm0{%k7}
    vmovdqa64 %zmm4, %zmm1{%k7}
    vmovdqa64 %zmm5, %zmm2{%k7}
    vpcmpeqq .Lc5(%rip){1to8}, %zmm11, %k7
    vmovdqu (\lo_off + 480)(%r14), %ymm3
    vinserti64x4 $1, (\hi_off + 480)(%r14), %zmm3, %zmm3
    vmovdqu (\lo_off + 512)(%r14), %ymm4
    vinserti64x4 $1, (\hi_off + 512)(%r14), %zmm4, %zmm4
    vmovdqu (\lo_off + 544)(%r14), %ymm5
    vinserti64x4 $1, (\hi_off + 544)(%r14), %zmm5, %zmm5
    vmovdqa64 %zmm3, %zmm0{%k7}
    vmovdqa64 %zmm4, %zmm1{%k7}
    vmovdqa64 %zmm5, %zmm2{%k7}
    vpcmpeqq .Lc6(%rip){1to8}, %zmm11, %k7
    vmovdqu (\lo_off + 576)(%r14), %ymm3
    vinserti64x4 $1, (\hi_off + 576)(%r14), %zmm3, %zmm3
    vmovdqu (\lo_off + 608)(%r14), %ymm4
    vinserti64x4 $1, (\hi_off + 608)(%r14), %zmm4, %zmm4
    vmovdqu (\lo_off + 640)(%r14), %ymm5
    vinserti64x4 $1, (\hi_off + 640)(%r14), %zmm5, %zmm5
    vmovdqa64 %zmm3, %zmm0{%k7}
    vmovdqa64 %zmm4, %zmm1{%k7}
    vmovdqa64 %zmm5, %zmm2{%k7}
    vpcmpeqq .Lc7(%rip){1to8}, %zmm11, %k7
    vmovdqu (\lo_off + 672)(%r14), %ymm3
    vinserti64x4 $1, (\hi_off + 672)(%r14), %zmm3, %zmm3
    vmovdqu (\lo_off + 704)(%r14), %ymm4
    vinserti64x4 $1, (\hi_off + 704)(%r14), %zmm4, %zmm4
    vmovdqu (\lo_off + 736)(%r14), %ymm5
    vinserti64x4 $1, (\hi_off + 736)(%r14), %zmm5, %zmm5
    vmovdqa64 %zmm3, %zmm0{%k7}
    vmovdqa64 %zmm4, %zmm1{%k7}
    vmovdqa64 %zmm5, %zmm2{%k7}
.endm

.macro VCOMB_DIRECT_4X4 ck_lo, ck_hi, tbl_lo, tbl_hi
    shrxq   %rcx, \ck_lo(%rsp), %rax
    pextq   %r15, %rax, %rax
    movq    %rax, %r8
    shlq    $60, %r8
    sarq    $63, %r8
    notq    %r8
    xorq    %r8, %rax
    andl    $7, %eax
    leaq    (%rax, %rax, 2), %rax
    shlq    $5, %rax
    leaq    \tbl_lo(%r14, %rax), %rax
    shrxq   %rcx, \ck_hi(%rsp), %rdx
    pextq   %r15, %rdx, %rdx
    movq    %rdx, %r10
    shlq    $60, %r10
    sarq    $63, %r10
    notq    %r10
    xorq    %r10, %rdx
    andl    $7, %edx
    leaq    (%rdx, %rdx, 2), %rdx
    shlq    $5, %rdx
    leaq    \tbl_hi(%r14, %rdx), %rdx
    vmovdqu 0(%rax), %ymm0
    vinserti64x4 $1, 0(%rdx), %zmm0, %zmm0
    vmovdqu 32(%rax), %ymm1
    vinserti64x4 $1, 32(%rdx), %zmm1, %zmm1
    vmovdqu 64(%rax), %ymm2
    vinserti64x4 $1, 64(%rdx), %zmm2, %zmm2
    vpbroadcastq %r8, %ymm10
    vpbroadcastq %r10, %ymm12
    vinserti64x4 $1, %ymm12, %zmm10, %zmm10
    NIELS2_TO_CACHED
    Z8_EP_ADD_CACHED
.endm

FUNC_BEGIN(turkey_ed25519_comb4x4_mul_ct_ifma)
    SAVE_GPRS
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_WIN64_XMMS 0
    movq    %rcx, %rbx
    movq    %rdx, %r14
    movq    %r8, %rsi
#else
    movq    %rdi, %rbx
    movq    %rsi, %r14
    movq    %rdx, %rsi
#endif

    movq    0(%rsi), %r8
    movq    8(%rsi), %r9
    movq    16(%rsi), %r10
    movq    24(%rsi), %r11
    movq    %r8, %r12
    andl    $1, %r12d
    subq    $1, %r12
    shrdq   $1, %r9, %r8
    shrdq   $1, %r10, %r9
    shrdq   $1, %r11, %r10
    shrq    $1, %r11
    btsq    $63, %r11
    movabsq $0x0001000100010001, %r15

    movl    $0x11, %eax
    kmovw   %eax, %k1
    movl    $0x22, %eax
    kmovw   %eax, %k2
    movl    $0x33, %eax
    kmovw   %eax, %k3
    movl    $0x44, %eax
    kmovw   %eax, %k4
    movl    $0x55, %eax
    kmovw   %eax, %k5
    movl    $0x77, %eax
    kmovw   %eax, %k6
    /* sh = 15, pair 0: set acc straight from the affine-Niels entry with one FE_SQR. */
    movl    $15, %ecx
    COMB_DIGIT_PAIR %r8, %r10
    SEL_KBLEND 0, 1536
    NIELS2_TO_CACHED
    Z8_EP_FROM_CACHED_INIT
    jmp     .Lcomb_pair1

    .p2align 5
.Lcomb_loop:
    Z8_EP_DBL
    COMB_DIGIT_PAIR %r8, %r10
    SEL_KBLEND 0, 1536
    NIELS2_TO_CACHED
    Z8_EP_ADD_CACHED
.Lcomb_pair1:
    COMB_DIGIT_PAIR %r9, %r11
    SEL_KBLEND 768, 2304
    NIELS2_TO_CACHED
    Z8_EP_ADD_CACHED
    subl    $1, %ecx
    jns     .Lcomb_loop

    Z8_EP_TO_CACHED
    vshufi64x2 $0x4E, %zmm5, %zmm5, %zmm5
    vshufi64x2 $0x4E, %zmm6, %zmm6, %zmm6
    vshufi64x2 $0x4E, %zmm7, %zmm7, %zmm7
    vshufi64x2 $0x4E, %zmm8, %zmm8, %zmm8
    vshufi64x2 $0x4E, %zmm9, %zmm9, %zmm9
    Z8_EP_ADD_CACHED

    vpbroadcastq %r12, %zmm11
    vpmovq2m %zmm11, %k7
    vpbroadcastq .Lc1(%rip), %zmm0{%k1}{z}
    vmovdqa64 %zmm0, %zmm1
    vpxor   %xmm2, %xmm2, %xmm2
    vbroadcasti64x4 3072(%r14), %zmm3
    vbroadcasti64x4 3104(%r14), %zmm4
    vbroadcasti64x4 3136(%r14), %zmm5
    vmovdqa64 %zmm3, %zmm0{%k7}
    vmovdqa64 %zmm4, %zmm1{%k7}
    vmovdqa64 %zmm5, %zmm2{%k7}
    vpternlogq $0xFF, %zmm10, %zmm10, %zmm10
    NIELS2_TO_CACHED
    Z8_EP_ADD_CACHED

    Z8_CANONICALIZE %zmm27, %zmm28, %zmm29, %zmm30, %zmm31, %zmm0, %zmm1, %zmm2, %zmm3
    vpsllq  $51, %ymm28, %ymm0
    vporq   %ymm27, %ymm0, %ymm0
    vpsrlq  $13, %ymm28, %ymm1
    vpsllq  $38, %ymm29, %ymm27
    vporq   %ymm27, %ymm1, %ymm1
    vpsrlq  $26, %ymm29, %ymm2
    vpsllq  $25, %ymm30, %ymm27
    vporq   %ymm27, %ymm2, %ymm2
    vpsrlq  $39, %ymm30, %ymm3
    vpsllq  $12, %ymm31, %ymm27
    vporq   %ymm27, %ymm3, %ymm3
    vpunpcklqdq %ymm1, %ymm0, %ymm10
    vpunpckhqdq %ymm1, %ymm0, %ymm11
    vpunpcklqdq %ymm3, %ymm2, %ymm12
    vpunpckhqdq %ymm3, %ymm2, %ymm13
    vperm2i128  $0x20, %ymm12, %ymm10, %ymm0
    vperm2i128  $0x20, %ymm13, %ymm11, %ymm1
    vperm2i128  $0x31, %ymm12, %ymm10, %ymm2
    vmovdqu64   %ymm0, 0(%rbx)
    vmovdqu64   %ymm1, 32(%rbx)
    vmovdqu64   %ymm2, 64(%rbx)
    xorl    %r8d, %r8d
    xorl    %r9d, %r9d
    xorl    %r10d, %r10d
    xorl    %r11d, %r11d
    xorl    %r12d, %r12d
    RESTORE_WIPE_WIN64_XMMS 0
#if ABI_WIN64
    addq    $168, %rsp
#endif
    vzeroupper
    RESTORE_GPRS
    ret
FUNC_END(turkey_ed25519_comb4x4_mul_ct_ifma)

.macro VCOMB_LOAD_BASE8X2
    shrxq   %rcx, 32(%rsp), %rax
    pextq   %r15, %rax, %rax
    shrxq   %rcx, 40(%rsp), %rdx
    pextq   %r15, %rdx, %rdx
    movq    %rdx, %r8
    shlq    $(60), %r8
    sarq    $(63), %r8
    notq    %r8
    shlq    $(4), %rdx
    orq     %rdx, %rax
    xorq    %r8, %rax
    andl    $(0x7F), %eax
    leaq    (%rax, %rax, 2), %rax
    shlq    $(5), %rax
    addq    %r13, %rax
    shrxq   %rcx, 48(%rsp), %rdx
    pextq   %r15, %rdx, %rdx
    shrxq   %rcx, 56(%rsp), %r9
    pextq   %r15, %r9, %r9
    movq    %r9, %r10
    shlq    $(60), %r10
    sarq    $(63), %r10
    notq    %r10
    shlq    $(4), %r9
    orq     %r9, %rdx
    xorq    %r10, %rdx
    andl    $(0x7F), %edx
    leaq    (%rdx, %rdx, 2), %rdx
    shlq    $(5), %rdx
    leaq    12288(%r13, %rdx), %rdx
    vmovdqu 0(%rax), %ymm0
    vinserti64x4 $(1), 0(%rdx), %zmm0, %zmm0
    vmovdqu 32(%rax), %ymm1
    vinserti64x4 $(1), 32(%rdx), %zmm1, %zmm1
    vmovdqu 64(%rax), %ymm2
    vinserti64x4 $(1), 64(%rdx), %zmm2, %zmm2
    vpbroadcastq %r8, %ymm10
    vpbroadcastq %r10, %ymm12
    vinserti64x4 $(1), %ymm12, %zmm10, %zmm10
    NIELS2_TO_CACHED
.endm

FUNC_BEGIN(turkey_ed25519_verify_comb_double_mul_ifma)
    SAVE_GPRS
#if ABI_WIN64
    subq    $232, %rsp
    SAVE_WIN64_XMMS 64
    movq    %rcx, %rbx
    movq    %rdx, %r14
    movq    %r8, %r13
    movq    %r9, %r12
    movq    336(%rsp), %rsi
    movq    344(%rsp), %rdi
#else
    subq    $72, %rsp
    movq    %rdi, %rbx
    movq    %rsi, %r14
    movq    %rdx, %r13
    movq    %rcx, %r12
    movq    %r8, %rsi
    movq    %r9, %rdi
#endif

    movq    0(%rsi), %r8
    movq    8(%rsi), %r9
    movq    16(%rsi), %r10
    movq    24(%rsi), %r11
    movl    %r8d, %ebp
    andl    $1, %ebp
    xorl    $1, %ebp
    shrdq   $1, %r9, %r8
    movq    %r8, 0(%rsp)
    shrdq   $1, %r10, %r9
    movq    %r9, 8(%rsp)
    shrdq   $1, %r11, %r10
    movq    %r10, 16(%rsp)
    shrq    $1, %r11
    btsq    $63, %r11
    movq    %r11, 24(%rsp)

    movq    0(%rdi), %r8
    movq    8(%rdi), %r9
    movq    16(%rdi), %r10
    movq    24(%rdi), %r11
    movl    %r8d, %eax
    andl    $1, %eax
    xorl    $1, %eax
    shll    $1, %eax
    orl     %eax, %ebp
    shrdq   $1, %r9, %r8
    movq    %r8, 32(%rsp)
    shrdq   $1, %r10, %r9
    movq    %r9, 40(%rsp)
    shrdq   $1, %r11, %r10
    movq    %r10, 48(%rsp)
    shrq    $1, %r11
    btsq    $63, %r11
    movq    %r11, 56(%rsp)
    movabsq $0x0001000100010001, %r15

    movl    $0x11, %eax
    kmovw   %eax, %k1
    movl    $0x22, %eax
    kmovw   %eax, %k2
    movl    $0x33, %eax
    kmovw   %eax, %k3
    movl    $0x44, %eax
    kmovw   %eax, %k4
    movl    $0x55, %eax
    kmovw   %eax, %k5
    movl    $0x77, %eax
    kmovw   %eax, %k6
    movl    $15, %ecx
    VCOMB_LOAD_BASE8X2
    Z8_EP_FROM_CACHED_INIT
    jmp     .Lvcomb_pair1
    .p2align 5
.Lvcomb_loop:
    Z8_EP_DBL
    VCOMB_LOAD_BASE8X2
    Z8_EP_ADD_CACHED
.Lvcomb_pair1:
    VCOMB_DIRECT_4X4 0, 16, 0, 1536
    VCOMB_DIRECT_4X4 8, 24, 768, 2304
    subl    $1, %ecx
    jns     .Lvcomb_loop

    testl   %ebp, %ebp
    jz      .Lvcomb_fold
    vpbroadcastq .Lc1(%rip), %zmm0{%k1}{z}
    vmovdqa64 %zmm0, %zmm1
    vpxor   %xmm2, %xmm2, %xmm2
    testl   $2, %ebp
    jz      .Lvcomb_chk_keven
    vinserti64x4 $0, 0(%r12), %zmm0, %zmm0
    vinserti64x4 $0, 32(%r12), %zmm1, %zmm1
    vinserti64x4 $0, 64(%r12), %zmm2, %zmm2
.Lvcomb_chk_keven:
    testl   $1, %ebp
    jz      .Lvcomb_do_adj
    vinserti64x4 $1, 3072(%r14), %zmm0, %zmm0
    vinserti64x4 $1, 3104(%r14), %zmm1, %zmm1
    vinserti64x4 $1, 3136(%r14), %zmm2, %zmm2
.Lvcomb_do_adj:
    vpternlogq $0xFF, %zmm10, %zmm10, %zmm10
    NIELS2_TO_CACHED
    Z8_EP_ADD_CACHED
.Lvcomb_fold:
    Z8_EP_TO_CACHED
    vshufi64x2 $0x4E, %zmm5, %zmm5, %zmm5
    vshufi64x2 $0x4E, %zmm6, %zmm6, %zmm6
    vshufi64x2 $0x4E, %zmm7, %zmm7, %zmm7
    vshufi64x2 $0x4E, %zmm8, %zmm8, %zmm8
    vshufi64x2 $0x4E, %zmm9, %zmm9, %zmm9
    Z8_EP_ADD_CACHED
    Z8_CANONICALIZE %zmm27, %zmm28, %zmm29, %zmm30, %zmm31, %zmm0, %zmm1, %zmm2, %zmm3
    vpsllq  $51, %ymm28, %ymm0
    vporq   %ymm27, %ymm0, %ymm0
    vpsrlq  $13, %ymm28, %ymm1
    vpsllq  $38, %ymm29, %ymm27
    vporq   %ymm27, %ymm1, %ymm1
    vpsrlq  $26, %ymm29, %ymm2
    vpsllq  $25, %ymm30, %ymm27
    vporq   %ymm27, %ymm2, %ymm2
    vpsrlq  $39, %ymm30, %ymm3
    vpsllq  $12, %ymm31, %ymm27
    vporq   %ymm27, %ymm3, %ymm3
    vpunpcklqdq %ymm1, %ymm0, %ymm10
    vpunpckhqdq %ymm1, %ymm0, %ymm11
    vpunpcklqdq %ymm3, %ymm2, %ymm12
    vpunpckhqdq %ymm3, %ymm2, %ymm13
    vperm2i128  $0x20, %ymm12, %ymm10, %ymm0
    vperm2i128  $0x20, %ymm13, %ymm11, %ymm1
    vperm2i128  $0x31, %ymm12, %ymm10, %ymm2
    vmovdqu64   %ymm0, 0(%rbx)
    vmovdqu64   %ymm1, 32(%rbx)
    vmovdqu64   %ymm2, 64(%rbx)
    vpxor   %xmm0, %xmm0, %xmm0
    vmovdqu64 %zmm0, 0(%rsp)
    RESTORE_WIPE_WIN64_XMMS 64
#if ABI_WIN64
    addq    $232, %rsp
#else
    addq    $72, %rsp
#endif
    vzeroupper
    RESTORE_GPRS
    ret
FUNC_END(turkey_ed25519_verify_comb_double_mul_ifma)

NOTE_GNU_STACK
