/*
 * curve25519_ifma_1way.S - X25519 ladder and Ed25519 Straus double-scalar verification with
 * AVX-512VL + IFMA, one field element per YMM lane (MIT OR Apache-2.0).
 *
 * No secrets are written to the stack.
 *
 * Register map (turkey_x25519_ladder_1way_ifma):
 *   %ymm0..4   : xz = [x2, z2, x3, z3] across loop; l2 / l3 inside step
 *   %ymm5..21  : Y4_FE_SQR / Y4_FE_MUL working registers
 *   %ymm22..26 : p1 = [AA, BB, CB, DA], overwritten with r3 before the round 2 square
 *   %ymm27..31 : one_x1 = [0, 0, 1, x1], fixed for all 255 bits
 *   %r8..%r11  : clamped scalar kw[0..3]; %r12: prev_swap; %ecx: bit 254..0
 *
 * Register map (turkey_ed25519_double_mul_straus_ifma):
 *   %ymm27..31 : extended accumulator acc = [X, Y, Z, T]
 *   %ymm0..26  : in-lane ep4_dbl / ep4_add_cached / fe4_mul / fe4_sqr registers
 *   %k1..%k6   : fixed lane masks 0x11, 0x22, 0x33, 0x44, 0x55, 0x77; %k7 temp
 *   stack      : a_tbl[8] (1280 B, public odd multiples of -A, wiped before return)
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
.La24:
    .quad 121665
    .p2align 5
.Lx_idx:
    .quad 0, 0, 2, 2
.Lz_idx:
    .quad 1, 1, 3, 3
.Lxz_idx:
    .quad 0, 1, 2, 3
.Lodd_mask:
    .quad 0, -1, 0, -1
.Lodd_p4_0:
    .quad 0, 0x001fffffffffffb5, 0, 0x001fffffffffffb5
.Lodd_p4_1:
    .quad 0, 0x001ffffffffffffd, 0, 0x001ffffffffffffd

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

.macro Y4_FE_MUL o0, o1, o2, o3, o4
    vpxor   %xmm14, %xmm14, %xmm14
    vpmadd52luq %ymm9, %ymm0, %ymm14
    vpxord  %xmm19, %xmm19, %xmm19
    vpmadd52huq %ymm9, %ymm0, %ymm19
    vpxord  %xmm24, %xmm24, %xmm24
    vpmadd52luq %ymm9, %ymm1, %ymm24
    vpxord  %xmm20, %xmm20, %xmm20
    vpmadd52huq %ymm9, %ymm1, %ymm20
    vpxor   %xmm13, %xmm13, %xmm13
    vpmadd52luq %ymm8, %ymm0, %ymm13
    vpxord  %xmm18, %xmm18, %xmm18
    vpmadd52huq %ymm8, %ymm0, %ymm18
    vpmadd52luq %ymm8, %ymm1, %ymm14
    vpmadd52huq %ymm8, %ymm1, %ymm19
    vpmadd52luq %ymm8, %ymm2, %ymm24
    vpmadd52huq %ymm8, %ymm2, %ymm20
    vpmadd52luq %ymm7, %ymm1, %ymm13
    vpmadd52huq %ymm7, %ymm1, %ymm18
    vpxor   %xmm12, %xmm12, %xmm12
    vpmadd52luq %ymm7, %ymm0, %ymm12
    vpxord  %xmm17, %xmm17, %xmm17
    vpmadd52huq %ymm7, %ymm0, %ymm17
    vpxor   %xmm15, %xmm15, %xmm15
    vpmadd52huq %ymm5, %ymm0, %ymm15
    vpmadd52luq %ymm7, %ymm2, %ymm14
    vpmadd52huq %ymm7, %ymm2, %ymm19
    vpmadd52luq %ymm7, %ymm3, %ymm24
    vpmadd52huq %ymm7, %ymm3, %ymm20
    vpmadd52luq %ymm6, %ymm2, %ymm13
    vpmadd52huq %ymm6, %ymm2, %ymm18
    vpmadd52luq %ymm6, %ymm1, %ymm12
    vpmadd52huq %ymm6, %ymm1, %ymm17
    vpxord  %xmm25, %xmm25, %xmm25
    vpmadd52luq %ymm9, %ymm2, %ymm25
    vpxord  %xmm21, %xmm21, %xmm21
    vpmadd52huq %ymm9, %ymm2, %ymm21
    vpmadd52luq %ymm6, %ymm3, %ymm14
    vpmadd52huq %ymm6, %ymm3, %ymm19
    vpmadd52luq %ymm6, %ymm4, %ymm24
    vpmadd52huq %ymm6, %ymm4, %ymm20
    vpmadd52luq %ymm5, %ymm3, %ymm13
    vpmadd52huq %ymm5, %ymm3, %ymm18
    vpmadd52luq %ymm5, %ymm2, %ymm12
    vpmadd52huq %ymm5, %ymm2, %ymm17
    vpmadd52luq %ymm8, %ymm3, %ymm25
    vpmadd52huq %ymm8, %ymm3, %ymm21
    vpaddq  %ymm15, %ymm15, %ymm11
    vpmadd52luq %ymm6, %ymm0, %ymm11
    vpxord  %xmm16, %xmm16, %xmm16
    vpmadd52huq %ymm6, %ymm0, %ymm16
    vpmadd52luq %ymm5, %ymm4, %ymm14
    vpmadd52huq %ymm5, %ymm4, %ymm19
    vpmadd52luq %ymm7, %ymm4, %ymm25
    vpmadd52huq %ymm7, %ymm4, %ymm21
    vpmadd52luq %ymm5, %ymm1, %ymm11
    vpmadd52huq %ymm5, %ymm1, %ymm16
    vpxord  %xmm26, %xmm26, %xmm26
    vpmadd52luq %ymm9, %ymm3, %ymm26
    vpxord  %xmm22, %xmm22, %xmm22
    vpmadd52huq %ymm9, %ymm3, %ymm22
    vpaddq  %ymm19, %ymm19, %ymm19
    vpaddq  %ymm24, %ymm19, %ymm19
    vpmullq .Lc19(%rip){1to4}, %ymm19, %ymm10
    vpaddq  %ymm20, %ymm20, %ymm20
    vpaddq  %ymm25, %ymm20, %ymm20
    vpmullq .Lc19(%rip){1to4}, %ymm20, %ymm20
    vpaddq  %ymm20, %ymm11, %ymm11
    vpmadd52luq %ymm8, %ymm4, %ymm26
    vpmadd52huq %ymm8, %ymm4, %ymm22
    vpxord  %xmm23, %xmm23, %xmm23
    vpmadd52huq %ymm9, %ymm4, %ymm23
    vpmadd52luq %ymm5, %ymm0, %ymm10
    vpaddq  %ymm21, %ymm21, %ymm21
    vpaddq  %ymm26, %ymm21, %ymm21
    vpmullq .Lc19(%rip){1to4}, %ymm21, %ymm21
    vpaddq  %ymm16, %ymm16, %ymm16
    vpaddq  %ymm21, %ymm16, %ymm16
    vpaddq  %ymm16, %ymm12, %ymm12
    vpaddq  %ymm22, %ymm22, %ymm22
    vpmadd52luq %ymm9, %ymm4, %ymm22
    vpmullq .Lc19(%rip){1to4}, %ymm22, %ymm22
    vpaddq  %ymm17, %ymm17, %ymm17
    vpaddq  %ymm22, %ymm17, %ymm17
    vpaddq  %ymm17, %ymm13, %ymm13
    vpmullq .Lc38(%rip){1to4}, %ymm23, %ymm23
    vpaddq  %ymm18, %ymm18, %ymm18
    vpaddq  %ymm23, %ymm18, %ymm18
    vpaddq  %ymm18, %ymm14, %ymm14
    vpsrlq  $51, %ymm10, %ymm15
    vpandq  .Lmask51(%rip){1to4}, %ymm10, \o0
    vpsrlq  $51, %ymm11, %ymm16
    vpandq  .Lmask51(%rip){1to4}, %ymm11, \o1
    vpsrlq  $51, %ymm12, %ymm17
    vpandq  .Lmask51(%rip){1to4}, %ymm12, \o2
    vpsrlq  $51, %ymm13, %ymm18
    vpandq  .Lmask51(%rip){1to4}, %ymm13, \o3
    vpsrlq  $51, %ymm14, %ymm19
    vpandq  .Lmask51(%rip){1to4}, %ymm14, \o4
    vpmadd52luq .Lc19(%rip){1to4}, %ymm19, \o0
    vpaddq  %ymm15, \o1, \o1
    vpaddq  %ymm16, \o2, \o2
    vpaddq  %ymm17, \o3, \o3
    vpaddq  %ymm18, \o4, \o4
.endm

.macro Y4_FE_SQR o0, o1, o2, o3, o4
    vpxor   %xmm9, %xmm9, %xmm9
    vpmadd52luq %ymm4, %ymm0, %ymm9
    vpxor   %xmm14, %xmm14, %xmm14
    vpmadd52huq %ymm4, %ymm0, %ymm14
    vpxor   %xmm8, %xmm8, %xmm8
    vpmadd52luq %ymm3, %ymm0, %ymm8
    vpxor   %xmm13, %xmm13, %xmm13
    vpmadd52huq %ymm3, %ymm0, %ymm13
    vpxord  %xmm19, %xmm19, %xmm19
    vpmadd52luq %ymm4, %ymm1, %ymm19
    vpxor   %xmm15, %xmm15, %xmm15
    vpmadd52huq %ymm4, %ymm1, %ymm15
    vpxor   %xmm7, %xmm7, %xmm7
    vpmadd52luq %ymm2, %ymm0, %ymm7
    vpxor   %xmm12, %xmm12, %xmm12
    vpmadd52huq %ymm2, %ymm0, %ymm12
    vpxord  %xmm20, %xmm20, %xmm20
    vpmadd52luq %ymm4, %ymm2, %ymm20
    vpxord  %xmm16, %xmm16, %xmm16
    vpmadd52huq %ymm4, %ymm2, %ymm16
    vpxor   %xmm6, %xmm6, %xmm6
    vpmadd52luq %ymm1, %ymm0, %ymm6
    vpxor   %xmm11, %xmm11, %xmm11
    vpmadd52huq %ymm1, %ymm0, %ymm11
    vpxord  %xmm21, %xmm21, %xmm21
    vpmadd52luq %ymm4, %ymm3, %ymm21
    vpxord  %xmm17, %xmm17, %xmm17
    vpmadd52huq %ymm4, %ymm3, %ymm17
    vpxor   %xmm10, %xmm10, %xmm10
    vpmadd52huq %ymm0, %ymm0, %ymm10
    vpxord  %xmm18, %xmm18, %xmm18
    vpmadd52huq %ymm4, %ymm4, %ymm18
    vpmadd52luq %ymm3, %ymm1, %ymm9
    vpmadd52huq %ymm3, %ymm1, %ymm14
    vpmadd52luq %ymm2, %ymm1, %ymm8
    vpmadd52huq %ymm2, %ymm1, %ymm13
    vpmadd52luq %ymm3, %ymm2, %ymm19
    vpmadd52huq %ymm3, %ymm2, %ymm15
    vpaddq  %ymm7, %ymm7, %ymm7
    vpaddq  %ymm12, %ymm12, %ymm12
    vpaddq  %ymm20, %ymm20, %ymm20
    vpaddq  %ymm16, %ymm16, %ymm16
    vpsllq  $2, %ymm17, %ymm17
    vpmadd52luq %ymm4, %ymm4, %ymm17
    vpmullq .Lc38(%rip){1to4}, %ymm18, %ymm18
    vpmadd52luq %ymm1, %ymm1, %ymm7
    vpmadd52huq %ymm1, %ymm1, %ymm12
    vpmadd52luq %ymm3, %ymm3, %ymm20
    vpmadd52huq %ymm3, %ymm3, %ymm16
    vpaddq  %ymm9, %ymm9, %ymm9
    vpaddq  %ymm14, %ymm14, %ymm14
    vpmullq .Lc19(%rip){1to4}, %ymm17, %ymm17
    vpmadd52luq %ymm2, %ymm2, %ymm9
    vpmadd52huq %ymm2, %ymm2, %ymm14
    vpaddq  %ymm19, %ymm14, %ymm14
    vpmullq .Lc38(%rip){1to4}, %ymm14, %ymm5
    vpmadd52luq %ymm0, %ymm0, %ymm5
    vpaddq  %ymm6, %ymm10, %ymm6
    vpaddq  %ymm6, %ymm6, %ymm6
    vpsllq  $2, %ymm15, %ymm15
    vpaddq  %ymm20, %ymm15, %ymm15
    vpmullq .Lc19(%rip){1to4}, %ymm15, %ymm15
    vpaddq  %ymm15, %ymm6, %ymm6
    vpsllq  $2, %ymm11, %ymm11
    vpaddq  %ymm21, %ymm16, %ymm16
    vpmullq .Lc38(%rip){1to4}, %ymm16, %ymm16
    vpaddq  %ymm11, %ymm16, %ymm16
    vpaddq  %ymm16, %ymm7, %ymm7
    vpaddq  %ymm8, %ymm12, %ymm8
    vpaddq  %ymm8, %ymm8, %ymm8
    vpaddq  %ymm17, %ymm8, %ymm8
    vpsllq  $2, %ymm13, %ymm13
    vpaddq  %ymm18, %ymm13, %ymm13
    vpaddq  %ymm13, %ymm9, %ymm9
    vpsrlq  $51, %ymm5, %ymm10
    vpandq  .Lmask51(%rip){1to4}, %ymm5, \o0
    vpsrlq  $51, %ymm6, %ymm11
    vpandq  .Lmask51(%rip){1to4}, %ymm6, \o1
    vpsrlq  $51, %ymm7, %ymm12
    vpandq  .Lmask51(%rip){1to4}, %ymm7, \o2
    vpsrlq  $51, %ymm8, %ymm13
    vpandq  .Lmask51(%rip){1to4}, %ymm8, \o3
    vpsrlq  $51, %ymm9, %ymm14
    vpandq  .Lmask51(%rip){1to4}, %ymm9, \o4
    vpmadd52luq .Lc19(%rip){1to4}, %ymm14, \o0
    vpaddq  %ymm10, \o1, \o1
    vpaddq  %ymm11, \o2, \o2
    vpaddq  %ymm12, \o3, \o3
    vpaddq  %ymm13, \o4, \o4
.endm

.macro Y4_EP_DBL
    knotb   %k6, %k7
    vpshufd $(0x4E), %ymm27, %ymm5
    vpaddq  %ymm27, %ymm5, %ymm5
    vmovdqa64 %ymm27, %ymm0
    vpermq  $(0x00), %ymm5, %ymm0{%k7}
    vpshufd $(0x4E), %ymm28, %ymm6
    vpaddq  %ymm28, %ymm6, %ymm6
    vmovdqa64 %ymm28, %ymm1
    vpermq  $(0x00), %ymm6, %ymm1{%k7}
    vpshufd $(0x4E), %ymm29, %ymm7
    vpaddq  %ymm29, %ymm7, %ymm7
    vmovdqa64 %ymm29, %ymm2
    vpermq  $(0x00), %ymm7, %ymm2{%k7}
    vpshufd $(0x4E), %ymm30, %ymm8
    vpaddq  %ymm30, %ymm8, %ymm8
    vmovdqa64 %ymm30, %ymm3
    vpermq  $(0x00), %ymm8, %ymm3{%k7}
    vpshufd $(0x4E), %ymm31, %ymm9
    vpaddq  %ymm31, %ymm9, %ymm9
    vmovdqa64 %ymm31, %ymm4
    vpermq  $(0x00), %ymm9, %ymm4{%k7}
    vpsrlq  $(51), %ymm0, %ymm5
    vpandq  .Lmask51(%rip){1to4}, %ymm0, %ymm0
    vpsrlq  $(51), %ymm1, %ymm6
    vpandq  .Lmask51(%rip){1to4}, %ymm1, %ymm1
    vpsrlq  $(51), %ymm2, %ymm7
    vpandq  .Lmask51(%rip){1to4}, %ymm2, %ymm2
    vpsrlq  $(51), %ymm3, %ymm8
    vpandq  .Lmask51(%rip){1to4}, %ymm3, %ymm3
    vpsrlq  $(51), %ymm4, %ymm9
    vpandq  .Lmask51(%rip){1to4}, %ymm4, %ymm4
    vpmadd52luq .Lc19(%rip){1to4}, %ymm9, %ymm0
    vpaddq  %ymm5, %ymm1, %ymm1
    vpaddq  %ymm6, %ymm2, %ymm2
    vpaddq  %ymm7, %ymm3, %ymm3
    vpaddq  %ymm8, %ymm4, %ymm4
    Y4_FE_SQR %ymm0, %ymm1, %ymm2, %ymm3, %ymm4
    knotb   %k2, %k7
    knotb   %k2, %k7
    vpermq  $(0x00), %ymm0, %ymm10
    vpermq  $(0x55), %ymm0, %ymm15
    vmovdqa64 %ymm0, %ymm5
    vpaddq  %ymm0, %ymm0, %ymm5{%k4}
    vmovdqa64 %ymm15, %ymm5{%k3}
    vpaddq  .Lp4_0(%rip){1to4}, %ymm5, %ymm5{%k7}
    vpermq  $(0x00), %ymm1, %ymm11
    vpermq  $(0x55), %ymm1, %ymm16
    vmovdqa64 %ymm1, %ymm6
    vpaddq  %ymm1, %ymm1, %ymm6{%k4}
    vmovdqa64 %ymm16, %ymm6{%k3}
    vpaddq  .Lp4_1(%rip){1to4}, %ymm6, %ymm6{%k7}
    vpermq  $(0x00), %ymm2, %ymm12
    vpermq  $(0x55), %ymm2, %ymm17
    vmovdqa64 %ymm2, %ymm7
    vpaddq  %ymm2, %ymm2, %ymm7{%k4}
    vmovdqa64 %ymm17, %ymm7{%k3}
    vpaddq  .Lp4_1(%rip){1to4}, %ymm7, %ymm7{%k7}
    vpermq  $(0x00), %ymm3, %ymm13
    vpermq  $(0x55), %ymm3, %ymm18
    vmovdqa64 %ymm3, %ymm8
    vpaddq  %ymm3, %ymm3, %ymm8{%k4}
    vmovdqa64 %ymm18, %ymm8{%k3}
    vpaddq  .Lp4_1(%rip){1to4}, %ymm8, %ymm8{%k7}
    vpermq  $(0x00), %ymm4, %ymm14
    vpermq  $(0x55), %ymm4, %ymm19
    vmovdqa64 %ymm4, %ymm9
    vpaddq  %ymm4, %ymm4, %ymm9{%k4}
    vmovdqa64 %ymm19, %ymm9{%k3}
    vpaddq  .Lp4_1(%rip){1to4}, %ymm9, %ymm9{%k7}
    korb    %k2, %k4, %k7
    vpaddq  %ymm10, %ymm5, %ymm5{%k7}
    vpaddq  %ymm11, %ymm6, %ymm6{%k7}
    vpaddq  %ymm12, %ymm7, %ymm7{%k7}
    vpaddq  %ymm13, %ymm8, %ymm8{%k7}
    vpaddq  %ymm14, %ymm9, %ymm9{%k7}
    knotb   %k3, %k7
    vpsubq  %ymm15, %ymm5, %ymm5{%k7}
    vpsubq  %ymm16, %ymm6, %ymm6{%k7}
    vpsubq  %ymm17, %ymm7, %ymm7{%k7}
    vpsubq  %ymm18, %ymm8, %ymm8{%k7}
    vpsubq  %ymm19, %ymm9, %ymm9{%k7}
    knotb   %k6, %k7
    korb    %k1, %k7, %k7
    vpsubq  %ymm10, %ymm5, %ymm5{%k7}
    vpsubq  %ymm11, %ymm6, %ymm6{%k7}
    vpsubq  %ymm12, %ymm7, %ymm7{%k7}
    vpsubq  %ymm13, %ymm8, %ymm8{%k7}
    vpsubq  %ymm14, %ymm9, %ymm9{%k7}
    vpsrlq  $(51), %ymm5, %ymm0
    vpandq  .Lmask51(%rip){1to4}, %ymm5, %ymm10
    vpsrlq  $(51), %ymm6, %ymm1
    vpandq  .Lmask51(%rip){1to4}, %ymm6, %ymm11
    vpsrlq  $(51), %ymm7, %ymm2
    vpandq  .Lmask51(%rip){1to4}, %ymm7, %ymm12
    vpsrlq  $(51), %ymm8, %ymm3
    vpandq  .Lmask51(%rip){1to4}, %ymm8, %ymm13
    vpsrlq  $(51), %ymm9, %ymm4
    vpandq  .Lmask51(%rip){1to4}, %ymm9, %ymm14
    vpmadd52luq .Lc19(%rip){1to4}, %ymm4, %ymm10
    vpaddq  %ymm0, %ymm11, %ymm11
    vpaddq  %ymm1, %ymm12, %ymm12
    vpaddq  %ymm2, %ymm13, %ymm13
    vpaddq  %ymm3, %ymm14, %ymm14
    vpermq  $(0xE3), %ymm10, %ymm0
    vpermq  $(0x46), %ymm10, %ymm5
    vpermq  $(0xE3), %ymm11, %ymm1
    vpermq  $(0x46), %ymm11, %ymm6
    vpermq  $(0xE3), %ymm12, %ymm2
    vpermq  $(0x46), %ymm12, %ymm7
    vpermq  $(0xE3), %ymm13, %ymm3
    vpermq  $(0x46), %ymm13, %ymm8
    vpermq  $(0xE3), %ymm14, %ymm4
    vpermq  $(0x46), %ymm14, %ymm9
    Y4_FE_MUL %ymm27, %ymm28, %ymm29, %ymm30, %ymm31
.endm

.macro Y4_EP_DIFF_SUM
    vpshufd $(0x4E), %ymm27, %ymm0
    vpaddq  %ymm27, %ymm0, %ymm10
    vmovdqa64 %ymm10, %ymm0{%k2}
    vpaddq  .Lp4_0(%rip){1to4}, %ymm0, %ymm0{%k1}
    vpsubq  %ymm27, %ymm0, %ymm0{%k1}
    vpshufd $(0x4E), %ymm28, %ymm1
    vpaddq  %ymm28, %ymm1, %ymm11
    vmovdqa64 %ymm11, %ymm1{%k2}
    vpaddq  .Lp4_1(%rip){1to4}, %ymm1, %ymm1{%k1}
    vpsubq  %ymm28, %ymm1, %ymm1{%k1}
    vpshufd $(0x4E), %ymm29, %ymm2
    vpaddq  %ymm29, %ymm2, %ymm12
    vmovdqa64 %ymm12, %ymm2{%k2}
    vpaddq  .Lp4_1(%rip){1to4}, %ymm2, %ymm2{%k1}
    vpsubq  %ymm29, %ymm2, %ymm2{%k1}
    vpshufd $(0x4E), %ymm30, %ymm3
    vpaddq  %ymm30, %ymm3, %ymm13
    vmovdqa64 %ymm13, %ymm3{%k2}
    vpaddq  .Lp4_1(%rip){1to4}, %ymm3, %ymm3{%k1}
    vpsubq  %ymm30, %ymm3, %ymm3{%k1}
    vpshufd $(0x4E), %ymm31, %ymm4
    vpaddq  %ymm31, %ymm4, %ymm14
    vmovdqa64 %ymm14, %ymm4{%k2}
    vpaddq  .Lp4_1(%rip){1to4}, %ymm4, %ymm4{%k1}
    vpsubq  %ymm31, %ymm4, %ymm4{%k1}
    vpsrlq  $(51), %ymm0, %ymm10
    vpandq  .Lmask51(%rip){1to4}, %ymm0, %ymm0
    vpsrlq  $(51), %ymm1, %ymm11
    vpandq  .Lmask51(%rip){1to4}, %ymm1, %ymm1
    vpsrlq  $(51), %ymm2, %ymm12
    vpandq  .Lmask51(%rip){1to4}, %ymm2, %ymm2
    vpsrlq  $(51), %ymm3, %ymm13
    vpandq  .Lmask51(%rip){1to4}, %ymm3, %ymm3
    vpsrlq  $(51), %ymm4, %ymm14
    vpandq  .Lmask51(%rip){1to4}, %ymm4, %ymm4
    vpmadd52luq .Lc19(%rip){1to4}, %ymm14, %ymm0
    vpaddq  %ymm10, %ymm1, %ymm1
    vpaddq  %ymm11, %ymm2, %ymm2
    vpaddq  %ymm12, %ymm3, %ymm3
    vpaddq  %ymm13, %ymm4, %ymm4
.endm

.macro Y4_EP_ADD_CACHED
    Y4_EP_DIFF_SUM
    Y4_FE_MUL %ymm0, %ymm1, %ymm2, %ymm3, %ymm4
    vpshufd $(0x4E), %ymm0, %ymm5
    vpaddq  %ymm0, %ymm5, %ymm10
    vpaddq  .Lp4_0(%rip){1to4}, %ymm5, %ymm5{%k5}
    vpsubq  %ymm0, %ymm5, %ymm5{%k5}
    vmovdqa64 %ymm5, %ymm10{%k5}
    vpshufd $(0x4E), %ymm1, %ymm6
    vpaddq  %ymm1, %ymm6, %ymm11
    vpaddq  .Lp4_1(%rip){1to4}, %ymm6, %ymm6{%k5}
    vpsubq  %ymm1, %ymm6, %ymm6{%k5}
    vmovdqa64 %ymm6, %ymm11{%k5}
    vpshufd $(0x4E), %ymm2, %ymm7
    vpaddq  %ymm2, %ymm7, %ymm12
    vpaddq  .Lp4_1(%rip){1to4}, %ymm7, %ymm7{%k5}
    vpsubq  %ymm2, %ymm7, %ymm7{%k5}
    vmovdqa64 %ymm7, %ymm12{%k5}
    vpshufd $(0x4E), %ymm3, %ymm8
    vpaddq  %ymm3, %ymm8, %ymm13
    vpaddq  .Lp4_1(%rip){1to4}, %ymm8, %ymm8{%k5}
    vpsubq  %ymm3, %ymm8, %ymm8{%k5}
    vmovdqa64 %ymm8, %ymm13{%k5}
    vpshufd $(0x4E), %ymm4, %ymm9
    vpaddq  %ymm4, %ymm9, %ymm14
    vpaddq  .Lp4_1(%rip){1to4}, %ymm9, %ymm9{%k5}
    vpsubq  %ymm4, %ymm9, %ymm9{%k5}
    vmovdqa64 %ymm9, %ymm14{%k5}
    vpsrlq  $(51), %ymm10, %ymm0
    vpandq  .Lmask51(%rip){1to4}, %ymm10, %ymm10
    vpsrlq  $(51), %ymm11, %ymm1
    vpandq  .Lmask51(%rip){1to4}, %ymm11, %ymm11
    vpsrlq  $(51), %ymm12, %ymm2
    vpandq  .Lmask51(%rip){1to4}, %ymm12, %ymm12
    vpsrlq  $(51), %ymm13, %ymm3
    vpandq  .Lmask51(%rip){1to4}, %ymm13, %ymm13
    vpsrlq  $(51), %ymm14, %ymm4
    vpandq  .Lmask51(%rip){1to4}, %ymm14, %ymm14
    vpmadd52luq .Lc19(%rip){1to4}, %ymm4, %ymm10
    vpaddq  %ymm0, %ymm11, %ymm11
    vpaddq  %ymm1, %ymm12, %ymm12
    vpaddq  %ymm2, %ymm13, %ymm13
    vpaddq  %ymm3, %ymm14, %ymm14
    vpermq  $(0x2C), %ymm10, %ymm0
    vpermq  $(0x76), %ymm10, %ymm5
    vpermq  $(0x2C), %ymm11, %ymm1
    vpermq  $(0x76), %ymm11, %ymm6
    vpermq  $(0x2C), %ymm12, %ymm2
    vpermq  $(0x76), %ymm12, %ymm7
    vpermq  $(0x2C), %ymm13, %ymm3
    vpermq  $(0x76), %ymm13, %ymm8
    vpermq  $(0x2C), %ymm14, %ymm4
    vpermq  $(0x76), %ymm14, %ymm9
    Y4_FE_MUL %ymm27, %ymm28, %ymm29, %ymm30, %ymm31
.endm

.macro Y4_EP_SUB_CACHED
    Y4_EP_DIFF_SUM
    vpshufd $(0x4E), %ymm5, %ymm10
    vmovdqa64 %ymm10, %ymm5{%k3}
    vpshufd $(0x4E), %ymm6, %ymm11
    vmovdqa64 %ymm11, %ymm6{%k3}
    vpshufd $(0x4E), %ymm7, %ymm12
    vmovdqa64 %ymm12, %ymm7{%k3}
    vpshufd $(0x4E), %ymm8, %ymm13
    vmovdqa64 %ymm13, %ymm8{%k3}
    vpshufd $(0x4E), %ymm9, %ymm14
    vmovdqa64 %ymm14, %ymm9{%k3}
    Y4_FE_MUL %ymm0, %ymm1, %ymm2, %ymm3, %ymm4
    vpshufd $(0x4E), %ymm0, %ymm5
    vpaddq  %ymm0, %ymm5, %ymm10
    vpaddq  .Lp4_0(%rip){1to4}, %ymm5, %ymm5{%k5}
    vpsubq  %ymm0, %ymm5, %ymm5{%k5}
    vmovdqa64 %ymm5, %ymm10{%k5}
    vpshufd $(0x4E), %ymm1, %ymm6
    vpaddq  %ymm1, %ymm6, %ymm11
    vpaddq  .Lp4_1(%rip){1to4}, %ymm6, %ymm6{%k5}
    vpsubq  %ymm1, %ymm6, %ymm6{%k5}
    vmovdqa64 %ymm6, %ymm11{%k5}
    vpshufd $(0x4E), %ymm2, %ymm7
    vpaddq  %ymm2, %ymm7, %ymm12
    vpaddq  .Lp4_1(%rip){1to4}, %ymm7, %ymm7{%k5}
    vpsubq  %ymm2, %ymm7, %ymm7{%k5}
    vmovdqa64 %ymm7, %ymm12{%k5}
    vpshufd $(0x4E), %ymm3, %ymm8
    vpaddq  %ymm3, %ymm8, %ymm13
    vpaddq  .Lp4_1(%rip){1to4}, %ymm8, %ymm8{%k5}
    vpsubq  %ymm3, %ymm8, %ymm8{%k5}
    vmovdqa64 %ymm8, %ymm13{%k5}
    vpshufd $(0x4E), %ymm4, %ymm9
    vpaddq  %ymm4, %ymm9, %ymm14
    vpaddq  .Lp4_1(%rip){1to4}, %ymm9, %ymm9{%k5}
    vpsubq  %ymm4, %ymm9, %ymm9{%k5}
    vmovdqa64 %ymm9, %ymm14{%k5}
    vpsrlq  $(51), %ymm10, %ymm0
    vpandq  .Lmask51(%rip){1to4}, %ymm10, %ymm10
    vpsrlq  $(51), %ymm11, %ymm1
    vpandq  .Lmask51(%rip){1to4}, %ymm11, %ymm11
    vpsrlq  $(51), %ymm12, %ymm2
    vpandq  .Lmask51(%rip){1to4}, %ymm12, %ymm12
    vpsrlq  $(51), %ymm13, %ymm3
    vpandq  .Lmask51(%rip){1to4}, %ymm13, %ymm13
    vpsrlq  $(51), %ymm14, %ymm4
    vpandq  .Lmask51(%rip){1to4}, %ymm14, %ymm14
    vpmadd52luq .Lc19(%rip){1to4}, %ymm4, %ymm10
    vpaddq  %ymm0, %ymm11, %ymm11
    vpaddq  %ymm1, %ymm12, %ymm12
    vpaddq  %ymm2, %ymm13, %ymm13
    vpaddq  %ymm3, %ymm14, %ymm14
    vpermq  $(0x38), %ymm10, %ymm0
    vpermq  $(0x67), %ymm10, %ymm5
    vpermq  $(0x38), %ymm11, %ymm1
    vpermq  $(0x67), %ymm11, %ymm6
    vpermq  $(0x38), %ymm12, %ymm2
    vpermq  $(0x67), %ymm12, %ymm7
    vpermq  $(0x38), %ymm13, %ymm3
    vpermq  $(0x67), %ymm13, %ymm8
    vpermq  $(0x38), %ymm14, %ymm4
    vpermq  $(0x67), %ymm14, %ymm9
    Y4_FE_MUL %ymm27, %ymm28, %ymm29, %ymm30, %ymm31
.endm

.macro Y4_EP_TO_CACHED
    Y4_EP_DIFF_SUM
    knotb   %k6, %k7
    vpbroadcastq .L2d_0(%rip), %ymm5{%k4}{z}
    vpbroadcastq .Lc1(%rip), %ymm5{%k3}
    vpbroadcastq .Lc2(%rip), %ymm5{%k7}
    vpbroadcastq .L2d_1(%rip), %ymm6{%k4}{z}
    vpbroadcastq .L2d_2(%rip), %ymm7{%k4}{z}
    vpbroadcastq .L2d_3(%rip), %ymm8{%k4}{z}
    vpbroadcastq .L2d_4(%rip), %ymm9{%k4}{z}
    Y4_FE_MUL %ymm5, %ymm6, %ymm7, %ymm8, %ymm9
.endm

.macro Y4_FE_MUL_B22 o0, o1, o2, o3, o4
    vpxor   %xmm9, %xmm9, %xmm9
    vpmadd52luq %ymm26, %ymm0, %ymm9
    vpxor   %xmm14, %xmm14, %xmm14
    vpmadd52huq %ymm26, %ymm0, %ymm14
    vpxord  %xmm19, %xmm19, %xmm19
    vpmadd52luq %ymm26, %ymm1, %ymm19
    vpxor   %xmm15, %xmm15, %xmm15
    vpmadd52huq %ymm26, %ymm1, %ymm15
    vpxor   %xmm8, %xmm8, %xmm8
    vpmadd52luq %ymm25, %ymm0, %ymm8
    vpxor   %xmm13, %xmm13, %xmm13
    vpmadd52huq %ymm25, %ymm0, %ymm13
    vpmadd52luq %ymm25, %ymm1, %ymm9
    vpmadd52huq %ymm25, %ymm1, %ymm14
    vpmadd52luq %ymm25, %ymm2, %ymm19
    vpmadd52huq %ymm25, %ymm2, %ymm15
    vpmadd52luq %ymm24, %ymm1, %ymm8
    vpmadd52huq %ymm24, %ymm1, %ymm13
    vpxor   %xmm7, %xmm7, %xmm7
    vpmadd52luq %ymm24, %ymm0, %ymm7
    vpxor   %xmm12, %xmm12, %xmm12
    vpmadd52huq %ymm24, %ymm0, %ymm12
    vpxor   %xmm10, %xmm10, %xmm10
    vpmadd52huq %ymm22, %ymm0, %ymm10
    vpmadd52luq %ymm24, %ymm2, %ymm9
    vpmadd52huq %ymm24, %ymm2, %ymm14
    vpmadd52luq %ymm24, %ymm3, %ymm19
    vpmadd52huq %ymm24, %ymm3, %ymm15
    vpmadd52luq %ymm23, %ymm2, %ymm8
    vpmadd52huq %ymm23, %ymm2, %ymm13
    vpmadd52luq %ymm23, %ymm1, %ymm7
    vpmadd52huq %ymm23, %ymm1, %ymm12
    vpxord  %xmm20, %xmm20, %xmm20
    vpmadd52luq %ymm26, %ymm2, %ymm20
    vpxord  %xmm16, %xmm16, %xmm16
    vpmadd52huq %ymm26, %ymm2, %ymm16
    vpmadd52luq %ymm23, %ymm3, %ymm9
    vpmadd52huq %ymm23, %ymm3, %ymm14
    vpmadd52luq %ymm23, %ymm4, %ymm19
    vpmadd52huq %ymm23, %ymm4, %ymm15
    vpmadd52luq %ymm22, %ymm3, %ymm8
    vpmadd52huq %ymm22, %ymm3, %ymm13
    vpmadd52luq %ymm22, %ymm2, %ymm7
    vpmadd52huq %ymm22, %ymm2, %ymm12
    vpmadd52luq %ymm25, %ymm3, %ymm20
    vpmadd52huq %ymm25, %ymm3, %ymm16
    vpaddq  %ymm10, %ymm10, %ymm6
    vpmadd52luq %ymm23, %ymm0, %ymm6
    vpxor   %xmm11, %xmm11, %xmm11
    vpmadd52huq %ymm23, %ymm0, %ymm11
    vpmadd52luq %ymm22, %ymm4, %ymm9
    vpmadd52huq %ymm22, %ymm4, %ymm14
    vpmadd52luq %ymm24, %ymm4, %ymm20
    vpmadd52huq %ymm24, %ymm4, %ymm16
    vpmadd52luq %ymm22, %ymm1, %ymm6
    vpmadd52huq %ymm22, %ymm1, %ymm11
    vpxord  %xmm21, %xmm21, %xmm21
    vpmadd52luq %ymm26, %ymm3, %ymm21
    vpxord  %xmm17, %xmm17, %xmm17
    vpmadd52huq %ymm26, %ymm3, %ymm17
    vpaddq  %ymm14, %ymm14, %ymm14
    vpaddq  %ymm19, %ymm14, %ymm14
    vpmullq .Lc19(%rip){1to4}, %ymm14, %ymm5
    vpaddq  %ymm15, %ymm15, %ymm15
    vpaddq  %ymm20, %ymm15, %ymm15
    vpmullq .Lc19(%rip){1to4}, %ymm15, %ymm15
    vpaddq  %ymm15, %ymm6, %ymm6
    vpmadd52luq %ymm25, %ymm4, %ymm21
    vpmadd52huq %ymm25, %ymm4, %ymm17
    vpxord  %xmm18, %xmm18, %xmm18
    vpmadd52huq %ymm26, %ymm4, %ymm18
    vpmadd52luq %ymm22, %ymm0, %ymm5
    vpaddq  %ymm16, %ymm16, %ymm16
    vpaddq  %ymm21, %ymm16, %ymm16
    vpmullq .Lc19(%rip){1to4}, %ymm16, %ymm16
    vpaddq  %ymm11, %ymm11, %ymm11
    vpaddq  %ymm16, %ymm11, %ymm11
    vpaddq  %ymm11, %ymm7, %ymm7
    vpaddq  %ymm17, %ymm17, %ymm17
    vpmadd52luq %ymm26, %ymm4, %ymm17
    vpmullq .Lc19(%rip){1to4}, %ymm17, %ymm17
    vpaddq  %ymm12, %ymm12, %ymm12
    vpaddq  %ymm17, %ymm12, %ymm12
    vpaddq  %ymm12, %ymm8, %ymm8
    vpmullq .Lc38(%rip){1to4}, %ymm18, %ymm18
    vpaddq  %ymm13, %ymm13, %ymm13
    vpaddq  %ymm18, %ymm13, %ymm13
    vpaddq  %ymm13, %ymm9, %ymm9
    vpsrlq  $51, %ymm5, %ymm10
    vpandq  .Lmask51(%rip){1to4}, %ymm5, \o0
    vpsrlq  $51, %ymm6, %ymm11
    vpandq  .Lmask51(%rip){1to4}, %ymm6, \o1
    vpsrlq  $51, %ymm7, %ymm12
    vpandq  .Lmask51(%rip){1to4}, %ymm7, \o2
    vpsrlq  $51, %ymm8, %ymm13
    vpandq  .Lmask51(%rip){1to4}, %ymm8, \o3
    vpsrlq  $51, %ymm9, %ymm14
    vpandq  .Lmask51(%rip){1to4}, %ymm9, \o4
    vpmadd52luq .Lc19(%rip){1to4}, %ymm14, \o0
    vpaddq  %ymm10, \o1, \o1
    vpaddq  %ymm11, \o2, \o2
    vpaddq  %ymm12, \o3, \o3
    vpaddq  %ymm13, \o4, \o4
.endm

.macro Y4_CANONICALIZE x0, x1, x2, x3, x4, t0, t1, t2, t3
    vpsrlq  $51, \x0, \t0
    vpandq  .Lmask51(%rip){1to4}, \x0, \x0
    vpaddq  \t0, \x1, \x1
    vpsrlq  $51, \x1, \t0
    vpandq  .Lmask51(%rip){1to4}, \x1, \x1
    vpaddq  \t0, \x2, \x2
    vpsrlq  $51, \x2, \t0
    vpandq  .Lmask51(%rip){1to4}, \x2, \x2
    vpaddq  \t0, \x3, \x3
    vpsrlq  $51, \x3, \t0
    vpandq  .Lmask51(%rip){1to4}, \x3, \x3
    vpaddq  \t0, \x4, \x4
    vpsrlq  $51, \x4, \t0
    vpandq  .Lmask51(%rip){1to4}, \x4, \x4
    vpmadd52luq .Lc19(%rip){1to4}, \t0, \x0
    vpsrlq  $51, \x0, \t0
    vpandq  .Lmask51(%rip){1to4}, \x0, \x0
    vpaddq  \t0, \x1, \x1
    vpsrlq  $51, \x1, \t0
    vpandq  .Lmask51(%rip){1to4}, \x1, \x1
    vpaddq  \t0, \x2, \x2
    vpsrlq  $51, \x2, \t0
    vpandq  .Lmask51(%rip){1to4}, \x2, \x2
    vpaddq  \t0, \x3, \x3
    vpsrlq  $51, \x3, \t0
    vpandq  .Lmask51(%rip){1to4}, \x3, \x3
    vpaddq  \t0, \x4, \x4
    vpaddq  .Lc19(%rip){1to4}, \x0, \t1
    vpsrlq  $51, \t1, \t1
    vpaddq  \x1, \t1, \t1
    vpsrlq  $51, \t1, \t1
    vpaddq  \x2, \t1, \t1
    vpsrlq  $51, \t1, \t1
    vpaddq  \x3, \t1, \t1
    vpsrlq  $51, \t1, \t1
    vpaddq  \x4, \t1, \t1
    vpsrlq  $51, \t1, \t1
    vpmadd52luq .Lc19(%rip){1to4}, \t1, \x0
    vpsrlq  $51, \x0, \t0
    vpandq  .Lmask51(%rip){1to4}, \x0, \x0
    vpaddq  \t0, \x1, \x1
    vpsrlq  $51, \x1, \t0
    vpandq  .Lmask51(%rip){1to4}, \x1, \x1
    vpaddq  \t0, \x2, \x2
    vpsrlq  $51, \x2, \t0
    vpandq  .Lmask51(%rip){1to4}, \x2, \x2
    vpaddq  \t0, \x3, \x3
    vpsrlq  $51, \x3, \t0
    vpandq  .Lmask51(%rip){1to4}, \x3, \x3
    vpaddq  \t0, \x4, \x4
    vpandq  .Lmask51(%rip){1to4}, \x4, \x4
.endm

FUNC_BEGIN(turkey_x25519_ladder_1way_ifma)
    SAVE_GPRS
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_WIN64_XMMS 0
    movq    %rcx, %rbx
    movq    %rdx, %r14
    movq    %r8, %r15
#else
    movq    %rdi, %rbx
    movq    %rsi, %r14
    movq    %rdx, %r15
#endif

    movq    0(%r14), %r8
    movq    8(%r14), %r9
    movq    16(%r14), %r10
    movq    24(%r14), %r11

    movl    $0x01, %eax
    kmovw   %eax, %k1
    movl    $0x02, %eax
    kmovw   %eax, %k2
    movl    $0x0C, %eax
    kmovw   %eax, %k3
    movl    $0x08, %eax
    kmovw   %eax, %k4
    movl    $0x04, %eax
    kmovw   %eax, %k5

    vpbroadcastq 0(%r15), %ymm0{%k5}{z}
    vpbroadcastq .Lc1(%rip), %ymm0{%k1}
    vpbroadcastq .Lc1(%rip), %ymm0{%k4}
    vpbroadcastq 0(%r15), %ymm27{%k4}{z}
    vpbroadcastq .Lc1(%rip), %ymm27{%k5}
    vpbroadcastq 8(%r15), %ymm1{%k5}{z}
    vpbroadcastq 8(%r15), %ymm28{%k4}{z}
    vpbroadcastq 16(%r15), %ymm2{%k5}{z}
    vpbroadcastq 16(%r15), %ymm29{%k4}{z}
    vpbroadcastq 24(%r15), %ymm3{%k5}{z}
    vpbroadcastq 24(%r15), %ymm30{%k4}{z}
    vpbroadcastq 32(%r15), %ymm4{%k5}{z}
    vpbroadcastq 32(%r15), %ymm31{%k4}{z}
    xorl    %r12d, %r12d
    movl    $254, %ecx
    .p2align 5
.Lx25519_1w_loop:
    movl    %ecx, %eax
    shrl    $6, %eax
    movq    %r8, %rdx
    cmpl    $1, %eax
    cmoveq  %r9, %rdx
    cmpl    $2, %eax
    cmoveq  %r10, %rdx
    cmpl    $3, %eax
    cmoveq  %r11, %rdx
    shrxq   %rcx, %rdx, %rdx
    andl    $1, %edx
    movq    %rdx, %rax
    xorq    %r12, %rax
    movq    %rdx, %r12
    addq    %rax, %rax
    vpbroadcastq %rax, %ymm20
    vpxorq  .Lx_idx(%rip), %ymm20, %ymm21
    vpxorq  .Lz_idx(%rip), %ymm20, %ymm22
    vpermq  %ymm0, %ymm21, %ymm5
    vpermq  %ymm0, %ymm22, %ymm10
    vpermq  %ymm1, %ymm21, %ymm6
    vpermq  %ymm1, %ymm22, %ymm11
    vpermq  %ymm2, %ymm21, %ymm7
    vpermq  %ymm2, %ymm22, %ymm12
    vpermq  %ymm3, %ymm21, %ymm8
    vpermq  %ymm3, %ymm22, %ymm13
    vpermq  %ymm4, %ymm21, %ymm9
    vpermq  %ymm4, %ymm22, %ymm14
    vmovdqa64 .Lodd_mask(%rip), %ymm20
    vpaddq  .Lodd_p4_0(%rip), %ymm5, %ymm0
    vpxorq  %ymm20, %ymm10, %ymm10
    vpaddq  %ymm10, %ymm0, %ymm0
    vpaddq  .Lodd_p4_1(%rip), %ymm6, %ymm1
    vpxorq  %ymm20, %ymm11, %ymm11
    vpaddq  %ymm11, %ymm1, %ymm1
    vpaddq  .Lodd_p4_1(%rip), %ymm7, %ymm2
    vpxorq  %ymm20, %ymm12, %ymm12
    vpaddq  %ymm12, %ymm2, %ymm2
    vpaddq  .Lodd_p4_1(%rip), %ymm8, %ymm3
    vpxorq  %ymm20, %ymm13, %ymm13
    vpaddq  %ymm13, %ymm3, %ymm3
    vpaddq  .Lodd_p4_1(%rip), %ymm9, %ymm4
    vpxorq  %ymm20, %ymm14, %ymm14
    vpaddq  %ymm14, %ymm4, %ymm4
    vpsrlq  $51, %ymm0, %ymm10
    vpandq  .Lmask51(%rip){1to4}, %ymm0, %ymm0
    vpsrlq  $51, %ymm1, %ymm11
    vpandq  .Lmask51(%rip){1to4}, %ymm1, %ymm1
    vpsrlq  $51, %ymm2, %ymm12
    vpandq  .Lmask51(%rip){1to4}, %ymm2, %ymm2
    vpsrlq  $51, %ymm3, %ymm13
    vpandq  .Lmask51(%rip){1to4}, %ymm3, %ymm3
    vpsrlq  $51, %ymm4, %ymm14
    vpandq  .Lmask51(%rip){1to4}, %ymm4, %ymm4
    vpmadd52luq .Lc19(%rip){1to4}, %ymm14, %ymm0
    vpaddq  %ymm10, %ymm1, %ymm1
    vpaddq  %ymm11, %ymm2, %ymm2
    vpaddq  %ymm12, %ymm3, %ymm3
    vpaddq  %ymm13, %ymm4, %ymm4
    vpermq  $0x14, %ymm0, %ymm5
    vpermq  $0x14, %ymm1, %ymm6
    vpermq  $0x14, %ymm2, %ymm7
    vpermq  $0x14, %ymm3, %ymm8
    vpermq  $0x14, %ymm4, %ymm9
    Y4_FE_MUL %ymm22, %ymm23, %ymm24, %ymm25, %ymm26
    vmovdqa64 .Lodd_mask(%rip), %ymm20
    vpshufd $0x4E, %ymm22, %ymm5
    vpaddq  .Lodd_p4_0(%rip), %ymm5, %ymm0
    vpxorq  %ymm20, %ymm22, %ymm10
    vpaddq  %ymm10, %ymm0, %ymm0
    vpshufd $0x4E, %ymm23, %ymm6
    vpaddq  .Lodd_p4_1(%rip), %ymm6, %ymm1
    vpxorq  %ymm20, %ymm23, %ymm11
    vpaddq  %ymm11, %ymm1, %ymm1
    vpshufd $0x4E, %ymm24, %ymm7
    vpaddq  .Lodd_p4_1(%rip), %ymm7, %ymm2
    vpxorq  %ymm20, %ymm24, %ymm12
    vpaddq  %ymm12, %ymm2, %ymm2
    vpshufd $0x4E, %ymm25, %ymm8
    vpaddq  .Lodd_p4_1(%rip), %ymm8, %ymm3
    vpxorq  %ymm20, %ymm25, %ymm13
    vpaddq  %ymm13, %ymm3, %ymm3
    vpshufd $0x4E, %ymm26, %ymm9
    vpaddq  .Lodd_p4_1(%rip), %ymm9, %ymm4
    vpxorq  %ymm20, %ymm26, %ymm14
    vpaddq  %ymm14, %ymm4, %ymm4
    vpsrlq  $51, %ymm0, %ymm10
    vpandq  .Lmask51(%rip){1to4}, %ymm0, %ymm0
    vpsrlq  $51, %ymm1, %ymm11
    vpandq  .Lmask51(%rip){1to4}, %ymm1, %ymm1
    vpsrlq  $51, %ymm2, %ymm12
    vpandq  .Lmask51(%rip){1to4}, %ymm2, %ymm2
    vpsrlq  $51, %ymm3, %ymm13
    vpandq  .Lmask51(%rip){1to4}, %ymm3, %ymm3
    vpsrlq  $51, %ymm4, %ymm14
    vpandq  .Lmask51(%rip){1to4}, %ymm4, %ymm4
    vpmadd52luq .Lc19(%rip){1to4}, %ymm14, %ymm0
    vpaddq  %ymm10, %ymm1, %ymm1
    vpaddq  %ymm11, %ymm2, %ymm2
    vpaddq  %ymm12, %ymm3, %ymm3
    vpaddq  %ymm13, %ymm4, %ymm4
    vpxor   %xmm10, %xmm10, %xmm10
    vpmadd52luq .La24(%rip){1to4}, %ymm0, %ymm10
    vpxor   %xmm15, %xmm15, %xmm15
    vpmadd52huq .La24(%rip){1to4}, %ymm0, %ymm15
    vpxor   %xmm11, %xmm11, %xmm11
    vpmadd52luq .La24(%rip){1to4}, %ymm1, %ymm11
    vpxord  %xmm16, %xmm16, %xmm16
    vpmadd52huq .La24(%rip){1to4}, %ymm1, %ymm16
    vpxor   %xmm12, %xmm12, %xmm12
    vpmadd52luq .La24(%rip){1to4}, %ymm2, %ymm12
    vpxord  %xmm17, %xmm17, %xmm17
    vpmadd52huq .La24(%rip){1to4}, %ymm2, %ymm17
    vpxor   %xmm13, %xmm13, %xmm13
    vpmadd52luq .La24(%rip){1to4}, %ymm3, %ymm13
    vpxord  %xmm18, %xmm18, %xmm18
    vpmadd52huq .La24(%rip){1to4}, %ymm3, %ymm18
    vpxor   %xmm14, %xmm14, %xmm14
    vpmadd52luq .La24(%rip){1to4}, %ymm4, %ymm14
    vpxord  %xmm19, %xmm19, %xmm19
    vpmadd52huq .La24(%rip){1to4}, %ymm4, %ymm19
    vpmadd52luq .Lc38(%rip){1to4}, %ymm19, %ymm10
    vpaddq  %ymm15, %ymm15, %ymm20
    vpaddq  %ymm20, %ymm11, %ymm11
    vpaddq  %ymm16, %ymm16, %ymm20
    vpaddq  %ymm20, %ymm12, %ymm12
    vpaddq  %ymm17, %ymm17, %ymm20
    vpaddq  %ymm20, %ymm13, %ymm13
    vpaddq  %ymm18, %ymm18, %ymm20
    vpaddq  %ymm20, %ymm14, %ymm14
    vmovdqa64 %ymm22, %ymm0{%k1}
    vpshufd $0x4E, %ymm22, %ymm5
    vpaddq  %ymm10, %ymm5, %ymm5{%k2}
    vmovdqa64 %ymm27, %ymm5{%k3}
    vmovdqa64 %ymm23, %ymm1{%k1}
    vpshufd $0x4E, %ymm23, %ymm6
    vpaddq  %ymm11, %ymm6, %ymm6{%k2}
    vmovdqa64 %ymm28, %ymm6{%k3}
    vmovdqa64 %ymm24, %ymm2{%k1}
    vpshufd $0x4E, %ymm24, %ymm7
    vpaddq  %ymm12, %ymm7, %ymm7{%k2}
    vmovdqa64 %ymm29, %ymm7{%k3}
    vmovdqa64 %ymm25, %ymm3{%k1}
    vpshufd $0x4E, %ymm25, %ymm8
    vpaddq  %ymm13, %ymm8, %ymm8{%k2}
    vmovdqa64 %ymm30, %ymm8{%k3}
    vmovdqa64 %ymm26, %ymm4{%k1}
    vpshufd $0x4E, %ymm26, %ymm9
    vpaddq  %ymm14, %ymm9, %ymm9{%k2}
    vmovdqa64 %ymm31, %ymm9{%k3}
    vpsrlq  $51, %ymm5, %ymm10
    vpandq  .Lmask51(%rip){1to4}, %ymm5, %ymm22
    vpsrlq  $51, %ymm6, %ymm11
    vpandq  .Lmask51(%rip){1to4}, %ymm6, %ymm23
    vpsrlq  $51, %ymm7, %ymm12
    vpandq  .Lmask51(%rip){1to4}, %ymm7, %ymm24
    vpsrlq  $51, %ymm8, %ymm13
    vpandq  .Lmask51(%rip){1to4}, %ymm8, %ymm25
    vpsrlq  $51, %ymm9, %ymm14
    vpandq  .Lmask51(%rip){1to4}, %ymm9, %ymm26
    vpmadd52luq .Lc19(%rip){1to4}, %ymm14, %ymm22
    vpaddq  %ymm10, %ymm23, %ymm23
    vpaddq  %ymm11, %ymm24, %ymm24
    vpaddq  %ymm12, %ymm25, %ymm25
    vpaddq  %ymm13, %ymm26, %ymm26
    Y4_FE_SQR %ymm5, %ymm6, %ymm7, %ymm8, %ymm9
    vmovdqa64 %ymm5, %ymm0{%k3}
    vmovdqa64 %ymm6, %ymm1{%k3}
    vmovdqa64 %ymm7, %ymm2{%k3}
    vmovdqa64 %ymm8, %ymm3{%k3}
    vmovdqa64 %ymm9, %ymm4{%k3}
    Y4_FE_MUL_B22 %ymm0, %ymm1, %ymm2, %ymm3, %ymm4
    subl    $1, %ecx
    jns     .Lx25519_1w_loop

    addq    %r12, %r12
    vpbroadcastq %r12, %ymm20
    vpxorq  .Lxz_idx(%rip), %ymm20, %ymm21
    vpermq  %ymm0, %ymm21, %ymm0
    vpermq  %ymm1, %ymm21, %ymm1
    vpermq  %ymm2, %ymm21, %ymm2
    vpermq  %ymm3, %ymm21, %ymm3
    vpermq  %ymm4, %ymm21, %ymm4
    Y4_CANONICALIZE %ymm0, %ymm1, %ymm2, %ymm3, %ymm4, %ymm5, %ymm6, %ymm7, %ymm8
    vpsllq  $51, %ymm1, %ymm5
    vporq   %ymm0, %ymm5, %ymm5
    vpsrlq  $13, %ymm1, %ymm6
    vpsllq  $38, %ymm2, %ymm0
    vporq   %ymm0, %ymm6, %ymm6
    vpsrlq  $26, %ymm2, %ymm7
    vpsllq  $25, %ymm3, %ymm0
    vporq   %ymm0, %ymm7, %ymm7
    vpsrlq  $39, %ymm3, %ymm8
    vpsllq  $12, %ymm4, %ymm0
    vporq   %ymm0, %ymm8, %ymm8
    vpunpcklqdq %ymm6, %ymm5, %ymm10
    vpunpckhqdq %ymm6, %ymm5, %ymm11
    vpunpcklqdq %ymm8, %ymm7, %ymm12
    vpunpckhqdq %ymm8, %ymm7, %ymm13
    vperm2i128  $0x20, %ymm12, %ymm10, %ymm5
    vperm2i128  $0x20, %ymm13, %ymm11, %ymm6
    vperm2i128  $0x31, %ymm12, %ymm10, %ymm7
    vmovdqu64   %ymm5, 0(%rbx)
    vmovdqu64   %ymm6, 32(%rbx)
    vmovdqu64   %ymm7, 64(%rbx)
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
FUNC_END(turkey_x25519_ladder_1way_ifma)

FUNC_BEGIN(turkey_ed25519_double_mul_straus_ifma)
    SAVE_GPRS
    movq    %rsp, %rbp
    subq    $1664, %rsp
    andq    $-64, %rsp
    SAVE_WIN64_XMMS 1472
#if ABI_WIN64
    movq    %rcx, %rbx
    movq    %rdx, %r12
    movq    %r8, %r13
    movq    %r9, %r14
    movq    104(%rbp), %r15
    movq    112(%rbp), %r11
#else
    movq    %rdi, %rbx
    movq    %rsi, %r12
    movq    %rdx, %r13
    movq    %rcx, %r14
    movq    %r8, %r15
    movq    %r9, %r11
#endif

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
    movq    %r15, %rax
    shrq    $32, %rax
    testl   %eax, %eax
    jz      .Lstraus_skip_precomp

    movq    $0x0007ffffffffffff, %rdx
    movq    0(%r12), %rax
    movq    8(%r12), %rcx
    movq    16(%r12), %r8
    movq    24(%r12), %r9
    movq    %rax, %r10
    andq    %rdx, %r10
    movq    %r10, 1280(%rsp)
    shrdq   $51, %rcx, %rax
    andq    %rdx, %rax
    movq    %rax, 1288(%rsp)
    shrdq   $38, %r8, %rcx
    andq    %rdx, %rcx
    movq    %rcx, 1296(%rsp)
    shrdq   $25, %r9, %r8
    andq    %rdx, %r8
    movq    %r8, 1304(%rsp)
    shrq    $12, %r9
    andq    %rdx, %r9
    movq    %r9, 1312(%rsp)
    movq    32(%r12), %rax
    movq    40(%r12), %rcx
    movq    48(%r12), %r8
    movq    56(%r12), %r9
    movq    %rax, %r10
    andq    %rdx, %r10
    movq    %r10, 1320(%rsp)
    shrdq   $51, %rcx, %rax
    andq    %rdx, %rax
    movq    %rax, 1328(%rsp)
    shrdq   $38, %r8, %rcx
    andq    %rdx, %rcx
    movq    %rcx, 1336(%rsp)
    shrdq   $25, %r9, %r8
    andq    %rdx, %r8
    movq    %r8, 1344(%rsp)
    shrq    $12, %r9
    andq    %rdx, %r9
    movq    %r9, 1352(%rsp)
    knotb   %k6, %k7
    vpbroadcastq 1280(%rsp), %ymm0{%k1}{z}
    vpbroadcastq 1320(%rsp), %ymm0{%k2}
    vpbroadcastq 1280(%rsp), %ymm0{%k7}
    vpbroadcastq 1320(%rsp), %ymm5{%k7}{z}
    vpbroadcastq .Lc1(%rip), %ymm0{%k4}
    vpbroadcastq .Lc1(%rip), %ymm5{%k6}
    vpbroadcastq 1288(%rsp), %ymm1{%k1}{z}
    vpbroadcastq 1328(%rsp), %ymm1{%k2}
    vpbroadcastq 1288(%rsp), %ymm1{%k7}
    vpbroadcastq 1328(%rsp), %ymm6{%k7}{z}
    vpbroadcastq 1296(%rsp), %ymm2{%k1}{z}
    vpbroadcastq 1336(%rsp), %ymm2{%k2}
    vpbroadcastq 1296(%rsp), %ymm2{%k7}
    vpbroadcastq 1336(%rsp), %ymm7{%k7}{z}
    vpbroadcastq 1304(%rsp), %ymm3{%k1}{z}
    vpbroadcastq 1344(%rsp), %ymm3{%k2}
    vpbroadcastq 1304(%rsp), %ymm3{%k7}
    vpbroadcastq 1344(%rsp), %ymm8{%k7}{z}
    vpbroadcastq 1312(%rsp), %ymm4{%k1}{z}
    vpbroadcastq 1352(%rsp), %ymm4{%k2}
    vpbroadcastq 1312(%rsp), %ymm4{%k7}
    vpbroadcastq 1352(%rsp), %ymm9{%k7}{z}
    Y4_FE_MUL %ymm27, %ymm28, %ymm29, %ymm30, %ymm31
    Y4_EP_TO_CACHED
    vmovdqa64 %ymm5, 0(%rsp)
    vmovdqa64 %ymm6, 32(%rsp)
    vmovdqa64 %ymm7, 64(%rsp)
    vmovdqa64 %ymm8, 96(%rsp)
    vmovdqa64 %ymm9, 128(%rsp)
    vmovdqa64 %ymm27, 160(%rsp)
    vmovdqa64 %ymm28, 192(%rsp)
    vmovdqa64 %ymm29, 224(%rsp)
    vmovdqa64 %ymm30, 256(%rsp)
    vmovdqa64 %ymm31, 288(%rsp)
    Y4_EP_DBL
    Y4_EP_TO_CACHED
    vmovdqa64 %ymm5, 1280(%rsp)
    vmovdqa64 %ymm6, 1312(%rsp)
    vmovdqa64 %ymm7, 1344(%rsp)
    vmovdqa64 %ymm8, 1376(%rsp)
    vmovdqa64 %ymm9, 1408(%rsp)
    vmovdqa64 160(%rsp), %ymm27
    vmovdqa64 192(%rsp), %ymm28
    vmovdqa64 224(%rsp), %ymm29
    vmovdqa64 256(%rsp), %ymm30
    vmovdqa64 288(%rsp), %ymm31
    leaq    160(%rsp), %r8
    movl    $7, %ecx
    .p2align 4
.Lstraus_pre_loop:
    vmovdqa64 1280(%rsp), %ymm5
    vmovdqa64 1312(%rsp), %ymm6
    vmovdqa64 1344(%rsp), %ymm7
    vmovdqa64 1376(%rsp), %ymm8
    vmovdqa64 1408(%rsp), %ymm9
    Y4_EP_ADD_CACHED
    Y4_EP_TO_CACHED
    vmovdqa64 %ymm5, 0(%r8)
    vmovdqa64 %ymm6, 32(%r8)
    vmovdqa64 %ymm7, 64(%r8)
    vmovdqa64 %ymm8, 96(%r8)
    vmovdqa64 %ymm9, 128(%r8)
    addq    $160, %r8
    decl    %ecx
    jnz     .Lstraus_pre_loop

.Lstraus_skip_precomp:
    movl    $0x06, %eax
    kmovw   %eax, %k7
    vpbroadcastq .Lc1(%rip), %ymm27{%k7}{z}
    vpxord  %xmm28, %xmm28, %xmm28
    vpxord  %xmm29, %xmm29, %xmm29
    vpxord  %xmm30, %xmm30, %xmm30
    vpxord  %xmm31, %xmm31, %xmm31
    movl    %r15d, %ecx
    testl   %ecx, %ecx
    jle     .Lstraus_done
    decl    %ecx
    xorl    %r10d, %r10d
    .p2align 5
.Lstraus_main_loop:
    testl   %r10d, %r10d
    jz      .Lstraus_check_ds
    Y4_EP_DBL
.Lstraus_check_ds:
    movsbq  (%r13, %rcx), %rax
    testq   %rax, %rax
    jz      .Lstraus_check_dk
    movl    $1, %r10d
    js      .Lstraus_ds_neg
    decq    %rax
    shrq    $1, %rax
    leaq    (%rax, %rax, 4), %rax
    shlq    $5, %rax
    addq    %r11, %rax
    vmovdqa64 0(%rax), %ymm5
    vmovdqa64 32(%rax), %ymm6
    vmovdqa64 64(%rax), %ymm7
    vmovdqa64 96(%rax), %ymm8
    vmovdqa64 128(%rax), %ymm9
    Y4_EP_ADD_CACHED
    jmp     .Lstraus_check_dk
.Lstraus_ds_neg:
    negq    %rax
    decq    %rax
    shrq    $1, %rax
    leaq    (%rax, %rax, 4), %rax
    shlq    $5, %rax
    addq    %r11, %rax
    vmovdqa64 0(%rax), %ymm5
    vmovdqa64 32(%rax), %ymm6
    vmovdqa64 64(%rax), %ymm7
    vmovdqa64 96(%rax), %ymm8
    vmovdqa64 128(%rax), %ymm9
    Y4_EP_SUB_CACHED
.Lstraus_check_dk:
    movsbq  (%r14, %rcx), %rax
    testq   %rax, %rax
    jz      .Lstraus_next
    movl    $1, %r10d
    js      .Lstraus_dk_neg
    decq    %rax
    shrq    $1, %rax
    leaq    (%rax, %rax, 4), %rax
    shlq    $5, %rax
    addq    %rsp, %rax
    vmovdqa64 0(%rax), %ymm5
    vmovdqa64 32(%rax), %ymm6
    vmovdqa64 64(%rax), %ymm7
    vmovdqa64 96(%rax), %ymm8
    vmovdqa64 128(%rax), %ymm9
    Y4_EP_ADD_CACHED
    jmp     .Lstraus_next
.Lstraus_dk_neg:
    negq    %rax
    decq    %rax
    shrq    $1, %rax
    leaq    (%rax, %rax, 4), %rax
    shlq    $5, %rax
    addq    %rsp, %rax
    vmovdqa64 0(%rax), %ymm5
    vmovdqa64 32(%rax), %ymm6
    vmovdqa64 64(%rax), %ymm7
    vmovdqa64 96(%rax), %ymm8
    vmovdqa64 128(%rax), %ymm9
    Y4_EP_SUB_CACHED
.Lstraus_next:
    subl    $1, %ecx
    jns     .Lstraus_main_loop
.Lstraus_done:
    Y4_CANONICALIZE %ymm27, %ymm28, %ymm29, %ymm30, %ymm31, %ymm0, %ymm1, %ymm2, %ymm3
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
    xorl    %eax, %eax
.Lstraus_wipe:
    vmovdqa64 %zmm0, (%rsp, %rax)
    addq    $64, %rax
    cmpq    $1472, %rax
    jb      .Lstraus_wipe
    RESTORE_WIPE_WIN64_XMMS 1472
    vzeroupper
    movq    %rbp, %rsp
    RESTORE_GPRS
    ret
FUNC_END(turkey_ed25519_double_mul_straus_ifma)

NOTE_GNU_STACK
