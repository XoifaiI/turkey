/*
 * mldsa_avx512.S - ML-DSA (FIPS 204) polynomial arithmetic, dot products, rounding, sparse c*s,
 * packing and rejection sampling with AVX-512 (F/VL/BW/DQ/VBMI/VBMI2) (MIT OR Apache-2.0).
 *
 * No secrets are written to the stack. All functions but ntt and invntt use only zmm0..5 and
 * zmm16..31; those two save xmm6..15 on Win64 (160B) and wipe the save area.
 * poly_add and poly_sub use mldsa_avx2.S instead, which is faster on Zen 4.
 *
 * Arguments: ARG1=%rdi/%rcx, ARG2=%rsi/%rdx, ARG3=%rdx/%r8, ARG4=%rcx/%r9 (SysV/Win64).
 * Functions with more arguments (dot_sub, make_hint_add, sparse_cs_*) load them from the stack
 * under ABI_WIN64.
 */

#include "x86_asm_abi.inc"

/* Valgrind ctgrind: declassify only the public counts of the rejection steps. */
.macro CTGRIND_DECLASSIFY_R11
#if defined(TURKEY_CTGRIND) && !defined(_WIN32)
    pushq   %rax
    pushq   %rdx
    subq    $(56), %rsp
    movq    %r11, 0(%rsp)
    movq    $(0x4D430002), 8(%rsp)
    leaq    0(%rsp), %rax
    movq    %rax, 16(%rsp)
    movq    $(8), 24(%rsp)
    movq    $(0), 32(%rsp)
    movq    $(0), 40(%rsp)
    movq    $(0), 48(%rsp)
    leaq    8(%rsp), %rax
    xorl    %edx, %edx
    rolq    $(3), %rdi
    rolq    $(13), %rdi
    rolq    $(61), %rdi
    rolq    $(51), %rdi
    xchgq   %rbx, %rbx
    movq    0(%rsp), %r11
    addq    $(56), %rsp
    popq    %rdx
    popq    %rax
#endif
.endm

/* 2-way interleaved Barrett Cooley-Tukey butterfly (reg twiddles, vq=zmm0, k1=0xAAAA). */
.macro BAR_CT2_REG a0 b0 vz0 vzq0 a1 b1 vz1 vzq1
    vpmuldq \vzq0, \b0, %zmm1
    vpmuldq \vzq1, \b1, %zmm5
    vpsrlq  $32, \b0, %zmm2
    vpsrlq  $32, \b1, %zmm6
    vpmuldq \vzq0, %zmm2, %zmm3
    vpmuldq \vzq1, %zmm6, %zmm7
    vpsrlq  $32, %zmm1, %zmm1
    vpsrlq  $32, %zmm5, %zmm5
    vmovdqa32 %zmm3, %zmm1{%k1}
    vmovdqa32 %zmm7, %zmm5{%k1}
    vpmulld \vz0, \b0, %zmm4
    vpmulld \vz1, \b1, %zmm8
    vpmulld %zmm0, %zmm1, %zmm1
    vpmulld %zmm0, %zmm5, %zmm5
    vpsubd  %zmm1, %zmm4, %zmm4
    vpsubd  %zmm5, %zmm8, %zmm8
    vpsubd  %zmm4, \a0, \b0
    vpaddd  %zmm4, \a0, \a0
    vpsubd  %zmm8, \a1, \b1
    vpaddd  %zmm8, \a1, \a1
.endm

/* 2-way interleaved Barrett CT butterfly (memory twiddles off %r10). */
.macro BAR_CT2_MEM a0 b0 o0z o0q o0qo a1 b1 o1z o1q o1qo
    vpmuldq \o0q(%r10), \b0, %zmm1
    vpmuldq \o1q(%r10), \b1, %zmm5
    vpsrlq  $32, \b0, %zmm2
    vpsrlq  $32, \b1, %zmm6
    vpmuldq \o0qo(%r10), %zmm2, %zmm3
    vpmuldq \o1qo(%r10), %zmm6, %zmm7
    vpsrlq  $32, %zmm1, %zmm1
    vpsrlq  $32, %zmm5, %zmm5
    vmovdqa32 %zmm3, %zmm1{%k1}
    vmovdqa32 %zmm7, %zmm5{%k1}
    vpmulld \o0z(%r10), \b0, %zmm4
    vpmulld \o1z(%r10), \b1, %zmm8
    vpmulld %zmm0, %zmm1, %zmm1
    vpmulld %zmm0, %zmm5, %zmm5
    vpsubd  %zmm1, %zmm4, %zmm4
    vpsubd  %zmm5, %zmm8, %zmm8
    vpsubd  %zmm4, \a0, \b0
    vpaddd  %zmm4, \a0, \a0
    vpsubd  %zmm8, \a1, \b1
    vpaddd  %zmm8, \a1, \a1
.endm

/* 2-way interleaved Barrett Gentleman-Sande butterfly (reg twiddles). */
.macro BAR_GS2_REG a0 b0 vz0 vzq0 a1 b1 vz1 vzq1
    vpsubd  \b0, \a0, %zmm4
    vpsubd  \b1, \a1, %zmm8
    vpaddd  \b0, \a0, \a0
    vpaddd  \b1, \a1, \a1
    vpmuldq \vzq0, %zmm4, %zmm1
    vpmuldq \vzq1, %zmm8, %zmm5
    vpsrlq  $32, %zmm4, %zmm2
    vpsrlq  $32, %zmm8, %zmm6
    vpmuldq \vzq0, %zmm2, %zmm3
    vpmuldq \vzq1, %zmm6, %zmm7
    vpsrlq  $32, %zmm1, %zmm1
    vpsrlq  $32, %zmm5, %zmm5
    vmovdqa32 %zmm3, %zmm1{%k1}
    vmovdqa32 %zmm7, %zmm5{%k1}
    vpmulld \vz0, %zmm4, %zmm4
    vpmulld \vz1, %zmm8, %zmm8
    vpmulld %zmm0, %zmm1, %zmm1
    vpmulld %zmm0, %zmm5, %zmm5
    vpsubd  %zmm1, %zmm4, \b0
    vpsubd  %zmm5, %zmm8, \b1
.endm

/* 2-way interleaved Barrett GS butterfly (memory twiddles off %r10). */
.macro BAR_GS2_MEM a0 b0 o0z o0q o0qo a1 b1 o1z o1q o1qo
    vpsubd  \b0, \a0, %zmm4
    vpsubd  \b1, \a1, %zmm8
    vpaddd  \b0, \a0, \a0
    vpaddd  \b1, \a1, \a1
    vpmuldq \o0q(%r10), %zmm4, %zmm1
    vpmuldq \o1q(%r10), %zmm8, %zmm5
    vpsrlq  $32, %zmm4, %zmm2
    vpsrlq  $32, %zmm8, %zmm6
    vpmuldq \o0qo(%r10), %zmm2, %zmm3
    vpmuldq \o1qo(%r10), %zmm6, %zmm7
    vpsrlq  $32, %zmm1, %zmm1
    vpsrlq  $32, %zmm5, %zmm5
    vmovdqa32 %zmm3, %zmm1{%k1}
    vmovdqa32 %zmm7, %zmm5{%k1}
    vpmulld \o0z(%r10), %zmm4, %zmm4
    vpmulld \o1z(%r10), %zmm8, %zmm8
    vpmulld %zmm0, %zmm1, %zmm1
    vpmulld %zmm0, %zmm5, %zmm5
    vpsubd  %zmm1, %zmm4, \b0
    vpsubd  %zmm5, %zmm8, \b1
.endm

/* InvNTT len=128 fold (a,b) -> r[off], r[off+512]. zmm0=q, 9=f, 10=fq, 11=zf, 12=zfq, 13=2^31. */
.macro INVNTT_FOLD a b off
    vpsubd  \b, \a, %zmm4
    vpaddd  \b, \a, %zmm8
    vpmuldq %zmm10, %zmm8, %zmm1
    vpmuldq %zmm12, %zmm4, %zmm5
    vpsrlq  $32, %zmm8, %zmm2
    vpsrlq  $32, %zmm4, %zmm6
    vpaddq  %zmm13, %zmm1, %zmm1
    vpaddq  %zmm13, %zmm5, %zmm5
    vpmuldq %zmm10, %zmm2, %zmm3
    vpmuldq %zmm12, %zmm6, %zmm7
    vpsrlq  $32, %zmm1, %zmm1
    vpsrlq  $32, %zmm5, %zmm5
    vpaddq  %zmm13, %zmm3, %zmm3
    vpaddq  %zmm13, %zmm7, %zmm7
    vmovdqa32 %zmm3, %zmm1{%k1}
    vmovdqa32 %zmm7, %zmm5{%k1}
    vpmulld %zmm9, %zmm8, %zmm8
    vpmulld %zmm11, %zmm4, %zmm4
    vpmulld %zmm0, %zmm1, %zmm1
    vpmulld %zmm0, %zmm5, %zmm5
    vpsubd  %zmm1, %zmm8, %zmm8
    vpsubd  %zmm5, %zmm4, %zmm4
    vmovdqu32 %zmm8, \off(ARG1)
    vmovdqu32 %zmm4, (\off + 512)(ARG1)
.endm

/*
 * Start a dot product: zmm20..23 = 64-bit products of 32 coefficients at pa + off and
 * pb + off (even and odd halves separate). Clobbers zmm16..19.
 */
.macro DOT_MUL off, pa, pb, idx
    vmovdqu32 \off(\pa,\idx), %zmm16
    vmovdqu32 \off(\pb,\idx), %zmm17
    vmovdqu32 (\off+64)(\pa,\idx), %zmm18
    vmovdqu32 (\off+64)(\pb,\idx), %zmm19
    vpmuldq %zmm17, %zmm16, %zmm20
    vpmuldq %zmm19, %zmm18, %zmm22
    vpsrlq  $32, %zmm16, %zmm16
    vpsrlq  $32, %zmm17, %zmm17
    vpsrlq  $32, %zmm18, %zmm18
    vpsrlq  $32, %zmm19, %zmm19
    vpmuldq %zmm17, %zmm16, %zmm21
    vpmuldq %zmm19, %zmm18, %zmm23
.endm

/*
 * Like DOT_MUL, but add the products to the sums (op = vpaddq) or subtract them (vpsubq).
 * Clobbers zmm16..19, zmm24..27.
 */
.macro DOT_ACC op, off, pa, pb, idx
    vmovdqu32 \off(\pa,\idx), %zmm16
    vmovdqu32 \off(\pb,\idx), %zmm17
    vmovdqu32 (\off+64)(\pa,\idx), %zmm18
    vmovdqu32 (\off+64)(\pb,\idx), %zmm19
    vpmuldq %zmm17, %zmm16, %zmm24
    vpmuldq %zmm19, %zmm18, %zmm26
    vpsrlq  $32, %zmm16, %zmm16
    vpsrlq  $32, %zmm17, %zmm17
    vpsrlq  $32, %zmm18, %zmm18
    vpsrlq  $32, %zmm19, %zmm19
    \op     %zmm24, %zmm20, %zmm20
    \op     %zmm26, %zmm22, %zmm22
    vpmuldq %zmm17, %zmm16, %zmm25
    vpmuldq %zmm19, %zmm18, %zmm27
    \op     %zmm25, %zmm21, %zmm21
    \op     %zmm27, %zmm23, %zmm23
.endm

/*
 * Montgomery reduce the sums and store 32 coefficients at ARG1 + rax.
 * zmm28 = q, zmm29 = q^-1 mod 2^32. k1 = odd lanes.
 */
.macro DOT_REDUCE_STORE
    vpmuldq %zmm29, %zmm20, %zmm24
    vpmuldq %zmm29, %zmm21, %zmm25
    vpmuldq %zmm29, %zmm22, %zmm26
    vpmuldq %zmm29, %zmm23, %zmm27
    vpmuldq %zmm28, %zmm24, %zmm24
    vpmuldq %zmm28, %zmm25, %zmm25
    vpmuldq %zmm28, %zmm26, %zmm26
    vpmuldq %zmm28, %zmm27, %zmm27
    vpsubq  %zmm24, %zmm20, %zmm20
    vpsubq  %zmm25, %zmm21, %zmm21
    vpsubq  %zmm26, %zmm22, %zmm22
    vpsubq  %zmm27, %zmm23, %zmm23
    vpsrlq  $(32), %zmm20, %zmm20
    vpsrlq  $(32), %zmm22, %zmm22
    vmovdqa32 %zmm21, %zmm20{%k1}
    vmovdqa32 %zmm23, %zmm22{%k1}
    vmovdqu32 %zmm20, 0(ARG1,%rax)
    vmovdqu32 %zmm22, 64(ARG1,%rax)
.endm

/* zmm<r> -= round(zmm<r> / 2^23) * q, then store it at ARG1 + off. zmm30 = q, zmm31 = 2^22. */
.macro REDUCE_STORE r, t, off
    vpaddd  %zmm31, %zmm\r, %zmm\t
    vpsrad  $23, %zmm\t, %zmm\t
    vpmulld %zmm30, %zmm\t, %zmm\t
    vpsubd  %zmm\t, %zmm\r, %zmm\r
    vmovdqu32 %zmm\r, \off(ARG1)
.endm

/*
 * b = HighBits of the 64 coefficients in a, gamma2 = 95232; a is made non-negative.
 * zmm0..4 = q, 127, 11275, 2^23, 43. Clobbers k1..k4.
 */
.macro HIGHBITS_X4_G95232 a0, a1, a2, a3, b0, b1, b2, b3
    vpmovd2m %zmm\a0, %k1
    vpmovd2m %zmm\a1, %k2
    vpmovd2m %zmm\a2, %k3
    vpmovd2m %zmm\a3, %k4
    vpaddd  %zmm0, %zmm\a0, %zmm\a0{%k1}
    vpaddd  %zmm0, %zmm\a1, %zmm\a1{%k2}
    vpaddd  %zmm0, %zmm\a2, %zmm\a2{%k3}
    vpaddd  %zmm0, %zmm\a3, %zmm\a3{%k4}
    vpaddd  %zmm1, %zmm\a0, %zmm\b0
    vpaddd  %zmm1, %zmm\a1, %zmm\b1
    vpaddd  %zmm1, %zmm\a2, %zmm\b2
    vpaddd  %zmm1, %zmm\a3, %zmm\b3
    vpsrad  $7, %zmm\b0, %zmm\b0
    vpsrad  $7, %zmm\b1, %zmm\b1
    vpsrad  $7, %zmm\b2, %zmm\b2
    vpsrad  $7, %zmm\b3, %zmm\b3
    vpmulld %zmm2, %zmm\b0, %zmm\b0
    vpmulld %zmm2, %zmm\b1, %zmm\b1
    vpmulld %zmm2, %zmm\b2, %zmm\b2
    vpmulld %zmm2, %zmm\b3, %zmm\b3
    vpaddd  %zmm3, %zmm\b0, %zmm\b0
    vpaddd  %zmm3, %zmm\b1, %zmm\b1
    vpaddd  %zmm3, %zmm\b2, %zmm\b2
    vpaddd  %zmm3, %zmm\b3, %zmm\b3
    vpsrad  $24, %zmm\b0, %zmm\b0
    vpsrad  $24, %zmm\b1, %zmm\b1
    vpsrad  $24, %zmm\b2, %zmm\b2
    vpsrad  $24, %zmm\b3, %zmm\b3
    vpcmpd  $2, %zmm4, %zmm\b0, %k1
    vpcmpd  $2, %zmm4, %zmm\b1, %k2
    vpcmpd  $2, %zmm4, %zmm\b2, %k3
    vpcmpd  $2, %zmm4, %zmm\b3, %k4
    vmovdqa32 %zmm\b0, %zmm\b0{%k1}{z}
    vmovdqa32 %zmm\b1, %zmm\b1{%k2}{z}
    vmovdqa32 %zmm\b2, %zmm\b2{%k3}{z}
    vmovdqa32 %zmm\b3, %zmm\b3{%k4}{z}
.endm

/* Same for gamma2 = 261888. zmm0..4 = q, 127, 1025, 2^21, 15. */
.macro HIGHBITS_X4_G261888 a0, a1, a2, a3, b0, b1, b2, b3
    vpmovd2m %zmm\a0, %k1
    vpmovd2m %zmm\a1, %k2
    vpmovd2m %zmm\a2, %k3
    vpmovd2m %zmm\a3, %k4
    vpaddd  %zmm0, %zmm\a0, %zmm\a0{%k1}
    vpaddd  %zmm0, %zmm\a1, %zmm\a1{%k2}
    vpaddd  %zmm0, %zmm\a2, %zmm\a2{%k3}
    vpaddd  %zmm0, %zmm\a3, %zmm\a3{%k4}
    vpaddd  %zmm1, %zmm\a0, %zmm\b0
    vpaddd  %zmm1, %zmm\a1, %zmm\b1
    vpaddd  %zmm1, %zmm\a2, %zmm\b2
    vpaddd  %zmm1, %zmm\a3, %zmm\b3
    vpsrad  $7, %zmm\b0, %zmm\b0
    vpsrad  $7, %zmm\b1, %zmm\b1
    vpsrad  $7, %zmm\b2, %zmm\b2
    vpsrad  $7, %zmm\b3, %zmm\b3
    vpmulld %zmm2, %zmm\b0, %zmm\b0
    vpmulld %zmm2, %zmm\b1, %zmm\b1
    vpmulld %zmm2, %zmm\b2, %zmm\b2
    vpmulld %zmm2, %zmm\b3, %zmm\b3
    vpaddd  %zmm3, %zmm\b0, %zmm\b0
    vpaddd  %zmm3, %zmm\b1, %zmm\b1
    vpaddd  %zmm3, %zmm\b2, %zmm\b2
    vpaddd  %zmm3, %zmm\b3, %zmm\b3
    vpsrad  $22, %zmm\b0, %zmm\b0
    vpsrad  $22, %zmm\b1, %zmm\b1
    vpsrad  $22, %zmm\b2, %zmm\b2
    vpsrad  $22, %zmm\b3, %zmm\b3
    vpandd  %zmm4, %zmm\b0, %zmm\b0
    vpandd  %zmm4, %zmm\b1, %zmm\b1
    vpandd  %zmm4, %zmm\b2, %zmm\b2
    vpandd  %zmm4, %zmm\b3, %zmm\b3
.endm

/* Load 64 coefficients at ARG2 + off. */
.macro LOAD_X4 r0, r1, r2, r3, off
    vmovdqu32 \off(ARG2), %zmm\r0
    vmovdqu32 (\off+64)(ARG2), %zmm\r1
    vmovdqu32 (\off+128)(ARG2), %zmm\r2
    vmovdqu32 (\off+192)(ARG2), %zmm\r3
.endm

/* Narrow the 64 dwords in zmm28..31 to 64 bytes in zmm<dst>. */
.macro PACK_64B dst
    vpmovdb %zmm28, %xmm\dst
    vpmovdb %zmm29, %xmm29
    vinserti32x4 $1, %xmm29, %ymm\dst, %ymm\dst
    vpmovdb %zmm30, %xmm30
    vpmovdb %zmm31, %xmm31
    vinserti32x4 $1, %xmm31, %ymm30, %ymm30
    vinserti64x4 $1, %ymm30, %zmm\dst, %zmm\dst
.endm

/* Add (vpaddb) or subtract (vpsubb) 256 signed bytes at rcx. */
.macro ACC_SHIFTED op, r0, r1, r2, r3, r4, r5, r6, r7
    \op     0(%rcx), %ymm\r0, %ymm\r0
    \op     32(%rcx), %ymm\r1, %ymm\r1
    \op     64(%rcx), %ymm\r2, %ymm\r2
    \op     96(%rcx), %ymm\r3, %ymm\r3
    \op     128(%rcx), %ymm\r4, %ymm\r4
    \op     160(%rcx), %ymm\r5, %ymm\r5
    \op     192(%rcx), %ymm\r6, %ymm\r6
    \op     224(%rcx), %ymm\r7, %ymm\r7
.endm

/*
 * r12[off..] = r13[off..] + the 32 signed bytes in ymm<r>, widened to dwords.
 * Tracks the largest absolute value in zmm3 and zmm4. Clobbers zmm1, zmm2.
 */
.macro SCS_ADD_NORM r, off
    vpmovsxbd %xmm\r, %zmm1
    vpaddd  \off(%r13), %zmm1, %zmm1
    vmovdqu32 %zmm1, \off(%r12)
    vpabsd  %zmm1, %zmm2
    vpmaxud %zmm2, %zmm3, %zmm3
    vextracti32x4 $1, %ymm\r, %xmm1
    vpmovsxbd %xmm1, %zmm1
    vpaddd  (\off+64)(%r13), %zmm1, %zmm1
    vmovdqu32 %zmm1, (\off+64)(%r12)
    vpabsd  %zmm1, %zmm2
    vpmaxud %zmm2, %zmm4, %zmm4
.endm

/* SCS_ADD_NORM for the difference ymm<p> - ymm<n>. */
.macro SCS_ADD_DIFF_NORM p, n, off
    vpmovsxbd %xmm\p, %zmm1
    vpmovsxbd %xmm\n, %zmm2
    vpsubd  %zmm2, %zmm1, %zmm1
    vpaddd  \off(%r13), %zmm1, %zmm1
    vmovdqu32 %zmm1, \off(%r12)
    vpabsd  %zmm1, %zmm2
    vpmaxud %zmm2, %zmm3, %zmm3
    vextracti32x4 $1, %ymm\p, %xmm1
    vextracti32x4 $1, %ymm\n, %xmm2
    vpmovsxbd %xmm1, %zmm1
    vpmovsxbd %xmm2, %zmm2
    vpsubd  %zmm2, %zmm1, %zmm1
    vpaddd  (\off+64)(%r13), %zmm1, %zmm1
    vmovdqu32 %zmm1, (\off+64)(%r12)
    vpabsd  %zmm1, %zmm2
    vpmaxud %zmm2, %zmm4, %zmm4
.endm

/* SCS_ADD_DIFF_NORM without the norm. */
.macro SCS_ADD_DIFF p, n, off
    vpmovsxbd %xmm\p, %zmm1
    vpmovsxbd %xmm\n, %zmm2
    vpsubd  %zmm2, %zmm1, %zmm1
    vpaddd  \off(%r13), %zmm1, %zmm1
    vmovdqu32 %zmm1, \off(%r12)
    vextracti32x4 $1, %ymm\p, %xmm1
    vextracti32x4 $1, %ymm\n, %xmm2
    vpmovsxbd %xmm1, %zmm1
    vpmovsxbd %xmm2, %zmm2
    vpsubd  %zmm2, %zmm1, %zmm1
    vpaddd  (\off+64)(%r13), %zmm1, %zmm1
    vmovdqu32 %zmm1, (\off+64)(%r12)
.endm

/*
 * w1 = zmm24..27, w = zmm20..23: store w1 to ARG2 + rax and w0 to ARG1 + rax, and leave w1 as
 * bytes in zmm28. zmm0, zmm5, zmm16 = q, 2 * gamma2, (q - 1) / 2. Clobbers k1..k4, zmm29, zmm30.
 */
.macro DECOMPOSE_FINISH
    vmovdqu32 %zmm24, 0(ARG2,%rax)
    vmovdqu32 %zmm25, 64(ARG2,%rax)
    vmovdqu32 %zmm26, 128(ARG2,%rax)
    vmovdqu32 %zmm27, 192(ARG2,%rax)
    vpmovdb %zmm24, %xmm28
    vpmovdb %zmm25, %xmm29
    vinserti32x4 $(1), %xmm29, %ymm28, %ymm28
    vpmovdb %zmm26, %xmm29
    vpmovdb %zmm27, %xmm30
    vinserti32x4 $(1), %xmm30, %ymm29, %ymm29
    vinserti64x4 $(1), %ymm29, %zmm28, %zmm28
    vpmulld %zmm5, %zmm24, %zmm24
    vpmulld %zmm5, %zmm25, %zmm25
    vpmulld %zmm5, %zmm26, %zmm26
    vpmulld %zmm5, %zmm27, %zmm27
    vpsubd  %zmm24, %zmm20, %zmm20
    vpsubd  %zmm25, %zmm21, %zmm21
    vpsubd  %zmm26, %zmm22, %zmm22
    vpsubd  %zmm27, %zmm23, %zmm23
    vpcmpd  $(6), %zmm16, %zmm20, %k1
    vpcmpd  $(6), %zmm16, %zmm21, %k2
    vpcmpd  $(6), %zmm16, %zmm22, %k3
    vpcmpd  $(6), %zmm16, %zmm23, %k4
    vpsubd  %zmm0, %zmm20, %zmm20{%k1}
    vpsubd  %zmm0, %zmm21, %zmm21{%k2}
    vpsubd  %zmm0, %zmm22, %zmm22{%k3}
    vpsubd  %zmm0, %zmm23, %zmm23{%k4}
    vmovdqu32 %zmm20, 0(ARG1,%rax)
    vmovdqu32 %zmm21, 64(ARG1,%rax)
    vmovdqu32 %zmm22, 128(ARG1,%rax)
    vmovdqu32 %zmm23, 192(ARG1,%rax)
.endm

RODATA_SECTION
.p2align 6
z5_q:       .fill 16, 4, 8380417
z5_qinv:    .fill 16, 4, 58728449
z5_half:    .fill 16, 4, 4194304
z5_qhalf:   .fill 16, 4, 4190208
z5_half64:  .fill 8, 8, 0x80000000
z5_m23:     .fill 16, 4, 0x007FFFFF
z5_low32:   .fill 8, 8, 0x00000000FFFFFFFF
z5_127:     .fill 16, 4, 127
z5_11275:   .fill 16, 4, 11275
z5_2p23:    .fill 16, 4, 8388608
z5_43:      .fill 16, 4, 43
z5_2g44:    .fill 16, 4, 190464
z5_1025:    .fill 16, 4, 1025
z5_2p21:    .fill 16, 4, 2097152
z5_15:      .fill 16, 4, 15
z5_2g65:    .fill 16, 4, 523776
z5_p2r_off: .fill 16, 4, 4095
z5_pk8_44:  .fill 32, 2, 0x4001
z5_pk16_44: .fill 16, 4, 0x10000001
z5_pk8_65:  .fill 32, 2, 0x1001
z5_pk_t1:   .fill 16, 4, 0x04000001
z5_pk_t0:   .fill 16, 4, 0x20000001
z5_pk_e2a:  .fill 32, 2, 0x0801
z5_pk_e2b:  .fill 16, 4, 0x00400001
z5_0f:      .fill 64, 1, 0x0F
z5_1b:      .fill 64, 1, 1
z5_2b:      .fill 64, 1, 2
z5_4b:      .fill 64, 1, 4
z5_9b:      .fill 64, 1, 9
z5_15b:     .fill 64, 1, 15
z5_2d:      .fill 16, 4, 2
z5_4d:      .fill 16, 4, 4
z5_7d:      .fill 16, 4, 7
z5_3ff:     .fill 16, 4, 0x3FF
z5_1fff:    .fill 16, 4, 0x1FFF
z5_4096:    .fill 16, 4, 4096
z5_3ffff:   .fill 16, 4, 0x3FFFF
z5_fffff:   .fill 16, 4, 0xFFFFF
z5_g17:     .fill 16, 4, 131072
z5_g19:     .fill 16, 4, 524288
z5_mod5:
    .byte 0x02, 0x01, 0x00, 0xff, 0xfe, 0x02, 0x01, 0x00, 0xff, 0xfe, 0x02, 0x01
    .byte 0x00, 0xff, 0xfe, 0x00, 0x02, 0x01, 0x00, 0xff, 0xfe, 0x02, 0x01, 0x00
    .byte 0xff, 0xfe, 0x02, 0x01, 0x00, 0xff, 0xfe, 0x00, 0x02, 0x01, 0x00, 0xff
    .byte 0xfe, 0x02, 0x01, 0x00, 0xff, 0xfe, 0x02, 0x01, 0x00, 0xff, 0xfe, 0x00
    .byte 0x02, 0x01, 0x00, 0xff, 0xfe, 0x02, 0x01, 0x00, 0xff, 0xfe, 0x02, 0x01
    .byte 0x00, 0xff, 0xfe, 0x00
.p2align 6
z5_ntt_out_lo:
    .long 0, 16, 2, 18, 1, 17
    .long 3, 19, 8, 24, 10, 26
    .long 9, 25, 11, 27
z5_ntt_out_hi:
    .long 4, 20, 6, 22, 5, 21
    .long 7, 23, 12, 28, 14, 30
    .long 13, 29, 15, 31
z5_inv_in_lo:
    .long 0, 4, 2, 6, 8, 12
    .long 10, 14, 16, 20, 18, 22
    .long 24, 28, 26, 30
z5_inv_in_hi:
    .long 1, 5, 3, 7, 9, 13
    .long 11, 15, 17, 21, 19, 23
    .long 25, 29, 27, 31
z5_reju_idx:
    .byte 0x00, 0x01, 0x02, 0x00, 0x03, 0x04, 0x05, 0x00, 0x06, 0x07, 0x08, 0x00
    .byte 0x09, 0x0a, 0x0b, 0x00, 0x0c, 0x0d, 0x0e, 0x00, 0x0f, 0x10, 0x11, 0x00
    .byte 0x12, 0x13, 0x14, 0x00, 0x15, 0x16, 0x17, 0x00, 0x18, 0x19, 0x1a, 0x00
    .byte 0x1b, 0x1c, 0x1d, 0x00, 0x1e, 0x1f, 0x20, 0x00, 0x21, 0x22, 0x23, 0x00
    .byte 0x24, 0x25, 0x26, 0x00, 0x27, 0x28, 0x29, 0x00, 0x2a, 0x2b, 0x2c, 0x00
    .byte 0x2d, 0x2e, 0x2f, 0x00
z5_p48_idx:
    .byte 0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x08, 0x09, 0x0a, 0x0c, 0x0d, 0x0e
    .byte 0x10, 0x11, 0x12, 0x14, 0x15, 0x16, 0x18, 0x19, 0x1a, 0x1c, 0x1d, 0x1e
    .byte 0x20, 0x21, 0x22, 0x24, 0x25, 0x26, 0x28, 0x29, 0x2a, 0x2c, 0x2d, 0x2e
    .byte 0x30, 0x31, 0x32, 0x34, 0x35, 0x36, 0x38, 0x39, 0x3a, 0x3c, 0x3d, 0x3e
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00
z5_p40_idx:
    .byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x10, 0x11
    .byte 0x12, 0x13, 0x14, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x20, 0x21, 0x22, 0x23
    .byte 0x24, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x30, 0x31, 0x32, 0x33, 0x34, 0x38
    .byte 0x39, 0x3a, 0x3b, 0x3c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00
z5_p36_idx:
    .byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x10, 0x11, 0x12
    .byte 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25
    .byte 0x26, 0x27, 0x28, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00
z5_p26_idx:
    .byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b
    .byte 0x0c, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a
    .byte 0x1b, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00
z5_p24_idx:
    .byte 0x00, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x10, 0x11, 0x12, 0x18, 0x19, 0x1a
    .byte 0x20, 0x21, 0x22, 0x28, 0x29, 0x2a, 0x30, 0x31, 0x32, 0x38, 0x39, 0x3a
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00
z5_p20_idx:
    .byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x10, 0x11
    .byte 0x12, 0x13, 0x14, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00
z5_z17_idx:
    .byte 0x00, 0x01, 0x02, 0x00, 0x02, 0x03, 0x04, 0x00, 0x04, 0x05, 0x06, 0x00
    .byte 0x06, 0x07, 0x08, 0x00, 0x09, 0x0a, 0x0b, 0x00, 0x0b, 0x0c, 0x0d, 0x00
    .byte 0x0d, 0x0e, 0x0f, 0x00, 0x0f, 0x10, 0x11, 0x00, 0x12, 0x13, 0x14, 0x00
    .byte 0x14, 0x15, 0x16, 0x00, 0x16, 0x17, 0x18, 0x00, 0x18, 0x19, 0x1a, 0x00
    .byte 0x1b, 0x1c, 0x1d, 0x00, 0x1d, 0x1e, 0x1f, 0x00, 0x1f, 0x20, 0x21, 0x00
    .byte 0x21, 0x22, 0x23, 0x00
z5_z17_tail:
    .byte 0x1c, 0x1d, 0x1e, 0x00, 0x1e, 0x1f, 0x20, 0x00, 0x20, 0x21, 0x22, 0x00
    .byte 0x22, 0x23, 0x24, 0x00, 0x25, 0x26, 0x27, 0x00, 0x27, 0x28, 0x29, 0x00
    .byte 0x29, 0x2a, 0x2b, 0x00, 0x2b, 0x2c, 0x2d, 0x00, 0x2e, 0x2f, 0x30, 0x00
    .byte 0x30, 0x31, 0x32, 0x00, 0x32, 0x33, 0x34, 0x00, 0x34, 0x35, 0x36, 0x00
    .byte 0x37, 0x38, 0x39, 0x00, 0x39, 0x3a, 0x3b, 0x00, 0x3b, 0x3c, 0x3d, 0x00
    .byte 0x3d, 0x3e, 0x3f, 0x00
z5_z17_shr:
    .long 0, 2, 4, 6, 0, 2
    .long 4, 6, 0, 2, 4, 6
    .long 0, 2, 4, 6
z5_z19_idx:
    .byte 0x00, 0x01, 0x02, 0x00, 0x02, 0x03, 0x04, 0x00, 0x05, 0x06, 0x07, 0x00
    .byte 0x07, 0x08, 0x09, 0x00, 0x0a, 0x0b, 0x0c, 0x00, 0x0c, 0x0d, 0x0e, 0x00
    .byte 0x0f, 0x10, 0x11, 0x00, 0x11, 0x12, 0x13, 0x00, 0x14, 0x15, 0x16, 0x00
    .byte 0x16, 0x17, 0x18, 0x00, 0x19, 0x1a, 0x1b, 0x00, 0x1b, 0x1c, 0x1d, 0x00
    .byte 0x1e, 0x1f, 0x20, 0x00, 0x20, 0x21, 0x22, 0x00, 0x23, 0x24, 0x25, 0x00
    .byte 0x25, 0x26, 0x27, 0x00
z5_z19_tail:
    .byte 0x18, 0x19, 0x1a, 0x00, 0x1a, 0x1b, 0x1c, 0x00, 0x1d, 0x1e, 0x1f, 0x00
    .byte 0x1f, 0x20, 0x21, 0x00, 0x22, 0x23, 0x24, 0x00, 0x24, 0x25, 0x26, 0x00
    .byte 0x27, 0x28, 0x29, 0x00, 0x29, 0x2a, 0x2b, 0x00, 0x2c, 0x2d, 0x2e, 0x00
    .byte 0x2e, 0x2f, 0x30, 0x00, 0x31, 0x32, 0x33, 0x00, 0x33, 0x34, 0x35, 0x00
    .byte 0x36, 0x37, 0x38, 0x00, 0x38, 0x39, 0x3a, 0x00, 0x3b, 0x3c, 0x3d, 0x00
    .byte 0x3d, 0x3e, 0x3f, 0x00
z5_z19_shr:
    .long 0, 4, 0, 4, 0, 4
    .long 0, 4, 0, 4, 0, 4
    .long 0, 4, 0, 4
z5_t1_idx:
    .byte 0x00, 0x01, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x02, 0x03, 0x00, 0x00
    .byte 0x03, 0x04, 0x00, 0x00, 0x05, 0x06, 0x00, 0x00, 0x06, 0x07, 0x00, 0x00
    .byte 0x07, 0x08, 0x00, 0x00, 0x08, 0x09, 0x00, 0x00, 0x0a, 0x0b, 0x00, 0x00
    .byte 0x0b, 0x0c, 0x00, 0x00, 0x0c, 0x0d, 0x00, 0x00, 0x0d, 0x0e, 0x00, 0x00
    .byte 0x0f, 0x10, 0x00, 0x00, 0x10, 0x11, 0x00, 0x00, 0x11, 0x12, 0x00, 0x00
    .byte 0x12, 0x13, 0x00, 0x00
z5_t1_tail:
    .byte 0x0c, 0x0d, 0x00, 0x00, 0x0d, 0x0e, 0x00, 0x00, 0x0e, 0x0f, 0x00, 0x00
    .byte 0x0f, 0x10, 0x00, 0x00, 0x11, 0x12, 0x00, 0x00, 0x12, 0x13, 0x00, 0x00
    .byte 0x13, 0x14, 0x00, 0x00, 0x14, 0x15, 0x00, 0x00, 0x16, 0x17, 0x00, 0x00
    .byte 0x17, 0x18, 0x00, 0x00, 0x18, 0x19, 0x00, 0x00, 0x19, 0x1a, 0x00, 0x00
    .byte 0x1b, 0x1c, 0x00, 0x00, 0x1c, 0x1d, 0x00, 0x00, 0x1d, 0x1e, 0x00, 0x00
    .byte 0x1e, 0x1f, 0x00, 0x00
z5_t1_shr:
    .long 0, 2, 4, 6, 0, 2
    .long 4, 6, 0, 2, 4, 6
    .long 0, 2, 4, 6
z5_t0_idx:
    .byte 0x00, 0x01, 0x00, 0x00, 0x01, 0x02, 0x03, 0x00, 0x03, 0x04, 0x00, 0x00
    .byte 0x04, 0x05, 0x06, 0x00, 0x06, 0x07, 0x08, 0x00, 0x08, 0x09, 0x00, 0x00
    .byte 0x09, 0x0a, 0x0b, 0x00, 0x0b, 0x0c, 0x00, 0x00, 0x0d, 0x0e, 0x00, 0x00
    .byte 0x0e, 0x0f, 0x10, 0x00, 0x10, 0x11, 0x00, 0x00, 0x11, 0x12, 0x13, 0x00
    .byte 0x13, 0x14, 0x15, 0x00, 0x15, 0x16, 0x00, 0x00, 0x16, 0x17, 0x18, 0x00
    .byte 0x18, 0x19, 0x00, 0x00
z5_t0_tail:
    .byte 0x06, 0x07, 0x00, 0x00, 0x07, 0x08, 0x09, 0x00, 0x09, 0x0a, 0x00, 0x00
    .byte 0x0a, 0x0b, 0x0c, 0x00, 0x0c, 0x0d, 0x0e, 0x00, 0x0e, 0x0f, 0x00, 0x00
    .byte 0x0f, 0x10, 0x11, 0x00, 0x11, 0x12, 0x00, 0x00, 0x13, 0x14, 0x00, 0x00
    .byte 0x14, 0x15, 0x16, 0x00, 0x16, 0x17, 0x00, 0x00, 0x17, 0x18, 0x19, 0x00
    .byte 0x19, 0x1a, 0x1b, 0x00, 0x1b, 0x1c, 0x00, 0x00, 0x1c, 0x1d, 0x1e, 0x00
    .byte 0x1e, 0x1f, 0x00, 0x00
z5_t0_shr:
    .long 0, 5, 2, 7, 4, 1
    .long 6, 3, 0, 5, 2, 7
    .long 4, 1, 6, 3
z5_e2_idx0:
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00
    .byte 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00
    .byte 0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00
    .byte 0x03, 0x00, 0x00, 0x00, 0x03, 0x04, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00
    .byte 0x04, 0x00, 0x00, 0x00, 0x04, 0x05, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00
    .byte 0x05, 0x00, 0x00, 0x00
z5_e2_idx1:
    .byte 0x06, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x06, 0x07, 0x00, 0x00
    .byte 0x07, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x07, 0x08, 0x00, 0x00
    .byte 0x08, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00
    .byte 0x09, 0x00, 0x00, 0x00, 0x09, 0x0a, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00
    .byte 0x0a, 0x00, 0x00, 0x00, 0x0a, 0x0b, 0x00, 0x00, 0x0b, 0x00, 0x00, 0x00
    .byte 0x0b, 0x00, 0x00, 0x00
z5_e2_shr:
    .long 0, 3, 6, 1, 4, 7
    .long 2, 5, 0, 3, 6, 1
    .long 4, 7, 2, 5
.p2align 6
z5_z_pos:
    .long 1, 513
    .long -3572223, -1830765815
    .long 3765607, 1929875198
    .long 3761513, 1927777021
    .long -3201494, -1640767044
    .long -2883726, -1477910808
    .long -3145678, -1612161320
    .long -3201430, -1640734244
    .long -601683, -308362795
    .long 3542485, 1815525077
    .long 2682288, 1374673747
    .long 2129892, 1091570561
    .long 3764867, 1929495947
    .long -1005239, -515185417
    .long 557458, 285697463
    .long -1221177, -625853735
z5_z_neg:
    .long -1, -513
    .long 3572223, 1830765815
    .long -3765607, -1929875198
    .long -3761513, -1927777021
    .long 3201494, 1640767044
    .long 2883726, 1477910808
    .long 3145678, 1612161320
    .long 3201430, 1640734244
    .long 601683, 308362795
    .long -3542485, -1815525077
    .long -2682288, -1374673747
    .long -2129892, -1091570561
    .long -3764867, -1929495947
    .long 1005239, 515185417
    .long -557458, -285697463
    .long 1221177, 625853735
z5_inv_f:   .long 16382, 8395782, -294725, -151046689
.p2align 6
z5_ntt_tw:
    .long -3370349, -3370349, -3370349, -3370349, -3370349, -3370349
    .long -3370349, -3370349, -4063053, -4063053, -4063053, -4063053
    .long -4063053, -4063053, -4063053, -4063053
    .long -1727305304, -1727305304, -1727305304, -1727305304, -1727305304, -1727305304
    .long -1727305304, -1727305304, -2082316400, -2082316400, -2082316400, -2082316400
    .long -2082316400, -2082316400, -2082316400, -2082316400
    .long 3602218, 3602218, 3602218, 3602218, 2740543, 2740543
    .long 2740543, 2740543, 3182878, 3182878, 3182878, 3182878
    .long -3586446, -3586446, -3586446, -3586446
    .long 1846138265, 1846138265, 1846138265, 1846138265, 1404529459, 1404529459
    .long 1404529459, 1404529459, 1631226336, 1631226336, 1631226336, 1631226336
    .long -1838055109, -1838055109, -1838055109, -1838055109
    .long 3073009, 3073009, 1277625, 1277625, 4183372, 4183372
    .long -3222807, -3222807, -2635473, -2635473, 3852015, 3852015
    .long -3121440, -3121440, -274060, -274060
    .long 1574918427, 1574918427, 654783359, 654783359, 2143979939, 2143979939
    .long -1651689966, -1651689966, -1350681039, -1350681039, 1974159335, 1974159335
    .long -1599739335, -1599739335, -140455867, -140455867
    .long 1753, -2659525, -1935420, -1455890, 1182243, 636927
    .long 87208, -3965306, 2660408, -59148, -1780227, 2772600
    .long -3956745, -3284915, -2296397, -3716946
    .long 898413, -1363007700, -991903578, -746144248, 605900043, 326425360
    .long 44694137, -2032221021, 1363460238, -30313375, -912367099, 1420958686
    .long -2027833504, -1683520342, -1176904444, -1904936414
    .long -1363007700, -1363007700, -746144248, -746144248, 326425360, 326425360
    .long -2032221021, -2032221021, -30313375, -30313375, 1420958686, 1420958686
    .long -1683520342, -1683520342, -1904936414, -1904936414
    .long 2663378, 2663378, 2663378, 2663378, 2663378, 2663378
    .long 2663378, 2663378, -1674615, -1674615, -1674615, -1674615
    .long -1674615, -1674615, -1674615, -1674615
    .long 1364982364, 1364982364, 1364982364, 1364982364, 1364982364, 1364982364
    .long 1364982364, 1364982364, -858240904, -858240904, -858240904, -858240904
    .long -858240904, -858240904, -858240904, -858240904
    .long -3110818, -3110818, -3110818, -3110818, 3704823, 3704823
    .long 3704823, 3704823, 2101410, 2101410, 2101410, 2101410
    .long 1159875, 1159875, 1159875, 1159875
    .long -1594295555, -1594295555, -1594295555, -1594295555, 1898723372, 1898723372
    .long 1898723372, 1898723372, 1076973524, 1076973524, 1076973524, 1076973524
    .long 594436433, 594436433, 594436433, 594436433
    .long 2508980, 2508980, 2028118, 2028118, 2811291, 2811291
    .long -2983781, -2983781, 1937570, 1937570, -3815725, -3815725
    .long -1109516, -1109516, 4158088, 4158088
    .long 1285853323, 1285853323, 1039411342, 1039411342, 1440787840, 1440787840
    .long -1529189038, -1529189038, 993005454, 993005454, -1955560694, -1955560694
    .long -568627424, -568627424, 2131021878, 2131021878
    .long -27812, 1009365, 822541, -2454145, -1685153, 2678278
    .long -3410568, -3768948, -1979497, -3956944, 1596822, -3759465
    .long -3551006, -250446, 635956, -2455377
    .long -14253662, 517299994, 421552614, -1257750362, -863641633, 1372618620
    .long -1747917558, -1931587462, -1014493059, -2027935492, 818371958, -1926727420
    .long -1819892093, -128353682, 325927722, -1258381762
    .long 517299994, 517299994, -1257750362, -1257750362, 1372618620, 1372618620
    .long -1931587462, -1931587462, -2027935492, -2027935492, -1926727420, -1926727420
    .long -128353682, -128353682, -1258381762, -1258381762
    .long -3524442, -3524442, -3524442, -3524442, -3524442, -3524442
    .long -3524442, -3524442, -434125, -434125, -434125, -434125
    .long -434125, -434125, -434125, -434125
    .long -1806278032, -1806278032, -1806278032, -1806278032, -1806278032, -1806278032
    .long -1806278032, -1806278032, -222489248, -222489248, -222489248, -222489248
    .long -222489248, -222489248, -222489248, -222489248
    .long 394148, 394148, 394148, 394148, 1095468, 1095468
    .long 1095468, 1095468, 928749, 928749, 928749, 928749
    .long -3506380, -3506380, -3506380, -3506380
    .long 202001019, 202001019, 202001019, 202001019, 561427818, 561427818
    .long 561427818, 561427818, 475984260, 475984260, 475984260, 475984260
    .long -1797021249, -1797021249, -1797021249, -1797021249
    .long 1528066, 1528066, 482649, 482649, -565603, -565603
    .long 169688, 169688, 1148858, 1148858, -2962264, -2962264
    .long 2462444, 2462444, -3334383, -3334383
    .long 783134478, 783134478, 247357819, 247357819, -289871779, -289871779
    .long 86965173, 86965173, 588790216, 588790216, -1518161567, -1518161567
    .long 1262003603, 1262003603, -1708872713, -1708872713
    .long -4146264, 2192938, -1772588, -1727088, 3747250, 1239911
    .long 2296099, -3838479, 2387513, -268456, -3611750, -3180456
    .long 3195676, 1254190, 2642980, -12417
    .long -2124962073, 1123881663, -908452108, -885133339, 1920467227, 635454918
    .long 1176751719, -1967222129, 1223601433, -137583815, -1851023419, -1629985060
    .long 1637785316, 642772911, 1354528380, -6363718
    .long 1123881663, 1123881663, -885133339, -885133339, 635454918, 635454918
    .long -1967222129, -1967222129, -137583815, -137583815, -1629985060, -1629985060
    .long 642772911, 642772911, -6363718, -6363718
    .long 676590, 676590, 676590, 676590, 676590, 676590
    .long 676590, 676590, -1335936, -1335936, -1335936, -1335936
    .long -1335936, -1335936, -1335936, -1335936
    .long 346752664, 346752664, 346752664, 346752664, 346752664, 346752664
    .long 346752664, 346752664, -684667771, -684667771, -684667771, -684667771
    .long -684667771, -684667771, -684667771, -684667771
    .long 2071829, 2071829, 2071829, 2071829, 3241972, 3241972
    .long 3241972, 3241972, -4018989, -4018989, -4018989, -4018989
    .long 2156050, 2156050, 2156050, 2156050
    .long 1061813248, 1061813248, 1061813248, 1061813248, 1661512036, 1661512036
    .long 1661512036, 1661512036, -2059733581, -2059733581, -2059733581, -2059733581
    .long 1104976547, 1104976547, 1104976547, 1104976547
    .long -4166425, -4166425, -3488383, -3488383, 1736313, 1736313
    .long 235407, 235407, 1987814, 1987814, -3197248, -3197248
    .long -3250154, -3250154, 3258457, 3258457
    .long -2135294594, -2135294594, -1787797779, -1787797779, 889861155, 889861155
    .long 120646188, 120646188, 1018755525, 1018755525, -1638590967, -1638590967
    .long -1665705315, -1665705315, 1669960606, 1669960606
    .long 2998219, -89301, 141835, 2513018, -458740, 4040196
    .long -1921994, -3472069, -1354892, -1310261, 613238, -2218467
    .long 2039144, -818761, -1879878, -2178965
    .long 1536588520, -45766801, 72690498, 1287922800, -235104446, 2070602178
    .long -985022747, -1779436847, -694382729, -671509323, 314284737, -1136965286
    .long 1045062172, -419615363, -963438279, -1116720494
    .long -45766801, -45766801, 1287922800, 1287922800, 2070602178, 2070602178
    .long -1779436847, -1779436847, -671509323, -671509323, -1136965286, -1136965286
    .long -419615363, -419615363, -1116720494, -1116720494
    .long -3227876, -3227876, -3227876, -3227876, -3227876, -3227876
    .long -3227876, -3227876, 1714295, 1714295, 1714295, 1714295
    .long 1714295, 1714295, 1714295, 1714295
    .long -1654287830, -1654287830, -1654287830, -1654287830, -1654287830, -1654287830
    .long -1654287830, -1654287830, 878576921, 878576921, 878576921, 878576921
    .long 878576921, 878576921, 878576921, 878576921
    .long 3415069, 3415069, 3415069, 3415069, -817536, -817536
    .long -817536, -817536, 1759347, 1759347, 1759347, 1759347
    .long -3574466, -3574466, -3574466, -3574466
    .long 1750224323, 1750224323, 1750224323, 1750224323, -418987550, -418987550
    .long -418987550, -418987550, 901666090, 901666090, 901666090, 901666090
    .long -1831915353, -1831915353, -1831915353, -1831915353
    .long -2579253, -2579253, 1787943, 1787943, 3482206, 3482206
    .long -4182915, -4182915, -2391089, -2391089, -2254727, -2254727
    .long -1300016, -1300016, -2362063, -2362063
    .long -1321868265, -1321868265, 916321552, 916321552, 1784632064, 1784632064
    .long -2143745726, -2143745726, -1225434135, -1225434135, -1155548552, -1155548552
    .long -666258756, -666258756, -1210558298, -1210558298
    .long -1623354, -2374402, 2105286, -2033807, -1476985, 2491325
    .long 1994046, -1393159, 586241, 527981, -1179613, -2743411
    .long 507927, -724804, -1187885, -1834526
    .long -831969619, -1216882040, 1078959975, -1042326957, -756955444, 1276805128
    .long 1021949428, -713994583, 300448763, 270590488, -604552167, -1405999311
    .long 260312805, -371462360, -608791570, -940195359
    .long -1216882040, -1216882040, -1042326957, -1042326957, 1276805128, 1276805128
    .long -713994583, -713994583, 270590488, 270590488, -1405999311, -1405999311
    .long -371462360, -371462360, -940195359, -940195359
    .long 2453983, 2453983, 2453983, 2453983, 2453983, 2453983
    .long 2453983, 2453983, 1460718, 1460718, 1460718, 1460718
    .long 1460718, 1460718, 1460718, 1460718
    .long 1257667337, 1257667337, 1257667337, 1257667337, 1257667337, 1257667337
    .long 1257667337, 1257667337, 748618600, 748618600, 748618600, 748618600
    .long 748618600, 748618600, 748618600, 748618600
    .long 3756790, 3756790, 3756790, 3756790, -1716988, -1716988
    .long -1716988, -1716988, -1935799, -1935799, -1935799, -1935799
    .long -3950053, -3950053, -3950053, -3950053
    .long 1925356481, 1925356481, 1925356481, 1925356481, -879957084, -879957084
    .long -879957084, -879957084, -992097815, -992097815, -992097815, -992097815
    .long -2024403852, -2024403852, -2024403852, -2024403852
    .long -1317678, -1317678, 2461387, 2461387, 3901472, 3901472
    .long -1226661, -1226661, 3035980, 3035980, 621164, 621164
    .long 2925816, 2925816, 3374250, 3374250
    .long -675310538, -675310538, 1261461890, 1261461890, 1999506068, 1999506068
    .long -628664287, -628664287, 1555941048, 1555941048, 318346816, 318346816
    .long 1499481951, 1499481951, 1729304568, 1729304568
    .long -3033742, 2647994, -338420, 3009748, 3980599, -1615530
    .long 2569011, 1723229, -2612853, 749577, 4148469, -4022750
    .long 1665318, 1163598, 2028038, -3369273
    .long -1554794072, 1357098057, -173440395, 1542497137, 2040058690, -827959816
    .long 1316619236, 883155599, -1339088280, 384158533, 2126092136, -2061661095
    .long 853476187, 596344473, 1039370342, -1726753853
    .long 1357098057, 1357098057, 1542497137, 1542497137, -827959816, -827959816
    .long 883155599, 883155599, 384158533, 384158533, -2061661095, -2061661095
    .long 596344473, 596344473, -1726753853, -1726753853
    .long -642628, -642628, -642628, -642628, -642628, -642628
    .long -642628, -642628, -3585098, -3585098, -3585098, -3585098
    .long -3585098, -3585098, -3585098, -3585098
    .long -329347125, -329347125, -329347125, -329347125, -329347125, -329347125
    .long -329347125, -329347125, -1837364258, -1837364258, -1837364258, -1837364258
    .long -1837364258, -1837364258, -1837364258, -1837364258
    .long -2897314, -2897314, -2897314, -2897314, 556856, 556856
    .long 556856, 556856, 3192354, 3192354, 3192354, 3192354
    .long 3870317, 3870317, 3870317, 3870317
    .long -1484874664, -1484874664, -1484874664, -1484874664, 285388938, 285388938
    .long 285388938, 285388938, 1636082790, 1636082790, 1636082790, 1636082790
    .long 1983539117, 1983539117, 1983539117, 1983539117
    .long 1356448, 1356448, -2775755, -2775755, -3467665, -3467665
    .long 2312838, 2312838, 2683270, 2683270, -2778788, -2778788
    .long -653275, -653275, -459163, -459163
    .long 695180180, 695180180, -1422575624, -1422575624, -1777179795, -1777179795
    .long 1185330464, 1185330464, 1375177022, 1375177022, -1424130038, -1424130038
    .long -334803717, -334803717, -235321234, -235321234
    .long 3994671, -1370517, -11879, 3020393, 3105558, 508145
    .long -1103344, -553718, 3363542, 545376, 214880, -770441
    .long 860144, 140244, 3430436, -1514152
    .long 2047270596, -702390549, -6087993, 1547952704, 1591599803, 260424530
    .long -565464272, -283780712, 1723816713, 279505433, 110126092, -394851342
    .long 440824168, 71875110, 1758099917, -776003547
    .long -702390549, -702390549, 1547952704, 1547952704, 260424530, 260424530
    .long -283780712, -283780712, 279505433, 279505433, -394851342, -394851342
    .long 71875110, 71875110, -776003547, -776003547
    .long 2815639, 2815639, 2815639, 2815639, 2815639, 2815639
    .long 2815639, 2815639, 2283733, 2283733, 2283733, 2283733
    .long 2283733, 2283733, 2283733, 2283733
    .long 1443016191, 1443016191, 1443016191, 1443016191, 1443016191, 1443016191
    .long 1443016191, 1443016191, 1170414139, 1170414139, 1170414139, 1170414139
    .long 1170414139, 1170414139, 1170414139, 1170414139
    .long 2917338, 2917338, 2917338, 2917338, 3345963, 3345963
    .long 3345963, 3345963, 1853806, 1853806, 1853806, 1853806
    .long 1858416, 1858416, 1858416, 1858416
    .long 1495136972, 1495136972, 1495136972, 1495136972, 1714807468, 1714807468
    .long 1714807468, 1714807468, 950076368, 950076368, 950076368, 950076368
    .long 952438995, 952438995, 952438995, 952438995
    .long 348812, 348812, -327848, -327848, -3818627, -3818627
    .long -1922253, -1922253, 1011223, 1011223, -2354215, -2354215
    .long -2236726, -2236726, 1744507, 1744507
    .long 178766299, 178766299, -168022240, -168022240, -1957047970, -1957047970
    .long -985155484, -985155484, 518252220, 518252220, -1206536194, -1206536194
    .long -1146323031, -1146323031, 894060583, 894060583
    .long -2185084, 2358373, 3123762, -2193087, -303005, -3974485
    .long 3531229, -3773731, -3014420, 2926054, -1716814, -392707
    .long 1900052, 1054478, -781875, -731434
    .long -1119856484, 1208667171, 1600929361, -1123958025, -155290192, -2036925262
    .long 1809756372, -1934038751, -1544891539, 1499603926, -879867909, -201262505
    .long 973777462, 540420426, -400711272, -374860238
    .long 1208667171, 1208667171, -1123958025, -1123958025, -2036925262, -2036925262
    .long -1934038751, -1934038751, 1499603926, 1499603926, -201262505, -201262505
    .long 540420426, 540420426, -374860238, -374860238
.p2align 6
z5_inv_tw:
    .long 731434, 781875, -1054478, -1900052, 3773731, -3531229
    .long 3974485, 303005, 392707, 1716814, -2926054, 3014420
    .long 2193087, -3123762, -2358373, 2185084
    .long 374860238, 400711272, -540420426, -973777462, 1934038751, -1809756372
    .long 2036925262, 155290192, 201262505, 879867909, -1499603926, 1544891539
    .long 1123958025, -1600929361, -1208667171, 1119856484
    .long 400711272, 400711272, -973777462, -973777462, -1809756372, -1809756372
    .long 155290192, 155290192, 879867909, 879867909, 1544891539, 1544891539
    .long -1600929361, -1600929361, 1119856484, 1119856484
    .long -1744507, -1744507, 2236726, 2236726, 1922253, 1922253
    .long 3818627, 3818627, 2354215, 2354215, -1011223, -1011223
    .long 327848, 327848, -348812, -348812
    .long -894060583, -894060583, 1146323031, 1146323031, 985155484, 985155484
    .long 1957047970, 1957047970, 1206536194, 1206536194, -518252220, -518252220
    .long 168022240, 168022240, -178766299, -178766299
    .long -1858416, -1858416, -1858416, -1858416, -3345963, -3345963
    .long -3345963, -3345963, -1853806, -1853806, -1853806, -1853806
    .long -2917338, -2917338, -2917338, -2917338
    .long -952438995, -952438995, -952438995, -952438995, -1714807468, -1714807468
    .long -1714807468, -1714807468, -950076368, -950076368, -950076368, -950076368
    .long -1495136972, -1495136972, -1495136972, -1495136972
    .long -2283733, -2283733, -2283733, -2283733, -2815639, -2815639
    .long -2815639, -2815639, -2283733, -2283733, -2283733, -2283733
    .long -2815639, -2815639, -2815639, -2815639
    .long -1170414139, -1170414139, -1170414139, -1170414139, -1443016191, -1443016191
    .long -1443016191, -1443016191, -1170414139, -1170414139, -1170414139, -1170414139
    .long -1443016191, -1443016191, -1443016191, -1443016191
    .long 1514152, -3430436, -140244, -860144, 553718, 1103344
    .long -508145, -3105558, 770441, -214880, -545376, -3363542
    .long -3020393, 11879, 1370517, -3994671
    .long 776003547, -1758099917, -71875110, -440824168, 283780712, 565464272
    .long -260424530, -1591599803, 394851342, -110126092, -279505433, -1723816713
    .long -1547952704, 6087993, 702390549, -2047270596
    .long -1758099917, -1758099917, -440824168, -440824168, 565464272, 565464272
    .long -1591599803, -1591599803, -110126092, -110126092, -1723816713, -1723816713
    .long 6087993, 6087993, -2047270596, -2047270596
    .long 459163, 459163, 653275, 653275, -2312838, -2312838
    .long 3467665, 3467665, 2778788, 2778788, -2683270, -2683270
    .long 2775755, 2775755, -1356448, -1356448
    .long 235321234, 235321234, 334803717, 334803717, -1185330464, -1185330464
    .long 1777179795, 1777179795, 1424130038, 1424130038, -1375177022, -1375177022
    .long 1422575624, 1422575624, -695180180, -695180180
    .long -3870317, -3870317, -3870317, -3870317, -556856, -556856
    .long -556856, -556856, -3192354, -3192354, -3192354, -3192354
    .long 2897314, 2897314, 2897314, 2897314
    .long -1983539117, -1983539117, -1983539117, -1983539117, -285388938, -285388938
    .long -285388938, -285388938, -1636082790, -1636082790, -1636082790, -1636082790
    .long 1484874664, 1484874664, 1484874664, 1484874664
    .long 3585098, 3585098, 3585098, 3585098, 642628, 642628
    .long 642628, 642628, 3585098, 3585098, 3585098, 3585098
    .long 642628, 642628, 642628, 642628
    .long 1837364258, 1837364258, 1837364258, 1837364258, 329347125, 329347125
    .long 329347125, 329347125, 1837364258, 1837364258, 1837364258, 1837364258
    .long 329347125, 329347125, 329347125, 329347125
    .long 3369273, -2028038, -1163598, -1665318, -1723229, -2569011
    .long 1615530, -3980599, 4022750, -4148469, -749577, 2612853
    .long -3009748, 338420, -2647994, 3033742
    .long 1726753853, -1039370342, -596344473, -853476187, -883155599, -1316619236
    .long 827959816, -2040058690, 2061661095, -2126092136, -384158533, 1339088280
    .long -1542497137, 173440395, -1357098057, 1554794072
    .long -1039370342, -1039370342, -853476187, -853476187, -1316619236, -1316619236
    .long -2040058690, -2040058690, -2126092136, -2126092136, 1339088280, 1339088280
    .long 173440395, 173440395, 1554794072, 1554794072
    .long -3374250, -3374250, -2925816, -2925816, 1226661, 1226661
    .long -3901472, -3901472, -621164, -621164, -3035980, -3035980
    .long -2461387, -2461387, 1317678, 1317678
    .long -1729304568, -1729304568, -1499481951, -1499481951, 628664287, 628664287
    .long -1999506068, -1999506068, -318346816, -318346816, -1555941048, -1555941048
    .long -1261461890, -1261461890, 675310538, 675310538
    .long 3950053, 3950053, 3950053, 3950053, 1716988, 1716988
    .long 1716988, 1716988, 1935799, 1935799, 1935799, 1935799
    .long -3756790, -3756790, -3756790, -3756790
    .long 2024403852, 2024403852, 2024403852, 2024403852, 879957084, 879957084
    .long 879957084, 879957084, 992097815, 992097815, 992097815, 992097815
    .long -1925356481, -1925356481, -1925356481, -1925356481
    .long -1460718, -1460718, -1460718, -1460718, -2453983, -2453983
    .long -2453983, -2453983, -1460718, -1460718, -1460718, -1460718
    .long -2453983, -2453983, -2453983, -2453983
    .long -748618600, -748618600, -748618600, -748618600, -1257667337, -1257667337
    .long -1257667337, -1257667337, -748618600, -748618600, -748618600, -748618600
    .long -1257667337, -1257667337, -1257667337, -1257667337
    .long 1834526, 1187885, 724804, -507927, 1393159, -1994046
    .long -2491325, 1476985, 2743411, 1179613, -527981, -586241
    .long 2033807, -2105286, 2374402, 1623354
    .long 940195359, 608791570, 371462360, -260312805, 713994583, -1021949428
    .long -1276805128, 756955444, 1405999311, 604552167, -270590488, -300448763
    .long 1042326957, -1078959975, 1216882040, 831969619
    .long 608791570, 608791570, -260312805, -260312805, -1021949428, -1021949428
    .long 756955444, 756955444, 604552167, 604552167, -300448763, -300448763
    .long -1078959975, -1078959975, 831969619, 831969619
    .long 2362063, 2362063, 1300016, 1300016, 4182915, 4182915
    .long -3482206, -3482206, 2254727, 2254727, 2391089, 2391089
    .long -1787943, -1787943, 2579253, 2579253
    .long 1210558298, 1210558298, 666258756, 666258756, 2143745726, 2143745726
    .long -1784632064, -1784632064, 1155548552, 1155548552, 1225434135, 1225434135
    .long -916321552, -916321552, 1321868265, 1321868265
    .long 3574466, 3574466, 3574466, 3574466, 817536, 817536
    .long 817536, 817536, -1759347, -1759347, -1759347, -1759347
    .long -3415069, -3415069, -3415069, -3415069
    .long 1831915353, 1831915353, 1831915353, 1831915353, 418987550, 418987550
    .long 418987550, 418987550, -901666090, -901666090, -901666090, -901666090
    .long -1750224323, -1750224323, -1750224323, -1750224323
    .long -1714295, -1714295, -1714295, -1714295, 3227876, 3227876
    .long 3227876, 3227876, -1714295, -1714295, -1714295, -1714295
    .long 3227876, 3227876, 3227876, 3227876
    .long -878576921, -878576921, -878576921, -878576921, 1654287830, 1654287830
    .long 1654287830, 1654287830, -878576921, -878576921, -878576921, -878576921
    .long 1654287830, 1654287830, 1654287830, 1654287830
    .long 2178965, 1879878, 818761, -2039144, 3472069, 1921994
    .long -4040196, 458740, 2218467, -613238, 1310261, 1354892
    .long -2513018, -141835, 89301, -2998219
    .long 1116720494, 963438279, 419615363, -1045062172, 1779436847, 985022747
    .long -2070602178, 235104446, 1136965286, -314284737, 671509323, 694382729
    .long -1287922800, -72690498, 45766801, -1536588520
    .long 963438279, 963438279, -1045062172, -1045062172, 985022747, 985022747
    .long 235104446, 235104446, -314284737, -314284737, 694382729, 694382729
    .long -72690498, -72690498, -1536588520, -1536588520
    .long -3258457, -3258457, 3250154, 3250154, -235407, -235407
    .long -1736313, -1736313, 3197248, 3197248, -1987814, -1987814
    .long 3488383, 3488383, 4166425, 4166425
    .long -1669960606, -1669960606, 1665705315, 1665705315, -120646188, -120646188
    .long -889861155, -889861155, 1638590967, 1638590967, -1018755525, -1018755525
    .long 1787797779, 1787797779, 2135294594, 2135294594
    .long -2156050, -2156050, -2156050, -2156050, -3241972, -3241972
    .long -3241972, -3241972, 4018989, 4018989, 4018989, 4018989
    .long -2071829, -2071829, -2071829, -2071829
    .long -1104976547, -1104976547, -1104976547, -1104976547, -1661512036, -1661512036
    .long -1661512036, -1661512036, 2059733581, 2059733581, 2059733581, 2059733581
    .long -1061813248, -1061813248, -1061813248, -1061813248
    .long 1335936, 1335936, 1335936, 1335936, -676590, -676590
    .long -676590, -676590, 1335936, 1335936, 1335936, 1335936
    .long -676590, -676590, -676590, -676590
    .long 684667771, 684667771, 684667771, 684667771, -346752664, -346752664
    .long -346752664, -346752664, 684667771, 684667771, 684667771, 684667771
    .long -346752664, -346752664, -346752664, -346752664
    .long 12417, -2642980, -1254190, -3195676, 3838479, -2296099
    .long -1239911, -3747250, 3180456, 3611750, 268456, -2387513
    .long 1727088, 1772588, -2192938, 4146264
    .long 6363718, -1354528380, -642772911, -1637785316, 1967222129, -1176751719
    .long -635454918, -1920467227, 1629985060, 1851023419, 137583815, -1223601433
    .long 885133339, 908452108, -1123881663, 2124962073
    .long -1354528380, -1354528380, -1637785316, -1637785316, -1176751719, -1176751719
    .long -1920467227, -1920467227, 1851023419, 1851023419, -1223601433, -1223601433
    .long 908452108, 908452108, 2124962073, 2124962073
    .long 3334383, 3334383, -2462444, -2462444, -169688, -169688
    .long 565603, 565603, 2962264, 2962264, -1148858, -1148858
    .long -482649, -482649, -1528066, -1528066
    .long 1708872713, 1708872713, -1262003603, -1262003603, -86965173, -86965173
    .long 289871779, 289871779, 1518161567, 1518161567, -588790216, -588790216
    .long -247357819, -247357819, -783134478, -783134478
    .long 3506380, 3506380, 3506380, 3506380, -1095468, -1095468
    .long -1095468, -1095468, -928749, -928749, -928749, -928749
    .long -394148, -394148, -394148, -394148
    .long 1797021249, 1797021249, 1797021249, 1797021249, -561427818, -561427818
    .long -561427818, -561427818, -475984260, -475984260, -475984260, -475984260
    .long -202001019, -202001019, -202001019, -202001019
    .long 434125, 434125, 434125, 434125, 3524442, 3524442
    .long 3524442, 3524442, 434125, 434125, 434125, 434125
    .long 3524442, 3524442, 3524442, 3524442
    .long 222489248, 222489248, 222489248, 222489248, 1806278032, 1806278032
    .long 1806278032, 1806278032, 222489248, 222489248, 222489248, 222489248
    .long 1806278032, 1806278032, 1806278032, 1806278032
    .long 2455377, -635956, 250446, 3551006, 3768948, 3410568
    .long -2678278, 1685153, 3759465, -1596822, 3956944, 1979497
    .long 2454145, -822541, -1009365, 27812
    .long 1258381762, -325927722, 128353682, 1819892093, 1931587462, 1747917558
    .long -1372618620, 863641633, 1926727420, -818371958, 2027935492, 1014493059
    .long 1257750362, -421552614, -517299994, 14253662
    .long -325927722, -325927722, 1819892093, 1819892093, 1747917558, 1747917558
    .long 863641633, 863641633, -818371958, -818371958, 1014493059, 1014493059
    .long -421552614, -421552614, 14253662, 14253662
    .long -4158088, -4158088, 1109516, 1109516, 2983781, 2983781
    .long -2811291, -2811291, 3815725, 3815725, -1937570, -1937570
    .long -2028118, -2028118, -2508980, -2508980
    .long -2131021878, -2131021878, 568627424, 568627424, 1529189038, 1529189038
    .long -1440787840, -1440787840, 1955560694, 1955560694, -993005454, -993005454
    .long -1039411342, -1039411342, -1285853323, -1285853323
    .long -1159875, -1159875, -1159875, -1159875, -3704823, -3704823
    .long -3704823, -3704823, -2101410, -2101410, -2101410, -2101410
    .long 3110818, 3110818, 3110818, 3110818
    .long -594436433, -594436433, -594436433, -594436433, -1898723372, -1898723372
    .long -1898723372, -1898723372, -1076973524, -1076973524, -1076973524, -1076973524
    .long 1594295555, 1594295555, 1594295555, 1594295555
    .long 1674615, 1674615, 1674615, 1674615, -2663378, -2663378
    .long -2663378, -2663378, 1674615, 1674615, 1674615, 1674615
    .long -2663378, -2663378, -2663378, -2663378
    .long 858240904, 858240904, 858240904, 858240904, -1364982364, -1364982364
    .long -1364982364, -1364982364, 858240904, 858240904, 858240904, 858240904
    .long -1364982364, -1364982364, -1364982364, -1364982364
    .long 3716946, 2296397, 3284915, 3956745, 3965306, -87208
    .long -636927, -1182243, -2772600, 1780227, 59148, -2660408
    .long 1455890, 1935420, 2659525, -1753
    .long 1904936414, 1176904444, 1683520342, 2027833504, 2032221021, -44694137
    .long -326425360, -605900043, -1420958686, 912367099, 30313375, -1363460238
    .long 746144248, 991903578, 1363007700, -898413
    .long 1176904444, 1176904444, 2027833504, 2027833504, -44694137, -44694137
    .long -605900043, -605900043, 912367099, 912367099, -1363460238, -1363460238
    .long 991903578, 991903578, -898413, -898413
    .long 274060, 274060, 3121440, 3121440, 3222807, 3222807
    .long -4183372, -4183372, -3852015, -3852015, 2635473, 2635473
    .long -1277625, -1277625, -3073009, -3073009
    .long 140455867, 140455867, 1599739335, 1599739335, 1651689966, 1651689966
    .long -2143979939, -2143979939, -1974159335, -1974159335, 1350681039, 1350681039
    .long -654783359, -654783359, -1574918427, -1574918427
    .long 3586446, 3586446, 3586446, 3586446, -2740543, -2740543
    .long -2740543, -2740543, -3182878, -3182878, -3182878, -3182878
    .long -3602218, -3602218, -3602218, -3602218
    .long 1838055109, 1838055109, 1838055109, 1838055109, -1404529459, -1404529459
    .long -1404529459, -1404529459, -1631226336, -1631226336, -1631226336, -1631226336
    .long -1846138265, -1846138265, -1846138265, -1846138265
    .long 4063053, 4063053, 4063053, 4063053, 3370349, 3370349
    .long 3370349, 3370349, 4063053, 4063053, 4063053, 4063053
    .long 3370349, 3370349, 3370349, 3370349
    .long 2082316400, 2082316400, 2082316400, 2082316400, 1727305304, 1727305304
    .long 1727305304, 1727305304, 2082316400, 2082316400, 2082316400, 2082316400
    .long 1727305304, 1727305304, 1727305304, 1727305304

/* NTT, 1 pass over 16 ZMM (zmm16..31), two interleaved pairs */
FUNC_BEGIN(turkey_mldsa_ntt_avx512)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    movl    $0xAAAA, %eax
    kmovw   %eax, %k1
    vmovdqa64 z5_q(%rip), %zmm0
    vmovdqa64 z5_ntt_out_lo(%rip), %zmm14
    vmovdqa64 z5_ntt_out_hi(%rip), %zmm15
    vmovdqu32 0(ARG1), %zmm16
    vmovdqu32 64(ARG1), %zmm17
    vmovdqu32 128(ARG1), %zmm18
    vmovdqu32 192(ARG1), %zmm19
    vmovdqu32 256(ARG1), %zmm20
    vmovdqu32 320(ARG1), %zmm21
    vmovdqu32 384(ARG1), %zmm22
    vmovdqu32 448(ARG1), %zmm23
    vmovdqu32 512(ARG1), %zmm24
    vmovdqu32 576(ARG1), %zmm25
    vmovdqu32 640(ARG1), %zmm26
    vmovdqu32 704(ARG1), %zmm27
    vmovdqu32 768(ARG1), %zmm28
    vmovdqu32 832(ARG1), %zmm29
    vmovdqu32 896(ARG1), %zmm30
    vmovdqu32 960(ARG1), %zmm31
    vpbroadcastd z5_z_pos+8(%rip), %zmm9
    vpbroadcastd z5_z_pos+12(%rip), %zmm10
    BAR_CT2_REG %zmm16, %zmm24, %zmm9, %zmm10, %zmm17, %zmm25, %zmm9, %zmm10
    BAR_CT2_REG %zmm18, %zmm26, %zmm9, %zmm10, %zmm19, %zmm27, %zmm9, %zmm10
    BAR_CT2_REG %zmm20, %zmm28, %zmm9, %zmm10, %zmm21, %zmm29, %zmm9, %zmm10
    BAR_CT2_REG %zmm22, %zmm30, %zmm9, %zmm10, %zmm23, %zmm31, %zmm9, %zmm10
    vpbroadcastd z5_z_pos+16(%rip), %zmm9
    vpbroadcastd z5_z_pos+20(%rip), %zmm10
    vpbroadcastd z5_z_pos+24(%rip), %zmm11
    vpbroadcastd z5_z_pos+28(%rip), %zmm12
    BAR_CT2_REG %zmm16, %zmm20, %zmm9, %zmm10, %zmm24, %zmm28, %zmm11, %zmm12
    BAR_CT2_REG %zmm17, %zmm21, %zmm9, %zmm10, %zmm25, %zmm29, %zmm11, %zmm12
    BAR_CT2_REG %zmm18, %zmm22, %zmm9, %zmm10, %zmm26, %zmm30, %zmm11, %zmm12
    BAR_CT2_REG %zmm19, %zmm23, %zmm9, %zmm10, %zmm27, %zmm31, %zmm11, %zmm12
    vpbroadcastd z5_z_pos+32(%rip), %zmm9
    vpbroadcastd z5_z_pos+36(%rip), %zmm10
    vpbroadcastd z5_z_pos+40(%rip), %zmm11
    vpbroadcastd z5_z_pos+44(%rip), %zmm12
    BAR_CT2_REG %zmm16, %zmm18, %zmm9, %zmm10, %zmm20, %zmm22, %zmm11, %zmm12
    BAR_CT2_REG %zmm17, %zmm19, %zmm9, %zmm10, %zmm21, %zmm23, %zmm11, %zmm12
    vpbroadcastd z5_z_pos+48(%rip), %zmm9
    vpbroadcastd z5_z_pos+52(%rip), %zmm10
    vpbroadcastd z5_z_pos+56(%rip), %zmm11
    vpbroadcastd z5_z_pos+60(%rip), %zmm12
    BAR_CT2_REG %zmm24, %zmm26, %zmm9, %zmm10, %zmm28, %zmm30, %zmm11, %zmm12
    BAR_CT2_REG %zmm25, %zmm27, %zmm9, %zmm10, %zmm29, %zmm31, %zmm11, %zmm12
    leaq    z5_ntt_tw(%rip), %r10
    vpbroadcastd z5_z_pos+64(%rip), %zmm9
    vpbroadcastd z5_z_pos+68(%rip), %zmm10
    vpbroadcastd z5_z_pos+72(%rip), %zmm11
    vpbroadcastd z5_z_pos+76(%rip), %zmm12
    BAR_CT2_REG %zmm16, %zmm17, %zmm9, %zmm10, %zmm18, %zmm19, %zmm11, %zmm12
    vshufi64x2 $0x44, %zmm17, %zmm16, %zmm9
    vshufi64x2 $0xEE, %zmm17, %zmm16, %zmm17
    vshufi64x2 $0x44, %zmm19, %zmm18, %zmm11
    vshufi64x2 $0xEE, %zmm19, %zmm18, %zmm19
    BAR_CT2_MEM %zmm9, %zmm17, 0, 64, 64, %zmm11, %zmm19, 576, 640, 640
    vshufi64x2 $0x88, %zmm17, %zmm9, %zmm16
    vshufi64x2 $0xDD, %zmm17, %zmm9, %zmm17
    vshufi64x2 $0x88, %zmm19, %zmm11, %zmm18
    vshufi64x2 $0xDD, %zmm19, %zmm11, %zmm19
    BAR_CT2_MEM %zmm16, %zmm17, 128, 192, 192, %zmm18, %zmm19, 704, 768, 768
    vpunpcklqdq %zmm17, %zmm16, %zmm9
    vpunpckhqdq %zmm17, %zmm16, %zmm17
    vpunpcklqdq %zmm19, %zmm18, %zmm11
    vpunpckhqdq %zmm19, %zmm18, %zmm19
    BAR_CT2_MEM %zmm9, %zmm17, 256, 320, 320, %zmm11, %zmm19, 832, 896, 896
    vshufps $0x88, %zmm17, %zmm9, %zmm16
    vshufps $0xDD, %zmm17, %zmm9, %zmm17
    vshufps $0x88, %zmm19, %zmm11, %zmm18
    vshufps $0xDD, %zmm19, %zmm11, %zmm19
    BAR_CT2_MEM %zmm16, %zmm17, 384, 448, 512, %zmm18, %zmm19, 960, 1024, 1088
    vmovdqa64 %zmm16, %zmm1
    vmovdqa64 %zmm18, %zmm5
    vpermt2d %zmm17, %zmm14, %zmm16
    vpermt2d %zmm17, %zmm15, %zmm1
    vpermt2d %zmm19, %zmm14, %zmm18
    vpermt2d %zmm19, %zmm15, %zmm5
    vmovdqu32 %zmm16, 0(ARG1)
    vmovdqu32 %zmm1, 64(ARG1)
    vmovdqu32 %zmm18, 128(ARG1)
    vmovdqu32 %zmm5, 192(ARG1)
    vpbroadcastd z5_z_pos+80(%rip), %zmm9
    vpbroadcastd z5_z_pos+84(%rip), %zmm10
    vpbroadcastd z5_z_pos+88(%rip), %zmm11
    vpbroadcastd z5_z_pos+92(%rip), %zmm12
    BAR_CT2_REG %zmm20, %zmm21, %zmm9, %zmm10, %zmm22, %zmm23, %zmm11, %zmm12
    vshufi64x2 $0x44, %zmm21, %zmm20, %zmm9
    vshufi64x2 $0xEE, %zmm21, %zmm20, %zmm21
    vshufi64x2 $0x44, %zmm23, %zmm22, %zmm11
    vshufi64x2 $0xEE, %zmm23, %zmm22, %zmm23
    BAR_CT2_MEM %zmm9, %zmm21, 1152, 1216, 1216, %zmm11, %zmm23, 1728, 1792, 1792
    vshufi64x2 $0x88, %zmm21, %zmm9, %zmm20
    vshufi64x2 $0xDD, %zmm21, %zmm9, %zmm21
    vshufi64x2 $0x88, %zmm23, %zmm11, %zmm22
    vshufi64x2 $0xDD, %zmm23, %zmm11, %zmm23
    BAR_CT2_MEM %zmm20, %zmm21, 1280, 1344, 1344, %zmm22, %zmm23, 1856, 1920, 1920
    vpunpcklqdq %zmm21, %zmm20, %zmm9
    vpunpckhqdq %zmm21, %zmm20, %zmm21
    vpunpcklqdq %zmm23, %zmm22, %zmm11
    vpunpckhqdq %zmm23, %zmm22, %zmm23
    BAR_CT2_MEM %zmm9, %zmm21, 1408, 1472, 1472, %zmm11, %zmm23, 1984, 2048, 2048
    vshufps $0x88, %zmm21, %zmm9, %zmm20
    vshufps $0xDD, %zmm21, %zmm9, %zmm21
    vshufps $0x88, %zmm23, %zmm11, %zmm22
    vshufps $0xDD, %zmm23, %zmm11, %zmm23
    BAR_CT2_MEM %zmm20, %zmm21, 1536, 1600, 1664, %zmm22, %zmm23, 2112, 2176, 2240
    vmovdqa64 %zmm20, %zmm1
    vmovdqa64 %zmm22, %zmm5
    vpermt2d %zmm21, %zmm14, %zmm20
    vpermt2d %zmm21, %zmm15, %zmm1
    vpermt2d %zmm23, %zmm14, %zmm22
    vpermt2d %zmm23, %zmm15, %zmm5
    vmovdqu32 %zmm20, 256(ARG1)
    vmovdqu32 %zmm1, 320(ARG1)
    vmovdqu32 %zmm22, 384(ARG1)
    vmovdqu32 %zmm5, 448(ARG1)
    vpbroadcastd z5_z_pos+96(%rip), %zmm9
    vpbroadcastd z5_z_pos+100(%rip), %zmm10
    vpbroadcastd z5_z_pos+104(%rip), %zmm11
    vpbroadcastd z5_z_pos+108(%rip), %zmm12
    BAR_CT2_REG %zmm24, %zmm25, %zmm9, %zmm10, %zmm26, %zmm27, %zmm11, %zmm12
    vshufi64x2 $0x44, %zmm25, %zmm24, %zmm9
    vshufi64x2 $0xEE, %zmm25, %zmm24, %zmm25
    vshufi64x2 $0x44, %zmm27, %zmm26, %zmm11
    vshufi64x2 $0xEE, %zmm27, %zmm26, %zmm27
    BAR_CT2_MEM %zmm9, %zmm25, 2304, 2368, 2368, %zmm11, %zmm27, 2880, 2944, 2944
    vshufi64x2 $0x88, %zmm25, %zmm9, %zmm24
    vshufi64x2 $0xDD, %zmm25, %zmm9, %zmm25
    vshufi64x2 $0x88, %zmm27, %zmm11, %zmm26
    vshufi64x2 $0xDD, %zmm27, %zmm11, %zmm27
    BAR_CT2_MEM %zmm24, %zmm25, 2432, 2496, 2496, %zmm26, %zmm27, 3008, 3072, 3072
    vpunpcklqdq %zmm25, %zmm24, %zmm9
    vpunpckhqdq %zmm25, %zmm24, %zmm25
    vpunpcklqdq %zmm27, %zmm26, %zmm11
    vpunpckhqdq %zmm27, %zmm26, %zmm27
    BAR_CT2_MEM %zmm9, %zmm25, 2560, 2624, 2624, %zmm11, %zmm27, 3136, 3200, 3200
    vshufps $0x88, %zmm25, %zmm9, %zmm24
    vshufps $0xDD, %zmm25, %zmm9, %zmm25
    vshufps $0x88, %zmm27, %zmm11, %zmm26
    vshufps $0xDD, %zmm27, %zmm11, %zmm27
    BAR_CT2_MEM %zmm24, %zmm25, 2688, 2752, 2816, %zmm26, %zmm27, 3264, 3328, 3392
    vmovdqa64 %zmm24, %zmm1
    vmovdqa64 %zmm26, %zmm5
    vpermt2d %zmm25, %zmm14, %zmm24
    vpermt2d %zmm25, %zmm15, %zmm1
    vpermt2d %zmm27, %zmm14, %zmm26
    vpermt2d %zmm27, %zmm15, %zmm5
    vmovdqu32 %zmm24, 512(ARG1)
    vmovdqu32 %zmm1, 576(ARG1)
    vmovdqu32 %zmm26, 640(ARG1)
    vmovdqu32 %zmm5, 704(ARG1)
    vpbroadcastd z5_z_pos+112(%rip), %zmm9
    vpbroadcastd z5_z_pos+116(%rip), %zmm10
    vpbroadcastd z5_z_pos+120(%rip), %zmm11
    vpbroadcastd z5_z_pos+124(%rip), %zmm12
    BAR_CT2_REG %zmm28, %zmm29, %zmm9, %zmm10, %zmm30, %zmm31, %zmm11, %zmm12
    vshufi64x2 $0x44, %zmm29, %zmm28, %zmm9
    vshufi64x2 $0xEE, %zmm29, %zmm28, %zmm29
    vshufi64x2 $0x44, %zmm31, %zmm30, %zmm11
    vshufi64x2 $0xEE, %zmm31, %zmm30, %zmm31
    BAR_CT2_MEM %zmm9, %zmm29, 3456, 3520, 3520, %zmm11, %zmm31, 4032, 4096, 4096
    vshufi64x2 $0x88, %zmm29, %zmm9, %zmm28
    vshufi64x2 $0xDD, %zmm29, %zmm9, %zmm29
    vshufi64x2 $0x88, %zmm31, %zmm11, %zmm30
    vshufi64x2 $0xDD, %zmm31, %zmm11, %zmm31
    BAR_CT2_MEM %zmm28, %zmm29, 3584, 3648, 3648, %zmm30, %zmm31, 4160, 4224, 4224
    vpunpcklqdq %zmm29, %zmm28, %zmm9
    vpunpckhqdq %zmm29, %zmm28, %zmm29
    vpunpcklqdq %zmm31, %zmm30, %zmm11
    vpunpckhqdq %zmm31, %zmm30, %zmm31
    BAR_CT2_MEM %zmm9, %zmm29, 3712, 3776, 3776, %zmm11, %zmm31, 4288, 4352, 4352
    vshufps $0x88, %zmm29, %zmm9, %zmm28
    vshufps $0xDD, %zmm29, %zmm9, %zmm29
    vshufps $0x88, %zmm31, %zmm11, %zmm30
    vshufps $0xDD, %zmm31, %zmm11, %zmm31
    BAR_CT2_MEM %zmm28, %zmm29, 3840, 3904, 3968, %zmm30, %zmm31, 4416, 4480, 4544
    vmovdqa64 %zmm28, %zmm1
    vmovdqa64 %zmm30, %zmm5
    vpermt2d %zmm29, %zmm14, %zmm28
    vpermt2d %zmm29, %zmm15, %zmm1
    vpermt2d %zmm31, %zmm14, %zmm30
    vpermt2d %zmm31, %zmm15, %zmm5
    vmovdqu32 %zmm28, 768(ARG1)
    vmovdqu32 %zmm1, 832(ARG1)
    vmovdqu32 %zmm30, 896(ARG1)
    vmovdqu32 %zmm5, 960(ARG1)
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_ntt_avx512)

/* Inverse NTT, 1 pass over 16 ZMM, with 2^32/256 folded into len=128 */
FUNC_BEGIN(turkey_mldsa_invntt_avx512)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    movl    $0xAAAA, %eax
    kmovw   %eax, %k1
    vmovdqa64 z5_q(%rip), %zmm0
    vmovdqa64 z5_inv_in_lo(%rip), %zmm14
    vmovdqa64 z5_inv_in_hi(%rip), %zmm15
    leaq    z5_inv_tw(%rip), %r10
    vmovdqu32 0(ARG1), %zmm9
    vmovdqu32 64(ARG1), %zmm17
    vmovdqu32 128(ARG1), %zmm11
    vmovdqu32 192(ARG1), %zmm19
    vmovdqa64 %zmm9, %zmm16
    vmovdqa64 %zmm11, %zmm18
    vpermt2d %zmm17, %zmm14, %zmm16
    vpermt2d %zmm17, %zmm15, %zmm9
    vpermt2d %zmm19, %zmm14, %zmm18
    vpermt2d %zmm19, %zmm15, %zmm11
    BAR_GS2_MEM %zmm16, %zmm9, 0, 64, 128, %zmm18, %zmm11, 576, 640, 704
    vpunpckldq %zmm9, %zmm16, %zmm17
    vpunpckhdq %zmm9, %zmm16, %zmm9
    vpunpckldq %zmm11, %zmm18, %zmm19
    vpunpckhdq %zmm11, %zmm18, %zmm11
    BAR_GS2_MEM %zmm17, %zmm9, 192, 256, 256, %zmm19, %zmm11, 768, 832, 832
    vpunpcklqdq %zmm9, %zmm17, %zmm16
    vpunpckhqdq %zmm9, %zmm17, %zmm9
    vpunpcklqdq %zmm11, %zmm19, %zmm18
    vpunpckhqdq %zmm11, %zmm19, %zmm11
    BAR_GS2_MEM %zmm16, %zmm9, 320, 384, 384, %zmm18, %zmm11, 896, 960, 960
    vshufi64x2 $0x88, %zmm9, %zmm16, %zmm17
    vshufi64x2 $0xDD, %zmm9, %zmm16, %zmm9
    vshufi64x2 $0x88, %zmm11, %zmm18, %zmm19
    vshufi64x2 $0xDD, %zmm11, %zmm18, %zmm11
    BAR_GS2_MEM %zmm17, %zmm9, 448, 512, 512, %zmm19, %zmm11, 1024, 1088, 1088
    vshufi64x2 $0x88, %zmm9, %zmm17, %zmm16
    vshufi64x2 $0xDD, %zmm9, %zmm17, %zmm17
    vshufi64x2 $0x88, %zmm11, %zmm19, %zmm18
    vshufi64x2 $0xDD, %zmm11, %zmm19, %zmm19
    vpbroadcastd z5_z_neg+120(%rip), %zmm9
    vpbroadcastd z5_z_neg+124(%rip), %zmm10
    vpbroadcastd z5_z_neg+112(%rip), %zmm11
    vpbroadcastd z5_z_neg+116(%rip), %zmm12
    BAR_GS2_REG %zmm16, %zmm17, %zmm9, %zmm10, %zmm18, %zmm19, %zmm11, %zmm12
    vmovdqu32 256(ARG1), %zmm9
    vmovdqu32 320(ARG1), %zmm21
    vmovdqu32 384(ARG1), %zmm11
    vmovdqu32 448(ARG1), %zmm23
    vmovdqa64 %zmm9, %zmm20
    vmovdqa64 %zmm11, %zmm22
    vpermt2d %zmm21, %zmm14, %zmm20
    vpermt2d %zmm21, %zmm15, %zmm9
    vpermt2d %zmm23, %zmm14, %zmm22
    vpermt2d %zmm23, %zmm15, %zmm11
    BAR_GS2_MEM %zmm20, %zmm9, 1152, 1216, 1280, %zmm22, %zmm11, 1728, 1792, 1856
    vpunpckldq %zmm9, %zmm20, %zmm21
    vpunpckhdq %zmm9, %zmm20, %zmm9
    vpunpckldq %zmm11, %zmm22, %zmm23
    vpunpckhdq %zmm11, %zmm22, %zmm11
    BAR_GS2_MEM %zmm21, %zmm9, 1344, 1408, 1408, %zmm23, %zmm11, 1920, 1984, 1984
    vpunpcklqdq %zmm9, %zmm21, %zmm20
    vpunpckhqdq %zmm9, %zmm21, %zmm9
    vpunpcklqdq %zmm11, %zmm23, %zmm22
    vpunpckhqdq %zmm11, %zmm23, %zmm11
    BAR_GS2_MEM %zmm20, %zmm9, 1472, 1536, 1536, %zmm22, %zmm11, 2048, 2112, 2112
    vshufi64x2 $0x88, %zmm9, %zmm20, %zmm21
    vshufi64x2 $0xDD, %zmm9, %zmm20, %zmm9
    vshufi64x2 $0x88, %zmm11, %zmm22, %zmm23
    vshufi64x2 $0xDD, %zmm11, %zmm22, %zmm11
    BAR_GS2_MEM %zmm21, %zmm9, 1600, 1664, 1664, %zmm23, %zmm11, 2176, 2240, 2240
    vshufi64x2 $0x88, %zmm9, %zmm21, %zmm20
    vshufi64x2 $0xDD, %zmm9, %zmm21, %zmm21
    vshufi64x2 $0x88, %zmm11, %zmm23, %zmm22
    vshufi64x2 $0xDD, %zmm11, %zmm23, %zmm23
    vpbroadcastd z5_z_neg+104(%rip), %zmm9
    vpbroadcastd z5_z_neg+108(%rip), %zmm10
    vpbroadcastd z5_z_neg+96(%rip), %zmm11
    vpbroadcastd z5_z_neg+100(%rip), %zmm12
    BAR_GS2_REG %zmm20, %zmm21, %zmm9, %zmm10, %zmm22, %zmm23, %zmm11, %zmm12
    vmovdqu32 512(ARG1), %zmm9
    vmovdqu32 576(ARG1), %zmm25
    vmovdqu32 640(ARG1), %zmm11
    vmovdqu32 704(ARG1), %zmm27
    vmovdqa64 %zmm9, %zmm24
    vmovdqa64 %zmm11, %zmm26
    vpermt2d %zmm25, %zmm14, %zmm24
    vpermt2d %zmm25, %zmm15, %zmm9
    vpermt2d %zmm27, %zmm14, %zmm26
    vpermt2d %zmm27, %zmm15, %zmm11
    BAR_GS2_MEM %zmm24, %zmm9, 2304, 2368, 2432, %zmm26, %zmm11, 2880, 2944, 3008
    vpunpckldq %zmm9, %zmm24, %zmm25
    vpunpckhdq %zmm9, %zmm24, %zmm9
    vpunpckldq %zmm11, %zmm26, %zmm27
    vpunpckhdq %zmm11, %zmm26, %zmm11
    BAR_GS2_MEM %zmm25, %zmm9, 2496, 2560, 2560, %zmm27, %zmm11, 3072, 3136, 3136
    vpunpcklqdq %zmm9, %zmm25, %zmm24
    vpunpckhqdq %zmm9, %zmm25, %zmm9
    vpunpcklqdq %zmm11, %zmm27, %zmm26
    vpunpckhqdq %zmm11, %zmm27, %zmm11
    BAR_GS2_MEM %zmm24, %zmm9, 2624, 2688, 2688, %zmm26, %zmm11, 3200, 3264, 3264
    vshufi64x2 $0x88, %zmm9, %zmm24, %zmm25
    vshufi64x2 $0xDD, %zmm9, %zmm24, %zmm9
    vshufi64x2 $0x88, %zmm11, %zmm26, %zmm27
    vshufi64x2 $0xDD, %zmm11, %zmm26, %zmm11
    BAR_GS2_MEM %zmm25, %zmm9, 2752, 2816, 2816, %zmm27, %zmm11, 3328, 3392, 3392
    vshufi64x2 $0x88, %zmm9, %zmm25, %zmm24
    vshufi64x2 $0xDD, %zmm9, %zmm25, %zmm25
    vshufi64x2 $0x88, %zmm11, %zmm27, %zmm26
    vshufi64x2 $0xDD, %zmm11, %zmm27, %zmm27
    vpbroadcastd z5_z_neg+88(%rip), %zmm9
    vpbroadcastd z5_z_neg+92(%rip), %zmm10
    vpbroadcastd z5_z_neg+80(%rip), %zmm11
    vpbroadcastd z5_z_neg+84(%rip), %zmm12
    BAR_GS2_REG %zmm24, %zmm25, %zmm9, %zmm10, %zmm26, %zmm27, %zmm11, %zmm12
    vmovdqu32 768(ARG1), %zmm9
    vmovdqu32 832(ARG1), %zmm29
    vmovdqu32 896(ARG1), %zmm11
    vmovdqu32 960(ARG1), %zmm31
    vmovdqa64 %zmm9, %zmm28
    vmovdqa64 %zmm11, %zmm30
    vpermt2d %zmm29, %zmm14, %zmm28
    vpermt2d %zmm29, %zmm15, %zmm9
    vpermt2d %zmm31, %zmm14, %zmm30
    vpermt2d %zmm31, %zmm15, %zmm11
    BAR_GS2_MEM %zmm28, %zmm9, 3456, 3520, 3584, %zmm30, %zmm11, 4032, 4096, 4160
    vpunpckldq %zmm9, %zmm28, %zmm29
    vpunpckhdq %zmm9, %zmm28, %zmm9
    vpunpckldq %zmm11, %zmm30, %zmm31
    vpunpckhdq %zmm11, %zmm30, %zmm11
    BAR_GS2_MEM %zmm29, %zmm9, 3648, 3712, 3712, %zmm31, %zmm11, 4224, 4288, 4288
    vpunpcklqdq %zmm9, %zmm29, %zmm28
    vpunpckhqdq %zmm9, %zmm29, %zmm9
    vpunpcklqdq %zmm11, %zmm31, %zmm30
    vpunpckhqdq %zmm11, %zmm31, %zmm11
    BAR_GS2_MEM %zmm28, %zmm9, 3776, 3840, 3840, %zmm30, %zmm11, 4352, 4416, 4416
    vshufi64x2 $0x88, %zmm9, %zmm28, %zmm29
    vshufi64x2 $0xDD, %zmm9, %zmm28, %zmm9
    vshufi64x2 $0x88, %zmm11, %zmm30, %zmm31
    vshufi64x2 $0xDD, %zmm11, %zmm30, %zmm11
    BAR_GS2_MEM %zmm29, %zmm9, 3904, 3968, 3968, %zmm31, %zmm11, 4480, 4544, 4544
    vshufi64x2 $0x88, %zmm9, %zmm29, %zmm28
    vshufi64x2 $0xDD, %zmm9, %zmm29, %zmm29
    vshufi64x2 $0x88, %zmm11, %zmm31, %zmm30
    vshufi64x2 $0xDD, %zmm11, %zmm31, %zmm31
    vpbroadcastd z5_z_neg+72(%rip), %zmm9
    vpbroadcastd z5_z_neg+76(%rip), %zmm10
    vpbroadcastd z5_z_neg+64(%rip), %zmm11
    vpbroadcastd z5_z_neg+68(%rip), %zmm12
    BAR_GS2_REG %zmm28, %zmm29, %zmm9, %zmm10, %zmm30, %zmm31, %zmm11, %zmm12
    vpbroadcastd z5_z_neg+56(%rip), %zmm9
    vpbroadcastd z5_z_neg+60(%rip), %zmm10
    vpbroadcastd z5_z_neg+48(%rip), %zmm11
    vpbroadcastd z5_z_neg+52(%rip), %zmm12
    BAR_GS2_REG %zmm16, %zmm18, %zmm9, %zmm10, %zmm20, %zmm22, %zmm11, %zmm12
    BAR_GS2_REG %zmm17, %zmm19, %zmm9, %zmm10, %zmm21, %zmm23, %zmm11, %zmm12
    vpbroadcastd z5_z_neg+40(%rip), %zmm9
    vpbroadcastd z5_z_neg+44(%rip), %zmm10
    vpbroadcastd z5_z_neg+32(%rip), %zmm11
    vpbroadcastd z5_z_neg+36(%rip), %zmm12
    BAR_GS2_REG %zmm24, %zmm26, %zmm9, %zmm10, %zmm28, %zmm30, %zmm11, %zmm12
    BAR_GS2_REG %zmm25, %zmm27, %zmm9, %zmm10, %zmm29, %zmm31, %zmm11, %zmm12
    vpbroadcastd z5_z_neg+24(%rip), %zmm9
    vpbroadcastd z5_z_neg+28(%rip), %zmm10
    vpbroadcastd z5_z_neg+16(%rip), %zmm11
    vpbroadcastd z5_z_neg+20(%rip), %zmm12
    BAR_GS2_REG %zmm16, %zmm20, %zmm9, %zmm10, %zmm24, %zmm28, %zmm11, %zmm12
    BAR_GS2_REG %zmm17, %zmm21, %zmm9, %zmm10, %zmm25, %zmm29, %zmm11, %zmm12
    BAR_GS2_REG %zmm18, %zmm22, %zmm9, %zmm10, %zmm26, %zmm30, %zmm11, %zmm12
    BAR_GS2_REG %zmm19, %zmm23, %zmm9, %zmm10, %zmm27, %zmm31, %zmm11, %zmm12
    vpbroadcastd z5_inv_f+0(%rip), %zmm9
    vpbroadcastd z5_inv_f+4(%rip), %zmm10
    vpbroadcastd z5_inv_f+8(%rip), %zmm11
    vpbroadcastd z5_inv_f+12(%rip), %zmm12
    vmovdqa64 z5_half64(%rip), %zmm13
    INVNTT_FOLD %zmm16, %zmm24, 0
    INVNTT_FOLD %zmm17, %zmm25, 64
    INVNTT_FOLD %zmm18, %zmm26, 128
    INVNTT_FOLD %zmm19, %zmm27, 192
    INVNTT_FOLD %zmm20, %zmm28, 256
    INVNTT_FOLD %zmm21, %zmm29, 320
    INVNTT_FOLD %zmm22, %zmm30, 384
    INVNTT_FOLD %zmm23, %zmm31, 448
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_invntt_avx512)

/* Pointwise Montgomery multiply */
FUNC_BEGIN(turkey_mldsa_pointwise_mont_avx512)
    movl    $0xAAAA, %eax
    kmovw   %eax, %k1
    vmovdqa64 z5_q(%rip), %zmm28
    vmovdqa64 z5_qinv(%rip), %zmm29
    xorl    %eax, %eax
.p2align 5
.Lpw512_loop:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_REDUCE_STORE
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .Lpw512_loop
    ret
FUNC_END(turkey_mldsa_pointwise_mont_avx512)

/* Dot product with 64-bit accumulators (l=4,5,7 and any other l) */
FUNC_BEGIN(turkey_mldsa_dot_avx512)
    movl    $0xAAAA, %eax
    kmovw   %eax, %k1
    vmovdqa64 z5_q(%rip), %zmm28
    vmovdqa64 z5_qinv(%rip), %zmm29
    xorl    %eax, %eax
#if ABI_WIN64
    movl    %r9d, %r9d
#else
    movl    %ecx, %r9d
#endif
    cmpl    $5, %r9d
    je      .dot512_l5
    cmpl    $4, %r9d
    je      .dot512_l4
    cmpl    $7, %r9d
    je      .dot512_l7
    pushq   %rbx
    pushq   %rbp
.p2align 5
.dot512_gen:
    DOT_MUL 0, ARG2, ARG3, %rax
    movl    $1, %ebx
    cmpl    %r9d, %ebx
    jae     .dot512_gen_done
.dot512_gen_j:
    movq    %rbx, %rbp
    shlq    $10, %rbp
    addq    %rax, %rbp
    DOT_ACC vpaddq, 0, ARG2, ARG3, %rbp
    incl    %ebx
    cmpl    %r9d, %ebx
    jb      .dot512_gen_j
.dot512_gen_done:
    DOT_REDUCE_STORE
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .dot512_gen
    popq    %rbp
    popq    %rbx
    ret
.p2align 5
.dot512_l4:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_REDUCE_STORE
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .dot512_l4
    ret
.p2align 5
.dot512_l5:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 4096, ARG2, ARG3, %rax
    DOT_REDUCE_STORE
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .dot512_l5
    ret
.p2align 5
.dot512_l7:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 4096, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 5120, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 6144, ARG2, ARG3, %rax
    DOT_REDUCE_STORE
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .dot512_l7
    ret
FUNC_END(turkey_mldsa_dot_avx512)

/* Dot product minus cp*t1 with 64-bit accumulators (l=4,5,7) */
FUNC_BEGIN(turkey_mldsa_dot_sub_avx512)
    movl    $0xAAAA, %eax
    kmovw   %eax, %k1
    vmovdqa64 z5_q(%rip), %zmm28
    vmovdqa64 z5_qinv(%rip), %zmm29
    xorl    %eax, %eax
#if ABI_WIN64
    movq    40(%rsp), %r10
    movq    48(%rsp), %r11
    movl    %r9d, %r9d
#else
    movq    %r8, %r10
    movq    %r9, %r11
    movl    %ecx, %r9d
#endif
    cmpl    $5, %r9d
    je      .ds512_l5
    cmpl    $4, %r9d
    je      .ds512_l4
    cmpl    $7, %r9d
    je      .ds512_l7
    pushq   %rbx
    pushq   %rbp
.p2align 5
.ds512_gen:
    DOT_MUL 0, ARG2, ARG3, %rax
    movl    $1, %ebx
    cmpl    %r9d, %ebx
    jae     .ds512_gen_done
.ds512_gen_j:
    movq    %rbx, %rbp
    shlq    $10, %rbp
    addq    %rax, %rbp
    DOT_ACC vpaddq, 0, ARG2, ARG3, %rbp
    incl    %ebx
    cmpl    %r9d, %ebx
    jb      .ds512_gen_j
.ds512_gen_done:
    DOT_ACC vpsubq, 0, %r10, %r11, %rax
    DOT_REDUCE_STORE
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .ds512_gen
    popq    %rbp
    popq    %rbx
    ret
.p2align 5
.ds512_l4:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_ACC vpsubq, 0, %r10, %r11, %rax
    DOT_REDUCE_STORE
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .ds512_l4
    ret
.p2align 5
.ds512_l5:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 4096, ARG2, ARG3, %rax
    DOT_ACC vpsubq, 0, %r10, %r11, %rax
    DOT_REDUCE_STORE
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .ds512_l5
    ret
.p2align 5
.ds512_l7:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 4096, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 5120, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 6144, ARG2, ARG3, %rax
    DOT_ACC vpsubq, 0, %r10, %r11, %rax
    DOT_REDUCE_STORE
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .ds512_l7
    ret
FUNC_END(turkey_mldsa_dot_sub_avx512)

/* poly_reduce */
FUNC_BEGIN(turkey_mldsa_poly_reduce_avx512)
    vmovdqa64 z5_q(%rip), %zmm30
    vmovdqa64 z5_half(%rip), %zmm31
    vmovdqu32 0(ARG1), %zmm16
    vmovdqu32 64(ARG1), %zmm17
    vmovdqu32 128(ARG1), %zmm18
    vmovdqu32 192(ARG1), %zmm19
    REDUCE_STORE 16, 20, 0
    vmovdqu32 256(ARG1), %zmm16
    REDUCE_STORE 17, 21, 64
    vmovdqu32 320(ARG1), %zmm17
    REDUCE_STORE 18, 22, 128
    vmovdqu32 384(ARG1), %zmm18
    REDUCE_STORE 19, 23, 192
    vmovdqu32 448(ARG1), %zmm19
    REDUCE_STORE 16, 20, 256
    vmovdqu32 512(ARG1), %zmm16
    REDUCE_STORE 17, 21, 320
    vmovdqu32 576(ARG1), %zmm17
    REDUCE_STORE 18, 22, 384
    vmovdqu32 640(ARG1), %zmm18
    REDUCE_STORE 19, 23, 448
    vmovdqu32 704(ARG1), %zmm19
    REDUCE_STORE 16, 20, 512
    vmovdqu32 768(ARG1), %zmm16
    REDUCE_STORE 17, 21, 576
    vmovdqu32 832(ARG1), %zmm17
    REDUCE_STORE 18, 22, 640
    vmovdqu32 896(ARG1), %zmm18
    REDUCE_STORE 19, 23, 704
    vmovdqu32 960(ARG1), %zmm19
    REDUCE_STORE 16, 20, 768
    REDUCE_STORE 17, 21, 832
    REDUCE_STORE 18, 22, 896
    REDUCE_STORE 19, 23, 960
    ret
FUNC_END(turkey_mldsa_poly_reduce_avx512)

/* chknorm, constant time */
FUNC_BEGIN(turkey_mldsa_poly_chknorm_avx512)
#if ABI_WIN64
    movl    %edx, %eax
#else
    movl    %esi, %eax
#endif
    testl   %eax, %eax
    jle     .Lchk512_bad
    cmpl    $1047552, %eax
    jg      .Lchk512_bad
    decl    %eax
    vpbroadcastd %eax, %zmm31
    vpabsd  0(ARG1), %zmm16
    vpabsd  64(ARG1), %zmm17
    vpabsd  128(ARG1), %zmm18
    vpabsd  192(ARG1), %zmm19
    vpabsd  256(ARG1), %zmm20
    vpabsd  320(ARG1), %zmm21
    vpabsd  384(ARG1), %zmm22
    vpabsd  448(ARG1), %zmm23
    vpmaxud %zmm20, %zmm16, %zmm16
    vpmaxud %zmm21, %zmm17, %zmm17
    vpmaxud %zmm22, %zmm18, %zmm18
    vpmaxud %zmm23, %zmm19, %zmm19
    vpabsd  512(ARG1), %zmm20
    vpabsd  576(ARG1), %zmm21
    vpabsd  640(ARG1), %zmm22
    vpabsd  704(ARG1), %zmm23
    vpmaxud %zmm20, %zmm16, %zmm16
    vpmaxud %zmm21, %zmm17, %zmm17
    vpmaxud %zmm22, %zmm18, %zmm18
    vpmaxud %zmm23, %zmm19, %zmm19
    vpabsd  768(ARG1), %zmm20
    vpabsd  832(ARG1), %zmm21
    vpabsd  896(ARG1), %zmm22
    vpabsd  960(ARG1), %zmm23
    vpmaxud %zmm20, %zmm16, %zmm16
    vpmaxud %zmm21, %zmm17, %zmm17
    vpmaxud %zmm22, %zmm18, %zmm18
    vpmaxud %zmm23, %zmm19, %zmm19
    vpmaxud %zmm17, %zmm16, %zmm16
    vpmaxud %zmm19, %zmm18, %zmm18
    vpmaxud %zmm18, %zmm16, %zmm16
    vpcmpud $6, %zmm31, %zmm16, %k1
    kmovw   %k1, %eax
    testl   %eax, %eax
    setne   %al
    movzbl  %al, %eax
    ret
.Lchk512_bad:
    movl    $1, %eax
    ret
FUNC_END(turkey_mldsa_poly_chknorm_avx512)

/* reduce32 + caddq + Power2Round */
FUNC_BEGIN(turkey_mldsa_poly_power2round_avx512)
    vmovdqa64 z5_q(%rip), %zmm29
    vmovdqa64 z5_half(%rip), %zmm30
    vmovdqa64 z5_p2r_off(%rip), %zmm31
    xorl    %eax, %eax
.p2align 5
.Lp2r512:
    vmovdqu32 0(ARG2,%rax), %zmm16
    vmovdqu32 64(ARG2,%rax), %zmm17
    vmovdqu32 128(ARG2,%rax), %zmm18
    vmovdqu32 192(ARG2,%rax), %zmm19
    vpaddd  %zmm30, %zmm16, %zmm20
    vpaddd  %zmm30, %zmm17, %zmm21
    vpaddd  %zmm30, %zmm18, %zmm22
    vpaddd  %zmm30, %zmm19, %zmm23
    vpsrad  $23, %zmm20, %zmm20
    vpsrad  $23, %zmm21, %zmm21
    vpsrad  $23, %zmm22, %zmm22
    vpsrad  $23, %zmm23, %zmm23
    vpmulld %zmm29, %zmm20, %zmm20
    vpmulld %zmm29, %zmm21, %zmm21
    vpmulld %zmm29, %zmm22, %zmm22
    vpmulld %zmm29, %zmm23, %zmm23
    vpsubd  %zmm20, %zmm16, %zmm16
    vpsubd  %zmm21, %zmm17, %zmm17
    vpsubd  %zmm22, %zmm18, %zmm18
    vpsubd  %zmm23, %zmm19, %zmm19
    vpmovd2m %zmm16, %k1
    vpmovd2m %zmm17, %k2
    vpmovd2m %zmm18, %k3
    vpmovd2m %zmm19, %k4
    vpaddd  %zmm29, %zmm16, %zmm16{%k1}
    vpaddd  %zmm29, %zmm17, %zmm17{%k2}
    vpaddd  %zmm29, %zmm18, %zmm18{%k3}
    vpaddd  %zmm29, %zmm19, %zmm19{%k4}
    vpaddd  %zmm31, %zmm16, %zmm20
    vpaddd  %zmm31, %zmm17, %zmm21
    vpaddd  %zmm31, %zmm18, %zmm22
    vpaddd  %zmm31, %zmm19, %zmm23
    vpsrad  $13, %zmm20, %zmm20
    vpsrad  $13, %zmm21, %zmm21
    vpsrad  $13, %zmm22, %zmm22
    vpsrad  $13, %zmm23, %zmm23
    vmovdqu32 %zmm20, 0(ARG1,%rax)
    vmovdqu32 %zmm21, 64(ARG1,%rax)
    vmovdqu32 %zmm22, 128(ARG1,%rax)
    vmovdqu32 %zmm23, 192(ARG1,%rax)
    vpslld  $13, %zmm20, %zmm20
    vpslld  $13, %zmm21, %zmm21
    vpslld  $13, %zmm22, %zmm22
    vpslld  $13, %zmm23, %zmm23
    vpsubd  %zmm20, %zmm16, %zmm16
    vpsubd  %zmm21, %zmm17, %zmm17
    vpsubd  %zmm22, %zmm18, %zmm18
    vpsubd  %zmm23, %zmm19, %zmm19
    vmovdqu32 %zmm16, 0(ARG2,%rax)
    vmovdqu32 %zmm17, 64(ARG2,%rax)
    vmovdqu32 %zmm18, 128(ARG2,%rax)
    vmovdqu32 %zmm19, 192(ARG2,%rax)
    addq    $256, %rax
    cmpq    $1024, %rax
    jb      .Lp2r512
    ret
FUNC_END(turkey_mldsa_poly_power2round_avx512)

/* decompose + pack_w1 for gamma2=95232 (w in (-q,q)) */
FUNC_BEGIN(turkey_mldsa_decompose_pack_w1_g95232_avx512)
    vmovdqa64 z5_q(%rip), %zmm0
    vmovdqa64 z5_127(%rip), %zmm1
    vmovdqa64 z5_11275(%rip), %zmm2
    vmovdqa64 z5_2p23(%rip), %zmm3
    vmovdqa64 z5_43(%rip), %zmm4
    vmovdqa64 z5_2g44(%rip), %zmm5
    vmovdqa64 z5_qhalf(%rip), %zmm16
    vmovdqa64 z5_pk8_44(%rip), %zmm17
    vmovdqa64 z5_pk16_44(%rip), %zmm18
    vmovdqa64 z5_p48_idx(%rip), %zmm19
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Ldec44_512:
    vmovdqu32 0(ARG4,%rax), %zmm20
    vmovdqu32 64(ARG4,%rax), %zmm21
    vmovdqu32 128(ARG4,%rax), %zmm22
    vmovdqu32 192(ARG4,%rax), %zmm23
    HIGHBITS_X4_G95232 20, 21, 22, 23, 24, 25, 26, 27
    DECOMPOSE_FINISH
    vpmaddubsw %zmm17, %zmm28, %zmm28
    vpmaddwd %zmm18, %zmm28, %zmm28
    vpermb  %zmm28, %zmm19, %zmm28
    vmovdqu8 %ymm28, 0(ARG3,%r10)
    vextracti32x4 $2, %zmm28, %xmm29
    vmovdqu8 %xmm29, 32(ARG3,%r10)
    addq    $256, %rax
    addq    $48, %r10
    cmpq    $1024, %rax
    jb      .Ldec44_512
    vzeroupper
    ret
FUNC_END(turkey_mldsa_decompose_pack_w1_g95232_avx512)

/* decompose + pack_w1 for gamma2=261888 (w in (-q,q)) */
FUNC_BEGIN(turkey_mldsa_decompose_pack_w1_g261888_avx512)
    vmovdqa64 z5_q(%rip), %zmm0
    vmovdqa64 z5_127(%rip), %zmm1
    vmovdqa64 z5_1025(%rip), %zmm2
    vmovdqa64 z5_2p21(%rip), %zmm3
    vmovdqa64 z5_15(%rip), %zmm4
    vmovdqa64 z5_2g65(%rip), %zmm5
    vmovdqa64 z5_qhalf(%rip), %zmm16
    vmovdqa64 z5_pk8_65(%rip), %zmm17
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Ldec65_512:
    vmovdqu32 0(ARG4,%rax), %zmm20
    vmovdqu32 64(ARG4,%rax), %zmm21
    vmovdqu32 128(ARG4,%rax), %zmm22
    vmovdqu32 192(ARG4,%rax), %zmm23
    HIGHBITS_X4_G261888 20, 21, 22, 23, 24, 25, 26, 27
    DECOMPOSE_FINISH
    vpmaddubsw %zmm17, %zmm28, %zmm28
    vpmovwb %zmm28, %ymm28
    vmovdqu8 %ymm28, 0(ARG3,%r10)
    addq    $256, %rax
    addq    $32, %r10
    cmpq    $1024, %rax
    jb      .Ldec65_512
    vzeroupper
    ret
FUNC_END(turkey_mldsa_decompose_pack_w1_g261888_avx512)

/* verify_w1 for gamma2=95232 (hints are applied in registers, w is not modified) */
FUNC_BEGIN(turkey_mldsa_verify_w1_g95232_avx512)
    pushq   %rbx
    pushq   %rbp
    vmovdqa64 z5_q(%rip), %zmm0
    vmovdqa64 z5_127(%rip), %zmm1
    vmovdqa64 z5_11275(%rip), %zmm2
    vmovdqa64 z5_2p23(%rip), %zmm3
    vmovdqa64 z5_43(%rip), %zmm4
    LOAD_X4 24, 25, 26, 27, 0
    HIGHBITS_X4_G95232 24, 25, 26, 27, 28, 29, 30, 31
    PACK_64B 20
    LOAD_X4 24, 25, 26, 27, 256
    HIGHBITS_X4_G95232 24, 25, 26, 27, 28, 29, 30, 31
    PACK_64B 21
    LOAD_X4 24, 25, 26, 27, 512
    HIGHBITS_X4_G95232 24, 25, 26, 27, 28, 29, 30, 31
    PACK_64B 22
    LOAD_X4 24, 25, 26, 27, 768
    HIGHBITS_X4_G95232 24, 25, 26, 27, 28, 29, 30, 31
    PACK_64B 23
    testq   ARG4, ARG4
    jz      .vw44_pack
    movl    $1, %ebp
.vw44_hloop:
    movzbl  (ARG3), %eax
    incq    ARG3
    movl    (ARG2,%rax,4), %r10d
    movl    %r10d, %r11d
    sarl    $31, %r11d
    andl    $8380417, %r11d
    addl    %r11d, %r10d
    leal    127(%r10), %r11d
    sarl    $7, %r11d
    imull   $11275, %r11d, %r11d
    addl    $8388608, %r11d
    sarl    $24, %r11d
    xorl    %ebx, %ebx
    cmpl    $43, %r11d
    cmovgl  %ebx, %r11d
    imull   $190464, %r11d, %ebx
    subl    %ebx, %r10d
    leal    -8380417(%r10), %ebx
    cmpl    $4190208, %r10d
    cmovgl  %ebx, %r10d
    testl   %r10d, %r10d
    jle     .vw44_neg
    leal    1(%r11), %ebx
    xorl    %r10d, %r10d
    cmpl    $43, %r11d
    cmovel  %r10d, %ebx
    jmp     .vw44_apply
.vw44_neg:
    leal    -1(%r11), %ebx
    movl    $43, %r10d
    testl   %r11d, %r11d
    cmovel  %r10d, %ebx
.vw44_apply:
    vpbroadcastb %ebx, %zmm24
    shlxq   %rax, %rbp, %r10
    kmovq   %r10, %k1
    cmpl    $128, %eax
    jae     .vw44_hi
    cmpl    $64, %eax
    jae     .vw44_q1
    vmovdqu8 %zmm24, %zmm20{%k1}
    decq    ARG4
    jnz     .vw44_hloop
    jmp     .vw44_pack
.vw44_q1:
    vmovdqu8 %zmm24, %zmm21{%k1}
    decq    ARG4
    jnz     .vw44_hloop
    jmp     .vw44_pack
.vw44_hi:
    cmpl    $192, %eax
    jae     .vw44_q3
    vmovdqu8 %zmm24, %zmm22{%k1}
    decq    ARG4
    jnz     .vw44_hloop
    jmp     .vw44_pack
.vw44_q3:
    vmovdqu8 %zmm24, %zmm23{%k1}
    decq    ARG4
    jnz     .vw44_hloop
.vw44_pack:
    vmovdqa64 z5_pk8_44(%rip), %zmm1
    vmovdqa64 z5_pk16_44(%rip), %zmm2
    vmovdqa64 z5_p48_idx(%rip), %zmm3
    vpmaddubsw %zmm1, %zmm20, %zmm20
    vpmaddubsw %zmm1, %zmm21, %zmm21
    vpmaddubsw %zmm1, %zmm22, %zmm22
    vpmaddubsw %zmm1, %zmm23, %zmm23
    vpmaddwd %zmm2, %zmm20, %zmm20
    vpmaddwd %zmm2, %zmm21, %zmm21
    vpmaddwd %zmm2, %zmm22, %zmm22
    vpmaddwd %zmm2, %zmm23, %zmm23
    vpermb  %zmm20, %zmm3, %zmm20
    vpermb  %zmm21, %zmm3, %zmm21
    vpermb  %zmm22, %zmm3, %zmm22
    vpermb  %zmm23, %zmm3, %zmm23
    vmovdqu8 %ymm20, 0(ARG1)
    vextracti32x4 $2, %zmm20, %xmm24
    vmovdqu8 %xmm24, 32(ARG1)
    vmovdqu8 %ymm21, 48(ARG1)
    vextracti32x4 $2, %zmm21, %xmm24
    vmovdqu8 %xmm24, 80(ARG1)
    vmovdqu8 %ymm22, 96(ARG1)
    vextracti32x4 $2, %zmm22, %xmm24
    vmovdqu8 %xmm24, 128(ARG1)
    vmovdqu8 %ymm23, 144(ARG1)
    vextracti32x4 $2, %zmm23, %xmm24
    vmovdqu8 %xmm24, 176(ARG1)
    popq    %rbp
    popq    %rbx
    vzeroupper
    ret
FUNC_END(turkey_mldsa_verify_w1_g95232_avx512)

/* verify_w1 for gamma2=261888 (hints are applied in registers, w is not modified) */
FUNC_BEGIN(turkey_mldsa_verify_w1_g261888_avx512)
    pushq   %rbx
    pushq   %rbp
    vmovdqa64 z5_q(%rip), %zmm0
    vmovdqa64 z5_127(%rip), %zmm1
    vmovdqa64 z5_1025(%rip), %zmm2
    vmovdqa64 z5_2p21(%rip), %zmm3
    vmovdqa64 z5_15(%rip), %zmm4
    LOAD_X4 24, 25, 26, 27, 0
    HIGHBITS_X4_G261888 24, 25, 26, 27, 28, 29, 30, 31
    PACK_64B 20
    LOAD_X4 24, 25, 26, 27, 256
    HIGHBITS_X4_G261888 24, 25, 26, 27, 28, 29, 30, 31
    PACK_64B 21
    LOAD_X4 24, 25, 26, 27, 512
    HIGHBITS_X4_G261888 24, 25, 26, 27, 28, 29, 30, 31
    PACK_64B 22
    LOAD_X4 24, 25, 26, 27, 768
    HIGHBITS_X4_G261888 24, 25, 26, 27, 28, 29, 30, 31
    PACK_64B 23
    testq   ARG4, ARG4
    jz      .vw65_pack
    movl    $1, %ebp
.vw65_hloop:
    movzbl  (ARG3), %eax
    incq    ARG3
    movl    (ARG2,%rax,4), %r10d
    movl    %r10d, %r11d
    sarl    $31, %r11d
    andl    $8380417, %r11d
    addl    %r11d, %r10d
    leal    127(%r10), %r11d
    sarl    $7, %r11d
    imull   $1025, %r11d, %r11d
    addl    $2097152, %r11d
    sarl    $22, %r11d
    andl    $15, %r11d
    imull   $523776, %r11d, %ebx
    subl    %ebx, %r10d
    leal    -8380417(%r10), %ebx
    cmpl    $4190208, %r10d
    cmovgl  %ebx, %r10d
    leal    -1(%r11), %ebx
    leal    1(%r11), %r11d
    testl   %r10d, %r10d
    cmovgl  %r11d, %ebx
    andl    $15, %ebx
.vw65_apply:
    vpbroadcastb %ebx, %zmm24
    shlxq   %rax, %rbp, %r10
    kmovq   %r10, %k1
    cmpl    $128, %eax
    jae     .vw65_hi
    cmpl    $64, %eax
    jae     .vw65_q1
    vmovdqu8 %zmm24, %zmm20{%k1}
    decq    ARG4
    jnz     .vw65_hloop
    jmp     .vw65_pack
.vw65_q1:
    vmovdqu8 %zmm24, %zmm21{%k1}
    decq    ARG4
    jnz     .vw65_hloop
    jmp     .vw65_pack
.vw65_hi:
    cmpl    $192, %eax
    jae     .vw65_q3
    vmovdqu8 %zmm24, %zmm22{%k1}
    decq    ARG4
    jnz     .vw65_hloop
    jmp     .vw65_pack
.vw65_q3:
    vmovdqu8 %zmm24, %zmm23{%k1}
    decq    ARG4
    jnz     .vw65_hloop
.vw65_pack:
    vmovdqa64 z5_pk8_65(%rip), %zmm1
    vpmaddubsw %zmm1, %zmm20, %zmm20
    vpmaddubsw %zmm1, %zmm21, %zmm21
    vpmaddubsw %zmm1, %zmm22, %zmm22
    vpmaddubsw %zmm1, %zmm23, %zmm23
    vpmovwb %zmm20, %ymm20
    vpmovwb %zmm21, %ymm21
    vpmovwb %zmm22, %ymm22
    vpmovwb %zmm23, %ymm23
    vmovdqu8 %ymm20, 0(ARG1)
    vmovdqu8 %ymm21, 32(ARG1)
    vmovdqu8 %ymm22, 64(ARG1)
    vmovdqu8 %ymm23, 96(ARG1)
    popq    %rbp
    popq    %rbx
    vzeroupper
    ret
FUNC_END(turkey_mldsa_verify_w1_g261888_avx512)

/* Sparse c*s add/sub with norm check, constant time */
FUNC_BEGIN(turkey_mldsa_sparse_cs_add_check_avx512)
    SAVE_GPRS
#if ABI_WIN64
    movq    %rcx, %r12
    movq    %rdx, %r13
    leaq    256(%r8), %r14
    movq    %r9, %r15
    movl    104(%rsp), %ebx
    movq    112(%rsp), %rbp
    movl    120(%rsp), %r10d
    movl    128(%rsp), %r11d
    movl    136(%rsp), %eax
#else
    movq    %rdi, %r12
    movq    %rsi, %r13
    leaq    256(%rdx), %r14
    movq    %rcx, %r15
    movl    %r8d, %ebx
    movq    %r9, %rbp
    movl    56(%rsp), %r10d
    movl    64(%rsp), %r11d
    movl    72(%rsp), %eax
#endif
    jmp     .Lscs512_core
FUNC_END(turkey_mldsa_sparse_cs_add_check_avx512)
FUNC_BEGIN(turkey_mldsa_sparse_cs_sub_check_avx512)
    SAVE_GPRS
#if ABI_WIN64
    movq    %rcx, %r12
    movq    %rcx, %r13
    leaq    256(%rdx), %r14
    movq    104(%rsp), %r15
    movl    112(%rsp), %ebx
    movq    %r8, %rbp
    movl    %r9d, %r10d
    movl    120(%rsp), %r11d
    movl    128(%rsp), %eax
#else
    movq    %rdi, %r12
    movq    %rdi, %r13
    leaq    256(%rsi), %r14
    movq    %r8, %r15
    movl    %r9d, %ebx
    movq    %rdx, %rbp
    movl    %ecx, %r10d
    movl    56(%rsp), %r11d
    movl    64(%rsp), %eax
#endif
.Lscs512_core:
    decl    %eax
    vpbroadcastd %eax, %zmm0
    cmpl    $2, %r11d
    ja      .Lscs512_eta4
    vpxorq  %ymm16, %ymm16, %ymm16
    vpxorq  %ymm17, %ymm17, %ymm17
    vpxorq  %ymm18, %ymm18, %ymm18
    vpxorq  %ymm19, %ymm19, %ymm19
    vpxorq  %ymm20, %ymm20, %ymm20
    vpxorq  %ymm21, %ymm21, %ymm21
    vpxorq  %ymm22, %ymm22, %ymm22
    vpxorq  %ymm23, %ymm23, %ymm23
    testl   %ebx, %ebx
    jz      .Lscs512_e2_neg
.p2align 5
.Lscs512_e2_pos:
    movzbl  (%r15), %eax
    incq    %r15
    movq    %r14, %rcx
    subq    %rax, %rcx
    ACC_SHIFTED vpaddb, 16, 17, 18, 19, 20, 21, 22, 23
    decl    %ebx
    jnz     .Lscs512_e2_pos
.Lscs512_e2_neg:
    testl   %r10d, %r10d
    jz      .Lscs512_e2_fin
.p2align 5
.Lscs512_e2_neg_loop:
    movzbl  (%rbp), %eax
    incq    %rbp
    movq    %r14, %rcx
    subq    %rax, %rcx
    ACC_SHIFTED vpsubb, 16, 17, 18, 19, 20, 21, 22, 23
    decl    %r10d
    jnz     .Lscs512_e2_neg_loop
.Lscs512_e2_fin:
    vpxorq  %zmm3, %zmm3, %zmm3
    vpxorq  %zmm4, %zmm4, %zmm4
    SCS_ADD_NORM 16, 0
    SCS_ADD_NORM 17, 128
    SCS_ADD_NORM 18, 256
    SCS_ADD_NORM 19, 384
    SCS_ADD_NORM 20, 512
    SCS_ADD_NORM 21, 640
    SCS_ADD_NORM 22, 768
    SCS_ADD_NORM 23, 896
    vpmaxud %zmm4, %zmm3, %zmm3
    vpcmpud $6, %zmm0, %zmm3, %k1
    jmp     .Lscs512_ret
.Lscs512_eta4:
    cmpl    $31, %ebx
    ja      .Lscs512_chunked
    cmpl    $31, %r10d
    ja      .Lscs512_chunked
    vpxorq  %ymm16, %ymm16, %ymm16
    vpxorq  %ymm17, %ymm17, %ymm17
    vpxorq  %ymm18, %ymm18, %ymm18
    vpxorq  %ymm19, %ymm19, %ymm19
    vpxorq  %ymm20, %ymm20, %ymm20
    vpxorq  %ymm21, %ymm21, %ymm21
    vpxorq  %ymm22, %ymm22, %ymm22
    vpxorq  %ymm23, %ymm23, %ymm23
    vpxorq  %ymm24, %ymm24, %ymm24
    vpxorq  %ymm25, %ymm25, %ymm25
    vpxorq  %ymm26, %ymm26, %ymm26
    vpxorq  %ymm27, %ymm27, %ymm27
    vpxorq  %ymm28, %ymm28, %ymm28
    vpxorq  %ymm29, %ymm29, %ymm29
    vpxorq  %ymm30, %ymm30, %ymm30
    vpxorq  %ymm31, %ymm31, %ymm31
    testl   %ebx, %ebx
    jz      .Lscs512_e4_neg
.p2align 5
.Lscs512_e4_pos:
    movzbl  (%r15), %eax
    incq    %r15
    movq    %r14, %rcx
    subq    %rax, %rcx
    ACC_SHIFTED vpaddb, 16, 17, 18, 19, 20, 21, 22, 23
    decl    %ebx
    jnz     .Lscs512_e4_pos
.Lscs512_e4_neg:
    testl   %r10d, %r10d
    jz      .Lscs512_e4_fin
.p2align 5
.Lscs512_e4_neg_loop:
    movzbl  (%rbp), %eax
    incq    %rbp
    movq    %r14, %rcx
    subq    %rax, %rcx
    ACC_SHIFTED vpaddb, 24, 25, 26, 27, 28, 29, 30, 31
    decl    %r10d
    jnz     .Lscs512_e4_neg_loop
.Lscs512_e4_fin:
    vpxorq  %zmm3, %zmm3, %zmm3
    vpxorq  %zmm4, %zmm4, %zmm4
    SCS_ADD_DIFF_NORM 16, 24, 0
    SCS_ADD_DIFF_NORM 17, 25, 128
    SCS_ADD_DIFF_NORM 18, 26, 256
    SCS_ADD_DIFF_NORM 19, 27, 384
    SCS_ADD_DIFF_NORM 20, 28, 512
    SCS_ADD_DIFF_NORM 21, 29, 640
    SCS_ADD_DIFF_NORM 22, 30, 768
    SCS_ADD_DIFF_NORM 23, 31, 896
    vpmaxud %zmm4, %zmm3, %zmm3
    vpcmpud $6, %zmm0, %zmm3, %k1
    jmp     .Lscs512_ret
.Lscs512_chunked:
    vpxorq  %ymm16, %ymm16, %ymm16
    vpxorq  %ymm17, %ymm17, %ymm17
    vpxorq  %ymm18, %ymm18, %ymm18
    vpxorq  %ymm19, %ymm19, %ymm19
    vpxorq  %ymm20, %ymm20, %ymm20
    vpxorq  %ymm21, %ymm21, %ymm21
    vpxorq  %ymm22, %ymm22, %ymm22
    vpxorq  %ymm23, %ymm23, %ymm23
    vpxorq  %ymm24, %ymm24, %ymm24
    vpxorq  %ymm25, %ymm25, %ymm25
    vpxorq  %ymm26, %ymm26, %ymm26
    vpxorq  %ymm27, %ymm27, %ymm27
    vpxorq  %ymm28, %ymm28, %ymm28
    vpxorq  %ymm29, %ymm29, %ymm29
    vpxorq  %ymm30, %ymm30, %ymm30
    vpxorq  %ymm31, %ymm31, %ymm31
    movl    $31, %edx
    cmpl    %edx, %ebx
    cmovbl  %ebx, %edx
    subl    %edx, %ebx
    testl   %edx, %edx
    jz      .Lscs512_ch_neg
.Lscs512_ch_pos:
    movzbl  (%r15), %eax
    incq    %r15
    movq    %r14, %rcx
    subq    %rax, %rcx
    ACC_SHIFTED vpaddb, 16, 17, 18, 19, 20, 21, 22, 23
    decl    %edx
    jnz     .Lscs512_ch_pos
.Lscs512_ch_neg:
    movl    $31, %edx
    cmpl    %edx, %r10d
    cmovbl  %r10d, %edx
    subl    %edx, %r10d
    testl   %edx, %edx
    jz      .Lscs512_ch_acc
.Lscs512_ch_neg_loop:
    movzbl  (%rbp), %eax
    incq    %rbp
    movq    %r14, %rcx
    subq    %rax, %rcx
    ACC_SHIFTED vpaddb, 24, 25, 26, 27, 28, 29, 30, 31
    decl    %edx
    jnz     .Lscs512_ch_neg_loop
.Lscs512_ch_acc:
    SCS_ADD_DIFF 16, 24, 0
    SCS_ADD_DIFF 17, 25, 128
    SCS_ADD_DIFF 18, 26, 256
    SCS_ADD_DIFF 19, 27, 384
    SCS_ADD_DIFF 20, 28, 512
    SCS_ADD_DIFF 21, 29, 640
    SCS_ADD_DIFF 22, 30, 768
    SCS_ADD_DIFF 23, 31, 896
    movq    %r12, %r13
    movl    %ebx, %eax
    orl     %r10d, %eax
    jnz     .Lscs512_eta4
    kxorw   %k1, %k1, %k1
    xorl    %eax, %eax
.Lscs512_chk:
    vpabsd  0(%r12,%rax), %zmm1
    vpabsd  64(%r12,%rax), %zmm2
    vpcmpud $6, %zmm0, %zmm1, %k2
    vpcmpud $6, %zmm0, %zmm2, %k3
    korw    %k2, %k1, %k1
    korw    %k3, %k1, %k1
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .Lscs512_chk
.Lscs512_ret:
    kmovw   %k1, %eax
    testl   %eax, %eax
    setne   %al
    movzbl  %al, %eax
    RESTORE_GPRS
    vzeroupper
    ret
FUNC_END(turkey_mldsa_sparse_cs_sub_check_avx512)

/* make_hint_add */
FUNC_BEGIN(turkey_mldsa_make_hint_add_avx512)
#if ABI_WIN64
    movl    40(%rsp), %eax
#else
    movl    %r8d, %eax
#endif
    vpbroadcastd %eax, %zmm28
    negl    %eax
    vpbroadcastd %eax, %zmm29
    vpxorq  %zmm30, %zmm30, %zmm30
    vmovdqa64 z5_1b(%rip), %zmm31
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Lmha512_loop:
    vmovdqu32 0(ARG2,%r10,4), %zmm16
    vpaddd  0(ARG3,%r10,4), %zmm16, %zmm16
    vpabsd  %zmm16, %zmm20
    vpcmpud $6, %zmm28, %zmm20, %k5
    vpcmpd  $0, %zmm29, %zmm16, %k6
    vpcmpd  $4, 0(ARG4,%r10,4), %zmm30, %k1
    kandw   %k1, %k6, %k6
    korw    %k6, %k5, %k1
    vmovdqu32 64(ARG2,%r10,4), %zmm17
    vpaddd  64(ARG3,%r10,4), %zmm17, %zmm17
    vpabsd  %zmm17, %zmm21
    vpcmpud $6, %zmm28, %zmm21, %k5
    vpcmpd  $0, %zmm29, %zmm17, %k6
    vpcmpd  $4, 64(ARG4,%r10,4), %zmm30, %k2
    kandw   %k2, %k6, %k6
    korw    %k6, %k5, %k2
    vmovdqu32 128(ARG2,%r10,4), %zmm18
    vpaddd  128(ARG3,%r10,4), %zmm18, %zmm18
    vpabsd  %zmm18, %zmm22
    vpcmpud $6, %zmm28, %zmm22, %k5
    vpcmpd  $0, %zmm29, %zmm18, %k6
    vpcmpd  $4, 128(ARG4,%r10,4), %zmm30, %k3
    kandw   %k3, %k6, %k6
    korw    %k6, %k5, %k3
    vmovdqu32 192(ARG2,%r10,4), %zmm19
    vpaddd  192(ARG3,%r10,4), %zmm19, %zmm19
    vpabsd  %zmm19, %zmm23
    vpcmpud $6, %zmm28, %zmm23, %k5
    vpcmpd  $0, %zmm29, %zmm19, %k6
    vpcmpd  $4, 192(ARG4,%r10,4), %zmm30, %k4
    kandw   %k4, %k6, %k6
    korw    %k6, %k5, %k4
    kunpckwd %k1, %k2, %k5
    kunpckwd %k3, %k4, %k6
    kunpckdq %k5, %k6, %k5
    vmovdqu8 %zmm31, %zmm16{%k5}{z}
    vmovdqu8 %zmm16, (ARG1,%r10)
    kmovq   %k5, %r11
    popcntq %r11, %r11
    addl    %r11d, %eax
    addq    $64, %r10
    cmpq    $256, %r10
    jb      .Lmha512_loop
    ret
FUNC_END(turkey_mldsa_make_hint_add_avx512)

/* rej_uniform */
FUNC_BEGIN(turkey_mldsa_rej_uniform_avx512)
    pushq   %rbx
    vmovdqa64 z5_q(%rip), %zmm29
    vmovdqa64 z5_m23(%rip), %zmm30
    vmovdqa64 z5_reju_idx(%rip), %zmm31
    xorq    %r10, %r10
    xorq    %r11, %r11
.p2align 5
.Lreju512_loop:
    leaq    16(%r10), %rax
    cmpq    ARG2, %rax
    ja      .Lreju512_tail
    leaq    64(%r11), %rax
    cmpq    ARG4, %rax
    ja      .Lreju512_tail
    vmovdqu8 (ARG3,%r11), %zmm16
    vpermb  %zmm16, %zmm31, %zmm16
    vpandd  %zmm30, %zmm16, %zmm16
    vpcmpud $1, %zmm29, %zmm16, %k1
    kortestw %k1, %k1
    jnc     .Lreju512_slow
    vmovdqu32 %zmm16, (ARG1,%r10,4)
    addq    $16, %r10
    addq    $48, %r11
    jmp     .Lreju512_loop
.Lreju512_slow:
    vpcompressd %zmm16, %zmm17{%k1}{z}
    vmovdqu32 %zmm17, (ARG1,%r10,4)
    kmovw   %k1, %eax
    popcntl %eax, %eax
    addq    %rax, %r10
    addq    $48, %r11
    jmp     .Lreju512_loop
.Lreju512_tail:
    cmpq    ARG2, %r10
    jae     .Lreju512_done
    leaq    3(%r11), %rax
    cmpq    ARG4, %rax
    ja      .Lreju512_done
    movzwl  (ARG3,%r11), %eax
    movzbl  2(ARG3,%r11), %ebx
    andl    $0x7F, %ebx
    shll    $16, %ebx
    orl     %ebx, %eax
    addq    $3, %r11
    cmpl    $8380417, %eax
    jae     .Lreju512_tail
    movl    %eax, (ARG1,%r10,4)
    incq    %r10
    jmp     .Lreju512_tail
.Lreju512_done:
    movq    %r10, %rax
    popq    %rbx
    ret
FUNC_END(turkey_mldsa_rej_uniform_avx512)

/* Secret noise sampler, eta=2 (64 nibbles per vpcompressb) */
FUNC_BEGIN(turkey_mldsa_rej_eta2_avx512)
    pushq   %rbx
    pushq   %rbp
    vmovdqa64 z5_0f(%rip), %zmm29
    vmovdqa64 z5_mod5(%rip), %zmm30
    vmovdqa64 z5_15b(%rip), %zmm31
    movabsq $0xAAAAAAAAAAAAAAAA, %rax
    kmovq   %rax, %k2
    xorq    %r10, %r10
    xorq    %rbx, %rbx
.p2align 5
.Lreje2_512_64:
    leaq    64(%r10), %rax
    cmpq    ARG2, %rax
    ja      .Lreje2_512_16
    leaq    32(%rbx), %rax
    cmpq    ARG4, %rax
    ja      .Lreje2_512_16
    vpmovzxbw (ARG3,%rbx), %zmm16
    vpsllw  $4, %zmm16, %zmm17
    vmovdqu8 %zmm17, %zmm16{%k2}
    vpandq  %zmm29, %zmm16, %zmm16
    vpshufb %zmm16, %zmm30, %zmm17
    vpcmpub $1, %zmm31, %zmm16, %k1
    vpcompressb %zmm17, %zmm18{%k1}{z}
    vpmovsxbd %xmm18, %zmm19
    vextracti32x4 $1, %zmm18, %xmm20
    vextracti32x4 $2, %zmm18, %xmm21
    vextracti32x4 $3, %zmm18, %xmm22
    vpmovsxbd %xmm20, %zmm20
    vpmovsxbd %xmm21, %zmm21
    vpmovsxbd %xmm22, %zmm22
    vmovdqu32 %zmm19, 0(ARG1,%r10,4)
    vmovdqu32 %zmm20, 64(ARG1,%r10,4)
    vmovdqu32 %zmm21, 128(ARG1,%r10,4)
    vmovdqu32 %zmm22, 192(ARG1,%r10,4)
    kmovq   %k1, %r11
    popcntq %r11, %r11
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    addq    $32, %rbx
    jmp     .Lreje2_512_64
.Lreje2_512_16:
    leaq    16(%r10), %rax
    cmpq    ARG2, %rax
    ja      .Lreje2_512_tail
    leaq    8(%rbx), %rax
    cmpq    ARG4, %rax
    ja      .Lreje2_512_tail
    vpmovzxbw (ARG3,%rbx), %xmm16
    vpsllw  $4, %xmm16, %xmm17
    vmovdqu8 %xmm17, %xmm16{%k2}
    vpandq  %xmm29, %xmm16, %xmm16
    vpshufb %xmm16, %xmm30, %xmm17
    vpcmpub $1, %xmm31, %xmm16, %k1
    vpcompressb %xmm17, %xmm18{%k1}{z}
    vpmovsxbd %xmm18, %zmm19
    vmovdqu32 %zmm19, 0(ARG1,%r10,4)
    kmovw   %k1, %r11d
    popcntl %r11d, %r11d
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    addq    $8, %rbx
    jmp     .Lreje2_512_16
.Lreje2_512_tail:
    cmpq    ARG2, %r10
    jae     .Lreje2_512_done
    cmpq    ARG4, %rbx
    jae     .Lreje2_512_done
    movzbl  (ARG3,%rbx), %eax
    incq    %rbx
    movl    %eax, %ebp
    andl    $0x0F, %ebp
    shrl    $4, %eax
    imull   $205, %ebp, %r11d
    shrl    $10, %r11d
    leal    (%r11,%r11,4), %r11d
    subl    %ebp, %r11d
    addl    $2, %r11d
    movl    %r11d, (ARG1,%r10,4)
    xorl    %r11d, %r11d
    cmpl    $15, %ebp
    setb    %r11b
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    cmpq    ARG2, %r10
    jae     .Lreje2_512_done
    imull   $205, %eax, %r11d
    shrl    $10, %r11d
    leal    (%r11,%r11,4), %r11d
    subl    %eax, %r11d
    addl    $2, %r11d
    movl    %r11d, (ARG1,%r10,4)
    xorl    %r11d, %r11d
    cmpl    $15, %eax
    setb    %r11b
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    jmp     .Lreje2_512_tail
.Lreje2_512_done:
    movq    %r10, %rax
    popq    %rbp
    popq    %rbx
    ret
FUNC_END(turkey_mldsa_rej_eta2_avx512)

/* Secret noise sampler, eta=4 (64 nibbles per vpcompressb) */
FUNC_BEGIN(turkey_mldsa_rej_eta4_avx512)
    pushq   %rbx
    pushq   %rbp
    vmovdqa64 z5_0f(%rip), %zmm29
    vmovdqa64 z5_4b(%rip), %zmm30
    vmovdqa64 z5_9b(%rip), %zmm31
    movabsq $0xAAAAAAAAAAAAAAAA, %rax
    kmovq   %rax, %k2
    xorq    %r10, %r10
    xorq    %rbx, %rbx
.p2align 5
.Lreje4_512_64:
    leaq    64(%r10), %rax
    cmpq    ARG2, %rax
    ja      .Lreje4_512_16
    leaq    32(%rbx), %rax
    cmpq    ARG4, %rax
    ja      .Lreje4_512_16
    vpmovzxbw (ARG3,%rbx), %zmm16
    vpsllw  $4, %zmm16, %zmm17
    vmovdqu8 %zmm17, %zmm16{%k2}
    vpandq  %zmm29, %zmm16, %zmm16
    vpsubb  %zmm16, %zmm30, %zmm17
    vpcmpub $1, %zmm31, %zmm16, %k1
    vpcompressb %zmm17, %zmm18{%k1}{z}
    vpmovsxbd %xmm18, %zmm19
    vextracti32x4 $1, %zmm18, %xmm20
    vextracti32x4 $2, %zmm18, %xmm21
    vextracti32x4 $3, %zmm18, %xmm22
    vpmovsxbd %xmm20, %zmm20
    vpmovsxbd %xmm21, %zmm21
    vpmovsxbd %xmm22, %zmm22
    vmovdqu32 %zmm19, 0(ARG1,%r10,4)
    vmovdqu32 %zmm20, 64(ARG1,%r10,4)
    vmovdqu32 %zmm21, 128(ARG1,%r10,4)
    vmovdqu32 %zmm22, 192(ARG1,%r10,4)
    kmovq   %k1, %r11
    popcntq %r11, %r11
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    addq    $32, %rbx
    jmp     .Lreje4_512_64
.Lreje4_512_16:
    leaq    16(%r10), %rax
    cmpq    ARG2, %rax
    ja      .Lreje4_512_tail
    leaq    8(%rbx), %rax
    cmpq    ARG4, %rax
    ja      .Lreje4_512_tail
    vpmovzxbw (ARG3,%rbx), %xmm16
    vpsllw  $4, %xmm16, %xmm17
    vmovdqu8 %xmm17, %xmm16{%k2}
    vpandq  %xmm29, %xmm16, %xmm16
    vpsubb  %xmm16, %xmm30, %xmm17
    vpcmpub $1, %xmm31, %xmm16, %k1
    vpcompressb %xmm17, %xmm18{%k1}{z}
    vpmovsxbd %xmm18, %zmm19
    vmovdqu32 %zmm19, 0(ARG1,%r10,4)
    kmovw   %k1, %r11d
    popcntl %r11d, %r11d
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    addq    $8, %rbx
    jmp     .Lreje4_512_16
.Lreje4_512_tail:
    cmpq    ARG2, %r10
    jae     .Lreje4_512_done
    cmpq    ARG4, %rbx
    jae     .Lreje4_512_done
    movzbl  (ARG3,%rbx), %eax
    incq    %rbx
    movl    %eax, %ebp
    andl    $0x0F, %ebp
    shrl    $4, %eax
    movl    $4, %r11d
    subl    %ebp, %r11d
    movl    %r11d, (ARG1,%r10,4)
    xorl    %r11d, %r11d
    cmpl    $9, %ebp
    setb    %r11b
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    cmpq    ARG2, %r10
    jae     .Lreje4_512_done
    movl    $4, %r11d
    subl    %eax, %r11d
    movl    %r11d, (ARG1,%r10,4)
    xorl    %r11d, %r11d
    cmpl    $9, %eax
    setb    %r11b
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    jmp     .Lreje4_512_tail
.Lreje4_512_done:
    movq    %r10, %rax
    popq    %rbp
    popq    %rbx
    ret
FUNC_END(turkey_mldsa_rej_eta4_avx512)

/* polyz17_unpack (the tail is loaded from [512..575], in bounds) */
FUNC_BEGIN(turkey_mldsa_polyz17_unpack_avx512)
    vmovdqa64 z5_z17_idx(%rip), %zmm28
    vmovdqa64 z5_z17_shr(%rip), %zmm29
    vmovdqa64 z5_3ffff(%rip), %zmm30
    vmovdqa64 z5_g17(%rip), %zmm31
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Lz17u512:
    vmovdqu8 (ARG2,%r10), %zmm16
    vpermb  %zmm16, %zmm28, %zmm16
    vpsrlvd %zmm29, %zmm16, %zmm16
    vpandd  %zmm30, %zmm16, %zmm16
    vpsubd  %zmm16, %zmm31, %zmm16
    vmovdqu32 %zmm16, (ARG1,%rax)
    addq    $36, %r10
    addq    $64, %rax
    cmpq    $960, %rax
    jb      .Lz17u512
    vmovdqa64 z5_z17_tail(%rip), %zmm28
    vmovdqu8 512(ARG2), %zmm16
    vpermb  %zmm16, %zmm28, %zmm16
    vpsrlvd %zmm29, %zmm16, %zmm16
    vpandd  %zmm30, %zmm16, %zmm16
    vpsubd  %zmm16, %zmm31, %zmm16
    vmovdqu32 %zmm16, 960(ARG1)
    ret
FUNC_END(turkey_mldsa_polyz17_unpack_avx512)

/* polyz19_unpack (the tail is loaded from [576..639], in bounds) */
FUNC_BEGIN(turkey_mldsa_polyz19_unpack_avx512)
    vmovdqa64 z5_z19_idx(%rip), %zmm28
    vmovdqa64 z5_z19_shr(%rip), %zmm29
    vmovdqa64 z5_fffff(%rip), %zmm30
    vmovdqa64 z5_g19(%rip), %zmm31
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Lz19u512:
    vmovdqu8 (ARG2,%r10), %zmm16
    vpermb  %zmm16, %zmm28, %zmm16
    vpsrlvd %zmm29, %zmm16, %zmm16
    vpandd  %zmm30, %zmm16, %zmm16
    vpsubd  %zmm16, %zmm31, %zmm16
    vmovdqu32 %zmm16, (ARG1,%rax)
    addq    $40, %r10
    addq    $64, %rax
    cmpq    $960, %rax
    jb      .Lz19u512
    vmovdqa64 z5_z19_tail(%rip), %zmm28
    vmovdqu8 576(ARG2), %zmm16
    vpermb  %zmm16, %zmm28, %zmm16
    vpsrlvd %zmm29, %zmm16, %zmm16
    vpandd  %zmm30, %zmm16, %zmm16
    vpsubd  %zmm16, %zmm31, %zmm16
    vmovdqu32 %zmm16, 960(ARG1)
    ret
FUNC_END(turkey_mldsa_polyz19_unpack_avx512)

/* polyz17_pack (16 coefficients -> 36B) */
FUNC_BEGIN(turkey_mldsa_polyz17_pack_avx512)
    vmovdqa64 z5_g17(%rip), %zmm29
    vmovdqa64 z5_low32(%rip), %zmm30
    vmovdqa64 z5_p36_idx(%rip), %zmm31
    movl    $0x55, %eax
    kmovw   %eax, %k1
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Lz17p512:
    vmovdqu32 (ARG2,%rax), %zmm16
    vpsubd  %zmm16, %zmm29, %zmm16
    vpsrlq  $32, %zmm16, %zmm17
    vpandq  %zmm30, %zmm16, %zmm16
    vpsllq  $18, %zmm17, %zmm17
    vporq   %zmm17, %zmm16, %zmm16
    vpsrldq $8, %zmm16, %zmm17
    vpsllq  $36, %zmm17, %zmm18
    vpsrlq  $28, %zmm17, %zmm19
    vporq   %zmm18, %zmm16, %zmm16{%k1}{z}
    vpslldq $8, %zmm19, %zmm19
    vporq   %zmm19, %zmm16, %zmm16
    vpermb  %zmm16, %zmm31, %zmm16
    vmovdqu8 %ymm16, 0(ARG1,%r10)
    vextracti32x4 $2, %zmm16, %xmm17
    vmovd   %xmm17, 32(ARG1,%r10)
    addq    $64, %rax
    addq    $36, %r10
    cmpq    $1024, %rax
    jb      .Lz17p512
    ret
FUNC_END(turkey_mldsa_polyz17_pack_avx512)

/* polyz19_pack (16 coefficients -> 40B) */
FUNC_BEGIN(turkey_mldsa_polyz19_pack_avx512)
    vmovdqa64 z5_g19(%rip), %zmm29
    vmovdqa64 z5_low32(%rip), %zmm30
    vmovdqa64 z5_p40_idx(%rip), %zmm31
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Lz19p512:
    vmovdqu32 (ARG2,%rax), %zmm16
    vpsubd  %zmm16, %zmm29, %zmm16
    vpsrlq  $32, %zmm16, %zmm17
    vpandq  %zmm30, %zmm16, %zmm16
    vpsllq  $20, %zmm17, %zmm17
    vporq   %zmm17, %zmm16, %zmm16
    vpermb  %zmm16, %zmm31, %zmm16
    vmovdqu8 %ymm16, 0(ARG1,%r10)
    vextracti32x4 $2, %zmm16, %xmm17
    vmovq   %xmm17, 32(ARG1,%r10)
    addq    $64, %rax
    addq    $40, %r10
    cmpq    $1024, %rax
    jb      .Lz19p512
    ret
FUNC_END(turkey_mldsa_polyz19_pack_avx512)

/* polyt1_pack (16 coefficients -> 20B) */
FUNC_BEGIN(turkey_mldsa_polyt1_pack_avx512)
    vmovdqa64 z5_pk_t1(%rip), %ymm29
    vmovdqa64 z5_low32(%rip), %ymm30
    vmovdqa64 z5_p20_idx(%rip), %ymm31
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Lt1p512:
    vmovdqu32 (ARG2,%rax), %zmm16
    vpmovdw %zmm16, %ymm16
    vpmaddwd %ymm29, %ymm16, %ymm16
    vpsrlq  $32, %ymm16, %ymm17
    vpandq  %ymm30, %ymm16, %ymm16
    vpsllq  $20, %ymm17, %ymm17
    vporq   %ymm17, %ymm16, %ymm16
    vpermb  %ymm16, %ymm31, %ymm16
    vmovdqu8 %xmm16, 0(ARG1,%r10)
    vextracti32x4 $1, %ymm16, %xmm17
    vmovd   %xmm17, 16(ARG1,%r10)
    addq    $64, %rax
    addq    $20, %r10
    cmpq    $1024, %rax
    jb      .Lt1p512
    ret
FUNC_END(turkey_mldsa_polyt1_pack_avx512)

/* polyt1_unpack (the tail is loaded from [288..319], in bounds) */
FUNC_BEGIN(turkey_mldsa_polyt1_unpack_avx512)
    vmovdqa64 z5_t1_idx(%rip), %zmm29
    vmovdqa64 z5_t1_shr(%rip), %zmm30
    vmovdqa64 z5_3ff(%rip), %zmm31
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Lt1u512:
    vmovdqu8 (ARG2,%r10), %ymm16
    vpermb  %zmm16, %zmm29, %zmm16
    vpsrlvd %zmm30, %zmm16, %zmm16
    vpandd  %zmm31, %zmm16, %zmm16
    vmovdqu32 %zmm16, (ARG1,%rax)
    addq    $20, %r10
    addq    $64, %rax
    cmpq    $960, %rax
    jb      .Lt1u512
    vmovdqa64 z5_t1_tail(%rip), %zmm29
    vmovdqu8 288(ARG2), %ymm16
    vpermb  %zmm16, %zmm29, %zmm16
    vpsrlvd %zmm30, %zmm16, %zmm16
    vpandd  %zmm31, %zmm16, %zmm16
    vmovdqu32 %zmm16, 960(ARG1)
    ret
FUNC_END(turkey_mldsa_polyt1_unpack_avx512)

/* polyt0_pack (16 coefficients -> 26B) */
FUNC_BEGIN(turkey_mldsa_polyt0_pack_avx512)
    movl    $0x05, %eax
    kmovw   %eax, %k1
    vmovdqa64 z5_4096(%rip), %zmm28
    vmovdqa64 z5_pk_t0(%rip), %ymm29
    vmovdqa64 z5_low32(%rip), %ymm30
    vmovdqa64 z5_p26_idx(%rip), %ymm31
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Lt0p512:
    vmovdqu32 (ARG2,%rax), %zmm16
    vpsubd  %zmm16, %zmm28, %zmm16
    vpmovdw %zmm16, %ymm16
    vpmaddwd %ymm29, %ymm16, %ymm16
    vpsrlq  $32, %ymm16, %ymm17
    vpandq  %ymm30, %ymm16, %ymm16
    vpsllq  $26, %ymm17, %ymm17
    vporq   %ymm17, %ymm16, %ymm16
    vpsrldq $8, %ymm16, %ymm17
    vpsllq  $52, %ymm17, %ymm18
    vpsrlq  $12, %ymm17, %ymm19
    vporq   %ymm18, %ymm16, %ymm16{%k1}{z}
    vpslldq $8, %ymm19, %ymm19
    vporq   %ymm19, %ymm16, %ymm16
    vpermb  %ymm16, %ymm31, %ymm16
    vmovdqu8 %xmm16, 0(ARG1,%r10)
    vextracti32x4 $1, %ymm16, %xmm17
    vmovq   %xmm17, 16(ARG1,%r10)
    vpextrw $4, %xmm17, 24(ARG1,%r10)
    addq    $64, %rax
    addq    $26, %r10
    cmpq    $1024, %rax
    jb      .Lt0p512
    ret
FUNC_END(turkey_mldsa_polyt0_pack_avx512)

/* polyt0_unpack (the tail is loaded from [384..415], in bounds) */
FUNC_BEGIN(turkey_mldsa_polyt0_unpack_avx512)
    vmovdqa64 z5_t0_idx(%rip), %zmm28
    vmovdqa64 z5_t0_shr(%rip), %zmm29
    vmovdqa64 z5_1fff(%rip), %zmm30
    vmovdqa64 z5_4096(%rip), %zmm31
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Lt0u512:
    vmovdqu8 (ARG2,%r10), %ymm16
    vpermb  %zmm16, %zmm28, %zmm16
    vpsrlvd %zmm29, %zmm16, %zmm16
    vpandd  %zmm30, %zmm16, %zmm16
    vpsubd  %zmm16, %zmm31, %zmm16
    vmovdqu32 %zmm16, (ARG1,%rax)
    addq    $26, %r10
    addq    $64, %rax
    cmpq    $960, %rax
    jb      .Lt0u512
    vmovdqa64 z5_t0_tail(%rip), %zmm28
    vmovdqu8 384(ARG2), %ymm16
    vpermb  %zmm16, %zmm28, %zmm16
    vpsrlvd %zmm29, %zmm16, %zmm16
    vpandd  %zmm30, %zmm16, %zmm16
    vpsubd  %zmm16, %zmm31, %zmm16
    vmovdqu32 %zmm16, 960(ARG1)
    ret
FUNC_END(turkey_mldsa_polyt0_unpack_avx512)

/* polyeta2_pack (64 coefficients -> 24B) */
FUNC_BEGIN(turkey_mldsa_polyeta2_pack_avx512)
    vmovdqa64 z5_2d(%rip), %zmm27
    vmovdqa64 z5_pk_e2a(%rip), %zmm28
    vmovdqa64 z5_pk_e2b(%rip), %zmm29
    vmovdqa64 z5_low32(%rip), %zmm30
    vmovdqa64 z5_p24_idx(%rip), %zmm31
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Le2p512:
    vpsubd  0(ARG2,%rax), %zmm27, %zmm16
    vpsubd  64(ARG2,%rax), %zmm27, %zmm17
    vpsubd  128(ARG2,%rax), %zmm27, %zmm18
    vpsubd  192(ARG2,%rax), %zmm27, %zmm19
    vpmovdb %zmm16, %xmm16
    vpmovdb %zmm17, %xmm17
    vinserti32x4 $1, %xmm17, %ymm16, %ymm16
    vpmovdb %zmm18, %xmm18
    vpmovdb %zmm19, %xmm19
    vinserti32x4 $1, %xmm19, %ymm18, %ymm18
    vinserti64x4 $1, %ymm18, %zmm16, %zmm16
    vpmaddubsw %zmm28, %zmm16, %zmm16
    vpmaddwd %zmm29, %zmm16, %zmm16
    vpsrlq  $32, %zmm16, %zmm17
    vpandq  %zmm30, %zmm16, %zmm16
    vpsllq  $12, %zmm17, %zmm17
    vporq   %zmm17, %zmm16, %zmm16
    vpermb  %zmm16, %zmm31, %zmm16
    vmovdqu8 %xmm16, 0(ARG1,%r10)
    vextracti32x4 $1, %ymm16, %xmm17
    vmovq   %xmm17, 16(ARG1,%r10)
    addq    $256, %rax
    addq    $24, %r10
    cmpq    $1024, %rax
    jb      .Le2p512
    ret
FUNC_END(turkey_mldsa_polyeta2_pack_avx512)

/* polyeta2_unpack (32 coefficients from 12B, the tail is loaded from [80..95], in bounds) */
FUNC_BEGIN(turkey_mldsa_polyeta2_unpack_avx512)
    vmovdqa64 z5_e2_idx0(%rip), %zmm27
    vmovdqa64 z5_e2_idx1(%rip), %zmm28
    vmovdqa64 z5_e2_shr(%rip), %zmm29
    vmovdqa64 z5_7d(%rip), %zmm30
    vmovdqa64 z5_2d(%rip), %zmm31
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Le2u512:
    vmovdqu8 (ARG2,%r10), %xmm16
    vpermb  %zmm16, %zmm27, %zmm17
    vpermb  %zmm16, %zmm28, %zmm18
    vpsrlvd %zmm29, %zmm17, %zmm17
    vpsrlvd %zmm29, %zmm18, %zmm18
    vpandd  %zmm30, %zmm17, %zmm17
    vpandd  %zmm30, %zmm18, %zmm18
    vpsubd  %zmm17, %zmm31, %zmm17
    vpsubd  %zmm18, %zmm31, %zmm18
    vmovdqu32 %zmm17, 0(ARG1,%rax)
    vmovdqu32 %zmm18, 64(ARG1,%rax)
    addq    $12, %r10
    addq    $128, %rax
    cmpq    $896, %rax
    jb      .Le2u512
    vmovdqu8 80(ARG2), %xmm16
    vpsrldq $4, %xmm16, %xmm16
    vpermb  %zmm16, %zmm27, %zmm17
    vpermb  %zmm16, %zmm28, %zmm18
    vpsrlvd %zmm29, %zmm17, %zmm17
    vpsrlvd %zmm29, %zmm18, %zmm18
    vpandd  %zmm30, %zmm17, %zmm17
    vpandd  %zmm30, %zmm18, %zmm18
    vpsubd  %zmm17, %zmm31, %zmm17
    vpsubd  %zmm18, %zmm31, %zmm18
    vmovdqu32 %zmm17, 896(ARG1)
    vmovdqu32 %zmm18, 960(ARG1)
    ret
FUNC_END(turkey_mldsa_polyeta2_unpack_avx512)

/* polyeta4_pack (64 coefficients -> 32B) */
FUNC_BEGIN(turkey_mldsa_polyeta4_pack_avx512)
    vmovdqa64 z5_4d(%rip), %zmm30
    vmovdqa64 z5_pk8_65(%rip), %zmm31
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Le4p512:
    vpsubd  0(ARG2,%rax), %zmm30, %zmm16
    vpsubd  64(ARG2,%rax), %zmm30, %zmm17
    vpsubd  128(ARG2,%rax), %zmm30, %zmm18
    vpsubd  192(ARG2,%rax), %zmm30, %zmm19
    vpmovdb %zmm16, %xmm16
    vpmovdb %zmm17, %xmm17
    vinserti32x4 $1, %xmm17, %ymm16, %ymm16
    vpmovdb %zmm18, %xmm18
    vpmovdb %zmm19, %xmm19
    vinserti32x4 $1, %xmm19, %ymm18, %ymm18
    vinserti64x4 $1, %ymm18, %zmm16, %zmm16
    vpmaddubsw %zmm31, %zmm16, %zmm16
    vpmovwb %zmm16, %ymm16
    vmovdqu8 %ymm16, (ARG1,%r10)
    addq    $256, %rax
    addq    $32, %r10
    cmpq    $1024, %rax
    jb      .Le4p512
    ret
FUNC_END(turkey_mldsa_polyeta4_pack_avx512)

/* polyeta4_unpack (64 coefficients from 32B) */
FUNC_BEGIN(turkey_mldsa_polyeta4_unpack_avx512)
    vmovdqa64 z5_0f(%rip), %zmm30
    vmovdqa64 z5_4b(%rip), %zmm31
    movabsq $0xAAAAAAAAAAAAAAAA, %rax
    kmovq   %rax, %k1
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Le4u512:
    vpmovzxbw (ARG2,%r10), %zmm16
    vpsllw  $4, %zmm16, %zmm17
    vmovdqu8 %zmm17, %zmm16{%k1}
    vpandq  %zmm30, %zmm16, %zmm16
    vpsubb  %zmm16, %zmm31, %zmm16
    vpmovsxbd %xmm16, %zmm17
    vextracti32x4 $1, %zmm16, %xmm18
    vextracti32x4 $2, %zmm16, %xmm19
    vextracti32x4 $3, %zmm16, %xmm20
    vpmovsxbd %xmm18, %zmm18
    vpmovsxbd %xmm19, %zmm19
    vpmovsxbd %xmm20, %zmm20
    vmovdqu32 %zmm17, 0(ARG1,%rax)
    vmovdqu32 %zmm18, 64(ARG1,%rax)
    vmovdqu32 %zmm19, 128(ARG1,%rax)
    vmovdqu32 %zmm20, 192(ARG1,%rax)
    addq    $32, %r10
    addq    $256, %rax
    cmpq    $1024, %rax
    jb      .Le4u512
    ret
FUNC_END(turkey_mldsa_polyeta4_unpack_avx512)

NOTE_GNU_STACK
