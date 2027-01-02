/*
 * mldsa_avx2.S - ML-DSA (FIPS 204) polynomial arithmetic, dot products, rounding, sparse c*s,
 * packing and rejection sampling with AVX2 (MIT OR Apache-2.0).
 *
 * No secrets are written to the stack. 20 functions use only ymm0..5 and no stack; the other 12
 * save xmm6..15 on Win64 and wipe the save area.
 *
 * Arguments: ARG1=%rdi/%rcx, ARG2=%rsi/%rdx, ARG3=%rdx/%r8, ARG4=%rcx/%r9 (SysV/Win64).
 * Functions with more arguments (dot_sub, make_hint_add, sparse_cs_*) move them to common
 * registers under ABI_WIN64.
 */

#include "x86_asm_abi.inc"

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

/* Barrett CT butterfly: ymm0=vq, vz/vzq in regs or mem, scratch ymm3..6. */
.macro A2_BAR_CT a b vz vzq
    vpmuldq \vzq, \b, %ymm3
    vpsrlq  $32, \b, %ymm4
    vpmuldq \vzq, %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld \vz, \b, %ymm6
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm6, %ymm6
    vpsubd  %ymm6, \a, \b
    vpaddd  %ymm6, \a, \a
.endm

.macro A2_BAR_CT_MEM a b oz oq base
    vmovdqa \oq(\base), %ymm7
    vpmuldq %ymm7, \b, %ymm3
    vpsrlq  $32, \b, %ymm4
    vpmuldq %ymm7, %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld \oz(\base), \b, %ymm6
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm6, %ymm6
    vpsubd  %ymm6, \a, \b
    vpaddd  %ymm6, \a, \a
.endm

.macro A2_BAR_GS a b vz vzq
    vpsubd  \b, \a, %ymm6
    vpaddd  \b, \a, \a
    vpmuldq \vzq, %ymm6, %ymm3
    vpsrlq  $32, %ymm6, %ymm4
    vpmuldq \vzq, %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld \vz, %ymm6, %ymm6
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm6, \b
.endm

.macro A2_BAR_GS_MEM a b oz oq base
    vpsubd  \b, \a, %ymm6
    vpaddd  \b, \a, \a
    vmovdqa \oq(\base), %ymm2
    vpmuldq %ymm2, %ymm6, %ymm3
    vpsrlq  $32, %ymm6, %ymm4
    vpmuldq %ymm2, %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld \oz(\base), %ymm6, %ymm6
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm6, \b
.endm

/*
 * Start a dot product: ymm6..9 = 64-bit products of 16 coefficients at pa + off and
 * pb + off (even and odd halves separate). Clobbers ymm2..5.
 */
.macro DOT_MUL off, pa, pb, idx
    vmovdqu \off(\pa,\idx), %ymm2
    vmovdqu \off(\pb,\idx), %ymm3
    vmovdqu (\off+32)(\pa,\idx), %ymm4
    vmovdqu (\off+32)(\pb,\idx), %ymm5
    vpmuldq %ymm3, %ymm2, %ymm6
    vpmuldq %ymm5, %ymm4, %ymm8
    vpsrlq  $32, %ymm2, %ymm2
    vpsrlq  $32, %ymm3, %ymm3
    vpsrlq  $32, %ymm4, %ymm4
    vpsrlq  $32, %ymm5, %ymm5
    vpmuldq %ymm3, %ymm2, %ymm7
    vpmuldq %ymm5, %ymm4, %ymm9
.endm

/*
 * Like DOT_MUL, but add the products to the sums (op = vpaddq) or subtract them (vpsubq).
 * Clobbers ymm2..5, ymm10..13.
 */
.macro DOT_ACC op, off, pa, pb, idx
    vmovdqu \off(\pa,\idx), %ymm2
    vmovdqu \off(\pb,\idx), %ymm3
    vmovdqu (\off+32)(\pa,\idx), %ymm4
    vmovdqu (\off+32)(\pb,\idx), %ymm5
    vpmuldq %ymm3, %ymm2, %ymm10
    vpmuldq %ymm5, %ymm4, %ymm12
    vpsrlq  $32, %ymm2, %ymm2
    vpsrlq  $32, %ymm3, %ymm3
    vpsrlq  $32, %ymm4, %ymm4
    vpsrlq  $32, %ymm5, %ymm5
    \op     %ymm10, %ymm6, %ymm6
    \op     %ymm12, %ymm8, %ymm8
    vpmuldq %ymm3, %ymm2, %ymm11
    vpmuldq %ymm5, %ymm4, %ymm13
    \op     %ymm11, %ymm7, %ymm7
    \op     %ymm13, %ymm9, %ymm9
.endm

/*
 * Montgomery reduce the sums and store 16 coefficients at ARG1 + rax.
 * ymm0 = q, ymm1 = q^-1 mod 2^32.
 */
.macro DOT_REDUCE_STORE
    vpmuldq %ymm1, %ymm6, %ymm10
    vpmuldq %ymm1, %ymm7, %ymm11
    vpmuldq %ymm1, %ymm8, %ymm12
    vpmuldq %ymm1, %ymm9, %ymm13
    vpmuldq %ymm0, %ymm10, %ymm10
    vpmuldq %ymm0, %ymm11, %ymm11
    vpmuldq %ymm0, %ymm12, %ymm12
    vpmuldq %ymm0, %ymm13, %ymm13
    vpsubq  %ymm10, %ymm6, %ymm6
    vpsubq  %ymm11, %ymm7, %ymm7
    vpsubq  %ymm12, %ymm8, %ymm8
    vpsubq  %ymm13, %ymm9, %ymm9
    vpsrlq  $(32), %ymm6, %ymm6
    vpsrlq  $(32), %ymm8, %ymm8
    vpblendd $(0xAA), %ymm7, %ymm6, %ymm6
    vpblendd $(0xAA), %ymm9, %ymm8, %ymm8
    vmovdqu %ymm6, 0(ARG1,%rax)
    vmovdqu %ymm8, 32(ARG1,%rax)
.endm

/*
 * ymm<r> -= round(ymm<r> / 2^23) * q, then store it at ARG1 + off. ymm4 = q, ymm5 = 2^22.
 * Clobbers ymm3.
 */
.macro REDUCE_STORE r, off
    vpaddd  %ymm5, %ymm\r, %ymm3
    vpsrad  $23, %ymm3, %ymm3
    vpmulld %ymm4, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm\r, %ymm\r
    vmovdqu %ymm\r, \off(ARG1)
.endm

/*
 * ymm<r> = HighBits of 8 coefficients at ARG2 + off, gamma2 = 95232. Clobbers ymm<t>.
 * ymm0..4 = q, 127, 11275, 2^23, 43.
 */
.macro HIGHBITS_G95232 r, t, off
    vmovdqu \off(ARG2), %ymm\r
    vpsrad  $31, %ymm\r, %ymm\t
    vpand   %ymm0, %ymm\t, %ymm\t
    vpaddd  %ymm\t, %ymm\r, %ymm\r
    vpaddd  %ymm1, %ymm\r, %ymm\r
    vpsrad  $7, %ymm\r, %ymm\r
    vpmulld %ymm2, %ymm\r, %ymm\r
    vpaddd  %ymm3, %ymm\r, %ymm\r
    vpsrad  $24, %ymm\r, %ymm\r
    vpcmpgtd %ymm4, %ymm\r, %ymm\t
    vpandn  %ymm\r, %ymm\t, %ymm\r
.endm

/* Same for gamma2 = 261888. ymm0..4 = q, 127, 1025, 2^21, 15. */
.macro HIGHBITS_G261888 r, t, off
    vmovdqu \off(ARG2), %ymm\r
    vpsrad  $31, %ymm\r, %ymm\t
    vpand   %ymm0, %ymm\t, %ymm\t
    vpaddd  %ymm\t, %ymm\r, %ymm\r
    vpaddd  %ymm1, %ymm\r, %ymm\r
    vpsrad  $7, %ymm\r, %ymm\r
    vpmulld %ymm2, %ymm\r, %ymm\r
    vpaddd  %ymm3, %ymm\r, %ymm\r
    vpsrad  $22, %ymm\r, %ymm\r
    vpand   %ymm4, %ymm\r, %ymm\r
.endm

/* Narrow the 16 words in ymm5 and the 16 dwords in ymm6, ymm7 to 32 bytes in ymm<dst>. */
.macro PACK_32B dst
    vpackusdw %ymm7, %ymm6, %ymm6
    vpermq  $0xD8, %ymm6, %ymm6
    vpackuswb %ymm6, %ymm5, %ymm\dst
    vpermq  $0xD8, %ymm\dst, %ymm\dst
.endm

/* Narrow the 16 dwords in ymm5, ymm6 to 16 words in ymm5. */
.macro PACK_16W
    vpackusdw %ymm6, %ymm5, %ymm5
    vpermq  $(0xD8), %ymm5, %ymm5
.endm

/* ymm<dst> = HighBits of 32 coefficients at ARG2 + off as bytes. Clobbers ymm5..7. */
.macro HIGHBITS_32_G95232 dst, off
    HIGHBITS_G95232 5, 7, \off
    HIGHBITS_G95232 6, 7, (\off+32)
    PACK_16W
    HIGHBITS_G95232 6, 7, (\off+64)
    HIGHBITS_G95232 7, \dst, (\off+96)
    PACK_32B \dst
.endm

.macro HIGHBITS_32_G261888 dst, off
    HIGHBITS_G261888 5, 7, \off
    HIGHBITS_G261888 6, 7, (\off+32)
    PACK_16W
    HIGHBITS_G261888 6, 7, (\off+64)
    HIGHBITS_G261888 7, \dst, (\off+96)
    PACK_32B \dst
.endm

/*
 * ymm<dst> = low bits (mask in ymm0) of 32 coefficients at ARG2 + off as bytes.
 * Clobbers ymm5..7.
 */
.macro MASK_32 dst, off
    vpand   \off(ARG2), %ymm0, %ymm5
    vpand   (\off+32)(ARG2), %ymm0, %ymm6
    PACK_16W
    vpand   (\off+64)(ARG2), %ymm0, %ymm6
    vpand   (\off+96)(ARG2), %ymm0, %ymm7
    PACK_32B \dst
.endm

/* Pack 32 bytes to 6 bits each and store 24 bytes at ARG1 + off. Clobbers xmm3. */
.macro PACK_W1_6BIT r, off
    vpmaddubsw %ymm0, %ymm\r, %ymm\r
    vpmaddwd %ymm1, %ymm\r, %ymm\r
    vpshufb %ymm2, %ymm\r, %ymm\r
    vmovq   %xmm\r, \off(ARG1)
    vpextrd $2, %xmm\r, (\off+8)(ARG1)
    vextracti128 $1, %ymm\r, %xmm3
    vmovq   %xmm3, (\off+12)(ARG1)
    vpextrd $2, %xmm3, (\off+20)(ARG1)
.endm

/* Pack 32 bytes to 4 bits each and store 16 bytes at ARG1 + off. */
.macro PACK_W1_4BIT r, off
    vpmaddubsw %ymm0, %ymm\r, %ymm\r
    vpackuswb %ymm\r, %ymm\r, %ymm\r
    vpermq  $0xD8, %ymm\r, %ymm\r
    vmovdqu %xmm\r, \off(ARG1)
.endm

/*
 * Decompose 8 coefficients at ARG4 + rax + off, gamma2 = 95232: w1 to ARG2 and ymm<r>,
 * w0 to ARG1. ymm0..6 = q, 127, 11275, 2^23, 43, 2 * gamma2, (q - 1) / 2. Clobbers ymm7, ymm8.
 */
.macro DECOMPOSE_G95232 r, off
    vmovdqu \off(ARG4,%rax), %ymm7
    vpsrad  $31, %ymm7, %ymm8
    vpand   %ymm0, %ymm8, %ymm8
    vpaddd  %ymm8, %ymm7, %ymm7
    vpaddd  %ymm1, %ymm7, %ymm\r
    vpsrad  $7, %ymm\r, %ymm\r
    vpmulld %ymm2, %ymm\r, %ymm\r
    vpaddd  %ymm3, %ymm\r, %ymm\r
    vpsrad  $24, %ymm\r, %ymm\r
    vpcmpgtd %ymm4, %ymm\r, %ymm8
    vpandn  %ymm\r, %ymm8, %ymm\r
    vmovdqu %ymm\r, \off(ARG2,%rax)
    vpmulld %ymm5, %ymm\r, %ymm8
    vpsubd  %ymm8, %ymm7, %ymm7
    vpcmpgtd %ymm6, %ymm7, %ymm8
    vpand   %ymm0, %ymm8, %ymm8
    vpsubd  %ymm8, %ymm7, %ymm7
    vmovdqu %ymm7, \off(ARG1,%rax)
.endm

/* Same for gamma2 = 261888. ymm0..6 = q, 127, 1025, 2^21, 15, 2 * gamma2, (q - 1) / 2. */
.macro DECOMPOSE_G261888 r, off
    vmovdqu \off(ARG4,%rax), %ymm7
    vpsrad  $31, %ymm7, %ymm8
    vpand   %ymm0, %ymm8, %ymm8
    vpaddd  %ymm8, %ymm7, %ymm7
    vpaddd  %ymm1, %ymm7, %ymm\r
    vpsrad  $7, %ymm\r, %ymm\r
    vpmulld %ymm2, %ymm\r, %ymm\r
    vpaddd  %ymm3, %ymm\r, %ymm\r
    vpsrad  $22, %ymm\r, %ymm\r
    vpand   %ymm4, %ymm\r, %ymm\r
    vmovdqu %ymm\r, \off(ARG2,%rax)
    vpmulld %ymm5, %ymm\r, %ymm8
    vpsubd  %ymm8, %ymm7, %ymm7
    vpcmpgtd %ymm6, %ymm7, %ymm8
    vpand   %ymm0, %ymm8, %ymm8
    vpsubd  %ymm8, %ymm7, %ymm7
    vmovdqu %ymm7, \off(ARG1,%rax)
.endm

/* Clear the 256 byte sums in ymm8..15. */
.macro ZERO_ACC
    vpxor   %ymm8, %ymm8, %ymm8
    vpxor   %ymm9, %ymm9, %ymm9
    vpxor   %ymm10, %ymm10, %ymm10
    vpxor   %ymm11, %ymm11, %ymm11
    vpxor   %ymm12, %ymm12, %ymm12
    vpxor   %ymm13, %ymm13, %ymm13
    vpxor   %ymm14, %ymm14, %ymm14
    vpxor   %ymm15, %ymm15, %ymm15
.endm

/* Add (vpaddb) or subtract (vpsubb) 256 signed bytes at rcx. */
.macro ACC_SHIFTED op
    \op     0(%rcx), %ymm8, %ymm8
    \op     32(%rcx), %ymm9, %ymm9
    \op     64(%rcx), %ymm10, %ymm10
    \op     96(%rcx), %ymm11, %ymm11
    \op     128(%rcx), %ymm12, %ymm12
    \op     160(%rcx), %ymm13, %ymm13
    \op     192(%rcx), %ymm14, %ymm14
    \op     224(%rcx), %ymm15, %ymm15
.endm

/*
 * r12[off..] = r13[off..] + the 32 signed bytes in ymm<r>, widened to dwords.
 * Tracks the largest absolute value in ymm1 and ymm6. Clobbers ymm2, ymm3, ymm5.
 */
.macro SCS_ADD_NORM r, off
    vpmovsxbd %xmm\r, %ymm2
    vpaddd  \off(%r13), %ymm2, %ymm2
    vmovdqu %ymm2, \off(%r12)
    vpabsd  %ymm2, %ymm3
    vpmaxud %ymm3, %ymm1, %ymm1
    vpsrldq $8, %xmm\r, %xmm2
    vpmovsxbd %xmm2, %ymm2
    vpaddd  (\off+32)(%r13), %ymm2, %ymm2
    vmovdqu %ymm2, (\off+32)(%r12)
    vpabsd  %ymm2, %ymm3
    vpmaxud %ymm3, %ymm6, %ymm6
    vextracti128 $1, %ymm\r, %xmm5
    vpmovsxbd %xmm5, %ymm2
    vpaddd  (\off+64)(%r13), %ymm2, %ymm2
    vmovdqu %ymm2, (\off+64)(%r12)
    vpabsd  %ymm2, %ymm3
    vpmaxud %ymm3, %ymm1, %ymm1
    vpsrldq $8, %xmm5, %xmm5
    vpmovsxbd %xmm5, %ymm2
    vpaddd  (\off+96)(%r13), %ymm2, %ymm2
    vmovdqu %ymm2, (\off+96)(%r12)
    vpabsd  %ymm2, %ymm3
    vpmaxud %ymm3, %ymm6, %ymm6
.endm

/* SCS_ADD_NORM without the norm. */
.macro SCS_ADD r, off
    vpmovsxbd %xmm\r, %ymm2
    vpaddd  \off(%r13), %ymm2, %ymm2
    vmovdqu %ymm2, \off(%r12)
    vpsrldq $8, %xmm\r, %xmm2
    vpmovsxbd %xmm2, %ymm2
    vpaddd  (\off+32)(%r13), %ymm2, %ymm2
    vmovdqu %ymm2, (\off+32)(%r12)
    vextracti128 $1, %ymm\r, %xmm5
    vpmovsxbd %xmm5, %ymm2
    vpaddd  (\off+64)(%r13), %ymm2, %ymm2
    vmovdqu %ymm2, (\off+64)(%r12)
    vpsrldq $8, %xmm5, %xmm5
    vpmovsxbd %xmm5, %ymm2
    vpaddd  (\off+96)(%r13), %ymm2, %ymm2
    vmovdqu %ymm2, (\off+96)(%r12)
.endm

/* SCS_ADD_NORM with a subtraction. */
.macro SCS_SUB_NORM r, off
    vpmovsxbd %xmm\r, %ymm2
    vmovdqu \off(%r13), %ymm3
    vpsubd  %ymm2, %ymm3, %ymm3
    vmovdqu %ymm3, \off(%r12)
    vpabsd  %ymm3, %ymm3
    vpmaxud %ymm3, %ymm1, %ymm1
    vpsrldq $8, %xmm\r, %xmm2
    vpmovsxbd %xmm2, %ymm2
    vmovdqu (\off+32)(%r13), %ymm3
    vpsubd  %ymm2, %ymm3, %ymm3
    vmovdqu %ymm3, (\off+32)(%r12)
    vpabsd  %ymm3, %ymm3
    vpmaxud %ymm3, %ymm6, %ymm6
    vextracti128 $1, %ymm\r, %xmm5
    vpmovsxbd %xmm5, %ymm2
    vmovdqu (\off+64)(%r13), %ymm3
    vpsubd  %ymm2, %ymm3, %ymm3
    vmovdqu %ymm3, (\off+64)(%r12)
    vpabsd  %ymm3, %ymm3
    vpmaxud %ymm3, %ymm1, %ymm1
    vpsrldq $8, %xmm5, %xmm5
    vpmovsxbd %xmm5, %ymm2
    vmovdqu (\off+96)(%r13), %ymm3
    vpsubd  %ymm2, %ymm3, %ymm3
    vmovdqu %ymm3, (\off+96)(%r12)
    vpabsd  %ymm3, %ymm3
    vpmaxud %ymm3, %ymm6, %ymm6
.endm

/* SCS_SUB_NORM without the norm. */
.macro SCS_SUB r, off
    vpmovsxbd %xmm\r, %ymm2
    vmovdqu \off(%r13), %ymm3
    vpsubd  %ymm2, %ymm3, %ymm3
    vmovdqu %ymm3, \off(%r12)
    vpsrldq $8, %xmm\r, %xmm2
    vpmovsxbd %xmm2, %ymm2
    vmovdqu (\off+32)(%r13), %ymm3
    vpsubd  %ymm2, %ymm3, %ymm3
    vmovdqu %ymm3, (\off+32)(%r12)
    vextracti128 $1, %ymm\r, %xmm5
    vpmovsxbd %xmm5, %ymm2
    vmovdqu (\off+64)(%r13), %ymm3
    vpsubd  %ymm2, %ymm3, %ymm3
    vmovdqu %ymm3, (\off+64)(%r12)
    vpsrldq $8, %xmm5, %xmm5
    vpmovsxbd %xmm5, %ymm2
    vmovdqu (\off+96)(%r13), %ymm3
    vpsubd  %ymm2, %ymm3, %ymm3
    vmovdqu %ymm3, (\off+96)(%r12)
.endm

/*
 * Last butterfly of the inverse NTT: b = a - b, a = (a + b) * f, store a at ARG1 + rax + off.
 * ymm0 = q, ymm1, ymm2 = f and its Barrett factor, ymm7 = rounding constant. Clobbers ymm3..6.
 */
.macro INVNTT_FOLD a, b, off
    vpsubd  %ymm\b, %ymm\a, %ymm6
    vpaddd  %ymm\b, %ymm\a, %ymm\a
    vmovdqa %ymm6, %ymm\b
    vpmuldq %ymm2, %ymm\a, %ymm3
    vpsrlq  $32, %ymm\a, %ymm4
    vpaddq  %ymm7, %ymm3, %ymm3
    vpmuldq %ymm2, %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpaddq  %ymm7, %ymm5, %ymm5
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld %ymm1, %ymm\a, %ymm\a
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm\a, %ymm\a
    vmovdqu %ymm\a, \off(ARG1,%rax)
.endm

RODATA_SECTION
.p2align 5
a2_q:       .fill 8, 4, 8380417
a2_qinv:    .fill 8, 4, 58728449
a2_half:    .fill 8, 4, 4194304
a2_qhalf:   .fill 8, 4, 4190208
a2_half64:  .fill 4, 8, 0x80000000
a2_m23:     .fill 8, 4, 0x007FFFFF
a2_low32:   .fill 4, 8, 0x00000000FFFFFFFF
a2_127:     .fill 8, 4, 127
a2_11275:   .fill 8, 4, 11275
a2_2p23:    .fill 8, 4, 8388608
a2_43:      .fill 8, 4, 43
a2_2g44:    .fill 8, 4, 190464
a2_1025:    .fill 8, 4, 1025
a2_2p21:    .fill 8, 4, 2097152
a2_15:      .fill 8, 4, 15
a2_2g65:    .fill 8, 4, 523776
a2_p2r_off: .fill 8, 4, 4095
a2_pk8_44:  .fill 16, 2, 0x4001
a2_pk16_44: .fill 8, 4, 0x10000001
a2_pk8_65:  .fill 16, 2, 0x1001
a2_pk_t1:   .fill 8, 4, 0x04000001
a2_pk_t0:   .fill 8, 4, 0x20000001
a2_pk_e2a:  .fill 16, 2, 0x0801
a2_pk_e2b:  .fill 8, 4, 0x00400001
a2_0f:      .fill 32, 1, 0x0F
a2_1b:      .fill 32, 1, 1
a2_4b:      .fill 32, 1, 4
a2_9b:      .fill 32, 1, 9
a2_15b:     .fill 32, 1, 15
a2_2d:      .fill 8, 4, 2
a2_4d:      .fill 8, 4, 4
a2_7d:      .fill 8, 4, 7
a2_3ff:     .fill 8, 4, 0x3FF
a2_1fff:    .fill 8, 4, 0x1FFF
a2_4096:    .fill 8, 4, 4096
a2_3ffff:   .fill 8, 4, 0x3FFFF
a2_fffff:   .fill 8, 4, 0xFFFFF
a2_g17:     .fill 8, 4, 131072
a2_g19:     .fill 8, 4, 524288
a2_inv_f:   .fill 8, 4, 16382
a2_inv_fq:  .fill 8, 4, 8395782
a2_inv_zf:  .fill 8, 4, -294725
a2_inv_zfq: .fill 8, 4, -151046689
a2_mod5:
    .byte 0x02, 0x01, 0x00, 0xff, 0xfe, 0x02, 0x01, 0x00, 0xff, 0xfe, 0x02, 0x01
    .byte 0x00, 0xff, 0xfe, 0x00, 0x02, 0x01, 0x00, 0xff, 0xfe, 0x02, 0x01, 0x00
    .byte 0xff, 0xfe, 0x02, 0x01, 0x00, 0xff, 0xfe, 0x00
.p2align 5
a2_perm_pack32:
    .long 0, 4, 1, 5, 2, 6
    .long 3, 7
a2_shuf_p12:
    .byte 0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x08, 0x09, 0x0a, 0x0c, 0x0d, 0x0e
    .byte 0xff, 0xff, 0xff, 0xff, 0x00, 0x01, 0x02, 0x04, 0x05, 0x06, 0x08, 0x09
    .byte 0x0a, 0x0c, 0x0d, 0x0e, 0xff, 0xff, 0xff, 0xff
a2_shuf_p10:
    .byte 0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x09, 0x0a
    .byte 0x0b, 0x0c, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
a2_shuf_p6:
    .byte 0x00, 0x01, 0x02, 0x08, 0x09, 0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xff, 0x00, 0x01, 0x02, 0x08, 0x09, 0x0a, 0xff, 0xff
    .byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
a2_shuf_reju:
    .byte 0x00, 0x01, 0x02, 0xff, 0x03, 0x04, 0x05, 0xff, 0x06, 0x07, 0x08, 0xff
    .byte 0x09, 0x0a, 0x0b, 0xff, 0x00, 0x01, 0x02, 0xff, 0x03, 0x04, 0x05, 0xff
    .byte 0x06, 0x07, 0x08, 0xff, 0x09, 0x0a, 0x0b, 0xff
a2_z17_shuf:
    .byte 0x00, 0x01, 0x02, 0xff, 0x02, 0x03, 0x04, 0xff, 0x04, 0x05, 0x06, 0xff
    .byte 0x06, 0x07, 0x08, 0xff, 0x00, 0x01, 0x02, 0xff, 0x02, 0x03, 0x04, 0xff
    .byte 0x04, 0x05, 0x06, 0xff, 0x06, 0x07, 0x08, 0xff
a2_z17_tail:
    .byte 0x06, 0x07, 0x08, 0xff, 0x08, 0x09, 0x0a, 0xff, 0x0a, 0x0b, 0x0c, 0xff
    .byte 0x0c, 0x0d, 0x0e, 0xff, 0x07, 0x08, 0x09, 0xff, 0x09, 0x0a, 0x0b, 0xff
    .byte 0x0b, 0x0c, 0x0d, 0xff, 0x0d, 0x0e, 0x0f, 0xff
a2_z17_shr:
    .long 0, 2, 4, 6, 0, 2
    .long 4, 6
a2_z19_shuf:
    .byte 0x00, 0x01, 0x02, 0xff, 0x02, 0x03, 0x04, 0xff, 0x05, 0x06, 0x07, 0xff
    .byte 0x07, 0x08, 0x09, 0xff, 0x00, 0x01, 0x02, 0xff, 0x02, 0x03, 0x04, 0xff
    .byte 0x05, 0x06, 0x07, 0xff, 0x07, 0x08, 0x09, 0xff
a2_z19_tail:
    .byte 0x04, 0x05, 0x06, 0xff, 0x06, 0x07, 0x08, 0xff, 0x09, 0x0a, 0x0b, 0xff
    .byte 0x0b, 0x0c, 0x0d, 0xff, 0x06, 0x07, 0x08, 0xff, 0x08, 0x09, 0x0a, 0xff
    .byte 0x0b, 0x0c, 0x0d, 0xff, 0x0d, 0x0e, 0x0f, 0xff
a2_z19_shr:
    .long 0, 4, 0, 4, 0, 4
    .long 0, 4
a2_t1_shuf:
    .byte 0x00, 0x01, 0xff, 0xff, 0x01, 0x02, 0xff, 0xff, 0x02, 0x03, 0xff, 0xff
    .byte 0x03, 0x04, 0xff, 0xff, 0x05, 0x06, 0xff, 0xff, 0x06, 0x07, 0xff, 0xff
    .byte 0x07, 0x08, 0xff, 0xff, 0x08, 0x09, 0xff, 0xff
a2_t1_tail:
    .byte 0x06, 0x07, 0xff, 0xff, 0x07, 0x08, 0xff, 0xff, 0x08, 0x09, 0xff, 0xff
    .byte 0x09, 0x0a, 0xff, 0xff, 0x0b, 0x0c, 0xff, 0xff, 0x0c, 0x0d, 0xff, 0xff
    .byte 0x0d, 0x0e, 0xff, 0xff, 0x0e, 0x0f, 0xff, 0xff
a2_t1_shr:
    .long 0, 2, 4, 6, 0, 2
    .long 4, 6
a2_t0_shuf:
    .byte 0x00, 0x01, 0xff, 0xff, 0x01, 0x02, 0x03, 0xff, 0x03, 0x04, 0xff, 0xff
    .byte 0x04, 0x05, 0x06, 0xff, 0x06, 0x07, 0x08, 0xff, 0x08, 0x09, 0xff, 0xff
    .byte 0x09, 0x0a, 0x0b, 0xff, 0x0b, 0x0c, 0xff, 0xff
a2_t0_tail:
    .byte 0x03, 0x04, 0xff, 0xff, 0x04, 0x05, 0x06, 0xff, 0x06, 0x07, 0xff, 0xff
    .byte 0x07, 0x08, 0x09, 0xff, 0x09, 0x0a, 0x0b, 0xff, 0x0b, 0x0c, 0xff, 0xff
    .byte 0x0c, 0x0d, 0x0e, 0xff, 0x0e, 0x0f, 0xff, 0xff
a2_t0_shr:
    .long 0, 5, 2, 7, 4, 1
    .long 6, 3
a2_e2_shuf0:
    .byte 0x00, 0xff, 0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0x00, 0x01, 0xff, 0xff
    .byte 0x01, 0xff, 0xff, 0xff, 0x01, 0xff, 0xff, 0xff, 0x01, 0x02, 0xff, 0xff
    .byte 0x02, 0xff, 0xff, 0xff, 0x02, 0xff, 0xff, 0xff
a2_e2_shuf1:
    .byte 0x03, 0xff, 0xff, 0xff, 0x03, 0xff, 0xff, 0xff, 0x03, 0x04, 0xff, 0xff
    .byte 0x04, 0xff, 0xff, 0xff, 0x04, 0xff, 0xff, 0xff, 0x04, 0x05, 0xff, 0xff
    .byte 0x05, 0xff, 0xff, 0xff, 0x05, 0xff, 0xff, 0xff
a2_e2_shr:
    .long 0, 3, 6, 1, 4, 7
    .long 2, 5
.p2align 5
a2_p1_pos:
    .long -3572223, -3572223, -3572223, -3572223, -3572223, -3572223
    .long -3572223, -3572223
    .long -1830765815, -1830765815, -1830765815, -1830765815, -1830765815, -1830765815
    .long -1830765815, -1830765815
    .long 3765607, 3765607, 3765607, 3765607, 3765607, 3765607
    .long 3765607, 3765607
    .long 1929875198, 1929875198, 1929875198, 1929875198, 1929875198, 1929875198
    .long 1929875198, 1929875198
    .long 3761513, 3761513, 3761513, 3761513, 3761513, 3761513
    .long 3761513, 3761513
    .long 1927777021, 1927777021, 1927777021, 1927777021, 1927777021, 1927777021
    .long 1927777021, 1927777021
    .long -3201494, -3201494, -3201494, -3201494, -3201494, -3201494
    .long -3201494, -3201494
    .long -1640767044, -1640767044, -1640767044, -1640767044, -1640767044, -1640767044
    .long -1640767044, -1640767044
    .long -2883726, -2883726, -2883726, -2883726, -2883726, -2883726
    .long -2883726, -2883726
    .long -1477910808, -1477910808, -1477910808, -1477910808, -1477910808, -1477910808
    .long -1477910808, -1477910808
    .long -3145678, -3145678, -3145678, -3145678, -3145678, -3145678
    .long -3145678, -3145678
    .long -1612161320, -1612161320, -1612161320, -1612161320, -1612161320, -1612161320
    .long -1612161320, -1612161320
    .long -3201430, -3201430, -3201430, -3201430, -3201430, -3201430
    .long -3201430, -3201430
    .long -1640734244, -1640734244, -1640734244, -1640734244, -1640734244, -1640734244
    .long -1640734244, -1640734244
a2_p2_neg:
    .long 3201430, 3201430, 3201430, 3201430, 3201430, 3201430
    .long 3201430, 3201430
    .long 1640734244, 1640734244, 1640734244, 1640734244, 1640734244, 1640734244
    .long 1640734244, 1640734244
    .long 3145678, 3145678, 3145678, 3145678, 3145678, 3145678
    .long 3145678, 3145678
    .long 1612161320, 1612161320, 1612161320, 1612161320, 1612161320, 1612161320
    .long 1612161320, 1612161320
    .long 2883726, 2883726, 2883726, 2883726, 2883726, 2883726
    .long 2883726, 2883726
    .long 1477910808, 1477910808, 1477910808, 1477910808, 1477910808, 1477910808
    .long 1477910808, 1477910808
    .long 3201494, 3201494, 3201494, 3201494, 3201494, 3201494
    .long 3201494, 3201494
    .long 1640767044, 1640767044, 1640767044, 1640767044, 1640767044, 1640767044
    .long 1640767044, 1640767044
    .long -3761513, -3761513, -3761513, -3761513, -3761513, -3761513
    .long -3761513, -3761513
    .long -1927777021, -1927777021, -1927777021, -1927777021, -1927777021, -1927777021
    .long -1927777021, -1927777021
    .long -3765607, -3765607, -3765607, -3765607, -3765607, -3765607
    .long -3765607, -3765607
    .long -1929875198, -1929875198, -1929875198, -1929875198, -1929875198, -1929875198
    .long -1929875198, -1929875198
.p2align 5
a2_z_pos:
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
    .long -3370349, -1727305304
    .long -4063053, -2082316400
    .long 2663378, 1364982364
    .long -1674615, -858240904
    .long -3524442, -1806278032
    .long -434125, -222489248
    .long 676590, 346752664
    .long -1335936, -684667771
    .long -3227876, -1654287830
    .long 1714295, 878576921
    .long 2453983, 1257667337
    .long 1460718, 748618600
    .long -642628, -329347125
    .long -3585098, -1837364258
    .long 2815639, 1443016191
    .long 2283733, 1170414139
a2_z_neg:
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
    .long 3370349, 1727305304
    .long 4063053, 2082316400
    .long -2663378, -1364982364
    .long 1674615, 858240904
    .long 3524442, 1806278032
    .long 434125, 222489248
    .long -676590, -346752664
    .long 1335936, 684667771
    .long 3227876, 1654287830
    .long -1714295, -878576921
    .long -2453983, -1257667337
    .long -1460718, -748618600
    .long 642628, 329347125
    .long 3585098, 1837364258
    .long -2815639, -1443016191
    .long -2283733, -1170414139
.p2align 5
a2_ntt_tw:
    .long 3602218, 3602218, 3602218, 3602218, 3182878, 3182878
    .long 3182878, 3182878
    .long 1846138265, 1846138265, 1846138265, 1846138265, 1631226336, 1631226336
    .long 1631226336, 1631226336
    .long 3073009, 3073009, -2635473, -2635473, 1277625, 1277625
    .long 3852015, 3852015
    .long 1574918427, 1574918427, -1350681039, -1350681039, 654783359, 654783359
    .long 1974159335, 1974159335
    .long 1753, -1935420, 2660408, -1780227, -2659525, -1455890
    .long -59148, 2772600
    .long 898413, -991903578, 1363460238, -912367099, -1363007700, -746144248
    .long -30313375, 1420958686
    .long -991903578, -991903578, -912367099, -912367099, -746144248, -746144248
    .long 1420958686, 1420958686
    .long 2740543, 2740543, 2740543, 2740543, -3586446, -3586446
    .long -3586446, -3586446
    .long 1404529459, 1404529459, 1404529459, 1404529459, -1838055109, -1838055109
    .long -1838055109, -1838055109
    .long 4183372, 4183372, -3121440, -3121440, -3222807, -3222807
    .long -274060, -274060
    .long 2143979939, 2143979939, -1599739335, -1599739335, -1651689966, -1651689966
    .long -140455867, -140455867
    .long 1182243, 87208, -3956745, -2296397, 636927, -3965306
    .long -3284915, -3716946
    .long 605900043, 44694137, -2027833504, -1176904444, 326425360, -2032221021
    .long -1683520342, -1904936414
    .long 44694137, 44694137, -1176904444, -1176904444, -2032221021, -2032221021
    .long -1904936414, -1904936414
    .long -3110818, -3110818, -3110818, -3110818, 2101410, 2101410
    .long 2101410, 2101410
    .long -1594295555, -1594295555, -1594295555, -1594295555, 1076973524, 1076973524
    .long 1076973524, 1076973524
    .long 2508980, 2508980, 1937570, 1937570, 2028118, 2028118
    .long -3815725, -3815725
    .long 1285853323, 1285853323, 993005454, 993005454, 1039411342, 1039411342
    .long -1955560694, -1955560694
    .long -27812, 822541, -1979497, 1596822, 1009365, -2454145
    .long -3956944, -3759465
    .long -14253662, 421552614, -1014493059, 818371958, 517299994, -1257750362
    .long -2027935492, -1926727420
    .long 421552614, 421552614, 818371958, 818371958, -1257750362, -1257750362
    .long -1926727420, -1926727420
    .long 3704823, 3704823, 3704823, 3704823, 1159875, 1159875
    .long 1159875, 1159875
    .long 1898723372, 1898723372, 1898723372, 1898723372, 594436433, 594436433
    .long 594436433, 594436433
    .long 2811291, 2811291, -1109516, -1109516, -2983781, -2983781
    .long 4158088, 4158088
    .long 1440787840, 1440787840, -568627424, -568627424, -1529189038, -1529189038
    .long 2131021878, 2131021878
    .long -1685153, -3410568, -3551006, 635956, 2678278, -3768948
    .long -250446, -2455377
    .long -863641633, -1747917558, -1819892093, 325927722, 1372618620, -1931587462
    .long -128353682, -1258381762
    .long -1747917558, -1747917558, 325927722, 325927722, -1931587462, -1931587462
    .long -1258381762, -1258381762
    .long 394148, 394148, 394148, 394148, 928749, 928749
    .long 928749, 928749
    .long 202001019, 202001019, 202001019, 202001019, 475984260, 475984260
    .long 475984260, 475984260
    .long 1528066, 1528066, 1148858, 1148858, 482649, 482649
    .long -2962264, -2962264
    .long 783134478, 783134478, 588790216, 588790216, 247357819, 247357819
    .long -1518161567, -1518161567
    .long -4146264, -1772588, 2387513, -3611750, 2192938, -1727088
    .long -268456, -3180456
    .long -2124962073, -908452108, 1223601433, -1851023419, 1123881663, -885133339
    .long -137583815, -1629985060
    .long -908452108, -908452108, -1851023419, -1851023419, -885133339, -885133339
    .long -1629985060, -1629985060
    .long 1095468, 1095468, 1095468, 1095468, -3506380, -3506380
    .long -3506380, -3506380
    .long 561427818, 561427818, 561427818, 561427818, -1797021249, -1797021249
    .long -1797021249, -1797021249
    .long -565603, -565603, 2462444, 2462444, 169688, 169688
    .long -3334383, -3334383
    .long -289871779, -289871779, 1262003603, 1262003603, 86965173, 86965173
    .long -1708872713, -1708872713
    .long 3747250, 2296099, 3195676, 2642980, 1239911, -3838479
    .long 1254190, -12417
    .long 1920467227, 1176751719, 1637785316, 1354528380, 635454918, -1967222129
    .long 642772911, -6363718
    .long 1176751719, 1176751719, 1354528380, 1354528380, -1967222129, -1967222129
    .long -6363718, -6363718
    .long 2071829, 2071829, 2071829, 2071829, -4018989, -4018989
    .long -4018989, -4018989
    .long 1061813248, 1061813248, 1061813248, 1061813248, -2059733581, -2059733581
    .long -2059733581, -2059733581
    .long -4166425, -4166425, 1987814, 1987814, -3488383, -3488383
    .long -3197248, -3197248
    .long -2135294594, -2135294594, 1018755525, 1018755525, -1787797779, -1787797779
    .long -1638590967, -1638590967
    .long 2998219, 141835, -1354892, 613238, -89301, 2513018
    .long -1310261, -2218467
    .long 1536588520, 72690498, -694382729, 314284737, -45766801, 1287922800
    .long -671509323, -1136965286
    .long 72690498, 72690498, 314284737, 314284737, 1287922800, 1287922800
    .long -1136965286, -1136965286
    .long 3241972, 3241972, 3241972, 3241972, 2156050, 2156050
    .long 2156050, 2156050
    .long 1661512036, 1661512036, 1661512036, 1661512036, 1104976547, 1104976547
    .long 1104976547, 1104976547
    .long 1736313, 1736313, -3250154, -3250154, 235407, 235407
    .long 3258457, 3258457
    .long 889861155, 889861155, -1665705315, -1665705315, 120646188, 120646188
    .long 1669960606, 1669960606
    .long -458740, -1921994, 2039144, -1879878, 4040196, -3472069
    .long -818761, -2178965
    .long -235104446, -985022747, 1045062172, -963438279, 2070602178, -1779436847
    .long -419615363, -1116720494
    .long -985022747, -985022747, -963438279, -963438279, -1779436847, -1779436847
    .long -1116720494, -1116720494
    .long 3415069, 3415069, 3415069, 3415069, 1759347, 1759347
    .long 1759347, 1759347
    .long 1750224323, 1750224323, 1750224323, 1750224323, 901666090, 901666090
    .long 901666090, 901666090
    .long -2579253, -2579253, -2391089, -2391089, 1787943, 1787943
    .long -2254727, -2254727
    .long -1321868265, -1321868265, -1225434135, -1225434135, 916321552, 916321552
    .long -1155548552, -1155548552
    .long -1623354, 2105286, 586241, -1179613, -2374402, -2033807
    .long 527981, -2743411
    .long -831969619, 1078959975, 300448763, -604552167, -1216882040, -1042326957
    .long 270590488, -1405999311
    .long 1078959975, 1078959975, -604552167, -604552167, -1042326957, -1042326957
    .long -1405999311, -1405999311
    .long -817536, -817536, -817536, -817536, -3574466, -3574466
    .long -3574466, -3574466
    .long -418987550, -418987550, -418987550, -418987550, -1831915353, -1831915353
    .long -1831915353, -1831915353
    .long 3482206, 3482206, -1300016, -1300016, -4182915, -4182915
    .long -2362063, -2362063
    .long 1784632064, 1784632064, -666258756, -666258756, -2143745726, -2143745726
    .long -1210558298, -1210558298
    .long -1476985, 1994046, 507927, -1187885, 2491325, -1393159
    .long -724804, -1834526
    .long -756955444, 1021949428, 260312805, -608791570, 1276805128, -713994583
    .long -371462360, -940195359
    .long 1021949428, 1021949428, -608791570, -608791570, -713994583, -713994583
    .long -940195359, -940195359
    .long 3756790, 3756790, 3756790, 3756790, -1935799, -1935799
    .long -1935799, -1935799
    .long 1925356481, 1925356481, 1925356481, 1925356481, -992097815, -992097815
    .long -992097815, -992097815
    .long -1317678, -1317678, 3035980, 3035980, 2461387, 2461387
    .long 621164, 621164
    .long -675310538, -675310538, 1555941048, 1555941048, 1261461890, 1261461890
    .long 318346816, 318346816
    .long -3033742, -338420, -2612853, 4148469, 2647994, 3009748
    .long 749577, -4022750
    .long -1554794072, -173440395, -1339088280, 2126092136, 1357098057, 1542497137
    .long 384158533, -2061661095
    .long -173440395, -173440395, 2126092136, 2126092136, 1542497137, 1542497137
    .long -2061661095, -2061661095
    .long -1716988, -1716988, -1716988, -1716988, -3950053, -3950053
    .long -3950053, -3950053
    .long -879957084, -879957084, -879957084, -879957084, -2024403852, -2024403852
    .long -2024403852, -2024403852
    .long 3901472, 3901472, 2925816, 2925816, -1226661, -1226661
    .long 3374250, 3374250
    .long 1999506068, 1999506068, 1499481951, 1499481951, -628664287, -628664287
    .long 1729304568, 1729304568
    .long 3980599, 2569011, 1665318, 2028038, -1615530, 1723229
    .long 1163598, -3369273
    .long 2040058690, 1316619236, 853476187, 1039370342, -827959816, 883155599
    .long 596344473, -1726753853
    .long 1316619236, 1316619236, 1039370342, 1039370342, 883155599, 883155599
    .long -1726753853, -1726753853
    .long -2897314, -2897314, -2897314, -2897314, 3192354, 3192354
    .long 3192354, 3192354
    .long -1484874664, -1484874664, -1484874664, -1484874664, 1636082790, 1636082790
    .long 1636082790, 1636082790
    .long 1356448, 1356448, 2683270, 2683270, -2775755, -2775755
    .long -2778788, -2778788
    .long 695180180, 695180180, 1375177022, 1375177022, -1422575624, -1422575624
    .long -1424130038, -1424130038
    .long 3994671, -11879, 3363542, 214880, -1370517, 3020393
    .long 545376, -770441
    .long 2047270596, -6087993, 1723816713, 110126092, -702390549, 1547952704
    .long 279505433, -394851342
    .long -6087993, -6087993, 110126092, 110126092, 1547952704, 1547952704
    .long -394851342, -394851342
    .long 556856, 556856, 556856, 556856, 3870317, 3870317
    .long 3870317, 3870317
    .long 285388938, 285388938, 285388938, 285388938, 1983539117, 1983539117
    .long 1983539117, 1983539117
    .long -3467665, -3467665, -653275, -653275, 2312838, 2312838
    .long -459163, -459163
    .long -1777179795, -1777179795, -334803717, -334803717, 1185330464, 1185330464
    .long -235321234, -235321234
    .long 3105558, -1103344, 860144, 3430436, 508145, -553718
    .long 140244, -1514152
    .long 1591599803, -565464272, 440824168, 1758099917, 260424530, -283780712
    .long 71875110, -776003547
    .long -565464272, -565464272, 1758099917, 1758099917, -283780712, -283780712
    .long -776003547, -776003547
    .long 2917338, 2917338, 2917338, 2917338, 1853806, 1853806
    .long 1853806, 1853806
    .long 1495136972, 1495136972, 1495136972, 1495136972, 950076368, 950076368
    .long 950076368, 950076368
    .long 348812, 348812, 1011223, 1011223, -327848, -327848
    .long -2354215, -2354215
    .long 178766299, 178766299, 518252220, 518252220, -168022240, -168022240
    .long -1206536194, -1206536194
    .long -2185084, 3123762, -3014420, -1716814, 2358373, -2193087
    .long 2926054, -392707
    .long -1119856484, 1600929361, -1544891539, -879867909, 1208667171, -1123958025
    .long 1499603926, -201262505
    .long 1600929361, 1600929361, -879867909, -879867909, -1123958025, -1123958025
    .long -201262505, -201262505
    .long 3345963, 3345963, 3345963, 3345963, 1858416, 1858416
    .long 1858416, 1858416
    .long 1714807468, 1714807468, 1714807468, 1714807468, 952438995, 952438995
    .long 952438995, 952438995
    .long -3818627, -3818627, -2236726, -2236726, -1922253, -1922253
    .long 1744507, 1744507
    .long -1957047970, -1957047970, -1146323031, -1146323031, -985155484, -985155484
    .long 894060583, 894060583
    .long -303005, 3531229, 1900052, -781875, -3974485, -3773731
    .long 1054478, -731434
    .long -155290192, 1809756372, 973777462, -400711272, -2036925262, -1934038751
    .long 540420426, -374860238
    .long 1809756372, 1809756372, -400711272, -400711272, -1934038751, -1934038751
    .long -374860238, -374860238
.p2align 5
a2_inv_tw:
    .long 731434, -1054478, 3773731, 3974485, 781875, -1900052
    .long -3531229, 303005
    .long 374860238, -540420426, 1934038751, 2036925262, 400711272, -973777462
    .long -1809756372, 155290192
    .long -540420426, -540420426, 2036925262, 2036925262, -973777462, -973777462
    .long 155290192, 155290192
    .long -1744507, -1744507, 1922253, 1922253, 2236726, 2236726
    .long 3818627, 3818627
    .long -894060583, -894060583, 985155484, 985155484, 1146323031, 1146323031
    .long 1957047970, 1957047970
    .long -1858416, -1858416, -1858416, -1858416, -3345963, -3345963
    .long -3345963, -3345963
    .long -952438995, -952438995, -952438995, -952438995, -1714807468, -1714807468
    .long -1714807468, -1714807468
    .long 392707, -2926054, 2193087, -2358373, 1716814, 3014420
    .long -3123762, 2185084
    .long 201262505, -1499603926, 1123958025, -1208667171, 879867909, 1544891539
    .long -1600929361, 1119856484
    .long -1499603926, -1499603926, -1208667171, -1208667171, 1544891539, 1544891539
    .long 1119856484, 1119856484
    .long 2354215, 2354215, 327848, 327848, -1011223, -1011223
    .long -348812, -348812
    .long 1206536194, 1206536194, 168022240, 168022240, -518252220, -518252220
    .long -178766299, -178766299
    .long -1853806, -1853806, -1853806, -1853806, -2917338, -2917338
    .long -2917338, -2917338
    .long -950076368, -950076368, -950076368, -950076368, -1495136972, -1495136972
    .long -1495136972, -1495136972
    .long 1514152, -140244, 553718, -508145, -3430436, -860144
    .long 1103344, -3105558
    .long 776003547, -71875110, 283780712, -260424530, -1758099917, -440824168
    .long 565464272, -1591599803
    .long -71875110, -71875110, -260424530, -260424530, -440824168, -440824168
    .long -1591599803, -1591599803
    .long 459163, 459163, -2312838, -2312838, 653275, 653275
    .long 3467665, 3467665
    .long 235321234, 235321234, -1185330464, -1185330464, 334803717, 334803717
    .long 1777179795, 1777179795
    .long -3870317, -3870317, -3870317, -3870317, -556856, -556856
    .long -556856, -556856
    .long -1983539117, -1983539117, -1983539117, -1983539117, -285388938, -285388938
    .long -285388938, -285388938
    .long 770441, -545376, -3020393, 1370517, -214880, -3363542
    .long 11879, -3994671
    .long 394851342, -279505433, -1547952704, 702390549, -110126092, -1723816713
    .long 6087993, -2047270596
    .long -279505433, -279505433, 702390549, 702390549, -1723816713, -1723816713
    .long -2047270596, -2047270596
    .long 2778788, 2778788, 2775755, 2775755, -2683270, -2683270
    .long -1356448, -1356448
    .long 1424130038, 1424130038, 1422575624, 1422575624, -1375177022, -1375177022
    .long -695180180, -695180180
    .long -3192354, -3192354, -3192354, -3192354, 2897314, 2897314
    .long 2897314, 2897314
    .long -1636082790, -1636082790, -1636082790, -1636082790, 1484874664, 1484874664
    .long 1484874664, 1484874664
    .long 3369273, -1163598, -1723229, 1615530, -2028038, -1665318
    .long -2569011, -3980599
    .long 1726753853, -596344473, -883155599, 827959816, -1039370342, -853476187
    .long -1316619236, -2040058690
    .long -596344473, -596344473, 827959816, 827959816, -853476187, -853476187
    .long -2040058690, -2040058690
    .long -3374250, -3374250, 1226661, 1226661, -2925816, -2925816
    .long -3901472, -3901472
    .long -1729304568, -1729304568, 628664287, 628664287, -1499481951, -1499481951
    .long -1999506068, -1999506068
    .long 3950053, 3950053, 3950053, 3950053, 1716988, 1716988
    .long 1716988, 1716988
    .long 2024403852, 2024403852, 2024403852, 2024403852, 879957084, 879957084
    .long 879957084, 879957084
    .long 4022750, -749577, -3009748, -2647994, -4148469, 2612853
    .long 338420, 3033742
    .long 2061661095, -384158533, -1542497137, -1357098057, -2126092136, 1339088280
    .long 173440395, 1554794072
    .long -384158533, -384158533, -1357098057, -1357098057, 1339088280, 1339088280
    .long 1554794072, 1554794072
    .long -621164, -621164, -2461387, -2461387, -3035980, -3035980
    .long 1317678, 1317678
    .long -318346816, -318346816, -1261461890, -1261461890, -1555941048, -1555941048
    .long 675310538, 675310538
    .long 1935799, 1935799, 1935799, 1935799, -3756790, -3756790
    .long -3756790, -3756790
    .long 992097815, 992097815, 992097815, 992097815, -1925356481, -1925356481
    .long -1925356481, -1925356481
    .long 1834526, 724804, 1393159, -2491325, 1187885, -507927
    .long -1994046, 1476985
    .long 940195359, 371462360, 713994583, -1276805128, 608791570, -260312805
    .long -1021949428, 756955444
    .long 371462360, 371462360, -1276805128, -1276805128, -260312805, -260312805
    .long 756955444, 756955444
    .long 2362063, 2362063, 4182915, 4182915, 1300016, 1300016
    .long -3482206, -3482206
    .long 1210558298, 1210558298, 2143745726, 2143745726, 666258756, 666258756
    .long -1784632064, -1784632064
    .long 3574466, 3574466, 3574466, 3574466, 817536, 817536
    .long 817536, 817536
    .long 1831915353, 1831915353, 1831915353, 1831915353, 418987550, 418987550
    .long 418987550, 418987550
    .long 2743411, -527981, 2033807, 2374402, 1179613, -586241
    .long -2105286, 1623354
    .long 1405999311, -270590488, 1042326957, 1216882040, 604552167, -300448763
    .long -1078959975, 831969619
    .long -270590488, -270590488, 1216882040, 1216882040, -300448763, -300448763
    .long 831969619, 831969619
    .long 2254727, 2254727, -1787943, -1787943, 2391089, 2391089
    .long 2579253, 2579253
    .long 1155548552, 1155548552, -916321552, -916321552, 1225434135, 1225434135
    .long 1321868265, 1321868265
    .long -1759347, -1759347, -1759347, -1759347, -3415069, -3415069
    .long -3415069, -3415069
    .long -901666090, -901666090, -901666090, -901666090, -1750224323, -1750224323
    .long -1750224323, -1750224323
    .long 2178965, 818761, 3472069, -4040196, 1879878, -2039144
    .long 1921994, 458740
    .long 1116720494, 419615363, 1779436847, -2070602178, 963438279, -1045062172
    .long 985022747, 235104446
    .long 419615363, 419615363, -2070602178, -2070602178, -1045062172, -1045062172
    .long 235104446, 235104446
    .long -3258457, -3258457, -235407, -235407, 3250154, 3250154
    .long -1736313, -1736313
    .long -1669960606, -1669960606, -120646188, -120646188, 1665705315, 1665705315
    .long -889861155, -889861155
    .long -2156050, -2156050, -2156050, -2156050, -3241972, -3241972
    .long -3241972, -3241972
    .long -1104976547, -1104976547, -1104976547, -1104976547, -1661512036, -1661512036
    .long -1661512036, -1661512036
    .long 2218467, 1310261, -2513018, 89301, -613238, 1354892
    .long -141835, -2998219
    .long 1136965286, 671509323, -1287922800, 45766801, -314284737, 694382729
    .long -72690498, -1536588520
    .long 671509323, 671509323, 45766801, 45766801, 694382729, 694382729
    .long -1536588520, -1536588520
    .long 3197248, 3197248, 3488383, 3488383, -1987814, -1987814
    .long 4166425, 4166425
    .long 1638590967, 1638590967, 1787797779, 1787797779, -1018755525, -1018755525
    .long 2135294594, 2135294594
    .long 4018989, 4018989, 4018989, 4018989, -2071829, -2071829
    .long -2071829, -2071829
    .long 2059733581, 2059733581, 2059733581, 2059733581, -1061813248, -1061813248
    .long -1061813248, -1061813248
    .long 12417, -1254190, 3838479, -1239911, -2642980, -3195676
    .long -2296099, -3747250
    .long 6363718, -642772911, 1967222129, -635454918, -1354528380, -1637785316
    .long -1176751719, -1920467227
    .long -642772911, -642772911, -635454918, -635454918, -1637785316, -1637785316
    .long -1920467227, -1920467227
    .long 3334383, 3334383, -169688, -169688, -2462444, -2462444
    .long 565603, 565603
    .long 1708872713, 1708872713, -86965173, -86965173, -1262003603, -1262003603
    .long 289871779, 289871779
    .long 3506380, 3506380, 3506380, 3506380, -1095468, -1095468
    .long -1095468, -1095468
    .long 1797021249, 1797021249, 1797021249, 1797021249, -561427818, -561427818
    .long -561427818, -561427818
    .long 3180456, 268456, 1727088, -2192938, 3611750, -2387513
    .long 1772588, 4146264
    .long 1629985060, 137583815, 885133339, -1123881663, 1851023419, -1223601433
    .long 908452108, 2124962073
    .long 137583815, 137583815, -1123881663, -1123881663, -1223601433, -1223601433
    .long 2124962073, 2124962073
    .long 2962264, 2962264, -482649, -482649, -1148858, -1148858
    .long -1528066, -1528066
    .long 1518161567, 1518161567, -247357819, -247357819, -588790216, -588790216
    .long -783134478, -783134478
    .long -928749, -928749, -928749, -928749, -394148, -394148
    .long -394148, -394148
    .long -475984260, -475984260, -475984260, -475984260, -202001019, -202001019
    .long -202001019, -202001019
    .long 2455377, 250446, 3768948, -2678278, -635956, 3551006
    .long 3410568, 1685153
    .long 1258381762, 128353682, 1931587462, -1372618620, -325927722, 1819892093
    .long 1747917558, 863641633
    .long 128353682, 128353682, -1372618620, -1372618620, 1819892093, 1819892093
    .long 863641633, 863641633
    .long -4158088, -4158088, 2983781, 2983781, 1109516, 1109516
    .long -2811291, -2811291
    .long -2131021878, -2131021878, 1529189038, 1529189038, 568627424, 568627424
    .long -1440787840, -1440787840
    .long -1159875, -1159875, -1159875, -1159875, -3704823, -3704823
    .long -3704823, -3704823
    .long -594436433, -594436433, -594436433, -594436433, -1898723372, -1898723372
    .long -1898723372, -1898723372
    .long 3759465, 3956944, 2454145, -1009365, -1596822, 1979497
    .long -822541, 27812
    .long 1926727420, 2027935492, 1257750362, -517299994, -818371958, 1014493059
    .long -421552614, 14253662
    .long 2027935492, 2027935492, -517299994, -517299994, 1014493059, 1014493059
    .long 14253662, 14253662
    .long 3815725, 3815725, -2028118, -2028118, -1937570, -1937570
    .long -2508980, -2508980
    .long 1955560694, 1955560694, -1039411342, -1039411342, -993005454, -993005454
    .long -1285853323, -1285853323
    .long -2101410, -2101410, -2101410, -2101410, 3110818, 3110818
    .long 3110818, 3110818
    .long -1076973524, -1076973524, -1076973524, -1076973524, 1594295555, 1594295555
    .long 1594295555, 1594295555
    .long 3716946, 3284915, 3965306, -636927, 2296397, 3956745
    .long -87208, -1182243
    .long 1904936414, 1683520342, 2032221021, -326425360, 1176904444, 2027833504
    .long -44694137, -605900043
    .long 1683520342, 1683520342, -326425360, -326425360, 2027833504, 2027833504
    .long -605900043, -605900043
    .long 274060, 274060, 3222807, 3222807, 3121440, 3121440
    .long -4183372, -4183372
    .long 140455867, 140455867, 1651689966, 1651689966, 1599739335, 1599739335
    .long -2143979939, -2143979939
    .long 3586446, 3586446, 3586446, 3586446, -2740543, -2740543
    .long -2740543, -2740543
    .long 1838055109, 1838055109, 1838055109, 1838055109, -1404529459, -1404529459
    .long -1404529459, -1404529459
    .long -2772600, 59148, 1455890, 2659525, 1780227, -2660408
    .long 1935420, -1753
    .long -1420958686, 30313375, 746144248, 1363007700, 912367099, -1363460238
    .long 991903578, -898413
    .long 30313375, 30313375, 1363007700, 1363007700, -1363460238, -1363460238
    .long -898413, -898413
    .long -3852015, -3852015, -1277625, -1277625, 2635473, 2635473
    .long -3073009, -3073009
    .long -1974159335, -1974159335, -654783359, -654783359, 1350681039, 1350681039
    .long -1574918427, -1574918427
    .long -3182878, -3182878, -3182878, -3182878, -3602218, -3602218
    .long -3602218, -3602218
    .long -1631226336, -1631226336, -1631226336, -1631226336, -1846138265, -1846138265
    .long -1846138265, -1846138265

/* NTT, 2 passes */
FUNC_BEGIN(turkey_mldsa_ntt_avx2)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    vmovdqa a2_q(%rip), %ymm0
    leaq    a2_p1_pos(%rip), %r10
    vmovdqa 0(%r10), %ymm1
    vmovdqa 32(%r10), %ymm2
    xorl    %eax, %eax
.p2align 5
.Lntt2_p1:
    vmovdqu 0(ARG1,%rax), %ymm8
    vmovdqu 128(ARG1,%rax), %ymm9
    vmovdqu 256(ARG1,%rax), %ymm10
    vmovdqu 384(ARG1,%rax), %ymm11
    vmovdqu 512(ARG1,%rax), %ymm12
    vmovdqu 640(ARG1,%rax), %ymm13
    vmovdqu 768(ARG1,%rax), %ymm14
    vmovdqu 896(ARG1,%rax), %ymm15
    A2_BAR_CT %ymm8, %ymm12, %ymm1, %ymm2
    A2_BAR_CT %ymm9, %ymm13, %ymm1, %ymm2
    A2_BAR_CT %ymm10, %ymm14, %ymm1, %ymm2
    A2_BAR_CT %ymm11, %ymm15, %ymm1, %ymm2
    A2_BAR_CT_MEM %ymm8, %ymm10, 64, 96, %r10
    A2_BAR_CT_MEM %ymm9, %ymm11, 64, 96, %r10
    A2_BAR_CT_MEM %ymm12, %ymm14, 128, 160, %r10
    A2_BAR_CT_MEM %ymm13, %ymm15, 128, 160, %r10
    A2_BAR_CT_MEM %ymm8, %ymm9, 192, 224, %r10
    A2_BAR_CT_MEM %ymm10, %ymm11, 256, 288, %r10
    A2_BAR_CT_MEM %ymm12, %ymm13, 320, 352, %r10
    A2_BAR_CT_MEM %ymm14, %ymm15, 384, 416, %r10
    vmovdqu %ymm8, 0(ARG1,%rax)
    vmovdqu %ymm9, 128(ARG1,%rax)
    vmovdqu %ymm10, 256(ARG1,%rax)
    vmovdqu %ymm11, 384(ARG1,%rax)
    vmovdqu %ymm12, 512(ARG1,%rax)
    vmovdqu %ymm13, 640(ARG1,%rax)
    vmovdqu %ymm14, 768(ARG1,%rax)
    vmovdqu %ymm15, 896(ARG1,%rax)
    addq    $32, %rax
    cmpq    $128, %rax
    jb      .Lntt2_p1
    movq    ARG1, %r11
    leaq    a2_z_pos+64(%rip), %r10
    leaq    a2_ntt_tw(%rip), %rax
    pushq   %rbx
    leaq    a2_z_pos+128(%rip), %rbx
    pushq   %rbp
    movl    $8, %ebp
.p2align 5
.Lntt2_p2:
    vmovdqu 0(%r11), %ymm8
    vmovdqu 32(%r11), %ymm9
    vmovdqu 64(%r11), %ymm10
    vmovdqu 96(%r11), %ymm11
    vpbroadcastd 0(%r10), %ymm1
    vpbroadcastd 4(%r10), %ymm2
    A2_BAR_CT %ymm8, %ymm10, %ymm1, %ymm2
    A2_BAR_CT %ymm9, %ymm11, %ymm1, %ymm2
    vpbroadcastd 0(%rbx), %ymm1
    vpbroadcastd 4(%rbx), %ymm2
    A2_BAR_CT %ymm8, %ymm9, %ymm1, %ymm2
    vpbroadcastd 8(%rbx), %ymm1
    vpbroadcastd 12(%rbx), %ymm2
    A2_BAR_CT %ymm10, %ymm11, %ymm1, %ymm2
    vinserti128 $1, %xmm9, %ymm8, %ymm12
    vperm2i128 $0x31, %ymm9, %ymm8, %ymm13
    A2_BAR_CT_MEM %ymm12, %ymm13, 0, 32, %rax
    vinserti128 $1, %xmm13, %ymm12, %ymm8
    vperm2i128 $0x31, %ymm13, %ymm12, %ymm9
    vpunpcklqdq %ymm9, %ymm8, %ymm12
    vpunpckhqdq %ymm9, %ymm8, %ymm13
    A2_BAR_CT_MEM %ymm12, %ymm13, 64, 96, %rax
    vpunpckldq %ymm13, %ymm12, %ymm8
    vpunpckhdq %ymm13, %ymm12, %ymm9
    vpunpcklqdq %ymm9, %ymm8, %ymm12
    vpunpckhqdq %ymm9, %ymm8, %ymm13
    vpmuldq 160(%rax), %ymm13, %ymm3
    vpsrlq  $32, %ymm13, %ymm4
    vpmuldq 192(%rax), %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld 128(%rax), %ymm13, %ymm6
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm6, %ymm6
    vpsubd  %ymm6, %ymm12, %ymm13
    vpaddd  %ymm6, %ymm12, %ymm12
    vpunpckldq %ymm13, %ymm12, %ymm8
    vpunpckhdq %ymm13, %ymm12, %ymm9
    vmovdqu %ymm8, 0(%r11)
    vmovdqu %ymm9, 32(%r11)
    vinserti128 $1, %xmm11, %ymm10, %ymm12
    vperm2i128 $0x31, %ymm11, %ymm10, %ymm13
    A2_BAR_CT_MEM %ymm12, %ymm13, 224, 256, %rax
    vinserti128 $1, %xmm13, %ymm12, %ymm10
    vperm2i128 $0x31, %ymm13, %ymm12, %ymm11
    vpunpcklqdq %ymm11, %ymm10, %ymm12
    vpunpckhqdq %ymm11, %ymm10, %ymm13
    A2_BAR_CT_MEM %ymm12, %ymm13, 288, 320, %rax
    vpunpckldq %ymm13, %ymm12, %ymm10
    vpunpckhdq %ymm13, %ymm12, %ymm11
    vpunpcklqdq %ymm11, %ymm10, %ymm12
    vpunpckhqdq %ymm11, %ymm10, %ymm13
    vpmuldq 384(%rax), %ymm13, %ymm3
    vpsrlq  $32, %ymm13, %ymm4
    vpmuldq 416(%rax), %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld 352(%rax), %ymm13, %ymm6
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm6, %ymm6
    vpsubd  %ymm6, %ymm12, %ymm13
    vpaddd  %ymm6, %ymm12, %ymm12
    vpunpckldq %ymm13, %ymm12, %ymm10
    vpunpckhdq %ymm13, %ymm12, %ymm11
    vmovdqu %ymm10, 64(%r11)
    vmovdqu %ymm11, 96(%r11)
    addq    $8, %r10
    addq    $16, %rbx
    addq    $448, %rax
    addq    $128, %r11
    decl    %ebp
    jnz     .Lntt2_p2
    popq    %rbp
    popq    %rbx
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_ntt_avx2)

/* Inverse NTT, 2 passes, with 2^32/256 folded into len=128 */
FUNC_BEGIN(turkey_mldsa_invntt_avx2)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    pushq   %rbx
    pushq   %rbp
    vmovdqa a2_q(%rip), %ymm0
    movq    ARG1, %r11
    leaq    a2_inv_tw(%rip), %rax
    leaq    a2_z_neg+248(%rip), %rbx
    leaq    a2_z_neg+120(%rip), %r10
    movl    $8, %ebp
.p2align 5
.Linv2_p1:
    vmovdqu 0(%r11), %ymm8
    vmovdqu 32(%r11), %ymm9
    vshufps $0x88, %ymm9, %ymm8, %ymm12
    vshufps $0xDD, %ymm9, %ymm8, %ymm13
    vpsubd  %ymm13, %ymm12, %ymm6
    vpaddd  %ymm13, %ymm12, %ymm12
    vpmuldq 32(%rax), %ymm6, %ymm3
    vpsrlq  $32, %ymm6, %ymm4
    vpmuldq 64(%rax), %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld 0(%rax), %ymm6, %ymm6
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm6, %ymm13
    vpunpckldq %ymm13, %ymm12, %ymm8
    vpunpckhdq %ymm13, %ymm12, %ymm9
    vpunpcklqdq %ymm9, %ymm8, %ymm12
    vpunpckhqdq %ymm9, %ymm8, %ymm13
    A2_BAR_GS_MEM %ymm12, %ymm13, 96, 128, %rax
    vpunpcklqdq %ymm13, %ymm12, %ymm8
    vpunpckhqdq %ymm13, %ymm12, %ymm9
    vinserti128 $1, %xmm9, %ymm8, %ymm12
    vperm2i128 $0x31, %ymm9, %ymm8, %ymm13
    A2_BAR_GS_MEM %ymm12, %ymm13, 160, 192, %rax
    vinserti128 $1, %xmm13, %ymm12, %ymm8
    vperm2i128 $0x31, %ymm13, %ymm12, %ymm9
    vmovdqu 64(%r11), %ymm10
    vmovdqu 96(%r11), %ymm11
    vshufps $0x88, %ymm11, %ymm10, %ymm12
    vshufps $0xDD, %ymm11, %ymm10, %ymm13
    vpsubd  %ymm13, %ymm12, %ymm6
    vpaddd  %ymm13, %ymm12, %ymm12
    vpmuldq 256(%rax), %ymm6, %ymm3
    vpsrlq  $32, %ymm6, %ymm4
    vpmuldq 288(%rax), %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld 224(%rax), %ymm6, %ymm6
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm6, %ymm13
    vpunpckldq %ymm13, %ymm12, %ymm10
    vpunpckhdq %ymm13, %ymm12, %ymm11
    vpunpcklqdq %ymm11, %ymm10, %ymm12
    vpunpckhqdq %ymm11, %ymm10, %ymm13
    A2_BAR_GS_MEM %ymm12, %ymm13, 320, 352, %rax
    vpunpcklqdq %ymm13, %ymm12, %ymm10
    vpunpckhqdq %ymm13, %ymm12, %ymm11
    vinserti128 $1, %xmm11, %ymm10, %ymm12
    vperm2i128 $0x31, %ymm11, %ymm10, %ymm13
    A2_BAR_GS_MEM %ymm12, %ymm13, 384, 416, %rax
    vinserti128 $1, %xmm13, %ymm12, %ymm10
    vperm2i128 $0x31, %ymm13, %ymm12, %ymm11
    vpbroadcastd 0(%rbx), %ymm1
    vpbroadcastd 4(%rbx), %ymm2
    A2_BAR_GS %ymm8, %ymm9, %ymm1, %ymm2
    vpbroadcastd -8(%rbx), %ymm1
    vpbroadcastd -4(%rbx), %ymm2
    A2_BAR_GS %ymm10, %ymm11, %ymm1, %ymm2
    vpbroadcastd 0(%r10), %ymm1
    vpbroadcastd 4(%r10), %ymm2
    A2_BAR_GS %ymm8, %ymm10, %ymm1, %ymm2
    A2_BAR_GS %ymm9, %ymm11, %ymm1, %ymm2
    vmovdqu %ymm8, 0(%r11)
    vmovdqu %ymm9, 32(%r11)
    vmovdqu %ymm10, 64(%r11)
    vmovdqu %ymm11, 96(%r11)
    addq    $448, %rax
    subq    $16, %rbx
    subq    $8, %r10
    addq    $128, %r11
    decl    %ebp
    jnz     .Linv2_p1
    popq    %rbp
    popq    %rbx
    leaq    a2_p2_neg(%rip), %r10
    vmovdqa a2_half64(%rip), %ymm7
    xorl    %eax, %eax
.p2align 5
.Linv2_p2:
    vmovdqu 0(ARG1,%rax), %ymm8
    vmovdqu 128(ARG1,%rax), %ymm9
    vmovdqu 256(ARG1,%rax), %ymm10
    vmovdqu 384(ARG1,%rax), %ymm11
    vmovdqu 512(ARG1,%rax), %ymm12
    vmovdqu 640(ARG1,%rax), %ymm13
    vmovdqu 768(ARG1,%rax), %ymm14
    vmovdqu 896(ARG1,%rax), %ymm15
    A2_BAR_GS_MEM %ymm8, %ymm9, 0, 32, %r10
    A2_BAR_GS_MEM %ymm10, %ymm11, 64, 96, %r10
    A2_BAR_GS_MEM %ymm12, %ymm13, 128, 160, %r10
    A2_BAR_GS_MEM %ymm14, %ymm15, 192, 224, %r10
    A2_BAR_GS_MEM %ymm8, %ymm10, 256, 288, %r10
    A2_BAR_GS_MEM %ymm9, %ymm11, 256, 288, %r10
    A2_BAR_GS_MEM %ymm12, %ymm14, 320, 352, %r10
    A2_BAR_GS_MEM %ymm13, %ymm15, 320, 352, %r10
    vmovdqa a2_inv_f(%rip), %ymm1
    vmovdqa a2_inv_fq(%rip), %ymm2
    INVNTT_FOLD 8, 12, 0
    INVNTT_FOLD 9, 13, 128
    INVNTT_FOLD 10, 14, 256
    INVNTT_FOLD 11, 15, 384
    vmovdqa a2_inv_zf(%rip), %ymm1
    vmovdqa a2_inv_zfq(%rip), %ymm2
    vpmuldq %ymm2, %ymm12, %ymm3
    vpsrlq  $32, %ymm12, %ymm4
    vpaddq  %ymm7, %ymm3, %ymm3
    vpmuldq %ymm2, %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpaddq  %ymm7, %ymm5, %ymm5
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld %ymm1, %ymm12, %ymm12
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm12, %ymm12
    vmovdqu %ymm12, 512(ARG1,%rax)
    vpmuldq %ymm2, %ymm13, %ymm3
    vpsrlq  $32, %ymm13, %ymm4
    vpaddq  %ymm7, %ymm3, %ymm3
    vpmuldq %ymm2, %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpaddq  %ymm7, %ymm5, %ymm5
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld %ymm1, %ymm13, %ymm13
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm13, %ymm13
    vmovdqu %ymm13, 640(ARG1,%rax)
    vpmuldq %ymm2, %ymm14, %ymm3
    vpsrlq  $32, %ymm14, %ymm4
    vpaddq  %ymm7, %ymm3, %ymm3
    vpmuldq %ymm2, %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpaddq  %ymm7, %ymm5, %ymm5
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld %ymm1, %ymm14, %ymm14
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm14, %ymm14
    vmovdqu %ymm14, 768(ARG1,%rax)
    vpmuldq %ymm2, %ymm15, %ymm3
    vpsrlq  $32, %ymm15, %ymm4
    vpaddq  %ymm7, %ymm3, %ymm3
    vpmuldq %ymm2, %ymm4, %ymm5
    vpsrlq  $32, %ymm3, %ymm3
    vpaddq  %ymm7, %ymm5, %ymm5
    vpblendd $0xAA, %ymm5, %ymm3, %ymm3
    vpmulld %ymm1, %ymm15, %ymm15
    vpmulld %ymm0, %ymm3, %ymm3
    vpsubd  %ymm3, %ymm15, %ymm15
    vmovdqu %ymm15, 896(ARG1,%rax)
    addq    $32, %rax
    cmpq    $128, %rax
    jb      .Linv2_p2
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_invntt_avx2)

/* Pointwise Montgomery multiply */
FUNC_BEGIN(turkey_mldsa_pointwise_mont_avx2)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    vmovdqa a2_q(%rip), %ymm0
    vmovdqa a2_qinv(%rip), %ymm1
    xorl    %eax, %eax
.Lpw2_loop:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_REDUCE_STORE
    addq    $64, %rax
    cmpq    $1024, %rax
    jb      .Lpw2_loop
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_pointwise_mont_avx2)

/* Dot product with 64-bit accumulators (l=4,5,7 and any other l) */
FUNC_BEGIN(turkey_mldsa_dot_avx2)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
#if ABI_WIN64
    movl    %r9d, %r9d
#else
    movl    %ecx, %r9d
#endif
    vmovdqa a2_q(%rip), %ymm0
    vmovdqa a2_qinv(%rip), %ymm1
    xorl    %eax, %eax
    cmpl    $5, %r9d
    je      .dot2_l5
    cmpl    $4, %r9d
    je      .dot2_l4
    cmpl    $7, %r9d
    je      .dot2_l7
    pushq   %rbx
    pushq   %rbp
.dot2_gen:
    DOT_MUL 0, ARG2, ARG3, %rax
    movl    $1, %ebx
    cmpl    %r9d, %ebx
    jae     .dot2_gd
.dot2_gj:
    movq    %rbx, %rbp
    shlq    $10, %rbp
    addq    %rax, %rbp
    DOT_ACC vpaddq, 0, ARG2, ARG3, %rbp
    incl    %ebx
    cmpl    %r9d, %ebx
    jb      .dot2_gj
.dot2_gd:
    DOT_REDUCE_STORE
    addq    $64, %rax
    cmpq    $1024, %rax
    jb      .dot2_gen
    popq    %rbp
    popq    %rbx
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
.p2align 5
.dot2_l4:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_REDUCE_STORE
    addq    $64, %rax
    cmpq    $1024, %rax
    jb      .dot2_l4
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
.p2align 5
.dot2_l5:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 4096, ARG2, ARG3, %rax
    DOT_REDUCE_STORE
    addq    $64, %rax
    cmpq    $1024, %rax
    jb      .dot2_l5
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
.p2align 5
.dot2_l7:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 4096, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 5120, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 6144, ARG2, ARG3, %rax
    DOT_REDUCE_STORE
    addq    $64, %rax
    cmpq    $1024, %rax
    jb      .dot2_l7
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_dot_avx2)

/* Dot product minus cp*t1 with 64-bit accumulators (l=4,5,7 and any other l) */
FUNC_BEGIN(turkey_mldsa_dot_sub_avx2)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
#if ABI_WIN64
    movq    208(%rsp), %r10
    movq    216(%rsp), %r11
    movl    %r9d, %r9d
#else
    movq    %r8, %r10
    movq    %r9, %r11
    movl    %ecx, %r9d
#endif
    vmovdqa a2_q(%rip), %ymm0
    vmovdqa a2_qinv(%rip), %ymm1
    xorl    %eax, %eax
    cmpl    $5, %r9d
    je      .ds2_l5
    cmpl    $4, %r9d
    je      .ds2_l4
    cmpl    $7, %r9d
    je      .ds2_l7
    pushq   %rbx
    pushq   %rbp
.ds2_gen:
    DOT_MUL 0, ARG2, ARG3, %rax
    movl    $1, %ebx
    cmpl    %r9d, %ebx
    jae     .ds2_gd
.ds2_gj:
    movq    %rbx, %rbp
    shlq    $10, %rbp
    addq    %rax, %rbp
    DOT_ACC vpaddq, 0, ARG2, ARG3, %rbp
    incl    %ebx
    cmpl    %r9d, %ebx
    jb      .ds2_gj
.ds2_gd:
    DOT_ACC vpsubq, 0, %r10, %r11, %rax
    DOT_REDUCE_STORE
    addq    $64, %rax
    cmpq    $1024, %rax
    jb      .ds2_gen
    popq    %rbp
    popq    %rbx
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
.p2align 5
.ds2_l4:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_ACC vpsubq, 0, %r10, %r11, %rax
    DOT_REDUCE_STORE
    addq    $64, %rax
    cmpq    $1024, %rax
    jb      .ds2_l4
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
.p2align 5
.ds2_l5:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 4096, ARG2, ARG3, %rax
    DOT_ACC vpsubq, 0, %r10, %r11, %rax
    DOT_REDUCE_STORE
    addq    $64, %rax
    cmpq    $1024, %rax
    jb      .ds2_l5
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
.p2align 5
.ds2_l7:
    DOT_MUL 0, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 1024, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 2048, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 3072, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 4096, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 5120, ARG2, ARG3, %rax
    DOT_ACC vpaddq, 6144, ARG2, ARG3, %rax
    DOT_ACC vpsubq, 0, %r10, %r11, %rax
    DOT_REDUCE_STORE
    addq    $64, %rax
    cmpq    $1024, %rax
    jb      .ds2_l7
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_dot_sub_avx2)

/* poly_add (also used by the AVX-512 tier) */
FUNC_BEGIN(turkey_mldsa_poly_add_avx2)
    xorl    %eax, %eax
.p2align 5
.Ladd2:
    vmovdqu 0(ARG2,%rax), %ymm0
    vpaddd  0(ARG3,%rax), %ymm0, %ymm0
    vmovdqu %ymm0, 0(ARG1,%rax)
    vmovdqu 32(ARG2,%rax), %ymm1
    vpaddd  32(ARG3,%rax), %ymm1, %ymm1
    vmovdqu %ymm1, 32(ARG1,%rax)
    vmovdqu 64(ARG2,%rax), %ymm2
    vpaddd  64(ARG3,%rax), %ymm2, %ymm2
    vmovdqu %ymm2, 64(ARG1,%rax)
    vmovdqu 96(ARG2,%rax), %ymm3
    vpaddd  96(ARG3,%rax), %ymm3, %ymm3
    vmovdqu %ymm3, 96(ARG1,%rax)
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .Ladd2
    vzeroupper
    ret
FUNC_END(turkey_mldsa_poly_add_avx2)

/* poly_sub (also used by the AVX-512 tier) */
FUNC_BEGIN(turkey_mldsa_poly_sub_avx2)
    xorl    %eax, %eax
.p2align 5
.Lsub2:
    vmovdqu 0(ARG2,%rax), %ymm0
    vpsubd  0(ARG3,%rax), %ymm0, %ymm0
    vmovdqu %ymm0, 0(ARG1,%rax)
    vmovdqu 32(ARG2,%rax), %ymm1
    vpsubd  32(ARG3,%rax), %ymm1, %ymm1
    vmovdqu %ymm1, 32(ARG1,%rax)
    vmovdqu 64(ARG2,%rax), %ymm2
    vpsubd  64(ARG3,%rax), %ymm2, %ymm2
    vmovdqu %ymm2, 64(ARG1,%rax)
    vmovdqu 96(ARG2,%rax), %ymm3
    vpsubd  96(ARG3,%rax), %ymm3, %ymm3
    vmovdqu %ymm3, 96(ARG1,%rax)
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .Lsub2
    vzeroupper
    ret
FUNC_END(turkey_mldsa_poly_sub_avx2)

/* poly_reduce */
FUNC_BEGIN(turkey_mldsa_poly_reduce_avx2)
    vmovdqa a2_q(%rip), %ymm4
    vmovdqa a2_half(%rip), %ymm5
    vmovdqu 0(ARG1), %ymm0
    vmovdqu 32(ARG1), %ymm1
    vmovdqu 64(ARG1), %ymm2
    REDUCE_STORE 0, 0
    vmovdqu 96(ARG1), %ymm0
    REDUCE_STORE 1, 32
    vmovdqu 128(ARG1), %ymm1
    REDUCE_STORE 2, 64
    vmovdqu 160(ARG1), %ymm2
    REDUCE_STORE 0, 96
    vmovdqu 192(ARG1), %ymm0
    REDUCE_STORE 1, 128
    vmovdqu 224(ARG1), %ymm1
    REDUCE_STORE 2, 160
    vmovdqu 256(ARG1), %ymm2
    REDUCE_STORE 0, 192
    vmovdqu 288(ARG1), %ymm0
    REDUCE_STORE 1, 224
    vmovdqu 320(ARG1), %ymm1
    REDUCE_STORE 2, 256
    vmovdqu 352(ARG1), %ymm2
    REDUCE_STORE 0, 288
    vmovdqu 384(ARG1), %ymm0
    REDUCE_STORE 1, 320
    vmovdqu 416(ARG1), %ymm1
    REDUCE_STORE 2, 352
    vmovdqu 448(ARG1), %ymm2
    REDUCE_STORE 0, 384
    vmovdqu 480(ARG1), %ymm0
    REDUCE_STORE 1, 416
    vmovdqu 512(ARG1), %ymm1
    REDUCE_STORE 2, 448
    vmovdqu 544(ARG1), %ymm2
    REDUCE_STORE 0, 480
    vmovdqu 576(ARG1), %ymm0
    REDUCE_STORE 1, 512
    vmovdqu 608(ARG1), %ymm1
    REDUCE_STORE 2, 544
    vmovdqu 640(ARG1), %ymm2
    REDUCE_STORE 0, 576
    vmovdqu 672(ARG1), %ymm0
    REDUCE_STORE 1, 608
    vmovdqu 704(ARG1), %ymm1
    REDUCE_STORE 2, 640
    vmovdqu 736(ARG1), %ymm2
    REDUCE_STORE 0, 672
    vmovdqu 768(ARG1), %ymm0
    REDUCE_STORE 1, 704
    vmovdqu 800(ARG1), %ymm1
    REDUCE_STORE 2, 736
    vmovdqu 832(ARG1), %ymm2
    REDUCE_STORE 0, 768
    vmovdqu 864(ARG1), %ymm0
    REDUCE_STORE 1, 800
    vmovdqu 896(ARG1), %ymm1
    REDUCE_STORE 2, 832
    vmovdqu 928(ARG1), %ymm2
    REDUCE_STORE 0, 864
    vmovdqu 960(ARG1), %ymm0
    REDUCE_STORE 1, 896
    vmovdqu 992(ARG1), %ymm1
    REDUCE_STORE 2, 928
    REDUCE_STORE 0, 960
    REDUCE_STORE 1, 992
    vzeroupper
    ret
FUNC_END(turkey_mldsa_poly_reduce_avx2)

/* chknorm, constant time */
FUNC_BEGIN(turkey_mldsa_poly_chknorm_avx2)
#if ABI_WIN64
    movl    %edx, %eax
#else
    movl    %esi, %eax
#endif
    testl   %eax, %eax
    jle     .Lchk2_bad
    cmpl    $1047552, %eax
    jg      .Lchk2_bad
    decl    %eax
    vmovd   %eax, %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpxor   %ymm1, %ymm1, %ymm1
    vpxor   %ymm2, %ymm2, %ymm2
    xorl    %eax, %eax
.p2align 5
.Lchk2_loop:
    vpabsd  0(ARG1,%rax), %ymm3
    vpabsd  32(ARG1,%rax), %ymm4
    vpmaxud %ymm3, %ymm1, %ymm1
    vpmaxud %ymm4, %ymm2, %ymm2
    vpabsd  64(ARG1,%rax), %ymm3
    vpabsd  96(ARG1,%rax), %ymm4
    vpmaxud %ymm3, %ymm1, %ymm1
    vpmaxud %ymm4, %ymm2, %ymm2
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .Lchk2_loop
    vpmaxud %ymm2, %ymm1, %ymm1
    vpcmpgtd %ymm0, %ymm1, %ymm2
    vpor    %ymm1, %ymm2, %ymm2
    vmovmskps %ymm2, %eax
    testl   %eax, %eax
    setne   %al
    movzbl  %al, %eax
    vzeroupper
    ret
.Lchk2_bad:
    movl    $1, %eax
    ret
FUNC_END(turkey_mldsa_poly_chknorm_avx2)

/* reduce32 + caddq + Power2Round */
FUNC_BEGIN(turkey_mldsa_poly_power2round_avx2)
    vmovdqa a2_q(%rip), %ymm3
    vmovdqa a2_half(%rip), %ymm4
    vmovdqa a2_p2r_off(%rip), %ymm5
    xorl    %eax, %eax
.p2align 5
.Lp2r2:
    vmovdqu (ARG2,%rax), %ymm0
    vpaddd  %ymm4, %ymm0, %ymm1
    vpsrad  $23, %ymm1, %ymm1
    vpmulld %ymm3, %ymm1, %ymm1
    vpsubd  %ymm1, %ymm0, %ymm0
    vpsrad  $31, %ymm0, %ymm2
    vpand   %ymm3, %ymm2, %ymm2
    vpaddd  %ymm2, %ymm0, %ymm0
    vpaddd  %ymm5, %ymm0, %ymm1
    vpsrad  $13, %ymm1, %ymm1
    vmovdqu %ymm1, (ARG1,%rax)
    vpslld  $13, %ymm1, %ymm1
    vpsubd  %ymm1, %ymm0, %ymm0
    vmovdqu %ymm0, (ARG2,%rax)
    addq    $32, %rax
    cmpq    $1024, %rax
    jb      .Lp2r2
    vzeroupper
    ret
FUNC_END(turkey_mldsa_poly_power2round_avx2)

/* decompose + pack_w1 for gamma2=95232 */
FUNC_BEGIN(turkey_mldsa_decompose_pack_w1_g95232_avx2)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    vmovdqa a2_q(%rip), %ymm0
    vmovdqa a2_127(%rip), %ymm1
    vmovdqa a2_11275(%rip), %ymm2
    vmovdqa a2_2p23(%rip), %ymm3
    vmovdqa a2_43(%rip), %ymm4
    vmovdqa a2_2g44(%rip), %ymm5
    vmovdqa a2_qhalf(%rip), %ymm6
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Ldec44_2:
    DECOMPOSE_G95232 12, 0
    DECOMPOSE_G95232 13, 32
    DECOMPOSE_G95232 14, 64
    DECOMPOSE_G95232 15, 96
    vpackusdw %ymm13, %ymm12, %ymm12
    vpackusdw %ymm15, %ymm14, %ymm14
    vpackuswb %ymm14, %ymm12, %ymm12
    vmovdqa a2_perm_pack32(%rip), %ymm13
    vpermd  %ymm12, %ymm13, %ymm12
    vpmaddubsw a2_pk8_44(%rip), %ymm12, %ymm12
    vpmaddwd a2_pk16_44(%rip), %ymm12, %ymm12
    vpshufb a2_shuf_p12(%rip), %ymm12, %ymm12
    vmovq   %xmm12, 0(ARG3,%r10)
    vpextrd $2, %xmm12, 8(ARG3,%r10)
    vextracti128 $1, %ymm12, %xmm13
    vmovq   %xmm13, 12(ARG3,%r10)
    vpextrd $2, %xmm13, 20(ARG3,%r10)
    addq    $128, %rax
    addq    $24, %r10
    cmpq    $1024, %rax
    jb      .Ldec44_2
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_decompose_pack_w1_g95232_avx2)

/* decompose + pack_w1 for gamma2=261888 */
FUNC_BEGIN(turkey_mldsa_decompose_pack_w1_g261888_avx2)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    vmovdqa a2_q(%rip), %ymm0
    vmovdqa a2_127(%rip), %ymm1
    vmovdqa a2_1025(%rip), %ymm2
    vmovdqa a2_2p21(%rip), %ymm3
    vmovdqa a2_15(%rip), %ymm4
    vmovdqa a2_2g65(%rip), %ymm5
    vmovdqa a2_qhalf(%rip), %ymm6
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Ldec65_2:
    DECOMPOSE_G261888 12, 0
    DECOMPOSE_G261888 13, 32
    DECOMPOSE_G261888 14, 64
    DECOMPOSE_G261888 15, 96
    vpackusdw %ymm13, %ymm12, %ymm12
    vpackusdw %ymm15, %ymm14, %ymm14
    vpackuswb %ymm14, %ymm12, %ymm12
    vmovdqa a2_perm_pack32(%rip), %ymm13
    vpermd  %ymm12, %ymm13, %ymm12
    vpmaddubsw a2_pk8_65(%rip), %ymm12, %ymm12
    vpackuswb %ymm12, %ymm12, %ymm12
    vpermq  $0xD8, %ymm12, %ymm12
    vmovdqu %xmm12, 0(ARG3,%r10)
    addq    $128, %rax
    addq    $16, %r10
    cmpq    $1024, %rax
    jb      .Ldec65_2
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_decompose_pack_w1_g261888_avx2)

/* verify_w1 for gamma2=95232 */
FUNC_BEGIN(turkey_mldsa_verify_w1_g95232_avx2)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    pushq   %rbx
    pushq   %rbp
    vmovdqa a2_q(%rip), %ymm0
    vmovdqa a2_127(%rip), %ymm1
    vmovdqa a2_11275(%rip), %ymm2
    vmovdqa a2_2p23(%rip), %ymm3
    vmovdqa a2_43(%rip), %ymm4
    HIGHBITS_32_G95232 8, 0
    HIGHBITS_32_G95232 9, 128
    HIGHBITS_32_G95232 10, 256
    HIGHBITS_32_G95232 11, 384
    HIGHBITS_32_G95232 12, 512
    HIGHBITS_32_G95232 13, 640
    HIGHBITS_32_G95232 14, 768
    HIGHBITS_32_G95232 15, 896
    testq   ARG4, ARG4
    jz      .vw44_2_pack
    cmpq    $128, ARG4
    ja      .vw44_2_big
    xorl    %eax, %eax
.vw44_2_hloop:
    movzbl  (ARG3,%rax), %r10d
    movl    (ARG2,%r10,4), %r11d
    movl    %r11d, %ebx
    sarl    $31, %ebx
    andl    $8380417, %ebx
    addl    %ebx, %r11d
    leal    127(%r11), %ebx
    sarl    $7, %ebx
    imull   $11275, %ebx, %ebx
    addl    $8388608, %ebx
    sarl    $24, %ebx
    xorl    %ebp, %ebp
    cmpl    $43, %ebx
    cmovgl  %ebp, %ebx
    imull   $190464, %ebx, %ebp
    subl    %ebp, %r11d
    leal    -8380417(%r11), %ebp
    cmpl    $4190208, %r11d
    cmovgl  %ebp, %r11d
    testl   %r11d, %r11d
    jle     .vw44_2_neg
    leal    1(%rbx), %ebp
    xorl    %r11d, %r11d
    cmpl    $43, %ebx
    cmovel  %r11d, %ebp
    jmp     .vw44_2_st
.vw44_2_neg:
    leal    -1(%rbx), %ebp
    movl    $43, %r11d
    testl   %ebx, %ebx
    cmovel  %r11d, %ebp
.vw44_2_st:
    movb    %bpl, (ARG1,%rax)
    incq    %rax
    cmpq    ARG4, %rax
    jb      .vw44_2_hloop
    vmovdqu %ymm8, 0(ARG2)
    vmovdqu %ymm9, 32(ARG2)
    vmovdqu %ymm10, 64(ARG2)
    vmovdqu %ymm11, 96(ARG2)
    vmovdqu %ymm12, 128(ARG2)
    vmovdqu %ymm13, 160(ARG2)
    vmovdqu %ymm14, 192(ARG2)
    vmovdqu %ymm15, 224(ARG2)
    xorl    %eax, %eax
.vw44_2_patch:
    movzbl  (ARG3,%rax), %r10d
    movzbl  (ARG1,%rax), %r11d
    movb    %r11b, (ARG2,%r10)
    incq    %rax
    cmpq    ARG4, %rax
    jb      .vw44_2_patch
    vmovdqu 0(ARG2), %ymm8
    vmovdqu 32(ARG2), %ymm9
    vmovdqu 64(ARG2), %ymm10
    vmovdqu 96(ARG2), %ymm11
    vmovdqu 128(ARG2), %ymm12
    vmovdqu 160(ARG2), %ymm13
    vmovdqu 192(ARG2), %ymm14
    vmovdqu 224(ARG2), %ymm15
    jmp     .vw44_2_pack
.vw44_2_big:
    xorl    %eax, %eax
.vw44_2_b1:
    movl    (ARG2,%rax,4), %r11d
    movl    %r11d, %ebx
    sarl    $31, %ebx
    andl    $8380417, %ebx
    addl    %ebx, %r11d
    leal    127(%r11), %ebx
    sarl    $7, %ebx
    imull   $11275, %ebx, %ebx
    addl    $8388608, %ebx
    sarl    $24, %ebx
    xorl    %ebp, %ebp
    cmpl    $43, %ebx
    cmovgl  %ebp, %ebx
    imull   $190464, %ebx, %ebp
    subl    %ebp, %r11d
    leal    -8380417(%r11), %ebp
    cmpl    $4190208, %r11d
    cmovgl  %ebp, %r11d
    xorl    %ebp, %ebp
    testl   %r11d, %r11d
    setg    %bpl
    shll    $7, %ebp
    orl     %ebp, %ebx
    movl    %ebx, (ARG2,%rax,4)
    incq    %rax
    cmpq    $256, %rax
    jb      .vw44_2_b1
    xorl    %eax, %eax
.vw44_2_b2:
    movzbl  (ARG3,%rax), %r10d
    movl    (ARG2,%r10,4), %r11d
    movl    %r11d, %ebx
    andl    $0x3F, %ebx
    testl   $0x80, %r11d
    jz      .vw44_2_bn
    leal    1(%rbx), %ebp
    xorl    %r11d, %r11d
    cmpl    $43, %ebx
    cmovel  %r11d, %ebp
    jmp     .vw44_2_bs
.vw44_2_bn:
    leal    -1(%rbx), %ebp
    movl    $43, %r11d
    testl   %ebx, %ebx
    cmovel  %r11d, %ebp
.vw44_2_bs:
    movl    %ebp, (ARG2,%r10,4)
    incq    %rax
    cmpq    ARG4, %rax
    jb      .vw44_2_b2
    movl    $0x3F, %eax
    vmovd   %eax, %xmm0
    vpbroadcastd %xmm0, %ymm0
    MASK_32 8, 0
    MASK_32 9, 128
    MASK_32 10, 256
    MASK_32 11, 384
    MASK_32 12, 512
    MASK_32 13, 640
    MASK_32 14, 768
    MASK_32 15, 896
.vw44_2_pack:
    vmovdqa a2_pk8_44(%rip), %ymm0
    vmovdqa a2_pk16_44(%rip), %ymm1
    vmovdqa a2_shuf_p12(%rip), %ymm2
    PACK_W1_6BIT 8, 0
    PACK_W1_6BIT 9, 24
    PACK_W1_6BIT 10, 48
    PACK_W1_6BIT 11, 72
    PACK_W1_6BIT 12, 96
    PACK_W1_6BIT 13, 120
    PACK_W1_6BIT 14, 144
    PACK_W1_6BIT 15, 168
    popq    %rbp
    popq    %rbx
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_verify_w1_g95232_avx2)

/* verify_w1 for gamma2=261888 */
FUNC_BEGIN(turkey_mldsa_verify_w1_g261888_avx2)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
#endif
    pushq   %rbx
    pushq   %rbp
    vmovdqa a2_q(%rip), %ymm0
    vmovdqa a2_127(%rip), %ymm1
    vmovdqa a2_1025(%rip), %ymm2
    vmovdqa a2_2p21(%rip), %ymm3
    vmovdqa a2_15(%rip), %ymm4
    HIGHBITS_32_G261888 8, 0
    HIGHBITS_32_G261888 9, 128
    HIGHBITS_32_G261888 10, 256
    HIGHBITS_32_G261888 11, 384
    HIGHBITS_32_G261888 12, 512
    HIGHBITS_32_G261888 13, 640
    HIGHBITS_32_G261888 14, 768
    HIGHBITS_32_G261888 15, 896
    testq   ARG4, ARG4
    jz      .vw65_2_pack
    cmpq    $128, ARG4
    ja      .vw65_2_big
    xorl    %eax, %eax
.vw65_2_hloop:
    movzbl  (ARG3,%rax), %r10d
    movl    (ARG2,%r10,4), %r11d
    movl    %r11d, %ebx
    sarl    $31, %ebx
    andl    $8380417, %ebx
    addl    %ebx, %r11d
    leal    127(%r11), %ebx
    sarl    $7, %ebx
    imull   $1025, %ebx, %ebx
    addl    $2097152, %ebx
    sarl    $22, %ebx
    andl    $15, %ebx
    imull   $523776, %ebx, %ebp
    subl    %ebp, %r11d
    leal    -8380417(%r11), %ebp
    cmpl    $4190208, %r11d
    cmovgl  %ebp, %r11d
    leal    -1(%rbx), %ebp
    leal    1(%rbx), %ebx
    testl   %r11d, %r11d
    cmovgl  %ebx, %ebp
    andl    $15, %ebp
    movb    %bpl, (ARG1,%rax)
    incq    %rax
    cmpq    ARG4, %rax
    jb      .vw65_2_hloop
    vmovdqu %ymm8, 0(ARG2)
    vmovdqu %ymm9, 32(ARG2)
    vmovdqu %ymm10, 64(ARG2)
    vmovdqu %ymm11, 96(ARG2)
    vmovdqu %ymm12, 128(ARG2)
    vmovdqu %ymm13, 160(ARG2)
    vmovdqu %ymm14, 192(ARG2)
    vmovdqu %ymm15, 224(ARG2)
    xorl    %eax, %eax
.vw65_2_patch:
    movzbl  (ARG3,%rax), %r10d
    movzbl  (ARG1,%rax), %r11d
    movb    %r11b, (ARG2,%r10)
    incq    %rax
    cmpq    ARG4, %rax
    jb      .vw65_2_patch
    vmovdqu 0(ARG2), %ymm8
    vmovdqu 32(ARG2), %ymm9
    vmovdqu 64(ARG2), %ymm10
    vmovdqu 96(ARG2), %ymm11
    vmovdqu 128(ARG2), %ymm12
    vmovdqu 160(ARG2), %ymm13
    vmovdqu 192(ARG2), %ymm14
    vmovdqu 224(ARG2), %ymm15
    jmp     .vw65_2_pack
.vw65_2_big:
    xorl    %eax, %eax
.vw65_2_b1:
    movl    (ARG2,%rax,4), %r11d
    movl    %r11d, %ebx
    sarl    $31, %ebx
    andl    $8380417, %ebx
    addl    %ebx, %r11d
    leal    127(%r11), %ebx
    sarl    $7, %ebx
    imull   $1025, %ebx, %ebx
    addl    $2097152, %ebx
    sarl    $22, %ebx
    andl    $15, %ebx
    imull   $523776, %ebx, %ebp
    subl    %ebp, %r11d
    leal    -8380417(%r11), %ebp
    cmpl    $4190208, %r11d
    cmovgl  %ebp, %r11d
    xorl    %ebp, %ebp
    testl   %r11d, %r11d
    setg    %bpl
    shll    $7, %ebp
    orl     %ebp, %ebx
    movl    %ebx, (ARG2,%rax,4)
    incq    %rax
    cmpq    $256, %rax
    jb      .vw65_2_b1
    xorl    %eax, %eax
.vw65_2_b2:
    movzbl  (ARG3,%rax), %r10d
    movl    (ARG2,%r10,4), %r11d
    movl    %r11d, %ebx
    andl    $0x3F, %ebx
    testl   $0x80, %r11d
    jz      .vw65_2_bn
    leal    1(%rbx), %ebp
    jmp     .vw65_2_bs
.vw65_2_bn:
    leal    -1(%rbx), %ebp
.vw65_2_bs:
    andl    $15, %ebp
    movl    %ebp, (ARG2,%r10,4)
    incq    %rax
    cmpq    ARG4, %rax
    jb      .vw65_2_b2
    movl    $0x3F, %eax
    vmovd   %eax, %xmm0
    vpbroadcastd %xmm0, %ymm0
    MASK_32 8, 0
    MASK_32 9, 128
    MASK_32 10, 256
    MASK_32 11, 384
    MASK_32 12, 512
    MASK_32 13, 640
    MASK_32 14, 768
    MASK_32 15, 896
.vw65_2_pack:
    vmovdqa a2_pk8_65(%rip), %ymm0
    PACK_W1_4BIT 8, 0
    PACK_W1_4BIT 9, 16
    PACK_W1_4BIT 10, 32
    PACK_W1_4BIT 11, 48
    PACK_W1_4BIT 12, 64
    PACK_W1_4BIT 13, 80
    PACK_W1_4BIT 14, 96
    PACK_W1_4BIT 15, 112
    popq    %rbp
    popq    %rbx
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_verify_w1_g261888_avx2)

/* Sparse c*s add/sub with norm check, constant time */
FUNC_BEGIN(turkey_mldsa_sparse_cs_add_check_avx2)
    SAVE_GPRS
#if ABI_WIN64
    subq    $160, %rsp
    SAVE_XMMS_WIN64 0
    movq    %rcx, %r12
    movq    %rdx, %r13
    leaq    256(%r8), %r14
    movq    %r9, %r15
    movl    264(%rsp), %ebx
    movq    272(%rsp), %rbp
    movl    280(%rsp), %r10d
    movl    288(%rsp), %r11d
    movl    296(%rsp), %eax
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
    jmp     .Lscs2_core
FUNC_END(turkey_mldsa_sparse_cs_add_check_avx2)
FUNC_BEGIN(turkey_mldsa_sparse_cs_sub_check_avx2)
    SAVE_GPRS
#if ABI_WIN64
    subq    $160, %rsp
    SAVE_XMMS_WIN64 0
    movq    %rcx, %r12
    movq    %rcx, %r13
    leaq    256(%rdx), %r14
    movq    264(%rsp), %r15
    movl    272(%rsp), %ebx
    movq    %r8, %rbp
    movl    %r9d, %r10d
    movl    280(%rsp), %r11d
    movl    288(%rsp), %eax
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
.Lscs2_core:
    decl    %eax
    vmovd   %eax, %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpxor   %ymm1, %ymm1, %ymm1
    cmpl    $2, %r11d
    ja      .Lscs2_eta4
    ZERO_ACC
    testl   %ebx, %ebx
    jz      .Lscs2_e2_neg
.p2align 5
.Lscs2_e2_pos:
    movzbl  (%r15), %eax
    incq    %r15
    movq    %r14, %rcx
    subq    %rax, %rcx
    ACC_SHIFTED vpaddb
    decl    %ebx
    jnz     .Lscs2_e2_pos
.Lscs2_e2_neg:
    testl   %r10d, %r10d
    jz      .Lscs2_e2_fin
.p2align 5
.Lscs2_e2_neg_loop:
    movzbl  (%rbp), %eax
    incq    %rbp
    movq    %r14, %rcx
    subq    %rax, %rcx
    ACC_SHIFTED vpsubb
    decl    %r10d
    jnz     .Lscs2_e2_neg_loop
.Lscs2_e2_fin:
    vpxor   %ymm6, %ymm6, %ymm6
    SCS_ADD_NORM 8, 0
    SCS_ADD_NORM 9, 128
    SCS_ADD_NORM 10, 256
    SCS_ADD_NORM 11, 384
    SCS_ADD_NORM 12, 512
    SCS_ADD_NORM 13, 640
    SCS_ADD_NORM 14, 768
    SCS_ADD_NORM 15, 896
    vpmaxud %ymm6, %ymm1, %ymm1
    jmp     .Lscs2_ret
.Lscs2_eta4:
    testl   %ebx, %ebx
    jnz     .Lscs2_p_chunk
    testl   %r10d, %r10d
    jnz     .Lscs2_m_chunk
    xorl    %eax, %eax
.Lscs2_zcopy:
    vmovdqu (%r13,%rax), %ymm2
    vmovdqu %ymm2, (%r12,%rax)
    vpabsd  %ymm2, %ymm3
    vpmaxud %ymm3, %ymm1, %ymm1
    addq    $32, %rax
    cmpq    $1024, %rax
    jb      .Lscs2_zcopy
    jmp     .Lscs2_ret
.Lscs2_p_chunk:
    ZERO_ACC
    movl    $31, %edx
    cmpl    %edx, %ebx
    cmovbl  %ebx, %edx
    subl    %edx, %ebx
.p2align 5
.Lscs2_p_loop:
    movzbl  (%r15), %eax
    incq    %r15
    movq    %r14, %rcx
    subq    %rax, %rcx
    ACC_SHIFTED vpaddb
    decl    %edx
    jnz     .Lscs2_p_loop
    SCS_ADD 8, 0
    SCS_ADD 9, 128
    SCS_ADD 10, 256
    SCS_ADD 11, 384
    SCS_ADD 12, 512
    SCS_ADD 13, 640
    SCS_ADD 14, 768
    SCS_ADD 15, 896
    movq    %r12, %r13
    testl   %ebx, %ebx
    jnz     .Lscs2_p_chunk
    testl   %r10d, %r10d
    jz      .Lscs2_chk
.Lscs2_m_chunk:
    ZERO_ACC
    movl    $31, %edx
    cmpl    %edx, %r10d
    cmovbl  %r10d, %edx
    subl    %edx, %r10d
.p2align 5
.Lscs2_m_loop:
    movzbl  (%rbp), %eax
    incq    %rbp
    movq    %r14, %rcx
    subq    %rax, %rcx
    ACC_SHIFTED vpaddb
    decl    %edx
    jnz     .Lscs2_m_loop
    testl   %r10d, %r10d
    jz      .Lscs2_m_last
    SCS_SUB 8, 0
    SCS_SUB 9, 128
    SCS_SUB 10, 256
    SCS_SUB 11, 384
    SCS_SUB 12, 512
    SCS_SUB 13, 640
    SCS_SUB 14, 768
    SCS_SUB 15, 896
    movq    %r12, %r13
    jmp     .Lscs2_m_chunk
.Lscs2_m_last:
    vpxor   %ymm6, %ymm6, %ymm6
    SCS_SUB_NORM 8, 0
    SCS_SUB_NORM 9, 128
    SCS_SUB_NORM 10, 256
    SCS_SUB_NORM 11, 384
    SCS_SUB_NORM 12, 512
    SCS_SUB_NORM 13, 640
    SCS_SUB_NORM 14, 768
    SCS_SUB_NORM 15, 896
    vpmaxud %ymm6, %ymm1, %ymm1
    jmp     .Lscs2_ret
.Lscs2_chk:
    xorl    %eax, %eax
.Lscs2_chk_loop:
    vpabsd  (%r12,%rax), %ymm2
    vpmaxud %ymm2, %ymm1, %ymm1
    addq    $32, %rax
    cmpq    $1024, %rax
    jb      .Lscs2_chk_loop
.Lscs2_ret:
    vpcmpgtd %ymm0, %ymm1, %ymm2
    vpor    %ymm1, %ymm2, %ymm2
    vmovmskps %ymm2, %eax
    testl   %eax, %eax
    setne   %al
    movzbl  %al, %eax
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $160, %rsp
#endif
    RESTORE_GPRS
    vzeroupper
    ret
FUNC_END(turkey_mldsa_sparse_cs_sub_check_avx2)

/* make_hint_add */
FUNC_BEGIN(turkey_mldsa_make_hint_add_avx2)
#if ABI_WIN64
    subq    $168, %rsp
    SAVE_XMMS_WIN64 0
    movl    208(%rsp), %eax
#else
    movl    %r8d, %eax
#endif
    vmovd   %eax, %xmm0
    vpbroadcastd %xmm0, %ymm0
    negl    %eax
    vmovd   %eax, %xmm1
    vpbroadcastd %xmm1, %ymm1
    vpxor   %ymm2, %ymm2, %ymm2
    vmovdqa a2_1b(%rip), %ymm3
    vmovdqa a2_perm_pack32(%rip), %ymm12
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Lmha2_loop:
    vmovdqu 0(ARG2,%r10,4), %ymm4
    vpaddd  0(ARG3,%r10,4), %ymm4, %ymm4
    vpcmpgtd %ymm0, %ymm4, %ymm6
    vpcmpgtd %ymm4, %ymm1, %ymm7
    vpor    %ymm7, %ymm6, %ymm6
    vpcmpeqd %ymm1, %ymm4, %ymm7
    vpcmpeqd 0(ARG4,%r10,4), %ymm2, %ymm5
    vpandn  %ymm7, %ymm5, %ymm5
    vpor    %ymm5, %ymm6, %ymm8
    vmovdqu 32(ARG2,%r10,4), %ymm4
    vpaddd  32(ARG3,%r10,4), %ymm4, %ymm4
    vpcmpgtd %ymm0, %ymm4, %ymm6
    vpcmpgtd %ymm4, %ymm1, %ymm7
    vpor    %ymm7, %ymm6, %ymm6
    vpcmpeqd %ymm1, %ymm4, %ymm7
    vpcmpeqd 32(ARG4,%r10,4), %ymm2, %ymm5
    vpandn  %ymm7, %ymm5, %ymm5
    vpor    %ymm5, %ymm6, %ymm9
    vmovdqu 64(ARG2,%r10,4), %ymm4
    vpaddd  64(ARG3,%r10,4), %ymm4, %ymm4
    vpcmpgtd %ymm0, %ymm4, %ymm6
    vpcmpgtd %ymm4, %ymm1, %ymm7
    vpor    %ymm7, %ymm6, %ymm6
    vpcmpeqd %ymm1, %ymm4, %ymm7
    vpcmpeqd 64(ARG4,%r10,4), %ymm2, %ymm5
    vpandn  %ymm7, %ymm5, %ymm5
    vpor    %ymm5, %ymm6, %ymm10
    vmovdqu 96(ARG2,%r10,4), %ymm4
    vpaddd  96(ARG3,%r10,4), %ymm4, %ymm4
    vpcmpgtd %ymm0, %ymm4, %ymm6
    vpcmpgtd %ymm4, %ymm1, %ymm7
    vpor    %ymm7, %ymm6, %ymm6
    vpcmpeqd %ymm1, %ymm4, %ymm7
    vpcmpeqd 96(ARG4,%r10,4), %ymm2, %ymm5
    vpandn  %ymm7, %ymm5, %ymm5
    vpor    %ymm5, %ymm6, %ymm11
    vpackssdw %ymm9, %ymm8, %ymm8
    vpackssdw %ymm11, %ymm10, %ymm10
    vpacksswb %ymm10, %ymm8, %ymm8
    vpmovmskb %ymm8, %r11d
    popcntl %r11d, %r11d
    addl    %r11d, %eax
    vpermd  %ymm8, %ymm12, %ymm8
    vpand   %ymm3, %ymm8, %ymm8
    vmovdqu %ymm8, (ARG1,%r10)
    addq    $32, %r10
    cmpq    $256, %r10
    jb      .Lmha2_loop
#if ABI_WIN64
    RESTORE_XMMS_WIN64 0
    WIPE_XMMS_WIN64 0
    addq    $168, %rsp
#endif
    vzeroupper
    ret
FUNC_END(turkey_mldsa_make_hint_add_avx2)

/* rej_uniform */
FUNC_BEGIN(turkey_mldsa_rej_uniform_avx2)
    pushq   %rbx
    vmovdqa a2_q(%rip), %ymm0
    vmovdqa a2_m23(%rip), %ymm1
    vmovdqa a2_shuf_reju(%rip), %ymm2
    xorq    %r10, %r10
    xorq    %r11, %r11
.Lreju2_loop:
    cmpq    ARG2, %r10
    jae     .Lreju2_done
    leaq    28(%r11), %rax
    cmpq    ARG4, %rax
    ja      .Lreju2_tail
    vmovdqu 0(ARG3,%r11), %xmm3
    vinserti128 $1, 12(ARG3,%r11), %ymm3, %ymm3
    addq    $24, %r11
    vpshufb %ymm2, %ymm3, %ymm3
    vpand   %ymm1, %ymm3, %ymm3
    vpcmpgtd %ymm3, %ymm0, %ymm4
    vmovmskps %ymm4, %eax
    cmpl    $0xFF, %eax
    jne     .Lreju2_slow
    leaq    8(%r10), %rbx
    cmpq    ARG2, %rbx
    ja      .Lreju2_slow
    vmovdqu %ymm3, (ARG1,%r10,4)
    addq    $8, %r10
    jmp     .Lreju2_loop
.Lreju2_slow:
    vextracti128 $1, %ymm3, %xmm4
    cmpq    ARG2, %r10
    jae     .Lreju2_done
    btl     $0, %eax
    jnc     .Lreju2_s0
    vpextrd $0, %xmm3, (ARG1,%r10,4)
    incq    %r10
.Lreju2_s0:
    cmpq    ARG2, %r10
    jae     .Lreju2_done
    btl     $1, %eax
    jnc     .Lreju2_s1
    vpextrd $1, %xmm3, (ARG1,%r10,4)
    incq    %r10
.Lreju2_s1:
    cmpq    ARG2, %r10
    jae     .Lreju2_done
    btl     $2, %eax
    jnc     .Lreju2_s2
    vpextrd $2, %xmm3, (ARG1,%r10,4)
    incq    %r10
.Lreju2_s2:
    cmpq    ARG2, %r10
    jae     .Lreju2_done
    btl     $3, %eax
    jnc     .Lreju2_s3
    vpextrd $3, %xmm3, (ARG1,%r10,4)
    incq    %r10
.Lreju2_s3:
    cmpq    ARG2, %r10
    jae     .Lreju2_done
    btl     $4, %eax
    jnc     .Lreju2_s4
    vpextrd $0, %xmm4, (ARG1,%r10,4)
    incq    %r10
.Lreju2_s4:
    cmpq    ARG2, %r10
    jae     .Lreju2_done
    btl     $5, %eax
    jnc     .Lreju2_s5
    vpextrd $1, %xmm4, (ARG1,%r10,4)
    incq    %r10
.Lreju2_s5:
    cmpq    ARG2, %r10
    jae     .Lreju2_done
    btl     $6, %eax
    jnc     .Lreju2_s6
    vpextrd $2, %xmm4, (ARG1,%r10,4)
    incq    %r10
.Lreju2_s6:
    cmpq    ARG2, %r10
    jae     .Lreju2_done
    btl     $7, %eax
    jnc     .Lreju2_s7
    vpextrd $3, %xmm4, (ARG1,%r10,4)
    incq    %r10
.Lreju2_s7:
    jmp     .Lreju2_loop
.Lreju2_tail:
    cmpq    ARG2, %r10
    jae     .Lreju2_done
    leaq    3(%r11), %rax
    cmpq    ARG4, %rax
    ja      .Lreju2_done
    movzwl  (ARG3,%r11), %eax
    movzbl  2(ARG3,%r11), %ebx
    andl    $0x7F, %ebx
    shll    $16, %ebx
    orl     %ebx, %eax
    addq    $3, %r11
    cmpl    $8380417, %eax
    jae     .Lreju2_tail
    movl    %eax, (ARG1,%r10,4)
    incq    %r10
    jmp     .Lreju2_tail
.Lreju2_done:
    movq    %r10, %rax
    popq    %rbx
    vzeroupper
    ret
FUNC_END(turkey_mldsa_rej_uniform_avx2)

/* Secret noise sampler, eta=2 */
FUNC_BEGIN(turkey_mldsa_rej_eta2_avx2)
    pushq   %rbx
    pushq   %rbp
    pushq   %r12
    pushq   %r13
    vmovdqa a2_0f(%rip), %xmm0
    vmovdqa a2_mod5(%rip), %xmm1
    vmovdqa a2_15b(%rip), %xmm2
    xorq    %r10, %r10
    xorq    %rbx, %rbx
.Lreje2_2_loop:
    leaq    16(%r10), %rax
    cmpq    ARG2, %rax
    ja      .Lreje2_2_tail
    leaq    8(%rbx), %rax
    cmpq    ARG4, %rax
    ja      .Lreje2_2_tail
    vmovq   (ARG3,%rbx), %xmm3
    addq    $8, %rbx
    vpand   %xmm0, %xmm3, %xmm4
    vpsrlw  $4, %xmm3, %xmm3
    vpand   %xmm0, %xmm3, %xmm3
    vpunpcklbw %xmm3, %xmm4, %xmm3
    vpshufb %xmm3, %xmm1, %xmm4
    vpcmpgtb %xmm3, %xmm2, %xmm5
    vpmovmskb %xmm5, %ebp
    vmovq   %xmm4, %rax
    vmovq   %xmm5, %r12
    pextq   %r12, %rax, %rax
    vmovq   %rax, %xmm3
    vpmovsxbd %xmm3, %ymm3
    vmovdqu %ymm3, (ARG1,%r10,4)
    movl    %ebp, %r11d
    andl    $0xFF, %r11d
    popcntl %r11d, %r11d
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    vpextrq $1, %xmm4, %rax
    vpextrq $1, %xmm5, %r12
    pextq   %r12, %rax, %rax
    vmovq   %rax, %xmm3
    vpmovsxbd %xmm3, %ymm3
    vmovdqu %ymm3, (ARG1,%r10,4)
    shrl    $8, %ebp
    popcntl %ebp, %r11d
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    jmp     .Lreje2_2_loop
.Lreje2_2_tail:
    cmpq    ARG2, %r10
    jae     .Lreje2_2_done
    cmpq    ARG4, %rbx
    jae     .Lreje2_2_done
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
    jae     .Lreje2_2_done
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
    jmp     .Lreje2_2_tail
.Lreje2_2_done:
    movq    %r10, %rax
    popq    %r13
    popq    %r12
    popq    %rbp
    popq    %rbx
    vzeroupper
    ret
FUNC_END(turkey_mldsa_rej_eta2_avx2)

/* Secret noise sampler, eta=4 */
FUNC_BEGIN(turkey_mldsa_rej_eta4_avx2)
    pushq   %rbx
    pushq   %rbp
    pushq   %r12
    pushq   %r13
    vmovdqa a2_0f(%rip), %xmm0
    vmovdqa a2_4b(%rip), %xmm1
    vmovdqa a2_9b(%rip), %xmm2
    xorq    %r10, %r10
    xorq    %rbx, %rbx
.Lreje4_2_loop:
    leaq    16(%r10), %rax
    cmpq    ARG2, %rax
    ja      .Lreje4_2_tail
    leaq    8(%rbx), %rax
    cmpq    ARG4, %rax
    ja      .Lreje4_2_tail
    vmovq   (ARG3,%rbx), %xmm3
    addq    $8, %rbx
    vpand   %xmm0, %xmm3, %xmm4
    vpsrlw  $4, %xmm3, %xmm3
    vpand   %xmm0, %xmm3, %xmm3
    vpunpcklbw %xmm3, %xmm4, %xmm3
    vpsubb  %xmm3, %xmm1, %xmm4
    vpcmpgtb %xmm3, %xmm2, %xmm5
    vpmovmskb %xmm5, %ebp
    vmovq   %xmm4, %rax
    vmovq   %xmm5, %r12
    pextq   %r12, %rax, %rax
    vmovq   %rax, %xmm3
    vpmovsxbd %xmm3, %ymm3
    vmovdqu %ymm3, (ARG1,%r10,4)
    movl    %ebp, %r11d
    andl    $0xFF, %r11d
    popcntl %r11d, %r11d
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    vpextrq $1, %xmm4, %rax
    vpextrq $1, %xmm5, %r12
    pextq   %r12, %rax, %rax
    vmovq   %rax, %xmm3
    vpmovsxbd %xmm3, %ymm3
    vmovdqu %ymm3, (ARG1,%r10,4)
    shrl    $8, %ebp
    popcntl %ebp, %r11d
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    jmp     .Lreje4_2_loop
.Lreje4_2_tail:
    cmpq    ARG2, %r10
    jae     .Lreje4_2_done
    cmpq    ARG4, %rbx
    jae     .Lreje4_2_done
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
    jae     .Lreje4_2_done
    movl    $4, %r11d
    subl    %eax, %r11d
    movl    %r11d, (ARG1,%r10,4)
    xorl    %r11d, %r11d
    cmpl    $9, %eax
    setb    %r11b
    CTGRIND_DECLASSIFY_R11
    addq    %r11, %r10
    jmp     .Lreje4_2_tail
.Lreje4_2_done:
    movq    %r10, %rax
    popq    %r13
    popq    %r12
    popq    %rbp
    popq    %rbx
    vzeroupper
    ret
FUNC_END(turkey_mldsa_rej_eta4_avx2)

/* polyz17_unpack (the tail is loaded from [552..575], in bounds) */
FUNC_BEGIN(turkey_mldsa_polyz17_unpack_avx2)
    vmovdqa a2_g17(%rip), %ymm0
    vmovdqa a2_3ffff(%rip), %ymm1
    vmovdqa a2_z17_shuf(%rip), %ymm2
    vmovdqa a2_z17_shr(%rip), %ymm3
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Lz17u2:
    vmovdqu 0(ARG2,%r10), %xmm4
    vinserti128 $1, 9(ARG2,%r10), %ymm4, %ymm4
    vpshufb %ymm2, %ymm4, %ymm4
    vpsrlvd %ymm3, %ymm4, %ymm4
    vpand   %ymm1, %ymm4, %ymm4
    vpsubd  %ymm4, %ymm0, %ymm4
    vmovdqu %ymm4, (ARG1,%rax)
    addq    $18, %r10
    addq    $32, %rax
    cmpq    $992, %rax
    jb      .Lz17u2
    vmovdqu 552(ARG2), %xmm4
    vinserti128 $1, 560(ARG2), %ymm4, %ymm4
    vpshufb a2_z17_tail(%rip), %ymm4, %ymm4
    vpsrlvd %ymm3, %ymm4, %ymm4
    vpand   %ymm1, %ymm4, %ymm4
    vpsubd  %ymm4, %ymm0, %ymm4
    vmovdqu %ymm4, 992(ARG1)
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyz17_unpack_avx2)

/* polyz19_unpack (the tail is loaded from [616..639], in bounds) */
FUNC_BEGIN(turkey_mldsa_polyz19_unpack_avx2)
    vmovdqa a2_g19(%rip), %ymm0
    vmovdqa a2_fffff(%rip), %ymm1
    vmovdqa a2_z19_shuf(%rip), %ymm2
    vmovdqa a2_z19_shr(%rip), %ymm3
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Lz19u2:
    vmovdqu 0(ARG2,%r10), %xmm4
    vinserti128 $1, 10(ARG2,%r10), %ymm4, %ymm4
    vpshufb %ymm2, %ymm4, %ymm4
    vpsrlvd %ymm3, %ymm4, %ymm4
    vpand   %ymm1, %ymm4, %ymm4
    vpsubd  %ymm4, %ymm0, %ymm4
    vmovdqu %ymm4, (ARG1,%rax)
    addq    $20, %r10
    addq    $32, %rax
    cmpq    $992, %rax
    jb      .Lz19u2
    vmovdqu 616(ARG2), %xmm4
    vinserti128 $1, 624(ARG2), %ymm4, %ymm4
    vpshufb a2_z19_tail(%rip), %ymm4, %ymm4
    vpsrlvd %ymm3, %ymm4, %ymm4
    vpand   %ymm1, %ymm4, %ymm4
    vpsubd  %ymm4, %ymm0, %ymm4
    vmovdqu %ymm4, 992(ARG1)
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyz19_unpack_avx2)

/* polyz17_pack (8 coefficients -> 18B) */
FUNC_BEGIN(turkey_mldsa_polyz17_pack_avx2)
    vmovdqa a2_g17(%rip), %ymm0
    vmovdqa a2_low32(%rip), %ymm1
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Lz17p2:
    vmovdqu (ARG2,%rax), %ymm2
    vpsubd  %ymm2, %ymm0, %ymm2
    vpsrlq  $32, %ymm2, %ymm3
    vpand   %ymm1, %ymm2, %ymm2
    vpsllq  $18, %ymm3, %ymm3
    vpor    %ymm3, %ymm2, %ymm2
    vpsrldq $8, %ymm2, %ymm3
    vpsllq  $36, %ymm3, %ymm4
    vpsrlq  $28, %ymm3, %ymm5
    vpor    %ymm4, %ymm2, %ymm2
    vmovq   %xmm2, 0(ARG1,%r10)
    vpextrb $0, %xmm5, 8(ARG1,%r10)
    vextracti128 $1, %ymm2, %xmm2
    vextracti128 $1, %ymm5, %xmm5
    vmovq   %xmm2, 9(ARG1,%r10)
    vpextrb $0, %xmm5, 17(ARG1,%r10)
    addq    $32, %rax
    addq    $18, %r10
    cmpq    $1024, %rax
    jb      .Lz17p2
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyz17_pack_avx2)

/* polyz19_pack (8 coefficients -> 20B) */
FUNC_BEGIN(turkey_mldsa_polyz19_pack_avx2)
    vmovdqa a2_g19(%rip), %ymm0
    vmovdqa a2_low32(%rip), %ymm1
    vmovdqa a2_shuf_p10(%rip), %ymm2
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Lz19p2:
    vmovdqu (ARG2,%rax), %ymm3
    vpsubd  %ymm3, %ymm0, %ymm3
    vpsrlq  $32, %ymm3, %ymm4
    vpand   %ymm1, %ymm3, %ymm3
    vpsllq  $20, %ymm4, %ymm4
    vpor    %ymm4, %ymm3, %ymm3
    vpshufb %ymm2, %ymm3, %ymm3
    vmovq   %xmm3, 0(ARG1,%r10)
    vpextrw $4, %xmm3, 8(ARG1,%r10)
    vextracti128 $1, %ymm3, %xmm4
    vmovq   %xmm4, 10(ARG1,%r10)
    vpextrw $4, %xmm4, 18(ARG1,%r10)
    addq    $32, %rax
    addq    $20, %r10
    cmpq    $1024, %rax
    jb      .Lz19p2
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyz19_pack_avx2)

/* polyt1_pack (16 coefficients -> 20B) */
FUNC_BEGIN(turkey_mldsa_polyt1_pack_avx2)
    vmovdqa a2_pk_t1(%rip), %ymm0
    vmovdqa a2_low32(%rip), %ymm1
    vmovdqa a2_shuf_p10(%rip), %ymm2
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Lt1p2:
    vmovdqu 0(ARG2,%rax), %ymm3
    vmovdqu 32(ARG2,%rax), %ymm4
    vpackusdw %ymm4, %ymm3, %ymm3
    vpermq  $0xD8, %ymm3, %ymm3
    vpmaddwd %ymm0, %ymm3, %ymm3
    vpsrlq  $32, %ymm3, %ymm4
    vpand   %ymm1, %ymm3, %ymm3
    vpsllq  $20, %ymm4, %ymm4
    vpor    %ymm4, %ymm3, %ymm3
    vpshufb %ymm2, %ymm3, %ymm3
    vmovq   %xmm3, 0(ARG1,%r10)
    vpextrw $4, %xmm3, 8(ARG1,%r10)
    vextracti128 $1, %ymm3, %xmm4
    vmovq   %xmm4, 10(ARG1,%r10)
    vpextrw $4, %xmm4, 18(ARG1,%r10)
    addq    $64, %rax
    addq    $20, %r10
    cmpq    $1024, %rax
    jb      .Lt1p2
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyt1_pack_avx2)

/* polyt1_unpack (the tail is loaded from [304..319], in bounds) */
FUNC_BEGIN(turkey_mldsa_polyt1_unpack_avx2)
    vmovdqa a2_t1_shuf(%rip), %ymm0
    vmovdqa a2_t1_shr(%rip), %ymm1
    vmovdqa a2_3ff(%rip), %ymm2
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Lt1u2:
    vmovdqu (ARG2,%r10), %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vpshufb %ymm0, %ymm3, %ymm3
    vpsrlvd %ymm1, %ymm3, %ymm3
    vpand   %ymm2, %ymm3, %ymm3
    vmovdqu %ymm3, (ARG1,%rax)
    addq    $10, %r10
    addq    $32, %rax
    cmpq    $992, %rax
    jb      .Lt1u2
    vmovdqu 304(ARG2), %xmm3
    vinserti128 $1, %xmm3, %ymm3, %ymm3
    vpshufb a2_t1_tail(%rip), %ymm3, %ymm3
    vpsrlvd %ymm1, %ymm3, %ymm3
    vpand   %ymm2, %ymm3, %ymm3
    vmovdqu %ymm3, 992(ARG1)
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyt1_unpack_avx2)

/* polyt0_pack (16 coefficients -> 26B) */
FUNC_BEGIN(turkey_mldsa_polyt0_pack_avx2)
    vmovdqa a2_4096(%rip), %ymm0
    vmovdqa a2_pk_t0(%rip), %ymm1
    vmovdqa a2_low32(%rip), %ymm2
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Lt0p2:
    vpsubd  0(ARG2,%rax), %ymm0, %ymm3
    vpsubd  32(ARG2,%rax), %ymm0, %ymm4
    vpackusdw %ymm4, %ymm3, %ymm3
    vpermq  $0xD8, %ymm3, %ymm3
    vpmaddwd %ymm1, %ymm3, %ymm3
    vpsrlq  $32, %ymm3, %ymm4
    vpand   %ymm2, %ymm3, %ymm3
    vpsllq  $26, %ymm4, %ymm4
    vpor    %ymm4, %ymm3, %ymm3
    vpsrldq $8, %ymm3, %ymm4
    vpsllq  $52, %ymm4, %ymm5
    vpsrlq  $12, %ymm4, %ymm4
    vpor    %ymm5, %ymm3, %ymm3
    vmovq   %xmm3, 0(ARG1,%r10)
    vmovd   %xmm4, 8(ARG1,%r10)
    vpextrb $4, %xmm4, 12(ARG1,%r10)
    vextracti128 $1, %ymm3, %xmm3
    vextracti128 $1, %ymm4, %xmm4
    vmovq   %xmm3, 13(ARG1,%r10)
    vmovd   %xmm4, 21(ARG1,%r10)
    vpextrb $4, %xmm4, 25(ARG1,%r10)
    addq    $64, %rax
    addq    $26, %r10
    cmpq    $1024, %rax
    jb      .Lt0p2
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyt0_pack_avx2)

/* polyt0_unpack (the tail is loaded from [400..415], in bounds) */
FUNC_BEGIN(turkey_mldsa_polyt0_unpack_avx2)
    vmovdqa a2_t0_shuf(%rip), %ymm0
    vmovdqa a2_t0_shr(%rip), %ymm1
    vmovdqa a2_1fff(%rip), %ymm2
    vmovdqa a2_4096(%rip), %ymm3
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Lt0u2:
    vmovdqu (ARG2,%r10), %xmm4
    vinserti128 $1, %xmm4, %ymm4, %ymm4
    vpshufb %ymm0, %ymm4, %ymm4
    vpsrlvd %ymm1, %ymm4, %ymm4
    vpand   %ymm2, %ymm4, %ymm4
    vpsubd  %ymm4, %ymm3, %ymm4
    vmovdqu %ymm4, (ARG1,%rax)
    addq    $13, %r10
    addq    $32, %rax
    cmpq    $992, %rax
    jb      .Lt0u2
    vmovdqu 400(ARG2), %xmm4
    vinserti128 $1, %xmm4, %ymm4, %ymm4
    vpshufb a2_t0_tail(%rip), %ymm4, %ymm4
    vpsrlvd %ymm1, %ymm4, %ymm4
    vpand   %ymm2, %ymm4, %ymm4
    vpsubd  %ymm4, %ymm3, %ymm4
    vmovdqu %ymm4, 992(ARG1)
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyt0_unpack_avx2)

/* polyeta2_pack (32 coefficients -> 12B) */
FUNC_BEGIN(turkey_mldsa_polyeta2_pack_avx2)
    vmovdqa a2_2d(%rip), %ymm0
    vmovdqa a2_low32(%rip), %ymm1
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Le2p2:
    vpsubd  0(ARG2,%rax), %ymm0, %ymm2
    vpsubd  32(ARG2,%rax), %ymm0, %ymm3
    vpackusdw %ymm3, %ymm2, %ymm2
    vpermq  $0xD8, %ymm2, %ymm2
    vpsubd  64(ARG2,%rax), %ymm0, %ymm3
    vpsubd  96(ARG2,%rax), %ymm0, %ymm4
    vpackusdw %ymm4, %ymm3, %ymm3
    vpermq  $0xD8, %ymm3, %ymm3
    vpackuswb %ymm3, %ymm2, %ymm2
    vpermq  $0xD8, %ymm2, %ymm2
    vpmaddubsw a2_pk_e2a(%rip), %ymm2, %ymm2
    vpmaddwd a2_pk_e2b(%rip), %ymm2, %ymm2
    vpsrlq  $32, %ymm2, %ymm3
    vpand   %ymm1, %ymm2, %ymm2
    vpsllq  $12, %ymm3, %ymm3
    vpor    %ymm3, %ymm2, %ymm2
    vpshufb a2_shuf_p6(%rip), %ymm2, %ymm2
    vmovd   %xmm2, 0(ARG1,%r10)
    vpextrw $2, %xmm2, 4(ARG1,%r10)
    vextracti128 $1, %ymm2, %xmm3
    vmovd   %xmm3, 6(ARG1,%r10)
    vpextrw $2, %xmm3, 10(ARG1,%r10)
    addq    $128, %rax
    addq    $12, %r10
    cmpq    $1024, %rax
    jb      .Le2p2
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyeta2_pack_avx2)

/* polyeta2_unpack (16 coefficients from 6B, the tail is loaded from [80..95], in bounds) */
FUNC_BEGIN(turkey_mldsa_polyeta2_unpack_avx2)
    vmovdqa a2_e2_shuf0(%rip), %ymm0
    vmovdqa a2_e2_shuf1(%rip), %ymm1
    vmovdqa a2_e2_shr(%rip), %ymm2
    vmovdqa a2_2d(%rip), %ymm3
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.p2align 5
.Le2u2:
    vmovdqu (ARG2,%r10), %xmm4
    vinserti128 $1, %xmm4, %ymm4, %ymm4
    vpshufb %ymm0, %ymm4, %ymm5
    vpshufb %ymm1, %ymm4, %ymm4
    vpsrlvd %ymm2, %ymm5, %ymm5
    vpsrlvd %ymm2, %ymm4, %ymm4
    vpand   a2_7d(%rip), %ymm5, %ymm5
    vpand   a2_7d(%rip), %ymm4, %ymm4
    vpsubd  %ymm5, %ymm3, %ymm5
    vpsubd  %ymm4, %ymm3, %ymm4
    vmovdqu %ymm5, 0(ARG1,%rax)
    vmovdqu %ymm4, 32(ARG1,%rax)
    addq    $6, %r10
    addq    $64, %rax
    cmpq    $896, %rax
    jb      .Le2u2
    vmovdqu 80(ARG2), %xmm4
    vpsrldq $4, %xmm4, %xmm4
    vinserti128 $1, %xmm4, %ymm4, %ymm4
    vpshufb %ymm0, %ymm4, %ymm5
    vpshufb %ymm1, %ymm4, %ymm4
    vpsrlvd %ymm2, %ymm5, %ymm5
    vpsrlvd %ymm2, %ymm4, %ymm4
    vpand   a2_7d(%rip), %ymm5, %ymm5
    vpand   a2_7d(%rip), %ymm4, %ymm4
    vpsubd  %ymm5, %ymm3, %ymm5
    vpsubd  %ymm4, %ymm3, %ymm4
    vmovdqu %ymm5, 896(ARG1)
    vmovdqu %ymm4, 928(ARG1)
    vmovdqu 80(ARG2), %xmm4
    vpsrldq $10, %xmm4, %xmm4
    vinserti128 $1, %xmm4, %ymm4, %ymm4
    vpshufb %ymm0, %ymm4, %ymm5
    vpshufb %ymm1, %ymm4, %ymm4
    vpsrlvd %ymm2, %ymm5, %ymm5
    vpsrlvd %ymm2, %ymm4, %ymm4
    vpand   a2_7d(%rip), %ymm5, %ymm5
    vpand   a2_7d(%rip), %ymm4, %ymm4
    vpsubd  %ymm5, %ymm3, %ymm5
    vpsubd  %ymm4, %ymm3, %ymm4
    vmovdqu %ymm5, 960(ARG1)
    vmovdqu %ymm4, 992(ARG1)
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyeta2_unpack_avx2)

/* polyeta4_pack (32 coefficients -> 16B) */
FUNC_BEGIN(turkey_mldsa_polyeta4_pack_avx2)
    vmovdqa a2_4d(%rip), %ymm0
    vmovdqa a2_pk8_65(%rip), %ymm1
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Le4p2:
    vpsubd  0(ARG2,%rax), %ymm0, %ymm2
    vpsubd  32(ARG2,%rax), %ymm0, %ymm3
    vpackusdw %ymm3, %ymm2, %ymm2
    vpermq  $0xD8, %ymm2, %ymm2
    vpsubd  64(ARG2,%rax), %ymm0, %ymm3
    vpsubd  96(ARG2,%rax), %ymm0, %ymm4
    vpackusdw %ymm4, %ymm3, %ymm3
    vpermq  $0xD8, %ymm3, %ymm3
    vpackuswb %ymm3, %ymm2, %ymm2
    vpermq  $0xD8, %ymm2, %ymm2
    vpmaddubsw %ymm1, %ymm2, %ymm2
    vpackuswb %ymm2, %ymm2, %ymm2
    vpermq  $0xD8, %ymm2, %ymm2
    vmovdqu %xmm2, (ARG1,%r10)
    addq    $128, %rax
    addq    $16, %r10
    cmpq    $1024, %rax
    jb      .Le4p2
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyeta4_pack_avx2)

/* polyeta4_unpack (32 coefficients from 16B) */
FUNC_BEGIN(turkey_mldsa_polyeta4_unpack_avx2)
    vmovdqa a2_0f(%rip), %xmm0
    vmovdqa a2_4b(%rip), %xmm1
    xorl    %eax, %eax
    xorl    %r10d, %r10d
.Le4u2:
    vmovdqu (ARG2,%r10), %xmm2
    vpand   %xmm0, %xmm2, %xmm3
    vpsrlw  $4, %xmm2, %xmm2
    vpand   %xmm0, %xmm2, %xmm2
    vpunpcklbw %xmm2, %xmm3, %xmm4
    vpunpckhbw %xmm2, %xmm3, %xmm5
    vpsubb  %xmm4, %xmm1, %xmm4
    vpsubb  %xmm5, %xmm1, %xmm5
    vpmovsxbd %xmm4, %ymm2
    vmovdqu %ymm2, 0(ARG1,%rax)
    vpsrldq $8, %xmm4, %xmm4
    vpmovsxbd %xmm4, %ymm2
    vmovdqu %ymm2, 32(ARG1,%rax)
    vpmovsxbd %xmm5, %ymm2
    vmovdqu %ymm2, 64(ARG1,%rax)
    vpsrldq $8, %xmm5, %xmm5
    vpmovsxbd %xmm5, %ymm2
    vmovdqu %ymm2, 96(ARG1,%rax)
    addq    $16, %r10
    addq    $128, %rax
    cmpq    $1024, %rax
    jb      .Le4u2
    vzeroupper
    ret
FUNC_END(turkey_mldsa_polyeta4_unpack_avx2)

NOTE_GNU_STACK
