/*
 * _internal_s2n_bignum_arm.h - Assembler macro header for unmodified vendored
 * awslabs/s2n-bignum AArch64 Curve25519/Ed25519 kernels.
 *
 * Adapted from awslabs/s2n-bignum (Apache-2.0 OR ISC OR MIT-0):
 *   - Prefixes exported globals to turkey_s2n_* to prevent symbol collisions.
 *   - Emits BTI landing pads and .note.gnu.property on ELF targets.
 */

#define bignum_add_p25519             turkey_s2n_bignum_add_p25519
#define bignum_inv_p25519             turkey_s2n_bignum_inv_p25519
#define bignum_madd_n25519            turkey_s2n_bignum_madd_n25519
#define bignum_madd_n25519_alt        turkey_s2n_bignum_madd_n25519_alt
#define bignum_mod_n25519             turkey_s2n_bignum_mod_n25519
#define bignum_mul_p25519             turkey_s2n_bignum_mul_p25519
#define bignum_neg_p25519             turkey_s2n_bignum_neg_p25519
#define bignum_sub_p25519             turkey_s2n_bignum_sub_p25519
#define curve25519_x25519_byte        turkey_s2n_curve25519_x25519_byte
#define edwards25519_decode           turkey_s2n_edwards25519_decode
#define edwards25519_decode_alt       turkey_s2n_edwards25519_decode_alt
#define edwards25519_encode           turkey_s2n_edwards25519_encode
#define edwards25519_epadd            turkey_s2n_edwards25519_epadd
#define edwards25519_epadd_alt        turkey_s2n_edwards25519_epadd_alt
#define edwards25519_epdouble         turkey_s2n_edwards25519_epdouble
#define edwards25519_epdouble_alt     turkey_s2n_edwards25519_epdouble_alt
#define edwards25519_pdouble          turkey_s2n_edwards25519_pdouble
#define edwards25519_pdouble_alt      turkey_s2n_edwards25519_pdouble_alt
#define edwards25519_pepadd           turkey_s2n_edwards25519_pepadd
#define edwards25519_pepadd_alt       turkey_s2n_edwards25519_pepadd_alt
#define edwards25519_scalarmulbase    turkey_s2n_edwards25519_scalarmulbase
#define edwards25519_scalarmulbase_constant turkey_s2n_edwards25519_scalarmulbase_constant
#define edwards25519_scalarmulbase_alt turkey_s2n_edwards25519_scalarmulbase_alt
#define edwards25519_scalarmulbase_alt_constant turkey_s2n_edwards25519_scalarmulbase_alt_constant
#define edwards25519_scalarmuldouble  turkey_s2n_edwards25519_scalarmuldouble
#define edwards25519_scalarmuldouble_constant turkey_s2n_edwards25519_scalarmuldouble_constant
#define edwards25519_scalarmuldouble_alt turkey_s2n_edwards25519_scalarmuldouble_alt
#define edwards25519_scalarmuldouble_alt_constant turkey_s2n_edwards25519_scalarmuldouble_alt_constant

#ifdef __APPLE__
#   define S2N_BN_SYMBOL_CAT(NAME) _##NAME
#   define S2N_BN_SYMBOL(NAME) S2N_BN_SYMBOL_CAT(NAME)
#   if defined(__AARCH64EL__) || defined(__ARMEL__)
#     define __LF %%
#   else
#     define __LF ;
#   endif
#else
#   define S2N_BN_SYMBOL(name) name
#   define __LF ;
#endif

#define S2N_BN_SYM_VISIBILITY_DIRECTIVE(name) .globl S2N_BN_SYMBOL(name)

#ifdef S2N_BN_HIDE_SYMBOLS
#   ifdef __APPLE__
#      define S2N_BN_SYM_PRIVACY_DIRECTIVE(name) .private_extern S2N_BN_SYMBOL(name)
#   elif !defined(_WIN32)
#      define S2N_BN_SYM_PRIVACY_DIRECTIVE(name) .hidden S2N_BN_SYMBOL(name)
#   else
#      define S2N_BN_SYM_PRIVACY_DIRECTIVE(name)
#   endif
#else
#   define S2N_BN_SYM_PRIVACY_DIRECTIVE(name)
#endif

#if defined(__APPLE__) || defined(_WIN32)
#   define S2N_BN_FUNCTION_TYPE_DIRECTIVE(name)
#   define S2N_BN_SIZE_DIRECTIVE(name)
#else
#   define S2N_BN_FUNCTION_TYPE_DIRECTIVE(name) .type S2N_BN_SYMBOL(name), %function
#   define S2N_BN_SIZE_DIRECTIVE(name) .size S2N_BN_SYMBOL(name), .-S2N_BN_SYMBOL(name)
#endif

#if NO_IBT
#   if defined(AARCH64_VALID_CALL_TARGET)
#     error "NO_IBT configured while AARCH64_VALID_CALL_TARGET is already defined."
#   endif
#   define AARCH64_VALID_CALL_TARGET
#elif !defined(AARCH64_VALID_CALL_TARGET)
#   define AARCH64_VALID_CALL_TARGET hint #34 /* BTI c */
#   if !defined(__APPLE__) && !defined(_WIN32)
        .pushsection .note.gnu.property, "a"
        .balign 8
        .long 4
        .long 0x10
        .long 0x5
        .asciz "GNU"
        .long 0xc0000000
        .long 4
        .long 1
        .long 0
        .popsection
#   endif
#endif

#define CFI_START .cfi_startproc __LF AARCH64_VALID_CALL_TARGET
#define CFI_RET ret __LF .cfi_endproc

#define CFI_BL(target) bl target

#define CFI_PUSH2(lo,hi) stp     lo, hi, [sp, #-16]! __LF .cfi_adjust_cfa_offset 16 __LF .cfi_rel_offset lo, 0 __LF .cfi_rel_offset hi, 8
#define CFI_PUSH1Z(reg) stp     reg, xzr, [sp, #-16]! __LF .cfi_adjust_cfa_offset 16 __LF .cfi_rel_offset reg, 0

#define CFI_POP2(lo,hi) ldp     lo, hi, [sp], #16 __LF .cfi_adjust_cfa_offset -16 __LF .cfi_restore lo __LF .cfi_restore hi
#define CFI_POP1Z(reg) ldp     reg, xzr, [sp], #16 __LF .cfi_adjust_cfa_offset -16 __LF .cfi_restore reg

#define CFI_PUSH2N(lo,hi,size) stp     lo, hi, [sp, #-size]! __LF .cfi_adjust_cfa_offset size __LF .cfi_rel_offset lo, 0 __LF .cfi_rel_offset hi, 8
#define CFI_POP2N(lo,hi,size) ldp     lo, hi, [sp], #(size+0) __LF .cfi_adjust_cfa_offset -size __LF .cfi_restore lo __LF .cfi_restore hi

#define CFI_STACKSAVE2(lo,hi,offset) stp     lo, hi, [sp, #(offset)] __LF .cfi_rel_offset lo, offset __LF .cfi_rel_offset hi, offset+8
#define CFI_STACKSAVE2X(lo,hi,offset,offset8) stp     lo, hi, [sp, #(offset+0)] __LF .cfi_rel_offset lo, offset __LF .cfi_rel_offset hi, offset8
#define CFI_STACKSAVE1Z(reg,offset) stp     reg, xzr, [sp, #(offset+0)] __LF .cfi_rel_offset reg, offset

#define CFI_STACKLOAD2(lo,hi,offset) ldp     lo, hi, [sp, #(offset+0)] __LF .cfi_restore lo __LF .cfi_restore hi
#define CFI_STACKLOAD1Z(reg,offset) ldp     reg, xzr, [sp, #(offset+0)] __LF .cfi_restore reg

#define CFI_INC_SP(offset) add     sp, sp, #(offset+0) __LF .cfi_adjust_cfa_offset -offset
#define CFI_DEC_SP(offset) sub     sp, sp, #(offset+0) __LF .cfi_adjust_cfa_offset offset
