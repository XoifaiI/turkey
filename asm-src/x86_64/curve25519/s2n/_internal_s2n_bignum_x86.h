/*
 * _internal_s2n_bignum_x86.h - Assembler macro header for unmodified vendored
 * awslabs/s2n-bignum x86-64 Curve25519/Ed25519 kernels.
 *
 * Adapted from awslabs/s2n-bignum (Apache-2.0 OR ISC OR MIT-0):
 *   - Prefixes exported globals to turkey_s2n_* to prevent symbol collisions.
 *   - Omits ELF-only .type/.size/.hidden directives on Windows COFF (_WIN32).
 */

#define bignum_add_p25519           turkey_s2n_bignum_add_p25519
#define bignum_inv_p25519           turkey_s2n_bignum_inv_p25519
#define bignum_madd_n25519          turkey_s2n_bignum_madd_n25519
#define bignum_mod_n25519           turkey_s2n_bignum_mod_n25519
#define bignum_mul_p25519           turkey_s2n_bignum_mul_p25519
#define bignum_neg_p25519           turkey_s2n_bignum_neg_p25519
#define bignum_sub_p25519           turkey_s2n_bignum_sub_p25519
#define curve25519_x25519           turkey_s2n_curve25519_x25519
#define curve25519_x25519_byte      turkey_s2n_curve25519_x25519_byte
#define edwards25519_decode         turkey_s2n_edwards25519_decode
#define edwards25519_encode         turkey_s2n_edwards25519_encode
#define edwards25519_epadd          turkey_s2n_edwards25519_epadd
#define edwards25519_epdouble       turkey_s2n_edwards25519_epdouble
#define edwards25519_pdouble        turkey_s2n_edwards25519_pdouble
#define edwards25519_pepadd         turkey_s2n_edwards25519_pepadd
#define edwards25519_scalarmulbase  turkey_s2n_edwards25519_scalarmulbase
#define edwards25519_scalarmulbase_constant turkey_s2n_edwards25519_scalarmulbase_constant
#define edwards25519_scalarmuldouble turkey_s2n_edwards25519_scalarmuldouble

#ifdef __APPLE__
#   define S2N_BN_SYMBOL_CAT(NAME) _##NAME
#   define S2N_BN_SYMBOL(NAME) S2N_BN_SYMBOL_CAT(NAME)
#else
#   define S2N_BN_SYMBOL(name) name
#endif

#define S2N_BN_SYM_VISIBILITY_DIRECTIVE(name) .globl S2N_BN_SYMBOL(name)

#ifdef S2N_BN_HIDE_SYMBOLS
#   ifdef __APPLE__
#      define S2N_BN_SYM_PRIVACY_DIRECTIVE(name) .private_extern S2N_BN_SYMBOL(name)
#   elif defined(_WIN32)
#      define S2N_BN_SYM_PRIVACY_DIRECTIVE(name)
#   else
#      define S2N_BN_SYM_PRIVACY_DIRECTIVE(name) .hidden S2N_BN_SYMBOL(name)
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
#   if defined(_CET_ENDBR)
#     error "NO_IBT configured while _CET_ENDBR is already defined."
#   endif
#   define _CET_ENDBR
#elif defined(__CET__)
#   include <cet.h>
#elif !defined(_CET_ENDBR)
#   define _CET_ENDBR .byte 0xf3,0x0f,0x1e,0xfa
#   if defined(__ELF__)
        .section .note.gnu.property,"a"
        .p2align 3
        .long 4, 16, 5
        .asciz "GNU"
        .p2align 3
        .long 0xc0000002, 4, 3
        .p2align 3
        .text
#   endif
#endif

#define CFI_START .cfi_startproc
#define CFI_RET ret ; .cfi_endproc
#define CFI_CALL(target) call target
#define CFI_PUSH(reg) push reg ; .cfi_adjust_cfa_offset 8 ; .cfi_rel_offset reg, 0
#define CFI_POP(reg) pop reg ; .cfi_adjust_cfa_offset -8 ; .cfi_restore reg
#define CFI_INC_RSP(offset) add rsp, offset ; .cfi_adjust_cfa_offset -offset
#define CFI_DEC_RSP(offset) sub rsp, offset ; .cfi_adjust_cfa_offset offset
#define CFI_STACKSAVE(reg,offset) mov [rsp+(offset)], reg ; .cfi_rel_offset reg, offset
#define CFI_STACKLOAD(reg,offset) mov reg, [rsp+(offset)] ; .cfi_restore reg
#define CFI_STACKSAVEU(reg,offset) movups [rsp+(offset)], reg ; .cfi_rel_offset reg, offset
#define CFI_STACKLOADU(reg,offset) movups reg, [rsp+(offset)] ; .cfi_restore reg
