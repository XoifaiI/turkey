use core::cmp::Ordering;

use crate::arch::{Curve25519Ops, Ed25519Comb4x4, NielsSign};
use crate::curve25519::comb::{comb_recode, ext_neg, pt_x, pt_y};
use crate::curve25519::tables::{ED25519_BASE_COMB8X2, ED25519_BASE_NIELS, ED25519_L};

#[derive(Clone, Copy, PartialEq, Eq)]
enum LastCoord {
    Full,
    OmitT,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PointSign {
    Positive,
    Negated,
}

impl PointSign {
    #[inline]
    #[must_use]
    const fn flip(self) -> Self {
        match self {
            Self::Positive => Self::Negated,
            Self::Negated => Self::Positive,
        }
    }
}

struct SplitScalar {
    v0: [u64; 3],
    a_sign: PointSign,
    v1: [u64; 3],
}

#[inline]
fn base_comb8x2_step(
    acc: &mut [u64; 16],
    cs: &[u64; 4],
    sh: u32,
    last: LastCoord,
    ops: &Curve25519Ops,
) {
    for group in 0..2usize {
        let w0 = cs[2 * group];
        let w1 = cs[2 * group + 1];
        let mut idx = (((w0 >> sh) & 1)
            | (((w0 >> (sh + 16)) & 1) << 1)
            | (((w0 >> (sh + 32)) & 1) << 2)
            | (((w0 >> (sh + 48)) & 1) << 3)
            | (((w1 >> sh) & 1) << 4)
            | (((w1 >> (sh + 16)) & 1) << 5)
            | (((w1 >> (sh + 32)) & 1) << 6)) as usize;
        let sign = if ((w1 >> (sh + 48)) & 1) == 0 {
            idx ^= 0x7f;
            NielsSign::Sub
        } else {
            NielsSign::Add
        };
        if last == LastCoord::OmitT && group == 1 {
            ops.pepadd_niels_ext_in_place(acc, &ED25519_BASE_COMB8X2[group][idx], sign);
        } else {
            ops.epadd_niels_in_place(acc, &ED25519_BASE_COMB8X2[group][idx], sign);
        }
    }
}

// Division-free Lehmer half-size scalar split mod L (Pornin, ePrint 2020/454).

#[inline]
#[must_use]
fn u4_bitlen(a: &[u64; 4]) -> usize {
    if a[3] != 0 {
        return 192 + (64 - a[3].leading_zeros() as usize);
    }
    if a[2] != 0 {
        return 128 + (64 - a[2].leading_zeros() as usize);
    }
    if a[1] != 0 {
        return 64 + (64 - a[1].leading_zeros() as usize);
    }
    if a[0] != 0 {
        return 64 - a[0].leading_zeros() as usize;
    }
    0
}

#[inline]
#[must_use]
fn u4_cmp(a: &[u64; 4], b: &[u64; 4]) -> Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    Ordering::Equal
}

#[inline]
#[must_use]
fn u4_shl(b: &[u64; 4], shift: usize) -> [u64; 4] {
    let ws = shift >> 6;
    let bs = (shift & 63) as u32;
    let mut out = [0u64; 4];
    for i in (ws..4).rev() {
        let hi = b[i - ws];
        let lo = if i > ws && bs > 0 {
            b[i - ws - 1] >> (64 - bs)
        } else {
            0
        };
        out[i] = (hi << bs) | lo;
    }
    out
}

#[inline]
fn u4_sub_shl(a: &mut [u64; 4], b: &[u64; 4], shift: usize) {
    let sh = u4_shl(b, shift);
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(sh[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        a[i] = d2;
        borrow = u64::from(b1 | b2);
    }
}

#[inline]
fn u4_add_shl(a: &mut [u64; 4], b: &[u64; 4], shift: usize) {
    let sh = u4_shl(b, shift);
    let mut carry = 0u64;
    for i in 0..4 {
        let (s1, c1) = a[i].overflowing_add(sh[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        a[i] = s2;
        carry = u64::from(c1 | c2);
    }
}

#[inline]
#[must_use]
fn u4_top63(a: &[u64; 4], top_bits: usize) -> u64 {
    let sh = top_bits - 63;
    let ws = sh >> 6;
    let bs = (sh & 63) as u32;
    let lo = if ws < 4 { a[ws] } else { 0 };
    let hi = if ws + 1 < 4 { a[ws + 1] } else { 0 };
    if bs != 0 {
        (lo >> bs) | (hi << (64 - bs))
    } else {
        lo
    }
}

#[inline]
#[must_use]
fn mul64_u31_add(word: u64, c: u64, carry_io: &mut u64) -> u64 {
    let prod = u128::from(word) * u128::from(c) + u128::from(*carry_io);
    *carry_io = (prod >> 64) as u64;
    prod as u64
}

#[inline]
#[must_use]
fn u4_lincomb_sub(c0: u64, a: &[u64; 4], c1: u64, b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let (mut ca, mut cb, mut borrow) = (0u64, 0u64, 0u64);
    for i in 0..4 {
        let la = mul64_u31_add(a[i], c0, &mut ca);
        let lb = mul64_u31_add(b[i], c1, &mut cb);
        let (d1, b1) = la.overflowing_sub(lb);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 | b2);
    }
    out
}

#[inline]
#[must_use]
fn u4_lincomb_add(c0: u64, a: &[u64; 4], c1: u64, b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let (mut ca, mut cb, mut carry) = (0u64, 0u64, 0u64);
    for i in 0..4 {
        let la = mul64_u31_add(a[i], c0, &mut ca);
        let lb = mul64_u31_add(b[i], c1, &mut cb);
        let (s1, x1) = la.overflowing_add(lb);
        let (s2, x2) = s1.overflowing_add(carry);
        out[i] = s2;
        carry = u64::from(x1 | x2);
    }
    out
}

#[inline]
fn u4_euclid_step(a: &mut [u64; 4], b: &[u64; 4], ta: &mut [u64; 4], tb: &[u64; 4]) {
    while u4_cmp(a, b) != Ordering::Less {
        let mut s = u4_bitlen(a) - u4_bitlen(b);
        if s > 0 {
            let sh = u4_shl(b, s);
            if u4_cmp(a, &sh) == Ordering::Less {
                s -= 1;
            }
        }
        u4_sub_shl(a, b, s);
        u4_add_shl(ta, tb, s);
    }
}

// Finds `0 < v1 < 2^125` and `v0 < 2^128` with `[v0](a_sign * A) == [-v1 * k]A (mod L)`.
#[must_use]
fn split_scalar_l(k: &[u64; 4]) -> SplitScalar {
    let mut a = ED25519_L;
    let mut b = *k;
    let mut ta = [0u64; 4];
    let mut tb = [1u64, 0, 0, 0];
    let mut a_sign = PointSign::Negated;

    loop {
        let bl_b = u4_bitlen(&b);
        if bl_b <= 128 {
            break;
        }
        let bl_a = u4_bitlen(&a);

        if bl_a > 128 && (bl_a - bl_b) < 30 {
            let mut r0 = u4_top63(&a, bl_a);
            let mut r1 = u4_top63(&b, bl_a);
            let (mut u0, mut v0, mut u1, mut v1) = (1u64, 0u64, 0u64, 1u64);
            let mut even = true;
            let mut steps = 0usize;
            let exp = bl_a - 63;
            let stop_b = if exp < 128 { 1u64 << (128 - exp) } else { 1 };
            const CAP: u64 = 1u64 << 31;

            while steps < 30 {
                let (dlo, dhi, lo_num, hi_num, bound_v) = if even {
                    if r1 <= u1 + stop_b {
                        break;
                    }
                    (r1 - u1, r1 + v1, r0 - v0, r0 + u0, u1)
                } else {
                    if r1 <= v1 + stop_b {
                        break;
                    }
                    (r1 - v1, r1 + u1, r0 - u0, r0 + v0, v1)
                };

                let q = if r0 - r1 < r1 {
                    if lo_num < dhi || hi_num - dlo >= dlo {
                        break;
                    }
                    1u64
                } else {
                    if lo_num < dhi {
                        break;
                    }
                    let sh = dhi.leading_zeros().saturating_sub(lo_num.leading_zeros());
                    let mut q_acc = 0u64;
                    let mut rem = lo_num;
                    for bit in (0..=sh).rev() {
                        let sub = dhi << bit;
                        if rem >= sub {
                            rem -= sub;
                            q_acc |= 1u64 << bit;
                        }
                    }
                    if q_acc == 0 || q_acc >= CAP || (q_acc + 1) * (bound_v + 1) > CAP {
                        break;
                    }
                    if hi_num - q_acc * dlo >= dlo {
                        break;
                    }
                    q_acc
                };

                let nu = u0 + q * u1;
                let nv = v0 + q * v1;
                if nu >= CAP || nv >= CAP {
                    break;
                }
                let r2 = r0 - q * r1;
                r0 = r1;
                r1 = r2;
                u0 = u1;
                v0 = v1;
                u1 = nu;
                v1 = nv;
                even = !even;
                steps += 1;
            }

            if steps > 0 {
                let (na, nb) = if even {
                    (
                        u4_lincomb_sub(u0, &a, v0, &b),
                        u4_lincomb_sub(v1, &b, u1, &a),
                    )
                } else {
                    a_sign = a_sign.flip();
                    (
                        u4_lincomb_sub(v0, &b, u0, &a),
                        u4_lincomb_sub(u1, &a, v1, &b),
                    )
                };
                let nta = u4_lincomb_add(u0, &ta, v0, &tb);
                let ntb = u4_lincomb_add(u1, &ta, v1, &tb);
                a = na;
                b = nb;
                ta = nta;
                tb = ntb;
                continue;
            }
        }

        u4_euclid_step(&mut a, &b, &mut ta, &tb);
        core::mem::swap(&mut a, &mut b);
        core::mem::swap(&mut ta, &mut tb);
        a_sign = a_sign.flip();
    }

    SplitScalar {
        v0: [b[0], b[1], b[2]],
        a_sign,
        v1: [tb[0], tb[1], tb[2]],
    }
}

#[must_use]
fn scalar_to_wnaf4(naf: &mut [i8; 136], v: &[u64; 3]) -> isize {
    let mut t = *v;
    let mut top = -1isize;
    for (i, slot) in naf.iter_mut().enumerate() {
        if (t[0] & 1) != 0 {
            let mut digit = (t[0] & 15) as i32;
            if digit >= 8 {
                digit -= 16;
                let add = (-digit) as u64;
                let (s0, c0) = t[0].overflowing_add(add);
                let (s1, c1) = t[1].overflowing_add(u64::from(c0));
                t[0] = s0;
                t[1] = s1;
                t[2] = t[2].wrapping_add(u64::from(c1));
            } else {
                t[0] -= digit as u64;
            }
            *slot = digit as i8;
            top = i as isize;
        } else {
            *slot = 0;
        }
        t[0] = (t[0] >> 1) | (t[1] << 63);
        t[1] = (t[1] >> 1) | (t[2] << 63);
        t[2] >>= 1;
    }
    top
}

fn wnaf4_precomp(tbl: &mut [[u64; 16]; 4], xy: &[u64; 8], sign: PointSign, ops: &Curve25519Ops) {
    let x = pt_x(xy);
    let y = pt_y(xy);
    let [p1, p3, p5, p7] = tbl;
    {
        let (chunks, _) = p1.as_chunks_mut::<4>();
        match sign {
            PointSign::Positive => chunks[0] = x,
            PointSign::Negated => ops.neg_p(&mut chunks[0], &x),
        }
        chunks[1] = y;
        chunks[2] = [1, 0, 0, 0];
        let x0 = chunks[0];
        ops.mul_p(&mut chunks[3], &x0, &y);
    }

    let mut p2 = [0u64; 16];
    ops.epdouble(&mut p2, p1);
    ops.epadd(p3, &p2, p1);
    ops.epadd(p5, p3, &p2);
    ops.epadd(p7, p5, &p2);
}

pub(crate) fn verify_comb_double_mul(
    out_proj: &mut [u64; 12],
    comb_neg_a: &Ed25519Comb4x4,
    k: &[u64; 4],
    s: &[u64; 4],
    ops: &Curve25519Ops,
) {
    if let Some(fast) = ops.verify_comb_double_mul_fn {
        fast(
            out_proj,
            comb_neg_a,
            &ED25519_BASE_COMB8X2,
            &ED25519_BASE_NIELS,
            k,
            s,
        );
        return;
    }

    let mut ck = [0u64; 4];
    let mut cs = [0u64; 4];
    comb_recode(&mut ck, k);
    comb_recode(&mut cs, s);

    let mut acc = [0u64; 16];
    acc[4] = 1;
    acc[8] = 1;

    for i in (0..16u32).rev() {
        if i < 15 {
            ops.epdouble_in_place(&mut acc);
        }
        base_comb8x2_step(&mut acc, &cs, i, LastCoord::Full, ops);

        for group in 0..4usize {
            let word = ck[group];
            let mut idx = (((word >> i) & 1)
                | (((word >> (i + 16)) & 1) << 1)
                | (((word >> (i + 32)) & 1) << 2)) as usize;
            let sign = if ((word >> (i + 48)) & 1) == 0 {
                idx ^= 7;
                NielsSign::Sub
            } else {
                NielsSign::Add
            };
            if group == 3 && i > 0 {
                ops.pepadd_niels_ext_in_place(&mut acc, &comb_neg_a.tbl[group][idx], sign);
            } else {
                ops.epadd_niels_in_place(&mut acc, &comb_neg_a.tbl[group][idx], sign);
            }
        }
    }

    if (s[0] & 1) == 0 {
        ops.epadd_niels_in_place(&mut acc, &ED25519_BASE_NIELS, NielsSign::Sub);
    }
    if (k[0] & 1) == 0 {
        ops.pepadd_niels_ext_in_place(&mut acc, &comb_neg_a.base_pt, NielsSign::Sub);
    }

    out_proj.copy_from_slice(&acc[..12]);
}

// Computes `out_proj = [8]([(v1 * s) mod L]B + [v0](a_sign * A) + [v1](-R))`.
pub(crate) fn verify_halfsize(
    out_proj: &mut [u64; 12],
    a_xy: &[u64; 8],
    r_xy: &[u64; 8],
    k: &[u64; 4],
    s: &[u64; 4],
    ops: &Curve25519Ops,
) {
    let split = split_scalar_l(k);
    let zero4 = [0u64; 4];
    let v1_4 = [split.v1[0], split.v1[1], split.v1[2], 0];
    let mut sp = [0u64; 4];
    let mut csp = [0u64; 4];
    ops.madd_n(&mut sp, &v1_4, s, &zero4);
    comb_recode(&mut csp, &sp);

    let mut naf0 = [0i8; 136];
    let mut naf1 = [0i8; 136];
    let top0 = scalar_to_wnaf4(&mut naf0, &split.v0);
    let top1 = scalar_to_wnaf4(&mut naf1, &split.v1);
    let top = top0.max(top1).max(15) as usize;

    let mut tbl_a = [[0u64; 16]; 4];
    let mut tbl_r = [[0u64; 16]; 4];
    wnaf4_precomp(&mut tbl_a, a_xy, split.a_sign, ops);
    wnaf4_precomp(&mut tbl_r, r_xy, PointSign::Negated, ops);

    let mut acc = [0u64; 16];
    acc[4] = 1;
    acc[8] = 1;

    for i in (0..=top).rev() {
        let d0 = naf0[i];
        let d1 = naf1[i];
        let need_add = d0 != 0 || d1 != 0 || i <= 15;
        if i < top {
            if need_add {
                ops.epdouble_in_place(&mut acc);
            } else {
                ops.pdouble_ext_in_place(&mut acc);
                continue;
            }
        }
        if d0 != 0 {
            let idx = usize::from(d0.unsigned_abs() >> 1);
            if d0 < 0 {
                let mut tmp = [0u64; 16];
                ext_neg(&mut tmp, &tbl_a[idx], ops);
                ops.epadd_in_place(&mut acc, &tmp);
            } else {
                ops.epadd_in_place(&mut acc, &tbl_a[idx]);
            }
        }
        if d1 != 0 {
            let idx = usize::from(d1.unsigned_abs() >> 1);
            if d1 < 0 {
                let mut tmp = [0u64; 16];
                ext_neg(&mut tmp, &tbl_r[idx], ops);
                ops.epadd_in_place(&mut acc, &tmp);
            } else {
                ops.epadd_in_place(&mut acc, &tbl_r[idx]);
            }
        }
        if i <= 15 {
            let last = if i > 0 {
                LastCoord::OmitT
            } else {
                LastCoord::Full
            };
            base_comb8x2_step(&mut acc, &csp, i as u32, last, ops);
        }
    }

    if (sp[0] & 1) == 0 {
        ops.pepadd_niels_ext_in_place(&mut acc, &ED25519_BASE_NIELS, NielsSign::Sub);
    }
    ops.pdouble_ext_in_place(&mut acc);
    ops.pdouble_ext_in_place(&mut acc);
    ops.pdouble_ext_in_place(&mut acc);

    out_proj.copy_from_slice(&acc[..12]);
}
