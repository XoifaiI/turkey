pub(crate) use crate::arch::NielsSign;
use crate::arch::{Curve25519Ops, Ed25519Comb4x4, Ed25519Niels};
use crate::ct::{bit_to_mask_u64, select_u64, value_barrier_u64, zeroize_words};
#[cfg(target_arch = "x86_64")]
use crate::curve25519::tables::ED25519_BASE_COMB4X4;
use crate::curve25519::tables::{ED25519_2D, ED25519_L, ED25519_SMALL_ORDER_Y};
pub(crate) use crate::{load_le64, store_le64};

pub(crate) type FieldElem = [u64; 4];

#[inline]
#[must_use]
fn y_is_small_order(y: &FieldElem) -> bool {
    for so in &ED25519_SMALL_ORDER_Y {
        let diff = (y[0] ^ so[0]) | (y[1] ^ so[1]) | (y[2] ^ so[2]) | (y[3] ^ so[3]);
        if diff == 0 {
            return true;
        }
    }
    false
}

#[inline]
fn proj_to_affine(res: &mut [u64; 8], proj: &[u64; 12], ops: &Curve25519Ops) {
    let mut zinv = [0u64; 4];
    ops.inv_p(&mut zinv, &pt_z(proj));
    let (chunks, _) = res.as_chunks_mut::<4>();
    ops.mul_p(&mut chunks[0], &pt_x(proj), &zinv);
    ops.mul_p(&mut chunks[1], &pt_y(proj), &zinv);
}

// Replaces `t < L` by `L - t` if `t >= 2^251` and returns `1` if flipped.
#[inline]
#[must_use]
fn scalar_fold_sign(t: &mut [u64; 4]) -> u32 {
    let flip = ((t[3] >> 59) | (t[3] >> 60)) as u32 & 1;
    let flip_mask = bit_to_mask_u64(u64::from(flip));
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = ED25519_L[i].overflowing_sub(t[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        t[i] = select_u64(flip_mask, d2, t[i]);
        borrow = u64::from(b1 | b2);
    }
    flip
}

#[inline]
#[must_use]
fn scalar_digit4(t: &[u64; 4], i: usize, carry: &mut u32) -> u32 {
    let digit = ((t[i / 16] >> (4 * (i % 16))) as u32 & 15) + *carry;
    *carry = 8u32.wrapping_sub(digit) >> 31;
    let neg_mask = 0u32.wrapping_sub(value_barrier_u64(u64::from(*carry)) as u32);
    (digit ^ neg_mask).wrapping_add(neg_mask & 17)
}

#[inline]
fn write_niels_words(dst: &mut [u64; 12], n: &Ed25519Niels) {
    dst[0..4].copy_from_slice(&n.ypx);
    dst[4..8].copy_from_slice(&n.ymx);
    dst[8..12].copy_from_slice(&n.xy2d);
}

#[cfg(target_arch = "x86_64")]
#[inline]
#[must_use]
fn niels_add_efgh(
    p1: &[u64; 16],
    n2: &Ed25519Niels,
    sign: NielsSign,
    ops: &Curve25519Ops,
) -> (FieldElem, FieldElem, FieldElem, FieldElem) {
    let p1x = pt_x(p1);
    let p1y = pt_y(p1);
    let p1z = pt_z(p1);
    let p1t = pt_t(p1);

    let mut ymx1 = [0u64; 4];
    let mut ypx1 = [0u64; 4];
    let mut a = [0u64; 4];
    let mut b = [0u64; 4];
    let mut c = [0u64; 4];
    let mut d = [0u64; 4];
    let mut e = [0u64; 4];
    let mut f = [0u64; 4];
    let mut g = [0u64; 4];
    let mut h = [0u64; 4];

    ops.sub_p(&mut ymx1, &p1y, &p1x);
    ops.add_p(&mut ypx1, &p1y, &p1x);
    match sign {
        NielsSign::Sub => {
            ops.mul_p(&mut a, &ymx1, &n2.ypx);
            ops.mul_p(&mut b, &ypx1, &n2.ymx);
        }
        NielsSign::Add => {
            ops.mul_p(&mut a, &ymx1, &n2.ymx);
            ops.mul_p(&mut b, &ypx1, &n2.ypx);
        }
    }
    ops.mul_p(&mut c, &p1t, &n2.xy2d);
    ops.add_p(&mut d, &p1z, &p1z);

    ops.sub_p(&mut e, &b, &a);
    ops.add_p(&mut h, &b, &a);
    match sign {
        NielsSign::Sub => {
            ops.add_p(&mut f, &d, &c);
            ops.sub_p(&mut g, &d, &c);
        }
        NielsSign::Add => {
            ops.sub_p(&mut f, &d, &c);
            ops.add_p(&mut g, &d, &c);
        }
    }
    (e, f, g, h)
}

#[inline]
pub(crate) fn load_clamped(scalar: &mut [u64; 4], bytes: &[u8; 32]) {
    scalar[0] = load_le64(&bytes[0..8]) & !7u64;
    scalar[1] = load_le64(&bytes[8..16]);
    scalar[2] = load_le64(&bytes[16..24]);
    scalar[3] = (load_le64(&bytes[24..32]) & 0x7fff_ffff_ffff_ffff) | 0x4000_0000_0000_0000;
}

#[inline]
#[must_use]
pub(crate) fn unpack_u255_words(enc: &[u8; 32]) -> FieldElem {
    [
        load_le64(&enc[0..8]),
        load_le64(&enc[8..16]),
        load_le64(&enc[16..24]),
        load_le64(&enc[24..32]) & 0x7fff_ffff_ffff_ffff,
    ]
}

#[inline]
#[must_use]
pub(crate) fn is_canonical_p(y: &FieldElem) -> bool {
    !(y[3] == 0x7fff_ffff_ffff_ffff
        && y[2] == 0xffff_ffff_ffff_ffff
        && y[1] == 0xffff_ffff_ffff_ffff
        && y[0] >= 0xffff_ffff_ffff_ffed)
}

#[inline]
#[must_use]
pub(crate) fn decode_canonical_non_small_order_y(enc: &[u8; 32]) -> Option<FieldElem> {
    let y = unpack_u255_words(enc);
    if is_canonical_p(&y) && !y_is_small_order(&y) {
        Some(y)
    } else {
        None
    }
}

#[inline]
#[must_use]
pub(crate) fn proj_is_identity(proj: &[u64]) -> bool {
    let z_nz = proj[8] | proj[9] | proj[10] | proj[11];
    let diff_x = proj[0] | proj[1] | proj[2] | proj[3];
    let diff_yz =
        (proj[4] ^ proj[8]) | (proj[5] ^ proj[9]) | (proj[6] ^ proj[10]) | (proj[7] ^ proj[11]);
    z_nz != 0 && diff_x == 0 && diff_yz == 0
}

#[inline]
#[must_use]
pub(crate) fn pt_x(p: &[u64]) -> FieldElem {
    [p[0], p[1], p[2], p[3]]
}

#[inline]
#[must_use]
pub(crate) fn pt_y(p: &[u64]) -> FieldElem {
    [p[4], p[5], p[6], p[7]]
}

#[inline]
#[must_use]
pub(crate) fn pt_z(p: &[u64]) -> FieldElem {
    [p[8], p[9], p[10], p[11]]
}

#[inline]
#[must_use]
pub(crate) fn pt_t(p: &[u64]) -> FieldElem {
    [p[12], p[13], p[14], p[15]]
}

#[inline]
#[must_use]
pub(crate) fn pack_affine(x: &FieldElem, y: &FieldElem) -> [u64; 8] {
    [x[0], x[1], x[2], x[3], y[0], y[1], y[2], y[3]]
}

#[inline]
#[must_use]
pub(crate) fn affine_neg(xy: &[u64; 8], ops: &Curve25519Ops) -> [u64; 8] {
    let mut out = *xy;
    let (chunks, _) = out.as_chunks_mut::<4>();
    ops.neg_p(&mut chunks[0], &pt_x(xy));
    out
}

#[inline]
#[must_use]
pub(crate) fn proj_to_ext(proj: &[u64; 12], ops: &Curve25519Ops) -> [u64; 16] {
    let px = pt_x(proj);
    let py = pt_y(proj);
    let pz = pt_z(proj);
    let mut out = [0u64; 16];
    let (chunks, _) = out.as_chunks_mut::<4>();
    ops.mul_p(&mut chunks[0], &px, &pz);
    ops.mul_p(&mut chunks[1], &py, &pz);
    ops.mul_p(&mut chunks[2], &pz, &pz);
    ops.mul_p(&mut chunks[3], &px, &py);
    out
}

#[inline]
pub(crate) fn ext_neg(out: &mut [u64; 16], inp: &[u64; 16], ops: &Curve25519Ops) {
    let (chunks, _) = out.as_chunks_mut::<4>();
    ops.neg_p(&mut chunks[0], &pt_x(inp));
    chunks[1] = pt_y(inp);
    chunks[2] = pt_z(inp);
    ops.neg_p(&mut chunks[3], &pt_t(inp));
}

pub(crate) fn niels_from_affine(out: &mut Ed25519Niels, xy: &[u64; 8], ops: &Curve25519Ops) {
    let x = pt_x(xy);
    let y = pt_y(xy);
    let mut t = [0u64; 4];
    ops.add_p(&mut out.ypx, &y, &x);
    ops.sub_p(&mut out.ymx, &y, &x);
    ops.mul_p(&mut t, &x, &y);
    ops.mul_p(&mut out.xy2d, &t, &ED25519_2D);
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn epadd_niels(
    p1: &mut [u64; 16],
    n2: &Ed25519Niels,
    sign: NielsSign,
    ops: &Curve25519Ops,
) {
    let (e, f, g, h) = niels_add_efgh(p1, n2, sign, ops);
    let (chunks, _) = p1.as_chunks_mut::<4>();
    ops.mul_p(&mut chunks[0], &e, &f);
    ops.mul_p(&mut chunks[1], &g, &h);
    ops.mul_p(&mut chunks[2], &f, &g);
    ops.mul_p(&mut chunks[3], &e, &h);
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn pepadd_niels(
    p3: &mut [u64; 12],
    p1: &[u64; 16],
    n2: &Ed25519Niels,
    sign: NielsSign,
    ops: &Curve25519Ops,
) {
    let (e, f, g, h) = niels_add_efgh(p1, n2, sign, ops);
    let (chunks, _) = p3.as_chunks_mut::<4>();
    ops.mul_p(&mut chunks[0], &e, &f);
    ops.mul_p(&mut chunks[1], &g, &h);
    ops.mul_p(&mut chunks[2], &f, &g);
}

pub(crate) fn comb4x4_build(comb: &mut Ed25519Comb4x4, xy: &[u64; 8], ops: &Curve25519Ops) {
    niels_from_affine(&mut comb.base_pt, xy, ops);

    let mut pts = [[0u64; 16]; 32];
    let mut cur = [0u64; 16];
    cur[0..8].copy_from_slice(xy);
    cur[8] = 1;
    let mut cur_t = [0u64; 4];
    ops.mul_p(&mut cur_t, &pt_x(&cur), &pt_y(&cur));
    cur[12..16].copy_from_slice(&cur_t);

    for group in 0..4usize {
        let mut teeth = [[0u64; 16]; 4];
        for (j, tooth) in teeth.iter_mut().enumerate() {
            *tooth = cur;
            if !(group == 3 && j == 3) {
                for _ in 0..15 {
                    ops.pdouble_ext_in_place(&mut cur);
                }
                ops.epdouble_in_place(&mut cur);
            }
        }

        let mut neg_t2 = [0u64; 16];
        let mut neg_t0 = [0u64; 16];
        let mut p_pos = [0u64; 16];
        let mut p_neg = [0u64; 16];
        let mut q_pp = [0u64; 16];
        let mut q_nn = [0u64; 16];
        let mut q_pn = [0u64; 16];
        let mut q_np = [0u64; 16];

        ext_neg(&mut neg_t2, &teeth[2], ops);
        ext_neg(&mut neg_t0, &teeth[0], ops);
        ops.epadd(&mut p_pos, &teeth[3], &teeth[2]);
        ops.epadd(&mut p_neg, &teeth[3], &neg_t2);
        ops.epadd(&mut q_pp, &teeth[1], &teeth[0]);
        ops.epadd(&mut q_pn, &teeth[1], &neg_t0);
        ext_neg(&mut q_nn, &q_pp, ops);
        ext_neg(&mut q_np, &q_pn, ops);

        let base = group * 8;
        ops.epadd(&mut pts[base], &p_neg, &q_nn);
        ops.epadd(&mut pts[base + 1], &p_neg, &q_np);
        ops.epadd(&mut pts[base + 2], &p_neg, &q_pn);
        ops.epadd(&mut pts[base + 3], &p_neg, &q_pp);
        ops.epadd(&mut pts[base + 4], &p_pos, &q_nn);
        ops.epadd(&mut pts[base + 5], &p_pos, &q_np);
        ops.epadd(&mut pts[base + 6], &p_pos, &q_pn);
        ops.epadd(&mut pts[base + 7], &p_pos, &q_pp);
    }

    let mut prod = [[0u64; 4]; 32];
    prod[0] = pt_z(&pts[0]);
    for i in 1..32 {
        let prev = prod[i - 1];
        ops.mul_p(&mut prod[i], &prev, &pt_z(&pts[i]));
    }
    let mut acc_inv = [0u64; 4];
    ops.inv_p(&mut acc_inv, &prod[31]);

    for i in (1..32).rev() {
        let mut zi = [0u64; 4];
        let mut ax = [0u64; 4];
        let mut ay = [0u64; 4];
        ops.mul_p(&mut zi, &acc_inv, &prod[i - 1]);
        let cur_inv = acc_inv;
        ops.mul_p(&mut acc_inv, &cur_inv, &pt_z(&pts[i]));
        ops.mul_p(&mut ax, &pt_x(&pts[i]), &zi);
        ops.mul_p(&mut ay, &pt_y(&pts[i]), &zi);
        let axy = pack_affine(&ax, &ay);
        niels_from_affine(&mut comb.tbl[i >> 3][i & 7], &axy, ops);
    }
    {
        let mut ax = [0u64; 4];
        let mut ay = [0u64; 4];
        ops.mul_p(&mut ax, &pt_x(&pts[0]), &acc_inv);
        ops.mul_p(&mut ay, &pt_y(&pts[0]), &acc_inv);
        let axy = pack_affine(&ax, &ay);
        niels_from_affine(&mut comb.tbl[0][0], &axy, ops);
    }
}

// Signed comb digits of `scalar | 1`: bit 1 means `+1`, bit 0 means `-1`.
#[inline]
pub(crate) fn comb_recode(recoded: &mut [u64; 4], scalar: &[u64; 4]) {
    recoded[0] = (scalar[0] >> 1) | (scalar[1] << 63);
    recoded[1] = (scalar[1] >> 1) | (scalar[2] << 63);
    recoded[2] = (scalar[2] >> 1) | (scalar[3] << 63);
    recoded[3] = (scalar[3] >> 1) | (1u64 << 63);
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn comb4x4_mul_ct(
    out_proj: &mut [u64; 12],
    comb: &Ed25519Comb4x4,
    scalar: &[u64; 4],
    ops: &Curve25519Ops,
) {
    let is_even = (scalar[0] & 1) ^ 1;
    let mut recoded = [0u64; 4];
    comb_recode(&mut recoded, scalar);

    let mut acc = [0u64; 16];
    acc[4] = 1;
    acc[8] = 1;
    let mut sel = Ed25519Niels::default();
    let mut scratch = [0u64; 4];

    for i in (0..16u32).rev() {
        if i < 15 {
            ops.epdouble_in_place(&mut acc);
        }
        for group in 0..4usize {
            let word = recoded[group];
            let b0 = ((word >> i) & 1) as u32;
            let b1 = ((word >> (i + 16)) & 1) as u32;
            let b2 = ((word >> (i + 32)) & 1) as u32;
            let b3 = ((word >> (i + 48)) & 1) as u32;
            let neg = b3 ^ 1;
            let neg_mask3 = 0u32.wrapping_sub(value_barrier_u64(u64::from(neg)) as u32);
            let idx = ((b2 << 2) | (b1 << 1) | b0) ^ (neg_mask3 & 7);

            ops.niels_select_ct_entries(&mut sel, &comb.tbl[group], idx, neg, &mut scratch);
            if group == 3 && i > 0 {
                ops.pepadd_niels_ext_in_place(&mut acc, &sel, NielsSign::Add);
            } else {
                ops.epadd_niels_in_place(&mut acc, &sel, NielsSign::Add);
            }
        }
    }

    let mut adj = [0u64; 12];
    ops.pepadd_niels(&mut adj, &acc, &comb.base_pt, NielsSign::Sub);
    let even_mask = bit_to_mask_u64(is_even);
    for w in 0..12 {
        out_proj[w] = select_u64(even_mask, adj[w], acc[w]);
    }
    zeroize_words(&mut recoded);
    zeroize_words(&mut acc);
    zeroize_words(&mut adj);
    zeroize_words(core::slice::from_mut(&mut sel));
    zeroize_words(&mut scratch);
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn scalarmulbase_proj_comb(
    out_proj: &mut [u64; 12],
    scalar: &[u64; 4],
    ops: &Curve25519Ops,
) {
    ops.comb4x4_mul_ct(out_proj, &ED25519_BASE_COMB4X4, scalar);
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn scalarmulbase_comb(res: &mut [u64; 8], scalar: &[u64; 4], ops: &Curve25519Ops) {
    let mut proj = [0u64; 12];
    scalarmulbase_proj_comb(&mut proj, scalar, ops);
    proj_to_affine(res, &proj, ops);
    zeroize_words(&mut proj);
}

pub(crate) fn scalarmulbase_proj_s2n(
    out_proj: &mut [u64; 12],
    scalar: &[u64; 4],
    ops: &Curve25519Ops,
) {
    let mut t = [0u64; 4];
    ops.mod_n(&mut t, scalar);
    let flip = scalar_fold_sign(&mut t);

    let mut acc = [0u64; 16];
    acc[4] = 1;
    acc[8] = 1;
    let mut sel = Ed25519Niels::default();
    let mut sel_words = [0u64; 12];
    let mut scratch = [0u64; 4];
    let mut carry = 0u32;
    let base_tbl = ops.s2n_base_table();

    for i in 0..63usize {
        let mag = scalar_digit4(&t, i, &mut carry);
        let off = (2 + 8 * i) * 96;
        ops.niels_select_ct(
            &mut sel,
            &base_tbl[off..off + 8 * 96],
            mag.wrapping_sub(1),
            carry ^ flip,
            &mut scratch,
        );
        let is_zero = u64::from(mag.wrapping_sub(1) >> 31);
        sel.ypx[0] |= is_zero;
        sel.ymx[0] |= is_zero;
        write_niels_words(&mut sel_words, &sel);
        ops.pepadd_in_place(&mut acc, &sel_words);
    }
    out_proj.copy_from_slice(&acc[..12]);
    zeroize_words(&mut t);
    zeroize_words(&mut acc);
    zeroize_words(core::slice::from_mut(&mut sel));
    zeroize_words(&mut sel_words);
    zeroize_words(&mut scratch);
}

// Offset base-table walk starting at `2^251 * B` so no operand is ever the identity `(0, 1)`,
// avoiding operand-size-dependent MUL timing on ARM cores without FEAT_DIT (e.g. Cortex-A55).
#[cfg(target_arch = "aarch64")]
pub(crate) fn scalarmulbase_proj_offset(
    out_proj: &mut [u64; 12],
    scalar: &[u64; 4],
    ops: &Curve25519Ops,
) {
    let mut t = [0u64; 4];
    ops.mod_n(&mut t, scalar);

    t[3] = t[3].wrapping_sub(1u64 << 59);
    let l_mask = bit_to_mask_u64(t[3] >> 63);
    let mut add_carry = 0u64;
    for i in 0..4 {
        let (s1, c1) = t[i].overflowing_add(ED25519_L[i] & l_mask);
        let (s2, c2) = s1.overflowing_add(add_carry);
        t[i] = s2;
        add_carry = u64::from(c1 | c2);
    }
    let flip = scalar_fold_sign(&mut t);

    let base_tbl = ops.s2n_base_table();
    let start = &base_tbl[96..192];
    let mut acc = [0u64; 16];
    for i in 0..8 {
        acc[i] = load_le64(&start[8 * i..]);
    }
    acc[8] = 1;
    for i in 0..4 {
        acc[12 + i] = load_le64(&start[64 + 8 * i..]);
    }

    let mut next = [0u64; 16];
    let mut sel = Ed25519Niels::default();
    let mut sel_words = [0u64; 12];
    let mut scratch = [0u64; 4];
    let mut carry = 0u32;

    for i in 0..63usize {
        let mag = scalar_digit4(&t, i, &mut carry);
        let is_zero = mag.wrapping_sub(1) >> 31;
        let off = (2 + 8 * i) * 96;
        ops.niels_select_ct(
            &mut sel,
            &base_tbl[off..off + 8 * 96],
            mag.wrapping_sub(1).wrapping_add(is_zero),
            carry ^ flip,
            &mut scratch,
        );
        write_niels_words(&mut sel_words, &sel);
        ops.pepadd(&mut next, &acc, &sel_words);
        let keep_mask = bit_to_mask_u64(u64::from(is_zero));
        for w in 0..16 {
            acc[w] = select_u64(keep_mask, acc[w], next[w]);
        }
    }
    out_proj.copy_from_slice(&acc[..12]);
    zeroize_words(&mut t);
    zeroize_words(&mut acc);
    zeroize_words(&mut next);
    zeroize_words(core::slice::from_mut(&mut sel));
    zeroize_words(&mut sel_words);
    zeroize_words(&mut scratch);
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn scalarmulbase_offset(res: &mut [u64; 8], scalar: &[u64; 4], ops: &Curve25519Ops) {
    let mut proj = [0u64; 12];
    scalarmulbase_proj_offset(&mut proj, scalar, ops);
    proj_to_affine(res, &proj, ops);
    zeroize_words(&mut proj);
}
