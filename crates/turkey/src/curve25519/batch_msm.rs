use crate::arch::{Curve25519Ops, ED25519_BATCH_CHUNK, Ed25519Niels};
use crate::curve25519::comb::{NielsSign, affine_neg, niels_from_affine};

pub(super) struct BatchEntries<'a> {
    pub(super) neg_a: &'a mut [Ed25519Niels],
    pub(super) neg_r: &'a mut [Ed25519Niels],
    pub(super) z: &'a mut [[u64; 4]],
    pub(super) s: &'a mut [[u64; 4]],
    pub(super) k: &'a mut [[u64; 4]],
    pub(super) zk: &'a mut [[u64; 4]],
    pub(super) a_xy: &'a mut [[u64; 8]],
    pub(super) orig_idx: &'a mut [usize],
}

pub(super) struct BatchScratch<'a> {
    pub(super) buckets: &'a mut [[u64; 16]],
    pub(super) uniq_a_idx: &'a mut [usize],
    pub(super) uniq_a_zk: &'a mut [[u64; 4]],
    pub(super) a_digits: &'a mut [[i8; 52]],
    pub(super) z_digits: &'a mut [[i8; 26]],
}

struct RunningSum(Option<[u64; 16]>);

struct MsmSlice<'a, 'b> {
    entries: &'a BatchEntries<'b>,
    start: usize,
    count: usize,
    ops: &'a Curve25519Ops,
}

// Initializes an extended point `(+-4x, 4y, 4, +-4xy)` from affine-Niels in 1 field mul.
fn ext_from_niels(out: &mut [u64; 16], niels: &Ed25519Niels, sign: NielsSign, ops: &Curve25519Ops) {
    let mut dx = [0u64; 4];
    let mut sy = [0u64; 4];
    let mut x4 = [0u64; 4];
    let mut t4 = [0u64; 4];
    ops.sub_p(&mut dx, &niels.ypx, &niels.ymx);
    ops.add_p(&mut sy, &niels.ypx, &niels.ymx);
    ops.add_p(&mut x4, &dx, &dx);
    ops.mul_p(&mut t4, &dx, &sy);

    let (chunks, _) = out.as_chunks_mut::<4>();
    ops.add_p(&mut chunks[1], &sy, &sy);
    chunks[2] = [4, 0, 0, 0];
    match sign {
        NielsSign::Sub => {
            ops.neg_p(&mut chunks[0], &x4);
            ops.neg_p(&mut chunks[3], &t4);
        }
        NielsSign::Add => {
            chunks[0] = x4;
            chunks[3] = t4;
        }
    }
}

fn scalar_to_signed5(digits: &mut [i8], s: &[u64; 4]) {
    let mut carry = 0u64;
    for (win, slot) in digits.iter_mut().enumerate() {
        let bit = win * 5;
        let word = bit >> 6;
        let shift = (bit & 63) as u32;
        let mut val = if word < 4 { s[word] >> shift } else { 0 };
        if shift > 59 && word + 1 < 4 {
            val |= s[word + 1] << (64 - shift);
        }
        val = (val & 31) + carry;
        if val >= 16 {
            *slot = (val as i32 - 32) as i8;
            carry = 1;
        } else {
            *slot = val as i8;
            carry = 0;
        }
    }
}

#[inline]
fn bucket_add(
    buckets: &mut [[u64; 16]],
    used_mask: &mut u32,
    point: &Ed25519Niels,
    digit: i8,
    ops: &Curve25519Ops,
) {
    if digit == 0 {
        return;
    }
    let sign = if digit < 0 {
        NielsSign::Sub
    } else {
        NielsSign::Add
    };
    let bucket = usize::from(digit.unsigned_abs());
    let bit = 1u32 << bucket;
    if (*used_mask & bit) == 0 {
        ext_from_niels(&mut buckets[bucket], point, sign, ops);
        *used_mask |= bit;
    } else {
        ops.epadd_niels_in_place(&mut buckets[bucket], point, sign);
    }
}

impl RunningSum {
    #[must_use]
    const fn empty() -> Self {
        Self(None)
    }

    #[inline]
    fn add(&mut self, pt: &[u64; 16], ops: &Curve25519Ops) {
        match &mut self.0 {
            Some(acc) => ops.epadd_in_place(acc, pt),
            None => self.0 = Some(*pt),
        }
    }

    #[inline]
    fn next_window(&mut self, ops: &Curve25519Ops) {
        let Some(acc) = &mut self.0 else {
            return;
        };
        ops.pdouble_ext_in_place(acc);
        ops.pdouble_ext_in_place(acc);
        ops.pdouble_ext_in_place(acc);
        ops.pdouble_ext_in_place(acc);
        ops.epdouble_in_place(acc);
    }
}

impl MsmSlice<'_, '_> {
    fn prepare(&self, sum_s: &mut [u64; 4], scratch: &mut BatchScratch<'_>) -> usize {
        const ONE4: [u64; 4] = [1, 0, 0, 0];
        let mut n_uniq = 0usize;
        *sum_s = [0u64; 4];

        for off in 0..self.count {
            let i = self.start + off;
            self.ops
                .madd_n_in_place(sum_s, &self.entries.z[i], &self.entries.s[i]);
            scalar_to_signed5(&mut scratch.z_digits[off], &self.entries.z[i]);

            let mut found = n_uniq;
            for u in 0..n_uniq {
                if self.entries.a_xy[scratch.uniq_a_idx[u]] == self.entries.a_xy[i] {
                    found = u;
                    break;
                }
            }
            if found == n_uniq {
                scratch.uniq_a_idx[n_uniq] = i;
                scratch.uniq_a_zk[n_uniq] = self.entries.zk[i];
                n_uniq += 1;
            } else {
                self.ops
                    .madd_n_in_place(&mut scratch.uniq_a_zk[found], &ONE4, &self.entries.zk[i]);
            }
        }

        for u in 0..n_uniq {
            scalar_to_signed5(&mut scratch.a_digits[u], &scratch.uniq_a_zk[u]);
        }
        n_uniq
    }

    fn run_simd(
        &self,
        total: &mut RunningSum,
        n_uniq: usize,
        scratch: &BatchScratch<'_>,
        pippenger_scratch: &mut [u8],
    ) {
        let Some(win8) = self.ops.ed25519_pippenger_win8_fn else {
            return;
        };
        let dummy = &self.entries.neg_a[self.start];
        let mut a_ptrs = [dummy; ED25519_BATCH_CHUNK];
        let mut r_ptrs = [dummy; ED25519_BATCH_CHUNK];
        for u in 0..n_uniq {
            a_ptrs[u] = &self.entries.neg_a[scratch.uniq_a_idx[u]];
        }
        for off in 0..self.count {
            r_ptrs[off] = &self.entries.neg_r[self.start + off];
        }

        // 52 windows in descending groups of up to 8: [48..51], [40..47], ..., [0..7].
        for group in (0..7usize).rev() {
            let wbase = group * 8;
            let n_wins = if group == 6 { 4 } else { 8 };
            let mut win_sums = [[0u64; 16]; 8];
            let mut win_has = [0u8; 8];
            win8(
                &mut win_sums,
                &mut win_has,
                wbase,
                n_wins,
                &a_ptrs[..n_uniq],
                &scratch.a_digits[..n_uniq],
                &r_ptrs[..self.count],
                &scratch.z_digits[..self.count],
                pippenger_scratch,
            );
            for lane in (0..n_wins).rev() {
                total.next_window(self.ops);
                if win_has[lane] != 0 {
                    total.add(&win_sums[lane], self.ops);
                }
            }
        }
    }

    fn run_scalar(&self, total: &mut RunningSum, n_uniq: usize, scratch: &mut BatchScratch<'_>) {
        for win in (0..52usize).rev() {
            total.next_window(self.ops);
            let mut used_mask = 0u32;
            for u in 0..n_uniq {
                let digit = scratch.a_digits[u][win];
                let pt = &self.entries.neg_a[scratch.uniq_a_idx[u]];
                bucket_add(scratch.buckets, &mut used_mask, pt, digit, self.ops);
            }
            if win < 26 {
                for off in 0..self.count {
                    let digit = scratch.z_digits[off][win];
                    bucket_add(
                        scratch.buckets,
                        &mut used_mask,
                        &self.entries.neg_r[self.start + off],
                        digit,
                        self.ops,
                    );
                }
            }

            let mut running = RunningSum::empty();
            let mut win_sum = RunningSum::empty();
            for b in (1..=16usize).rev() {
                if (used_mask & (1u32 << b)) != 0 {
                    running.add(&scratch.buckets[b], self.ops);
                }
                if let Some(pt) = &running.0 {
                    win_sum.add(pt, self.ops);
                }
            }
            if let Some(pt) = &win_sum.0 {
                total.add(pt, self.ops);
            }
        }
    }
}

pub(super) fn affine_to_neg_niels(out: &mut Ed25519Niels, xy: &[u64; 8], ops: &Curve25519Ops) {
    let neg_xy = affine_neg(xy, ops);
    niels_from_affine(out, &neg_xy, ops);
}

#[must_use]
pub(super) fn pippenger_compute_error(
    entries: &BatchEntries<'_>,
    start: usize,
    count: usize,
    ops: &Curve25519Ops,
    scratch: &mut BatchScratch<'_>,
    pippenger_scratch: Option<&mut [u8]>,
) -> [u64; 16] {
    if count == 0 {
        let mut id = [0u64; 16];
        id[4] = 1;
        id[8] = 1;
        return id;
    }

    let slice = MsmSlice {
        entries,
        start,
        count,
        ops,
    };
    let mut sum_s = [0u64; 4];
    let n_uniq = slice.prepare(&mut sum_s, scratch);

    let mut total = RunningSum::empty();
    if ops.ed25519_pippenger_win8_fn.is_some()
        && let Some(ps) = pippenger_scratch
        && count >= 8
    {
        slice.run_simd(&mut total, n_uniq, scratch, ps);
    } else {
        slice.run_scalar(&mut total, n_uniq, scratch);
    }

    let mut sb_xy = [0u64; 8];
    ops.scalarmulbase(&mut sb_xy, &sum_s);
    let mut sb_niels = Ed25519Niels::default();
    niels_from_affine(&mut sb_niels, &sb_xy, ops);

    let mut result = match total.0 {
        Some(mut acc) => {
            ops.epadd_niels_in_place(&mut acc, &sb_niels, NielsSign::Add);
            acc
        }
        None => {
            let mut acc = [0u64; 16];
            ext_from_niels(&mut acc, &sb_niels, NielsSign::Add, ops);
            acc
        }
    };

    ops.pdouble_ext_in_place(&mut result);
    ops.pdouble_ext_in_place(&mut result);
    ops.epdouble_in_place(&mut result);
    result
}
