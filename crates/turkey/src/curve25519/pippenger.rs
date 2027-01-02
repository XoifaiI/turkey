use crate::arch::{ED25519_BATCH_CHUNK, Ed25519Niels};

pub(crate) const MAX_WINS: usize = 8;
pub(crate) const NBUCKETS: usize = MAX_WINS * 16;
pub(crate) const MAX_NODES: usize = MAX_WINS * 2 * ED25519_BATCH_CHUNK;
const MAX_BUCKET_LEN: usize = 2 * ED25519_BATCH_CHUNK;

const _: () = {
    assert!(NBUCKETS == 128);
    assert!(MAX_NODES == 1024);
    assert!(2 * ED25519_BATCH_CHUNK <= 255);
};

#[repr(C)]
pub(crate) struct PippengerMeta {
    pub(crate) head: [u16; NBUCKETS],
    pub(crate) next: [u16; MAX_NODES],
    pub(crate) val: [u16; MAX_NODES],
    pub(crate) cnt: [u8; NBUCKETS],
    pub(crate) sorted: [u8; NBUCKETS],
}

#[inline]
fn push_digit(meta: &mut PippengerMeta, n_nodes: &mut u16, lane: usize, pt_id: usize, digit: i8) {
    if digit == 0 {
        return;
    }
    let is_sub = u16::from(digit < 0);
    let mag = usize::from(digit.unsigned_abs());
    let b_slot = mag - 1;
    let b_idx = lane * 16 + b_slot;
    let node = *n_nodes;
    *n_nodes += 1;
    meta.val[usize::from(node)] = (pt_id as u16) | (is_sub << 8);
    meta.next[usize::from(node)] = meta.head[b_idx];
    meta.head[b_idx] = node;
    meta.cnt[b_idx] += 1;
}

#[must_use]
pub(crate) fn bucket_and_sort(
    meta: &mut PippengerMeta,
    win_base: usize,
    n_wins: usize,
    a_digits: &[[i8; 52]],
    z_digits: &[[i8; 26]],
) -> usize {
    debug_assert!(n_wins <= MAX_WINS);
    debug_assert!(a_digits.len() + z_digits.len() <= MAX_BUCKET_LEN);
    let total_buckets = n_wins * 16;
    meta.head[..total_buckets].fill(0xffff);
    meta.cnt[..total_buckets].fill(0);

    let n_uniq = a_digits.len();
    let mut n_nodes = 0u16;
    for lane in 0..n_wins {
        let w = win_base + lane;
        for (u, digits) in a_digits.iter().enumerate() {
            push_digit(meta, &mut n_nodes, lane, u, digits[w]);
        }
        if w < 26 {
            for (i, digits) in z_digits.iter().enumerate() {
                push_digit(meta, &mut n_nodes, lane, n_uniq + i, digits[w]);
            }
        }
    }

    let mut freq = [0u8; MAX_BUCKET_LEN + 1];
    let mut n_nonempty = 0usize;
    for &c in &meta.cnt[..total_buckets] {
        if c > 0 {
            freq[usize::from(c)] += 1;
            n_nonempty += 1;
        }
    }
    if n_nonempty == 0 {
        return 0;
    }

    let mut pos = [0u8; MAX_BUCKET_LEN + 1];
    let mut cur_pos = 0u8;
    for len in (1..=MAX_BUCKET_LEN).rev() {
        pos[len] = cur_pos;
        cur_pos = cur_pos.wrapping_add(freq[len]);
    }
    for b in 0..total_buckets {
        let len = usize::from(meta.cnt[b]);
        if len > 0 {
            let dst = usize::from(pos[len]);
            pos[len] = pos[len].wrapping_add(1);
            meta.sorted[dst] = b as u8;
        }
    }
    n_nonempty
}

#[must_use]
pub(crate) fn step_cursors<'a, const N: usize>(
    pts: &mut [&'a Ed25519Niels; N],
    cursor: &mut [u16; N],
    meta: &PippengerMeta,
    a_pts: &[&'a Ed25519Niels],
    r_pts: &[&'a Ed25519Niels],
    fallback_pt: &'a Ed25519Niels,
) -> (u32, u32) {
    let n_uniq = a_pts.len();
    let mut active = 0u32;
    let mut sub_mask = 0u32;
    for lane in 0..N {
        if cursor[lane] != 0xffff {
            let idx = usize::from(cursor[lane]);
            let encoded = meta.val[idx];
            let pidx = usize::from(encoded & 0xff);
            pts[lane] = if pidx < n_uniq {
                a_pts[pidx]
            } else {
                r_pts[pidx - n_uniq]
            };
            active |= 1u32 << lane;
            if (encoded >> 8) != 0 {
                sub_mask |= 1u32 << lane;
            }
            cursor[lane] = meta.next[idx];
        } else {
            pts[lane] = fallback_pt;
        }
    }
    (active, sub_mask)
}
