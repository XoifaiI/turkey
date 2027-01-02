use crate::arch::{KeccakOps, MlDsaOps, MlDsaPoly};
use crate::ct::{zeroize, zeroize_words};
use crate::error::Error;
use crate::keccak::sample::{
    PiggybackHash, SampleItem, SampleJob, keccak_sample_piggyback_public,
    keccak_sample_piggyback_secret, keccak_sample_public, keccak_sample_secret,
};
use crate::keccak::{SHAKE_DOMAIN_SEP, SHAKE128_RATE, SHAKE256_RATE, Shake256};
use crate::ws::{PublicArena, SecretArena};
use crate::{load_le64, store_le64};

use super::params::{
    Eta, Gamma1, MLDSA_D, MLDSA_MAX_K, MLDSA_MAX_L, MLDSA_MU_BYTES, MLDSA_N, MlDsaParams,
};

// Reserves workspace for 8-lane KeccakBatchBuf (1664 B) + 8 * 840 B squeeze buffers alongside A_hat.
pub(super) const MATRIX_SAMPLE_HEADROOM: usize = 9216;
const EXPAND_A_FIRST_LEN: u16 = 5 * 168;

const _: () = {
    assert!(EXPAND_A_FIRST_LEN as usize == 5 * SHAKE128_RATE);
};

pub(super) struct ChallengeInputs<'a> {
    pub(super) c_tilde: &'a mut [u8],
    pub(super) mu: &'a [u8; MLDSA_MU_BYTES],
    pub(super) w1_buf: &'a [u8],
}

// Incremental SHAKE256(mu || w1) sponge interleaved with NEON InvNTT when FEAT_SHA3 is absent.
pub(super) struct ChallengeSponge {
    kops: &'static KeccakOps,
    pub(super) state: [u64; 25],
    buf: [u8; SHAKE256_RATE],
    buf_len: usize,
    pub(super) pending_perm: bool,
}

impl Drop for ChallengeSponge {
    fn drop(&mut self) {
        zeroize_words(&mut self.state);
        zeroize(&mut self.buf);
    }
}

impl ChallengeSponge {
    #[must_use]
    pub(super) fn new(mu: &[u8; MLDSA_MU_BYTES], kops: &'static KeccakOps) -> Self {
        let mut buf = [0u8; SHAKE256_RATE];
        buf[..MLDSA_MU_BYTES].copy_from_slice(mu);
        Self {
            kops,
            state: [0u64; 25],
            buf,
            buf_len: MLDSA_MU_BYTES,
            pending_perm: false,
        }
    }

    pub(super) fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (SHAKE256_RATE - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == SHAKE256_RATE {
                if self.pending_perm {
                    (self.kops.permute_1way)(&mut self.state);
                }
                for i in 0..SHAKE256_RATE / 8 {
                    self.state[i] ^= load_le64(&self.buf[i * 8..]);
                }
                self.buf_len = 0;
                self.pending_perm = true;
            }
        }
    }

    pub(super) fn finish(mut self, c_tilde: &mut [u8]) {
        debug_assert!(c_tilde.len().is_multiple_of(8) && c_tilde.len() <= SHAKE256_RATE);
        if self.pending_perm {
            (self.kops.permute_1way)(&mut self.state);
        }
        self.buf[self.buf_len..].fill(0);
        self.buf[self.buf_len] = SHAKE_DOMAIN_SEP;
        self.buf[SHAKE256_RATE - 1] ^= 0x80;
        for i in 0..SHAKE256_RATE / 8 {
            self.state[i] ^= load_le64(&self.buf[i * 8..]);
        }
        (self.kops.permute_1way)(&mut self.state);
        for i in 0..c_tilde.len() / 8 {
            store_le64(&mut c_tilde[i * 8..], self.state[i]);
        }
    }
}

#[inline]
#[must_use]
fn a_item(col: u8, row: u8) -> SampleItem {
    SampleItem {
        suffix: u16::from_le_bytes([col, row]),
        first_len: EXPAND_A_FIRST_LEN,
    }
}

fn fill_a_matrix_items<P: MlDsaParams>(
    items: &mut [SampleItem; MLDSA_MAX_K * MLDSA_MAX_L],
) -> usize {
    let mut idx = 0usize;
    for i in 0..P::K {
        let row = u8::try_from(i).expect("invariant: K <= MLDSA_MAX_K");
        for j in 0..P::L {
            let col = u8::try_from(j).expect("invariant: L <= MLDSA_MAX_L");
            items[idx] = a_item(col, row);
            idx += 1;
        }
    }
    idx
}

#[inline]
fn consume_a_batch(
    dst: &mut [MlDsaPoly],
    pos: usize,
    count: usize,
    have: &mut [usize],
    bufs: &[&[u8]],
    len: usize,
    ops: &MlDsaOps,
) {
    for j in 0..count {
        if have[j] < MLDSA_N {
            let start = have[j];
            have[j] += ops.rej_uniform(&mut dst[pos + j].coeffs[start..], &bufs[j][..len]);
        }
    }
}

fn sample_a_items(
    dst: &mut [MlDsaPoly],
    rho: &[u8; 32],
    items: &[SampleItem],
    ops: &MlDsaOps,
    arena: Option<&mut PublicArena<'_>>,
) -> Result<(), Error> {
    let job = SampleJob {
        rate: SHAKE128_RATE,
        refill_len: SHAKE128_RATE,
        prefix: rho,
        suffix_len: 2,
        items,
    };
    keccak_sample_public(&job, arena, |pos, count, have, bufs, len| {
        consume_a_batch(dst, pos, count, have, bufs, len, ops);
    })
}

fn fill_mask_items<P: MlDsaParams>(items: &mut [SampleItem; MLDSA_MAX_L], kappa: u16) {
    let first_len = P::GAMMA1.polyz_bytes_u16();
    for (i, slot) in items[..P::L].iter_mut().enumerate() {
        let offset = u16::try_from(i).expect("invariant: L <= MLDSA_MAX_L");
        *slot = SampleItem {
            suffix: kappa.wrapping_add(offset),
            first_len,
        };
    }
}

#[inline]
fn unpack_mask_batch<P: MlDsaParams>(
    dst: &mut [MlDsaPoly],
    pos: usize,
    count: usize,
    bufs: &[&[u8]],
    ops: &MlDsaOps,
) {
    for j in 0..count {
        match P::GAMMA1 {
            Gamma1::Bits17 => ops.polyz17_unpack(&mut dst[pos + j], bufs[j]),
            Gamma1::Bits19 => ops.polyz19_unpack(&mut dst[pos + j], bufs[j]),
        }
    }
}

#[inline]
pub(super) fn poly_shiftl(r: &mut MlDsaPoly) {
    for c in &mut r.coeffs {
        *c = c.wrapping_shl(MLDSA_D);
    }
}

pub(super) fn sample_in_ball(c: &mut MlDsaPoly, c_tilde: &[u8], tau: usize, kops: &KeccakOps) {
    debug_assert!(c_tilde.len().is_multiple_of(8) && c_tilde.len() < SHAKE256_RATE);
    let mut state = [0u64; 25];
    let words = c_tilde.len() / 8;
    for i in 0..words {
        state[i] = load_le64(&c_tilde[i * 8..]);
    }
    state[words] ^= u64::from(SHAKE_DOMAIN_SEP);
    state[SHAKE256_RATE / 8 - 1] ^= 0x8000_0000_0000_0000;
    (kops.permute_1way)(&mut state);

    let mut buf = [0u8; SHAKE256_RATE];
    for i in 0..SHAKE256_RATE / 8 {
        store_le64(&mut buf[i * 8..], state[i]);
    }
    let mut signs = load_le64(&buf[..8]);
    let mut pos = 8usize;
    c.coeffs.fill(0);

    for i in (MLDSA_N - tau)..MLDSA_N {
        let b = loop {
            if pos >= buf.len() {
                (kops.permute_1way)(&mut state);
                for w in 0..SHAKE256_RATE / 8 {
                    store_le64(&mut buf[w * 8..], state[w]);
                }
                pos = 0;
            }
            let byte = usize::from(buf[pos]);
            pos += 1;
            if byte <= i {
                break byte;
            }
        };
        c.coeffs[i] = c.coeffs[b];
        c.coeffs[b] = 1 - 2 * i32::from((signs & 1) != 0);
        signs >>= 1;
    }
}

pub(super) fn sample_a_matrix<P: MlDsaParams>(
    a_mat: &mut [MlDsaPoly],
    rho: &[u8; 32],
    ops: &MlDsaOps,
    arena: Option<&mut PublicArena<'_>>,
) -> Result<(), Error> {
    let mut items = [SampleItem {
        suffix: 0,
        first_len: 0,
    }; MLDSA_MAX_K * MLDSA_MAX_L];
    let count = fill_a_matrix_items::<P>(&mut items);
    sample_a_items(a_mat, rho, &items[..count], ops, arena)
}

pub(super) fn sample_a_matrix_with_tr<P: MlDsaParams>(
    a_mat: &mut [MlDsaPoly],
    rho: &[u8; 32],
    tr_out: &mut [u8; 64],
    pk_bytes: &[u8],
    ops: &MlDsaOps,
    arena: Option<&mut PublicArena<'_>>,
) -> Result<(), Error> {
    let mut items = [SampleItem {
        suffix: 0,
        first_len: 0,
    }; MLDSA_MAX_K * MLDSA_MAX_L];
    let count = fill_a_matrix_items::<P>(&mut items);
    let job = SampleJob {
        rate: SHAKE128_RATE,
        refill_len: SHAKE128_RATE,
        prefix: rho,
        suffix_len: 2,
        items: &items[..count],
    };
    let mut hashes = [PiggybackHash {
        prefix: &[],
        input: pk_bytes,
        out: tr_out,
        domain_sep: SHAKE_DOMAIN_SEP,
    }];
    keccak_sample_piggyback_public(&job, &mut hashes, arena, |pos, cnt, have, bufs, len| {
        consume_a_batch(a_mat, pos, cnt, have, bufs, len, ops);
    })
}

pub(super) fn sample_a_row<P: MlDsaParams>(
    row: &mut [MlDsaPoly],
    rho: &[u8; 32],
    row_idx: usize,
    ops: &MlDsaOps,
    arena: Option<&mut PublicArena<'_>>,
) -> Result<(), Error> {
    let row_u8 = u8::try_from(row_idx).expect("invariant: row_idx < MLDSA_MAX_K");
    let mut items = [SampleItem {
        suffix: 0,
        first_len: 0,
    }; MLDSA_MAX_L];
    for (j, slot) in items[..P::L].iter_mut().enumerate() {
        let col = u8::try_from(j).expect("invariant: L <= MLDSA_MAX_L");
        *slot = a_item(col, row_u8);
    }
    sample_a_items(row, rho, &items[..P::L], ops, arena)
}

pub(super) fn sample_eta_vecs<P: MlDsaParams>(
    s1: &mut [MlDsaPoly],
    s2: &mut [MlDsaPoly],
    rho_prime: &[u8; 64],
    ops: &MlDsaOps,
    arena: Option<&mut SecretArena<'_>>,
) -> Result<(), Error> {
    let l = P::L;
    let count = l + P::K;
    let first_len = P::ETA.sample_first_len();
    let mut items = [SampleItem {
        suffix: 0,
        first_len: 0,
    }; MLDSA_MAX_K + MLDSA_MAX_L];
    for (i, slot) in items[..count].iter_mut().enumerate() {
        *slot = SampleItem {
            suffix: u16::try_from(i).expect("invariant: count <= MLDSA_MAX_K + MLDSA_MAX_L"),
            first_len,
        };
    }
    let job = SampleJob {
        rate: SHAKE256_RATE,
        refill_len: SHAKE256_RATE,
        prefix: rho_prime,
        suffix_len: 2,
        items: &items[..count],
    };
    keccak_sample_secret(&job, arena, |pos, cnt, have, bufs, len| {
        for j in 0..cnt {
            if have[j] < MLDSA_N {
                let idx = pos + j;
                let dst = if idx < l {
                    &mut s1[idx].coeffs[have[j]..]
                } else {
                    &mut s2[idx - l].coeffs[have[j]..]
                };
                have[j] += match P::ETA {
                    Eta::Two => ops.rej_eta2(dst, &bufs[j][..len]),
                    Eta::Four => ops.rej_eta4(dst, &bufs[j][..len]),
                };
            }
        }
    })
}

pub(super) fn expand_mask_vec<P: MlDsaParams>(
    y: &mut [MlDsaPoly],
    rhopp: &[u8; 64],
    kappa: u16,
    ops: &MlDsaOps,
    arena: Option<&mut SecretArena<'_>>,
) -> Result<(), Error> {
    let mut items = [SampleItem {
        suffix: 0,
        first_len: 0,
    }; MLDSA_MAX_L];
    fill_mask_items::<P>(&mut items, kappa);
    let job = SampleJob {
        rate: SHAKE256_RATE,
        refill_len: 0,
        prefix: rhopp,
        suffix_len: 2,
        items: &items[..P::L],
    };
    keccak_sample_secret(&job, arena, |pos, cnt, _have, bufs, _len| {
        unpack_mask_batch::<P>(y, pos, cnt, bufs, ops);
    })
}

pub(super) fn expand_mask_vec_with_challenge<P: MlDsaParams>(
    y_next: &mut [MlDsaPoly],
    rhopp: &[u8; 64],
    kappa_next: u16,
    challenge: ChallengeInputs<'_>,
    ops: &MlDsaOps,
    arena: Option<&mut SecretArena<'_>>,
) -> Result<(), Error> {
    let mut items = [SampleItem {
        suffix: 0,
        first_len: 0,
    }; MLDSA_MAX_L];
    fill_mask_items::<P>(&mut items, kappa_next);
    let job = SampleJob {
        rate: SHAKE256_RATE,
        refill_len: 0,
        prefix: rhopp,
        suffix_len: 2,
        items: &items[..P::L],
    };
    let mut hashes = [PiggybackHash {
        prefix: challenge.mu,
        input: challenge.w1_buf,
        out: challenge.c_tilde,
        domain_sep: SHAKE_DOMAIN_SEP,
    }];
    keccak_sample_piggyback_secret(&job, &mut hashes, arena, |pos, cnt, _have, bufs, _len| {
        unpack_mask_batch::<P>(y_next, pos, cnt, bufs, ops);
    })
}

pub(super) fn compute_mu_oneshot(
    mu_out: &mut [u8; MLDSA_MU_BYTES],
    tr: &[u8; 64],
    msg: &[u8],
    ctx: &[u8],
) -> Result<(), Error> {
    let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::InvalidInput)?;
    let prefix = [0x00u8, ctx_len];
    let mut sh = Shake256::new()?;
    sh.update_slices(&[tr, &prefix, ctx, msg]);
    sh.finalize_xof().read(mu_out);
    Ok(())
}

pub(super) fn hash_challenge(
    c_tilde: &mut [u8],
    mu: &[u8; MLDSA_MU_BYTES],
    w1_buf: &[u8],
    kops: &KeccakOps,
) {
    const FIRST_W1_BYTES: usize = SHAKE256_RATE - MLDSA_MU_BYTES;
    debug_assert!(w1_buf.len() >= FIRST_W1_BYTES);
    debug_assert!(c_tilde.len().is_multiple_of(8) && c_tilde.len() <= SHAKE256_RATE);

    let mut state = [0u64; 25];
    for i in 0..MLDSA_MU_BYTES / 8 {
        state[i] = load_le64(&mu[i * 8..]);
    }
    for i in 0..FIRST_W1_BYTES / 8 {
        state[MLDSA_MU_BYTES / 8 + i] = load_le64(&w1_buf[i * 8..]);
    }
    (kops.permute_1way)(&mut state);

    let rem = &w1_buf[FIRST_W1_BYTES..];
    let full_blocks = rem.len() / SHAKE256_RATE;
    let full_bytes = full_blocks * SHAKE256_RATE;
    if full_blocks > 0 {
        if let Some(absorb_fn) = kops.absorb_blocks {
            absorb_fn(&mut state, SHAKE256_RATE, &rem[..full_bytes], full_blocks);
        } else {
            for blk in rem[..full_bytes].as_chunks::<SHAKE256_RATE>().0 {
                for i in 0..SHAKE256_RATE / 8 {
                    state[i] ^= load_le64(&blk[i * 8..]);
                }
                (kops.permute_1way)(&mut state);
            }
        }
    }

    let tail = &rem[full_bytes..];
    let mut pad_blk = [0u8; SHAKE256_RATE];
    pad_blk[..tail.len()].copy_from_slice(tail);
    pad_blk[tail.len()] = SHAKE_DOMAIN_SEP;
    pad_blk[SHAKE256_RATE - 1] ^= 0x80;
    for i in 0..SHAKE256_RATE / 8 {
        state[i] ^= load_le64(&pad_blk[i * 8..]);
    }
    (kops.permute_1way)(&mut state);

    for i in 0..c_tilde.len() / 8 {
        store_le64(&mut c_tilde[i * 8..], state[i]);
    }
    zeroize_words(&mut state);
    zeroize(&mut pad_blk);
}
