use crate::arch::{self, MlKemOps, MlKemPoly};
use crate::ct::zeroize_words;
use crate::error::Error;
use crate::keccak::sample::{
    PiggybackHash, SampleItem, SampleJob, keccak_sample_piggyback_public,
    keccak_sample_piggyback_secret, keccak_sample_public, keccak_sample_secret,
};
use crate::keccak::{SHA3_DOMAIN_SEP, SHAKE_DOMAIN_SEP, SHAKE128_RATE, SHAKE256_RATE};
use crate::ws::{PublicArena, SecretArena};
use crate::{load_le64, store_le64};

use super::params::{Eta, MLKEM_MAX_K, MLKEM_MAX_NOISE_POLYS};

const MLKEM_N: usize = 256;
// Three SHAKE128 blocks (504 B) fill >= 256 uniform coeffs on the first pass >99% of the time.
const SAMPLE_A_FIRST_LEN: u16 = 504;
const _: () = assert!(3 * SHAKE128_RATE == 504);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MatrixOrder {
    Normal,
    Transposed,
}

pub(super) struct JTarget<'a> {
    pub(super) k_bar_out: &'a mut [u8; 32],
    pub(super) z_prefix: &'a [u8; 32],
    pub(super) ct_bytes: &'a [u8],
}

pub(super) struct MatrixRowsSpec {
    pub(super) k: usize,
    pub(super) row_start: usize,
    pub(super) nrows: usize,
    pub(super) order: MatrixOrder,
}

pub(super) struct EkHashTarget<'a> {
    pub(super) ek_hash_out: &'a mut [u8; 32],
    pub(super) ek_bytes: &'a [u8],
}

pub(super) struct NoiseTargets<'a> {
    pub(super) primary: &'a mut [MlKemPoly],
    pub(super) secondary: &'a mut [MlKemPoly],
    pub(super) scalar: Option<&'a mut MlKemPoly>,
}

#[derive(Clone, Copy)]
enum SpongePos {
    Absorbing(usize),
    Done,
}

// Incremental SHAKE256(z || ct) sponge interleaved with NEON NTT on ARM64 CPUs without FEAT_SHA3.
pub(super) struct JSponge<'a> {
    pub(super) state: [u64; 25],
    z: &'a [u8; 32],
    ct: &'a [u8],
    pos: SpongePos,
}

impl Drop for JSponge<'_> {
    fn drop(&mut self) {
        zeroize_words(&mut self.state);
    }
}

fn fill_a_items(
    items: &mut [SampleItem; MLKEM_MAX_K * MLKEM_MAX_K],
    spec: MatrixRowsSpec,
) -> usize {
    debug_assert!(spec.k <= MLKEM_MAX_K && spec.row_start + spec.nrows <= spec.k);
    let mut idx = 0usize;
    for row_off in 0..spec.nrows {
        let row = u8::try_from(spec.row_start + row_off).expect("invariant: row < MLKEM_MAX_K");
        for col_usize in 0..spec.k {
            let col = u8::try_from(col_usize).expect("invariant: col < MLKEM_MAX_K");
            let suffix = match spec.order {
                MatrixOrder::Transposed => u16::from_le_bytes([row, col]),
                MatrixOrder::Normal => u16::from_le_bytes([col, row]),
            };
            items[idx] = SampleItem {
                suffix,
                first_len: SAMPLE_A_FIRST_LEN,
            };
            idx += 1;
        }
    }
    idx
}

pub(super) fn sample_a_rows(
    dst: &mut [MlKemPoly],
    spec: MatrixRowsSpec,
    rho: &[u8; 32],
    ops: &MlKemOps,
    arena: Option<&mut PublicArena<'_>>,
) -> Result<(), Error> {
    let mut items = [SampleItem {
        suffix: 0,
        first_len: 0,
    }; MLKEM_MAX_K * MLKEM_MAX_K];
    let count = fill_a_items(&mut items, spec);
    let job = SampleJob {
        rate: SHAKE128_RATE,
        refill_len: SHAKE128_RATE,
        prefix: rho,
        suffix_len: 2,
        items: &items[..count],
    };
    keccak_sample_public(&job, arena, |pos, count, have, bufs, len| {
        for j in 0..count {
            if have[j] < MLKEM_N {
                let start = have[j];
                have[j] += ops.rej_uniform(&mut dst[pos + j].coeffs[start..], &bufs[j][..len]);
            }
        }
    })
}

pub(super) fn sample_a_with_ek_hash(
    dst: &mut [MlKemPoly],
    k: usize,
    rho: &[u8; 32],
    ek_hash: EkHashTarget<'_>,
    ops: &MlKemOps,
    arena: Option<&mut PublicArena<'_>>,
) -> Result<(), Error> {
    let mut items = [SampleItem {
        suffix: 0,
        first_len: 0,
    }; MLKEM_MAX_K * MLKEM_MAX_K];
    let count = fill_a_items(
        &mut items,
        MatrixRowsSpec {
            k,
            row_start: 0,
            nrows: k,
            order: MatrixOrder::Transposed,
        },
    );
    let job = SampleJob {
        rate: SHAKE128_RATE,
        refill_len: SHAKE128_RATE,
        prefix: rho,
        suffix_len: 2,
        items: &items[..count],
    };
    let mut hashes = [PiggybackHash {
        prefix: &[],
        input: ek_hash.ek_bytes,
        out: ek_hash.ek_hash_out,
        domain_sep: SHA3_DOMAIN_SEP,
    }];
    keccak_sample_piggyback_public(&job, &mut hashes, arena, |pos, count, have, bufs, len| {
        for j in 0..count {
            if have[j] < MLKEM_N {
                let start = have[j];
                have[j] += ops.rej_uniform(&mut dst[pos + j].coeffs[start..], &bufs[j][..len]);
            }
        }
    })
}

pub(super) fn sample_a_with_ek_hash_and_j(
    dst: &mut [MlKemPoly],
    k: usize,
    rho: &[u8; 32],
    ek_hash: EkHashTarget<'_>,
    j_target: JTarget<'_>,
    ops: &MlKemOps,
    arena: Option<&mut SecretArena<'_>>,
) -> Result<(), Error> {
    let mut items = [SampleItem {
        suffix: 0,
        first_len: 0,
    }; MLKEM_MAX_K * MLKEM_MAX_K];
    let count = fill_a_items(
        &mut items,
        MatrixRowsSpec {
            k,
            row_start: 0,
            nrows: k,
            order: MatrixOrder::Transposed,
        },
    );
    let job = SampleJob {
        rate: SHAKE128_RATE,
        refill_len: SHAKE128_RATE,
        prefix: rho,
        suffix_len: 2,
        items: &items[..count],
    };
    let mut hashes = [
        PiggybackHash {
            prefix: &[],
            input: ek_hash.ek_bytes,
            out: ek_hash.ek_hash_out,
            domain_sep: SHA3_DOMAIN_SEP,
        },
        PiggybackHash {
            prefix: j_target.z_prefix,
            input: j_target.ct_bytes,
            out: j_target.k_bar_out,
            domain_sep: SHAKE_DOMAIN_SEP,
        },
    ];
    keccak_sample_piggyback_secret(&job, &mut hashes, arena, |pos, count, have, bufs, len| {
        for j in 0..count {
            if have[j] < MLKEM_N {
                let start = have[j];
                have[j] += ops.rej_uniform(&mut dst[pos + j].coeffs[start..], &bufs[j][..len]);
            }
        }
    })
}

impl NoiseTargets<'_> {
    #[inline]
    #[must_use]
    fn len(&self) -> usize {
        self.primary.len() + self.secondary.len() + usize::from(self.scalar.is_some())
    }

    #[inline]
    fn poly_mut(&mut self, index: usize) -> &mut MlKemPoly {
        let primary_len = self.primary.len();
        if index < primary_len {
            return &mut self.primary[index];
        }
        let sec_index = index - primary_len;
        if sec_index < self.secondary.len() {
            return &mut self.secondary[sec_index];
        }
        self.scalar
            .as_deref_mut()
            .expect("invariant: noise target index within bounds")
    }
}

pub(super) fn sample_noise_with_j(
    mut targets: NoiseTargets<'_>,
    nonces: &[u8],
    etas: &[Eta],
    sigma: &[u8; 32],
    j_target: Option<JTarget<'_>>,
    ops: &MlKemOps,
    arena: Option<&mut SecretArena<'_>>,
) -> Result<(), Error> {
    let count = targets.len();
    debug_assert!(count <= MLKEM_MAX_NOISE_POLYS);
    let mut items = [SampleItem {
        suffix: 0,
        first_len: 0,
    }; MLKEM_MAX_NOISE_POLYS];
    for i in 0..count {
        items[i] = SampleItem {
            suffix: u16::from(nonces[i]),
            first_len: etas[i].prf_bytes(),
        };
    }
    let job = SampleJob {
        rate: SHAKE256_RATE,
        refill_len: 0,
        prefix: sigma,
        suffix_len: 1,
        items: &items[..count],
    };
    let consume = |pos: usize, cnt: usize, _have: &mut [usize], bufs: &[&[u8]], _len: usize| {
        for j in 0..cnt {
            let dst = targets.poly_mut(pos + j);
            match etas[pos + j] {
                Eta::Eta2 => ops.cbd_eta2(dst, bufs[j]),
                Eta::Eta3 => ops.cbd_eta3(dst, bufs[j]),
            }
        }
    };
    if let Some(jt) = j_target {
        let mut hashes = [PiggybackHash {
            prefix: jt.z_prefix,
            input: jt.ct_bytes,
            out: jt.k_bar_out,
            domain_sep: SHAKE_DOMAIN_SEP,
        }];
        keccak_sample_piggyback_secret(&job, &mut hashes, arena, consume)
    } else {
        keccak_sample_secret(&job, arena, consume)
    }
}

impl<'a> JSponge<'a> {
    #[must_use]
    pub(super) fn new(z: &'a [u8; 32], ct: &'a [u8]) -> Self {
        debug_assert!(ct.len() >= SHAKE256_RATE - 32);
        Self {
            state: [0u64; 25],
            z,
            ct,
            pos: SpongePos::Absorbing(0),
        }
    }

    pub(super) fn xor_next(&mut self) -> bool {
        let SpongePos::Absorbing(pos) = self.pos else {
            return false;
        };
        let total = 32 + self.ct.len();
        if pos == 0 {
            for i in 0..4 {
                self.state[i] ^= load_le64(&self.z[i * 8..]);
            }
            for i in 0..13 {
                self.state[4 + i] ^= load_le64(&self.ct[i * 8..]);
            }
            self.pos = SpongePos::Absorbing(SHAKE256_RATE);
            return true;
        }
        if pos + SHAKE256_RATE <= total {
            let src = &self.ct[pos - 32..];
            for i in 0..SHAKE256_RATE / 8 {
                self.state[i] ^= load_le64(&src[i * 8..]);
            }
            self.pos = SpongePos::Absorbing(pos + SHAKE256_RATE);
            return true;
        }
        let mut blk = [0u8; SHAKE256_RATE];
        let rem = total - pos;
        if rem > 0 {
            blk[..rem].copy_from_slice(&self.ct[pos - 32..pos - 32 + rem]);
        }
        blk[rem] = SHAKE_DOMAIN_SEP;
        blk[SHAKE256_RATE - 1] ^= 0x80;
        for i in 0..SHAKE256_RATE / 8 {
            self.state[i] ^= load_le64(&blk[i * 8..]);
        }
        self.pos = SpongePos::Done;
        true
    }

    /// Completes the sponge in place so secret state is never moved on the stack.
    pub(super) fn finish(&mut self, k_bar_out: &mut [u8; 32]) -> Result<(), Error> {
        let kops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
        while self.xor_next() {
            (kops.permute_1way)(&mut self.state);
        }
        for i in 0..4 {
            store_le64(&mut k_bar_out[i * 8..], self.state[i]);
        }
        self.pos = SpongePos::Done;
        Ok(())
    }
}
