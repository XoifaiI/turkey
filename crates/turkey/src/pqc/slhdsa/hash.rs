use crate::arch::{
    self, KeccakOps, Sha256Ops, Sha512Ops, SlhDsaForsLeavesArgs, SlhDsaSha2Ops,
    SlhDsaWotsChainVarArgs, SlhDsaWotsGenArgs,
};
use crate::ct::zeroize;
use crate::error::Error;
use crate::keccak::Shake256;
use crate::keccak::sample::batch_lanes_for;
use crate::sha2::sha512::SHA512_IV;
use crate::sha2::{
    HmacSha256Key, HmacSha512Key, SHA256_BYTES, SHA256_IV, SHA512_BYTES, Sha256, Sha512,
};

use super::params::{
    HashKind, ParamsDesc, SLHDSA_ADRS_BYTES, SLHDSA_ADRSC_BYTES, SLHDSA_MAX_LANES, SLHDSA_MAX_N,
};
use super::sha2::{
    sha2_fors_gen_leaves, sha2_wots_chain_var, sha2_wots_gen_chains, sha256_1blk_batch,
    sha256_1blk_one, sha256_t_l_batch, sha256_t_l_one, sha512_1blk_batch, sha512_1blk_one,
    sha512_t_l_batch, sha512_t_l_one,
};
use super::shake::{
    shake_1blk_batch, shake_1blk_one, shake_fors_gen_leaves, shake_t_l_batch, shake_t_l_one,
    shake_wots_chain_var, shake_wots_gen_chains,
};

pub(super) const ADRS_WOTS_HASH: u32 = 0;
pub(super) const ADRS_WOTS_PK: u32 = 1;
pub(super) const ADRS_TREE: u32 = 2;
pub(super) const ADRS_FORS_TREE: u32 = 3;
pub(super) const ADRS_FORS_ROOTS: u32 = 4;
pub(super) const ADRS_WOTS_PRF: u32 = 5;
pub(super) const ADRS_FORS_PRF: u32 = 6;

const PURE_DOM_BYTES: usize = 2;

#[derive(Clone, Copy)]
pub(super) struct Adrs {
    pub(super) b: [u8; SLHDSA_ADRS_BYTES],
}

impl Adrs {
    #[inline]
    #[must_use]
    pub(super) const fn zero() -> Self {
        Self {
            b: [0u8; SLHDSA_ADRS_BYTES],
        }
    }

    #[inline]
    pub(super) fn set_layer(&mut self, layer: u32) {
        self.b[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    #[inline]
    pub(super) fn set_tree(&mut self, tree: u64) {
        self.b[4..8].fill(0);
        self.b[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    #[inline]
    pub(super) fn set_type_and_clear(&mut self, ty: u32) {
        self.b[16..20].copy_from_slice(&ty.to_be_bytes());
        self.b[20..32].fill(0);
    }

    #[inline]
    pub(super) fn set_keypair(&mut self, kp: u32) {
        self.b[20..24].copy_from_slice(&kp.to_be_bytes());
    }

    #[inline]
    pub(super) fn set_chain(&mut self, chain: u32) {
        self.b[24..28].copy_from_slice(&chain.to_be_bytes());
    }

    #[inline]
    pub(super) fn set_tree_height(&mut self, height: u32) {
        self.b[24..28].copy_from_slice(&height.to_be_bytes());
    }

    #[inline]
    pub(super) fn set_hash(&mut self, hash: u32) {
        self.b[28..32].copy_from_slice(&hash.to_be_bytes());
    }

    #[inline]
    pub(super) fn set_tree_index(&mut self, index: u32) {
        self.b[28..32].copy_from_slice(&index.to_be_bytes());
    }

    #[inline]
    #[must_use]
    pub(super) fn layer(&self) -> u32 {
        u32::from_be_bytes([self.b[0], self.b[1], self.b[2], self.b[3]])
    }

    #[inline]
    #[must_use]
    pub(super) fn tree(&self) -> u64 {
        u64::from_be_bytes([
            self.b[8], self.b[9], self.b[10], self.b[11], self.b[12], self.b[13], self.b[14],
            self.b[15],
        ])
    }

    #[inline]
    #[must_use]
    pub(super) fn keypair(&self) -> u32 {
        u32::from_be_bytes([self.b[20], self.b[21], self.b[22], self.b[23]])
    }

    #[inline]
    pub(super) fn compress(&self, out: &mut [u8]) {
        out[0] = self.b[3];
        out[1..9].copy_from_slice(&self.b[8..16]);
        out[9] = self.b[19];
        out[10..22].copy_from_slice(&self.b[20..32]);
    }
}

#[derive(Clone, Copy)]
pub(super) enum SlhDsaOps {
    Shake(&'static KeccakOps),
    Sha2Cat1 {
        sha256: &'static Sha256Ops,
        fused: Option<&'static SlhDsaSha2Ops>,
    },
    Sha2Cat35 {
        sha256: &'static Sha256Ops,
        sha512: &'static Sha512Ops,
        fused: Option<&'static SlhDsaSha2Ops>,
    },
}

impl SlhDsaOps {
    pub(super) fn fetch(p: &ParamsDesc) -> Result<Self, Error> {
        match p.hash_kind {
            HashKind::Shake => Ok(Self::Shake(
                arch::keccak_ops().ok_or(Error::UnsupportedCpu)?,
            )),
            HashKind::Sha2Cat1 => Ok(Self::Sha2Cat1 {
                sha256: arch::sha256_ops().ok_or(Error::UnsupportedCpu)?,
                fused: arch::slhdsa_sha2_ops(),
            }),
            HashKind::Sha2Cat35 => Ok(Self::Sha2Cat35 {
                sha256: arch::sha256_ops().ok_or(Error::UnsupportedCpu)?,
                sha512: arch::sha512_ops().ok_or(Error::UnsupportedCpu)?,
                fused: arch::slhdsa_sha2_ops(),
            }),
        }
    }
}

pub(super) struct SlhDsaCtx {
    pub(super) p: ParamsDesc,
    pub(super) ops: SlhDsaOps,
    pub(super) sha256_mid: [u32; 8],
    pub(super) sha512_mid: [u64; 8],
    pub(super) pk_seed: [u8; SLHDSA_MAX_N],
    pub(super) sk_seed: [u8; SLHDSA_MAX_N],
    pub(super) f_lanes: usize,
    pub(super) h_lanes: usize,
}

impl Drop for SlhDsaCtx {
    fn drop(&mut self) {
        // Only `sk_seed` is secret; `pk_seed` and `PK.seed`-derived SHA-2 midstates are public.
        zeroize(&mut self.sk_seed);
    }
}

impl SlhDsaCtx {
    #[must_use]
    pub(super) fn new(
        ops: SlhDsaOps,
        p: ParamsDesc,
        pk_seed: &[u8],
        sk_seed: Option<&[u8]>,
        sha256_mid: [u32; 8],
        sha512_mid: [u64; 8],
    ) -> Self {
        let mut pk_buf = [0u8; SLHDSA_MAX_N];
        pk_buf[..p.n].copy_from_slice(&pk_seed[..p.n]);
        let mut sk_buf = [0u8; SLHDSA_MAX_N];
        if let Some(sk) = sk_seed {
            sk_buf[..p.n].copy_from_slice(&sk[..p.n]);
        }

        let (f_lanes, h_lanes) = match ops {
            SlhDsaOps::Shake(kops) => {
                let l = batch_lanes_for(kops, SLHDSA_MAX_LANES);
                (l, l)
            }
            SlhDsaOps::Sha2Cat1 { sha256, fused } => {
                let hl = sha256.batch[0].map_or(1, |t| t.lanes);
                let fl = fused.map_or(hl, |f| f.chain_lanes);
                (fl, hl)
            }
            SlhDsaOps::Sha2Cat35 {
                sha256,
                sha512,
                fused,
            } => {
                let fl = match fused {
                    Some(f) => f.chain_lanes,
                    None => sha256.batch[0].map_or(1, |t| t.lanes),
                };
                let hl = sha512.batch[0].map_or(1, |t| t.lanes);
                (fl, hl)
            }
        };

        Self {
            p,
            ops,
            sha256_mid,
            sha512_mid,
            pk_seed: pk_buf,
            sk_seed: sk_buf,
            f_lanes,
            h_lanes,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum WotsChainInit {
    FromPrf,
    FromInput,
}

pub(super) struct WotsGenSpec<'a> {
    pub(super) layer: u32,
    pub(super) tree: u64,
    pub(super) kp: &'a [u32],
    pub(super) chain: &'a [u32],
}

pub(super) struct WotsChainVarSpec<'a> {
    pub(super) init: WotsChainInit,
    pub(super) layer: u32,
    pub(super) tree: u64,
    pub(super) kp: u32,
    pub(super) chain: &'a [u32],
    pub(super) start: &'a [u32],
    pub(super) steps: &'a [u32],
}

#[derive(Clone, Copy)]
pub(super) struct ForsLeavesSpec {
    pub(super) idx_tree: u64,
    pub(super) idx_leaf: u32,
    pub(super) start_leaf: u32,
    pub(super) target_leaf: u32,
}

#[inline]
fn pure_dom(ctx_str: &[u8]) -> Result<[u8; PURE_DOM_BYTES], Error> {
    let ctx_len = u8::try_from(ctx_str.len()).map_err(|_| Error::InvalidInput)?;
    Ok([0u8, ctx_len])
}

#[must_use]
pub(super) fn precompute_midstates(
    ops: SlhDsaOps,
    p: &ParamsDesc,
    pk_seed: &[u8],
) -> ([u32; 8], [u64; 8]) {
    let mut sha256_mid = [0u32; 8];
    let mut sha512_mid = [0u64; 8];

    let s256 = match ops {
        SlhDsaOps::Shake(_) => return (sha256_mid, sha512_mid),
        SlhDsaOps::Sha2Cat1 { sha256: s256, .. } | SlhDsaOps::Sha2Cat35 { sha256: s256, .. } => {
            s256
        }
    };

    let mut blk64 = [0u8; 64];
    blk64[..p.n].copy_from_slice(&pk_seed[..p.n]);
    sha256_mid = SHA256_IV;
    s256.compress_blocks(&mut sha256_mid, &blk64);

    if let SlhDsaOps::Sha2Cat35 { sha512: s512, .. } = ops {
        let mut blk128 = [0u8; 128];
        blk128[..p.n].copy_from_slice(&pk_seed[..p.n]);
        sha512_mid = SHA512_IV;
        s512.compress_blocks(&mut sha512_mid, &blk128);
    }

    (sha256_mid, sha512_mid)
}

// FIPS 180-4 SHA-256 64-bit bit-length cap for Category 1 PRF_msg and H_msg.
#[inline]
#[must_use]
pub(super) fn msg_len_ok(p: &ParamsDesc, ctx_len: usize, msg_len: usize) -> bool {
    if p.hash_kind == HashKind::Sha2Cat1 {
        let Ok(prefix) = u64::try_from(64 + p.n + PURE_DOM_BYTES + ctx_len) else {
            return false;
        };
        let Ok(msg_u64) = u64::try_from(msg_len) else {
            return false;
        };
        if msg_u64 > (u64::MAX >> 3) - prefix {
            return false;
        }
    }
    true
}

pub(super) fn prf_msg(
    p: &ParamsDesc,
    out: &mut [u8],
    sk_prf: &[u8],
    opt_rand: &[u8],
    ctx_str: &[u8],
    msg: &[u8],
) -> Result<(), Error> {
    let dom = pure_dom(ctx_str)?;
    let n = p.n;
    match p.hash_kind {
        HashKind::Shake => {
            let mut sh = Shake256::new()?;
            sh.update(&sk_prf[..n]);
            sh.update(&opt_rand[..n]);
            sh.update(&dom);
            if !ctx_str.is_empty() {
                sh.update(ctx_str);
            }
            if !msg.is_empty() {
                sh.update(msg);
            }
            sh.finalize_xof().read(&mut out[..n]);
            Ok(())
        }
        HashKind::Sha2Cat1 => {
            let key = HmacSha256Key::new(&sk_prf[..n])?;
            let mut hm = key.start()?;
            hm.update(&opt_rand[..n])?;
            hm.update(&dom)?;
            if !ctx_str.is_empty() {
                hm.update(ctx_str)?;
            }
            if !msg.is_empty() {
                hm.update(msg)?;
            }
            let mut mac = hm.finalize();
            out[..n].copy_from_slice(&mac[..n]);
            zeroize(&mut mac);
            Ok(())
        }
        HashKind::Sha2Cat35 => {
            let key = HmacSha512Key::new(&sk_prf[..n])?;
            let mut hm = key.start()?;
            hm.update(&opt_rand[..n])?;
            hm.update(&dom)?;
            if !ctx_str.is_empty() {
                hm.update(ctx_str)?;
            }
            if !msg.is_empty() {
                hm.update(msg)?;
            }
            let mut mac = hm.finalize();
            out[..n].copy_from_slice(&mac[..n]);
            zeroize(&mut mac);
            Ok(())
        }
    }
}

pub(super) fn h_msg(
    p: &ParamsDesc,
    out: &mut [u8],
    r: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    ctx_str: &[u8],
    msg: &[u8],
) -> Result<(), Error> {
    let dom = pure_dom(ctx_str)?;
    let n = p.n;
    match p.hash_kind {
        HashKind::Shake => {
            let mut sh = Shake256::new()?;
            sh.update(&r[..n]);
            sh.update(&pk_seed[..n]);
            sh.update(&pk_root[..n]);
            sh.update(&dom);
            if !ctx_str.is_empty() {
                sh.update(ctx_str);
            }
            if !msg.is_empty() {
                sh.update(msg);
            }
            sh.finalize_xof().read(&mut out[..p.m]);
            Ok(())
        }
        HashKind::Sha2Cat1 => {
            let mut seed = [0u8; 2 * 16 + SHA256_BYTES + 4];
            seed[..16].copy_from_slice(&r[..16]);
            seed[16..32].copy_from_slice(&pk_seed[..16]);

            let mut sh = Sha256::new()?;
            sh.update(&r[..16])?;
            sh.update(&pk_seed[..16])?;
            sh.update(&pk_root[..16])?;
            sh.update(&dom)?;
            if !ctx_str.is_empty() {
                sh.update(ctx_str)?;
            }
            if !msg.is_empty() {
                sh.update(msg)?;
            }
            let digest = sh.finalize();
            seed[32..64].copy_from_slice(&digest);

            let mut pos = 0usize;
            let mut ctr = 0u32;
            while pos < p.m {
                seed[64..68].copy_from_slice(&ctr.to_be_bytes());
                let blk = Sha256::digest(&seed)?;
                let take = (p.m - pos).min(SHA256_BYTES);
                out[pos..pos + take].copy_from_slice(&blk[..take]);
                pos += take;
                ctr += 1;
            }
            Ok(())
        }
        HashKind::Sha2Cat35 => {
            let mut seed = [0u8; 2 * SLHDSA_MAX_N + SHA512_BYTES + 4];
            seed[..n].copy_from_slice(&r[..n]);
            seed[n..2 * n].copy_from_slice(&pk_seed[..n]);

            let mut sh = Sha512::new()?;
            sh.update(&r[..n])?;
            sh.update(&pk_seed[..n])?;
            sh.update(&pk_root[..n])?;
            sh.update(&dom)?;
            if !ctx_str.is_empty() {
                sh.update(ctx_str)?;
            }
            if !msg.is_empty() {
                sh.update(msg)?;
            }
            let digest = sh.finalize();
            seed[2 * n..2 * n + SHA512_BYTES].copy_from_slice(&digest);

            // For Cat 3/5, m <= 49 < 64 so one MGF1-SHA-512 block always suffices.
            let seed_len = 2 * n + SHA512_BYTES;
            seed[seed_len..seed_len + 4].copy_from_slice(&0u32.to_be_bytes());
            let blk = Sha512::digest(&seed[..seed_len + 4])?;
            out[..p.m].copy_from_slice(&blk[..p.m]);
            Ok(())
        }
    }
}

pub(super) fn f_batch(
    ctx: &SlhDsaCtx,
    out: &mut [[u8; SLHDSA_MAX_N]],
    adrs: &[Adrs],
    inputs: &[&[u8]],
    count: usize,
) {
    debug_assert!((1..=SLHDSA_MAX_LANES).contains(&count));
    let n = ctx.p.n;
    match ctx.ops {
        SlhDsaOps::Shake(kops) => {
            let mut bufs = [[0u8; 128]; SLHDSA_MAX_LANES];
            let in_len = n + SLHDSA_ADRS_BYTES + n;
            for i in 0..count {
                bufs[i][..n].copy_from_slice(&ctx.pk_seed[..n]);
                bufs[i][n..n + SLHDSA_ADRS_BYTES].copy_from_slice(&adrs[i].b);
                bufs[i][n + SLHDSA_ADRS_BYTES..in_len].copy_from_slice(&inputs[i][..n]);
            }
            shake_1blk_batch(ctx, kops, out, &bufs, in_len, count);
        }
        SlhDsaOps::Sha2Cat1 { sha256: s256, .. } | SlhDsaOps::Sha2Cat35 { sha256: s256, .. } => {
            // SHA-2 F always uses SHA-256 (22 + n <= 54 <= 55, always 1 block).
            let mut blks = [[0u8; 64]; SLHDSA_MAX_LANES];
            let total_bits = ((64 + SLHDSA_ADRSC_BYTES + n) as u64) << 3;
            for i in 0..count {
                adrs[i].compress(&mut blks[i][..SLHDSA_ADRSC_BYTES]);
                blks[i][SLHDSA_ADRSC_BYTES..SLHDSA_ADRSC_BYTES + n]
                    .copy_from_slice(&inputs[i][..n]);
                blks[i][SLHDSA_ADRSC_BYTES + n] = 0x80;
                blks[i][56..64].copy_from_slice(&total_bits.to_be_bytes());
            }
            sha256_1blk_batch(ctx, s256, out, &blks, count);
        }
    }
}

pub(super) fn h_one(ctx: &SlhDsaCtx, out: &mut [u8], adrs: &Adrs, left: &[u8], right: &[u8]) {
    let n = ctx.p.n;
    match ctx.ops {
        SlhDsaOps::Shake(kops) => {
            let mut buf = [0u8; 128];
            let in_len = n + SLHDSA_ADRS_BYTES + 2 * n;
            buf[..n].copy_from_slice(&ctx.pk_seed[..n]);
            buf[n..n + SLHDSA_ADRS_BYTES].copy_from_slice(&adrs.b);
            buf[n + SLHDSA_ADRS_BYTES..n + SLHDSA_ADRS_BYTES + n].copy_from_slice(&left[..n]);
            buf[n + SLHDSA_ADRS_BYTES + n..in_len].copy_from_slice(&right[..n]);
            shake_1blk_one(ctx, kops, out, &buf, in_len);
        }
        SlhDsaOps::Sha2Cat1 { sha256: s256, .. } => {
            // SHA-256: 22 + 32 = 54 <= 55 (1 block).
            let mut blk = [0u8; 64];
            let total_bits = ((64 + SLHDSA_ADRSC_BYTES + 32) as u64) << 3;
            adrs.compress(&mut blk[..SLHDSA_ADRSC_BYTES]);
            blk[SLHDSA_ADRSC_BYTES..SLHDSA_ADRSC_BYTES + 16].copy_from_slice(&left[..16]);
            blk[SLHDSA_ADRSC_BYTES + 16..SLHDSA_ADRSC_BYTES + 32].copy_from_slice(&right[..16]);
            blk[SLHDSA_ADRSC_BYTES + 32] = 0x80;
            blk[56..64].copy_from_slice(&total_bits.to_be_bytes());
            sha256_1blk_one(ctx, s256, out, &blk);
        }
        SlhDsaOps::Sha2Cat35 { sha512: s512, .. } => {
            // SHA-512: 22 + 2*n <= 86 <= 111 (1 block).
            let mut blk = [0u8; 128];
            let total_bits = ((128 + SLHDSA_ADRSC_BYTES + 2 * n) as u64) << 3;
            adrs.compress(&mut blk[..SLHDSA_ADRSC_BYTES]);
            blk[SLHDSA_ADRSC_BYTES..SLHDSA_ADRSC_BYTES + n].copy_from_slice(&left[..n]);
            blk[SLHDSA_ADRSC_BYTES + n..SLHDSA_ADRSC_BYTES + 2 * n].copy_from_slice(&right[..n]);
            blk[SLHDSA_ADRSC_BYTES + 2 * n] = 0x80;
            blk[120..128].copy_from_slice(&total_bits.to_be_bytes());
            sha512_1blk_one(ctx, s512, out, &blk);
        }
    }
}

pub(super) fn h_batch(
    ctx: &SlhDsaCtx,
    out: &mut [[u8; SLHDSA_MAX_N]],
    adrs: &[Adrs],
    left: &[&[u8]],
    right: &[&[u8]],
    count: usize,
) {
    debug_assert!((1..=SLHDSA_MAX_LANES).contains(&count));
    if count == 1 {
        h_one(ctx, &mut out[0], &adrs[0], left[0], right[0]);
        return;
    }
    let n = ctx.p.n;
    match ctx.ops {
        SlhDsaOps::Shake(kops) => {
            let mut bufs = [[0u8; 128]; SLHDSA_MAX_LANES];
            let in_len = n + SLHDSA_ADRS_BYTES + 2 * n;
            for i in 0..count {
                bufs[i][..n].copy_from_slice(&ctx.pk_seed[..n]);
                bufs[i][n..n + SLHDSA_ADRS_BYTES].copy_from_slice(&adrs[i].b);
                bufs[i][n + SLHDSA_ADRS_BYTES..n + SLHDSA_ADRS_BYTES + n]
                    .copy_from_slice(&left[i][..n]);
                bufs[i][n + SLHDSA_ADRS_BYTES + n..in_len].copy_from_slice(&right[i][..n]);
            }
            shake_1blk_batch(ctx, kops, out, &bufs, in_len, count);
        }
        SlhDsaOps::Sha2Cat1 { sha256: s256, .. } => {
            // SHA-256: 22 + 32 = 54 <= 55 (1 block).
            let mut blks = [[0u8; 64]; SLHDSA_MAX_LANES];
            let total_bits = ((64 + SLHDSA_ADRSC_BYTES + 32) as u64) << 3;
            for i in 0..count {
                adrs[i].compress(&mut blks[i][..SLHDSA_ADRSC_BYTES]);
                blks[i][SLHDSA_ADRSC_BYTES..SLHDSA_ADRSC_BYTES + 16]
                    .copy_from_slice(&left[i][..16]);
                blks[i][SLHDSA_ADRSC_BYTES + 16..SLHDSA_ADRSC_BYTES + 32]
                    .copy_from_slice(&right[i][..16]);
                blks[i][SLHDSA_ADRSC_BYTES + 32] = 0x80;
                blks[i][56..64].copy_from_slice(&total_bits.to_be_bytes());
            }
            sha256_1blk_batch(ctx, s256, out, &blks, count);
        }
        SlhDsaOps::Sha2Cat35 { sha512: s512, .. } => {
            // SHA-512: 22 + 2*n <= 86 <= 111 (1 block).
            let mut blks = [[0u8; 128]; SLHDSA_MAX_LANES];
            let total_bits = ((128 + SLHDSA_ADRSC_BYTES + 2 * n) as u64) << 3;
            for i in 0..count {
                adrs[i].compress(&mut blks[i][..SLHDSA_ADRSC_BYTES]);
                blks[i][SLHDSA_ADRSC_BYTES..SLHDSA_ADRSC_BYTES + n].copy_from_slice(&left[i][..n]);
                blks[i][SLHDSA_ADRSC_BYTES + n..SLHDSA_ADRSC_BYTES + 2 * n]
                    .copy_from_slice(&right[i][..n]);
                blks[i][SLHDSA_ADRSC_BYTES + 2 * n] = 0x80;
                blks[i][120..128].copy_from_slice(&total_bits.to_be_bytes());
            }
            sha512_1blk_batch(ctx, s512, out, &blks, count);
        }
    }
}

pub(super) fn t_l_batch(
    ctx: &SlhDsaCtx,
    out_flat: &mut [u8],
    adrs: &[Adrs],
    in_flat: &[u8],
    in_len: usize,
    count: usize,
) {
    debug_assert!((1..=SLHDSA_MAX_LANES).contains(&count));
    debug_assert!(in_len >= 128);
    if count == 1 {
        t_l(ctx, out_flat, &adrs[0], &in_flat[..in_len]);
        return;
    }
    match ctx.ops {
        SlhDsaOps::Shake(kops) => {
            shake_t_l_batch(ctx, kops, out_flat, adrs, in_flat, in_len, count);
        }
        SlhDsaOps::Sha2Cat1 { sha256: s256, .. } => {
            sha256_t_l_batch(ctx, s256, out_flat, adrs, in_flat, in_len, count);
        }
        SlhDsaOps::Sha2Cat35 { sha512: s512, .. } => {
            sha512_t_l_batch(ctx, s512, out_flat, adrs, in_flat, in_len, count);
        }
    }
}

pub(super) fn t_l(ctx: &SlhDsaCtx, out: &mut [u8], adrs: &Adrs, input: &[u8]) {
    debug_assert!(input.len() >= 128);
    match ctx.ops {
        SlhDsaOps::Shake(kops) => shake_t_l_one(ctx, kops, out, adrs, input),
        SlhDsaOps::Sha2Cat1 { sha256: s256, .. } => sha256_t_l_one(ctx, s256, out, adrs, input),
        SlhDsaOps::Sha2Cat35 { sha512: s512, .. } => sha512_t_l_one(ctx, s512, out, adrs, input),
    }
}

pub(super) fn wots_gen_chains(
    ctx: &SlhDsaCtx,
    spec: &WotsGenSpec<'_>,
    out: &mut [[u8; SLHDSA_MAX_N]],
    count: usize,
) {
    match ctx.ops {
        SlhDsaOps::Shake(kops) => shake_wots_gen_chains(ctx, kops, spec, out, count),
        SlhDsaOps::Sha2Cat1 { sha256, fused } | SlhDsaOps::Sha2Cat35 { sha256, fused, .. } => {
            if let Some(f) = fused {
                let args = SlhDsaWotsGenArgs {
                    sha256_mid: &ctx.sha256_mid,
                    sk_seed: &ctx.sk_seed[..ctx.p.n],
                    n: ctx.p.n,
                    layer: spec.layer,
                    tree: spec.tree,
                    kp: spec.kp,
                    chain: spec.chain,
                    count,
                };
                f.wots_gen_chains(&args, out);
            } else {
                sha2_wots_gen_chains(ctx, sha256, spec, out, count);
            }
        }
    }
}

pub(super) fn wots_chain_var(
    ctx: &SlhDsaCtx,
    spec: &WotsChainVarSpec<'_>,
    in_out: &mut [[u8; SLHDSA_MAX_N]],
    count: usize,
) {
    match ctx.ops {
        SlhDsaOps::Shake(kops) => shake_wots_chain_var(ctx, kops, spec, in_out, count),
        SlhDsaOps::Sha2Cat1 { sha256, fused } | SlhDsaOps::Sha2Cat35 { sha256, fused, .. } => {
            if let Some(f) = fused {
                let sk_seed = match spec.init {
                    WotsChainInit::FromPrf => Some(&ctx.sk_seed[..ctx.p.n]),
                    WotsChainInit::FromInput => None,
                };
                let args = SlhDsaWotsChainVarArgs {
                    sha256_mid: &ctx.sha256_mid,
                    sk_seed,
                    n: ctx.p.n,
                    layer: spec.layer,
                    tree: spec.tree,
                    kp: spec.kp,
                    chain: spec.chain,
                    start: spec.start,
                    steps: spec.steps,
                    count,
                };
                f.wots_chain_var(&args, in_out);
            } else {
                sha2_wots_chain_var(ctx, sha256, spec, in_out, count);
            }
        }
    }
}

pub(super) fn fors_gen_leaves(
    ctx: &SlhDsaCtx,
    spec: ForsLeavesSpec,
    sk_out: Option<&mut [u8]>,
    leaves_out: &mut [[u8; SLHDSA_MAX_N]],
    count: usize,
) {
    match ctx.ops {
        SlhDsaOps::Shake(kops) => {
            shake_fors_gen_leaves(ctx, kops, spec, sk_out, leaves_out, count);
        }
        SlhDsaOps::Sha2Cat1 { sha256, fused } | SlhDsaOps::Sha2Cat35 { sha256, fused, .. } => {
            if let Some(f) = fused {
                let args = SlhDsaForsLeavesArgs {
                    sha256_mid: &ctx.sha256_mid,
                    sk_seed: &ctx.sk_seed[..ctx.p.n],
                    n: ctx.p.n,
                    idx_tree: spec.idx_tree,
                    idx_leaf: spec.idx_leaf,
                    start_leaf: spec.start_leaf,
                    target_leaf: spec.target_leaf,
                    count,
                };
                f.fors_gen_leaves(&args, sk_out, leaves_out);
            } else {
                sha2_fors_gen_leaves(ctx, sha256, spec, sk_out, leaves_out, count);
            }
        }
    }
}
