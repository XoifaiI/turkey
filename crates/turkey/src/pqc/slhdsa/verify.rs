use core::fmt;
use core::marker::PhantomData;

use crate::ct::ct_eq;
use crate::error::Error;
use crate::ws::{PublicArena, Workspace};

use super::hash::{
    ADRS_WOTS_HASH, Adrs, SlhDsaCtx, SlhDsaOps, h_msg, msg_len_ok, precompute_midstates,
};
use super::params::{
    ParamsDesc, SLHDSA_MAX_CTX_BYTES, SLHDSA_MAX_M, SLHDSA_MAX_N, SLHDSA_WS_BYTES, SlhDsaParams,
};
use super::tree::{fors_pk_from_sig, wots_pk_from_sig, xmss_root_from_auth};

pub(super) struct VerifyKeyRef<'a> {
    pub(super) pk_seed: &'a [u8],
    pub(super) pk_root: &'a [u8],
    pub(super) sha256_mid: [u32; 8],
    pub(super) sha512_mid: [u64; 8],
}

pub(super) struct VerifyInputs<'a> {
    pub(super) sig: &'a [u8],
    pub(super) msg: &'a [u8],
    pub(super) ctx_str: &'a [u8],
}

pub struct SlhDsaVerifier<P: SlhDsaParams> {
    sha256_mid: [u32; 8],
    sha512_mid: [u64; 8],
    pk_seed: [u8; SLHDSA_MAX_N],
    pk_root: [u8; SLHDSA_MAX_N],
    _marker: PhantomData<P>,
}

impl<P: SlhDsaParams> fmt::Debug for SlhDsaVerifier<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsaVerifier").field("n", &P::N).finish()
    }
}

#[inline]
#[must_use]
fn load_be_var(src: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in src {
        acc = (acc << 8) | u64::from(b);
    }
    acc
}

#[inline]
#[must_use]
pub(super) fn parse_digest(p: &ParamsDesc, digest: &[u8]) -> (u64, u32) {
    let tmp_tree = &digest[p.md_bytes..p.md_bytes + p.tree_bytes];
    let tmp_leaf = &digest[p.md_bytes + p.tree_bytes..p.md_bytes + p.tree_bytes + p.leaf_bytes];
    let tree = load_be_var(tmp_tree);
    let tree_mask = if p.tree_bits == 64 {
        u64::MAX
    } else {
        (1u64 << p.tree_bits) - 1
    };
    let leaf = load_be_var(tmp_leaf) as u32;
    let leaf_mask = (1u32 << p.hp) - 1;
    (tree & tree_mask, leaf & leaf_mask)
}

#[inline]
fn validate_verify_args(p: &ParamsDesc, sig: &[u8], msg: &[u8], ctx: &[u8]) -> Result<(), Error> {
    if sig.len() != p.sig_bytes
        || ctx.len() > SLHDSA_MAX_CTX_BYTES
        || !msg_len_ok(p, ctx.len(), msg.len())
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

pub(super) fn verify_core(
    ops: SlhDsaOps,
    p: ParamsDesc,
    key: &VerifyKeyRef<'_>,
    inp: VerifyInputs<'_>,
    arena: &mut PublicArena<'_>,
) -> Result<(), Error> {
    let n = p.n;
    let mut digest = [0u8; SLHDSA_MAX_M];
    h_msg(
        &p,
        &mut digest,
        &inp.sig[..n],
        key.pk_seed,
        key.pk_root,
        inp.ctx_str,
        inp.msg,
    )?;
    let (idx_tree, idx_leaf) = parse_digest(&p, &digest);

    let ctx = SlhDsaCtx::new(ops, p, key.pk_seed, None, key.sha256_mid, key.sha512_mid);

    let fors_bytes = p.k * (1 + p.a as usize) * n;
    let sig_fors = &inp.sig[n..n + fors_bytes];
    let mut sig_ht = &inp.sig[n + fors_bytes..];

    let mut node = [0u8; SLHDSA_MAX_N];
    fors_pk_from_sig(
        &ctx, &mut node, sig_fors, &digest, idx_tree, idx_leaf, arena,
    )?;

    let wots_bytes = p.len * n;
    let auth_bytes = (p.hp as usize) * n;
    let leaf_mask = (1u32 << p.hp) - 1;
    let mut cur_tree = idx_tree;
    let mut cur_leaf = idx_leaf;

    for layer in 0..(p.d as u32) {
        let wots_sig = &sig_ht[..wots_bytes];
        let auth_path = &sig_ht[wots_bytes..wots_bytes + auth_bytes];
        sig_ht = &sig_ht[wots_bytes + auth_bytes..];

        let mut wots_adrs = Adrs::zero();
        wots_adrs.set_layer(layer);
        wots_adrs.set_tree(cur_tree);
        wots_adrs.set_type_and_clear(ADRS_WOTS_HASH);
        wots_adrs.set_keypair(cur_leaf);

        let mut leaf = [0u8; SLHDSA_MAX_N];
        wots_pk_from_sig(&ctx, &mut leaf, wots_sig, &node, &wots_adrs, arena)?;
        xmss_root_from_auth(&ctx, &mut node, &leaf, layer, cur_tree, cur_leaf, auth_path);

        cur_leaf = (cur_tree & u64::from(leaf_mask)) as u32;
        cur_tree >>= p.hp;
    }

    if ct_eq(&node[..n], &key.pk_root[..n]) {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}

pub(super) fn verify_raw<P: SlhDsaParams>(
    pk_bytes: &[u8],
    sig: &[u8],
    msg: &[u8],
    ctx: &[u8],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    let p = P::DESC;
    if pk_bytes.len() != p.pk_bytes {
        return Err(Error::InvalidInput);
    }
    validate_verify_args(&p, sig, msg, ctx)?;
    let ops = SlhDsaOps::fetch(&p)?;
    if ws.remaining() < SLHDSA_WS_BYTES {
        return Err(Error::BufferTooSmall);
    }
    let n = p.n;
    let pk_seed = &pk_bytes[..n];
    let pk_root = &pk_bytes[n..2 * n];
    let (sha256_mid, sha512_mid) = precompute_midstates(ops, &p, pk_seed);
    let key_ref = VerifyKeyRef {
        pk_seed,
        pk_root,
        sha256_mid,
        sha512_mid,
    };
    ws.public_scope(|arena| {
        verify_core(
            ops,
            p,
            &key_ref,
            VerifyInputs {
                sig,
                msg,
                ctx_str: ctx,
            },
            arena,
        )
    })
}

impl<P: SlhDsaParams> SlhDsaVerifier<P> {
    pub fn new(pk_bytes: &[u8]) -> Result<Self, Error> {
        let p = P::DESC;
        if pk_bytes.len() != p.pk_bytes {
            return Err(Error::InvalidInput);
        }
        let ops = SlhDsaOps::fetch(&p)?;
        let n = p.n;
        let mut pk_seed = [0u8; SLHDSA_MAX_N];
        let mut pk_root = [0u8; SLHDSA_MAX_N];
        pk_seed[..n].copy_from_slice(&pk_bytes[..n]);
        pk_root[..n].copy_from_slice(&pk_bytes[n..2 * n]);
        let (sha256_mid, sha512_mid) = precompute_midstates(ops, &p, &pk_seed);
        Ok(Self {
            sha256_mid,
            sha512_mid,
            pk_seed,
            pk_root,
            _marker: PhantomData,
        })
    }

    pub fn verify(
        &self,
        sig: &[u8],
        msg: &[u8],
        ctx: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        let p = P::DESC;
        validate_verify_args(&p, sig, msg, ctx)?;
        let ops = SlhDsaOps::fetch(&p)?;
        if ws.remaining() < SLHDSA_WS_BYTES {
            return Err(Error::BufferTooSmall);
        }
        let key_ref = VerifyKeyRef {
            pk_seed: &self.pk_seed,
            pk_root: &self.pk_root,
            sha256_mid: self.sha256_mid,
            sha512_mid: self.sha512_mid,
        };
        ws.public_scope(|arena| {
            verify_core(
                ops,
                p,
                &key_ref,
                VerifyInputs {
                    sig,
                    msg,
                    ctx_str: ctx,
                },
                arena,
            )
        })
    }
}
