//! CFRG X-Wing hybrid KEM (ML-KEM-768 + X25519 + SHA3-256).
//!
//! Decapsulation uses raw X25519 so low-order `ct_X` never creates an error oracle before the SHA3-256 combiner.

#![deny(unsafe_code)]

use core::fmt;

use crate::arch::{self, DitGuard};
use crate::ct::{SecretBuf, WipeOnErr, ct_eq, declassify_bool, verify_tag_eq, zeroize};
use crate::curve25519::{X25519, X25519_PK_BYTES, X25519_SK_BYTES, X25519Peer};
use crate::error::Error;
use crate::keccak::{
    SHA3_256_RATE, SHA3_DOMAIN_SEP, SHAKE_DOMAIN_SEP, SHAKE256_RATE, oneshot_with_ops,
};
use crate::mlkem::{
    MLKEM_WS_BYTES, MLKEM768_CT_BYTES, MLKEM768_DK_BYTES, MLKEM768_EK_BYTES, MlKem768, MlKem768Dk,
    MlKem768Ek,
};
use crate::ws::Workspace;

pub const XWING_SEED_BYTES: usize = 32;
pub const XWING_ENCAPS_RAND_BYTES: usize = 64;
pub const XWING_SS_BYTES: usize = 32;
pub const XWING_EK_BYTES: usize = MLKEM768_EK_BYTES + X25519_PK_BYTES;
pub const XWING_DK_BYTES: usize = MLKEM768_DK_BYTES + X25519_SK_BYTES + X25519_PK_BYTES;
pub const XWING_CT_BYTES: usize = MLKEM768_CT_BYTES + X25519_PK_BYTES;
pub const XWING_WS_BYTES: usize = MLKEM_WS_BYTES;

// ASCII domain label `\.//^\`.
const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];
const COMBINER_IN_BYTES: usize = 32 + 32 + 32 + 32 + XWING_LABEL.len();

pub struct XWing;

pub struct XWingEk {
    mlkem: MlKem768Ek,
    peer_x: X25519Peer,
    pk_x: [u8; X25519_PK_BYTES],
}

impl fmt::Debug for XWingEk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XWingEk")
            .field("mlkem", &self.mlkem)
            .field("peer_x", &self.peer_x)
            .finish()
    }
}

pub struct XWingDk {
    mlkem: MlKem768Dk,
    sk_x: [u8; X25519_SK_BYTES],
    pk_x: [u8; X25519_PK_BYTES],
}

impl fmt::Debug for XWingDk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XWingDk")
            .field("mlkem", &self.mlkem)
            .field("sk_x", &"[REDACTED]")
            .finish()
    }
}

impl Drop for XWingDk {
    fn drop(&mut self) {
        // Only `sk_x` is secret (`mlkem` wipes its own `s_hat`/`z`; `pk_x` is public).
        zeroize(&mut self.sk_x);
    }
}

enum XWingEkRef<'a> {
    Raw(&'a [u8]),
    Prepared(&'a XWingEk),
}

#[derive(Clone, Copy)]
enum XWingDkRef<'a> {
    Raw(&'a [u8]),
    Prepared(&'a XWingDk),
}

/// Caller must already hold `DitGuard`.
#[inline]
fn expand_seed_inner(
    seed32: &[u8; XWING_SEED_BYTES],
    expanded: &mut [u8; 96],
) -> Result<(), Error> {
    let kops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
    oneshot_with_ops(kops, SHAKE256_RATE, SHAKE_DOMAIN_SEP, seed32, expanded);
    Ok(())
}

/// Caller must already hold `DitGuard`.
fn combiner_into(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
    out: &mut [u8; XWING_SS_BYTES],
) -> Result<(), Error> {
    let kops = arch::keccak_ops().ok_or(Error::UnsupportedCpu)?;
    let mut buf = SecretBuf::<COMBINER_IN_BYTES>::zeroed();
    buf[0..32].copy_from_slice(ss_m);
    buf[32..64].copy_from_slice(ss_x);
    buf[64..96].copy_from_slice(ct_x);
    buf[96..128].copy_from_slice(pk_x);
    buf[128..134].copy_from_slice(&XWING_LABEL);
    oneshot_with_ops(kops, SHA3_256_RATE, SHA3_DOMAIN_SEP, buf.as_ref(), out);
    Ok(())
}

fn encaps_core(
    ek: XWingEkRef<'_>,
    ct_out: &mut [u8],
    ss_out: &mut [u8; XWING_SS_BYTES],
    rand64: &[u8; XWING_ENCAPS_RAND_BYTES],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    let mut ct_guard = WipeOnErr::new(ct_out);
    let mut ss_guard = WipeOnErr::new(&mut ss_out[..]);
    if ct_guard.len() != XWING_CT_BYTES {
        return Err(Error::InvalidInput);
    }
    if let XWingEkRef::Raw(bytes) = ek
        && bytes.len() != XWING_EK_BYTES
    {
        return Err(Error::InvalidInput);
    }
    let _dit = DitGuard::enter();
    let rand_m: &[u8; 32] = rand64[..32].try_into().expect("invariant: 64 >= 32");
    let rand_x: &[u8; 32] = rand64[32..64].try_into().expect("invariant: 64 >= 32");

    let mut ss_m = SecretBuf::<32>::zeroed();
    let mut ss_x = SecretBuf::<32>::zeroed();
    let (ct_x, pk_x): ([u8; 32], &[u8; 32]) = match ek {
        XWingEkRef::Prepared(p) => {
            let ct_x = X25519::public_from_secret(rand_x)?;
            *ss_x = p.peer_x.exchange_raw(rand_x)?;
            p.mlkem.encaps_inner(
                &mut ct_guard[..MLKEM768_CT_BYTES],
                ss_m.as_array_mut(),
                rand_m,
                ws,
            )?;
            (ct_x, &p.pk_x)
        }
        XWingEkRef::Raw(ek_bytes) => {
            let pk_x: &[u8; 32] = ek_bytes[MLKEM768_EK_BYTES..XWING_EK_BYTES]
                .try_into()
                .expect("invariant: XWING_EK_BYTES layout");
            MlKem768::encaps_inner(
                &mut ct_guard[..MLKEM768_CT_BYTES],
                ss_m.as_array_mut(),
                &ek_bytes[..MLKEM768_EK_BYTES],
                rand_m,
                ws,
            )?;
            let ct_x = X25519::public_from_secret(rand_x)?;
            *ss_x = X25519::exchange_raw(rand_x, pk_x)?;
            (ct_x, pk_x)
        }
    };
    ct_guard[MLKEM768_CT_BYTES..XWING_CT_BYTES].copy_from_slice(&ct_x);
    let ss_out_arr: &mut [u8; XWING_SS_BYTES] = (&mut *ss_guard)
        .try_into()
        .expect("invariant: ss_out is 32 B");
    combiner_into(ss_m.as_array(), ss_x.as_array(), &ct_x, pk_x, ss_out_arr)?;
    ct_guard.commit();
    ss_guard.commit();
    Ok(())
}

fn decaps_inner(
    dk: XWingDkRef<'_>,
    ss_out: &mut [u8; XWING_SS_BYTES],
    ct: &[u8],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    let ct_x: &[u8; 32] = ct[MLKEM768_CT_BYTES..XWING_CT_BYTES]
        .try_into()
        .expect("invariant: XWING_CT_BYTES layout");

    let mut ss_m = SecretBuf::<32>::zeroed();
    let (sk_x, pk_x): (&[u8; 32], &[u8; 32]) = match dk {
        XWingDkRef::Prepared(p) => {
            p.mlkem
                .decaps_inner(ss_m.as_array_mut(), &ct[..MLKEM768_CT_BYTES], ws)?;
            (&p.sk_x, &p.pk_x)
        }
        XWingDkRef::Raw(dk_bytes) => {
            let sk_x: &[u8; 32] = dk_bytes[MLKEM768_DK_BYTES..MLKEM768_DK_BYTES + 32]
                .try_into()
                .expect("invariant: XWING_DK_BYTES layout");
            let pk_x: &[u8; 32] = dk_bytes[MLKEM768_DK_BYTES + 32..XWING_DK_BYTES]
                .try_into()
                .expect("invariant: XWING_DK_BYTES layout");
            let derived = X25519::public_from_secret(sk_x)?;
            if !declassify_bool(ct_eq(&derived, pk_x)) {
                return Err(Error::InvalidKey);
            }
            MlKem768::decaps_inner(
                ss_m.as_array_mut(),
                &dk_bytes[..MLKEM768_DK_BYTES],
                &ct[..MLKEM768_CT_BYTES],
                ws,
            )?;
            (sk_x, pk_x)
        }
    };
    let mut ss_x = SecretBuf::<32>::zeroed();
    *ss_x = X25519::exchange_raw(sk_x, ct_x)?;
    combiner_into(ss_m.as_array(), ss_x.as_array(), ct_x, pk_x, ss_out)
}

fn decaps_core(
    dk: XWingDkRef<'_>,
    ss_out: &mut [u8; XWING_SS_BYTES],
    ct: &[u8],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    let mut ss_guard = WipeOnErr::new(&mut ss_out[..]);
    if ct.len() != XWING_CT_BYTES {
        return Err(Error::InvalidInput);
    }
    if let XWingDkRef::Raw(bytes) = dk
        && bytes.len() != XWING_DK_BYTES
    {
        return Err(Error::InvalidInput);
    }
    let _dit = DitGuard::enter();
    let ss_out_arr: &mut [u8; XWING_SS_BYTES] = (&mut *ss_guard)
        .try_into()
        .expect("invariant: ss_out is 32 B");
    decaps_inner(dk, ss_out_arr, ct, ws)?;
    ss_guard.commit();
    Ok(())
}

fn decaps_checked_core(
    dk: XWingDkRef<'_>,
    ss_out: &mut [u8; XWING_SS_BYTES],
    ct: &[u8],
    ws: &mut Workspace<'_>,
) -> Result<(), Error> {
    let mut ss_guard = WipeOnErr::new(&mut ss_out[..]);
    if ct.len() != XWING_CT_BYTES {
        return Err(Error::InvalidInput);
    }
    if let XWingDkRef::Raw(bytes) = dk
        && bytes.len() != XWING_DK_BYTES
    {
        return Err(Error::InvalidInput);
    }
    let _dit = DitGuard::enter();
    let mut ss1 = SecretBuf::<XWING_SS_BYTES>::zeroed();
    let mut ss2 = SecretBuf::<XWING_SS_BYTES>::zeroed();
    decaps_inner(dk, ss1.as_array_mut(), ct, ws)?;
    decaps_inner(dk, ss2.as_array_mut(), ct, ws)?;
    if !verify_tag_eq(ss1.as_array(), ss2.as_array()) {
        return Err(Error::Internal);
    }
    ss_guard.copy_from_slice(ss1.as_array());
    ss_guard.commit();
    Ok(())
}

impl XWingEk {
    pub fn new(ek_bytes: &[u8], ws: &mut Workspace<'_>) -> Result<Self, Error> {
        if ek_bytes.len() != XWING_EK_BYTES {
            return Err(Error::InvalidInput);
        }
        let mlkem = MlKem768Ek::new(&ek_bytes[..MLKEM768_EK_BYTES], ws)?;
        let pk_x: [u8; 32] = ek_bytes[MLKEM768_EK_BYTES..XWING_EK_BYTES]
            .try_into()
            .expect("invariant: XWING_EK_BYTES = MLKEM768_EK_BYTES + 32");
        let peer_x = X25519Peer::new(&pk_x)?;
        Ok(Self {
            mlkem,
            peer_x,
            pk_x,
        })
    }

    pub fn encaps(
        &self,
        ct_out: &mut [u8],
        ss_out: &mut [u8; XWING_SS_BYTES],
        rand64: &[u8; XWING_ENCAPS_RAND_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        encaps_core(XWingEkRef::Prepared(self), ct_out, ss_out, rand64, ws)
    }
}

impl XWingDk {
    #[inline]
    fn zeroed() -> Self {
        Self {
            mlkem: MlKem768Dk::zeroed(),
            sk_x: [0u8; X25519_SK_BYTES],
            pk_x: [0u8; X25519_PK_BYTES],
        }
    }

    fn from_seed_into(
        dk: &mut Self,
        seed32: &[u8; XWING_SEED_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        let mut expanded = SecretBuf::<96>::zeroed();
        expand_seed_inner(seed32, expanded.as_array_mut())?;

        let mlkem_seed: &[u8; 64] = expanded[..64].try_into().expect("invariant: 96 >= 64");
        let sk_x: &[u8; 32] = expanded[64..96].try_into().expect("invariant: 96 >= 96");
        MlKem768Dk::from_seed_into(&mut dk.mlkem, mlkem_seed, ws)?;
        dk.sk_x = *sk_x;
        dk.pk_x = X25519::public_from_secret(sk_x)?;
        Ok(())
    }

    pub fn from_seed(
        seed32: &[u8; XWING_SEED_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<Self, Error> {
        // Single return local so NRVO populates the caller's `sret` slot without a secret stack copy.
        let mut out: Result<Self, Error> = Ok(Self::zeroed());
        if let Ok(dk) = &mut out {
            let _dit = DitGuard::enter();
            if let Err(e) = Self::from_seed_into(dk, seed32, ws) {
                out = Err(e);
            }
        }
        out
    }

    fn from_expanded_into(
        dk: &mut Self,
        dk_bytes: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        MlKem768Dk::from_expanded_into(&mut dk.mlkem, &dk_bytes[..MLKEM768_DK_BYTES], ws)?;
        let sk_x: &[u8; 32] = dk_bytes[MLKEM768_DK_BYTES..MLKEM768_DK_BYTES + 32]
            .try_into()
            .expect("invariant: XWING_DK_BYTES layout");
        let pk_x: &[u8; 32] = dk_bytes[MLKEM768_DK_BYTES + 32..XWING_DK_BYTES]
            .try_into()
            .expect("invariant: XWING_DK_BYTES layout");
        let derived = X25519::public_from_secret(sk_x)?;
        if !declassify_bool(ct_eq(&derived, pk_x)) {
            return Err(Error::InvalidKey);
        }
        dk.sk_x = *sk_x;
        dk.pk_x = *pk_x;
        Ok(())
    }

    pub fn from_expanded(dk_bytes: &[u8], ws: &mut Workspace<'_>) -> Result<Self, Error> {
        if dk_bytes.len() != XWING_DK_BYTES {
            return Err(Error::InvalidInput);
        }
        // Single return local so NRVO populates the caller's `sret` slot without a secret stack copy.
        let mut out: Result<Self, Error> = Ok(Self::zeroed());
        if let Ok(dk) = &mut out {
            let _dit = DitGuard::enter();
            if let Err(e) = Self::from_expanded_into(dk, dk_bytes, ws) {
                out = Err(e);
            }
        }
        out
    }

    pub fn decaps(
        &self,
        ss_out: &mut [u8; XWING_SS_BYTES],
        ct: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        decaps_core(XWingDkRef::Prepared(self), ss_out, ct, ws)
    }

    /// Decapsulates twice and compares both outputs in constant time, returning [`Error::Internal`] on mismatch.
    pub fn decaps_checked(
        &self,
        ss_out: &mut [u8; XWING_SS_BYTES],
        ct: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        decaps_checked_core(XWingDkRef::Prepared(self), ss_out, ct, ws)
    }
}

impl XWing {
    pub fn keygen_from_seed(
        ek_out: &mut [u8],
        dk_out: Option<&mut [u8]>,
        seed32: &[u8; XWING_SEED_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        let mut ek_guard = WipeOnErr::new(ek_out);
        let mut dk_guard = dk_out.map(WipeOnErr::new);
        if ek_guard.len() != XWING_EK_BYTES
            || dk_guard.as_ref().is_some_and(|d| d.len() != XWING_DK_BYTES)
        {
            return Err(Error::InvalidInput);
        }
        let _dit = DitGuard::enter();
        let mut expanded = SecretBuf::<96>::zeroed();
        expand_seed_inner(seed32, expanded.as_array_mut())?;

        let mlkem_seed: &[u8; 64] = expanded[..64].try_into().expect("invariant: 96 >= 64");
        let sk_x: &[u8; 32] = expanded[64..96].try_into().expect("invariant: 96 >= 96");
        MlKem768::keygen_from_seed_inner(
            &mut ek_guard[..MLKEM768_EK_BYTES],
            dk_guard.as_deref_mut().map(|d| &mut d[..MLKEM768_DK_BYTES]),
            mlkem_seed,
            ws,
        )?;
        let pk_x = X25519::public_from_secret(sk_x)?;
        ek_guard[MLKEM768_EK_BYTES..XWING_EK_BYTES].copy_from_slice(&pk_x);
        if let Some(ref mut d) = dk_guard {
            d[MLKEM768_DK_BYTES..MLKEM768_DK_BYTES + 32].copy_from_slice(sk_x);
            d[MLKEM768_DK_BYTES + 32..XWING_DK_BYTES].copy_from_slice(&pk_x);
        }
        ek_guard.commit();
        if let Some(d) = dk_guard {
            d.commit();
        }
        Ok(())
    }

    pub fn encaps(
        ct_out: &mut [u8],
        ss_out: &mut [u8; XWING_SS_BYTES],
        ek_bytes: &[u8],
        rand64: &[u8; XWING_ENCAPS_RAND_BYTES],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        encaps_core(XWingEkRef::Raw(ek_bytes), ct_out, ss_out, rand64, ws)
    }

    pub fn decaps(
        ss_out: &mut [u8; XWING_SS_BYTES],
        dk_bytes: &[u8],
        ct: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        decaps_core(XWingDkRef::Raw(dk_bytes), ss_out, ct, ws)
    }

    /// Decapsulates twice and compares both outputs in constant time, returning [`Error::Internal`] on mismatch.
    pub fn decaps_checked(
        ss_out: &mut [u8; XWING_SS_BYTES],
        dk_bytes: &[u8],
        ct: &[u8],
        ws: &mut Workspace<'_>,
    ) -> Result<(), Error> {
        decaps_checked_core(XWingDkRef::Raw(dk_bytes), ss_out, ct, ws)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::CapMaskGuard;

    #[test]
    fn xwing_roundtrip_prepared_and_tamper() {
        let _guard = CapMaskGuard::new();
        let seed = [0x33u8; XWING_SEED_BYTES];
        let rand = [0x77u8; XWING_ENCAPS_RAND_BYTES];
        let mut ws_buf = std::vec![0u8; XWING_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);

        let mut ek = [0u8; XWING_EK_BYTES];
        let mut dk = [0u8; XWING_DK_BYTES];
        XWing::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).unwrap();

        let mut ct = [0u8; XWING_CT_BYTES];
        let mut ss_enc = [0u8; XWING_SS_BYTES];
        XWing::encaps(&mut ct, &mut ss_enc, &ek, &rand, &mut ws).unwrap();

        let mut ss_dec = [0u8; XWING_SS_BYTES];
        XWing::decaps(&mut ss_dec, &dk, &ct, &mut ws).unwrap();
        assert_eq!(ss_enc, ss_dec);

        let ek_p = XWingEk::new(&ek, &mut ws).unwrap();
        let dk_p = XWingDk::from_seed(&seed, &mut ws).unwrap();
        let dk_e = XWingDk::from_expanded(&dk, &mut ws).unwrap();

        let mut ct_p = [0u8; XWING_CT_BYTES];
        let mut ss_p = [0u8; XWING_SS_BYTES];
        ek_p.encaps(&mut ct_p, &mut ss_p, &rand, &mut ws).unwrap();
        assert_eq!(ct_p, ct);
        assert_eq!(ss_p, ss_enc);

        let mut ss_dp = [0u8; XWING_SS_BYTES];
        dk_p.decaps(&mut ss_dp, &ct, &mut ws).unwrap();
        assert_eq!(ss_dp, ss_enc);
        let mut ss_de = [0u8; XWING_SS_BYTES];
        dk_e.decaps(&mut ss_de, &ct, &mut ws).unwrap();
        assert_eq!(ss_de, ss_enc);

        let mut bad_ct = ct;
        bad_ct[MLKEM768_CT_BYTES..XWING_CT_BYTES].fill(0);
        let mut ss_low = [0u8; XWING_SS_BYTES];
        dk_p.decaps(&mut ss_low, &bad_ct, &mut ws).unwrap();
        assert_ne!(ss_low, ss_enc);

        let mut bad_dk = dk;
        bad_dk[XWING_DK_BYTES - 1] ^= 1;
        assert!(matches!(
            XWingDk::from_expanded(&bad_dk, &mut ws),
            Err(Error::InvalidKey)
        ));
    }
}
