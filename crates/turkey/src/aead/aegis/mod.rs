mod mac;

use core::marker::PhantomData;

pub use self::mac::{AegisMac, AegisMacKey};
pub(crate) use self::private::AegisVariant;
use crate::Error;
use crate::arch::{self, AegisOps, AegisStateBuf, DitGuard};
use crate::ct::{SecretBuf, verify_tag_eq, zeroize};
use crate::iov::{SliceReader, SliceWriter, sum_lens, sum_mut_lens, zeroize_slices};

pub const TAG128_BYTES: usize = 16;
pub const TAG256_BYTES: usize = 32;

// RFC 10032 byte bound; fits in `u64` after `<< 3` bit-length encoding.
pub(super) const AEGIS_MAX_BYTES: u64 = (1u64 << 61) - 1;
pub(super) const MAX_RATE_BYTES: usize = 128;

pub trait AegisParams: private::Sealed {
    const KEY_BYTES: usize;
    const NONCE_BYTES: usize;
    const RATE_BYTES: usize;
}

pub(crate) mod private {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(usize)]
    pub enum AegisVariant {
        Aegis128L = 0,
        Aegis128X2 = 1,
        Aegis128X4 = 2,
        Aegis256 = 3,
        Aegis256X2 = 4,
        Aegis256X4 = 5,
    }

    pub trait Sealed {
        const VARIANT: AegisVariant;
    }
}

pub struct Aegis<P: AegisParams>(PhantomData<P>);

pub(super) struct AegisState(AegisStateBuf);

impl AegisState {
    #[inline]
    #[must_use]
    pub(super) const fn zeroed() -> Self {
        Self(AegisStateBuf::zeroed())
    }

    #[inline]
    pub(super) fn as_raw(&self) -> &AegisStateBuf {
        &self.0
    }

    #[inline]
    pub(super) fn as_raw_mut(&mut self) -> &mut AegisStateBuf {
        &mut self.0
    }

    #[inline]
    #[must_use]
    pub(super) fn clone_state(&self) -> Self {
        let mut copy = Self::zeroed();
        copy.0.bytes.copy_from_slice(&self.0.bytes);
        copy
    }
}

impl Drop for AegisState {
    #[inline]
    fn drop(&mut self) {
        zeroize(&mut self.0.bytes);
    }
}

#[derive(Clone, Copy)]
enum CipherDirection {
    Encrypt,
    Decrypt,
}

macro_rules! define_aegis_variant {
    ($param:ident, $alias:ident, $mac_key:ident, $mac:ident, $variant:expr, $key:expr, $nonce:expr, $rate:expr) => {
        const _: () = assert!($rate <= MAX_RATE_BYTES);

        #[derive(Debug, Clone, Copy)]
        pub enum $param {}
        impl private::Sealed for $param {
            const VARIANT: AegisVariant = $variant;
        }
        impl AegisParams for $param {
            const KEY_BYTES: usize = $key;
            const NONCE_BYTES: usize = $nonce;
            const RATE_BYTES: usize = $rate;
        }
        pub type $alias = Aegis<$param>;
        pub type $mac_key = AegisMacKey<$param>;
        pub type $mac = AegisMac<$param>;
    };
}

define_aegis_variant!(
    Aegis128LParams,
    Aegis128L,
    Aegis128LMacKey,
    Aegis128LMac,
    AegisVariant::Aegis128L,
    16,
    16,
    32
);
define_aegis_variant!(
    Aegis128X2Params,
    Aegis128X2,
    Aegis128X2MacKey,
    Aegis128X2Mac,
    AegisVariant::Aegis128X2,
    16,
    16,
    64
);
define_aegis_variant!(
    Aegis128X4Params,
    Aegis128X4,
    Aegis128X4MacKey,
    Aegis128X4Mac,
    AegisVariant::Aegis128X4,
    16,
    16,
    128
);
define_aegis_variant!(
    Aegis256Params,
    Aegis256,
    Aegis256MacKey,
    Aegis256Mac,
    AegisVariant::Aegis256,
    32,
    32,
    16
);
define_aegis_variant!(
    Aegis256X2Params,
    Aegis256X2,
    Aegis256X2MacKey,
    Aegis256X2Mac,
    AegisVariant::Aegis256X2,
    32,
    32,
    32
);
define_aegis_variant!(
    Aegis256X4Params,
    Aegis256X4,
    Aegis256X4MacKey,
    Aegis256X4Mac,
    AegisVariant::Aegis256X4,
    32,
    32,
    64
);

#[inline]
fn is_valid_tag_len(len: usize) -> bool {
    len == TAG128_BYTES || len == TAG256_BYTES
}

fn check_aead_lengths(
    key_len: usize,
    nonce_len: usize,
    aad_len: usize,
    msg_len: usize,
    want_k: usize,
    want_n: usize,
) -> Result<(), Error> {
    let Ok(aad) = u64::try_from(aad_len) else {
        return Err(Error::InvalidInput);
    };
    let Ok(msg) = u64::try_from(msg_len) else {
        return Err(Error::InvalidInput);
    };
    if key_len != want_k || nonce_len != want_n || aad > AEGIS_MAX_BYTES || msg > AEGIS_MAX_BYTES {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn check_slice_totals(aad_total: u64, src_total: u64, dst_total: u64) -> Result<usize, Error> {
    if src_total != dst_total || aad_total > AEGIS_MAX_BYTES || src_total > AEGIS_MAX_BYTES {
        return Err(Error::InvalidInput);
    }
    usize::try_from(src_total).map_err(|_| Error::InvalidInput)
}

fn absorb_slices<P: AegisParams>(ops: &AegisOps, state: &mut AegisState, slices: &[&[u8]]) {
    let rate = P::RATE_BYTES;
    let mut buf = SecretBuf::<MAX_RATE_BYTES>::zeroed();
    let mut buf_len = 0usize;
    for &slice in slices {
        let mut src = slice;
        if src.is_empty() {
            continue;
        }
        if buf_len > 0 {
            let take = (rate - buf_len).min(src.len());
            buf[buf_len..buf_len + take].copy_from_slice(&src[..take]);
            buf_len += take;
            src = &src[take..];
            if buf_len == rate {
                ops.absorb_blocks(state.as_raw_mut(), &buf[..rate], 1);
                buf_len = 0;
            }
        }
        let full_blocks = src.len() / rate;
        if full_blocks > 0 {
            let consumed = full_blocks * rate;
            ops.absorb_blocks(state.as_raw_mut(), &src[..consumed], full_blocks);
            src = &src[consumed..];
        }
        if !src.is_empty() {
            buf[..src.len()].copy_from_slice(src);
            buf_len = src.len();
        }
    }
    if buf_len > 0 {
        buf[buf_len..rate].fill(0);
        ops.absorb_blocks(state.as_raw_mut(), &buf[..rate], 1);
    }
}

fn process_slices<P: AegisParams>(
    ops: &AegisOps,
    state: &mut AegisState,
    dir: CipherDirection,
    src_slices: &[&[u8]],
    dst_slices: &mut [&mut [u8]],
    total_len: usize,
) {
    let rate = P::RATE_BYTES;
    let mut in_blk = SecretBuf::<MAX_RATE_BYTES>::zeroed();
    let mut out_blk = SecretBuf::<MAX_RATE_BYTES>::zeroed();
    let mut reader = SliceReader::new(src_slices);
    let mut writer = SliceWriter::new(dst_slices);
    let mut rem = total_len;

    while rem >= rate {
        let direct_blks = {
            let r = reader.peek().len();
            let w = writer.peek_mut().len();
            r.min(w) / rate
        };
        if direct_blks > 0 {
            let bytes = direct_blks * rate;
            let src = reader.peek();
            let dst = writer.peek_mut();
            match dir {
                CipherDirection::Encrypt => {
                    ops.enc_blocks(
                        state.as_raw_mut(),
                        &mut dst[..bytes],
                        &src[..bytes],
                        direct_blks,
                    );
                }
                CipherDirection::Decrypt => {
                    ops.dec_blocks(
                        state.as_raw_mut(),
                        &mut dst[..bytes],
                        &src[..bytes],
                        direct_blks,
                    );
                }
            }
            reader.consume(bytes);
            writer.consume(bytes);
            rem -= bytes;
        } else {
            reader.read_exact(&mut in_blk[..rate]);
            match dir {
                CipherDirection::Encrypt => {
                    ops.enc_blocks(state.as_raw_mut(), &mut out_blk[..rate], &in_blk[..rate], 1);
                }
                CipherDirection::Decrypt => {
                    ops.dec_blocks(state.as_raw_mut(), &mut out_blk[..rate], &in_blk[..rate], 1);
                }
            }
            writer.write_all(&out_blk[..rate]);
            rem -= rate;
        }
    }

    if rem > 0 {
        match dir {
            CipherDirection::Encrypt => {
                // RFC 10032: zero-pad the partial plaintext block, run full enc, truncate ct.
                in_blk[..rate].fill(0);
                reader.read_exact(&mut in_blk[..rem]);
                ops.enc_blocks(state.as_raw_mut(), &mut out_blk[..rate], &in_blk[..rate], 1);
                writer.write_all(&out_blk[..rem]);
            }
            CipherDirection::Decrypt => {
                reader.read_exact(&mut in_blk[..rem]);
                ops.dec_partial(state.as_raw_mut(), &mut out_blk[..rem], &in_blk[..rem]);
                writer.write_all(&out_blk[..rem]);
            }
        }
    }
}

impl<P: AegisParams> Aegis<P> {
    pub fn seal(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        pt: &[u8],
        ct_out: &mut [u8],
    ) -> Result<[u8; TAG128_BYTES], Error> {
        let mut tag = [0u8; TAG128_BYTES];
        Self::seal_tag(key, nonce, aad, pt, ct_out, &mut tag)?;
        Ok(tag)
    }

    pub fn seal_256(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        pt: &[u8],
        ct_out: &mut [u8],
    ) -> Result<[u8; TAG256_BYTES], Error> {
        let mut tag = [0u8; TAG256_BYTES];
        Self::seal_tag(key, nonce, aad, pt, ct_out, &mut tag)?;
        Ok(tag)
    }

    fn seal_tag(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        pt: &[u8],
        ct_out: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<(), Error> {
        if ct_out.len() != pt.len() {
            return Err(Error::InvalidInput);
        }
        check_aead_lengths(
            key.len(),
            nonce.len(),
            aad.len(),
            pt.len(),
            P::KEY_BYTES,
            P::NONCE_BYTES,
        )?;
        let Some(ops) = arch::aegis_ops(P::VARIANT) else {
            zeroize(ct_out);
            return Err(Error::UnsupportedCpu);
        };
        let _dit = DitGuard::enter();
        ops.seal_oneshot(ct_out, tag_out, key, nonce, aad, pt);
        Ok(())
    }

    pub fn seal_in_place(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG128_BYTES], Error> {
        let mut tag = [0u8; TAG128_BYTES];
        Self::seal_in_place_tag(key, nonce, aad, buf, &mut tag)?;
        Ok(tag)
    }

    pub fn seal_in_place_256(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG256_BYTES], Error> {
        let mut tag = [0u8; TAG256_BYTES];
        Self::seal_in_place_tag(key, nonce, aad, buf, &mut tag)?;
        Ok(tag)
    }

    fn seal_in_place_tag(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        buf: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<(), Error> {
        check_aead_lengths(
            key.len(),
            nonce.len(),
            aad.len(),
            buf.len(),
            P::KEY_BYTES,
            P::NONCE_BYTES,
        )?;
        let ops = arch::aegis_ops(P::VARIANT).ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        ops.seal_in_place(buf, tag_out, key, nonce, aad);
        Ok(())
    }

    /// Accepts a 16- or 32-byte `tag`; zeroizes `pt_out` on [`Error::BadTag`].
    pub fn open(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8],
        pt_out: &mut [u8],
    ) -> Result<(), Error> {
        if pt_out.len() != ct.len() || !is_valid_tag_len(tag.len()) {
            return Err(Error::InvalidInput);
        }
        check_aead_lengths(
            key.len(),
            nonce.len(),
            aad.len(),
            ct.len(),
            P::KEY_BYTES,
            P::NONCE_BYTES,
        )?;
        let Some(ops) = arch::aegis_ops(P::VARIANT) else {
            zeroize(pt_out);
            return Err(Error::UnsupportedCpu);
        };
        let _dit = DitGuard::enter();
        let mut expected = SecretBuf::<TAG256_BYTES>::zeroed();
        let exp_slice = &mut expected[..tag.len()];
        ops.open_oneshot(pt_out, exp_slice, key, nonce, aad, ct);
        if !verify_tag_eq(exp_slice, tag) {
            zeroize(pt_out);
            return Err(Error::BadTag);
        }
        Ok(())
    }

    /// Accepts a 16- or 32-byte `tag`; zeroizes `buf` on [`Error::BadTag`].
    pub fn open_in_place(
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        if !is_valid_tag_len(tag.len()) {
            return Err(Error::InvalidInput);
        }
        check_aead_lengths(
            key.len(),
            nonce.len(),
            aad.len(),
            buf.len(),
            P::KEY_BYTES,
            P::NONCE_BYTES,
        )?;
        let ops = arch::aegis_ops(P::VARIANT).ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut expected = SecretBuf::<TAG256_BYTES>::zeroed();
        let exp_slice = &mut expected[..tag.len()];
        ops.open_in_place(buf, exp_slice, key, nonce, aad);
        if !verify_tag_eq(exp_slice, tag) {
            zeroize(buf);
            return Err(Error::BadTag);
        }
        Ok(())
    }

    pub fn seal_slices(
        key: &[u8],
        nonce: &[u8],
        aad_slices: &[&[u8]],
        pt_slices: &[&[u8]],
        ct_slices: &mut [&mut [u8]],
    ) -> Result<[u8; TAG128_BYTES], Error> {
        let mut tag = [0u8; TAG128_BYTES];
        Self::seal_slices_tag(key, nonce, aad_slices, pt_slices, ct_slices, &mut tag)?;
        Ok(tag)
    }

    pub fn seal_slices_256(
        key: &[u8],
        nonce: &[u8],
        aad_slices: &[&[u8]],
        pt_slices: &[&[u8]],
        ct_slices: &mut [&mut [u8]],
    ) -> Result<[u8; TAG256_BYTES], Error> {
        let mut tag = [0u8; TAG256_BYTES];
        Self::seal_slices_tag(key, nonce, aad_slices, pt_slices, ct_slices, &mut tag)?;
        Ok(tag)
    }

    fn seal_slices_tag(
        key: &[u8],
        nonce: &[u8],
        aad_slices: &[&[u8]],
        pt_slices: &[&[u8]],
        ct_slices: &mut [&mut [u8]],
        tag_out: &mut [u8],
    ) -> Result<(), Error> {
        if key.len() != P::KEY_BYTES || nonce.len() != P::NONCE_BYTES {
            return Err(Error::InvalidInput);
        }
        let aad_total = sum_lens(aad_slices)?;
        let pt_total = sum_lens(pt_slices)?;
        let ct_total = sum_mut_lens(ct_slices)?;
        let total_len = check_slice_totals(aad_total, pt_total, ct_total)?;
        let Some(ops) = arch::aegis_ops(P::VARIANT) else {
            zeroize_slices(ct_slices);
            return Err(Error::UnsupportedCpu);
        };
        let _dit = DitGuard::enter();

        let mut state = AegisState::zeroed();
        ops.init(state.as_raw_mut(), key, nonce);
        if aad_total > 0 {
            absorb_slices::<P>(ops, &mut state, aad_slices);
        }
        process_slices::<P>(
            ops,
            &mut state,
            CipherDirection::Encrypt,
            pt_slices,
            ct_slices,
            total_len,
        );
        ops.finalize(state.as_raw_mut(), tag_out, aad_total << 3, pt_total << 3);
        Ok(())
    }

    /// Accepts a 16- or 32-byte `tag`; zeroizes all `pt_slices` on [`Error::BadTag`].
    pub fn open_slices(
        key: &[u8],
        nonce: &[u8],
        aad_slices: &[&[u8]],
        ct_slices: &[&[u8]],
        tag: &[u8],
        pt_slices: &mut [&mut [u8]],
    ) -> Result<(), Error> {
        if key.len() != P::KEY_BYTES
            || nonce.len() != P::NONCE_BYTES
            || !is_valid_tag_len(tag.len())
        {
            return Err(Error::InvalidInput);
        }
        let aad_total = sum_lens(aad_slices)?;
        let ct_total = sum_lens(ct_slices)?;
        let pt_total = sum_mut_lens(pt_slices)?;
        let total_len = check_slice_totals(aad_total, ct_total, pt_total)?;
        let Some(ops) = arch::aegis_ops(P::VARIANT) else {
            zeroize_slices(pt_slices);
            return Err(Error::UnsupportedCpu);
        };
        let _dit = DitGuard::enter();

        let mut state = AegisState::zeroed();
        ops.init(state.as_raw_mut(), key, nonce);
        if aad_total > 0 {
            absorb_slices::<P>(ops, &mut state, aad_slices);
        }
        process_slices::<P>(
            ops,
            &mut state,
            CipherDirection::Decrypt,
            ct_slices,
            pt_slices,
            total_len,
        );

        let mut expected = SecretBuf::<TAG256_BYTES>::zeroed();
        ops.finalize(
            state.as_raw_mut(),
            &mut expected[..tag.len()],
            aad_total << 3,
            ct_total << 3,
        );
        if !verify_tag_eq(&expected[..tag.len()], tag) {
            zeroize_slices(pt_slices);
            return Err(Error::BadTag);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_BASELINE_MASK, TEST_TIER_MASKS, set_cap_mask};

    #[test]
    fn aegis128l_rfc10032_kat() {
        let _guard = CapMaskGuard::new();
        // RFC 10032 AEGIS-128L TV1 (exact ciphertext and 16-byte tag)
        let mut key = [0u8; 16];
        key[0] = 0x10;
        key[1] = 0x01;
        let mut nonce = [0u8; 16];
        nonce[0] = 0x10;
        nonce[2] = 0x02;
        let pt = [0u8; 16];
        let exp_ct = [
            0xc1, 0xc0, 0xe5, 0x8b, 0xd9, 0x13, 0x00, 0x6f, 0xeb, 0xa0, 0x0f, 0x4b, 0x3c, 0xc3,
            0x59, 0x4e,
        ];
        let exp_tag = [
            0xab, 0xe0, 0xec, 0xe8, 0x0c, 0x24, 0x86, 0x8a, 0x22, 0x6a, 0x35, 0xd1, 0x6b, 0xda,
            0xe3, 0x7a,
        ];

        let mut ct = [0u8; 16];
        let tag = Aegis128L::seal(&key, &nonce, &[], &pt, &mut ct).unwrap();
        assert_eq!(ct, exp_ct);
        assert_eq!(tag, exp_tag);

        let mut pt_out = [0x5au8; 16];
        Aegis128L::open(&key, &nonce, &[], &ct, &tag, &mut pt_out).unwrap();
        assert_eq!(pt_out, pt);

        let mut bad_tag = tag;
        bad_tag[15] ^= 1;
        pt_out.fill(0x5a);
        assert_eq!(
            Aegis128L::open(&key, &nonce, &[], &ct, &bad_tag, &mut pt_out),
            Err(Error::BadTag)
        );
        assert_eq!(pt_out, [0u8; 16]);
    }

    fn check_variant_cross_tier<P: AegisParams>(key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]) {
        set_cap_mask(TEST_BASELINE_MASK);
        let mut ref_ct = std::vec![0u8; pt.len()];
        let ref_tag128 = Aegis::<P>::seal(key, nonce, aad, pt, &mut ref_ct).unwrap();
        let mut ref_ct256 = std::vec![0u8; pt.len()];
        let ref_tag256 = Aegis::<P>::seal_256(key, nonce, aad, pt, &mut ref_ct256).unwrap();
        let ref_mac = AegisMacKey::<P>::new(key, nonce).unwrap().mac(pt).unwrap();

        for &mask in TEST_TIER_MASKS {
            set_cap_mask(mask);
            let mut ct = std::vec![0u8; pt.len()];
            let tag = Aegis::<P>::seal(key, nonce, aad, pt, &mut ct).unwrap();
            assert_eq!(ct, ref_ct);
            assert_eq!(tag, ref_tag128);

            let mut inplace = pt.to_vec();
            let ip_tag = Aegis::<P>::seal_in_place(key, nonce, aad, &mut inplace).unwrap();
            assert_eq!(inplace, ref_ct);
            assert_eq!(ip_tag, ref_tag128);
            Aegis::<P>::open_in_place(key, nonce, aad, &mut inplace, &ip_tag).unwrap();
            assert_eq!(inplace, pt);

            let mut ct256 = std::vec![0u8; pt.len()];
            let tag256 = Aegis::<P>::seal_256(key, nonce, aad, pt, &mut ct256).unwrap();
            assert_eq!(ct256, ref_ct256);
            assert_eq!(tag256, ref_tag256);
            let mut pt_out = std::vec![0u8; pt.len()];
            Aegis::<P>::open(key, nonce, aad, &ct256, &tag256, &mut pt_out).unwrap();
            assert_eq!(pt_out, pt);

            let mk = AegisMacKey::<P>::new(key, nonce).unwrap();
            assert_eq!(mk.mac(pt).unwrap(), ref_mac);
            assert!(mk.verify(&ref_mac, pt).is_ok());
            let mut st = mk.start().unwrap();
            st.update(&pt[..13]).unwrap();
            st.update(&pt[13..517]).unwrap();
            st.update(&pt[517..]).unwrap();
            assert_eq!(st.finalize(), ref_mac);
        }
    }

    #[test]
    fn all_six_variants_cross_tier_and_streaming_mac() {
        let _guard = CapMaskGuard::new();
        let key16 = [0x42u8; 16];
        let nonce16 = [0x24u8; 16];
        let key32 = [0x42u8; 32];
        let nonce32 = [0x24u8; 32];
        let aad = b"associated-data-17";
        let pt: std::vec::Vec<u8> = (0..4097).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();

        check_variant_cross_tier::<Aegis128LParams>(&key16, &nonce16, aad, &pt);
        check_variant_cross_tier::<Aegis128X2Params>(&key16, &nonce16, aad, &pt);
        check_variant_cross_tier::<Aegis128X4Params>(&key16, &nonce16, aad, &pt);
        check_variant_cross_tier::<Aegis256Params>(&key32, &nonce32, aad, &pt);
        check_variant_cross_tier::<Aegis256X2Params>(&key32, &nonce32, aad, &pt);
        check_variant_cross_tier::<Aegis256X4Params>(&key32, &nonce32, aad, &pt);

        let mut ip_buf = pt.clone();
        let ip_tag = Aegis128X4::seal_in_place_256(&key16, &nonce16, aad, &mut ip_buf).unwrap();
        Aegis128X4::open_in_place(&key16, &nonce16, aad, &mut ip_buf, &ip_tag).unwrap();
        assert_eq!(ip_buf, pt);

        set_cap_mask(0);
        let mut ct = [0u8; 16];
        assert_eq!(
            Aegis128X4::seal(&key16, &nonce16, aad, &pt[..16], &mut ct),
            Err(Error::UnsupportedCpu)
        );
        set_cap_mask(u64::MAX);
    }
}
