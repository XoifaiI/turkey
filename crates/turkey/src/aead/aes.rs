use core::fmt;

use crate::Error;
use crate::arch::{self, Aes256GcmKeyRaw, Aes256GcmOps, DitGuard};
use crate::ct::{SecretBuf, verify_tag_eq, zeroize};
use crate::iov::{SliceReader, SliceWriter, sum_lens, sum_mut_lens, zeroize_slices};

pub const AES256GCM_KEY_BYTES: usize = 32;
pub const AES256GCM_NONCE_BYTES: usize = 12;
pub const AES256GCM_TAG_BYTES: usize = 16;

// NIST SP 800-38D §5.2.1.1 byte limits; both fit in `u64` after `<< 3` bit scaling.
const MAX_PT_BYTES: u64 = (1u64 << 36) - 32;
const MAX_AAD_BYTES: u64 = (1u64 << 61) - 1;
const SLICE_STAGING_BYTES: usize = 256;

pub struct Aes256GcmKey {
    raw: Aes256GcmKeyRaw,
}

impl fmt::Debug for Aes256GcmKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aes256GcmKey([REDACTED])")
    }
}

/// Emits unique 96-bit nonces (`prefix4 || counter_le64`); fails once the counter hits `u64::MAX`.
pub struct Aes256GcmSession {
    key: Aes256GcmKey,
    counter: u64,
    prefix: [u8; 4],
}

impl fmt::Debug for Aes256GcmSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aes256GcmSession([REDACTED])")
    }
}

impl Drop for Aes256GcmSession {
    fn drop(&mut self) {
        self.counter = 0;
        zeroize(&mut self.prefix);
    }
}

#[derive(Clone, Copy)]
enum CipherDirection {
    Encrypt,
    Decrypt,
}

struct GcmSliceState {
    j0: [u8; 16],
    j0_mask: [u8; 16],
    acc: [u8; 16],
}

impl Drop for GcmSliceState {
    fn drop(&mut self) {
        zeroize(&mut self.j0);
        zeroize(&mut self.j0_mask);
        zeroize(&mut self.acc);
    }
}

fn check_lengths(aad_len: usize, pt_len: usize) -> Result<(), Error> {
    let Ok(aad) = u64::try_from(aad_len) else {
        return Err(Error::InvalidInput);
    };
    let Ok(pt) = u64::try_from(pt_len) else {
        return Err(Error::InvalidInput);
    };
    if aad > MAX_AAD_BYTES || pt > MAX_PT_BYTES {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn check_slice_totals(aad_total: u64, src_total: u64, dst_total: u64) -> Result<usize, Error> {
    if src_total != dst_total || aad_total > MAX_AAD_BYTES || src_total > MAX_PT_BYTES {
        return Err(Error::InvalidInput);
    }
    usize::try_from(src_total).map_err(|_| Error::InvalidInput)
}

fn inc32(ctr: &mut [u8; 16]) {
    let mut c = [0u8; 4];
    c.copy_from_slice(&ctr[12..16]);
    let next = u32::from_be_bytes(c).wrapping_add(1);
    ctr[12..16].copy_from_slice(&next.to_be_bytes());
}

fn ghash_aad_slices(
    ops: &Aes256GcmOps,
    raw: &Aes256GcmKeyRaw,
    acc: &mut [u8; 16],
    aad_slices: &[&[u8]],
) {
    let mut partial = [0u8; 16];
    let mut partial_len = 0usize;
    for &slice in aad_slices {
        let mut src = slice;
        if src.is_empty() {
            continue;
        }
        if partial_len > 0 {
            let need = 16 - partial_len;
            if src.len() < need {
                partial[partial_len..partial_len + src.len()].copy_from_slice(src);
                partial_len += src.len();
                continue;
            }
            partial[partial_len..].copy_from_slice(&src[..need]);
            ops.ghash_blocks(raw, acc, &partial);
            src = &src[need..];
            partial_len = 0;
        }
        let full = (src.len() / 16) * 16;
        if full > 0 {
            ops.ghash_blocks(raw, acc, &src[..full]);
            src = &src[full..];
        }
        if !src.is_empty() {
            partial[..src.len()].copy_from_slice(src);
            partial_len = src.len();
        }
    }
    if partial_len > 0 {
        partial[partial_len..].fill(0);
        ops.ghash_blocks(raw, acc, &partial);
    }
}

impl GcmSliceState {
    #[must_use]
    const fn zeroed() -> Self {
        Self {
            j0: [0u8; 16],
            j0_mask: [0u8; 16],
            acc: [0u8; 16],
        }
    }

    fn init(
        &mut self,
        ops: &Aes256GcmOps,
        raw: &Aes256GcmKeyRaw,
        nonce: &[u8; AES256GCM_NONCE_BYTES],
        aad_slices: &[&[u8]],
    ) {
        self.j0[..12].copy_from_slice(nonce);
        self.j0[15] = 1;
        ops.enc_block(raw, &mut self.j0_mask, &self.j0);
        inc32(&mut self.j0);
        ghash_aad_slices(ops, raw, &mut self.acc, aad_slices);
    }

    fn process_slices(
        &mut self,
        ops: &Aes256GcmOps,
        raw: &Aes256GcmKeyRaw,
        dir: CipherDirection,
        src_slices: &[&[u8]],
        dst_slices: &mut [&mut [u8]],
        total_len: usize,
    ) {
        let j0 = &mut self.j0;
        let acc = &mut self.acc;
        let mut reader = SliceReader::new(src_slices);
        let mut writer = SliceWriter::new(dst_slices);
        let mut rem = total_len;
        let mut staging_in = SecretBuf::<SLICE_STAGING_BYTES>::zeroed();
        let mut staging_out = SecretBuf::<SLICE_STAGING_BYTES>::zeroed();

        while rem >= 16 {
            let direct = {
                let s_avail = reader.peek().len();
                let d_avail = writer.peek_mut().len();
                (s_avail.min(d_avail) / 16) * 16
            };
            if direct >= 16 {
                let src = reader.peek();
                let dst = writer.peek_mut();
                match dir {
                    CipherDirection::Encrypt => {
                        ops.ctr_ghash_enc(raw, &mut dst[..direct], &src[..direct], j0, acc);
                    }
                    CipherDirection::Decrypt => {
                        ops.ctr_ghash_dec(raw, &mut dst[..direct], &src[..direct], j0, acc);
                    }
                }
                reader.consume(direct);
                writer.consume(direct);
                rem -= direct;
            } else {
                let take = (rem.min(SLICE_STAGING_BYTES) / 16) * 16;
                reader.read_exact(&mut staging_in[..take]);
                match dir {
                    CipherDirection::Encrypt => {
                        ops.ctr_ghash_enc(
                            raw,
                            &mut staging_out[..take],
                            &staging_in[..take],
                            j0,
                            acc,
                        );
                    }
                    CipherDirection::Decrypt => {
                        ops.ctr_ghash_dec(
                            raw,
                            &mut staging_out[..take],
                            &staging_in[..take],
                            j0,
                            acc,
                        );
                    }
                }
                writer.write_all(&staging_out[..take]);
                rem -= take;
            }
        }

        if rem > 0 {
            let mut ks = SecretBuf::<16>::zeroed();
            let mut tail_in = SecretBuf::<16>::zeroed();
            let mut tail_out = SecretBuf::<16>::zeroed();
            reader.read_exact(&mut tail_in[..rem]);
            ops.enc_block(raw, ks.as_array_mut(), j0);
            for i in 0..rem {
                tail_out[i] = tail_in[i] ^ ks[i];
            }
            // GHASH always authenticates the zero-padded ciphertext tail block.
            match dir {
                CipherDirection::Encrypt => ops.ghash_blocks(raw, acc, tail_out.as_ref()),
                CipherDirection::Decrypt => ops.ghash_blocks(raw, acc, tail_in.as_ref()),
            }
            writer.write_all(&tail_out[..rem]);
        }
    }

    fn finalize_tag_into(
        &mut self,
        ops: &Aes256GcmOps,
        raw: &Aes256GcmKeyRaw,
        aad_len: u64,
        pt_len: u64,
        tag_out: &mut [u8; AES256GCM_TAG_BYTES],
    ) {
        let mut len_blk = [0u8; 16];
        len_blk[..8].copy_from_slice(&(aad_len << 3).to_be_bytes());
        len_blk[8..].copy_from_slice(&(pt_len << 3).to_be_bytes());
        ops.ghash_blocks(raw, &mut self.acc, &len_blk);
        for i in 0..AES256GCM_TAG_BYTES {
            tag_out[i] = self.acc[i] ^ self.j0_mask[i];
        }
    }
}

impl Aes256GcmKey {
    pub fn new(raw_key: &[u8; AES256GCM_KEY_BYTES]) -> Result<Self, Error> {
        let ops = arch::aes256gcm_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut raw = Aes256GcmKeyRaw::zeroed();
        ops.init_key(&mut raw, raw_key);
        Ok(Self { raw })
    }

    pub fn seal(
        &self,
        nonce: &[u8; AES256GCM_NONCE_BYTES],
        aad: &[u8],
        pt: &[u8],
        ct_out: &mut [u8],
    ) -> Result<[u8; AES256GCM_TAG_BYTES], Error> {
        if ct_out.len() != pt.len() {
            return Err(Error::InvalidInput);
        }
        check_lengths(aad.len(), pt.len())?;
        let Some(ops) = arch::aes256gcm_ops() else {
            zeroize(ct_out);
            return Err(Error::UnsupportedCpu);
        };
        let _dit = DitGuard::enter();
        let mut tag = [0u8; AES256GCM_TAG_BYTES];
        ops.seal_oneshot(&self.raw, ct_out, &mut tag, nonce, aad, pt);
        Ok(tag)
    }

    pub fn seal_in_place(
        &self,
        nonce: &[u8; AES256GCM_NONCE_BYTES],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; AES256GCM_TAG_BYTES], Error> {
        check_lengths(aad.len(), buf.len())?;
        let ops = arch::aes256gcm_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut tag = [0u8; AES256GCM_TAG_BYTES];
        ops.seal_in_place(&self.raw, buf, &mut tag, nonce, aad);
        Ok(tag)
    }

    /// Zeroizes `pt_out` on [`Error::BadTag`].
    pub fn open(
        &self,
        nonce: &[u8; AES256GCM_NONCE_BYTES],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8; AES256GCM_TAG_BYTES],
        pt_out: &mut [u8],
    ) -> Result<(), Error> {
        if pt_out.len() != ct.len() {
            return Err(Error::InvalidInput);
        }
        check_lengths(aad.len(), ct.len())?;
        let Some(ops) = arch::aes256gcm_ops() else {
            zeroize(pt_out);
            return Err(Error::UnsupportedCpu);
        };
        let _dit = DitGuard::enter();
        let mut expected = SecretBuf::<AES256GCM_TAG_BYTES>::zeroed();
        ops.open_oneshot(&self.raw, pt_out, expected.as_array_mut(), nonce, aad, ct);
        if !verify_tag_eq(expected.as_array(), tag) {
            zeroize(pt_out);
            return Err(Error::BadTag);
        }
        Ok(())
    }

    /// Zeroizes `buf` on [`Error::BadTag`].
    pub fn open_in_place(
        &self,
        nonce: &[u8; AES256GCM_NONCE_BYTES],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; AES256GCM_TAG_BYTES],
    ) -> Result<(), Error> {
        check_lengths(aad.len(), buf.len())?;
        let ops = arch::aes256gcm_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut expected = SecretBuf::<AES256GCM_TAG_BYTES>::zeroed();
        ops.open_in_place(&self.raw, buf, expected.as_array_mut(), nonce, aad);
        if !verify_tag_eq(expected.as_array(), tag) {
            zeroize(buf);
            return Err(Error::BadTag);
        }
        Ok(())
    }

    pub fn seal_slices(
        &self,
        nonce: &[u8; AES256GCM_NONCE_BYTES],
        aad_slices: &[&[u8]],
        pt_slices: &[&[u8]],
        ct_slices: &mut [&mut [u8]],
    ) -> Result<[u8; AES256GCM_TAG_BYTES], Error> {
        let aad_total = sum_lens(aad_slices)?;
        let pt_total = sum_lens(pt_slices)?;
        let ct_total = sum_mut_lens(ct_slices)?;
        let total_len = check_slice_totals(aad_total, pt_total, ct_total)?;
        let Some(ops) = arch::aes256gcm_ops() else {
            zeroize_slices(ct_slices);
            return Err(Error::UnsupportedCpu);
        };
        let _dit = DitGuard::enter();

        let mut state = GcmSliceState::zeroed();
        state.init(ops, &self.raw, nonce, aad_slices);
        state.process_slices(
            ops,
            &self.raw,
            CipherDirection::Encrypt,
            pt_slices,
            ct_slices,
            total_len,
        );
        let mut tag = [0u8; AES256GCM_TAG_BYTES];
        state.finalize_tag_into(ops, &self.raw, aad_total, pt_total, &mut tag);
        Ok(tag)
    }

    /// Zeroizes all `pt_slices` on [`Error::BadTag`].
    pub fn open_slices(
        &self,
        nonce: &[u8; AES256GCM_NONCE_BYTES],
        aad_slices: &[&[u8]],
        ct_slices: &[&[u8]],
        tag: &[u8; AES256GCM_TAG_BYTES],
        pt_slices: &mut [&mut [u8]],
    ) -> Result<(), Error> {
        let aad_total = sum_lens(aad_slices)?;
        let ct_total = sum_lens(ct_slices)?;
        let pt_total = sum_mut_lens(pt_slices)?;
        let total_len = check_slice_totals(aad_total, ct_total, pt_total)?;
        let Some(ops) = arch::aes256gcm_ops() else {
            zeroize_slices(pt_slices);
            return Err(Error::UnsupportedCpu);
        };
        let _dit = DitGuard::enter();

        let mut state = GcmSliceState::zeroed();
        state.init(ops, &self.raw, nonce, aad_slices);
        state.process_slices(
            ops,
            &self.raw,
            CipherDirection::Decrypt,
            ct_slices,
            pt_slices,
            total_len,
        );
        let mut expected = SecretBuf::<AES256GCM_TAG_BYTES>::zeroed();
        state.finalize_tag_into(ops, &self.raw, aad_total, ct_total, expected.as_array_mut());
        if !verify_tag_eq(expected.as_array(), tag) {
            zeroize_slices(pt_slices);
            return Err(Error::BadTag);
        }
        Ok(())
    }
}

impl Aes256GcmSession {
    pub fn new(key: &Aes256GcmKey, nonce_prefix: [u8; 4]) -> Result<Self, Error> {
        let _ops = arch::aes256gcm_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        Ok(Self {
            key: Aes256GcmKey {
                raw: key.raw.clone(),
            },
            counter: 0,
            prefix: nonce_prefix,
        })
    }

    /// Does not advance the counter if validation fails.
    pub fn seal(
        &mut self,
        aad: &[u8],
        pt: &[u8],
        ct_out: &mut [u8],
    ) -> Result<([u8; AES256GCM_TAG_BYTES], [u8; AES256GCM_NONCE_BYTES]), Error> {
        let Some(next_counter) = self.counter.checked_add(1) else {
            return Err(Error::InvalidInput);
        };
        if ct_out.len() != pt.len() {
            return Err(Error::InvalidInput);
        }
        check_lengths(aad.len(), pt.len())?;
        let Some(ops) = arch::aes256gcm_ops() else {
            zeroize(ct_out);
            return Err(Error::UnsupportedCpu);
        };
        let _dit = DitGuard::enter();

        let seq = self.counter;
        self.counter = next_counter;
        let mut nonce = [0u8; AES256GCM_NONCE_BYTES];
        nonce[..4].copy_from_slice(&self.prefix);
        nonce[4..].copy_from_slice(&seq.to_le_bytes());

        let mut tag = [0u8; AES256GCM_TAG_BYTES];
        ops.seal_oneshot(&self.key.raw, ct_out, &mut tag, &nonce, aad, pt);
        Ok((tag, nonce))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_BASELINE_MASK, TEST_TIER_MASKS, set_cap_mask};

    const fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn nist_tc13_and_cross_tier_slices_session() {
        let _guard = CapMaskGuard::new();
        assert_send_sync::<Aes256GcmKey>();
        assert_send_sync::<Aes256GcmSession>();

        // NIST SP 800-38D Test Case 13 (all-zero key/iv/pt/aad)
        let exp_tag = [
            0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
            0x73, 0x8b,
        ];
        let zkey = Aes256GcmKey::new(&[0u8; 32]).unwrap();
        assert_eq!(std::format!("{zkey:?}"), "Aes256GcmKey([REDACTED])");
        let tag = zkey.seal(&[0u8; 12], &[], &[], &mut []).unwrap();
        assert_eq!(tag, exp_tag);
        let mut bad = tag;
        bad[0] ^= 1;
        assert_eq!(
            zkey.open(&[0u8; 12], &[], &[], &bad, &mut []),
            Err(Error::BadTag)
        );

        let raw_key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let aad = b"header-aad-19-bytes";
        let pt: std::vec::Vec<u8> = (0..4113).map(|i| ((i * 53 + 7) & 0xff) as u8).collect();

        set_cap_mask(TEST_BASELINE_MASK);
        let base_key = Aes256GcmKey::new(&raw_key).unwrap();
        let mut ref_ct = std::vec![0u8; pt.len()];
        let ref_tag = base_key.seal(&nonce, aad, &pt, &mut ref_ct).unwrap();

        for &mask in TEST_TIER_MASKS {
            set_cap_mask(mask);
            let k = Aes256GcmKey::new(&raw_key).unwrap();
            let mut ct = std::vec![0u8; pt.len()];
            let t = k.seal(&nonce, aad, &pt, &mut ct).unwrap();
            assert_eq!(ct, ref_ct);
            assert_eq!(t, ref_tag);

            let mut ip = pt.clone();
            let ip_t = k.seal_in_place(&nonce, aad, &mut ip).unwrap();
            assert_eq!(ip, ref_ct);
            assert_eq!(ip_t, ref_tag);
            k.open_in_place(&nonce, aad, &mut ip, &ip_t).unwrap();
            assert_eq!(ip, pt);

            let mut out = std::vec![0x5au8; pt.len()];
            let mut bad_t = ref_tag;
            bad_t[15] ^= 0x80;
            assert_eq!(
                k.open(&nonce, aad, &ct, &bad_t, &mut out),
                Err(Error::BadTag)
            );
            assert!(out.iter().all(|&b| b == 0));

            let mut c0 = std::vec![0u8; 7];
            let mut c1 = std::vec![0u8; 1000];
            let mut c2 = std::vec![0u8; pt.len() - 1007];
            let st = k
                .seal_slices(
                    &nonce,
                    &[&aad[..5], &aad[5..]],
                    &[&pt[..19], &pt[19..500], &pt[500..]],
                    &mut [&mut c0, &mut c1, &mut c2],
                )
                .unwrap();
            assert_eq!(st, ref_tag);
            let mut combined = std::vec::Vec::new();
            combined.extend_from_slice(&c0);
            combined.extend_from_slice(&c1);
            combined.extend_from_slice(&c2);
            assert_eq!(combined, ref_ct);

            let mut p0 = std::vec![0x5au8; 31];
            let mut p1 = std::vec![0x5au8; pt.len() - 31];
            k.open_slices(
                &nonce,
                &[&aad[..3], &aad[3..]],
                &[&c0, &c1, &c2],
                &st,
                &mut [&mut p0, &mut p1],
            )
            .unwrap();
            assert_eq!(&p0[..], &pt[..31]);
            assert_eq!(&p1[..], &pt[31..]);

            let mut sess = Aes256GcmSession::new(&k, [0xde, 0xad, 0xbe, 0xef]).unwrap();
            let mut sct = [0u8; 64];
            let (stag0, sn0) = sess.seal(aad, &pt[..64], &mut sct).unwrap();
            assert_eq!(&sn0[..4], &[0xde, 0xad, 0xbe, 0xef]);
            assert_eq!(&sn0[4..], &0u64.to_le_bytes());
            let mut spt = [0u8; 64];
            k.open(&sn0, aad, &sct, &stag0, &mut spt).unwrap();
            assert_eq!(&spt[..], &pt[..64]);
            let (_stag1, sn1) = sess.seal(aad, &pt[..64], &mut sct).unwrap();
            assert_eq!(&sn1[4..], &1u64.to_le_bytes());
        }
        set_cap_mask(u64::MAX);
    }

    #[test]
    fn session_counter_boundary_and_error_preserves_counter() {
        let _guard = CapMaskGuard::new();
        let key = Aes256GcmKey::new(&[0x33u8; 32]).unwrap();
        let prefix = [0x01, 0x02, 0x03, 0x04];
        let mut sess = Aes256GcmSession::new(&key, prefix).unwrap();

        let mut short = [0u8; 3];
        assert_eq!(
            sess.seal(b"aad", b"hello", &mut short),
            Err(Error::InvalidInput)
        );
        assert_eq!(sess.counter, 0);

        sess.counter = u64::MAX - 1;
        let mut ct = [0u8; 5];
        let (tag, nonce) = sess.seal(b"aad", b"hello", &mut ct).unwrap();
        assert_eq!(&nonce[..4], &prefix);
        assert_eq!(&nonce[4..], &(u64::MAX - 1).to_le_bytes());
        assert_eq!(sess.counter, u64::MAX);

        let mut pt = [0u8; 5];
        key.open(&nonce, b"aad", &ct, &tag, &mut pt).unwrap();
        assert_eq!(&pt, b"hello");

        assert_eq!(
            sess.seal(b"aad", b"hello", &mut ct),
            Err(Error::InvalidInput)
        );
        assert_eq!(sess.counter, u64::MAX);
    }
}
