use core::fmt;

use super::{
    CHACHA20_MAX_PT_BYTES, CHACHA20POLY1305_KEY_BYTES, is_small, len_u64, seal_ops, tag_streaming,
    use_oneshot, xor_with_ks,
};
use crate::Error;
use crate::arch::poly1305::poly1305_aead_small;
use crate::arch::{self, CHACHA_ONESHOT_KS_BYTES, CHACHA_SMALL_BYTES, ChachaOps, DitGuard};
use crate::ct::{SecretBuf, WipeOnErr, declassify_u8, speculation_barrier, verify_tag_eq, zeroize};

pub const STREAM_HEADER_BYTES: usize = 24;
pub const STREAM_ABYTES: usize = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamTag {
    Message = 0,
    Rekey = 2,
    Final = 3,
}

enum StreamState {
    Active {
        subkey: SecretBuf<32>,
        nonce_salt: SecretBuf<8>,
        counter: u32,
    },
    Finalized,
}

struct StreamInner {
    state: StreamState,
}

/// Ratchets on [`StreamTag::Rekey`] or 32-bit counter wrap; closes on [`StreamTag::Final`].
pub struct StreamPush(StreamInner);

pub struct StreamPull(StreamInner);

impl StreamTag {
    #[must_use]
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Message),
            2 => Some(Self::Rekey),
            3 => Some(Self::Final),
            _ => None,
        }
    }
}

impl Drop for StreamInner {
    fn drop(&mut self) {
        self.clear_active();
    }
}

impl StreamInner {
    fn derive_new(
        ops: &ChachaOps,
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        header: &[u8; STREAM_HEADER_BYTES],
    ) -> Self {
        let hchacha_nonce: &[u8; 16] = header[..16]
            .try_into()
            .expect("invariant: STREAM_HEADER_BYTES == 24 >= 16");
        let mut subkey = SecretBuf::<32>::zeroed();
        (ops.hchacha20)(subkey.as_array_mut(), key, hchacha_nonce);
        let nonce_salt = SecretBuf::<8>::from_slice(&header[16..24]);
        Self {
            state: StreamState::Active {
                subkey,
                nonce_salt,
                counter: 1,
            },
        }
    }

    #[must_use]
    const fn is_active(&self) -> bool {
        matches!(self.state, StreamState::Active { .. })
    }

    fn clear_active(&mut self) {
        if let StreamState::Active { counter, .. } = &mut self.state {
            *counter = 0;
        }
        // Replacing `Active` drops `SecretBuf<32>` and `SecretBuf<8>`, zeroizing both.
        self.state = StreamState::Finalized;
    }

    fn active_key_and_nonce_into(&self, nonce_out: &mut [u8; 12]) -> Option<&[u8; 32]> {
        let StreamState::Active {
            subkey,
            nonce_salt,
            counter,
        } = &self.state
        else {
            return None;
        };
        nonce_out[..4].copy_from_slice(&counter.to_le_bytes());
        nonce_out[4..].copy_from_slice(nonce_salt.as_array());
        Some(subkey.as_array())
    }

    fn ratchet(&mut self, ops: &ChachaOps, mac: &[u8; 16], tag: StreamTag) {
        if tag == StreamTag::Final {
            self.clear_active();
            return;
        }
        let StreamState::Active {
            subkey,
            nonce_salt,
            counter,
        } = &mut self.state
        else {
            return;
        };
        for (s, &m) in nonce_salt.iter_mut().zip(&mac[..8]) {
            *s ^= m;
        }
        *counter = counter.wrapping_add(1);
        if tag == StreamTag::Rekey || *counter == 0 {
            // Counter 0 never occurs in data chunks (which start at 1), domain-separating rekey.
            let mut rekey_nonce = SecretBuf::<12>::zeroed();
            rekey_nonce[4..].copy_from_slice(nonce_salt.as_array());
            let mut block0 = SecretBuf::<64>::zeroed();
            (ops.chacha20_block)(
                block0.as_array_mut(),
                subkey.as_array(),
                0,
                rekey_nonce.as_array(),
            );
            subkey.copy_from_slice(&block0[..32]);
            nonce_salt.copy_from_slice(&block0[32..40]);
            *counter = 1;
        }
    }
}

// Separate frame so small and streaming pulls never allocate the 1536-byte oneshot keystream.
#[inline(never)]
fn pull_oneshot(
    ops: &ChachaOps,
    subkey: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    body: &[u8],
    mac_in: &[u8; 16],
    out: &mut [u8],
) -> Result<StreamTag, Error> {
    let mut ks = SecretBuf::<CHACHA_ONESHOT_KS_BYTES>::zeroed();
    let mut exp_tag = SecretBuf::<16>::zeroed();
    let ks_len = if let Some(kt) = ops.ks_tag_interleaved {
        kt(
            ks.as_array_mut(),
            exp_tag.as_array_mut(),
            subkey,
            nonce,
            aad,
            body,
        )
    } else {
        let need = (64 + body.len()).min(CHACHA_ONESHOT_KS_BYTES);
        let klen = (ops.chacha20_ks)(ks.as_array_mut(), need, subkey, 0, nonce);
        *exp_tag.as_array_mut() = if let Some(long_mac) = ops.poly1305_aead_long {
            long_mac(&ks[..32], aad, body)
        } else {
            tag_streaming(ops, subkey, nonce, aad, body)
        };
        klen
    };
    if !verify_tag_eq(exp_tag.as_array(), mac_in) {
        return Err(Error::BadTag);
    }
    let tag_byte = declassify_u8(body[0] ^ ks[64]);
    let Some(tag) = StreamTag::from_byte(tag_byte) else {
        speculation_barrier();
        return Err(Error::BadTag);
    };
    let head = body.len().min(ks_len.saturating_sub(64));
    let pt_head = head - 1;
    xor_with_ks(
        &mut out[..pt_head],
        Some(&body[1..head]),
        &ks[65..64 + head],
    );
    if out.len() > pt_head {
        // `head == ks_len - 64` is a 64B multiple, so `body[head..]` starts at block `ks_len / 64`.
        let ctr = u32::try_from(ks_len / 64).expect("invariant: ks_len <= CHACHA_ONESHOT_KS_BYTES");
        (ops.chacha20_xor)(&mut out[pt_head..], Some(&body[head..]), subkey, ctr, nonce);
    }
    Ok(tag)
}

fn pull_small(
    ops: &ChachaOps,
    subkey: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    body: &[u8],
    mac_in: &[u8; 16],
    out: &mut [u8],
) -> Result<StreamTag, Error> {
    let mut ks = SecretBuf::<CHACHA_SMALL_BYTES>::zeroed();
    let mut otk32 = SecretBuf::<32>::zeroed();
    (ops.otk_ks_small)(otk32.as_array_mut(), &mut ks[..body.len()], subkey, nonce);
    let exp_tag = SecretBuf::new(poly1305_aead_small(otk32.as_ref(), aad, body));
    if !verify_tag_eq(exp_tag.as_array(), mac_in) {
        return Err(Error::BadTag);
    }
    let tag_byte = declassify_u8(body[0] ^ ks[0]);
    let Some(tag) = StreamTag::from_byte(tag_byte) else {
        speculation_barrier();
        return Err(Error::BadTag);
    };
    xor_with_ks(out, Some(&body[1..]), &ks[1..body.len()]);
    Ok(tag)
}

fn pull_streaming(
    ops: &ChachaOps,
    subkey: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    body: &[u8],
    mac_in: &[u8; 16],
    out: &mut [u8],
) -> Result<StreamTag, Error> {
    let exp_tag = SecretBuf::new(tag_streaming(ops, subkey, nonce, aad, body));
    if !verify_tag_eq(exp_tag.as_array(), mac_in) {
        return Err(Error::BadTag);
    }
    let mut block1 = SecretBuf::<64>::zeroed();
    (ops.chacha20_block)(block1.as_array_mut(), subkey, 1, nonce);
    let tag_byte = declassify_u8(body[0] ^ block1[0]);
    let Some(tag) = StreamTag::from_byte(tag_byte) else {
        speculation_barrier();
        return Err(Error::BadTag);
    };
    let head = out.len().min(63);
    xor_with_ks(
        &mut out[..head],
        Some(&body[1..1 + head]),
        &block1[1..1 + head],
    );
    if out.len() > head {
        (ops.chacha20_xor)(&mut out[head..], Some(&body[1 + head..]), subkey, 2, nonce);
    }
    Ok(tag)
}

impl fmt::Debug for StreamPush {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StreamPush([REDACTED])")
    }
}

impl StreamPush {
    pub fn new(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        rand24: &[u8; STREAM_HEADER_BYTES],
    ) -> Result<(Self, [u8; STREAM_HEADER_BYTES]), Error> {
        let ops = arch::chacha_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        Ok((Self(StreamInner::derive_new(ops, key, rand24)), *rand24))
    }

    /// Writes `pt.len() + STREAM_ABYTES` bytes (`enc(tag || pt) || mac`).
    pub fn push(
        &mut self,
        tag: StreamTag,
        aad: &[u8],
        pt: &[u8],
        ct_out: &mut [u8],
    ) -> Result<(), Error> {
        let Some(expected_ct_len) = pt.len().checked_add(STREAM_ABYTES) else {
            return Err(Error::InvalidInput);
        };
        if ct_out.len() != expected_ct_len
            || len_u64(pt.len()).saturating_add(1) > CHACHA20_MAX_PT_BYTES
            || !self.0.is_active()
        {
            return Err(Error::InvalidInput);
        }
        let Some(ops) = arch::chacha_ops() else {
            zeroize(ct_out);
            return Err(Error::UnsupportedCpu);
        };
        let _dit = DitGuard::enter();
        let mut nonce12 = SecretBuf::<12>::zeroed();
        let subkey = self
            .0
            .active_key_and_nonce_into(nonce12.as_array_mut())
            .expect("invariant: checked active before push");
        ct_out[0] = tag as u8;
        ct_out[1..1 + pt.len()].copy_from_slice(pt);
        let mac = seal_ops(
            ops,
            &mut ct_out[..1 + pt.len()],
            None,
            subkey,
            nonce12.as_array(),
            aad,
        );
        ct_out[1 + pt.len()..].copy_from_slice(&mac);
        self.0.ratchet(ops, &mac, tag);
        Ok(())
    }
}

impl fmt::Debug for StreamPull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StreamPull([REDACTED])")
    }
}

impl StreamPull {
    pub fn new(
        header: &[u8; STREAM_HEADER_BYTES],
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
    ) -> Result<Self, Error> {
        let ops = arch::chacha_ops().ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        Ok(Self(StreamInner::derive_new(ops, key, header)))
    }

    /// Expects `ct.len() == pt_out.len() + STREAM_ABYTES`; on [`Error::BadTag`], zeroizes
    /// `pt_out` and leaves stream state unchanged.
    pub fn pull(&mut self, aad: &[u8], ct: &[u8], pt_out: &mut [u8]) -> Result<StreamTag, Error> {
        let Some(pt_len) = ct.len().checked_sub(STREAM_ABYTES) else {
            return Err(Error::InvalidInput);
        };
        if pt_out.len() != pt_len
            || len_u64(pt_len).saturating_add(1) > CHACHA20_MAX_PT_BYTES
            || !self.0.is_active()
        {
            return Err(Error::InvalidInput);
        }
        let Some(ops) = arch::chacha_ops() else {
            zeroize(pt_out);
            return Err(Error::UnsupportedCpu);
        };
        let _dit = DitGuard::enter();
        let mut nonce12 = SecretBuf::<12>::zeroed();
        let subkey = self
            .0
            .active_key_and_nonce_into(nonce12.as_array_mut())
            .expect("invariant: checked active before pull");
        let mut out = WipeOnErr::new(pt_out);
        let body = &ct[..1 + pt_len];
        let mac_in: &[u8; 16] = ct[1 + pt_len..]
            .try_into()
            .expect("invariant: ct.len() == pt_len + STREAM_ABYTES");

        let tag = if use_oneshot(ops, aad.len(), body.len()) {
            pull_oneshot(ops, subkey, nonce12.as_array(), aad, body, mac_in, &mut out)?
        } else if is_small(aad.len(), body.len()) {
            pull_small(ops, subkey, nonce12.as_array(), aad, body, mac_in, &mut out)?
        } else {
            pull_streaming(ops, subkey, nonce12.as_array(), aad, body, mac_in, &mut out)?
        };
        out.commit();
        self.0.ratchet(ops, mac_in, tag);
        Ok(tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_TIER_MASKS, set_cap_mask};

    #[test]
    fn stream_cross_tier_all_dispatch_paths() {
        let _guard = CapMaskGuard::new();
        let key = [0x88u8; 32];
        let rand24 = [0x44u8; 24];
        let big: std::vec::Vec<u8> = (0..4097).map(|i| ((i * 71 + 13) & 0xff) as u8).collect();
        let long_aad = [0x33u8; 300];

        let plan: &[(StreamTag, &[u8], &[u8])] = &[
            (StreamTag::Message, b"small-0", &big[..0]),
            (StreamTag::Message, b"small-17", &big[..17]),
            (StreamTag::Message, b"small-447", &big[..447]),
            (StreamTag::Rekey, b"oneshot-448", &big[..448]),
            (StreamTag::Message, b"oneshot-1500", &big[..1500]),
            (StreamTag::Message, &long_aad, &big[..300]),
            (StreamTag::Final, b"streaming-4097", &big[..4097]),
        ];

        for &mask in TEST_TIER_MASKS {
            let _ = set_cap_mask(mask);
            let (mut push, hdr) = StreamPush::new(&key, &rand24).unwrap();
            let mut pull = StreamPull::new(&hdr, &key).unwrap();
            for &(tag_in, aad, msg) in plan {
                let mut c = std::vec![0u8; msg.len() + STREAM_ABYTES];
                push.push(tag_in, aad, msg, &mut c).unwrap();
                let mut p = std::vec![0u8; msg.len()];
                let tag_out = pull.pull(aad, &c, &mut p).unwrap();
                assert_eq!(tag_out, tag_in);
                assert_eq!(&p[..], msg);
            }
            let mut dummy = [0u8; STREAM_ABYTES];
            assert_eq!(
                push.push(StreamTag::Message, &[], &[], &mut dummy),
                Err(Error::InvalidInput)
            );
            assert_eq!(pull.pull(&[], &dummy, &mut []), Err(Error::InvalidInput));
        }
        let _ = set_cap_mask(u64::MAX);
    }

    #[test]
    fn stream_counter_wrap_triggers_rekey() {
        let _guard = CapMaskGuard::new();
        let key = [0x12u8; 32];
        let rand24 = [0x34u8; 24];
        let (mut push, hdr) = StreamPush::new(&key, &rand24).unwrap();
        let mut pull = StreamPull::new(&hdr, &key).unwrap();

        let prev_subkey = match &mut push.0.state {
            StreamState::Active {
                subkey, counter, ..
            } => {
                *counter = u32::MAX;
                *subkey.as_array()
            }
            StreamState::Finalized => panic!("expected active state"),
        };
        if let StreamState::Active { counter, .. } = &mut pull.0.state {
            *counter = u32::MAX;
        }

        let mut c0 = [0u8; 16 + STREAM_ABYTES];
        push.push(StreamTag::Message, b"wrap", b"0123456789abcdef", &mut c0)
            .unwrap();
        let mut p0 = [0u8; 16];
        assert_eq!(
            pull.pull(b"wrap", &c0, &mut p0).unwrap(),
            StreamTag::Message
        );
        assert_eq!(&p0, b"0123456789abcdef");

        match &push.0.state {
            StreamState::Active {
                subkey, counter, ..
            } => {
                assert_eq!(*counter, 1);
                assert_ne!(subkey.as_array(), &prev_subkey);
            }
            StreamState::Finalized => panic!("expected active state after counter-wrap rekey"),
        }

        let mut c1 = [0u8; 5 + STREAM_ABYTES];
        push.push(StreamTag::Final, b"", b"after", &mut c1).unwrap();
        let mut p1 = [0u8; 5];
        assert_eq!(pull.pull(b"", &c1, &mut p1).unwrap(), StreamTag::Final);
        assert_eq!(&p1, b"after");
    }

    #[test]
    fn stream_pull_rejects_invalid_decrypted_tag_byte_without_ratcheting() {
        let _guard = CapMaskGuard::new();
        let key = [0x55u8; 32];
        let rand24 = [0x77u8; 24];
        let (mut push, hdr) = StreamPush::new(&key, &rand24).unwrap();
        let mut pull = StreamPull::new(&hdr, &key).unwrap();
        let ops = arch::chacha_ops().unwrap();

        // Forge a chunk with a valid Poly1305 MAC but disallowed StreamTag bytes across all paths.
        for (bad_tag_byte, pt_len, aad) in [
            (1u8, 32usize, &b"small"[..]),
            (4u8, 500usize, &b"oneshot"[..]),
            (0xffu8, 32usize, &[0xaau8; 300][..]),
        ] {
            let mut nonce12 = [0u8; 12];
            let subkey = pull.0.active_key_and_nonce_into(&mut nonce12).unwrap();
            let mut forged = std::vec![0u8; pt_len + STREAM_ABYTES];
            forged[0] = bad_tag_byte;
            let mac =
                super::super::seal_ops(ops, &mut forged[..1 + pt_len], None, subkey, &nonce12, aad);
            forged[1 + pt_len..].copy_from_slice(&mac);

            let mut out = std::vec![0x5au8; pt_len];
            assert_eq!(pull.pull(aad, &forged, &mut out), Err(Error::BadTag));
            assert!(out.iter().all(|&b| b == 0));
        }

        let mut valid = [0u8; 10 + STREAM_ABYTES];
        push.push(StreamTag::Final, b"ok", b"0123456789", &mut valid)
            .unwrap();
        let mut out = [0u8; 10];
        assert_eq!(
            pull.pull(b"ok", &valid, &mut out).unwrap(),
            StreamTag::Final
        );
        assert_eq!(&out, b"0123456789");
    }
}
