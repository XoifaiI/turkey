use core::fmt;
use core::marker::PhantomData;

use super::{AEGIS_MAX_BYTES, AegisParams, AegisState, MAX_RATE_BYTES, TAG128_BYTES, TAG256_BYTES};
use crate::Error;
use crate::arch::{self, AegisOps, DitGuard};
use crate::ct::{SecretBuf, verify_tag_eq, zeroize};
use crate::iov::sum_lens;

pub struct AegisMacKey<P: AegisParams> {
    init_state: AegisState,
    _marker: PhantomData<P>,
}

impl<P: AegisParams> fmt::Debug for AegisMacKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AegisMacKey([REDACTED])")
    }
}

pub struct AegisMac<P: AegisParams> {
    ops: &'static AegisOps,
    state: AegisState,
    buf: SecretBuf<MAX_RATE_BYTES>,
    buf_len: usize,
    total_bytes: u64,
    _marker: PhantomData<P>,
}

impl<P: AegisParams> fmt::Debug for AegisMac<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AegisMac([REDACTED])")
    }
}

impl<P: AegisParams> Drop for AegisMac<P> {
    fn drop(&mut self) {
        self.buf_len = 0;
        self.total_bytes = 0;
    }
}

impl<P: AegisParams> AegisMacKey<P> {
    pub fn new(key: &[u8], nonce: &[u8]) -> Result<Self, Error> {
        if key.len() != P::KEY_BYTES || nonce.len() != P::NONCE_BYTES {
            return Err(Error::InvalidInput);
        }
        let ops = arch::aegis_ops(P::VARIANT).ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut init_state = AegisState::zeroed();
        ops.init(init_state.as_raw_mut(), key, nonce);
        Ok(Self {
            init_state,
            _marker: PhantomData,
        })
    }

    pub fn mac(&self, data: &[u8]) -> Result<[u8; TAG128_BYTES], Error> {
        let mut tag = [0u8; TAG128_BYTES];
        self.mac_tag(data, &mut tag)?;
        Ok(tag)
    }

    pub fn mac_256(&self, data: &[u8]) -> Result<[u8; TAG256_BYTES], Error> {
        let mut tag = [0u8; TAG256_BYTES];
        self.mac_tag(data, &mut tag)?;
        Ok(tag)
    }

    fn mac_tag(&self, data: &[u8], tag_out: &mut [u8]) -> Result<(), Error> {
        let Ok(len) = u64::try_from(data.len()) else {
            return Err(Error::InvalidInput);
        };
        if len > AEGIS_MAX_BYTES {
            return Err(Error::InvalidInput);
        }
        let ops = arch::aegis_ops(P::VARIANT).ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        ops.mac_oneshot(self.init_state.as_raw(), tag_out, data);
        Ok(())
    }

    pub fn verify(&self, tag: &[u8; TAG128_BYTES], data: &[u8]) -> Result<(), Error> {
        self.verify_tag(tag, data)
    }

    pub fn verify_256(&self, tag: &[u8; TAG256_BYTES], data: &[u8]) -> Result<(), Error> {
        self.verify_tag(tag, data)
    }

    fn verify_tag(&self, tag: &[u8], data: &[u8]) -> Result<(), Error> {
        let Ok(len) = u64::try_from(data.len()) else {
            return Err(Error::InvalidInput);
        };
        if len > AEGIS_MAX_BYTES {
            return Err(Error::InvalidInput);
        }
        let ops = arch::aegis_ops(P::VARIANT).ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut expected = SecretBuf::<TAG256_BYTES>::zeroed();
        let exp_slice = &mut expected[..tag.len()];
        ops.mac_oneshot(self.init_state.as_raw(), exp_slice, data);
        if !verify_tag_eq(exp_slice, tag) {
            return Err(Error::BadTag);
        }
        Ok(())
    }

    pub fn start(&self) -> Result<AegisMac<P>, Error> {
        let ops = arch::aegis_ops(P::VARIANT).ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        Ok(AegisMac {
            ops,
            state: self.init_state.clone_state(),
            buf: SecretBuf::zeroed(),
            buf_len: 0,
            total_bytes: 0,
            _marker: PhantomData,
        })
    }
}

impl<P: AegisParams> AegisMac<P> {
    fn oneshot_mac_tag(
        key: &[u8],
        nonce: &[u8],
        data: &[u8],
        tag_out: &mut [u8],
    ) -> Result<(), Error> {
        if key.len() != P::KEY_BYTES || nonce.len() != P::NONCE_BYTES {
            return Err(Error::InvalidInput);
        }
        let Ok(len) = u64::try_from(data.len()) else {
            return Err(Error::InvalidInput);
        };
        if len > AEGIS_MAX_BYTES {
            return Err(Error::InvalidInput);
        }
        let ops = arch::aegis_ops(P::VARIANT).ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut state = AegisState::zeroed();
        ops.init(state.as_raw_mut(), key, nonce);
        ops.mac_oneshot(state.as_raw(), tag_out, data);
        Ok(())
    }

    fn oneshot_verify_tag(key: &[u8], nonce: &[u8], tag: &[u8], data: &[u8]) -> Result<(), Error> {
        if key.len() != P::KEY_BYTES || nonce.len() != P::NONCE_BYTES {
            return Err(Error::InvalidInput);
        }
        let Ok(len) = u64::try_from(data.len()) else {
            return Err(Error::InvalidInput);
        };
        if len > AEGIS_MAX_BYTES {
            return Err(Error::InvalidInput);
        }
        let ops = arch::aegis_ops(P::VARIANT).ok_or(Error::UnsupportedCpu)?;
        let _dit = DitGuard::enter();
        let mut state = AegisState::zeroed();
        let mut expected = SecretBuf::<TAG256_BYTES>::zeroed();
        let exp_slice = &mut expected[..tag.len()];
        ops.init(state.as_raw_mut(), key, nonce);
        ops.mac_oneshot(state.as_raw(), exp_slice, data);
        if !verify_tag_eq(exp_slice, tag) {
            return Err(Error::BadTag);
        }
        Ok(())
    }

    pub fn mac(key: &[u8], nonce: &[u8], data: &[u8]) -> Result<[u8; TAG128_BYTES], Error> {
        let mut tag = [0u8; TAG128_BYTES];
        Self::oneshot_mac_tag(key, nonce, data, &mut tag)?;
        Ok(tag)
    }

    pub fn mac_256(key: &[u8], nonce: &[u8], data: &[u8]) -> Result<[u8; TAG256_BYTES], Error> {
        let mut tag = [0u8; TAG256_BYTES];
        Self::oneshot_mac_tag(key, nonce, data, &mut tag)?;
        Ok(tag)
    }

    pub fn verify(
        key: &[u8],
        nonce: &[u8],
        tag: &[u8; TAG128_BYTES],
        data: &[u8],
    ) -> Result<(), Error> {
        Self::oneshot_verify_tag(key, nonce, tag, data)
    }

    pub fn verify_256(
        key: &[u8],
        nonce: &[u8],
        tag: &[u8; TAG256_BYTES],
        data: &[u8],
    ) -> Result<(), Error> {
        Self::oneshot_verify_tag(key, nonce, tag, data)
    }

    pub fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        if data.is_empty() {
            return Ok(());
        }
        let Ok(len) = u64::try_from(data.len()) else {
            return Err(Error::InvalidInput);
        };
        if len > AEGIS_MAX_BYTES - self.total_bytes {
            return Err(Error::InvalidInput);
        }
        self.total_bytes += len;
        if data.len() < P::RATE_BYTES - self.buf_len {
            self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
            self.buf_len += data.len();
            return Ok(());
        }
        let _dit = DitGuard::enter();
        self.absorb_chunk(data);
        Ok(())
    }

    pub fn update_slices(&mut self, slices: &[&[u8]]) -> Result<(), Error> {
        let total = sum_lens(slices)?;
        if total == 0 {
            return Ok(());
        }
        if total > AEGIS_MAX_BYTES - self.total_bytes {
            return Err(Error::InvalidInput);
        }
        self.total_bytes += total;
        let _dit = DitGuard::enter();
        for &s in slices {
            if !s.is_empty() {
                self.absorb_chunk(s);
            }
        }
        Ok(())
    }

    #[inline(always)]
    #[must_use]
    pub fn finalize(mut self) -> [u8; TAG128_BYTES] {
        let mut tag = [0u8; TAG128_BYTES];
        self.finalize_tag_and_wipe(&mut tag);
        tag
    }

    #[inline(always)]
    #[must_use]
    pub fn finalize_256(mut self) -> [u8; TAG256_BYTES] {
        let mut tag = [0u8; TAG256_BYTES];
        self.finalize_tag_and_wipe(&mut tag);
        tag
    }

    fn absorb_chunk(&mut self, mut data: &[u8]) {
        let rate = P::RATE_BYTES;
        if self.buf_len > 0 {
            let take = (rate - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == rate {
                self.ops
                    .absorb_blocks(self.state.as_raw_mut(), &self.buf[..rate], 1);
                self.buf_len = 0;
            }
        }
        let full_blocks = data.len() / rate;
        if full_blocks > 0 {
            let consumed = full_blocks * rate;
            self.ops
                .absorb_blocks(self.state.as_raw_mut(), &data[..consumed], full_blocks);
            data = &data[consumed..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_tag_and_wipe(&mut self, tag_out: &mut [u8]) {
        let _dit = DitGuard::enter();
        if self.buf_len > 0 {
            let rate = P::RATE_BYTES;
            self.buf[self.buf_len..rate].fill(0);
            self.ops
                .absorb_blocks(self.state.as_raw_mut(), &self.buf[..rate], 1);
        }
        self.ops
            .finalize_mac(self.state.as_raw_mut(), tag_out, self.total_bytes << 3);
        zeroize(&mut self.state.as_raw_mut().bytes);
        self.buf.wipe();
        self.buf_len = 0;
        self.total_bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aegis::{
        Aegis128LMac, Aegis128LMacKey, Aegis128X2Mac, Aegis128X2MacKey, Aegis128X4Mac,
        Aegis128X4MacKey, Aegis256Mac, Aegis256MacKey, Aegis256X2Mac, Aegis256X2MacKey,
        Aegis256X4Mac, Aegis256X4MacKey,
    };
    use crate::cpu::CapMaskGuard;

    const fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn mac_keys_and_streams_are_send_sync_and_redacted() {
        let _guard = CapMaskGuard::new();
        assert_send_sync::<Aegis128LMacKey>();
        assert_send_sync::<Aegis128X2MacKey>();
        assert_send_sync::<Aegis128X4MacKey>();
        assert_send_sync::<Aegis256MacKey>();
        assert_send_sync::<Aegis256X2MacKey>();
        assert_send_sync::<Aegis256X4MacKey>();
        assert_send_sync::<Aegis128LMac>();
        assert_send_sync::<Aegis128X2Mac>();
        assert_send_sync::<Aegis128X4Mac>();
        assert_send_sync::<Aegis256Mac>();
        assert_send_sync::<Aegis256X2Mac>();
        assert_send_sync::<Aegis256X4Mac>();

        let k = Aegis128X4MacKey::new(&[0x11; 16], &[0x22; 16]).unwrap();
        let st = k.start().unwrap();
        assert_eq!(std::format!("{k:?}"), "AegisMacKey([REDACTED])");
        assert_eq!(std::format!("{st:?}"), "AegisMac([REDACTED])");
    }

    #[test]
    fn update_rejects_overflow_without_mutating_state() {
        let _guard = CapMaskGuard::new();
        let k = Aegis128LMacKey::new(&[0x11; 16], &[0x22; 16]).unwrap();
        let mut st = k.start().unwrap();
        st.total_bytes = AEGIS_MAX_BYTES - 4;

        assert_eq!(st.update(&[0u8; 5]), Err(Error::InvalidInput));
        assert_eq!(st.total_bytes, AEGIS_MAX_BYTES - 4);
        assert_eq!(
            st.update_slices(&[&[0u8; 3], &[0u8; 2]]),
            Err(Error::InvalidInput)
        );
        assert_eq!(st.total_bytes, AEGIS_MAX_BYTES - 4);

        st.update(&[0xab; 4]).unwrap();
        assert_eq!(st.total_bytes, AEGIS_MAX_BYTES);
        assert_eq!(st.update(&[0u8; 1]), Err(Error::InvalidInput));
        assert_eq!(st.update(&[]), Ok(()));
    }
}
