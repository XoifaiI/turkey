macro_rules! define_sha2_family {
    (
        hasher: $Hasher:ident,
        hmac_key: $HmacKey:ident,
        hmac: $Hmac:ident,
        hkdf_extract: $hkdf_extract:ident,
        hkdf_expand: $hkdf_expand:ident,
        hkdf: $hkdf:ident,
        digest_bytes: $DIGEST_BYTES:ident,
        block_bytes: $BLOCK_BYTES:ident,
        hkdf_max_okm: $HKDF_MAX_OKM:ident,
        pad_limit: $PAD_LIMIT:literal,
        word: $Word:ty,
        word_bytes: $WORD_BYTES:literal,
        len_ty: $LenTy:ty,
        len_bytes: $LEN_BYTES:literal,
        iv: $IV:ident,
        zero_salt_ipad: $ZERO_SALT_IPAD:ident,
        zero_salt_opad: $ZERO_SALT_OPAD:ident,
        ops_ty: $Ops:ty,
        batch_tier_ty: $BatchTier:ty,
        max_batch_lanes: $MAX_BATCH_LANES:ident,
        ops_fn: $ops_fn:path,
    ) => {
        use core::fmt;

        use crate::Error;
        use crate::arch::{self, DitGuard};
        use crate::ct::{SecretBuf, WipeOnErr, verify_tag_eq, zeroize, zeroize_words};

        const MAX_INPUT_BYTES: $LenTy = <$LenTy>::MAX >> 3;
        const ZERO_SINK_BLOCKS: usize = 16;
        static ZERO_SINK: [u8; ZERO_SINK_BLOCKS * $BLOCK_BYTES] =
            [0u8; ZERO_SINK_BLOCKS * $BLOCK_BYTES];

        pub struct $Hasher {
            ops: &'static $Ops,
            h: [$Word; 8],
            buf: [u8; $BLOCK_BYTES],
            total_bytes: $LenTy,
            buf_len: usize,
        }

        impl fmt::Debug for $Hasher {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($Hasher), "([REDACTED])"))
            }
        }

        impl Drop for $Hasher {
            fn drop(&mut self) {
                zeroize_words(&mut self.h);
                zeroize(&mut self.buf);
                self.total_bytes = 0;
                self.buf_len = 0;
            }
        }

        #[repr(C, align(32))]
        pub struct $HmacKey {
            // Kept contiguous so 2-way kernels compress ipad and opad in one call.
            midstates: [$Word; 16],
        }

        impl fmt::Debug for $HmacKey {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($HmacKey), "([REDACTED])"))
            }
        }

        impl Drop for $HmacKey {
            fn drop(&mut self) {
                zeroize_words(&mut self.midstates);
            }
        }

        pub struct $Hmac {
            inner: $Hasher,
            opad_h: [$Word; 8],
        }

        impl fmt::Debug for $Hmac {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($Hmac), "([REDACTED])"))
            }
        }

        impl Drop for $Hmac {
            fn drop(&mut self) {
                zeroize_words(&mut self.opad_h);
            }
        }

        #[inline]
        fn store_digest(out: &mut [u8; $DIGEST_BYTES], h: &[$Word; 8]) {
            for (dst, &word) in out
                .as_chunks_mut::<$WORD_BYTES>()
                .0
                .iter_mut()
                .zip(h.iter())
            {
                *dst = word.to_be_bytes();
            }
        }

        #[inline]
        fn format_tail(
            tail: &mut [u8; 2 * $BLOCK_BYTES],
            tail_src: &[u8],
            initial_bytes: $LenTy,
            msg_len: $LenTy,
        ) -> usize {
            let tail_len = tail_src.len();
            let ntail = if tail_len < $PAD_LIMIT { 1 } else { 2 };
            let tail_bytes = ntail * $BLOCK_BYTES;
            tail[..tail_len].copy_from_slice(tail_src);
            tail[tail_len] = 0x80;
            tail[tail_len + 1..tail_bytes - $LEN_BYTES].fill(0);

            let total_bits = (initial_bytes + msg_len) << 3;
            tail[tail_bytes - $LEN_BYTES..tail_bytes].copy_from_slice(&total_bits.to_be_bytes());
            ntail
        }

        #[inline]
        fn hash_with_iv<const WIPE: bool>(
            ops: &$Ops,
            h: &mut [$Word; 8],
            iv: &[$Word; 8],
            initial_bytes: $LenTy,
            data: &[u8],
        ) {
            *h = *iv;
            let mut tail = [0u8; 2 * $BLOCK_BYTES];
            // Strict `>` leaves an exact 1-block message for `compress_with_tail`, letting
            // fused SHA-NI/ARM64 tail kernels process the message + padding in one call.
            let full_blocks = if data.len() > $BLOCK_BYTES {
                data.len() / $BLOCK_BYTES
            } else {
                0
            };
            let consumed = full_blocks * $BLOCK_BYTES;
            let tail_src = &data[consumed..];
            let msg_len = <$LenTy>::try_from(data.len()).expect("invariant: input length checked");
            let ntail = format_tail(&mut tail, tail_src, initial_bytes, msg_len);
            ops.compress_with_tail(h, &data[..consumed], &tail, ntail);
            if WIPE {
                zeroize(&mut tail[..ntail * $BLOCK_BYTES]);
            }
        }

        fn batch_chunk(
            ops: &$Ops,
            tier: &$BatchTier,
            inputs: &[&[u8]],
            digests_out: &mut [[u8; $DIGEST_BYTES]],
        ) {
            let lanes = tier.lanes;
            let count = inputs.len();
            let min_active = tier.min_count.max(2);

            #[repr(C, align(64))]
            struct AlignedStates([$Word; $MAX_BATCH_LANES * 8]);
            #[repr(C, align(64))]
            struct AlignedTails([[u8; 2 * $BLOCK_BYTES]; $MAX_BATCH_LANES]);

            let mut h_states = AlignedStates([0; $MAX_BATCH_LANES * 8]);
            let mut tails = AlignedTails([[0u8; 2 * $BLOCK_BYTES]; $MAX_BATCH_LANES]);
            let mut lane_slices: [&[u8]; $MAX_BATCH_LANES] = [&ZERO_SINK[..]; $MAX_BATCH_LANES];

            for state in &mut h_states.0.as_chunks_mut::<8>().0[..lanes] {
                *state = $IV;
            }

            let len0 = inputs[0].len();
            let equal_len = inputs[1..].iter().all(|s| s.len() == len0);

            if equal_len {
                let mut consumed = 0usize;
                if len0 > $BLOCK_BYTES {
                    let full_blocks = len0 / $BLOCK_BYTES;
                    consumed = full_blocks * $BLOCK_BYTES;
                    lane_slices[..count].copy_from_slice(inputs);
                    lane_slices[count..lanes].fill(inputs[0]);
                    ops.compress_batch_tier(tier, &mut h_states.0, &lane_slices, full_blocks);
                }
                let len0_ty =
                    <$LenTy>::try_from(len0).expect("invariant: batch input length checked");
                let mut ntail = 1usize;
                for (tail, inp) in tails.0[..count].iter_mut().zip(inputs) {
                    ntail = format_tail(tail, &inp[consumed..], 0, len0_ty);
                }
                for (slot, tail) in lane_slices[..count].iter_mut().zip(&tails.0[..count]) {
                    *slot = &tail[..];
                }
                lane_slices[count..lanes].fill(&ZERO_SINK[..]);
                ops.compress_batch_tier(tier, &mut h_states.0, &lane_slices, ntail);

                let states = h_states.0.as_chunks::<8>().0;
                for (dst, state) in digests_out.iter_mut().zip(states.iter()) {
                    store_digest(dst, state);
                }
                for tail in &mut tails.0[..count] {
                    zeroize(&mut tail[..ntail * $BLOCK_BYTES]);
                }
            } else {
                let mut full_blocks = [0usize; $MAX_BATCH_LANES];
                let mut total_blocks = [0usize; $MAX_BATCH_LANES];
                for j in 0..count {
                    let len = inputs[j].len();
                    let fb = if len > $BLOCK_BYTES {
                        len / $BLOCK_BYTES
                    } else {
                        0
                    };
                    let consumed = fb * $BLOCK_BYTES;
                    let len_ty =
                        <$LenTy>::try_from(len).expect("invariant: batch input length checked");
                    let ntail = format_tail(&mut tails.0[j], &inputs[j][consumed..], 0, len_ty);
                    full_blocks[j] = fb;
                    total_blocks[j] = fb + ntail;
                }

                let mut blk = 0usize;
                let mut active = count;
                while active >= min_active {
                    let mut span = usize::MAX;
                    for j in 0..count {
                        if blk < full_blocks[j] {
                            span = span.min(full_blocks[j] - blk);
                            lane_slices[j] = &inputs[j][blk * $BLOCK_BYTES..];
                        } else if blk < total_blocks[j] {
                            span = span.min(total_blocks[j] - blk);
                            lane_slices[j] = &tails.0[j][(blk - full_blocks[j]) * $BLOCK_BYTES..];
                        } else {
                            lane_slices[j] = &ZERO_SINK[..];
                        }
                    }
                    lane_slices[count..lanes].fill(&ZERO_SINK[..]);
                    if active < lanes && span > ZERO_SINK_BLOCKS {
                        span = ZERO_SINK_BLOCKS;
                    }
                    ops.compress_batch_tier(tier, &mut h_states.0, &lane_slices, span);
                    blk += span;

                    let states = h_states.0.as_chunks::<8>().0;
                    for j in 0..count {
                        if blk == total_blocks[j] {
                            store_digest(&mut digests_out[j], &states[j]);
                            active -= 1;
                        }
                    }
                }

                let states = h_states.0.as_chunks_mut::<8>().0;
                for j in 0..count {
                    if blk < total_blocks[j] {
                        let h = &mut states[j];
                        let mut cur = blk;
                        if cur < full_blocks[j] {
                            let start = cur * $BLOCK_BYTES;
                            let end = full_blocks[j] * $BLOCK_BYTES;
                            ops.compress_blocks(h, &inputs[j][start..end]);
                            cur = full_blocks[j];
                        }
                        let t_start = (cur - full_blocks[j]) * $BLOCK_BYTES;
                        let t_end = (total_blocks[j] - full_blocks[j]) * $BLOCK_BYTES;
                        ops.compress_blocks(h, &tails.0[j][t_start..t_end]);
                        store_digest(&mut digests_out[j], h);
                    }
                }
                for tail in &mut tails.0[..count] {
                    zeroize(tail);
                }
            }

            zeroize_words(&mut h_states.0[..lanes * 8]);
        }

        fn hmac_outer_into(
            ops: &$Ops,
            inner_h: &[$Word; 8],
            opad_h: &[$Word; 8],
            out: &mut [u8; $DIGEST_BYTES],
        ) {
            let mut outer_buf = SecretBuf::<$BLOCK_BYTES>::zeroed();
            let digest_slot: &mut [u8; $DIGEST_BYTES] = (&mut outer_buf[..$DIGEST_BYTES])
                .try_into()
                .expect("invariant: block >= digest");
            store_digest(digest_slot, inner_h);
            outer_buf[$DIGEST_BYTES] = 0x80;
            let outer_bits = (($BLOCK_BYTES + $DIGEST_BYTES) as $LenTy) * 8;
            outer_buf[$PAD_LIMIT..$BLOCK_BYTES].copy_from_slice(&outer_bits.to_be_bytes());

            let mut outer_h = *opad_h;
            ops.compress_blocks(&mut outer_h, outer_buf.as_array());
            store_digest(out, &outer_h);
            zeroize_words(&mut outer_h);
        }

        fn hmac_load_midstates_into(
            ops: &$Ops,
            key: &[u8],
            dst: &mut [$Word; 16],
        ) -> Result<(), Error> {
            let key_len = <$LenTy>::try_from(key.len()).map_err(|_| Error::InvalidInput)?;
            if key_len > MAX_INPUT_BYTES {
                return Err(Error::InvalidInput);
            }
            let mut pads = [0u8; 2 * $BLOCK_BYTES];
            if key.len() > $BLOCK_BYTES {
                let mut kh = [0; 8];
                hash_with_iv::<true>(ops, &mut kh, &$IV, 0, key);
                let key_slot: &mut [u8; $DIGEST_BYTES] = (&mut pads[..$DIGEST_BYTES])
                    .try_into()
                    .expect("invariant: block >= digest");
                store_digest(key_slot, &kh);
                zeroize_words(&mut kh);
            } else {
                pads[..key.len()].copy_from_slice(key);
            }

            dst[..8].copy_from_slice(&$IV);
            dst[8..].copy_from_slice(&$IV);

            let x2_tier = ops.batch.iter().flatten().find(|t| t.lanes == 2);
            if let Some(tier) = x2_tier {
                for i in 0..$BLOCK_BYTES {
                    let b = pads[i];
                    pads[$BLOCK_BYTES + i] = b ^ 0x5c;
                    pads[i] = b ^ 0x36;
                }
                let lanes: [&[u8]; 2] = [&pads[..$BLOCK_BYTES], &pads[$BLOCK_BYTES..]];
                ops.compress_batch_tier(tier, dst, &lanes, 1);
                zeroize(&mut pads);
            } else {
                for b in &mut pads[..$BLOCK_BYTES] {
                    *b ^= 0x36;
                }
                let mut ipad_h = $IV;
                ops.compress_blocks(&mut ipad_h, &pads[..$BLOCK_BYTES]);
                dst[..8].copy_from_slice(&ipad_h);
                zeroize_words(&mut ipad_h);

                // 0x36 ^ 0x5c == 0x6a converts ipad to opad in place.
                for b in &mut pads[..$BLOCK_BYTES] {
                    *b ^= 0x6a;
                }
                let mut opad_h = $IV;
                ops.compress_blocks(&mut opad_h, &pads[..$BLOCK_BYTES]);
                dst[8..].copy_from_slice(&opad_h);
                zeroize_words(&mut opad_h);
                zeroize(&mut pads[..$BLOCK_BYTES]);
            }
            Ok(())
        }

        fn hmac_mac_with_ops(
            ops: &$Ops,
            ipad_h: &[$Word; 8],
            opad_h: &[$Word; 8],
            data: &[u8],
            out: &mut [u8; $DIGEST_BYTES],
        ) -> Result<(), Error> {
            let len = <$LenTy>::try_from(data.len()).map_err(|_| Error::InvalidInput)?;
            if len > MAX_INPUT_BYTES - $BLOCK_BYTES as $LenTy {
                return Err(Error::InvalidInput);
            }
            let mut inner_h = [0; 8];
            hash_with_iv::<true>(ops, &mut inner_h, ipad_h, $BLOCK_BYTES as $LenTy, data);
            hmac_outer_into(ops, &inner_h, opad_h, out);
            zeroize_words(&mut inner_h);
            Ok(())
        }

        fn hkdf_extract_with_ops(
            ops: &$Ops,
            salt: &[u8],
            ikm: &[u8],
            prk_out: &mut [u8; $DIGEST_BYTES],
        ) -> Result<(), Error> {
            if salt.is_empty() {
                return hmac_mac_with_ops(ops, &$ZERO_SALT_IPAD, &$ZERO_SALT_OPAD, ikm, prk_out);
            }
            let mut midstates = [0; 16];
            let res = match hmac_load_midstates_into(ops, salt, &mut midstates) {
                Ok(()) => {
                    let chunks = midstates.as_chunks::<8>().0;
                    hmac_mac_with_ops(ops, &chunks[0], &chunks[1], ikm, prk_out)
                }
                Err(e) => Err(e),
            };
            zeroize_words(&mut midstates);
            res
        }

        fn hkdf_expand_with_ops(
            ops: &'static $Ops,
            prk: &[u8; $DIGEST_BYTES],
            info: &[u8],
            out: &mut [u8],
        ) -> Result<(), Error> {
            let info_len = <$LenTy>::try_from(info.len()).map_err(|_| Error::InvalidInput)?;
            if info_len > MAX_INPUT_BYTES - ($BLOCK_BYTES + $DIGEST_BYTES + 1) as $LenTy {
                return Err(Error::InvalidInput);
            }
            let mut midstates = [0; 16];
            if let Err(e) = hmac_load_midstates_into(ops, prk, &mut midstates) {
                zeroize_words(&mut midstates);
                return Err(e);
            }
            let chunks = midstates.as_chunks::<8>().0;

            let mut prev = SecretBuf::<$DIGEST_BYTES>::zeroed();
            for (idx, chunk) in out.chunks_mut($DIGEST_BYTES).enumerate() {
                let mut inner = $Hasher::from_iv(ops, chunks[0], $BLOCK_BYTES as $LenTy);
                if idx > 0 {
                    inner.update_inner(prev.as_array());
                }
                inner.update_inner(info);
                let counter = u8::try_from(idx + 1).expect("invariant: okm <= 255 * DIGEST_BYTES");
                inner.update_inner(&[counter]);
                inner.finish_into_state();
                hmac_outer_into(ops, &inner.h, &chunks[1], prev.as_array_mut());
                chunk.copy_from_slice(&prev[..chunk.len()]);
            }
            zeroize_words(&mut midstates);
            Ok(())
        }

        impl $Hasher {
            fn from_iv(ops: &'static $Ops, iv: [$Word; 8], initial_bytes: $LenTy) -> Self {
                Self {
                    ops,
                    h: iv,
                    buf: [0u8; $BLOCK_BYTES],
                    total_bytes: initial_bytes,
                    buf_len: 0,
                }
            }

            fn update_inner(&mut self, mut data: &[u8]) {
                if data.is_empty() {
                    return;
                }
                self.total_bytes +=
                    <$LenTy>::try_from(data.len()).expect("invariant: update length checked");

                if self.buf_len > 0 {
                    let need = $BLOCK_BYTES - self.buf_len;
                    if data.len() < need {
                        self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                        self.buf_len += data.len();
                        return;
                    }
                    self.buf[self.buf_len..].copy_from_slice(&data[..need]);
                    self.ops.compress_blocks(&mut self.h, &self.buf);
                    data = &data[need..];
                    self.buf_len = 0;
                }

                let full_bytes = (data.len() / $BLOCK_BYTES) * $BLOCK_BYTES;
                if full_bytes > 0 {
                    self.ops.compress_blocks(&mut self.h, &data[..full_bytes]);
                    data = &data[full_bytes..];
                }

                if !data.is_empty() {
                    self.buf[..data.len()].copy_from_slice(data);
                    self.buf_len = data.len();
                }
            }

            fn finish_into_state(&mut self) {
                self.buf[self.buf_len] = 0x80;
                self.buf_len += 1;
                if self.buf_len > $PAD_LIMIT {
                    self.buf[self.buf_len..].fill(0);
                    self.ops.compress_blocks(&mut self.h, &self.buf);
                    self.buf_len = 0;
                }
                self.buf[self.buf_len..$PAD_LIMIT].fill(0);
                let bits = self.total_bytes << 3;
                self.buf[$PAD_LIMIT..$BLOCK_BYTES].copy_from_slice(&bits.to_be_bytes());
                self.ops.compress_blocks(&mut self.h, &self.buf);
            }

            pub fn new() -> Result<Self, Error> {
                let ops = $ops_fn().ok_or(Error::UnsupportedCpu)?;
                Ok(Self::from_iv(ops, $IV, 0))
            }

            pub fn update(&mut self, data: &[u8]) -> Result<(), Error> {
                if data.is_empty() {
                    return Ok(());
                }
                let len = <$LenTy>::try_from(data.len()).map_err(|_| Error::InvalidInput)?;
                if len > MAX_INPUT_BYTES - self.total_bytes {
                    return Err(Error::InvalidInput);
                }
                let _dit = DitGuard::enter();
                self.update_inner(data);
                Ok(())
            }

            pub fn update_slices(&mut self, slices: &[&[u8]]) -> Result<(), Error> {
                let mut total: $LenTy = 0;
                for s in slices {
                    let len = <$LenTy>::try_from(s.len()).map_err(|_| Error::InvalidInput)?;
                    total = total.checked_add(len).ok_or(Error::InvalidInput)?;
                }
                if total > MAX_INPUT_BYTES - self.total_bytes {
                    return Err(Error::InvalidInput);
                }
                let _dit = DitGuard::enter();
                for s in slices {
                    self.update_inner(s);
                }
                Ok(())
            }

            /// Finalizes and wipes `self` in place without moving secret state on the stack.
            pub fn finalize_in_place(&mut self, out: &mut [u8; $DIGEST_BYTES]) {
                let _dit = DitGuard::enter();
                self.finish_into_state();
                store_digest(out, &self.h);
                zeroize_words(&mut self.h);
                zeroize(&mut self.buf);
                self.buf_len = 0;
                self.total_bytes = 0;
            }

            #[inline(always)]
            #[must_use]
            pub fn finalize(mut self) -> [u8; $DIGEST_BYTES] {
                let mut out = [0u8; $DIGEST_BYTES];
                self.finalize_in_place(&mut out);
                out
            }

            pub fn digest(data: &[u8]) -> Result<[u8; $DIGEST_BYTES], Error> {
                let len = <$LenTy>::try_from(data.len()).map_err(|_| Error::InvalidInput)?;
                if len > MAX_INPUT_BYTES {
                    return Err(Error::InvalidInput);
                }
                let ops = $ops_fn().ok_or(Error::UnsupportedCpu)?;
                let _dit = DitGuard::enter();
                let mut h = [0; 8];
                hash_with_iv::<false>(ops, &mut h, &$IV, 0, data);
                let mut out = [0u8; $DIGEST_BYTES];
                store_digest(&mut out, &h);
                Ok(out)
            }

            /// Zeroizes `digests_out` on error.
            pub fn digest_batch(
                inputs: &[&[u8]],
                digests_out: &mut [[u8; $DIGEST_BYTES]],
            ) -> Result<(), Error> {
                let wipe_all = |out: &mut [[u8; $DIGEST_BYTES]]| {
                    for d in out.iter_mut() {
                        zeroize(d);
                    }
                };
                if digests_out.len() != inputs.len() {
                    wipe_all(digests_out);
                    return Err(Error::InvalidInput);
                }
                for &inp in inputs {
                    let valid = <$LenTy>::try_from(inp.len()).is_ok_and(|n| n <= MAX_INPUT_BYTES);
                    if !valid {
                        wipe_all(digests_out);
                        return Err(Error::InvalidInput);
                    }
                }
                let Some(ops) = $ops_fn() else {
                    wipe_all(digests_out);
                    return Err(Error::UnsupportedCpu);
                };
                if inputs.is_empty() {
                    return Ok(());
                }

                let _dit = DitGuard::enter();
                let mut i = 0usize;
                for (ti, slot) in ops.batch.iter().enumerate() {
                    let Some(tier) = slot else {
                        break;
                    };
                    if tier.lanes <= 1 || tier.lanes > $MAX_BATCH_LANES {
                        break;
                    }
                    let min_cnt = tier.min_count.max(2);
                    let next_lanes = if ti == 0 {
                        ops.batch[1].map_or(0, |t| t.lanes)
                    } else {
                        0
                    };
                    while inputs.len() - i >= tier.lanes {
                        batch_chunk(
                            ops,
                            tier,
                            &inputs[i..i + tier.lanes],
                            &mut digests_out[i..i + tier.lanes],
                        );
                        i += tier.lanes;
                    }
                    let rem = inputs.len() - i;
                    if rem >= min_cnt && (next_lanes == 0 || rem > next_lanes) {
                        batch_chunk(ops, tier, &inputs[i..], &mut digests_out[i..]);
                        i = inputs.len();
                    }
                }

                for (inp, dst) in inputs[i..].iter().zip(digests_out[i..].iter_mut()) {
                    let mut h = [0; 8];
                    hash_with_iv::<false>(ops, &mut h, &$IV, 0, inp);
                    store_digest(dst, &h);
                }
                Ok(())
            }
        }

        impl $HmacKey {
            #[inline]
            fn ipad_ref(&self) -> &[$Word; 8] {
                &self.midstates.as_chunks::<8>().0[0]
            }

            #[inline]
            fn opad_ref(&self) -> &[$Word; 8] {
                &self.midstates.as_chunks::<8>().0[1]
            }

            pub fn new(key: &[u8]) -> Result<Self, Error> {
                let ops = $ops_fn().ok_or(Error::UnsupportedCpu)?;
                let _dit = DitGuard::enter();
                let mut this = Self { midstates: [0; 16] };
                hmac_load_midstates_into(ops, key, &mut this.midstates)?;
                Ok(this)
            }

            pub fn mac(&self, data: &[u8]) -> Result<[u8; $DIGEST_BYTES], Error> {
                let ops = $ops_fn().ok_or(Error::UnsupportedCpu)?;
                let _dit = DitGuard::enter();
                let mut mac = [0u8; $DIGEST_BYTES];
                hmac_mac_with_ops(ops, self.ipad_ref(), self.opad_ref(), data, &mut mac)?;
                Ok(mac)
            }

            pub fn verify(&self, tag: &[u8; $DIGEST_BYTES], data: &[u8]) -> Result<(), Error> {
                let ops = $ops_fn().ok_or(Error::UnsupportedCpu)?;
                let _dit = DitGuard::enter();
                let mut expected = SecretBuf::<$DIGEST_BYTES>::zeroed();
                hmac_mac_with_ops(
                    ops,
                    self.ipad_ref(),
                    self.opad_ref(),
                    data,
                    expected.as_array_mut(),
                )?;
                if !verify_tag_eq(expected.as_array(), tag) {
                    return Err(Error::BadTag);
                }
                Ok(())
            }

            pub fn start(&self) -> Result<$Hmac, Error> {
                let ops = $ops_fn().ok_or(Error::UnsupportedCpu)?;
                Ok($Hmac {
                    inner: $Hasher::from_iv(ops, *self.ipad_ref(), $BLOCK_BYTES as $LenTy),
                    opad_h: *self.opad_ref(),
                })
            }
        }

        impl $Hmac {
            pub fn mac(key: &[u8], data: &[u8]) -> Result<[u8; $DIGEST_BYTES], Error> {
                let ops = $ops_fn().ok_or(Error::UnsupportedCpu)?;
                let _dit = DitGuard::enter();
                let mut midstates = [0; 16];
                let mut mac = [0u8; $DIGEST_BYTES];
                let res = match hmac_load_midstates_into(ops, key, &mut midstates) {
                    Ok(()) => {
                        let chunks = midstates.as_chunks::<8>().0;
                        hmac_mac_with_ops(ops, &chunks[0], &chunks[1], data, &mut mac)
                    }
                    Err(e) => Err(e),
                };
                zeroize_words(&mut midstates);
                res?;
                Ok(mac)
            }

            pub fn verify(key: &[u8], tag: &[u8; $DIGEST_BYTES], data: &[u8]) -> Result<(), Error> {
                let ops = $ops_fn().ok_or(Error::UnsupportedCpu)?;
                let _dit = DitGuard::enter();
                let mut midstates = [0; 16];
                let mut expected = SecretBuf::<$DIGEST_BYTES>::zeroed();
                let res = match hmac_load_midstates_into(ops, key, &mut midstates) {
                    Ok(()) => {
                        let chunks = midstates.as_chunks::<8>().0;
                        hmac_mac_with_ops(
                            ops,
                            &chunks[0],
                            &chunks[1],
                            data,
                            expected.as_array_mut(),
                        )
                    }
                    Err(e) => Err(e),
                };
                zeroize_words(&mut midstates);
                res?;
                if !verify_tag_eq(expected.as_array(), tag) {
                    return Err(Error::BadTag);
                }
                Ok(())
            }

            pub fn update(&mut self, data: &[u8]) -> Result<(), Error> {
                self.inner.update(data)
            }

            pub fn update_slices(&mut self, slices: &[&[u8]]) -> Result<(), Error> {
                self.inner.update_slices(slices)
            }

            #[must_use]
            pub fn finalize(mut self) -> [u8; $DIGEST_BYTES] {
                let _dit = DitGuard::enter();
                let mut mac = [0u8; $DIGEST_BYTES];
                self.inner.finish_into_state();
                hmac_outer_into(self.inner.ops, &self.inner.h, &self.opad_h, &mut mac);
                mac
            }
        }

        /// An empty `salt` is treated as `DIGEST_BYTES` zero bytes (RFC 5869 §2.2).
        pub fn $hkdf_extract(salt: &[u8], ikm: &[u8]) -> Result<[u8; $DIGEST_BYTES], Error> {
            let ops = $ops_fn().ok_or(Error::UnsupportedCpu)?;
            let _dit = DitGuard::enter();
            let mut prk = SecretBuf::<$DIGEST_BYTES>::zeroed();
            hkdf_extract_with_ops(ops, salt, ikm, prk.as_array_mut())?;
            Ok(*prk.as_array())
        }

        /// Zeroizes `okm_out` on error.
        pub fn $hkdf_expand(
            prk: &[u8; $DIGEST_BYTES],
            info: &[u8],
            okm_out: &mut [u8],
        ) -> Result<(), Error> {
            let mut out = WipeOnErr::new(okm_out);
            if out.len() > $HKDF_MAX_OKM {
                return Err(Error::InvalidInput);
            }
            let ops = $ops_fn().ok_or(Error::UnsupportedCpu)?;
            if out.is_empty() {
                out.commit();
                return Ok(());
            }
            let _dit = DitGuard::enter();
            hkdf_expand_with_ops(ops, prk, info, &mut out)?;
            out.commit();
            Ok(())
        }

        /// An empty `salt` uses `DIGEST_BYTES` zero bytes (RFC 5869 §2.2); zeroizes `okm_out` on error.
        pub fn $hkdf(
            salt: &[u8],
            ikm: &[u8],
            info: &[u8],
            okm_out: &mut [u8],
        ) -> Result<(), Error> {
            let mut out = WipeOnErr::new(okm_out);
            if out.len() > $HKDF_MAX_OKM {
                return Err(Error::InvalidInput);
            }
            let ops = $ops_fn().ok_or(Error::UnsupportedCpu)?;
            let _dit = DitGuard::enter();
            let mut prk = SecretBuf::<$DIGEST_BYTES>::zeroed();
            hkdf_extract_with_ops(ops, salt, ikm, prk.as_array_mut())?;
            if !out.is_empty() {
                hkdf_expand_with_ops(ops, prk.as_array(), info, &mut out)?;
            }
            out.commit();
            Ok(())
        }
    };
}

pub mod sha256;
pub mod sha512;

pub(crate) use self::sha256::SHA256_IV;
pub use self::sha256::{
    HKDF_SHA256_MAX_OKM, HmacSha256, HmacSha256Key, SHA256_BLOCK_BYTES, SHA256_BYTES, Sha256,
    hkdf_sha256, hkdf_sha256_expand, hkdf_sha256_extract,
};
pub use self::sha512::{
    HKDF_SHA512_MAX_OKM, HmacSha512, HmacSha512Key, SHA512_BLOCK_BYTES, SHA512_BYTES, Sha512,
    hkdf_sha512, hkdf_sha512_expand, hkdf_sha512_extract,
};
