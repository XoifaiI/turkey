mod stream;

use crate::Error;
use crate::arch::poly1305::{Poly1305State, poly1305_aead_small};
use crate::arch::{self, CHACHA_ONESHOT_KS_BYTES, CHACHA_SMALL_BYTES, ChachaOps, DitGuard};
use crate::ct::{SecretBuf, WipeOnErr, verify_tag_eq, zeroize};
use crate::iov::{SliceReader, SliceWriter, sum_lens, sum_mut_lens, zeroize_slices};

pub use self::stream::{STREAM_ABYTES, STREAM_HEADER_BYTES, StreamPull, StreamPush, StreamTag};

pub const CHACHA20POLY1305_KEY_BYTES: usize = 32;
pub const CHACHA20POLY1305_NONCE_BYTES: usize = 12;
pub const XCHACHA20POLY1305_NONCE_BYTES: usize = 24;
pub const CHACHA20POLY1305_TAG_BYTES: usize = 16;

// RFC 8439: block 0 is Poly1305 key; blocks 1..2^32-1 give (2^32 - 1) * 64 bytes.
pub(super) const CHACHA20_MAX_PT_BYTES: u64 = (1u64 << 38) - 64;

pub struct ChaCha20Poly1305;

pub struct XChaCha20Poly1305;

enum NonceMode<'a> {
    Ietf(&'a [u8; 12]),
    Extended(&'a [u8; 24]),
}

struct SlicesAead<'a, 'b> {
    aad: &'a [&'a [u8]],
    src: &'a [&'a [u8]],
    dst: &'a mut [&'b mut [u8]],
    aad_total: u64,
    msg_total: u64,
}

#[inline]
#[must_use]
pub(super) fn len_u64(n: usize) -> u64 {
    u64::try_from(n).expect("invariant: usize fits in u64")
}

#[inline]
pub(super) fn xor_with_ks(dst: &mut [u8], src: Option<&[u8]>, ks: &[u8]) {
    let len = dst.len();
    let ks = &ks[..len];
    if let Some(inp) = src {
        for (o, (&i, &k)) in dst.iter_mut().zip(inp[..len].iter().zip(ks)) {
            *o = i ^ k;
        }
    } else {
        for (b, &k) in dst.iter_mut().zip(ks) {
            *b ^= k;
        }
    }
}

#[inline]
#[must_use]
pub(super) fn use_oneshot(ops: &ChachaOps, aad_len: usize, len: usize) -> bool {
    aad_len <= 256 && len >= ops.oneshot_min_bytes && len < ops.oneshot_end_bytes
}

#[inline]
#[must_use]
pub(super) fn is_small(aad_len: usize, len: usize) -> bool {
    aad_len <= 256 && len <= CHACHA_SMALL_BYTES
}

#[inline]
fn xchacha_derive(
    ops: &ChachaOps,
    key: &[u8; 32],
    nonce: &[u8; 24],
) -> (SecretBuf<32>, SecretBuf<12>) {
    let n16: &[u8; 16] = nonce[..16]
        .try_into()
        .expect("invariant: XChaCha nonce is 24 bytes");
    let mut subkey = SecretBuf::<32>::zeroed();
    (ops.hchacha20)(&mut subkey, key, n16);
    let mut subnonce = SecretBuf::<12>::zeroed();
    subnonce[4..].copy_from_slice(&nonce[16..24]);
    (subkey, subnonce)
}

fn seal_small(
    ops: &ChachaOps,
    dst: &mut [u8],
    src: Option<&[u8]>,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
) -> [u8; 16] {
    if !dst.is_empty() {
        let mut otk32 = SecretBuf::<32>::zeroed();
        (ops.otk_xor_small)(otk32.as_array_mut(), dst, src, key, nonce);
        return poly1305_aead_small(otk32.as_ref(), aad, dst);
    }
    let mut otk = SecretBuf::<64>::zeroed();
    (ops.chacha20_block)(otk.as_array_mut(), key, 0, nonce);
    poly1305_aead_small(&otk[..32], aad, dst)
}

fn seal_streaming(
    ops: &ChachaOps,
    dst: &mut [u8],
    src: Option<&[u8]>,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
) -> [u8; 16] {
    let mut otk = SecretBuf::<64>::zeroed();
    (ops.chacha20_block)(otk.as_array_mut(), key, 0, nonce);
    let mut poly = Poly1305State::new(&otk[..32], ops);
    if !aad.is_empty() {
        poly.update(aad);
        poly.pad16(aad.len());
    }
    let len = dst.len();
    if let Some(stitched) = ops.seal_stitched
        && len >= ops.stitched_min_bytes
    {
        poly.flush_blocks();
        let done = stitched(&mut poly, dst, src, key, 1, nonce);
        if done < len {
            let blocks =
                u32::try_from(done / 64).expect("invariant: pt_len <= CHACHA20_MAX_PT_BYTES");
            let next_ctr = 1u32 + blocks;
            (ops.chacha20_xor)(
                &mut dst[done..],
                src.map(|s| &s[done..]),
                key,
                next_ctr,
                nonce,
            );
            poly.update(&dst[done..]);
        }
        poly.pad16(len);
    } else {
        (ops.chacha20_xor)(dst, src, key, 1, nonce);
        if !dst.is_empty() {
            poly.update(dst);
            poly.pad16(len);
        }
    }
    poly.finalize_aead(len_u64(aad.len()), len_u64(len))
}

pub(super) fn seal_ops(
    ops: &ChachaOps,
    dst: &mut [u8],
    src: Option<&[u8]>,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
) -> [u8; 16] {
    let len = dst.len();
    if use_oneshot(ops, aad.len(), len) {
        let mut tag = [0u8; 16];
        (ops.seal_interleaved)(dst, src, &mut tag, key, nonce, aad);
        return tag;
    }
    if is_small(aad.len(), len) {
        return seal_small(ops, dst, src, key, nonce, aad);
    }
    seal_streaming(ops, dst, src, key, nonce, aad)
}

pub(super) fn tag_streaming(
    ops: &ChachaOps,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
) -> [u8; 16] {
    let mut otk = SecretBuf::<64>::zeroed();
    (ops.chacha20_block)(otk.as_array_mut(), key, 0, nonce);
    let mut poly = Poly1305State::new(&otk[..32], ops);
    if !aad.is_empty() {
        poly.update(aad);
        poly.pad16(aad.len());
    }
    if !ct.is_empty() {
        poly.update(ct);
        poly.pad16(ct.len());
    }
    poly.finalize_aead(len_u64(aad.len()), len_u64(ct.len()))
}

// Separate frame so small and streaming open never allocate the 1536-byte oneshot keystream buffer.
#[inline(never)]
fn open_oneshot(
    ops: &ChachaOps,
    out: &mut [u8],
    src: Option<&[u8]>,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    tag: &[u8; 16],
) -> Result<(), Error> {
    let len = out.len();
    let mut ks = SecretBuf::<CHACHA_ONESHOT_KS_BYTES>::zeroed();
    let mut exp_tag = SecretBuf::<16>::zeroed();
    let ct = src.unwrap_or(out);
    let ks_len = if let Some(kt) = ops.ks_tag_interleaved {
        kt(
            ks.as_array_mut(),
            exp_tag.as_array_mut(),
            key,
            nonce,
            aad,
            ct,
        )
    } else {
        let need = (64 + len).min(CHACHA_ONESHOT_KS_BYTES);
        let klen = (ops.chacha20_ks)(ks.as_array_mut(), need, key, 0, nonce);
        *exp_tag.as_array_mut() = if let Some(long_mac) = ops.poly1305_aead_long {
            long_mac(&ks[..32], aad, ct)
        } else {
            tag_streaming(ops, key, nonce, aad, ct)
        };
        klen
    };
    if !verify_tag_eq(exp_tag.as_array(), tag) {
        return Err(Error::BadTag);
    }
    let head = len.min(ks_len.saturating_sub(64));
    xor_with_ks(
        &mut out[..head],
        src.map(|s| &s[..head]),
        &ks[64..64 + head],
    );
    if len > head {
        let ctr = u32::try_from(ks_len / 64).expect("invariant: ks_len <= CHACHA_ONESHOT_KS_BYTES");
        (ops.chacha20_xor)(&mut out[head..], src.map(|s| &s[head..]), key, ctr, nonce);
    }
    Ok(())
}

fn open_small(
    ops: &ChachaOps,
    out: &mut [u8],
    src: Option<&[u8]>,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    tag: &[u8; 16],
) -> Result<(), Error> {
    let len = out.len();
    let mut ks = SecretBuf::<CHACHA_SMALL_BYTES>::zeroed();
    let ct = src.unwrap_or(out);
    let exp_tag = if !ct.is_empty() {
        let mut otk32 = SecretBuf::<32>::zeroed();
        (ops.otk_ks_small)(otk32.as_array_mut(), &mut ks[..len], key, nonce);
        SecretBuf::new(poly1305_aead_small(otk32.as_ref(), aad, ct))
    } else {
        let mut otk = SecretBuf::<64>::zeroed();
        (ops.chacha20_block)(otk.as_array_mut(), key, 0, nonce);
        SecretBuf::new(poly1305_aead_small(&otk[..32], aad, ct))
    };
    if !verify_tag_eq(exp_tag.as_array(), tag) {
        return Err(Error::BadTag);
    }
    xor_with_ks(out, src, &ks[..len]);
    Ok(())
}

fn open_streaming(
    ops: &ChachaOps,
    out: &mut [u8],
    src: Option<&[u8]>,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    tag: &[u8; 16],
) -> Result<(), Error> {
    let exp_tag = SecretBuf::new(tag_streaming(ops, key, nonce, aad, src.unwrap_or(out)));
    if !verify_tag_eq(exp_tag.as_array(), tag) {
        return Err(Error::BadTag);
    }
    (ops.chacha20_xor)(out, src, key, 1, nonce);
    Ok(())
}

fn open_ops(
    ops: &ChachaOps,
    dst: &mut [u8],
    src: Option<&[u8]>,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    tag: &[u8; 16],
) -> Result<(), Error> {
    let mut out = WipeOnErr::new(dst);
    let len = out.len();
    if use_oneshot(ops, aad.len(), len) {
        open_oneshot(ops, &mut out, src, key, nonce, aad, tag)?;
    } else if is_small(aad.len(), len) {
        open_small(ops, &mut out, src, key, nonce, aad, tag)?;
    } else {
        open_streaming(ops, &mut out, src, key, nonce, aad, tag)?;
    }
    out.commit();
    Ok(())
}

fn xor_slices(
    ops: &ChachaOps,
    key: &[u8; 32],
    nonce: &[u8; 12],
    src_slices: &[&[u8]],
    dst_slices: &mut [&mut [u8]],
    total: u64,
    mut on_out: impl FnMut(&[u8]),
) {
    let mut reader = SliceReader::new(src_slices);
    let mut writer = SliceWriter::new(dst_slices);
    let mut rem = total;
    let mut ctr = 1u32;
    let mut in_blk = SecretBuf::<256>::zeroed();
    let mut out_blk = SecretBuf::<256>::zeroed();

    while rem > 0 {
        let direct = {
            let r = reader.peek().len();
            let w = writer.peek_mut().len();
            (r.min(w) / 64) * 64
        };
        if direct >= 64 {
            let src = reader.peek();
            let dst = writer.peek_mut();
            (ops.chacha20_xor)(&mut dst[..direct], Some(&src[..direct]), key, ctr, nonce);
            on_out(&dst[..direct]);
            reader.consume(direct);
            writer.consume(direct);
            let blocks =
                u32::try_from(direct / 64).expect("invariant: msg_total <= CHACHA20_MAX_PT_BYTES");
            ctr = ctr.wrapping_add(blocks);
            rem -= len_u64(direct);
        } else {
            let take = usize::try_from(rem.min(256)).expect("invariant: <= 256");
            let aligned_take = if take >= 64 { (take / 64) * 64 } else { take };
            reader.read_exact(&mut in_blk[..aligned_take]);
            (ops.chacha20_xor)(
                &mut out_blk[..aligned_take],
                Some(&in_blk[..aligned_take]),
                key,
                ctr,
                nonce,
            );
            on_out(&out_blk[..aligned_take]);
            writer.write_all(&out_blk[..aligned_take]);
            let blocks = u32::try_from(aligned_take / 64).expect("invariant: <= 4");
            ctr = ctr.wrapping_add(blocks);
            rem -= len_u64(aligned_take);
        }
    }
}

fn seal_slices_ops(
    ops: &ChachaOps,
    key: &[u8; 32],
    nonce: &[u8; 12],
    io: SlicesAead<'_, '_>,
) -> [u8; 16] {
    let mut otk = SecretBuf::<64>::zeroed();
    (ops.chacha20_block)(otk.as_array_mut(), key, 0, nonce);
    let mut poly = Poly1305State::new(&otk[..32], ops);
    for &s in io.aad {
        if !s.is_empty() {
            poly.update(s);
        }
    }
    poly.pad16(usize::try_from(io.aad_total & 15).expect("invariant: < 16"));

    xor_slices(ops, key, nonce, io.src, io.dst, io.msg_total, |ct_chunk| {
        poly.update(ct_chunk);
    });

    poly.pad16(usize::try_from(io.msg_total & 15).expect("invariant: < 16"));
    poly.finalize_aead(io.aad_total, io.msg_total)
}

fn open_slices_ops(
    ops: &ChachaOps,
    key: &[u8; 32],
    nonce: &[u8; 12],
    tag: &[u8; 16],
    io: SlicesAead<'_, '_>,
) -> Result<(), Error> {
    let mut otk = SecretBuf::<64>::zeroed();
    (ops.chacha20_block)(otk.as_array_mut(), key, 0, nonce);
    let mut poly = Poly1305State::new(&otk[..32], ops);
    for &s in io.aad {
        if !s.is_empty() {
            poly.update(s);
        }
    }
    poly.pad16(usize::try_from(io.aad_total & 15).expect("invariant: < 16"));
    for &s in io.src {
        if !s.is_empty() {
            poly.update(s);
        }
    }
    poly.pad16(usize::try_from(io.msg_total & 15).expect("invariant: < 16"));
    let exp_tag = SecretBuf::new(poly.finalize_aead(io.aad_total, io.msg_total));
    if !verify_tag_eq(exp_tag.as_array(), tag) {
        zeroize_slices(io.dst);
        return Err(Error::BadTag);
    }

    xor_slices(ops, key, nonce, io.src, io.dst, io.msg_total, |_| {});
    Ok(())
}

fn aead_seal_entry(
    key: &[u8; 32],
    nonce: NonceMode<'_>,
    aad: &[u8],
    dst: &mut [u8],
    src: Option<&[u8]>,
) -> Result<[u8; 16], Error> {
    if src.is_some_and(|s| s.len() != dst.len()) || len_u64(dst.len()) > CHACHA20_MAX_PT_BYTES {
        return Err(Error::InvalidInput);
    }
    let Some(ops) = arch::chacha_ops() else {
        if src.is_some() {
            zeroize(dst);
        }
        return Err(Error::UnsupportedCpu);
    };
    let _dit = DitGuard::enter();
    match nonce {
        NonceMode::Ietf(n12) => Ok(seal_ops(ops, dst, src, key, n12, aad)),
        NonceMode::Extended(n24) => {
            let (subkey, subnonce) = xchacha_derive(ops, key, n24);
            Ok(seal_ops(ops, dst, src, &subkey, &subnonce, aad))
        }
    }
}

fn aead_open_entry(
    key: &[u8; 32],
    nonce: NonceMode<'_>,
    aad: &[u8],
    dst: &mut [u8],
    src: Option<&[u8]>,
    tag: &[u8; 16],
) -> Result<(), Error> {
    if src.is_some_and(|s| s.len() != dst.len()) || len_u64(dst.len()) > CHACHA20_MAX_PT_BYTES {
        return Err(Error::InvalidInput);
    }
    let Some(ops) = arch::chacha_ops() else {
        if src.is_some() {
            zeroize(dst);
        }
        return Err(Error::UnsupportedCpu);
    };
    let _dit = DitGuard::enter();
    match nonce {
        NonceMode::Ietf(n12) => open_ops(ops, dst, src, key, n12, aad, tag),
        NonceMode::Extended(n24) => {
            let (subkey, subnonce) = xchacha_derive(ops, key, n24);
            open_ops(ops, dst, src, &subkey, &subnonce, aad, tag)
        }
    }
}

fn aead_seal_slices_entry(
    key: &[u8; 32],
    nonce: NonceMode<'_>,
    aad_slices: &[&[u8]],
    pt_slices: &[&[u8]],
    ct_slices: &mut [&mut [u8]],
) -> Result<[u8; 16], Error> {
    let aad_total = sum_lens(aad_slices)?;
    let pt_total = sum_lens(pt_slices)?;
    let ct_total = sum_mut_lens(ct_slices)?;
    if pt_total != ct_total || pt_total > CHACHA20_MAX_PT_BYTES {
        return Err(Error::InvalidInput);
    }
    let Some(ops) = arch::chacha_ops() else {
        zeroize_slices(ct_slices);
        return Err(Error::UnsupportedCpu);
    };
    let _dit = DitGuard::enter();
    let io = SlicesAead {
        aad: aad_slices,
        src: pt_slices,
        dst: ct_slices,
        aad_total,
        msg_total: pt_total,
    };
    match nonce {
        NonceMode::Ietf(n12) => Ok(seal_slices_ops(ops, key, n12, io)),
        NonceMode::Extended(n24) => {
            let (subkey, subnonce) = xchacha_derive(ops, key, n24);
            Ok(seal_slices_ops(ops, &subkey, &subnonce, io))
        }
    }
}

fn aead_open_slices_entry(
    key: &[u8; 32],
    nonce: NonceMode<'_>,
    aad_slices: &[&[u8]],
    ct_slices: &[&[u8]],
    tag: &[u8; 16],
    pt_slices: &mut [&mut [u8]],
) -> Result<(), Error> {
    let aad_total = sum_lens(aad_slices)?;
    let ct_total = sum_lens(ct_slices)?;
    let pt_total = sum_mut_lens(pt_slices)?;
    if ct_total != pt_total || ct_total > CHACHA20_MAX_PT_BYTES {
        return Err(Error::InvalidInput);
    }
    let Some(ops) = arch::chacha_ops() else {
        zeroize_slices(pt_slices);
        return Err(Error::UnsupportedCpu);
    };
    let _dit = DitGuard::enter();
    let io = SlicesAead {
        aad: aad_slices,
        src: ct_slices,
        dst: pt_slices,
        aad_total,
        msg_total: ct_total,
    };
    match nonce {
        NonceMode::Ietf(n12) => open_slices_ops(ops, key, n12, tag, io),
        NonceMode::Extended(n24) => {
            let (subkey, subnonce) = xchacha_derive(ops, key, n24);
            open_slices_ops(ops, &subkey, &subnonce, tag, io)
        }
    }
}

impl ChaCha20Poly1305 {
    pub fn seal(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; CHACHA20POLY1305_NONCE_BYTES],
        aad: &[u8],
        pt: &[u8],
        ct_out: &mut [u8],
    ) -> Result<[u8; CHACHA20POLY1305_TAG_BYTES], Error> {
        aead_seal_entry(key, NonceMode::Ietf(nonce), aad, ct_out, Some(pt))
    }

    pub fn seal_in_place(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; CHACHA20POLY1305_NONCE_BYTES],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; CHACHA20POLY1305_TAG_BYTES], Error> {
        aead_seal_entry(key, NonceMode::Ietf(nonce), aad, buf, None)
    }

    /// Zeroizes `pt_out` on [`Error::BadTag`].
    pub fn open(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; CHACHA20POLY1305_NONCE_BYTES],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8; CHACHA20POLY1305_TAG_BYTES],
        pt_out: &mut [u8],
    ) -> Result<(), Error> {
        aead_open_entry(key, NonceMode::Ietf(nonce), aad, pt_out, Some(ct), tag)
    }

    /// Zeroizes `buf` on [`Error::BadTag`].
    pub fn open_in_place(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; CHACHA20POLY1305_NONCE_BYTES],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; CHACHA20POLY1305_TAG_BYTES],
    ) -> Result<(), Error> {
        aead_open_entry(key, NonceMode::Ietf(nonce), aad, buf, None, tag)
    }

    pub fn seal_slices(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; CHACHA20POLY1305_NONCE_BYTES],
        aad_slices: &[&[u8]],
        pt_slices: &[&[u8]],
        ct_slices: &mut [&mut [u8]],
    ) -> Result<[u8; CHACHA20POLY1305_TAG_BYTES], Error> {
        aead_seal_slices_entry(
            key,
            NonceMode::Ietf(nonce),
            aad_slices,
            pt_slices,
            ct_slices,
        )
    }

    /// Zeroizes all `pt_slices` on [`Error::BadTag`].
    pub fn open_slices(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; CHACHA20POLY1305_NONCE_BYTES],
        aad_slices: &[&[u8]],
        ct_slices: &[&[u8]],
        tag: &[u8; CHACHA20POLY1305_TAG_BYTES],
        pt_slices: &mut [&mut [u8]],
    ) -> Result<(), Error> {
        aead_open_slices_entry(
            key,
            NonceMode::Ietf(nonce),
            aad_slices,
            ct_slices,
            tag,
            pt_slices,
        )
    }
}

impl XChaCha20Poly1305 {
    pub fn seal(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; XCHACHA20POLY1305_NONCE_BYTES],
        aad: &[u8],
        pt: &[u8],
        ct_out: &mut [u8],
    ) -> Result<[u8; CHACHA20POLY1305_TAG_BYTES], Error> {
        aead_seal_entry(key, NonceMode::Extended(nonce), aad, ct_out, Some(pt))
    }

    pub fn seal_in_place(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; XCHACHA20POLY1305_NONCE_BYTES],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; CHACHA20POLY1305_TAG_BYTES], Error> {
        aead_seal_entry(key, NonceMode::Extended(nonce), aad, buf, None)
    }

    /// Zeroizes `pt_out` on [`Error::BadTag`].
    pub fn open(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; XCHACHA20POLY1305_NONCE_BYTES],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8; CHACHA20POLY1305_TAG_BYTES],
        pt_out: &mut [u8],
    ) -> Result<(), Error> {
        aead_open_entry(key, NonceMode::Extended(nonce), aad, pt_out, Some(ct), tag)
    }

    /// Zeroizes `buf` on [`Error::BadTag`].
    pub fn open_in_place(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; XCHACHA20POLY1305_NONCE_BYTES],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; CHACHA20POLY1305_TAG_BYTES],
    ) -> Result<(), Error> {
        aead_open_entry(key, NonceMode::Extended(nonce), aad, buf, None, tag)
    }

    pub fn seal_slices(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; XCHACHA20POLY1305_NONCE_BYTES],
        aad_slices: &[&[u8]],
        pt_slices: &[&[u8]],
        ct_slices: &mut [&mut [u8]],
    ) -> Result<[u8; CHACHA20POLY1305_TAG_BYTES], Error> {
        aead_seal_slices_entry(
            key,
            NonceMode::Extended(nonce),
            aad_slices,
            pt_slices,
            ct_slices,
        )
    }

    /// Zeroizes all `pt_slices` on [`Error::BadTag`].
    pub fn open_slices(
        key: &[u8; CHACHA20POLY1305_KEY_BYTES],
        nonce: &[u8; XCHACHA20POLY1305_NONCE_BYTES],
        aad_slices: &[&[u8]],
        ct_slices: &[&[u8]],
        tag: &[u8; CHACHA20POLY1305_TAG_BYTES],
        pt_slices: &mut [&mut [u8]],
    ) -> Result<(), Error> {
        aead_open_slices_entry(
            key,
            NonceMode::Extended(nonce),
            aad_slices,
            ct_slices,
            tag,
            pt_slices,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::{CapMaskGuard, TEST_BASELINE_MASK, TEST_TIER_MASKS, set_cap_mask};

    #[test]
    fn rfc8439_and_xchacha_golden_kats_and_cross_tier() {
        let _guard = CapMaskGuard::new();

        // RFC 8439 §2.8.2 test vector
        let key = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let exp_ct = [
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
            0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
            0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
            0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
            0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
            0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
            0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
            0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
            0x61, 0x16,
        ];
        let exp_tag = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];
        let mut ct = [0u8; 114];
        let tag = ChaCha20Poly1305::seal(&key, &nonce, &aad, pt, &mut ct).unwrap();
        assert_eq!(ct, exp_ct);
        assert_eq!(tag, exp_tag);
        let mut dec = [0u8; 114];
        ChaCha20Poly1305::open(&key, &nonce, &aad, &ct, &tag, &mut dec).unwrap();
        assert_eq!(&dec[..], &pt[..]);

        // draft-irtf-cfrg-xchacha §A.3.1 test vector
        let xnonce = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        ];
        let exp_xct = [
            0xbd, 0x6d, 0x17, 0x9d, 0x3e, 0x83, 0xd4, 0x3b, 0x95, 0x76, 0x57, 0x94, 0x93, 0xc0,
            0xe9, 0x39, 0x57, 0x2a, 0x17, 0x00, 0x25, 0x2b, 0xfa, 0xcc, 0xbe, 0xd2, 0x90, 0x2c,
            0x21, 0x39, 0x6c, 0xbb, 0x73, 0x1c, 0x7f, 0x1b, 0x0b, 0x4a, 0xa6, 0x44, 0x0b, 0xf3,
            0xa8, 0x2f, 0x4e, 0xda, 0x7e, 0x39, 0xae, 0x64, 0xc6, 0x70, 0x8c, 0x54, 0xc2, 0x16,
            0xcb, 0x96, 0xb7, 0x2e, 0x12, 0x13, 0xb4, 0x52, 0x2f, 0x8c, 0x9b, 0xa4, 0x0d, 0xb5,
            0xd9, 0x45, 0xb1, 0x1b, 0x69, 0xb9, 0x82, 0xc1, 0xbb, 0x9e, 0x3f, 0x3f, 0xac, 0x2b,
            0xc3, 0x69, 0x48, 0x8f, 0x76, 0xb2, 0x38, 0x35, 0x65, 0xd3, 0xff, 0xf9, 0x21, 0xf9,
            0x66, 0x4c, 0x97, 0x63, 0x7d, 0xa9, 0x76, 0x88, 0x12, 0xf6, 0x15, 0xc6, 0x8b, 0x13,
            0xb5, 0x2e,
        ];
        let exp_xtag = [
            0xc0, 0x87, 0x59, 0x24, 0xc1, 0xc7, 0x98, 0x79, 0x47, 0xde, 0xaf, 0xd8, 0x78, 0x0a,
            0xcf, 0x49,
        ];
        let mut xct = [0u8; 114];
        let xtag = XChaCha20Poly1305::seal(&key, &xnonce, &aad, pt, &mut xct).unwrap();
        assert_eq!(xct, exp_xct);
        assert_eq!(xtag, exp_xtag);
        let mut xdec = [0u8; 114];
        XChaCha20Poly1305::open(&key, &xnonce, &aad, &xct, &xtag, &mut xdec).unwrap();
        assert_eq!(&xdec[..], &pt[..]);

        let lengths = [0usize, 1, 64, 256, 448, 449, 1024, 1400, 2048, 4097];
        let big: std::vec::Vec<u8> = (0..4097).map(|i| ((i * 71 + 13) & 0xff) as u8).collect();

        for &len in &lengths {
            let _ = set_cap_mask(TEST_BASELINE_MASK);
            let mut ref_ct = std::vec![0u8; len];
            let ref_tag =
                ChaCha20Poly1305::seal(&key, &nonce, &aad, &big[..len], &mut ref_ct).unwrap();

            for &mask in TEST_TIER_MASKS {
                let _ = set_cap_mask(mask);
                let mut c = std::vec![0u8; len];
                let t = ChaCha20Poly1305::seal(&key, &nonce, &aad, &big[..len], &mut c).unwrap();
                assert_eq!(c, ref_ct);
                assert_eq!(t, ref_tag);

                let mut ip = big[..len].to_vec();
                let ti = ChaCha20Poly1305::seal_in_place(&key, &nonce, &aad, &mut ip).unwrap();
                assert_eq!(ip, ref_ct);
                assert_eq!(ti, ref_tag);
                ChaCha20Poly1305::open_in_place(&key, &nonce, &aad, &mut ip, &ti).unwrap();
                assert_eq!(&ip[..], &big[..len]);

                let mut bad = ti;
                bad[0] ^= 1;
                let mut p = std::vec![0x5au8; len];
                assert_eq!(
                    ChaCha20Poly1305::open(&key, &nonce, &aad, &c, &bad, &mut p),
                    Err(Error::BadTag)
                );
                assert!(p.iter().all(|&b| b == 0));

                let mut bad_ip = c.clone();
                assert_eq!(
                    ChaCha20Poly1305::open_in_place(&key, &nonce, &aad, &mut bad_ip, &bad),
                    Err(Error::BadTag)
                );
                assert!(bad_ip.iter().all(|&b| b == 0));
            }
        }
        let _ = set_cap_mask(u64::MAX);
    }
}
