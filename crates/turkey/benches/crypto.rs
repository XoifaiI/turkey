#![deny(unsafe_code)]

use divan::counter::BytesCount;
use divan::{Bencher, black_box};

fn main() {
    divan::main();
}

const BULK_SIZES: &[usize] = &[64, 1024, 16_384, 65_536];
const RNG_SIZES: &[usize] = &[32, 1024, 4096, 65_536];

/// Allocates a 64-byte-aligned buffer plus optional `+64 B` stagger so `pt` and `ct` never
/// collide on the same 4 KiB page offset under Windows `HeapAlloc` (matching C `bench_all.c`).
struct AlignedSlice {
    buf: Vec<u8>,
    off: usize,
    len: usize,
}

impl AlignedSlice {
    fn new(len: usize, fill: u8, stagger: usize) -> Self {
        let mut buf = vec![fill; len + 128 + stagger];
        let base = buf.as_ptr() as usize;
        let aligned = (base + 63) & !63;
        let off = (aligned - base) + stagger;
        buf[off..off + len].fill(fill);
        Self { buf, off, len }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[self.off..self.off + self.len]
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[self.off..self.off + self.len]
    }
}

mod aes {
    use super::{AlignedSlice, BULK_SIZES, Bencher, BytesCount, black_box};
    use turkey::aes::Aes256GcmKey;

    #[divan::bench(args = BULK_SIZES)]
    fn seal(bencher: Bencher, len: usize) {
        let key = Aes256GcmKey::new(&[0x11u8; 32]).expect("key");
        let nonce = [0x22u8; 12];
        let pt = AlignedSlice::new(len, 0x33, 0);
        let mut ct = AlignedSlice::new(len, 0x00, 64);
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            black_box(
                key.seal(&nonce, b"", black_box(pt.as_slice()), ct.as_mut_slice())
                    .expect("seal"),
            );
        });
    }

    #[divan::bench(args = BULK_SIZES)]
    fn open(bencher: Bencher, len: usize) {
        let key = Aes256GcmKey::new(&[0x11u8; 32]).expect("key");
        let nonce = [0x22u8; 12];
        let pt = AlignedSlice::new(len, 0x33, 0);
        let mut ct = AlignedSlice::new(len, 0x00, 64);
        let tag = key
            .seal(&nonce, b"", pt.as_slice(), ct.as_mut_slice())
            .expect("seal");
        let mut out = AlignedSlice::new(len, 0x00, 128);
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            key.open(
                &nonce,
                b"",
                black_box(ct.as_slice()),
                &tag,
                out.as_mut_slice(),
            )
            .expect("open");
            black_box(out.as_slice());
        });
    }
}

mod aegis {
    use super::{AlignedSlice, BULK_SIZES, Bencher, BytesCount, black_box};
    use turkey::aegis::{
        Aegis, Aegis128LParams, Aegis128X4Params, Aegis256Params, Aegis256X4Params, AegisMacKey,
        AegisParams,
    };

    fn bench_seal<P: AegisParams>(bencher: Bencher, len: usize) {
        let key = vec![0x11u8; P::KEY_BYTES];
        let nonce = vec![0x22u8; P::NONCE_BYTES];
        let pt = AlignedSlice::new(len, 0x33, 0);
        let mut ct = AlignedSlice::new(len, 0x00, 64);
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            black_box(
                Aegis::<P>::seal(
                    &key,
                    &nonce,
                    b"",
                    black_box(pt.as_slice()),
                    ct.as_mut_slice(),
                )
                .expect("seal"),
            );
        });
    }

    fn bench_open<P: AegisParams>(bencher: Bencher, len: usize) {
        let key = vec![0x11u8; P::KEY_BYTES];
        let nonce = vec![0x22u8; P::NONCE_BYTES];
        let pt = AlignedSlice::new(len, 0x33, 0);
        let mut ct = AlignedSlice::new(len, 0x00, 64);
        let tag =
            Aegis::<P>::seal(&key, &nonce, b"", pt.as_slice(), ct.as_mut_slice()).expect("seal");
        let mut out = AlignedSlice::new(len, 0x00, 128);
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            Aegis::<P>::open(
                &key,
                &nonce,
                b"",
                black_box(ct.as_slice()),
                &tag,
                out.as_mut_slice(),
            )
            .expect("open");
            black_box(out.as_slice());
        });
    }

    fn bench_mac<P: AegisParams>(bencher: Bencher, len: usize) {
        let key = vec![0x11u8; P::KEY_BYTES];
        let nonce = vec![0x22u8; P::NONCE_BYTES];
        let mk = AegisMacKey::<P>::new(&key, &nonce).expect("mac key");
        let data = AlignedSlice::new(len, 0x33, 0);
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            black_box(mk.mac(black_box(data.as_slice())).expect("mac"));
        });
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis128l_seal(bencher: Bencher, len: usize) {
        bench_seal::<Aegis128LParams>(bencher, len);
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis128l_open(bencher: Bencher, len: usize) {
        bench_open::<Aegis128LParams>(bencher, len);
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis128l_mac(bencher: Bencher, len: usize) {
        bench_mac::<Aegis128LParams>(bencher, len);
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis128x4_seal(bencher: Bencher, len: usize) {
        bench_seal::<Aegis128X4Params>(bencher, len);
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis128x4_open(bencher: Bencher, len: usize) {
        bench_open::<Aegis128X4Params>(bencher, len);
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis128x4_mac(bencher: Bencher, len: usize) {
        bench_mac::<Aegis128X4Params>(bencher, len);
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis256_seal(bencher: Bencher, len: usize) {
        bench_seal::<Aegis256Params>(bencher, len);
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis256_open(bencher: Bencher, len: usize) {
        bench_open::<Aegis256Params>(bencher, len);
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis256_mac(bencher: Bencher, len: usize) {
        bench_mac::<Aegis256Params>(bencher, len);
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis256x4_seal(bencher: Bencher, len: usize) {
        bench_seal::<Aegis256X4Params>(bencher, len);
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis256x4_open(bencher: Bencher, len: usize) {
        bench_open::<Aegis256X4Params>(bencher, len);
    }

    #[divan::bench(args = BULK_SIZES)]
    fn aegis256x4_mac(bencher: Bencher, len: usize) {
        bench_mac::<Aegis256X4Params>(bencher, len);
    }
}

mod chacha {
    use super::{AlignedSlice, BULK_SIZES, Bencher, BytesCount, black_box};
    use turkey::chacha::{ChaCha20Poly1305, XChaCha20Poly1305};

    #[divan::bench(args = BULK_SIZES)]
    fn seal(bencher: Bencher, len: usize) {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let pt = AlignedSlice::new(len, 0x33, 0);
        let mut ct = AlignedSlice::new(len, 0x00, 64);
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            black_box(
                ChaCha20Poly1305::seal(
                    &key,
                    &nonce,
                    b"",
                    black_box(pt.as_slice()),
                    ct.as_mut_slice(),
                )
                .expect("seal"),
            );
        });
    }

    #[divan::bench(args = BULK_SIZES)]
    fn open(bencher: Bencher, len: usize) {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let pt = AlignedSlice::new(len, 0x33, 0);
        let mut ct = AlignedSlice::new(len, 0x00, 64);
        let tag = ChaCha20Poly1305::seal(&key, &nonce, b"", pt.as_slice(), ct.as_mut_slice())
            .expect("seal");
        let mut out = AlignedSlice::new(len, 0x00, 128);
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            ChaCha20Poly1305::open(
                &key,
                &nonce,
                b"",
                black_box(ct.as_slice()),
                &tag,
                out.as_mut_slice(),
            )
            .expect("open");
            black_box(out.as_slice());
        });
    }

    #[divan::bench(args = BULK_SIZES)]
    fn xchacha_seal(bencher: Bencher, len: usize) {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 24];
        let pt = AlignedSlice::new(len, 0x33, 0);
        let mut ct = AlignedSlice::new(len, 0x00, 64);
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            black_box(
                XChaCha20Poly1305::seal(
                    &key,
                    &nonce,
                    b"",
                    black_box(pt.as_slice()),
                    ct.as_mut_slice(),
                )
                .expect("xseal"),
            );
        });
    }

    #[divan::bench(args = BULK_SIZES)]
    fn xchacha_open(bencher: Bencher, len: usize) {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 24];
        let pt = AlignedSlice::new(len, 0x33, 0);
        let mut ct = AlignedSlice::new(len, 0x00, 64);
        let tag = XChaCha20Poly1305::seal(&key, &nonce, b"", pt.as_slice(), ct.as_mut_slice())
            .expect("xseal");
        let mut out = AlignedSlice::new(len, 0x00, 128);
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            XChaCha20Poly1305::open(
                &key,
                &nonce,
                b"",
                black_box(ct.as_slice()),
                &tag,
                out.as_mut_slice(),
            )
            .expect("xopen");
            black_box(out.as_slice());
        });
    }
}

mod sha2 {
    use super::{BULK_SIZES, Bencher, BytesCount, black_box};
    use turkey::sha2::{HmacSha256Key, HmacSha512Key, Sha256, Sha512, hkdf_sha256};

    #[divan::bench(args = BULK_SIZES)]
    fn sha256(bencher: Bencher, len: usize) {
        let data = vec![0x42u8; len];
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            black_box(Sha256::digest(black_box(&data)).expect("sha256"));
        });
    }

    #[divan::bench(args = [64, 1024])]
    fn sha256_batch16(bencher: Bencher, len: usize) {
        let bufs: Vec<Vec<u8>> = (0..16).map(|i| vec![0x40u8 + i; len]).collect();
        let refs: Vec<&[u8]> = bufs.iter().map(Vec::as_slice).collect();
        let mut out = [[0u8; 32]; 16];
        bencher.counter(BytesCount::new(16 * len)).bench_local(|| {
            Sha256::digest_batch(black_box(refs.as_slice()), &mut out).expect("batch16");
            black_box(&out);
        });
    }

    #[divan::bench(args = BULK_SIZES)]
    fn sha512(bencher: Bencher, len: usize) {
        let data = vec![0x42u8; len];
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            black_box(Sha512::digest(black_box(&data)).expect("sha512"));
        });
    }

    #[divan::bench(args = [128, 1024])]
    fn sha512_batch8(bencher: Bencher, len: usize) {
        let bufs: Vec<Vec<u8>> = (0..8).map(|i| vec![0x50u8 + i; len]).collect();
        let refs: Vec<&[u8]> = bufs.iter().map(Vec::as_slice).collect();
        let mut out = [[0u8; 64]; 8];
        bencher.counter(BytesCount::new(8 * len)).bench_local(|| {
            Sha512::digest_batch(black_box(refs.as_slice()), &mut out).expect("batch8");
            black_box(&out);
        });
    }

    #[divan::bench(args = BULK_SIZES)]
    fn hmac_sha256(bencher: Bencher, len: usize) {
        let key = HmacSha256Key::new(&[0x11u8; 32]).expect("key");
        let data = vec![0x42u8; len];
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            black_box(key.mac(black_box(&data)).expect("hmac"));
        });
    }

    #[divan::bench(args = BULK_SIZES)]
    fn hmac_sha512(bencher: Bencher, len: usize) {
        let key = HmacSha512Key::new(&[0x11u8; 32]).expect("key");
        let data = vec![0x42u8; len];
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            black_box(key.mac(black_box(&data)).expect("hmac512"));
        });
    }

    #[divan::bench]
    fn hkdf_sha256_64b(bencher: Bencher) {
        let ikm = [0x42u8; 32];
        let mut okm = [0u8; 64];
        bencher.bench_local(|| {
            hkdf_sha256(b"", black_box(&ikm), b"", &mut okm).expect("hkdf");
            black_box(&okm);
        });
    }
}

mod blake3 {
    use super::{BULK_SIZES, Bencher, BytesCount, black_box};
    use turkey::blake3::Blake3;

    #[divan::bench(args = BULK_SIZES)]
    fn digest(bencher: Bencher, len: usize) {
        let data = vec![0x42u8; len];
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            black_box(Blake3::digest(black_box(&data)).expect("blake3"));
        });
    }
}

mod keccak {
    use super::{BULK_SIZES, Bencher, BytesCount, black_box};
    use turkey::keccak::{Sha3_256, Shake128, Shake256};

    #[divan::bench(args = BULK_SIZES)]
    fn sha3_256(bencher: Bencher, len: usize) {
        let data = vec![0x42u8; len];
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            black_box(Sha3_256::digest(black_box(&data)).expect("sha3"));
        });
    }

    #[divan::bench(args = BULK_SIZES)]
    fn shake256(bencher: Bencher, len: usize) {
        let data = vec![0x42u8; len];
        let mut out = [0u8; 64];
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            Shake256::squeeze(black_box(&data), &mut out).expect("shake256");
            black_box(&out);
        });
    }

    #[divan::bench(args = BULK_SIZES)]
    fn shake256_x4(bencher: Bencher, len: usize) {
        let data = vec![0x42u8; len];
        let mut o0 = [0u8; 64];
        let mut o1 = [0u8; 64];
        let mut o2 = [0u8; 64];
        let mut o3 = [0u8; 64];
        bencher.counter(BytesCount::new(4 * len)).bench_local(|| {
            let s = black_box(data.as_slice());
            Shake256::x4([s, s, s, s], &mut [&mut o0, &mut o1, &mut o2, &mut o3]).expect("x4");
            black_box((&o0, &o1, &o2, &o3));
        });
    }

    #[divan::bench]
    fn shake128_1way_504b(bencher: Bencher) {
        let inp = [0x42u8; 34];
        let mut out = [0u8; 504];
        bencher.counter(BytesCount::new(504usize)).bench_local(|| {
            Shake128::squeeze(black_box(&inp), &mut out).expect("shake128");
            black_box(&out);
        });
    }

    #[divan::bench]
    fn shake128_x4_504b(bencher: Bencher) {
        let inp = [0x42u8; 34];
        let mut outs = [[0u8; 504]; 4];
        bencher
            .counter(BytesCount::new(4usize * 504))
            .bench_local(|| {
                let s = black_box(inp.as_slice());
                let [o0, o1, o2, o3] = &mut outs;
                Shake128::x4(
                    [s, s, s, s],
                    &mut [
                        o0.as_mut_slice(),
                        o1.as_mut_slice(),
                        o2.as_mut_slice(),
                        o3.as_mut_slice(),
                    ],
                )
                .expect("x4");
                black_box(&outs);
            });
    }

    #[divan::bench]
    fn shake128_x8_504b(bencher: Bencher) {
        let inp = [0x42u8; 34];
        let mut outs = [[0u8; 504]; 8];
        bencher
            .counter(BytesCount::new(8usize * 504))
            .bench_local(|| {
                let s = black_box(inp.as_slice());
                let [o0, o1, o2, o3, o4, o5, o6, o7] = &mut outs;
                Shake128::x8(
                    [s, s, s, s, s, s, s, s],
                    &mut [
                        o0.as_mut_slice(),
                        o1.as_mut_slice(),
                        o2.as_mut_slice(),
                        o3.as_mut_slice(),
                        o4.as_mut_slice(),
                        o5.as_mut_slice(),
                        o6.as_mut_slice(),
                        o7.as_mut_slice(),
                    ],
                )
                .expect("x8");
                black_box(&outs);
            });
    }
}

mod curve25519 {
    use super::{Bencher, black_box};
    use turkey::Workspace;
    use turkey::curve25519::{
        ED25519_BATCH_WS_BYTES, Ed25519, Ed25519BatchItem, Ed25519Signer, Ed25519Verifier, X25519,
        X25519Peer,
    };

    #[divan::bench]
    fn x25519_keygen(bencher: Bencher) {
        let sk = [0x42u8; 32];
        bencher.bench_local(|| {
            black_box(X25519::public_from_secret(black_box(&sk)).expect("kg"));
        });
    }

    #[divan::bench]
    fn x25519_exchange(bencher: Bencher) {
        let sk = [0x42u8; 32];
        let pk = X25519::public_from_secret(&[0x77u8; 32]).expect("pk");
        bencher.bench_local(|| {
            black_box(X25519::exchange(black_box(&sk), black_box(&pk)).expect("ex"));
        });
    }

    #[divan::bench]
    fn x25519_peer_comb(bencher: Bencher) {
        let sk = [0x42u8; 32];
        let pk = X25519::public_from_secret(&[0x77u8; 32]).expect("pk");
        let peer = X25519Peer::new(&pk).expect("peer");
        bencher.bench_local(|| {
            black_box(peer.exchange(black_box(&sk)).expect("ex"));
        });
    }

    #[divan::bench]
    fn x25519_exchange_batch16(bencher: Bencher) {
        let mut sks = [[0u8; 32]; 16];
        let mut pks = [[0u8; 32]; 16];
        for i in 0..16 {
            sks[i].fill(0x10u8 + i as u8);
            pks[i] = X25519::public_from_secret(&sks[i]).expect("pk");
        }
        let mut ss = [[0u8; 32]; 16];
        bencher.bench_local(|| {
            X25519::exchange_batch(
                &mut ss,
                black_box(sks.as_slice()),
                black_box(pks.as_slice()),
            )
            .expect("batch16");
            black_box(&ss);
        });
    }

    #[divan::bench]
    fn ed25519_keygen(bencher: Bencher) {
        let seed = [0x31u8; 32];
        bencher.bench_local(|| {
            black_box(Ed25519::keygen_from_seed(black_box(&seed)).expect("kg"));
        });
    }

    #[divan::bench]
    fn ed25519_sign(bencher: Bencher) {
        let signer = Ed25519Signer::new(&[0x11u8; 32]).expect("signer");
        let msg = [0x7eu8; 64];
        bencher.bench_local(|| {
            black_box(signer.sign_deterministic(black_box(&msg)).expect("sign"));
        });
    }

    #[divan::bench]
    fn ed25519_verify_raw(bencher: Bencher) {
        let signer = Ed25519Signer::new(&[0x11u8; 32]).expect("signer");
        let pk = signer.public_key();
        let msg = [0x7eu8; 64];
        let sig = signer.sign_deterministic(&msg).expect("sign");
        bencher.bench_local(|| {
            Ed25519::verify(black_box(&pk), black_box(&sig), black_box(&msg)).expect("verify");
        });
    }

    #[divan::bench]
    fn ed25519_verify_prepared(bencher: Bencher) {
        let signer = Ed25519Signer::new(&[0x11u8; 32]).expect("signer");
        let msg = [0x7eu8; 64];
        let sig = signer.sign_deterministic(&msg).expect("sign");
        let verifier = Ed25519Verifier::new(&signer.public_key()).expect("ver");
        bencher.bench_local(|| {
            verifier
                .verify(black_box(&sig), black_box(&msg))
                .expect("verify");
        });
    }

    #[divan::bench]
    fn ed25519_verify_batch64(bencher: Bencher) {
        const N: usize = 64;
        let msg = [0x7eu8; 64];
        let mut pks = [[0u8; 32]; N];
        let mut sigs = [[0u8; 64]; N];
        for i in 0..N {
            let s = [0x40u8.wrapping_add(i as u8); 32];
            let signer = Ed25519Signer::new(&s).expect("signer");
            pks[i] = signer.public_key();
            sigs[i] = signer.sign_deterministic(&msg).expect("sign");
        }
        let items: Vec<Ed25519BatchItem<'_>> = (0..N)
            .map(|i| Ed25519BatchItem {
                pk: &pks[i],
                sig: &sigs[i],
                msg: &msg,
            })
            .collect();
        let rnd = [0x22u8; 32];
        let mut ws_buf = vec![0u8; ED25519_BATCH_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        bencher.bench_local(|| {
            Ed25519::verify_batch(black_box(&items), &rnd, &mut ws).expect("batch");
        });
    }

    #[divan::bench]
    fn ed25519_verify_batch64_filter_1bad(bencher: Bencher) {
        const N: usize = 64;
        let msg = [0x7eu8; 64];
        let mut pks = [[0u8; 32]; N];
        let mut sigs = [[0u8; 64]; N];
        for i in 0..N {
            let s = [0x40u8.wrapping_add(i as u8); 32];
            let signer = Ed25519Signer::new(&s).expect("signer");
            pks[i] = signer.public_key();
            sigs[i] = signer.sign_deterministic(&msg).expect("sign");
        }
        sigs[47][32] ^= 1;
        let items: Vec<Ed25519BatchItem<'_>> = (0..N)
            .map(|i| Ed25519BatchItem {
                pk: &pks[i],
                sig: &sigs[i],
                msg: &msg,
            })
            .collect();
        let rnd = [0x22u8; 32];
        let mut valid_out = [false; N];
        let mut ws_buf = vec![0u8; ED25519_BATCH_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        bencher.bench_local(|| {
            Ed25519::verify_batch_filter(&mut valid_out, black_box(&items), &rnd, &mut ws)
                .expect("filter");
            black_box(&valid_out);
        });
    }
}

mod mlkem {
    use super::{Bencher, black_box};
    use turkey::Workspace;
    use turkey::mlkem::{
        MLKEM_WS_BYTES, MLKEM768_CT_BYTES, MLKEM768_DK_BYTES, MLKEM768_EK_BYTES, MlKem768,
        MlKem768Dk, MlKem768Ek,
    };

    #[divan::bench]
    fn mlkem768_keygen(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = [0x33u8; 64];
        let mut ek = [0u8; MLKEM768_EK_BYTES];
        let mut dk = [0u8; MLKEM768_DK_BYTES];
        bencher.bench_local(|| {
            MlKem768::keygen_from_seed(&mut ek, Some(&mut dk), black_box(&seed), &mut ws)
                .expect("kg");
            black_box((&ek, &dk));
        });
    }

    #[divan::bench]
    fn mlkem768_ek_init(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let mut ek = [0u8; MLKEM768_EK_BYTES];
        MlKem768::keygen_from_seed(&mut ek, None, &[0x33u8; 64], &mut ws).expect("kg");
        bencher.bench_local(|| {
            black_box(MlKem768Ek::new(black_box(&ek), &mut ws).expect("ek"));
        });
    }

    #[divan::bench]
    fn mlkem768_encaps_raw(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let mut ek = [0u8; MLKEM768_EK_BYTES];
        MlKem768::keygen_from_seed(&mut ek, None, &[0x33u8; 64], &mut ws).expect("kg");
        let rand = [0x44u8; 32];
        let mut ct = [0u8; MLKEM768_CT_BYTES];
        let mut ss = [0u8; 32];
        bencher.bench_local(|| {
            MlKem768::encaps(&mut ct, &mut ss, black_box(&ek), black_box(&rand), &mut ws)
                .expect("enc");
            black_box((&ct, &ss));
        });
    }

    #[divan::bench]
    fn mlkem768_encaps_prepared(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let mut ek = [0u8; MLKEM768_EK_BYTES];
        MlKem768::keygen_from_seed(&mut ek, None, &[0x33u8; 64], &mut ws).expect("kg");
        let ek_p = MlKem768Ek::new(&ek, &mut ws).expect("ek");
        let rand = [0x44u8; 32];
        let mut ct = [0u8; MLKEM768_CT_BYTES];
        let mut ss = [0u8; 32];
        bencher.bench_local(|| {
            ek_p.encaps(&mut ct, &mut ss, black_box(&rand), &mut ws)
                .expect("enc");
            black_box((&ct, &ss));
        });
    }

    #[divan::bench]
    fn mlkem768_decaps_raw(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = [0x33u8; 64];
        let mut ek = [0u8; MLKEM768_EK_BYTES];
        let mut dk = [0u8; MLKEM768_DK_BYTES];
        MlKem768::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).expect("kg");
        let mut ct = [0u8; MLKEM768_CT_BYTES];
        let mut ss = [0u8; 32];
        MlKem768::encaps(&mut ct, &mut ss, &ek, &[0x44u8; 32], &mut ws).expect("enc");
        bencher.bench_local(|| {
            MlKem768::decaps(&mut ss, black_box(&dk), black_box(&ct), &mut ws).expect("dec");
            black_box(&ss);
        });
    }

    #[divan::bench]
    fn mlkem768_decaps_prepared(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLKEM_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = [0x33u8; 64];
        let mut ek = [0u8; MLKEM768_EK_BYTES];
        MlKem768::keygen_from_seed(&mut ek, None, &seed, &mut ws).expect("kg");
        let dk_p = MlKem768Dk::from_seed(&seed, &mut ws).expect("dk");
        let mut ct = [0u8; MLKEM768_CT_BYTES];
        let mut ss = [0u8; 32];
        MlKem768::encaps(&mut ct, &mut ss, &ek, &[0x44u8; 32], &mut ws).expect("enc");
        bencher.bench_local(|| {
            dk_p.decaps(&mut ss, black_box(&ct), &mut ws).expect("dec");
            black_box(&ss);
        });
    }
}

mod mldsa {
    use super::{Bencher, black_box};
    use turkey::Workspace;
    use turkey::mldsa::{
        MLDSA_WS_BYTES, MLDSA65_PK_BYTES, MLDSA65_SIG_BYTES, MLDSA65_SK_BYTES, MlDsa65,
        MlDsa65Signer, MlDsa65Verifier, MlDsaSignOpts,
    };

    #[divan::bench]
    fn mldsa65_keygen(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = [0x42u8; 32];
        let mut pk = vec![0u8; MLDSA65_PK_BYTES];
        let mut sk = vec![0u8; MLDSA65_SK_BYTES];
        bencher.bench_local(|| {
            MlDsa65::keygen_from_seed(&mut pk, Some(&mut sk), black_box(&seed), &mut ws)
                .expect("kg");
            black_box((&pk, &sk));
        });
    }

    #[divan::bench]
    fn mldsa65_verifier_init(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let mut pk = vec![0u8; MLDSA65_PK_BYTES];
        MlDsa65::keygen_from_seed(&mut pk, None, &[0x42u8; 32], &mut ws).expect("kg");
        bencher.bench_local(|| {
            black_box(MlDsa65Verifier::new(black_box(&pk), &mut ws).expect("ver"));
        });
    }

    #[divan::bench]
    fn mldsa65_sign_prepared(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let signer = MlDsa65Signer::from_seed(&[0x42u8; 32], &mut ws).expect("signer");
        let mut sig = vec![0u8; MLDSA65_SIG_BYTES];
        // Cycle over 64 messages to average rejection-sampling counts (matching C bench_all.c).
        let mut msgs = [[0x7eu8; 64]; 64];
        for (i, m) in msgs.iter_mut().enumerate() {
            m[0] = i as u8;
            m[1] = (i.wrapping_mul(37).wrapping_add(11)) as u8;
        }
        let mut idx = 0usize;
        bencher.bench_local(|| {
            let msg = &msgs[idx & 63];
            idx = idx.wrapping_add(1);
            signer
                .sign(
                    &mut sig,
                    black_box(msg),
                    b"",
                    MlDsaSignOpts::deterministic(),
                    &mut ws,
                )
                .expect("sign");
            black_box(&sig);
        });
    }

    #[divan::bench]
    fn mldsa65_sign_from_expanded(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let mut pk = vec![0u8; MLDSA65_PK_BYTES];
        let mut sk = vec![0u8; MLDSA65_SK_BYTES];
        MlDsa65::keygen_from_seed(&mut pk, Some(&mut sk), &[0x42u8; 32], &mut ws).expect("kg");
        let mut sig = vec![0u8; MLDSA65_SIG_BYTES];
        let mut msgs = [[0x7eu8; 64]; 64];
        for (i, m) in msgs.iter_mut().enumerate() {
            m[0] = i as u8;
            m[1] = (i.wrapping_mul(37).wrapping_add(11)) as u8;
        }
        let mut idx = 0usize;
        bencher.bench_local(|| {
            let msg = &msgs[idx & 63];
            idx = idx.wrapping_add(1);
            let signer = MlDsa65Signer::from_expanded(black_box(&sk), &mut ws).expect("signer");
            signer
                .sign(
                    &mut sig,
                    black_box(msg),
                    b"",
                    MlDsaSignOpts::deterministic(),
                    &mut ws,
                )
                .expect("sign");
            black_box(&sig);
        });
    }

    #[divan::bench]
    fn mldsa65_verify_raw(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = [0x42u8; 32];
        let mut pk = vec![0u8; MLDSA65_PK_BYTES];
        MlDsa65::keygen_from_seed(&mut pk, None, &seed, &mut ws).expect("kg");
        let signer = MlDsa65Signer::from_seed(&seed, &mut ws).expect("signer");
        let msg = [0x7eu8; 64];
        let mut sig = vec![0u8; MLDSA65_SIG_BYTES];
        signer
            .sign(&mut sig, &msg, b"", MlDsaSignOpts::deterministic(), &mut ws)
            .expect("sign");
        bencher.bench_local(|| {
            MlDsa65::verify(
                black_box(&pk),
                black_box(&sig),
                black_box(&msg),
                b"",
                &mut ws,
            )
            .expect("ver");
        });
    }

    #[divan::bench]
    fn mldsa65_verify_prepared(bencher: Bencher) {
        let mut ws_buf = vec![0u8; MLDSA_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = [0x42u8; 32];
        let mut pk = vec![0u8; MLDSA65_PK_BYTES];
        MlDsa65::keygen_from_seed(&mut pk, None, &seed, &mut ws).expect("kg");
        let signer = MlDsa65Signer::from_seed(&seed, &mut ws).expect("signer");
        let verifier = MlDsa65Verifier::new(&pk, &mut ws).expect("ver");
        let msg = [0x7eu8; 64];
        let mut sig = vec![0u8; MLDSA65_SIG_BYTES];
        signer
            .sign(&mut sig, &msg, b"", MlDsaSignOpts::deterministic(), &mut ws)
            .expect("sign");
        bencher.bench_local(|| {
            verifier
                .verify(black_box(&sig), black_box(&msg), b"", &mut ws)
                .expect("ver");
        });
    }
}

mod slhdsa {
    use super::{Bencher, black_box};
    use turkey::Workspace;
    use turkey::slhdsa::{
        SLHDSA_WS_BYTES, SlhDsa, SlhDsaParams, SlhDsaSha2_128f, SlhDsaShake128f, SlhDsaSignOpts,
        SlhDsaSigner, SlhDsaVerifier,
    };

    fn bench_keygen<P: SlhDsaParams>(bencher: Bencher) {
        let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = vec![0x63u8; P::SEED_BYTES];
        let mut pk = vec![0u8; P::PK_BYTES];
        let mut sk = vec![0u8; P::SK_BYTES];
        bencher.bench_local(|| {
            SlhDsa::<P>::keygen_from_seed(&mut pk, Some(&mut sk), black_box(&seed), &mut ws)
                .expect("kg");
            black_box((&pk, &sk));
        });
    }

    fn bench_sign<P: SlhDsaParams>(bencher: Bencher) {
        let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = vec![0x63u8; P::SEED_BYTES];
        let signer = SlhDsaSigner::<P>::from_seed(&seed, &mut ws).expect("signer");
        let mut sig = vec![0u8; P::SIG_BYTES];
        let msg = [0x7eu8; 64];
        bencher.bench_local(|| {
            signer
                .sign(
                    &mut sig,
                    black_box(&msg),
                    b"",
                    SlhDsaSignOpts::deterministic(),
                    &mut ws,
                )
                .expect("sign");
            black_box(&sig);
        });
    }

    fn bench_verify<P: SlhDsaParams>(bencher: Bencher) {
        let mut ws_buf = vec![0u8; SLHDSA_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = vec![0x63u8; P::SEED_BYTES];
        let mut pk = vec![0u8; P::PK_BYTES];
        SlhDsa::<P>::keygen_from_seed(&mut pk, None, &seed, &mut ws).expect("kg");
        let signer = SlhDsaSigner::<P>::from_seed(&seed, &mut ws).expect("signer");
        let verifier = SlhDsaVerifier::<P>::new(&pk).expect("ver");
        let msg = [0x7eu8; 64];
        let mut sig = vec![0u8; P::SIG_BYTES];
        signer
            .sign(
                &mut sig,
                &msg,
                b"",
                SlhDsaSignOpts::deterministic(),
                &mut ws,
            )
            .expect("sign");
        bencher.bench_local(|| {
            verifier
                .verify(black_box(&sig), black_box(&msg), b"", &mut ws)
                .expect("ver");
        });
    }

    #[divan::bench]
    fn sha2_128f_keygen(bencher: Bencher) {
        bench_keygen::<SlhDsaSha2_128f>(bencher);
    }

    #[divan::bench(sample_count = 10)]
    fn sha2_128f_sign(bencher: Bencher) {
        bench_sign::<SlhDsaSha2_128f>(bencher);
    }

    #[divan::bench]
    fn sha2_128f_verify(bencher: Bencher) {
        bench_verify::<SlhDsaSha2_128f>(bencher);
    }

    #[divan::bench]
    fn shake_128f_keygen(bencher: Bencher) {
        bench_keygen::<SlhDsaShake128f>(bencher);
    }

    #[divan::bench(sample_count = 10)]
    fn shake_128f_sign(bencher: Bencher) {
        bench_sign::<SlhDsaShake128f>(bencher);
    }

    #[divan::bench]
    fn shake_128f_verify(bencher: Bencher) {
        bench_verify::<SlhDsaShake128f>(bencher);
    }
}

mod xwing {
    use super::{Bencher, black_box};
    use turkey::Workspace;
    use turkey::xwing::{
        XWING_CT_BYTES, XWING_DK_BYTES, XWING_EK_BYTES, XWING_WS_BYTES, XWing, XWingDk, XWingEk,
    };

    #[divan::bench]
    fn keygen(bencher: Bencher) {
        let mut ws_buf = vec![0u8; XWING_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = [0x31u8; 32];
        let mut ek = [0u8; XWING_EK_BYTES];
        let mut dk = [0u8; XWING_DK_BYTES];
        bencher.bench_local(|| {
            XWing::keygen_from_seed(&mut ek, Some(&mut dk), black_box(&seed), &mut ws).expect("kg");
            black_box((&ek, &dk));
        });
    }

    #[divan::bench]
    fn ek_init(bencher: Bencher) {
        let mut ws_buf = vec![0u8; XWING_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let mut ek = [0u8; XWING_EK_BYTES];
        XWing::keygen_from_seed(&mut ek, None, &[0x31u8; 32], &mut ws).expect("kg");
        bencher.bench_local(|| {
            black_box(XWingEk::new(black_box(&ek), &mut ws).expect("ek"));
        });
    }

    #[divan::bench]
    fn encaps_raw(bencher: Bencher) {
        let mut ws_buf = vec![0u8; XWING_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let mut ek = [0u8; XWING_EK_BYTES];
        XWing::keygen_from_seed(&mut ek, None, &[0x31u8; 32], &mut ws).expect("kg");
        let rand = [0x55u8; 64];
        let mut ct = [0u8; XWING_CT_BYTES];
        let mut ss = [0u8; 32];
        bencher.bench_local(|| {
            XWing::encaps(&mut ct, &mut ss, black_box(&ek), black_box(&rand), &mut ws)
                .expect("enc");
            black_box((&ct, &ss));
        });
    }

    #[divan::bench]
    fn encaps_prepared(bencher: Bencher) {
        let mut ws_buf = vec![0u8; XWING_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let mut ek = [0u8; XWING_EK_BYTES];
        XWing::keygen_from_seed(&mut ek, None, &[0x31u8; 32], &mut ws).expect("kg");
        let ek_p = XWingEk::new(&ek, &mut ws).expect("ek");
        let rand = [0x55u8; 64];
        let mut ct = [0u8; XWING_CT_BYTES];
        let mut ss = [0u8; 32];
        bencher.bench_local(|| {
            ek_p.encaps(&mut ct, &mut ss, black_box(&rand), &mut ws)
                .expect("enc");
            black_box((&ct, &ss));
        });
    }

    #[divan::bench]
    fn decaps_raw(bencher: Bencher) {
        let mut ws_buf = vec![0u8; XWING_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = [0x31u8; 32];
        let mut ek = [0u8; XWING_EK_BYTES];
        let mut dk = [0u8; XWING_DK_BYTES];
        XWing::keygen_from_seed(&mut ek, Some(&mut dk), &seed, &mut ws).expect("kg");
        let mut ct = [0u8; XWING_CT_BYTES];
        let mut ss = [0u8; 32];
        XWing::encaps(&mut ct, &mut ss, &ek, &[0x55u8; 64], &mut ws).expect("enc");
        bencher.bench_local(|| {
            XWing::decaps(&mut ss, black_box(&dk), black_box(&ct), &mut ws).expect("dec");
            black_box(&ss);
        });
    }

    #[divan::bench]
    fn decaps_prepared(bencher: Bencher) {
        let mut ws_buf = vec![0u8; XWING_WS_BYTES];
        let mut ws = Workspace::new(&mut ws_buf);
        let seed = [0x31u8; 32];
        let mut ek = [0u8; XWING_EK_BYTES];
        XWing::keygen_from_seed(&mut ek, None, &seed, &mut ws).expect("kg");
        let dk_p = XWingDk::from_seed(&seed, &mut ws).expect("dk");
        let mut ct = [0u8; XWING_CT_BYTES];
        let mut ss = [0u8; 32];
        XWing::encaps(&mut ct, &mut ss, &ek, &[0x55u8; 64], &mut ws).expect("enc");
        bencher.bench_local(|| {
            dk_p.decaps(&mut ss, black_box(&ct), &mut ws).expect("dec");
            black_box(&ss);
        });
    }
}

mod rng {
    use super::{Bencher, BytesCount, RNG_SIZES, black_box};
    use turkey::rng::Rng;

    #[divan::bench(args = RNG_SIZES)]
    fn fill_bytes(bencher: Bencher, len: usize) {
        let mut rng = Rng::from_seed(&[0x5au8; 32], b"bench").expect("rng");
        let mut buf = vec![0u8; len];
        bencher.counter(BytesCount::new(len)).bench_local(|| {
            rng.fill_bytes(black_box(&mut buf)).expect("fill");
        });
    }

    #[divan::bench]
    fn next_u64(bencher: Bencher) {
        let mut rng = Rng::from_seed(&[0x5au8; 32], b"bench").expect("rng");
        bencher.bench_local(|| {
            black_box(rng.next_u64().expect("u64"));
        });
    }

    #[divan::bench]
    fn uniform_u64(bencher: Bencher) {
        let mut rng = Rng::from_seed(&[0x5au8; 32], b"bench").expect("rng");
        bencher.bench_local(|| {
            black_box(rng.uniform_u64(black_box(1000)).expect("uniform"));
        });
    }
}
