#!/usr/bin/env python3
"""
Download pinned C2SP Wycheproof v1 suites, plus official vectors for what they do
not cover (NIST CAVP SHA-2, NIST ACVP SHA-3/SHAKE/SLH-DSA, BLAKE3, wide AEGIS
variants + AEGIS-MAC, Ed25519 sign.input, X-Wing), into .cache/wycheproof/,
and pack all applicable vectors into a compact TRKWYP01 binary stream.

Usage:
    python3 scripts/wycheproof.py --pack-only
    python3 scripts/wycheproof.py --repack
    python3 scripts/wycheproof.py                    # pack + cargo test --test wycheproof
    python3 scripts/wycheproof.py --single-tier

Exit code 77 means vectors could not be downloaded (offline).
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

WYCHEPROOF_COMMIT = "cb2308fa39a7451e03405ef4796d62dc9924d82d"
WYCHEPROOF_BASE_URL = (
    f"https://raw.githubusercontent.com/C2SP/wycheproof/{WYCHEPROOF_COMMIT}/testvectors_v1"
)

SUITES = [
    "aes_gcm_test.json",
    "aegis128L_test.json",
    "aegis256_test.json",
    "chacha20_poly1305_test.json",
    "xchacha20_poly1305_test.json",
    "x25519_test.json",
    "ed25519_test.json",
    "hmac_sha256_test.json",
    "hmac_sha512_test.json",
    "hkdf_sha256_test.json",
    "hkdf_sha512_test.json",
    "mlkem_512_test.json",
    "mlkem_512_encaps_test.json",
    "mlkem_512_keygen_seed_test.json",
    "mlkem_512_semi_expanded_decaps_test.json",
    "mlkem_768_test.json",
    "mlkem_768_encaps_test.json",
    "mlkem_768_keygen_seed_test.json",
    "mlkem_768_semi_expanded_decaps_test.json",
    "mlkem_1024_test.json",
    "mlkem_1024_encaps_test.json",
    "mlkem_1024_keygen_seed_test.json",
    "mlkem_1024_semi_expanded_decaps_test.json",
    "mldsa_44_verify_test.json",
    "mldsa_44_sign_seed_test.json",
    "mldsa_44_sign_noseed_test.json",
    "mldsa_65_verify_test.json",
    "mldsa_65_sign_seed_test.json",
    "mldsa_65_sign_noseed_test.json",
    "mldsa_87_verify_test.json",
    "mldsa_87_sign_seed_test.json",
    "mldsa_87_sign_noseed_test.json",
]

ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
ACVP_BASE_URL = (
    f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP_COMMIT}/gen-val/json-files"
)
CAVP_COMMIT = "0221b028c126b682abadbc37f56f6ca2a2a453f3"
PYCA_BASE_URL = (
    f"https://raw.githubusercontent.com/pyca/cryptography/{CAVP_COMMIT}/vectors/cryptography_vectors"
)
CAVP_BASE_URL = f"{PYCA_BASE_URL}/hashes/SHA2"

BLAKE3_COMMIT = "ae3e8e6b3a5ae3190ca5d62820789b17886a0038"
AEGIS_COMMIT = "1e08d00d31bfaeb63ac004d926790f0666446655"
XWING_COMMIT = "5cb311dc7c7761c2b82d2f4a0037da2c2c7af8f3"
BLAKE3_NAME = f"blake3-{BLAKE3_COMMIT[:8]}.json"
XWING_NAME = f"xwing-{XWING_COMMIT[:8]}.json"
ED25519_SIGN_NAME = f"ed25519-{CAVP_COMMIT[:8]}-sign.input"
AEGIS_VARIANTS = ("128l", "128x2", "128x4", "256", "256x2", "256x4")


def acvp_name(alg: str) -> str:
    return f"acvp-{ACVP_COMMIT[:8]}-{alg}.json"


def cavp_name(stem: str) -> str:
    return f"cavp-{CAVP_COMMIT[:8]}-{stem}.rsp"


def aegis_name(stem: str) -> str:
    return f"{stem}-{AEGIS_COMMIT[:8]}.json"


DOWNLOADS = {name: f"{WYCHEPROOF_BASE_URL}/{name}" for name in SUITES}
DOWNLOADS.update(
    {
        acvp_name(alg): f"{ACVP_BASE_URL}/{alg}/internalProjection.json"
        for alg in (
            "SHA3-256-2.0",
            "SHA3-512-2.0",
            "SHAKE-128-1.0",
            "SHAKE-256-1.0",
            "SLH-DSA-keyGen-FIPS205",
            "SLH-DSA-sigGen-FIPS205",
            "SLH-DSA-sigVer-FIPS205",
        )
    }
)
DOWNLOADS.update(
    {
        cavp_name(stem): f"{CAVP_BASE_URL}/{stem}.rsp"
        for stem in ("SHA256ShortMsg", "SHA256LongMsg", "SHA512ShortMsg", "SHA512LongMsg")
    }
)
DOWNLOADS.update(
    {
        aegis_name(stem): (
            "https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-aegis-aead/"
            f"{AEGIS_COMMIT}/test-vectors/{stem}-test-vectors.json"
        )
        for stem in ("aegismac", *(f"aegis-{variant}" for variant in AEGIS_VARIANTS))
    }
)
DOWNLOADS.update(
    {
        BLAKE3_NAME: (
            "https://raw.githubusercontent.com/BLAKE3-team/BLAKE3/"
            f"{BLAKE3_COMMIT}/test_vectors/test_vectors.json"
        ),
        XWING_NAME: (
            "https://raw.githubusercontent.com/dconnolly/draft-connolly-cfrg-xwing-kem/"
            f"{XWING_COMMIT}/spec/test-vectors.json"
        ),
        ED25519_SIGN_NAME: f"{PYCA_BASE_URL}/asymmetric/Ed25519/sign.input",
    }
)

EXIT_OFFLINE = 77

OP_AES256GCM = 1
OP_AEGIS128L = 2
OP_AEGIS256 = 3
OP_CHACHA20POLY1305 = 4
OP_XCHACHA20POLY1305 = 5
OP_X25519 = 6
OP_ED25519_VERIFY = 7
OP_HMAC_SHA256 = 8
OP_HMAC_SHA512 = 9
OP_HKDF_SHA256 = 10
OP_HKDF_SHA512 = 11
OP_MLKEM_KEYGEN = 12
OP_MLKEM_ENCAPS = 13
OP_MLKEM_DECAPS_SEED = 14
OP_MLKEM_DECAPS_EXP = 15
OP_MLDSA_VERIFY = 16
OP_MLDSA_SIGN = 17
OP_SHA256 = 18
OP_SHA512 = 19
OP_SHA3_256 = 20
OP_SHA3_512 = 21
OP_SHAKE128 = 22
OP_SHAKE256 = 23
OP_AEGIS128X2 = 24
OP_AEGIS128X4 = 25
OP_AEGIS256X2 = 26
OP_AEGIS256X4 = 27
OP_AEGIS_MAC = 28
OP_BLAKE3 = 29
OP_XWING = 30
OP_ED25519_SIGN = 31
OP_SLHDSA_KEYGEN = 32
OP_SLHDSA_SIGN = 33
OP_SLHDSA_VERIFY = 34

SLHDSA_PARAM_MAP = {
    "SLH-DSA-SHA2-128s": 0,
    "SLH-DSA-SHA2-128f": 1,
    "SLH-DSA-SHA2-192s": 2,
    "SLH-DSA-SHA2-192f": 3,
    "SLH-DSA-SHA2-256s": 4,
    "SLH-DSA-SHA2-256f": 5,
    "SLH-DSA-SHAKE-128s": 6,
    "SLH-DSA-SHAKE-128f": 7,
    "SLH-DSA-SHAKE-192s": 8,
    "SLH-DSA-SHAKE-192f": 9,
    "SLH-DSA-SHAKE-256s": 10,
    "SLH-DSA-SHAKE-256f": 11,
}

RESULT_MAP = {"invalid": 0, "valid": 1, "acceptable": 2}


def unhex(s: str) -> bytes:
    return bytes.fromhex(s) if s else b""


def emit_record(
    buf: bytearray, op: int, tc_id: int, result: str, flags: int, fields: list[bytes]
) -> None:
    buf += struct.pack("<HIBBH", op, tc_id, RESULT_MAP[result], flags, len(fields))
    for field in fields:
        buf += struct.pack("<I", len(field))
        buf += field


def fetch_suites(cache_dir: Path) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    missing = [name for name in DOWNLOADS if not (cache_dir / name).exists()]
    if not missing:
        return
    print(f"Downloading {len(missing)} official vector files...", flush=True)
    socket.setdefaulttimeout(30)
    for name in missing:
        tmp = cache_dir / f"{name}.tmp.{os.getpid()}"
        urllib.request.urlretrieve(DOWNLOADS[name], tmp)
        tmp.replace(cache_dir / name)


def cavp_cases(text: str) -> list[tuple[int, bytes, bytes]]:
    """Return (bit length, message, digest) per case; Len = 0 still carries a dummy 00 byte."""
    cases = []
    bits, msg = 0, b""
    for line in text.splitlines():
        key, _, value = line.partition(" = ")
        if key == "Len":
            bits = int(value)
        elif key == "Msg":
            msg = unhex(value)[: bits // 8]
        elif key == "MD":
            cases.append((bits, msg, unhex(value)))
    return cases


def pack_all(cache_dir: Path, out_path: Path) -> int:
    buf = bytearray(b"TRKWYP01")
    count = 0

    def load(name: str) -> dict:
        return json.loads((cache_dir / name).read_text(encoding="utf-8"))

    # AES-256-GCM (96-bit IV, 128-bit tag)
    for g in load("aes_gcm_test.json")["testGroups"]:
        if g["keySize"] != 256 or g["ivSize"] != 96 or g["tagSize"] != 128:
            continue
        for t in g["tests"]:
            emit_record(
                buf,
                OP_AES256GCM,
                t["tcId"],
                t["result"],
                0,
                [
                    unhex(t["key"]),
                    unhex(t["iv"]),
                    unhex(t["aad"]),
                    unhex(t["msg"]),
                    unhex(t["ct"]),
                    unhex(t["tag"]),
                ],
            )
            count += 1

    # AEGIS-128L and AEGIS-256
    for fname, op, kbits, ivbits in [
        ("aegis128L_test.json", OP_AEGIS128L, 128, 128),
        ("aegis256_test.json", OP_AEGIS256, 256, 256),
    ]:
        for g in load(fname)["testGroups"]:
            if g["keySize"] != kbits or g["ivSize"] != ivbits or g["tagSize"] not in (128, 256):
                continue
            for t in g["tests"]:
                emit_record(
                    buf,
                    op,
                    t["tcId"],
                    t["result"],
                    0,
                    [
                        unhex(t["key"]),
                        unhex(t["iv"]),
                        unhex(t["aad"]),
                        unhex(t["msg"]),
                        unhex(t["ct"]),
                        unhex(t["tag"]),
                    ],
                )
                count += 1

    # ChaCha20-Poly1305 and XChaCha20-Poly1305
    for fname, op, ivbits in [
        ("chacha20_poly1305_test.json", OP_CHACHA20POLY1305, 96),
        ("xchacha20_poly1305_test.json", OP_XCHACHA20POLY1305, 192),
    ]:
        for g in load(fname)["testGroups"]:
            if g["keySize"] != 256 or g["ivSize"] != ivbits or g["tagSize"] != 128:
                continue
            for t in g["tests"]:
                emit_record(
                    buf,
                    op,
                    t["tcId"],
                    t["result"],
                    0,
                    [
                        unhex(t["key"]),
                        unhex(t["iv"]),
                        unhex(t["aad"]),
                        unhex(t["msg"]),
                        unhex(t["ct"]),
                        unhex(t["tag"]),
                    ],
                )
                count += 1

    # X25519 (all 518 vectors)
    for g in load("x25519_test.json")["testGroups"]:
        for t in g["tests"]:
            flags = 1 if "ZeroSharedSecret" in t.get("flags", []) else 0
            emit_record(
                buf,
                OP_X25519,
                t["tcId"],
                t["result"],
                flags,
                [unhex(t["private"]), unhex(t["public"]), unhex(t["shared"])],
            )
            count += 1

    # Ed25519 (all 210 vectors)
    for g in load("ed25519_test.json")["testGroups"]:
        pk = unhex(g["publicKey"]["pk"])
        for t in g["tests"]:
            fls = set(t.get("flags", []))
            flags = (1 if "SmallOrderPublicKey" in fls else 0) | (
                2 if "MixedOrderPublicKey" in fls else 0
            )
            emit_record(
                buf,
                OP_ED25519_VERIFY,
                t["tcId"],
                t["result"],
                flags,
                [pk, unhex(t["msg"]), unhex(t["sig"])],
            )
            count += 1

    # HMAC-SHA256 and HMAC-SHA512
    for fname, op, max_bits in [
        ("hmac_sha256_test.json", OP_HMAC_SHA256, 256),
        ("hmac_sha512_test.json", OP_HMAC_SHA512, 512),
    ]:
        for g in load(fname)["testGroups"]:
            if g["tagSize"] % 8 != 0 or g["tagSize"] > max_bits:
                continue
            for t in g["tests"]:
                emit_record(
                    buf,
                    op,
                    t["tcId"],
                    t["result"],
                    0,
                    [unhex(t["key"]), unhex(t["msg"]), unhex(t["tag"])],
                )
                count += 1

    # HKDF-SHA256 and HKDF-SHA512
    for fname, op in [
        ("hkdf_sha256_test.json", OP_HKDF_SHA256),
        ("hkdf_sha512_test.json", OP_HKDF_SHA512),
    ]:
        for g in load(fname)["testGroups"]:
            for t in g["tests"]:
                emit_record(
                    buf,
                    op,
                    t["tcId"],
                    t["result"],
                    0,
                    [
                        unhex(t["ikm"]),
                        unhex(t["salt"]),
                        unhex(t["info"]),
                        struct.pack("<I", int(t["size"])),
                        unhex(t["okm"]),
                    ],
                )
                count += 1

    # ML-KEM-512 / 768 / 1024 (all 12 files)
    for level, bits in [(0, "512"), (1, "768"), (2, "1024")]:
        for g in load(f"mlkem_{bits}_keygen_seed_test.json")["testGroups"]:
            for t in g["tests"]:
                emit_record(
                    buf,
                    OP_MLKEM_KEYGEN,
                    t["tcId"],
                    t["result"],
                    level,
                    [unhex(t.get("seed", "")), unhex(t.get("ek", "")), unhex(t.get("dk", ""))],
                )
                count += 1
        for g in load(f"mlkem_{bits}_encaps_test.json")["testGroups"]:
            for t in g["tests"]:
                emit_record(
                    buf,
                    OP_MLKEM_ENCAPS,
                    t["tcId"],
                    t["result"],
                    level,
                    [
                        unhex(t.get("ek", "")),
                        unhex(t.get("m", "")),
                        unhex(t.get("c", "")),
                        unhex(t.get("K", "")),
                    ],
                )
                count += 1
        for g in load(f"mlkem_{bits}_test.json")["testGroups"]:
            for t in g["tests"]:
                emit_record(
                    buf,
                    OP_MLKEM_DECAPS_SEED,
                    t["tcId"],
                    t["result"],
                    level,
                    [unhex(t.get("seed", "")), unhex(t.get("c", "")), unhex(t.get("K", ""))],
                )
                count += 1
        for g in load(f"mlkem_{bits}_semi_expanded_decaps_test.json")["testGroups"]:
            for t in g["tests"]:
                emit_record(
                    buf,
                    OP_MLKEM_DECAPS_EXP,
                    t["tcId"],
                    t["result"],
                    level,
                    [unhex(t.get("dk", "")), unhex(t.get("c", "")), unhex(t.get("K", ""))],
                )
                count += 1

    # ML-DSA-44 / 65 / 87 (all 9 files)
    for level, bits in [(0, "44"), (1, "65"), (2, "87")]:
        for g in load(f"mldsa_{bits}_verify_test.json")["testGroups"]:
            pk = unhex(g.get("publicKey", ""))
            for t in g["tests"]:
                assert "mu" not in t, f"unexpected mu in verify test {t['tcId']}"
                emit_record(
                    buf,
                    OP_MLDSA_VERIFY,
                    t["tcId"],
                    t["result"],
                    level,
                    [pk, unhex(t.get("msg", "")), unhex(t.get("ctx", "")), unhex(t.get("sig", ""))],
                )
                count += 1
        for fname, from_seed in [
            (f"mldsa_{bits}_sign_seed_test.json", True),
            (f"mldsa_{bits}_sign_noseed_test.json", False),
        ]:
            for g in load(fname)["testGroups"]:
                key = unhex(g.get("privateSeed", "") if from_seed else g.get("privateKey", ""))
                for t in g["tests"]:
                    fls = set(t.get("flags", []))
                    is_internal = "Internal" in fls
                    is_rand = "Randomized" in fls
                    if is_internal and "mu" not in t:
                        continue
                    flags = level
                    if from_seed:
                        flags |= 1 << 2
                    if is_internal:
                        flags |= 1 << 3
                    if is_rand:
                        flags |= 1 << 4
                    payload = unhex(t["mu"]) if is_internal else unhex(t.get("msg", ""))
                    emit_record(
                        buf,
                        OP_MLDSA_SIGN,
                        t["tcId"],
                        t["result"],
                        flags,
                        [
                            key,
                            payload,
                            unhex(t.get("ctx", "")),
                            unhex(t.get("rnd", "")),
                            unhex(t.get("sig", "")),
                        ],
                    )
                    count += 1

    # SHA-256 and SHA-512 (NIST CAVP)
    for op, bits in [(OP_SHA256, "256"), (OP_SHA512, "512")]:
        for kind in ("Short", "Long"):
            for msg_bits, msg, md in cavp_cases(
                (cache_dir / cavp_name(f"SHA{bits}{kind}Msg")).read_text(encoding="utf-8")
            ):
                emit_record(buf, op, msg_bits, "valid", 0, [msg, md])
                count += 1

    # SHA-3 and SHAKE (NIST ACVP; whole-byte messages and outputs only)
    for alg, op in [
        ("SHA3-256-2.0", OP_SHA3_256),
        ("SHA3-512-2.0", OP_SHA3_512),
        ("SHAKE-128-1.0", OP_SHAKE128),
        ("SHAKE-256-1.0", OP_SHAKE256),
    ]:
        for g in load(acvp_name(alg))["testGroups"]:
            if g["testType"] not in ("AFT", "VOT"):
                continue
            for t in g["tests"]:
                if t["len"] % 8 != 0 or t.get("outLen", 0) % 8 != 0:
                    continue
                emit_record(
                    buf,
                    op,
                    t["tcId"],
                    "valid",
                    0,
                    [unhex(t["msg"])[: t["len"] // 8], unhex(t["md"])],
                )
                count += 1

    # AEGIS, all six variants (CFRG reference vectors; 128-bit and 256-bit tags)
    for variant, op in zip(
        AEGIS_VARIANTS,
        (
            OP_AEGIS128L,
            OP_AEGIS128X2,
            OP_AEGIS128X4,
            OP_AEGIS256,
            OP_AEGIS256X2,
            OP_AEGIS256X4,
        ),
    ):
        for tc_id, t in enumerate(load(aegis_name(f"aegis-{variant}"))):
            if "ct" not in t:
                continue
            for tag in ("tag128", "tag256"):
                emit_record(
                    buf,
                    op,
                    tc_id,
                    "invalid" if "error" in t else "valid",
                    0,
                    [
                        unhex(t["key"]),
                        unhex(t["nonce"]),
                        unhex(t["ad"]),
                        unhex(t.get("msg", "")),
                        unhex(t["ct"]),
                        unhex(t[tag]),
                    ],
                )
                count += 1
    mac_cases = load(aegis_name("aegismac"))
    assert len(mac_cases) == len(AEGIS_VARIANTS)
    for variant, t in enumerate(mac_cases):
        assert f"AEGISMAC-{AEGIS_VARIANTS[variant]} ".lower() in t["name"].lower()
        for tag in ("tag128", "tag256"):
            emit_record(
                buf,
                OP_AEGIS_MAC,
                variant,
                "valid",
                variant,
                [unhex(t["key"]), unhex(t["nonce"]), unhex(t["data"]), unhex(t[tag])],
            )
            count += 1

    # BLAKE3
    b3 = load(BLAKE3_NAME)
    for t in b3["cases"]:
        emit_record(
            buf,
            OP_BLAKE3,
            t["input_len"],
            "valid",
            0,
            [
                b3["key"].encode(),
                b3["context_string"].encode(),
                unhex(t["hash"]),
                unhex(t["keyed_hash"]),
                unhex(t["derive_key"]),
            ],
        )
        count += 1

    # X-Wing
    for tc_id, t in enumerate(load(XWING_NAME)):
        assert t["sk"] == t["seed"]
        emit_record(
            buf,
            OP_XWING,
            tc_id,
            "valid",
            0,
            [
                unhex(t["seed"]),
                unhex(t["eseed"]),
                unhex(t["pk"]),
                unhex(t["ct"]),
                unhex(t["ss"]),
            ],
        )
        count += 1

    # Ed25519 signing (1,024 DJB/RFC 8032 vectors)
    for tc_id, line in enumerate((cache_dir / ED25519_SIGN_NAME).read_text(encoding="utf-8").split()):
        sk, pk, msg, sig_msg, _ = line.split(":")
        emit_record(
            buf,
            OP_ED25519_SIGN,
            tc_id,
            "valid",
            0,
            [unhex(sk)[:32], unhex(pk), unhex(msg), unhex(sig_msg)[:64]],
        )
        count += 1

    # SLH-DSA (NIST ACVP FIPS 205: all 12 parameter sets, keyGen + sigGen + sigVer)
    for g in load(acvp_name("SLH-DSA-keyGen-FIPS205"))["testGroups"]:
        pid = SLHDSA_PARAM_MAP[g["parameterSet"]]
        tests = g["tests"][:2] if g["parameterSet"].endswith("s") else g["tests"]
        for t in tests:
            seed = unhex(t["skSeed"]) + unhex(t["skPrf"]) + unhex(t["pkSeed"])
            emit_record(
                buf, OP_SLHDSA_KEYGEN, t["tcId"], "valid", pid, [seed, unhex(t["pk"]), unhex(t["sk"])]
            )
            count += 1

    for g in load(acvp_name("SLH-DSA-sigGen-FIPS205"))["testGroups"]:
        if g.get("preHash") == "preHash":
            continue
        pid = SLHDSA_PARAM_MAP[g["parameterSet"]]
        is_internal = g.get("signatureInterface") == "internal"
        is_rand = not bool(g.get("deterministic", True))
        flags = pid | ((1 << 4) if is_internal else 0) | ((1 << 5) if is_rand else 0)
        tests = g["tests"]
        chosen = [tests[0]]
        if g["parameterSet"].endswith("f"):
            extra = next(
                (t for t in tests[1:] if t.get("context")),
                tests[1] if len(tests) > 1 else None,
            )
            if extra is not None:
                chosen.append(extra)
        elif not is_internal:
            ctx_t = next((t for t in tests if t.get("context")), None)
            if ctx_t is not None:
                chosen = [ctx_t]
        for t in chosen:
            emit_record(
                buf,
                OP_SLHDSA_SIGN,
                t["tcId"],
                "valid",
                flags,
                [
                    unhex(t["sk"]),
                    unhex(t["pk"]),
                    unhex(t.get("message", "")),
                    unhex(t.get("context", "")),
                    unhex(t.get("additionalRandomness", "")),
                    unhex(t["signature"]),
                ],
            )
            count += 1

    for g in load(acvp_name("SLH-DSA-sigVer-FIPS205"))["testGroups"]:
        if g.get("preHash") == "preHash":
            continue
        pid = SLHDSA_PARAM_MAP[g["parameterSet"]]
        is_internal = g.get("signatureInterface") == "internal"
        flags = pid | ((1 << 4) if is_internal else 0)
        for t in g["tests"]:
            res = "valid" if t["testPassed"] else "invalid"
            emit_record(
                buf,
                OP_SLHDSA_VERIFY,
                t["tcId"],
                res,
                flags,
                [
                    unhex(t["pk"]),
                    unhex(t.get("message", "")),
                    unhex(t.get("context", "")),
                    unhex(t["signature"]),
                ],
            )
            count += 1

    tmp = out_path.with_suffix(f".tmp.{os.getpid()}")
    tmp.write_bytes(buf)
    tmp.replace(out_path)
    return count


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Fetch/pack Wycheproof + NIST ACVP/CAVP + RFC vectors and run cargo test."
    )
    parser.add_argument("--pack-only", action="store_true", help="Only fetch and pack vectors.bin")
    parser.add_argument("--repack", action="store_true", help="Force rebuilding vectors.bin")
    parser.add_argument(
        "--single-tier", action="store_true", help="Run only the default detected ISA tier"
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=root / ".cache" / "wycheproof" / WYCHEPROOF_COMMIT,
    )
    args = parser.parse_args()

    vec_bin = args.cache_dir / "vectors.bin"
    script_mtime = Path(__file__).resolve().stat().st_mtime
    if args.repack or not vec_bin.exists() or vec_bin.stat().st_mtime < script_mtime:
        try:
            fetch_suites(args.cache_dir)
        except urllib.error.HTTPError:
            raise
        except (urllib.error.URLError, ConnectionError, TimeoutError) as err:
            print(f"error: cannot download test vectors: {err}", file=sys.stderr)
            return EXIT_OFFLINE
        n = pack_all(args.cache_dir, vec_bin)
        print(f"Packed {n} vectors ({vec_bin.stat().st_size // 1024} KB) -> {vec_bin}")

    if args.pack_only:
        return 0

    env = os.environ.copy()
    env["TURKEY_WYCHEPROOF_BIN"] = str(vec_bin)
    env["TURKEY_WYCHEPROOF_REQUIRED"] = "1"
    if args.single_tier:
        env["TURKEY_WYCHEPROOF_SINGLE_TIER"] = "1"

    cmd = ["cargo", "test", "-p", "turkey", "--release", "--test", "wycheproof", "--", "--nocapture"]
    return subprocess.run(cmd, cwd=root, env=env).returncode


if __name__ == "__main__":
    raise SystemExit(main())
