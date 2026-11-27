#!/usr/bin/env python3
"""
Direct empirical validation of Ed25519 (EdDSA) Base64url padding malleability
at both the decoder/registry level and JWT library level (PyJWT, Authlib).

Generates N Ed25519 tokens (default 100), each with:
  - 1 original + 15 trailing_bits variants (2^4 = 16 encodings, P = 4)
  - 1 eq_padding ("==") variant
  - 1 corrupted negative control (first signature byte bit-flipped)
Total vectors = 18 * N (1,800 for N=100).

Usage: python ed25519_audit.py [outdir] [N]
"""

import base64
import hashlib
import json
import os
import platform
import sys
import uuid
import jwt as pyjwt
import authlib
from authlib.jose import JsonWebToken
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

try:
    import joserfc
    import joserfc.jwt as joserfc_jwt
    import joserfc.jwk as joserfc_jwk
except Exception:
    joserfc = None

try:
    from Crypto.Hash import keccak
    def keccak256(b):
        h = keccak.new(digest_bits=256)
        h.update(b)
        return h.hexdigest()
except Exception:
    keccak256 = None

ALPH = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
b64e = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
b64d = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
sha256 = lambda b: hashlib.sha256(b).hexdigest()


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")
    n_tokens = int(sys.argv[2]) if len(sys.argv) > 2 else 100
    os.makedirs(outdir, exist_ok=True)

    rows = []
    pub_pems = {}
    decoder_stats = {
        "tokens": n_tokens,
        "predicted_class_size": 16,
        "members_total": 0,
        "raw_ed25519_verified": 0,
        "distinct_strings": 0,
        "distinct_sha256": 0,
        "distinct_keccak256": 0 if keccak256 else "skipped",
        "canonical_singletons": 0,
        "naive_bypass_sha256": 0,
        "canonical_bypass_sha256": 0,
    }

    for i in range(n_tokens):
        priv = ed25519.Ed25519PrivateKey.generate()
        pub = priv.public_key()
        pub_pem = pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        tid = f"ed25519-{i}"
        pub_pems[tid] = pub_pem

        hdr = b64e(json.dumps({"alg": "EdDSA", "typ": "JWT"}, separators=(",", ":")).encode())
        pl = b64e(json.dumps({
            "sub": f"user_{i}",
            "jti": str(uuid.uuid4()),
            "role": "admin",
            "iat": 1700000000,
            "exp": 4102444800,
        }, separators=(",", ":")).encode())
        m = f"{hdr}.{pl}"
        raw = priv.sign(m.encode())
        sig = b64e(raw)

        pad_bits = (6 - (len(raw) * 8) % 6) % 6
        assert pad_bits == 4, f"Expected P=4 for 64-byte Ed25519 signature, got {pad_bits}"
        last = ALPH.index(sig[-1])
        assert last & ((1 << pad_bits) - 1) == 0

        # Class of 2^4 = 16 encodings
        class_tokens = [f"{m}.{sig}"]
        rows.append((tid, "EdDSA", tid, "original", f"{m}.{sig}", pub_pem.decode().replace("\n", "\\n")))

        for d in range(1, 1 << pad_bits):
            mut = sig[:-1] + ALPH[last | d]
            assert b64d(mut) == raw
            tok_mut = f"{m}.{mut}"
            class_tokens.append(tok_mut)
            rows.append((tid, "EdDSA", tid, "trailing_bits", tok_mut, pub_pem.decode().replace("\n", "\\n")))

        # "=" padding variant (64 bytes -> 86 chars, 86 % 4 == 2 -> "==")
        eq_tok = f"{m}.{sig}" + "=" * (-len(sig) % 4)
        rows.append((tid, "EdDSA", tid, "eq_padding", eq_tok, pub_pem.decode().replace("\n", "\\n")))

        # Negative control: flip bit in real signature byte
        bad = bytearray(raw)
        bad[0] ^= 0x01
        bad_tok = f"{m}.{b64e(bytes(bad))}"
        rows.append((tid, "EdDSA", tid, "corrupted", bad_tok, pub_pem.decode().replace("\n", "\\n")))

        # Decoder-level & registry-level validation across the 16 class members
        decoder_stats["members_total"] += len(class_tokens)
        for tok in class_tokens:
            _, _, sg = tok.split(".")
            try:
                pub.verify(b64d(sg), m.encode())
                decoder_stats["raw_ed25519_verified"] += 1
            except Exception:
                pass
        decoder_stats["distinct_strings"] += len(set(class_tokens))
        sha_digests = {sha256(t.encode()) for t in class_tokens}
        decoder_stats["distinct_sha256"] += len(sha_digests)
        if keccak256:
            decoder_stats["distinct_keccak256"] += len({keccak256(t.encode()) for t in class_tokens})

        orig_sha = sha256(class_tokens[0].encode())
        orig_canon = sha256(m.encode())
        decoder_stats["naive_bypass_sha256"] += sum(1 for t in class_tokens[1:] if sha256(t.encode()) != orig_sha)
        decoder_stats["canonical_bypass_sha256"] += sum(
            1 for t in class_tokens[1:] if sha256(t.rsplit(".", 1)[0].encode()) != orig_canon
        )
        decoder_stats["canonical_singletons"] += int(
            len({sha256(t.rsplit(".", 1)[0].encode()) for t in class_tokens}) == 1
        )

    tsv_path = os.path.join(outdir, "ed25519_vectors.tsv")
    with open(tsv_path, "w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write("\t".join(r) + "\n")

    def v_pyjwt(tok, tid):
        pyjwt.decode(tok, pub_pems[tid], algorithms=["EdDSA"])

    def v_authlib(tok, tid):
        JsonWebToken(["EdDSA"]).decode(tok, pub_pems[tid]).validate()

    auditors = [
        ("PyJWT", pyjwt.__version__, v_pyjwt),
        ("Authlib", authlib.__version__, v_authlib),
    ]
    if joserfc is not None:
        joserfc_keys = {
            tid: joserfc_jwk.import_key(pem, "OKP")
            for tid, pem in pub_pems.items()
        }
        def v_joserfc(tok, tid):
            joserfc_jwt.decode(tok, joserfc_keys[tid], algorithms=["EdDSA"])
        auditors.append(("joserfc", joserfc.__version__, v_joserfc))

    lib_results = []
    for name, ver, fn in auditors:
        res = {}
        for tid, _, _, cat, tok, _ in rows:
            r = res.setdefault(f"ed25519/{cat}", {"accepted": 0, "total": 0})
            r["total"] += 1
            try:
                fn(tok, tid)
                r["accepted"] += 1
            except Exception:
                pass
        lib_results.append({
            "language": "Python",
            "runtime": platform.python_version(),
            "library": name,
            "version": ver,
            "results": res,
        })

    print(json.dumps({
        "algorithm": "EdDSA (Ed25519)",
        "vectors_file": tsv_path,
        "total_vectors": len(rows),
        "decoder_and_registry": decoder_stats,
        "libraries": lib_results,
    }, indent=2))


if __name__ == "__main__":
    main()
