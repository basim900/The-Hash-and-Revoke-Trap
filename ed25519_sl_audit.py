#!/usr/bin/env python3
"""
Tests the canonical-scalar assumption behind Lemma 1 for Ed25519 (S < l, RFC 8032 section 5.1.7).

For N Ed25519 tokens we replace the scalar S of the signature (R || S) by S + l. Since the base point
has order l, [S + l]B = [S]B and the verification equation still holds mathematically, and S + l fits
in 32 little-endian bytes (S < l, so S + l < 2^253). A verifier that does not enforce S < l would
therefore accept the token, and the equivalence class would grow beyond the one counted in Lemma 1.

Usage: python ed25519_sl_audit.py [outdir] [N]
  - writes <outdir>/ed25519_sl_vectors.tsv (originals and S+l variants, language neutral)
  - verifies them with Python libraries (cryptography, PyJWT, Authlib, joserfc)
  - runs ed25519_sl_audit.mjs (jose) and ed25519_crosslang/sl (golang-jwt) if node / go are installed
  - writes ed25519_sl_results.json
Requires: cryptography, PyJWT, Authlib, joserfc (joserfc and Authlib are optional).
"""
import base64, json, os, platform, shutil, subprocess, sys, uuid
import jwt as pyjwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature

try:
    import authlib
    from authlib.jose import JsonWebToken
except Exception:
    authlib = None
try:
    import joserfc
    import joserfc.jwt as joserfc_jwt
    import joserfc.jwk as joserfc_jwk
except Exception:
    joserfc = None

L = 2**252 + 27742317777372353535851937790883648493      # order of the Ed25519 base point
b64e = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
b64d = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

here = os.path.dirname(os.path.abspath(__file__))
outdir = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "vectors"))
N = int(sys.argv[2]) if len(sys.argv) > 2 else 100
os.makedirs(outdir, exist_ok=True)

rows, pubs = [], {}
for i in range(N):
    priv = ed25519.Ed25519PrivateKey.generate()
    pem = priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    tid = f"ed25519-sl-{i}"; pubs[tid] = (priv.public_key(), pem)
    hdr = b64e(json.dumps({"alg": "EdDSA", "typ": "JWT"}, separators=(",", ":")).encode())
    pl = b64e(json.dumps({"sub": f"user_{i}", "jti": str(uuid.uuid4()), "iat": 1700000000, "exp": 4102444800}, separators=(",", ":")).encode())
    m = f"{hdr}.{pl}"
    raw = priv.sign(m.encode())
    R, S = raw[:32], int.from_bytes(raw[32:], "little")
    assert S < L
    S2 = S + L
    assert S2 < 2**256                                      # still fits in 32 bytes
    esc = pem.decode().replace("\n", "\\n")
    rows.append((tid, "EdDSA", tid, "original", f"{m}.{b64e(raw)}", esc))
    rows.append((tid, "EdDSA", tid, "s_plus_l", f"{m}.{b64e(R + S2.to_bytes(32, 'little'))}", esc))

tsv = os.path.join(outdir, "ed25519_sl_vectors.tsv")
with open(tsv, "w", encoding="utf-8", newline="\n") as f:
    for r in rows: f.write("\t".join(r) + "\n")

def raw_verify(tok, tid):
    h, p, s = tok.split(".")
    pubs[tid][0].verify(b64d(s), f"{h}.{p}".encode())

def v_pyjwt(tok, tid): pyjwt.decode(tok, pubs[tid][1], algorithms=["EdDSA"])
def v_authlib(tok, tid): JsonWebToken(["EdDSA"]).decode(tok, pubs[tid][1]).validate()
auditors = [("cryptography (OpenSSL raw Ed25519)", __import__("cryptography").__version__, raw_verify),
            ("PyJWT", pyjwt.__version__, v_pyjwt)]
if authlib: auditors.append(("Authlib", authlib.__version__, v_authlib))
if joserfc:
    keys = {tid: joserfc_jwk.import_key(pem, "OKP") for tid, (_, pem) in pubs.items()}
    auditors.append(("joserfc", joserfc.__version__, lambda tok, tid: joserfc_jwt.decode(tok, keys[tid], algorithms=["EdDSA"])))

libraries = []
for name, ver, fn in auditors:
    res = {}
    for tid, _, _, cat, tok, _ in rows:
        r = res.setdefault(cat, {"accepted": 0, "total": 0}); r["total"] += 1
        try: fn(tok, tid); r["accepted"] += 1
        except Exception: pass
    libraries.append({"language": "Python", "runtime": platform.python_version(), "library": name, "version": ver, "results": res})

def run(cmd, cwd):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=300)
        return json.loads(p.stdout) if p.returncode == 0 else None
    except Exception:
        return None

if shutil.which("node") and os.path.isdir(os.path.join(here, "node_modules")):
    out = run(["node", "ed25519_sl_audit.mjs", tsv], here)
    if out: libraries += out
cross = os.path.join(here, "ed25519_crosslang")
if shutil.which("go") and os.path.isdir(os.path.join(cross, "sl")):
    out = run(["go", "run", "./sl", tsv], cross)
    if out: libraries += out

result = {"test": "Ed25519 signatures with the scalar S replaced by S + l", "l": str(L), "tokens": N, "total_vectors": len(rows), "libraries": libraries}
with open(os.path.join(here, "ed25519_sl_results.json"), "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2)
print(json.dumps(result, indent=2))
