#!/usr/bin/env python3
"""
Empirical verification of the combined malleability equivalence class for the paper's
strengthened Section III/VII. For ES256 a single credential admits:
    - 2^P  Base64url encodings of ONE signature (P unused padding bits), AND
    - 2    algebraically distinct signatures (r, s) and (r, n - s),
each of which again has 2^P encodings, for a total class size |E| = 2 * 2^P.

This script (a) builds the full class for freshly generated ES256 tokens, (b) confirms
every member verifies, (c) confirms all members are pairwise-distinct STRINGS with
pairwise-distinct SHA-256 / Keccak-256 digests of the full token (so a naive registry
needs |E| entries), and (d) confirms the signing-input fingerprint collapses the whole
class to exactly ONE digest. All keys are generated locally; nothing is transmitted.

Requires: cryptography, pycryptodome (Keccak). Usage: python combined_class.py [N]
"""
import base64, hashlib, json, sys, uuid
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

try:
    from Crypto.Hash import keccak
    def keccak256(b): h = keccak.new(digest_bits=256); h.update(b); return h.hexdigest()
except Exception:
    keccak256 = None

ALPH = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
b64e = lambda b: base64.urlsafe_b64encode(b).decode().rstrip('=')
def b64d(s): return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))
sha256 = lambda b: hashlib.sha256(b).hexdigest()

N = int(sys.argv[1]) if len(sys.argv) > 1 else 50

def encodings_of(sig_bytes, m):
    """All 2^P Base64url encodings of one raw signature, as full tokens m.<enc>."""
    sig = b64e(sig_bytes)
    pad = (6 - (len(sig_bytes) * 8) % 6) % 6
    last = ALPH.index(sig[-1])
    assert last & ((1 << pad) - 1) == 0, 'canonical encoder must zero the pad bits'
    return [f'{m}.{sig[:-1]}{ALPH[last | d]}' for d in range(1 << pad)]

tot = dict(tokens=0, verified=0, members=0, distinct_strings=0, distinct_naive_sha=0,
           distinct_naive_keccak=0, canonical_singletons=0, class_size_ok=0)

for i in range(N):
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    hdr = b64e(json.dumps({'alg': 'ES256', 'typ': 'JWT'}, separators=(',', ':')).encode())
    pl = b64e(json.dumps({'sub': f'user_{i}', 'jti': str(uuid.uuid4())}, separators=(',', ':')).encode())
    m = f'{hdr}.{pl}'
    der = priv.sign(m.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    # the two algebraically-equal signatures
    sig_lo = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
    sig_hi = r.to_bytes(32, 'big') + (P256_N - s).to_bytes(32, 'big')
    members = encodings_of(sig_lo, m) + encodings_of(sig_hi, m)

    # (a) predicted class size = 2 * 2^P ; for ES256, P=4 -> 32
    predicted = 2 * (1 << ((6 - (64 * 8) % 6) % 6))
    tot['class_size_ok'] += int(len(members) == predicted)

    # (b) every member verifies under the public key
    def verify(tok):
        _, _, sg = tok.split('.'); raw = b64d(sg)
        try:
            pub.verify(encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big')),
                       m.encode(), ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            return False
    v = sum(verify(t) for t in members)
    tot['verified'] += v

    # (c) distinctness
    tot['distinct_strings'] += len(set(members))
    tot['distinct_naive_sha'] += len({sha256(t.encode()) for t in members})
    if keccak256: tot['distinct_naive_keccak'] += len({keccak256(t.encode()) for t in members})

    # (d) canonical fingerprint collapses the class to one digest
    canon = {sha256(t.rsplit('.', 1)[0].encode()) for t in members}
    tot['canonical_singletons'] += int(len(canon) == 1)

    tot['tokens'] += 1
    tot['members'] += len(members)

print(json.dumps({
    'algorithm': 'ES256 (P-256)', 'tokens': tot['tokens'],
    'predicted_class_size_per_token': 32, 'class_size_matched_all_tokens': tot['class_size_ok'] == N,
    'total_members': tot['members'],
    'members_verified': f"{tot['verified']}/{tot['members']}",
    'distinct_token_strings': f"{tot['distinct_strings']}/{tot['members']}",
    'distinct_naive_SHA256_digests': f"{tot['distinct_naive_sha']}/{tot['members']}",
    'distinct_naive_Keccak256_digests': (f"{tot['distinct_naive_keccak']}/{tot['members']}" if keccak256 else 'skipped (no pycryptodome)'),
    'tokens_whose_canonical_fingerprint_is_a_singleton': f"{tot['canonical_singletons']}/{tot['tokens']}",
}, indent=2))
