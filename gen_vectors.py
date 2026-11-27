#!/usr/bin/env python3
"""Generate language-neutral JWT malleability test vectors (TSV + PEM keys).
Requires: cryptography. Usage: python gen_vectors.py <outdir> [N]"""
import base64, json, os, sys, uuid
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

out = sys.argv[1]; N = int(sys.argv[2]) if len(sys.argv) > 2 else 100
ALPH = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
b64e = lambda b: base64.urlsafe_b64encode(b).decode().rstrip('=')
def b64d(s): return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

def pem_pub(k): return k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
keys = {'rs2048': rsa.generate_private_key(65537, 2048), 'rs3072': rsa.generate_private_key(65537, 3072),
        'rs4096': rsa.generate_private_key(65537, 4096), 'es256': ec.generate_private_key(ec.SECP256R1())}
hs_secret = os.urandom(32)
for name, k in keys.items(): open(os.path.join(out, name + '.pub.pem'), 'wb').write(pem_pub(k))
open(os.path.join(out, 'hs256.secret.b64'), 'w').write(base64.b64encode(hs_secret).decode())

def sign(alg, keyname, m):
    if alg == 'RS256': return keys[keyname].sign(m, padding.PKCS1v15(), hashes.SHA256())
    if alg == 'ES256':
        r, s = decode_dss_signature(keys[keyname].sign(m, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
    h = hmac.HMAC(hs_secret, hashes.SHA256()); h.update(m); return h.finalize()

rows = []
def emit(alg, keyname, n):
    for i in range(n):
        hdr = b64e(json.dumps({'alg': alg, 'typ': 'JWT'}, separators=(',', ':')).encode())
        pl = b64e(json.dumps({'sub': f'user_{i}', 'jti': str(uuid.uuid4()), 'role': 'admin', 'iat': 1700000000, 'exp': 4102444800}, separators=(',', ':')).encode())
        m = f'{hdr}.{pl}'
        raw = sign(alg, keyname, m.encode()); sig = b64e(raw)
        tid = f'{keyname}-{i}'
        rows.append((tid, alg, keyname, 'original', f'{m}.{sig}'))
        pad_bits = (6 - (len(raw) * 8) % 6) % 6
        last = ALPH.index(sig[-1]); assert last & ((1 << pad_bits) - 1) == 0
        for d in range(1, 1 << pad_bits):                      # non-zero trailing (padding) bits
            mut = sig[:-1] + ALPH[last | d]; assert b64d(mut) == raw
            rows.append((tid, alg, keyname, 'trailing_bits', f'{m}.{mut}'))
        if len(sig) % 4: rows.append((tid, alg, keyname, 'eq_padding', f'{m}.{sig}' + '=' * (-len(sig) % 4)))
        if alg == 'ES256':                                     # algebraic malleability (r, n - s)
            s2 = P256_N - int.from_bytes(raw[32:], 'big')
            rows.append((tid, alg, keyname, 'ecdsa_s_flip', f'{m}.{b64e(raw[:32] + s2.to_bytes(32, "big"))}'))
        bad = bytearray(raw); bad[0] ^= 0x01                   # negative control: a real signature bit flipped
        rows.append((tid, alg, keyname, 'corrupted', f'{m}.{b64e(bytes(bad))}'))
emit('RS256', 'rs2048', N); emit('RS256', 'rs3072', max(N // 5, 1)); emit('RS256', 'rs4096', max(N // 5, 1)); emit('ES256', 'es256', N); emit('HS256', 'hs256', N)
with open(os.path.join(out, 'vectors.tsv'), 'w', newline='\n') as f:
    for r in rows: f.write('\t'.join(r) + '\n')
from collections import Counter
print(len(rows), 'vectors'); print(sorted(Counter((r[2], r[3]) for r in rows).items()))
