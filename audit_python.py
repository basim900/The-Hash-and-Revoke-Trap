#!/usr/bin/env python3
"""Verifies every test vector with PyJWT and Authlib. Usage: python audit_python.py <vectors dir>"""
import base64, json, os, platform, sys
import jwt as pyjwt
import authlib
from authlib.jose import JsonWebToken
d = sys.argv[1]
pem = lambda n: open(os.path.join(d, n + '.pub.pem'), 'rb').read()
secret = base64.b64decode(open(os.path.join(d, 'hs256.secret.b64')).read())
keys = {k: pem(k) for k in ('rs2048', 'rs3072', 'rs4096', 'es256')}; keys['hs256'] = secret
rows = [l.rstrip('\n').split('\t') for l in open(os.path.join(d, 'vectors.tsv'), encoding='utf-8')]
def v_pyjwt(tok, alg, key): pyjwt.decode(tok, keys[key], algorithms=[alg])
def v_authlib(tok, alg, key): JsonWebToken([alg]).decode(tok, keys[key]).validate()
out = []
for name, ver, fn in (('PyJWT', pyjwt.__version__, v_pyjwt), ('Authlib', authlib.__version__, v_authlib)):
    res = {}
    for _, alg, key, cat, tok in rows:
        r = res.setdefault(f'{key}/{cat}', {'accepted': 0, 'total': 0}); r['total'] += 1
        try: fn(tok, alg, key); r['accepted'] += 1
        except Exception: pass
    out.append({'language': 'Python', 'runtime': platform.python_version(), 'library': name, 'version': ver, 'results': res})
print(json.dumps(out, indent=1))
