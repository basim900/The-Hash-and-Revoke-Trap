// Verifies every test vector with jsonwebtoken (Auth0) and jose (panva). Usage: node audit_node.mjs <vectors dir>
import fs from 'node:fs'; import path from 'node:path'; import { createRequire } from 'node:module';
import * as jose from 'jose';
const require = createRequire(import.meta.url);
const jwt = require('jsonwebtoken');
const dir = process.argv[2];
const pem = n => fs.readFileSync(path.join(dir, n + '.pub.pem'), 'utf8');
const secret = Buffer.from(fs.readFileSync(path.join(dir, 'hs256.secret.b64'), 'utf8'), 'base64');
const rows = fs.readFileSync(path.join(dir, 'vectors.tsv'), 'utf8').trim().split('\n').map(l => l.split('\t'));
const joseKeys = {};
for (const k of ['rs2048', 'rs3072', 'rs4096']) joseKeys[k] = await jose.importSPKI(pem(k), 'RS256');
joseKeys.es256 = await jose.importSPKI(pem('es256'), 'ES256'); joseKeys.hs256 = new Uint8Array(secret);
const libs = {
  'jsonwebtoken': async (tok, alg, key) => { jwt.verify(tok, key === 'hs256' ? secret : pem(key), { algorithms: [alg] }); },
  'jose': async (tok, alg, key) => { await jose.jwtVerify(tok, joseKeys[key], { algorithms: [alg] }); },
};
const ver = n => require(n + '/package.json').version;
const out = [];
for (const [name, verify] of Object.entries(libs)) {
  const res = {};
  for (const [, alg, key, cat, tok] of rows) {
    const k = `${key}/${cat}`; res[k] ??= { accepted: 0, total: 0 }; res[k].total++;
    try { await verify(tok, alg, key); res[k].accepted++; } catch { }
  }
  out.push({ language: 'Node.js', runtime: process.version, library: name, version: ver(name), results: res });
}
console.log(JSON.stringify(out, null, 1));
