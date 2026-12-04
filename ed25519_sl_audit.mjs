// Verifies the Ed25519 S + l test vectors with jose. Usage: node ed25519_sl_audit.mjs <ed25519_sl_vectors.tsv>
import fs from 'node:fs';
import { createRequire } from 'node:module';
import * as jose from 'jose';

const require = createRequire(import.meta.url);
const rows = fs.readFileSync(process.argv[2], 'utf8').trim().split('\n').map(l => l.split('\t'));
const keys = {};
for (const [tid, , , , , pemEsc] of rows) {
  if (!keys[tid]) keys[tid] = await jose.importSPKI(pemEsc.replace(/\\n/g, '\n'), 'EdDSA');
}
const res = {};
for (const [tid, , , cat, tok] of rows) {
  res[cat] ??= { accepted: 0, total: 0 }; res[cat].total++;
  try { await jose.jwtVerify(tok, keys[tid], { algorithms: ['EdDSA'] }); res[cat].accepted++; } catch { }
}
console.log(JSON.stringify([{ language: 'Node.js', runtime: process.version, library: 'jose', version: require('jose/package.json').version, results: res }], null, 2));
