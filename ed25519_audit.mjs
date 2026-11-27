// Verifies Ed25519 (EdDSA) test vectors with jose and jsonwebtoken.
// Usage: node ed25519_audit.mjs <ed25519_vectors.tsv>
import fs from 'node:fs';
import { createRequire } from 'node:module';
import * as jose from 'jose';

const require = createRequire(import.meta.url);
const jwt = require('jsonwebtoken');
const { keccak256 } = require('js-sha3');

const tsvPath = process.argv[2] || './vectors/ed25519_vectors.tsv';
const rows = fs.readFileSync(tsvPath, 'utf8').trim().split('\n').map(l => l.split('\t'));

// Compute Keccak-256 registry distinctness & bypass across the 16-member Ed25519 classes
const origRows = rows.filter(r => r[3] === 'original');
const mutRows = rows.filter(r => r[3] === 'trailing_bits');
const classRows = rows.filter(r => r[3] === 'original' || r[3] === 'trailing_bits');
const origNaiveKeccak = new Set(origRows.map(r => keccak256(r[4])));
const origCanonKeccak = new Set(origRows.map(r => keccak256(r[4].slice(0, r[4].lastIndexOf('.')))));
const keccakStats = {
  class_members: classRows.length,
  distinct_keccak256: new Set(classRows.map(r => keccak256(r[4]))).size,
  naive_bypass_keccak256: mutRows.filter(r => !origNaiveKeccak.has(keccak256(r[4]))).length,
  canonical_bypass_keccak256: mutRows.filter(r => !origCanonKeccak.has(keccak256(r[4].slice(0, r[4].lastIndexOf('.'))))).length,
};

const joseKeys = {};
const pemMap = {};
for (const [tid, , , , , pemEscaped] of rows) {
  if (!pemMap[tid]) {
    const pem = pemEscaped.replace(/\\n/g, '\n');
    pemMap[tid] = pem;
    joseKeys[tid] = await jose.importSPKI(pem, 'EdDSA');
  }
}

const libs = {
  'jose': async (tok, tid) => {
    await jose.jwtVerify(tok, joseKeys[tid], { algorithms: ['EdDSA'] });
  },
  'jsonwebtoken': async (tok, tid) => {
    jwt.verify(tok, pemMap[tid], { algorithms: ['EdDSA'] });
  },
};

const ver = n => require(n + '/package.json').version;
const out = [];
for (const [name, verify] of Object.entries(libs)) {
  const res = {};
  let firstError = null;
  for (const [tid, , , cat, tok] of rows) {
    const k = `ed25519/${cat}`;
    res[k] ??= { accepted: 0, total: 0 };
    res[k].total++;
    try {
      await verify(tok, tid);
      res[k].accepted++;
    } catch (e) {
      if (!firstError && cat === 'original') firstError = e.message;
    }
  }
  const entry = {
    language: 'Node.js',
    runtime: process.version,
    library: name,
    version: ver(name),
    results: res,
  };
  if (firstError) entry.note = `Unsupported or rejected originals: ${firstError}`;
  out.push(entry);
}

console.log(JSON.stringify({ registry_keccak256: keccakStats, libraries: out }, null, 2));
