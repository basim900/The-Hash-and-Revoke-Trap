// Simulates a hash-keyed revocation registry under (a) naive full-token hashing and (b) signing-input fingerprinting,
// then benchmarks both digest computations. Usage: node registry_sim.mjs <vectors dir>
import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto'; import { createRequire } from 'node:module';
const { keccak256 } = createRequire(import.meta.url)('js-sha3');
const rows = fs.readFileSync(path.join(process.argv[2], 'vectors.tsv'), 'utf8').trim().split('\n').map(l => l.split('\t'));
const H = { 'SHA-256': s => crypto.createHash('sha256').update(s, 'ascii').digest('hex'), 'Keccak-256': s => keccak256(s) };
const signingInput = t => t.slice(0, t.lastIndexOf('.'));
const out = { registry: [], benchmark: {} };
for (const [hname, h] of Object.entries(H)) for (const key of ['rs2048', 'rs4096', 'es256', 'hs256']) for (const cat of ['trailing_bits', 'eq_padding', 'ecdsa_s_flip']) {
  const orig = rows.filter(r => r[2] === key && r[3] === 'original'), mut = rows.filter(r => r[2] === key && r[3] === cat);
  if (!mut.length) continue;
  const naive = new Set(orig.map(r => h(r[4]))), canon = new Set(orig.map(r => h(signingInput(r[4]))));
  const digests = new Set(mut.map(r => h(r[4])));
  out.registry.push({ hash: hname, key, category: cat, revoked_tokens: orig.length, mutants: mut.length,
    naive_bypass: mut.filter(r => !naive.has(h(r[4]))).length, canonical_bypass: mut.filter(r => !canon.has(h(signingInput(r[4])))).length,
    distinct_naive_digests_of_mutants: digests.size });
}
const tok = rows.find(r => r[2] === 'rs2048' && r[3] === 'original')[4], IT = 100000, REP = 15;
for (const [hname, h] of Object.entries(H)) {
  const t = { naive: [], canonical: [] };
  for (let r = 0; r < REP + 2; r++) {
    let a = process.hrtime.bigint(); for (let i = 0; i < IT; i++) h(tok); let b = process.hrtime.bigint();
    for (let i = 0; i < IT; i++) h(signingInput(tok)); let c = process.hrtime.bigint();
    if (r >= 2) { t.naive.push(Number(b - a) / IT); t.canonical.push(Number(c - b) / IT); }   // first 2 repetitions = warm-up
  }
  const st = v => { const m = v.reduce((x, y) => x + y) / v.length; return { mean_ns: +m.toFixed(1), sd_ns: +Math.sqrt(v.reduce((x, y) => x + (y - m) ** 2, 0) / (v.length - 1)).toFixed(1) }; };
  out.benchmark[hname] = { iterations: IT, repetitions: REP, token_bytes: tok.length, signing_input_bytes: signingInput(tok).length, naive: st(t.naive), canonical: st(t.canonical) };
}
console.log(JSON.stringify(out, null, 1));
