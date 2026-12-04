// End-to-end proof of concept: a real JWT library (jose) in front of the RevocationRegistry contract on an in-process EVM.
// For each token: sign (ES256) -> revoke on-chain -> present the original and 16 variants (15 trailing-bit variants and the s-flip)
// to the verifier. A variant is "accepted" when jose verifies its signature AND the registry does not report it as revoked.
// Two registries are used: one keyed on keccak256(T) (naive) and one keyed on keccak256(M) (signing-input fingerprint).
// Usage: node poc_e2e.mjs [tokens]        Output: poc_e2e_results.json
import fs from 'node:fs'; import path from 'node:path'; import { fileURLToPath } from 'node:url'; import { createRequire } from 'node:module';
import * as jose from 'jose';
const require = createRequire(import.meta.url);
const solc = require('solc'), ganache = require('ganache'), { ethers } = require('ethers');
const here = path.dirname(fileURLToPath(import.meta.url));
const N = Number(process.argv[2] || 20);
const ALPH = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;
const b64u = b => Buffer.from(b).toString('base64url');
const k256 = s => ethers.keccak256(ethers.toUtf8Bytes(s));
const signingInput = t => t.slice(0, t.lastIndexOf('.'));

// compile and deploy two copies of the registry
const src = fs.readFileSync(path.join(here, 'RevocationRegistry.sol'), 'utf8');
const out = JSON.parse(solc.compile(JSON.stringify({ language: 'Solidity', sources: { 'R.sol': { content: src } },
  settings: { optimizer: { enabled: true, runs: 200 }, evmVersion: 'paris', outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } } } })));
if (out.errors?.some(e => e.severity === 'error')) throw new Error(JSON.stringify(out.errors));
const c = out.contracts['R.sol'].RevocationRegistry;
const provider = new ethers.BrowserProvider(ganache.provider({ logging: { quiet: true }, chain: { hardfork: 'merge' } }));
const signer = await provider.getSigner(0);
const deploy = async () => (await new ethers.ContractFactory(c.abi, c.evm.bytecode.object, signer).deploy()).waitForDeployment();
const regNaive = await deploy(), regFp = await deploy();

const { publicKey, privateKey } = await jose.generateKeyPair('ES256');
const verifies = async t => { try { await jose.jwtVerify(t, publicKey, { algorithms: ['ES256'] }); return true; } catch { return false; } };

const stat = { tokens: N, variants_per_token: 16, originals_rejected_naive: 0, originals_rejected_fingerprint: 0,
  variants_total: 0, variants_with_valid_signature: 0, accepted_naive_registry: 0, accepted_fingerprint_registry: 0 };
for (let i = 0; i < N; i++) {
  const T = await new jose.SignJWT({ sub: `user_${i}`, jti: crypto.randomUUID(), role: 'admin' }).setProtectedHeader({ alg: 'ES256', typ: 'JWT' }).sign(privateKey);
  const [h, p, s] = T.split('.'); const M = `${h}.${p}`;
  await (await regNaive.revokeToken(k256(T))).wait();            // revocation under the naive key
  await (await regFp.revokeToken(k256(M))).wait();               // revocation under the fingerprint
  // the original token must now be rejected under both keys
  stat.originals_rejected_naive += (await verifies(T)) && (await regNaive.isRevoked(k256(T))) ? 1 : 0;
  stat.originals_rejected_fingerprint += (await verifies(T)) && (await regFp.isRevoked(k256(M))) ? 1 : 0;
  // variants: 15 trailing-bit variants and the s-flip, all with valid signatures
  const raw = Buffer.from(s, 'base64url'); const last = ALPH.indexOf(s[s.length - 1]);
  const variants = [];
  for (let d = 1; d < 16; d++) variants.push(`${M}.${s.slice(0, -1)}${ALPH[last | d]}`);
  const flip = P256_N - BigInt('0x' + raw.subarray(32).toString('hex'));
  variants.push(`${M}.${b64u(Buffer.concat([raw.subarray(0, 32), Buffer.from(flip.toString(16).padStart(64, '0'), 'hex')]))}`);
  for (const V of variants) {
    stat.variants_total++;
    const ok = await verifies(V); if (ok) stat.variants_with_valid_signature++;
    if (ok && !(await regNaive.isRevoked(k256(V)))) stat.accepted_naive_registry++;
    if (ok && !(await regFp.isRevoked(k256(signingInput(V))))) stat.accepted_fingerprint_registry++;
  }
}
const result = { test: 'End-to-end: jose (ES256) + RevocationRegistry on an in-process EVM (ganache, merge hardfork)', jose: require('jose/package.json').version, node: process.version, ...stat };
fs.writeFileSync(path.join(here, 'poc_e2e_results.json'), JSON.stringify(result, null, 2));
console.log(JSON.stringify(result, null, 2));
