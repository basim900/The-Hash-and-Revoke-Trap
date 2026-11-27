// Compiles RevocationRegistry.sol (solc 0.8.20), deploys it on an in-process EVM (ganache) and measures revokeToken() gas.
const fs = require('fs'), path = require('path'), solc = require('solc'), ganache = require('ganache'), { ethers } = require('ethers');
(async () => {
  const src = fs.readFileSync(path.join(__dirname, 'RevocationRegistry.sol'), 'utf8');
  const outp = JSON.parse(solc.compile(JSON.stringify({ language: 'Solidity', sources: { 'R.sol': { content: src } },
    settings: { optimizer: { enabled: true, runs: 200 }, evmVersion: 'paris', outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } } } })));
  if (outp.errors?.some(e => e.severity === 'error')) throw new Error(JSON.stringify(outp.errors));
  const c = outp.contracts['R.sol'].RevocationRegistry;
  const provider = new ethers.BrowserProvider(ganache.provider({ logging: { quiet: true }, chain: { hardfork: 'merge' } }));
  const signer = await provider.getSigner(0);
  const reg = await (await new ethers.ContractFactory(c.abi, c.evm.bytecode.object, signer).deploy()).waitForDeployment();
  const deployGas = (await provider.getTransactionReceipt(reg.deploymentTransaction().hash)).gasUsed;
  const lines = fs.readFileSync(path.join(process.argv[2], 'vectors.tsv'), 'utf8').trim().split('\n').map(l => l.split('\t')).filter(r => r[2] === 'rs2048' && r[3] === 'original').slice(0, 20);
  const gas = { naive: [], canonical: [] };
  for (const r of lines) {
    const t = r[4], m = t.slice(0, t.lastIndexOf('.'));
    for (const [k, s] of [['naive', t], ['canonical', m]]) { const rc = await (await reg.revokeToken(ethers.keccak256(ethers.toUtf8Bytes(s)))).wait(); gas[k].push(Number(rc.gasUsed)); }
  }
  const mm = v => ({ min: Math.min(...v), max: Math.max(...v), mean: +(v.reduce((a, b) => a + b) / v.length).toFixed(1), n: v.length });
  // lookup cost seen by a verifier is a free eth_call; report execution gas estimate for completeness
  const est = Number(await reg.isRevoked.estimateGas(ethers.ZeroHash));
  console.log(JSON.stringify({ compiler: solc.version(), optimizer_runs: 200, evm: 'ganache 7.9.2 (hardfork: merge)', deploy_gas: Number(deployGas), revokeToken_gas: { naive: mm(gas.naive), canonical: mm(gas.canonical) }, isRevoked_estimateGas: est }, null, 1));
})().catch(e => { console.error(e); process.exit(1); });
