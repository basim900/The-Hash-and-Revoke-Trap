# Empirical Reproduction Artifact: Signature Malleability in Blockchain-Anchored JWT Revocation Ledgers

[![Empirical Reproduction CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

This artifact contains the complete empirical reproduction suite for **"The Hash-and-Revoke Trap: Signature Malleability and Canonical Fingerprinting in Blockchain JSON Web Token Revocation Registries"**, including automated test vector generation across multiple signature algorithms, cross-language verification audits (Python, Node.js, Java), on-chain revocation ledger bypass simulations, EVM gas benchmarks, and 300 DPI academic figure generators.

---

## 1. Directory Structure

```text
artifact/
├── .github/workflows/ci.yml  # GitHub Actions CI running the full reproduction suite
├── LICENSE                   # MIT License
├── README.md                 # Documentation & reproduction guide
├── reproduce.py              # One-command master reproduction pipeline
├── requirements.txt          # Pinned Python dependencies (Nov 2026 CI / Ed25519 suite)
├── requirements-baseline.txt # Pinned Python dependencies for original Table III baseline
├── package.json              # Pinned Node.js dependencies and npm scripts
├── pom.xml                   # Maven configuration for Java audit (jjwt & nimbus-jose-jwt)
├── gen_vectors.py            # Generates 4,460 language-neutral test vectors (RS256, ES256, HS256)
├── audit_python.py           # Python audit script (PyJWT, Authlib)
├── audit_node.mjs            # Node.js audit script (jsonwebtoken, jose)
├── Audit.java                # Java audit script (jjwt 0.12.5, nimbus-jose-jwt 9.37.3)
├── combined_class.py         # Mathematical equivalence class proof (|E| = 32 for ES256)
├── ed25519_audit.py          # Direct Ed25519 (EdDSA) decoder, registry, and Python audit (PyJWT, Authlib, joserfc)
├── ed25519_audit.mjs         # Node.js Ed25519 (EdDSA) library audit (jose & jsonwebtoken)
├── ed25519_sl_audit.py       # Ed25519 S + l canonical-scalar test (Python, Node.js, Go)
├── ed25519_sl_audit.mjs      # Node.js Ed25519 S + l verifier check (jose)
├── ed25519_crosslang/        # Cross-language Ed25519 audits for Go (golang-jwt) & Rust (jsonwebtoken)
├── poc_e2e.mjs               # End-to-end PoC (jose ES256 + RevocationRegistry on Ganache)
├── registry_sim.mjs          # On-chain revocation registry simulation (H(T) vs. H(M))
├── RevocationRegistry.sol    # Solidity smart contract for token revocation registry (^0.8.20)
├── gas.cjs                   # EVM gas benchmark on local Ganache provider
├── audit_results.json        # Reference audit results across tested production libraries
├── result_registry.json      # Reference bypass evaluation and microbenchmark timing data
├── gas_results.json          # Reference EVM gas benchmark results (Ganache + solc 0.8.39)
├── ed25519_results.json      # Reference Ed25519 (EdDSA) audit results (Python, Node.js, Go)
├── ed25519_sl_results.json   # Reference Ed25519 S + l canonical-scalar test results
├── poc_e2e_results.json      # Reference end-to-end PoC results (jose + RevocationRegistry)
├── combined_class_results.json # Reference 50-token ES256 equivalence-class verification output
└── figures/
    ├── figs.py               # Generates 300 DPI fig1.png, fig2.png, fig3.png
    ├── fig1.png              # Figure 1: Base64Url padding quantization and bit layout
    ├── fig2.png              # Figure 2: The Hash-and-Revoke Trap attack lifecycle
    └── fig3.png              # Figure 3: Naive H(T) vs. canonical H(M) fingerprinting
```

---

## 2. Prerequisites & Environment Setup

### System Requirements
* **Python**: 3.10+
* **Node.js**: v18+ or v20+ (ES Module support)
* **Optional (for full cross-language coverage)**:
  * **Java / JDK 17+ & Maven** (for `Audit.java`)
  * **Go 1.21+** (for `go_rust/main.go`)
  * **Rust / Cargo** (for `go_rust/main.rs`)

### Install Dependencies
```bash
pip install -r requirements.txt
npm ci --ignore-scripts
```
*(To reproduce the original Table III baseline counts for `PyJWT 2.8.0` and `Authlib 1.3.0`, install from `requirements-baseline.txt`.)*

---

## 3. Quick Start (One-Command Reproduction)

Run the entire empirical pipeline (vector generation, Python/Node.js/Go/Rust audits, registry simulation, EVM gas benchmark, equivalence class proof, and 300 DPI figures):

```bash
python reproduce.py
```

---

## 4. Step-by-Step Manual Reproduction

### Step 1: Generate Test Vectors
Generates 4,460 test vectors spanning RS256 (2048, 3072, 4096-bit), ES256 (P-256 with trailing bits and $s$-flipping), and HS256:
```bash
python gen_vectors.py ./vectors 100
```

### Step 2: Run Multi-Language Library Audits
* **Python (`PyJWT` & `Authlib`):**
  ```bash
  python audit_python.py ./vectors
  ```
* **Node.js (`jsonwebtoken` & `jose`):**
  ```bash
  node audit_node.mjs ./vectors
  ```
* **Java (`jjwt` & `nimbus-jose-jwt` via Maven):**
  ```bash
  mvn -q compile exec:java -Dexec.args="./vectors"
  ```

### Step 3: Run Blockchain Revocation Registry Simulation
Simulates naive full-token hashing $H(T)$ versus canonical signing-input fingerprinting $h_{\text{canonical}} = \text{hash}(\text{header} \mathbin{\Vert} \text{payload})$:
```bash
node registry_sim.mjs ./vectors
```

### Step 4: Measure Smart Contract Gas Costs
Compiles and deploys `RevocationRegistry.sol` to an in-process Ganache EVM instance (`merge` hardfork) and measures exact gas consumption:
```bash
node gas.cjs ./vectors
```
*Measured Findings (`solc 0.8.39`, optimizer 200 runs):*
* `RevocationRegistry` deployment gas: **169,982 gas**
* `revokeToken(bytes32 fingerprint)`: **45,336 – 45,348 gas**
* `isRevoked(bytes32)` lookup: **0 gas** off-chain (`eth_call`; execution estimate: **23,634 gas**)
* Canonical fingerprinting overhead: **0 additional on-chain storage/logic overhead** ($H(M)$ is computed off-chain).

### Step 5: Verify Equivalence Class, Ed25519 (EdDSA) & Regenerate Figures
```bash
python combined_class.py 50
python ed25519_audit.py ./vectors 100
node ed25519_audit.mjs ./vectors/ed25519_vectors.tsv
python figures/figs.py ./figures
```
Outputs `figures/fig1.png`, `figures/fig2.png`, and `figures/fig3.png` at 300 DPI.

---

## 5. Key Empirical Findings Summary

1. **Lenient Base64Url Decoders**: 6/6 baseline production libraries in Python (`PyJWT 2.8.0`, `Authlib 1.3.0`), Node.js (`jsonwebtoken 9.0.2`, `jose 5.2.2`), and Java (`jjwt 0.12.5`, `nimbus-jose-jwt 9.37.3`) accept mutated trailing padding bits in RS256 and ES256 without error (1,500/1,500 valid mutants accepted) as well as ECDSA $(r, -s \pmod n)$ malleable representations (100/100 accepted), while rejecting 100% of genuinely corrupted signatures. Re-testing `PyJWT 2.15.1` (Nov 2026) shows trailing-bit padding is now rejected (`0/3,360`), while `"="` padding (`320/320`) and ECDSA `s`-flip (`100/100`) remain accepted.
2. **Decoder Divergence**: Rust's `jsonwebtoken` (v9.3.0) strictly rejects non-zero Base64Url padding bits by default; Go's `golang-jwt` (v5.2.1) is lenient by default but provides `WithStrictDecoding()`.
3. **Revocation Registry Invariance**: Storing $H(T)$ yields a **100% bypass rate** across non-canonical mutants, whereas storing $h_{\text{canonical}} = H(M)$ achieves **0% bypass rate** with identical `bytes32` on-chain storage.
