// Verifies Ed25519 (EdDSA) test vectors with Keats/jsonwebtoken 9.3.0.
// Usage: cargo run --quiet -- <ed25519_vectors.tsv>
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde_json::{json, Value};
use std::{collections::{BTreeMap, HashMap}, env, fs};

fn main() {
    let tsv_path = env::args().nth(1).unwrap_or_else(|| "../vectors/ed25519_vectors.tsv".to_string());
    let data = fs::read_to_string(&tsv_path).expect("failed to read ed25519_vectors.tsv");

    let mut keys: HashMap<String, DecodingKey> = HashMap::new();
    let mut res: BTreeMap<String, (u32, u32)> = BTreeMap::new();

    for line in data.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let (tid, cat, tok, pem_esc) = (f[0], f[3], f[4], f[5]);

        if !keys.contains_key(tid) {
            let pem = pem_esc.replace("\\n", "\n");
            let dk = DecodingKey::from_ed_pem(pem.as_bytes()).expect("invalid Ed25519 PEM");
            keys.insert(tid.to_string(), dk);
        }

        let mut v = Validation::new(Algorithm::EdDSA);
        v.required_spec_claims.clear();
        let ok = decode::<Value>(tok, keys.get(tid).unwrap(), &v).is_ok();

        let entry = res.entry(format!("ed25519/{}", cat)).or_insert((0, 0));
        entry.1 += 1;
        if ok {
            entry.0 += 1;
        }
    }

    let m: serde_json::Map<String, Value> = res
        .into_iter()
        .map(|(k, (a, t))| (k, json!({"accepted": a, "total": t})))
        .collect();

    println!(
        "{}",
        serde_json::to_string_pretty(&json!([{
            "language": "Rust",
            "library": "jsonwebtoken",
            "version": "9.3.0",
            "results": m
        }]))
        .unwrap()
    );
}
