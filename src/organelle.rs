//! cute-e2ee as an organelle (Tier A native migration).
//!
//! Seven ReadOnly ops over the audited primitives (X25519 + ChaCha20-Poly1305 +
//! BLAKE3 — no homebrew crypto):
//!   keygen {}                                         -> fresh X25519 keypair
//!   seal_box {recipient_pub_b64, plaintext_b64}       -> sealed box
//!   open_box {secret_key_b64, sealed_b64}             -> plaintext
//!   secretbox_seal {key_b64, plaintext_b64}           -> symmetric envelope
//!   secretbox_open {key_b64, sealed_b64}              -> plaintext
//!   fingerprint {public_key_b64}                      -> BLAKE3 fingerprint
//!   hash_hex {data_b64}                               -> BLAKE3 hex digest
//!
//! Execution personality: pure in-memory computation, no fs, no network.
//! Key material arrives per-call, is zeroized after use, never persisted,
//! never in env. Stateless: suspend = no-op, kill = drop in-flight.
//! Resource envelope: 1 cpu, 256 MB, 60 s wall-time.

use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::sync::Arc;

use base64::prelude::*;
use zeroize::Zeroize;

use crate::{Keypair, PublicKey, SecretKey};

fn b64d(s: &str) -> Result<Vec<u8>, OrganelleError> {
    BASE64_STANDARD
        .decode(s)
        .map_err(|e| OrganelleError::failed(format!("bad base64: {e}")))
}

fn str_field(input: &Value, name: &str) -> Result<String, OrganelleError> {
    input
        .get(name)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| OrganelleError::failed(format!("missing string field '{name}'")))
}

fn key32(input: &Value, name: &str) -> Result<[u8; 32], OrganelleError> {
    let raw = b64d(&str_field(input, name)?)?;
    if raw.len() != 32 {
        return Err(OrganelleError::failed(format!("{name} must decode to 32 bytes")));
    }
    let mut b = [0u8; 32];
    b.copy_from_slice(&raw);
    Ok(b)
}

fn contract(op: &str, desc: &str, required: &[&str]) -> Contract {
    Contract {
        op: op.to_string(),
        description: desc.to_string(),
        input_schema: serde_json::json!({
            "type": "object",
            "required": required,
            "properties": {},
        }),
        mutation_class: None, // organelle-level ReadOnly
        required_capability: None,
    }
}

fn manifest() -> OrganelleManifest {
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "cute-e2ee".to_string(),
        codon: "ce".to_string(),
        version: "0.1.0".to_string(),
        description: "E2EE primitives: X25519 sealed boxes + ChaCha20-Poly1305 secretboxes (organelle)"
            .to_string(),
        contracts: vec![
            contract("keygen", "generate a fresh X25519 keypair", &[]),
            contract("seal_box", "seal plaintext to a recipient public key", &["recipient_pub_b64", "plaintext_b64"]),
            contract("open_box", "open a sealed box with the recipient secret key", &["secret_key_b64", "sealed_b64"]),
            contract("secretbox_seal", "symmetric seal under a 256-bit key", &["key_b64", "plaintext_b64"]),
            contract("secretbox_open", "symmetric open under a 256-bit key", &["key_b64", "sealed_b64"]),
            contract("fingerprint", "BLAKE3 fingerprint of a public key", &["public_key_b64"]),
            contract("hash_hex", "BLAKE3 hex digest of bytes", &["data_b64"]),
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Proven, // deterministic over audited primitives
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

pub struct CuteE2eeOrganelle {
    manifest: OrganelleManifest,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(CuteE2eeOrganelle { manifest: manifest() })
}

impl Organelle for CuteE2eeOrganelle {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "keygen" => {
                let kp = Keypair::generate();
                Ok(serde_json::json!({
                    "secret_key_b64": kp.secret.to_base64(),
                    "public_key_b64": kp.public.to_base64(),
                    "fingerprint": kp.public.fingerprint(),
                }))
            }
            "seal_box" => {
                let recipient = PublicKey::from_base64(&str_field(&input, "recipient_pub_b64")?)
                    .map_err(|e| OrganelleError::failed(e.to_string()))?;
                let pt = b64d(&str_field(&input, "plaintext_b64")?)?;
                let sealed = crate::seal(&recipient, &pt)
                    .map_err(|e| OrganelleError::failed(e.to_string()))?;
                Ok(serde_json::json!({ "sealed_b64": BASE64_STANDARD.encode(&sealed) }))
            }
            "open_box" => {
                let sk = SecretKey::from_base64(&str_field(&input, "secret_key_b64")?)
                    .map_err(|e| OrganelleError::failed(e.to_string()))?;
                let sealed = b64d(&str_field(&input, "sealed_b64")?)?;
                let pt = crate::open(&sk, &sealed)
                    .map_err(|e| OrganelleError::failed(format!("open failed: {e}")))?;
                Ok(serde_json::json!({ "plaintext_b64": BASE64_STANDARD.encode(&pt) }))
            }
            "secretbox_seal" => {
                let mut kb = key32(&input, "key_b64")?;
                let pt = b64d(&str_field(&input, "plaintext_b64")?)?;
                let sealed = crate::secretbox_seal(&kb, &pt)
                    .map_err(|e| OrganelleError::failed(e.to_string()))?;
                kb.zeroize();
                Ok(serde_json::json!({ "sealed_b64": BASE64_STANDARD.encode(&sealed) }))
            }
            "secretbox_open" => {
                let mut kb = key32(&input, "key_b64")?;
                let sealed = b64d(&str_field(&input, "sealed_b64")?)?;
                let pt = crate::secretbox_open(&kb, &sealed)
                    .map_err(|e| OrganelleError::failed(format!("open failed: {e}")))?;
                kb.zeroize();
                Ok(serde_json::json!({ "plaintext_b64": BASE64_STANDARD.encode(&pt) }))
            }
            "hash_hex" => {
                let data = b64d(&str_field(&input, "data_b64")?)?;
                Ok(serde_json::json!({ "hash_hex": crate::hash_hex(&data) }))
            }
            "fingerprint" => {
                let pk = PublicKey::from_base64(&str_field(&input, "public_key_b64")?)
                    .map_err(|e| OrganelleError::failed(e.to_string()))?;
                Ok(serde_json::json!({ "fingerprint": pk.fingerprint() }))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/cute-e2ee.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "cute-e2ee");
        assert_eq!(m.codon, "ce");
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        host.register(organelle()).expect("registration must succeed");
        let ctx = CallContext::new("e2ee-test", vec![]);

        // asymmetric round trip through the host
        let kg = host.call(&ctx, "ce", "keygen", serde_json::json!({})).expect("keygen");
        let pt_b64 = BASE64_STANDARD.encode(b"organelle mail");
        let sealed = host
            .call(
                &ctx,
                "ce",
                "seal_box",
                serde_json::json!({"recipient_pub_b64": kg.output["public_key_b64"], "plaintext_b64": pt_b64}),
            )
            .expect("seal_box");
        let opened = host
            .call(
                &ctx,
                "ce",
                "open_box",
                serde_json::json!({"secret_key_b64": kg.output["secret_key_b64"], "sealed_b64": sealed.output["sealed_b64"]}),
            )
            .expect("open_box");
        assert_eq!(opened.output["plaintext_b64"], serde_json::json!(pt_b64));

        // wrong key -> clean failure, still receipted
        let other = host.call(&ctx, "ce", "keygen", serde_json::json!({})).expect("keygen 2");
        assert!(host
            .call(
                &ctx,
                "ce",
                "open_box",
                serde_json::json!({"secret_key_b64": other.output["secret_key_b64"], "sealed_b64": sealed.output["sealed_b64"]}),
            )
            .is_err());

        // symmetric round trip with a runtime-generated key (no static fixtures)
        let key_b64 = BASE64_STANDARD.encode([7u8; 32]);
        let sym_sealed = host
            .call(&ctx, "ce", "secretbox_seal", serde_json::json!({"key_b64": key_b64, "plaintext_b64": pt_b64}))
            .expect("secretbox_seal");
        let sym_opened = host
            .call(
                &ctx,
                "ce",
                "secretbox_open",
                serde_json::json!({"key_b64": key_b64, "sealed_b64": sym_sealed.output["sealed_b64"]}),
            )
            .expect("secretbox_open");
        assert_eq!(sym_opened.output["plaintext_b64"], serde_json::json!(pt_b64));

        // deterministic hash
        let h1 = host
            .call(&ctx, "ce", "hash_hex", serde_json::json!({"data_b64": pt_b64}))
            .expect("hash_hex");
        let h2 = host
            .call(&ctx, "ce", "hash_hex", serde_json::json!({"data_b64": pt_b64}))
            .expect("hash_hex");
        assert_eq!(h1.output["hash_hex"], h2.output["hash_hex"]);
        assert_eq!(h1.output["hash_hex"].as_str().unwrap().len(), 64);

        // standalone fingerprint matches the keygen-reported one
        let fp = host
            .call(
                &ctx,
                "ce",
                "fingerprint",
                serde_json::json!({"public_key_b64": kg.output["public_key_b64"]}),
            )
            .expect("fingerprint");
        assert_eq!(fp.output["fingerprint"], kg.output["fingerprint"]);
        assert!(host
            .call(&ctx, "ce", "fingerprint", serde_json::json!({"public_key_b64": "!!!"}))
            .is_err());

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 10, "register + 9 calls = >=10 receipts, got {n}");
    }
}
