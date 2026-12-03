//! Lazarus Registry manifest model, canonical JSON, and Ed25519 signing.
//!
//! Manifests are signed over a canonical form: object keys sorted recursively, compact
//! separators, integers only. The `signature` field is excluded from the signed bytes.
//! Cryptographic primitives come from `ed25519-dalek` and `sha2`; nothing is hand-rolled.

use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const ENTRY_SCHEMA: &str = "e2a.registry.entry/v1";
pub const STATE_SCHEMA: &str = "e2a.registry.state/v1";
pub const ALGORITHM: &str = "ed25519";

/// How much the recorded evidence supports reuse. None of these classes proves semantic
/// equivalence; `DifferentialVerified` only means the captured vectors matched a desktop reference.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    Unverified,
    ContractOnly,
    DifferentialVerified,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Unverified => "unverified",
            Confidence::ContractOnly => "contract-only",
            Confidence::DifferentialVerified => "differential-verified (captured vectors only)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    /// `differential` or `contract-only`.
    pub mode: String,
    pub passed: bool,
    pub vector_count: u32,
    pub passed_count: u32,
    /// Vectors other than the module-load check.
    pub behavioral_vector_count: u32,
    pub summary: String,
    pub reference_note: Option<String>,
}

impl Evidence {
    /// Derived from the evidence, never stored, so a manifest cannot claim a higher class.
    pub fn confidence(&self) -> Confidence {
        if !self.passed || self.vector_count == 0 || self.passed_count != self.vector_count {
            Confidence::Unverified
        } else if self.mode == "differential" && self.behavioral_vector_count > 0 {
            Confidence::DifferentialVerified
        } else {
            Confidence::ContractOnly
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Approval {
    /// Seconds since the Unix epoch, taken from the repair workspace record.
    pub approved_at: u64,
    pub sha256: String,
    /// Local account name that ran `repair approve`, when the environment exposes one.
    pub approver: Option<String>,
    pub via: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Security {
    /// `no-warnings` or `reviewed-warnings`. The policy gate also runs at verify time.
    pub classification: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub origin: String,
    pub tool_version: String,
    pub created_at: u64,
    pub attempts: u32,
    pub generator_invocations: u32,
    pub repair_millis: u64,
    pub source_application: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Dependency {
    /// Adapter id (module slug) this adapter requires.
    pub id: String,
    /// Semver requirement on that adapter's version.
    pub req: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Signature {
    pub algorithm: String,
    pub key_id: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub schema: String,
    /// Stable adapter identifier: the module slug.
    pub id: String,
    /// Original module specifier.
    pub module: String,
    /// Adapter version (semver).
    pub version: String,
    /// Semver requirement on the desktop module versions this adapter was tested for.
    pub module_versions: String,
    pub api_signatures: Vec<String>,
    pub source_sha256: String,
    /// Semver requirement on the electron2apk runtime version.
    pub runtime_req: String,
    pub required_capabilities: Vec<String>,
    pub min_android_api: u32,
    pub dependencies: Vec<Dependency>,
    pub evidence: Evidence,
    pub known_limitations: Vec<String>,
    pub approvals: Vec<Approval>,
    pub security: Security,
    pub provenance: Provenance,
    /// The vectors the adapter passed, kept so later runs can replay them.
    pub regression_vectors: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

impl Entry {
    pub fn key(&self) -> String {
        format!("{}@{}", self.id, self.version)
    }

    /// Canonical bytes covered by the signature (the manifest without its signature).
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        let value = serde_json::to_value(&unsigned).map_err(|e| e.to_string())?;
        Ok(canonical_json(&value).into_bytes())
    }

    pub fn sign(&mut self, key: &SigningKey) -> Result<(), String> {
        let bytes = self.signing_bytes()?;
        let sig = key.sign(&bytes);
        self.signature = Some(Signature {
            algorithm: ALGORITHM.into(),
            key_id: key_id(&key.verifying_key()),
            value: hex_encode(&sig.to_bytes()),
        });
        Ok(())
    }

    pub fn verify_signature(&self, key: &VerifyingKey) -> Result<(), String> {
        let sig = self.signature.as_ref().ok_or("manifest is unsigned")?;
        if sig.algorithm != ALGORITHM {
            return Err(format!("unsupported signature algorithm '{}'", sig.algorithm));
        }
        let raw = hex_decode(&sig.value).ok_or("signature is not valid hex")?;
        let arr: [u8; 64] = raw.try_into().map_err(|_| "signature must be 64 bytes")?;
        let parsed = EdSignature::from_bytes(&arr);
        key.verify(&self.signing_bytes()?, &parsed)
            .map_err(|_| "signature does not match the manifest".to_string())
    }
}

/// Registry-wide mutable state. Revocation lives here, outside the signed manifest, so it
/// can change without re-signing.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    pub schema: String,
    /// Adapter id to the highest version resolution may use. Set by rollback; cleared by a newer publish.
    pub ceiling: std::collections::BTreeMap<String, String>,
    pub revoked: std::collections::BTreeMap<String, Revocation>,
    pub quarantined: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Revocation {
    pub reason: String,
    pub at: u64,
}

pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn generate_key() -> Result<SigningKey, String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("system randomness unavailable: {e}"))?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn key_id(key: &VerifyingKey) -> String {
    sha256_hex(key.as_bytes())[..16].to_string()
}

pub fn parse_verifying_key(hex: &str) -> Result<VerifyingKey, String> {
    let raw = hex_decode(hex).ok_or("public key is not valid hex")?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| "public key must be 32 bytes")?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid public key: {e}"))
}

/// True for ids and versions that are safe to use as single path components.
pub fn is_safe_component(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub fn sample_entry() -> Entry {
        Entry {
            schema: ENTRY_SCHEMA.into(),
            id: "desktop-prefs".into(),
            module: "desktop-prefs".into(),
            version: "1.0.0".into(),
            module_versions: ">=1.0.0, <2.0.0".into(),
            api_signatures: vec!["read(\"theme\")".into()],
            source_sha256: sha256_hex(b"module.exports = {};"),
            runtime_req: ">=0.4.0, <0.5.0".into(),
            required_capabilities: vec![],
            min_android_api: 26,
            dependencies: vec![],
            evidence: Evidence {
                mode: "contract-only".into(),
                passed: true,
                vector_count: 2,
                passed_count: 2,
                behavioral_vector_count: 1,
                summary: "2/2 vectors passing (contract-only)".into(),
                reference_note: None,
            },
            known_limitations: vec![],
            approvals: vec![],
            security: Security { classification: "no-warnings".into(), warnings: vec![] },
            provenance: Provenance {
                origin: "builtin".into(),
                tool_version: "0.4.0".into(),
                created_at: 1,
                attempts: 1,
                generator_invocations: 1,
                repair_millis: 10,
                source_application: "fixture".into(),
            },
            regression_vectors: vec![json!({"id": "v1"})],
            signature: None,
        }
    }

    #[test]
    fn canonical_form_ignores_key_order_and_whitespace() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":{"y":[2,1],"x":"s"}}"#).unwrap();
        let b: Value = serde_json::from_str("{ \"a\" : {\"x\":\"s\", \"y\":[2,1]},\n \"b\":1 }").unwrap();
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(canonical_json(&a), r#"{"a":{"x":"s","y":[2,1]},"b":1}"#);
    }

    #[test]
    fn signature_round_trip_and_tamper_detection() {
        let sk = generate_key().unwrap();
        let mut e = sample_entry();
        e.sign(&sk).unwrap();
        assert!(e.verify_signature(&sk.verifying_key()).is_ok());

        // The signature survives a serialize/parse round trip.
        let reparsed: Entry = serde_json::from_str(&serde_json::to_string_pretty(&e).unwrap()).unwrap();
        assert!(reparsed.verify_signature(&sk.verifying_key()).is_ok());

        let mut tampered = e.clone();
        tampered.source_sha256 = sha256_hex(b"evil");
        assert!(tampered.verify_signature(&sk.verifying_key()).is_err());
        let mut widened = e.clone();
        widened.module_versions = "*".into();
        assert!(widened.verify_signature(&sk.verifying_key()).is_err());

        let other = generate_key().unwrap();
        assert!(e.verify_signature(&other.verifying_key()).is_err());
    }

    #[test]
    fn confidence_is_derived_and_never_overstated() {
        let mut ev = sample_entry().evidence;
        assert_eq!(ev.confidence(), Confidence::ContractOnly);
        ev.mode = "differential".into();
        assert_eq!(ev.confidence(), Confidence::DifferentialVerified);
        ev.behavioral_vector_count = 0;
        assert_eq!(ev.confidence(), Confidence::ContractOnly);
        ev.behavioral_vector_count = 1;
        ev.passed_count = 1;
        assert_eq!(ev.confidence(), Confidence::Unverified);
    }

    #[test]
    fn path_component_guard_rejects_traversal() {
        for bad in ["", ".", "..", "../x", "a/b", "a\\b", ".hidden"] {
            assert!(!is_safe_component(bad), "{bad}");
        }
        assert!(is_safe_component("desktop-prefs"));
        assert!(is_safe_component("1.2.3-beta.1+build"));
    }
}
