//! TrustDNA: a signed compatibility passport for one built APK.
//!
//! The passport records measured facts and attached evidence. It keeps seven evidence
//! categories separate and never folds them into a score. The APK hash is bound by an external
//! signed document (the passport), not by anything embedded in the APK, so nothing hashes itself.
//!
//! What a passport can and cannot establish:
//! - It proves which APK bytes it describes, who signed the description, and that the listed
//!   facts matched the APK when verified.
//! - It does not prove the application behaves correctly. Attached evidence files are hashed
//!   but their contents are not interpreted here.

pub mod apk;
pub mod render;

use crate::repair::registry::model::{
    canonical_json, hex_decode, hex_encode, key_id, parse_verifying_key, sha256_hex, Signature, ALGORITHM,
};
use crate::repair::registry::Registry;
use apk::ApkFacts;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA: &str = "e2a.passport/v1";
pub const MANIFEST_SCHEMA: &str = "e2a.passport.manifest/v1";

/// Evidence categories, kept separate on purpose.
pub const CATEGORIES: [&str; 7] = [
    "static-dependency-coverage",
    "startup-viability",
    "core-api-conformance",
    "functional-workflow",
    "native-capability",
    "security-policy",
    "device-performance",
];

const MAX_EVIDENCE_BYTES: u64 = 64 * 1024 * 1024;
const MIN_SDK: u32 = 26;
const TARGET_SDK: u32 = 34;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceItem {
    /// `attached-file` (hashed, not interpreted), `computed` (derived from the input or APK), or `fact`.
    pub kind: String,
    pub name: String,
    pub summary: String,
    pub sha256: Option<String>,
    pub bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InputFacts {
    pub file_name: String,
    /// SHA-256 of the file, or of a sorted path+hash listing for a directory.
    pub sha256: String,
    pub hash_scope: String,
    pub app_name: String,
    pub app_version: String,
    pub coverage_numerator: u32,
    pub coverage_denominator: u32,
    pub startup_viability: String,
    pub blocking_reasons: Vec<String>,
    pub unsupported: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistryLink {
    pub specifier: String,
    pub entry: Option<String>,
    pub evidence_class: Option<String>,
    pub approvals: u32,
    pub signer: Option<String>,
    pub currently_verifies: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BuildConfig {
    pub min_sdk: u32,
    pub target_sdk: u32,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignerInfo {
    pub key_id: String,
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Passport {
    pub schema: String,
    /// Seconds since the Unix epoch when the passport was generated. This is not the conversion time.
    pub generated_at: u64,
    pub tool_version: String,
    pub host: String,
    pub apk: ApkFacts,
    pub build_configuration: BuildConfig,
    pub input: Option<InputFacts>,
    pub evidence: BTreeMap<String, Vec<EvidenceItem>>,
    pub registry_links: Vec<RegistryLink>,
    pub known_limitations: Vec<String>,
    pub not_assessed: Vec<String>,
    pub signer: Option<SignerInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

impl Passport {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        let v = serde_json::to_value(&unsigned).map_err(|e| e.to_string())?;
        Ok(canonical_json(&v).into_bytes())
    }

    pub fn sign(&mut self, key: &SigningKey) -> Result<(), String> {
        let vk = key.verifying_key();
        self.signer = Some(SignerInfo { key_id: key_id(&vk), public_key: hex_encode(vk.as_bytes()) });
        self.signature = None;
        let bytes = self.signing_bytes()?;
        self.signature = Some(Signature {
            algorithm: ALGORITHM.into(),
            key_id: key_id(&vk),
            value: hex_encode(&key.sign(&bytes).to_bytes()),
        });
        Ok(())
    }

    /// Check the signature against the key embedded in the passport. Whether that key is trusted
    /// is a separate decision.
    pub fn verify_signature(&self) -> Result<VerifyingKey, String> {
        let signer = self.signer.as_ref().ok_or("passport has no signer")?;
        let sig = self.signature.as_ref().ok_or("passport is unsigned")?;
        if sig.algorithm != ALGORITHM {
            return Err(format!("unsupported algorithm '{}'", sig.algorithm));
        }
        let key = parse_verifying_key(&signer.public_key)?;
        if key_id(&key) != signer.key_id || sig.key_id != signer.key_id {
            return Err("signer key id does not match the embedded public key".into());
        }
        let raw = hex_decode(&sig.value).ok_or("signature is not valid hex")?;
        let arr: [u8; 64] = raw.try_into().map_err(|_| "signature must be 64 bytes")?;
        key.verify(&self.signing_bytes()?, &ed25519_dalek::Signature::from_bytes(&arr))
            .map_err(|_| "signature does not match the passport contents".to_string())?;
        Ok(key)
    }

    pub fn hash(&self) -> Result<String, String> {
        let v = serde_json::to_value(self).map_err(|e| e.to_string())?;
        Ok(sha256_hex(canonical_json(&v).as_bytes()))
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey, String> {
    crate::repair::registry::load_key_file(path)
}

fn hash_tree(dir: &Path) -> Result<String, String> {
    let mut lines = Vec::new();
    for e in walkdir::WalkDir::new(dir).follow_links(false).sort_by_file_name() {
        let e = e.map_err(|e| e.to_string())?;
        if e.file_type().is_file() {
            let rel = e.path().strip_prefix(dir).unwrap_or(e.path()).to_string_lossy().replace('\\', "/");
            let (h, _) = apk::hash_file(e.path())?;
            lines.push(format!("{rel}\t{h}"));
        }
    }
    Ok(sha256_hex(lines.join("\n").as_bytes()))
}

fn input_facts(input: &Path) -> Result<InputFacts, String> {
    use asar_core::{stage_input, CapabilityStatus, StartupViability};
    let stage = std::env::temp_dir().join(format!(
        "e2a-passport-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(1)
    ));
    let staged = stage_input(input, &stage).map_err(|e| format!("Stage error: {e}"))?;
    let c = &staged.manifest.compatibility;
    let (sha, scope) = if input.is_dir() {
        (hash_tree(input)?, "sorted listing of relative paths and file SHA-256 values")
    } else {
        (apk::hash_file(input)?.0, "file bytes")
    };
    let unsupported: Vec<String> = c
        .items
        .iter()
        .filter(|i| i.status == CapabilityStatus::Unsupported)
        .map(|i| format!("{} ({}): {}", i.name, i.category, i.note))
        .collect();
    let facts = InputFacts {
        file_name: input.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        sha256: sha,
        hash_scope: scope.into(),
        app_name: staged.manifest.product_name.clone(),
        app_version: staged.manifest.version.clone(),
        coverage_numerator: (c.supported_count + c.adapter_count) as u32,
        coverage_denominator: (c.supported_count + c.adapter_count + c.unsupported_count) as u32,
        startup_viability: match c.startup_viability {
            StartupViability::Ready => "READY",
            StartupViability::NeedsReview => "NEEDS_REVIEW",
            StartupViability::Blocked => "BLOCKED",
        }
        .into(),
        blocking_reasons: c.blocking_reasons.clone(),
        unsupported,
    };
    let _ = fs::remove_dir_all(&stage);
    Ok(facts)
}

pub struct GenerateOptions {
    pub apk: PathBuf,
    pub output_dir: PathBuf,
    pub input: Option<PathBuf>,
    pub registry: Option<PathBuf>,
    pub key: Option<PathBuf>,
    /// `(category, file)` pairs. The file is hashed. Its contents are not interpreted.
    pub evidence: Vec<(String, PathBuf)>,
}

pub fn parse_evidence_arg(raw: &str) -> Result<(String, PathBuf), String> {
    let (cat, path) = raw.split_once('=').ok_or_else(|| format!("--evidence '{raw}' must look like category=path"))?;
    if !CATEGORIES.contains(&cat) {
        return Err(format!("unknown evidence category '{cat}'. Use one of: {}", CATEGORIES.join(", ")));
    }
    Ok((cat.to_string(), PathBuf::from(path)))
}

pub fn build_passport(opts: &GenerateOptions) -> Result<Passport, String> {
    let facts = apk::inspect(&opts.apk)?;
    let mut evidence: BTreeMap<String, Vec<EvidenceItem>> = CATEGORIES.iter().map(|c| (c.to_string(), vec![])).collect();
    let mut limitations = vec![
        "A passport describes one build and the evidence attached to it. A passing test suite does not prove correct behavior for every execution.".to_string(),
        "Compatibility is not summarized as a score. Read each evidence category separately.".to_string(),
    ];
    let mut not_assessed = vec![
        "Reproducible build: run `electron2apk passport reproduce <input>` to repeat and compare two independent builds.".to_string(),
    ];
    if facts.apksigner_verified != Some(true) {
        not_assessed.push(
            "APK signature validity: apksigner was not run or did not validate this archive.".to_string(),
        );
    }

    let input = match &opts.input {
        Some(p) => {
            let f = input_facts(p)?;
            evidence.get_mut("static-dependency-coverage").unwrap().push(EvidenceItem {
                kind: "computed".into(),
                name: "dependency coverage".into(),
                summary: format!(
                    "{} of {} detected entries supported or adapter-provided ({}%). Static analysis only.",
                    f.coverage_numerator,
                    f.coverage_denominator,
                    if f.coverage_denominator == 0 { 0 } else { (f.coverage_numerator * 100 + f.coverage_denominator / 2) / f.coverage_denominator }
                ),
                sha256: Some(f.sha256.clone()),
                bytes: None,
            });
            evidence.get_mut("startup-viability").unwrap().push(EvidenceItem {
                kind: "computed".into(),
                name: "startup viability".into(),
                summary: format!(
                    "{}{}. This is a static estimate, not a launch.",
                    f.startup_viability,
                    if f.blocking_reasons.is_empty() { String::new() } else { format!(" ({})", f.blocking_reasons.join("; ")) }
                ),
                sha256: Some(f.sha256.clone()),
                bytes: None,
            });
            for u in &f.unsupported {
                limitations.push(format!("Unsupported at analysis time: {u}"));
            }
            Some(f)
        }
        None => {
            not_assessed.push("Input package: --input was not given, so the input hash, static coverage and startup viability are absent.".into());
            None
        }
    };

    let perm_summary = format!(
        "{} permission-like string(s) found: [{}]. Method: {}. Static facts only; no security policy test was run.",
        facts.permissions.len(),
        facts.permissions.join(", "),
        facts.permissions_method
    );
    evidence.get_mut("security-policy").unwrap().push(EvidenceItem {
        kind: "fact".into(),
        name: "requested permissions".into(),
        summary: perm_summary,
        sha256: None,
        bytes: None,
    });
    if let Some(ok) = facts.apksigner_verified {
        evidence.get_mut("security-policy").unwrap().push(EvidenceItem {
            kind: "fact".into(),
            name: "apksigner cryptographic check".into(),
            summary: format!(
                "{}: {}",
                if ok { "PASS" } else { "FAIL" },
                facts.apksigner_detail.as_deref().unwrap_or("checked")
            ),
            sha256: facts.signing_certificate.as_ref().map(|c| c.sha256.clone()),
            bytes: None,
        });
    }
    evidence.get_mut("security-policy").unwrap().push(EvidenceItem {
        kind: "fact".into(),
        name: "packaged IPC policy".into(),
        summary: match &facts.ipc_policy {
            Some(p) => format!("assets/app/e2a-ipc-policy.json present ({} bytes). Its enforcement was not tested here.", p.bytes),
            None => "no packaged IPC policy found".into(),
        },
        sha256: facts.ipc_policy.as_ref().map(|p| p.sha256.clone()),
        bytes: facts.ipc_policy.as_ref().map(|p| p.bytes),
    });

    for (cat, path) in &opts.evidence {
        let meta = fs::metadata(path).map_err(|e| format!("evidence {}: {e}", path.display()))?;
        if !meta.is_file() || meta.len() > MAX_EVIDENCE_BYTES {
            return Err(format!("evidence {} must be a file of at most {MAX_EVIDENCE_BYTES} bytes", path.display()));
        }
        let (h, n) = apk::hash_file(path)?;
        evidence.get_mut(cat).ok_or_else(|| format!("unknown evidence category '{cat}'"))?.push(EvidenceItem {
            kind: "attached-file".into(),
            name: path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            summary: "File hash only. The passport generator did not read or judge its contents.".into(),
            sha256: Some(h),
            bytes: Some(n),
        });
    }
    for cat in CATEGORIES {
        if evidence[cat].iter().all(|e| e.kind == "fact") && evidence[cat].is_empty() {
            not_assessed.push(format!("{cat}: no evidence provided."));
        }
    }

    let mut registry_links = Vec::new();
    if let Some(root) = &opts.registry {
        let reg = Registry::open(root)?;
        let all = reg.all_entries();
        for a in &facts.adapters {
            let hit = a.actual_sha256.as_deref().and_then(|h| all.iter().find(|e| e.source_sha256 == h));
            registry_links.push(match hit {
                Some(e) => {
                    let v = reg.verify(e);
                    if e.evidence.confidence() != crate::repair::registry::model::Confidence::DifferentialVerified {
                        limitations.push(format!(
                            "Adapter for '{}' has {} evidence in the registry; it was not compared against desktop behavior for every input.",
                            a.specifier,
                            e.evidence.confidence().label()
                        ));
                    }
                    RegistryLink {
                        specifier: a.specifier.clone(),
                        entry: Some(e.key()),
                        evidence_class: Some(e.evidence.confidence().label().to_string()),
                        approvals: e.approvals.len() as u32,
                        signer: e.signature.as_ref().map(|s| s.key_id.clone()),
                        currently_verifies: v.ok(),
                        note: if v.ok() { "registry entry verifies".into() } else { v.failures().join("; ") },
                    }
                }
                None => RegistryLink {
                    specifier: a.specifier.clone(),
                    entry: None,
                    evidence_class: None,
                    approvals: 0,
                    signer: None,
                    currently_verifies: false,
                    note: "adapter bytes are not in the supplied registry".into(),
                },
            });
        }
    } else if !facts.adapters.is_empty() {
        not_assessed.push("Adapter provenance: no --registry was given, so adapter approval records were not linked.".into());
    }
    for a in &facts.adapters {
        if !a.hash_verified {
            limitations.push(format!("Adapter '{}' inside the APK does not match its manifest hash.", a.specifier));
        }
    }
    if facts.signing_certificate.is_none() {
        limitations.push("No signing certificate could be read from the APK.".into());
    }
    if facts.permissions_method.contains("string-pool") {
        limitations.push("Permission list comes from a string-pool scan of the binary manifest. It may over- or under-report.".into());
    }
    not_assessed.push("Performance: no measured device performance is attached unless listed under device-performance.".into());

    Ok(Passport {
        schema: SCHEMA.into(),
        generated_at: now_secs(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        host: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        apk: facts,
        build_configuration: BuildConfig {
            min_sdk: MIN_SDK,
            target_sdk: TARGET_SDK,
            source: "electron2apk build constants (not read from the APK)".into(),
        },
        input,
        evidence,
        registry_links,
        known_limitations: limitations,
        not_assessed,
        signer: None,
        signature: None,
    })
}

fn resolve_key(opts: &GenerateOptions) -> Result<SigningKey, String> {
    if let Some(k) = &opts.key {
        return load_signing_key(k);
    }
    if let Some(r) = &opts.registry {
        return load_signing_key(&r.join("identity").join("signing.key"));
    }
    Err("No signing key. Pass --key <file> or --registry <dir> (its local identity signs the passport).".into())
}

pub fn cmd_generate(opts: &GenerateOptions) -> Result<(), String> {
    let key = resolve_key(opts)?;
    let mut p = build_passport(opts)?;
    p.sign(&key)?;
    fs::create_dir_all(&opts.output_dir).map_err(|e| e.to_string())?;
    let stem = opts.apk.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "app".into());
    let json_path = opts.output_dir.join(format!("{stem}.passport.json"));
    let write = |name: String, body: String| -> Result<PathBuf, String> {
        let path = opts.output_dir.join(name);
        fs::write(&path, body).map_err(|e| format!("Failed writing {}: {e}", path.display()))?;
        Ok(path)
    };
    fs::write(&json_path, serde_json::to_string_pretty(&p).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let md = write(format!("{stem}.passport.md"), render::markdown(&p))?;
    let html = write(format!("{stem}.passport.html"), render::html(&p))?;
    let cdx = write(format!("{stem}.cdx.json"), render::cyclonedx(&p)?)?;
    let manifest = write(format!("{stem}.manifest.json"), render::manifest(&p)?)?;
    let attestation = write(format!("{stem}.attestation.json"), render::attestation(&p)?)?;
    println!("Passport for {}", p.apk.file_name);
    println!("  apk sha256   : {}", p.apk.sha256);
    println!("  signer       : {}", p.signer.as_ref().map(|s| s.key_id.as_str()).unwrap_or("-"));
    println!("  passport     : {}", json_path.display());
    println!("  report       : {}  {}", md.display(), html.display());
    println!("  sbom         : {}", cdx.display());
    println!("  manifest     : {}", manifest.display());
    println!("  attestation  : {}", attestation.display());
    let provided = |c: &str| p.evidence[c].iter().filter(|e| e.kind != "fact").count();
    println!("  evidence (separate categories; items beyond static facts):");
    for c in CATEGORIES {
        println!("    {:<28} {}", c, provided(c));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------------------

#[derive(Debug)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

pub fn read_passport(path: &Path) -> Result<Passport, String> {
    let len = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.len();
    if len > 8 * 1024 * 1024 {
        return Err(format!("{} is larger than 8 MiB", path.display()));
    }
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("Invalid passport {}: {e}", path.display()))
}

pub fn trusted_keys_from(args: &[String], registry: Option<&Path>) -> Result<Vec<VerifyingKey>, String> {
    let mut keys = Vec::new();
    for a in args {
        let hex = if Path::new(a).is_file() { fs::read_to_string(a).map_err(|e| e.to_string())? } else { a.clone() };
        keys.push(parse_verifying_key(hex.trim())?);
    }
    if let Some(root) = registry {
        keys.extend(Registry::open(root)?.trusted_keys().into_values());
    }
    Ok(keys)
}

pub fn verify(apk_path: &Path, passport: &Passport, trusted: &[VerifyingKey]) -> Vec<Check> {
    let mut checks = Vec::new();
    let mut add = |name: &'static str, ok: bool, detail: String| checks.push(Check { name, ok, detail });
    add("schema", passport.schema == SCHEMA, format!("schema '{}'", passport.schema));
    match passport.verify_signature() {
        Ok(key) => {
            add("signature", true, format!("valid ed25519 signature by key {}", key_id(&key)));
            let is_trusted = trusted.iter().any(|t| t.as_bytes() == key.as_bytes());
            add(
                "signer-trusted",
                is_trusted,
                if is_trusted { "signer is in the trusted key set".into() } else { "signer is not in the trusted key set (pass --trusted-key or --registry)".into() },
            );
        }
        Err(e) => {
            add("signature", false, e);
            add("signer-trusted", false, "not evaluated: signature invalid".into());
        }
    }
    let actual_hash = apk::hash_file(apk_path);
    match &actual_hash {
        Ok((h, _)) => {
            let same = *h == passport.apk.sha256;
            add(
                "apk-hash",
                same,
                if same {
                    format!("sha256 {} matches", &h[..16])
                } else {
                    format!("APK is {}; passport describes {}", &h[..16], &passport.apk.sha256[..16.min(passport.apk.sha256.len())])
                },
            );
        }
        Err(e) => add("apk-hash", false, e.clone()),
    }
    let same_hash = matches!(&actual_hash, Ok((h, _)) if *h == passport.apk.sha256);
    match apk::inspect(apk_path) {
        Ok(actual) => {
            if same_hash {
                let mut a = actual.clone();
                let mut b = passport.apk.clone();
                a.file_name.clear();
                b.file_name.clear();
                add("recorded-facts", a == b, if a == b { "recorded APK facts match a fresh inspection".into() } else { "passport facts differ from the APK".into() });
            }
            let bad: Vec<&str> = actual.adapters.iter().filter(|x| !x.hash_verified).map(|x| x.specifier.as_str()).collect();
            add("adapter-integrity", bad.is_empty(), if bad.is_empty() { "every packaged adapter matches its manifest hash".into() } else { format!("mismatch: {}", bad.join(", ")) });
            if let Some(sig_ok) = actual.apksigner_verified {
                add(
                    "apksigner",
                    sig_ok,
                    actual.apksigner_detail.unwrap_or_else(|| if sig_ok { "apksigner verify passed".into() } else { "apksigner verify failed".into() }),
                );
            }
        }
        Err(e) => add("apk-readable", false, e),
    }
    checks
}

pub fn cmd_verify(apk: &Path, passport_path: &Path, trusted: &[VerifyingKey], allow_untrusted: bool) -> Result<(), String> {
    let p = read_passport(passport_path)?;
    let checks = verify(apk, &p, trusted);
    println!("passport verify {}", apk.display());
    let mut failed = false;
    for c in &checks {
        let waived = c.name == "signer-trusted" && allow_untrusted && !c.ok;
        failed |= !c.ok && !waived;
        println!("  [{}] {:<18} {}", if c.ok { "PASS" } else if waived { "WAIVED" } else { "FAIL" }, c.name, c.detail);
    }
    println!("  A passing verification binds this passport to these APK bytes and signer. It does not show the application behaves correctly.");
    if failed {
        Err("passport verification failed".into())
    } else {
        Ok(())
    }
}

pub fn cmd_inspect(passport_path: &Path) -> Result<(), String> {
    let p = read_passport(passport_path)?;
    print!("{}", render::text(&p));
    Ok(())
}

pub fn cmd_compare(a: &Path, b: &Path) -> Result<(), String> {
    let (pa, pb) = (read_passport(a)?, read_passport(b)?);
    let diffs = render::compare(&pa, &pb);
    println!("passport compare\n  A: {}\n  B: {}", a.display(), b.display());
    if diffs.is_empty() {
        println!("  No differences in the compared fields.");
    }
    for d in &diffs {
        println!("  - {d}");
    }
    Ok(())
}

pub fn cmd_export(passport_path: &Path, format: &str, output: Option<&Path>) -> Result<(), String> {
    let p = read_passport(passport_path)?;
    let body = match format {
        "md" | "markdown" => render::markdown(&p),
        "html" => render::html(&p),
        "cyclonedx" | "sbom" => render::cyclonedx(&p)?,
        "manifest" => render::manifest(&p)?,
        "attestation" => render::attestation(&p)?,
        "qr" => {
            let uri = render::qr_lookup_uri(&p)?;
            let code = qrcode::QrCode::new(uri.as_bytes()).map_err(|e| e.to_string())?;
            format!("{}\n{uri}\n", code.render::<qrcode::render::unicode::Dense1x2>().build())
        }
        other => return Err(format!("unknown format '{other}'. Use md, html, cyclonedx, manifest, attestation, or qr.")),
    };
    match output {
        Some(path) => {
            fs::write(path, body).map_err(|e| format!("Failed writing {}: {e}", path.display()))?;
            println!("Wrote {}", path.display());
        }
        None => print!("{body}"),
    }
    Ok(())
}

pub fn cmd_qr(passport_path: &Path) -> Result<(), String> {
    cmd_export(passport_path, "qr", None)
}

pub fn cmd_reproduce(input: &Path) -> Result<(), String> {
    let tc = crate::toolchain::Toolchain::discover()?;
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let apk_a = tmp.path().join("repro-a.apk");
    let apk_b = tmp.path().join("repro-b.apk");
    let make_opts = |out: PathBuf| crate::apk_builder::BuildOptions {
        input: input.to_path_buf(),
        output: out,
        package_id: Some("dev.electron2apk.repro".into()),
        app_name: Some("ReproCheck".into()),
        runtime_so: None,
        mobile_adapt: true,
        specialize: false,
        install: false,
        run: false,
        device: None,
        adapters: None,
        ipc_allow: None,
        touch: crate::touch::Features::default(),
        telemetry: false,
        signing_keystore: None,
        parity_report: None,
    };
    crate::apk_builder::build_apk(&tc, &make_opts(apk_a.clone()))?;
    crate::apk_builder::build_apk(&tc, &make_opts(apk_b.clone()))?;
    let fa = apk::inspect(&apk_a)?;
    let fb = apk::inspect(&apk_b)?;
    let rt_match = fa.runtime.as_ref().map(|r| &r.sha256) == fb.runtime.as_ref().map(|r| &r.sha256);
    let ipc_match = fa.ipc_policy == fb.ipc_policy;
    let perm_match = fa.permissions == fb.permissions;
    let entries_match = fa.entry_count == fb.entry_count;
    println!("passport reproduce {}", input.display());
    println!("  [{}] entry-count     {} vs {}", if entries_match { "PASS" } else { "DIFF" }, fa.entry_count, fb.entry_count);
    println!("  [{}] runtime-sha256  {}", if rt_match { "PASS" } else { "DIFF" }, fa.runtime.as_ref().map(|r| r.sha256.as_str()).unwrap_or("none"));
    println!("  [{}] ipc-policy      {}", if ipc_match { "PASS" } else { "DIFF" }, fa.ipc_policy.as_ref().map(|i| i.sha256.as_str()).unwrap_or("none"));
    println!("  [{}] permissions     [{}]", if perm_match { "PASS" } else { "DIFF" }, fa.permissions.join(", "));
    println!("  [INFO] whole-apk-sha  {} vs {} (APK zip/signature timestamps may differ across runs)", &fa.sha256[..16], &fb.sha256[..16]);
    if entries_match && rt_match && ipc_match && perm_match {
        Ok(())
    } else {
        Err("reproducibility check detected payload drift between consecutive builds".into())
    }
}

#[cfg(test)]
mod tests;
