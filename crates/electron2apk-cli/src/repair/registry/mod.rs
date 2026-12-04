//! Lazarus Registry: a persistent, content-addressed, signed store of developer-approved
//! compatibility adapters that later conversions can reuse.
//!
//! Trust model, in brief:
//! - Entries are signed with a local Ed25519 key. Only keys in `trust/` are accepted.
//! - A module-name match never grants trust. Reuse needs a valid signature, an intact object
//!   hash, a passing policy gate, matching version/runtime/Android/capability constraints, and a
//!   fresh application-specific test run against the adapter ([`try_reuse`]).
//! - `contract-only` evidence stays labelled as such. Nothing here claims semantic equivalence.
//!
//! Layout under the registry root:
//! ```text
//! registry.json   state.json   history.jsonl
//! objects/<sha256>.js          entries/<id>/<version>.json
//! trust/<keyId>.pub            identity/signing.key   (local only, never synced)
//! quarantine/<id>/<file>.json
//! ```

pub mod model;

use super::generator::{policy_check, PolicyResult};
use super::harness::{HarnessOutput, TestReport, Vector};
use super::{
    load_state as load_repair_state, module_dir, now_secs, read_json, slugify, test_candidate,
    STATUS_APPROVED,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use model::*;
use semver::{Comparator, Op, Version, VersionReq};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const MAX_ENTRY_BYTES: u64 = 1024 * 1024;
const MAX_OBJECT_BYTES: u64 = 256 * 1024;
const MAX_DEP_DEPTH: usize = 8;

/// Capability names the runtime can be specialized with (`android-rt` Cargo features).
pub const RUNTIME_CAPABILITIES: [&str; 4] = ["pty", "sqlite", "keytar", "zlib"];

pub fn runtime_version() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("crate version is valid semver")
}

pub fn default_root() -> PathBuf {
    if let Ok(p) = std::env::var("E2A_REGISTRY") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    for var in ["USERPROFILE", "HOME"] {
        if let Ok(home) = std::env::var(var) {
            if !home.is_empty() {
                return PathBuf::from(home).join(".electron2apk").join("registry");
            }
        }
    }
    PathBuf::from(".e2a-registry")
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("Failed writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("Failed replacing {}: {e}", path.display()))
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let len = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.len();
    if len > max {
        return Err(format!("{} is {len} bytes; the limit is {max}", path.display()));
    }
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Heuristic detection of native-capability use from quoted module names in the source.
pub fn detect_capabilities(src: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for (needle, cap) in [
        ("keytar", "keytar"),
        ("better-sqlite3", "sqlite"),
        ("sqlite3", "sqlite"),
        ("node-pty", "pty"),
        ("zlib", "zlib"),
    ] {
        if src.contains(&format!("'{needle}'")) || src.contains(&format!("\"{needle}\"")) {
            out.insert(cap.to_string());
        }
    }
    out.into_iter().collect()
}

// ---------------------------------------------------------------------------------------
// Module version discovery
// ---------------------------------------------------------------------------------------

fn safe_specifier(spec: &str) -> bool {
    !spec.is_empty()
        && spec.len() <= 214
        && !spec.starts_with('/')
        && !spec.starts_with('.')
        && spec.split('/').all(|seg| !seg.is_empty() && seg != "..")
        && spec
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '/'))
}

/// Find the module version an application uses. Returns the version and where it came from.
/// `declared-range-minimum` is the lowest version a `package.json` range allows, an estimate
/// that is reported as such.
pub fn module_version_in_app(app_dir: &Path, module: &str) -> Option<(Version, &'static str)> {
    if !safe_specifier(module) {
        return None;
    }
    let installed = app_dir.join("node_modules").join(module).join("package.json");
    if let Ok(bytes) = read_bounded(&installed, MAX_ENTRY_BYTES) {
        if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
            if let Some(ver) = v.get("version").and_then(|x| x.as_str()).and_then(|s| Version::parse(s).ok()) {
                return Some((ver, "installed"));
            }
        }
    }
    let pkg: Value = serde_json::from_slice(&read_bounded(&app_dir.join("package.json"), MAX_ENTRY_BYTES).ok()?).ok()?;
    for section in ["dependencies", "optionalDependencies", "devDependencies"] {
        if let Some(range) = pkg.get(section).and_then(|d| d.get(module)).and_then(|r| r.as_str()) {
            if let Some(min) = min_version_of_range(range) {
                return Some((min, "declared-range-minimum"));
            }
        }
    }
    None
}

fn min_version_of_range(range: &str) -> Option<Version> {
    let req = VersionReq::parse(range.trim()).ok()?;
    req.comparators
        .iter()
        .filter(|c| matches!(c.op, Op::Exact | Op::Greater | Op::GreaterEq | Op::Tilde | Op::Caret | Op::Wildcard))
        .map(|c: &Comparator| Version::new(c.major, c.minor.unwrap_or(0), c.patch.unwrap_or(0)))
        .max()
}

// ---------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub key: String,
    pub checks: Vec<Check>,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|c| c.ok)
    }
    /// Integrity failures that justify quarantine, as opposed to policy-only failures such as revocation.
    pub fn integrity_failed(&self) -> bool {
        self.checks
            .iter()
            .any(|c| !c.ok && matches!(c.name, "schema" | "identifiers" | "signature" | "source-object" | "policy-gate"))
    }
    pub fn failures(&self) -> Vec<String> {
        self.checks.iter().filter(|c| !c.ok).map(|c| format!("{}: {}", c.name, c.detail)).collect()
    }
}

#[derive(Debug, Clone)]
pub struct ResolveContext {
    pub module_version: Option<Version>,
    pub module_version_source: Option<&'static str>,
    pub runtime: Version,
    pub android_api: u32,
    pub capabilities: BTreeSet<String>,
    pub allow_unknown_version: bool,
}

impl ResolveContext {
    pub fn new(android_api: u32, allow_unknown_version: bool) -> Self {
        Self {
            module_version: None,
            module_version_source: None,
            runtime: runtime_version(),
            android_api,
            capabilities: RUNTIME_CAPABILITIES.iter().map(|s| s.to_string()).collect(),
            allow_unknown_version,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub entry: Entry,
    /// Empty means eligible for an application-specific test run.
    pub rejections: Vec<String>,
}

impl Candidate {
    pub fn eligible(&self) -> bool {
        self.rejections.is_empty()
    }
}

pub struct PublishRequest<'a> {
    pub workspace: &'a Path,
    pub spec: &'a str,
    pub version: Option<String>,
    pub module_versions: String,
    pub min_android_api: u32,
    pub capabilities: Vec<String>,
    pub limitations: Vec<String>,
    pub dependencies: Vec<Dependency>,
}

#[derive(Debug)]
pub enum PublishOutcome {
    Published(Entry),
    /// An entry for this adapter with identical source bytes already exists.
    Duplicate(String),
}

#[derive(Debug, Default)]
pub struct SyncReport {
    pub imported: Vec<String>,
    pub duplicates: Vec<String>,
    pub quarantined: Vec<(String, String)>,
    pub revocations_applied: Vec<String>,
    pub revocations_skipped: Vec<String>,
}

// ---------------------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------------------

pub struct Registry {
    root: PathBuf,
}

impl Registry {
    pub fn init(root: &Path) -> Result<Self, String> {
        for d in ["objects", "entries", "trust", "identity", "quarantine"] {
            fs::create_dir_all(root.join(d)).map_err(|e| format!("Failed creating {}: {e}", root.join(d).display()))?;
        }
        let reg = Registry { root: root.to_path_buf() };
        if !root.join("registry.json").is_file() {
            write_atomic(
                &root.join("registry.json"),
                serde_json::to_string_pretty(&json!({ "schema": "e2a.registry/v1" })).unwrap().as_bytes(),
            )?;
        }
        if !reg.key_path().is_file() {
            let key = generate_key()?;
            write_atomic(&reg.key_path(), hex_encode(&key.to_bytes()).as_bytes())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(reg.key_path(), fs::Permissions::from_mode(0o600));
            }
            let id = reg.trust_key(&hex_encode(key.verifying_key().as_bytes()))?;
            reg.log("init", "-", json!({ "keyId": id }))?;
        }
        if !root.join("state.json").is_file() {
            reg.save_state(&State { schema: STATE_SCHEMA.into(), ..Default::default() })?;
        }
        Ok(reg)
    }

    pub fn open(root: &Path) -> Result<Self, String> {
        if !root.join("registry.json").is_file() {
            return Err(format!(
                "No registry at {}. Run `electron2apk registry init` first.",
                root.display()
            ));
        }
        Ok(Registry { root: root.to_path_buf() })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn key_path(&self) -> PathBuf {
        self.root.join("identity").join("signing.key")
    }

    fn signing_key(&self) -> Result<SigningKey, String> {
        load_key_file(&self.key_path())
    }

    pub fn protect_key(&self, passphrase: &str) -> Result<String, String> {
        let key = self.signing_key()?;
        let env = encrypt_signing_key(&key, passphrase)?;
        let body = serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?;
        write_atomic(&self.key_path(), body.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(self.key_path(), fs::Permissions::from_mode(0o600));
        }
        let kid = key_id(&key.verifying_key());
        self.log("protect-key", "-", json!({ "keyId": kid, "schema": ENCRYPTED_KEY_SCHEMA }))?;
        Ok(kid)
    }

    pub fn delegate_key(&self, delegate_pub_hex: &str, scope: &str, valid_days: u64) -> Result<DelegationCert, String> {
        let delegator = self.signing_key()?;
        let delegate_vk = parse_verifying_key(delegate_pub_hex.trim())?;
        let now = now_secs();
        let mut cert = DelegationCert {
            schema: DELEGATION_SCHEMA.into(),
            delegator_key_id: key_id(&delegator.verifying_key()),
            delegator_public_key: hex_encode(delegator.verifying_key().as_bytes()),
            delegate_key_id: key_id(&delegate_vk),
            delegate_public_key: hex_encode(delegate_vk.as_bytes()),
            scope: scope.to_string(),
            created_at: now,
            expires_at: now.saturating_add(valid_days.max(1) * 86_400),
            signature: None,
        };
        cert.sign(&delegator)?;
        let path = self.root.join("trust").join(format!("{}.delegation.json", cert.delegate_key_id));
        write_atomic(&path, serde_json::to_string_pretty(&cert).map_err(|e| e.to_string())?.as_bytes())?;
        self.log("delegate", "-", json!({ "delegator": cert.delegator_key_id, "delegate": cert.delegate_key_id, "scope": scope }))?;
        Ok(cert)
    }

    pub fn rotate_key(&self, valid_days: u64) -> Result<(String, String), String> {
        let old_key = self.signing_key()?;
        let old_id = key_id(&old_key.verifying_key());
        let new_key = generate_key()?;
        let new_pub = hex_encode(new_key.verifying_key().as_bytes());
        let cert = self.delegate_key(&new_pub, "*", valid_days)?;
        let new_id = cert.delegate_key_id.clone();
        if let Ok(pass) = std::env::var("E2A_KEY_PASSPHRASE") {
            if !pass.is_empty() {
                let env = encrypt_signing_key(&new_key, &pass)?;
                write_atomic(&self.key_path(), serde_json::to_string_pretty(&env).map_err(|e| e.to_string())?.as_bytes())?;
            } else {
                write_atomic(&self.key_path(), hex_encode(&new_key.to_bytes()).as_bytes())?;
            }
        } else {
            write_atomic(&self.key_path(), hex_encode(&new_key.to_bytes()).as_bytes())?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(self.key_path(), fs::Permissions::from_mode(0o600));
        }
        self.trust_key(&new_pub)?;
        self.log("rotate-key", "-", json!({ "oldKeyId": old_id, "newKeyId": new_id }))?;
        Ok((old_id, new_id))
    }

    pub fn resolve_trusted_signer(&self, signer_id: &str, module_id: &str) -> Option<(VerifyingKey, String)> {
        let direct = self.trusted_keys();
        if let Some(vk) = direct.get(signer_id) {
            return Some((*vk, format!("trusted key {signer_id}")));
        }
        let cert_path = self.root.join("trust").join(format!("{signer_id}.delegation.json"));
        if let Ok(text) = fs::read_to_string(cert_path) {
            if let Ok(cert) = serde_json::from_str::<DelegationCert>(&text) {
                if let Some(root_vk) = direct.get(&cert.delegator_key_id) {
                    if let Ok(del_vk) = cert.verify(root_vk, now_secs(), module_id) {
                        return Some((del_vk, format!("delegated key {signer_id} via {}", cert.delegator_key_id)));
                    }
                }
            }
        }
        None
    }

    pub fn local_key_id(&self) -> Result<String, String> {
        Ok(key_id(&self.signing_key()?.verifying_key()))
    }

    /// Add a public key (hex, or a path to a `.pub` file) to the trust store. Returns its key id.
    pub fn trust_key(&self, key_hex_or_file: &str) -> Result<String, String> {
        let candidate = Path::new(key_hex_or_file);
        let hex = if candidate.is_file() {
            fs::read_to_string(candidate).map_err(|e| e.to_string())?
        } else {
            key_hex_or_file.to_string()
        };
        let key = parse_verifying_key(hex.trim())?;
        let id = key_id(&key);
        write_atomic(&self.root.join("trust").join(format!("{id}.pub")), hex_encode(key.as_bytes()).as_bytes())?;
        Ok(id)
    }

    pub fn trusted_keys(&self) -> BTreeMap<String, VerifyingKey> {
        let mut map = BTreeMap::new();
        if let Ok(rd) = fs::read_dir(self.root.join("trust")) {
            for f in rd.flatten() {
                if let Ok(text) = fs::read_to_string(f.path()) {
                    if let Ok(k) = parse_verifying_key(text.trim()) {
                        map.insert(key_id(&k), k);
                    }
                }
            }
        }
        map
    }

    pub fn state(&self) -> State {
        fs::read_to_string(self.root.join("state.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| State { schema: STATE_SCHEMA.into(), ..Default::default() })
    }

    fn save_state(&self, s: &State) -> Result<(), String> {
        write_atomic(
            &self.root.join("state.json"),
            serde_json::to_string_pretty(s).map_err(|e| e.to_string())?.as_bytes(),
        )
    }

    pub fn log(&self, event: &str, id: &str, detail: Value) -> Result<(), String> {
        let line = serde_json::to_string(&json!({ "at": now_secs(), "event": event, "id": id, "detail": detail }))
            .map_err(|e| e.to_string())?;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join("history.jsonl"))
            .map_err(|e| format!("Failed opening history: {e}"))?;
        writeln!(f, "{line}").map_err(|e| e.to_string())
    }

    pub fn history(&self) -> Vec<Value> {
        fs::read_to_string(self.root.join("history.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    fn entry_path(&self, id: &str, version: &str) -> Result<PathBuf, String> {
        if !is_safe_component(id) || !is_safe_component(version) {
            return Err(format!("unsafe adapter identifier '{id}@{version}'"));
        }
        Ok(self.root.join("entries").join(id).join(format!("{version}.json")))
    }

    fn object_path(&self, sha: &str) -> Result<PathBuf, String> {
        if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("invalid object hash".into());
        }
        Ok(self.root.join("objects").join(format!("{sha}.js")))
    }

    pub fn read_entry(&self, id: &str, version: &str) -> Result<Entry, String> {
        let path = self.entry_path(id, version)?;
        let bytes = read_bounded(&path, MAX_ENTRY_BYTES)?;
        serde_json::from_slice(&bytes).map_err(|e| format!("Invalid {}: {e}", path.display()))
    }

    /// Parse `id@version`, or resolve a bare id to its highest stored version.
    pub fn find(&self, target: &str) -> Result<Entry, String> {
        match target.split_once('@') {
            Some((id, ver)) => self.read_entry(id, ver),
            None => self
                .entries_for(target)
                .into_iter()
                .next()
                .ok_or_else(|| format!("No registry entry for '{target}'")),
        }
    }

    /// Every readable entry for an id, highest version first.
    pub fn entries_for(&self, id: &str) -> Vec<Entry> {
        let mut out: Vec<Entry> = Vec::new();
        if !is_safe_component(id) {
            return out;
        }
        if let Ok(rd) = fs::read_dir(self.root.join("entries").join(id)) {
            for f in rd.flatten() {
                if let Ok(bytes) = read_bounded(&f.path(), MAX_ENTRY_BYTES) {
                    if let Ok(e) = serde_json::from_slice::<Entry>(&bytes) {
                        if e.id == id && is_safe_component(&e.version) {
                            out.push(e);
                        }
                    }
                }
            }
        }
        out.sort_by(|a, b| version_of(b).cmp(&version_of(a)));
        out
    }

    pub fn all_entries(&self) -> Vec<Entry> {
        let mut out = Vec::new();
        if let Ok(rd) = fs::read_dir(self.root.join("entries")) {
            let mut ids: Vec<String> = rd.flatten().filter_map(|d| d.file_name().into_string().ok()).collect();
            ids.sort();
            for id in ids {
                out.extend(self.entries_for(&id));
            }
        }
        out
    }

    pub fn search(&self, query: &str) -> Vec<Entry> {
        let q = query.to_ascii_lowercase();
        self.all_entries()
            .into_iter()
            .filter(|e| {
                e.id.to_ascii_lowercase().contains(&q)
                    || e.module.to_ascii_lowercase().contains(&q)
                    || e.api_signatures.iter().any(|s| s.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    /// Adapter source bytes, checked against the manifest hash.
    pub fn load_source(&self, entry: &Entry) -> Result<String, String> {
        let bytes = read_bounded(&self.object_path(&entry.source_sha256)?, MAX_OBJECT_BYTES)?;
        if sha256_hex(&bytes) != entry.source_sha256 {
            return Err(format!("object for {} does not match its recorded SHA-256", entry.key()));
        }
        String::from_utf8(bytes).map_err(|_| "adapter source is not UTF-8".to_string())
    }

    // -------------------------------------------------------------------------------
    // publish
    // -------------------------------------------------------------------------------

    pub fn publish(&self, req: &PublishRequest) -> Result<PublishOutcome, String> {
        let state = load_repair_state(req.workspace)?;
        let m = state
            .modules
            .get(req.spec)
            .ok_or_else(|| format!("No repair record for '{}' in {}", req.spec, req.workspace.display()))?;
        if m.status != STATUS_APPROVED {
            return Err(format!(
                "'{}' is '{}'. Only adapters a developer approved can be published.",
                req.spec, m.status
            ));
        }
        let approved_hash = m.approved_sha256.clone().ok_or("approved adapter has no recorded SHA-256")?;
        let slug = slugify(req.spec);
        let source_bytes = fs::read(req.workspace.join("approved").join(format!("{slug}.js")))
            .map_err(|e| format!("Failed reading approved adapter: {e}"))?;
        if sha256_hex(&source_bytes) != approved_hash {
            return Err("approved adapter bytes no longer match the approved SHA-256; re-run `repair verify` and `approve`".into());
        }
        if source_bytes.len() as u64 > MAX_OBJECT_BYTES {
            return Err("adapter exceeds the registry object size limit".into());
        }
        let source = String::from_utf8(source_bytes.clone()).map_err(|_| "adapter source is not UTF-8")?;
        let policy: PolicyResult = policy_check(&source);
        if !policy.violations.is_empty() {
            return Err(format!("adapter fails the static policy gate: {}", policy.violations.join("; ")));
        }
        let mdir = module_dir(req.workspace, &slug);
        let report: TestReport = read_json(&mdir.join("report.json"))?;
        if !report.passed {
            return Err("the latest test report for this adapter did not pass".into());
        }
        let vectors: Vec<Vector> = read_json(&mdir.join("vectors.json"))?;
        VersionReq::parse(&req.module_versions)
            .map_err(|e| format!("invalid --module-versions '{}': {e}", req.module_versions))?;
        for d in &req.dependencies {
            VersionReq::parse(&d.req).map_err(|e| format!("invalid dependency requirement '{}': {e}", d.req))?;
            if !is_safe_component(&d.id) {
                return Err(format!("invalid dependency id '{}'", d.id));
            }
        }
        if !is_safe_component(&slug) {
            return Err(format!("module '{}' has no safe registry id", req.spec));
        }

        let existing = self.entries_for(&slug);
        if let Some(dup) = existing.iter().find(|e| e.source_sha256 == approved_hash) {
            self.log("publish-duplicate", &slug, json!({ "existing": dup.key() }))?;
            return Ok(PublishOutcome::Duplicate(dup.key()));
        }
        let version = match &req.version {
            Some(v) => {
                Version::parse(v).map_err(|e| format!("invalid --version '{v}': {e}"))?;
                if existing.iter().any(|e| &e.version == v) {
                    return Err(format!("{slug}@{v} already exists; published versions are immutable"));
                }
                v.clone()
            }
            None => match existing.first().map(version_of) {
                Some(top) => Version::new(top.major, top.minor, top.patch + 1).to_string(),
                None => "1.0.0".into(),
            },
        };

        let rt = runtime_version();
        let runtime_req = if rt.major == 0 { format!("^0.{}.0", rt.minor) } else { format!("^{}.0.0", rt.major) };
        let mut caps: BTreeSet<String> = detect_capabilities(&source).into_iter().collect();
        caps.extend(req.capabilities.iter().cloned());
        let behavioral = vectors.iter().filter(|v| v.op != "load").count() as u32;
        let passed_count = report.outcomes.iter().filter(|o| o.passed).count() as u32;
        let app_name = Path::new(&state.app)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".into());

        let mut entry = Entry {
            schema: ENTRY_SCHEMA.into(),
            id: slug.clone(),
            module: req.spec.to_string(),
            version: version.clone(),
            module_versions: req.module_versions.clone(),
            api_signatures: vectors.iter().map(|v| v.signature.clone()).collect(),
            source_sha256: approved_hash.clone(),
            runtime_req,
            required_capabilities: caps.into_iter().collect(),
            min_android_api: req.min_android_api,
            dependencies: req.dependencies.clone(),
            evidence: Evidence {
                mode: report.mode.label().into(),
                passed: report.passed,
                vector_count: report.outcomes.len() as u32,
                passed_count,
                behavioral_vector_count: behavioral,
                summary: report.summary(),
                reference_note: report.reference_note.clone(),
            },
            known_limitations: req.limitations.clone(),
            approvals: vec![Approval {
                approved_at: m.updated_at,
                sha256: approved_hash.clone(),
                approver: std::env::var("USERNAME").or_else(|_| std::env::var("USER")).ok(),
                via: "electron2apk repair approve".into(),
            }],
            security: Security {
                classification: if policy.warnings.is_empty() { "no-warnings" } else { "reviewed-warnings" }.into(),
                warnings: policy.warnings.clone(),
            },
            provenance: Provenance {
                origin: m.origin.clone().unwrap_or_else(|| "unknown".into()),
                tool_version: env!("CARGO_PKG_VERSION").into(),
                created_at: now_secs(),
                attempts: m.attempts,
                generator_invocations: m.generator_invocations,
                repair_millis: m.repair_millis,
                source_application: app_name,
            },
            regression_vectors: vectors.iter().map(|v| serde_json::to_value(v).unwrap_or(Value::Null)).collect(),
            signature: None,
        };
        if report.mode == super::harness::TestMode::ContractOnly {
            entry
                .known_limitations
                .push("Tested in contract-only mode: no desktop reference compared the behavior.".into());
        }
        entry.sign(&self.signing_key()?)?;

        let obj = self.object_path(&approved_hash)?;
        if !obj.is_file() {
            write_atomic(&obj, &source_bytes)?;
        }
        write_atomic(
            &self.entry_path(&slug, &version)?,
            serde_json::to_string_pretty(&entry).map_err(|e| e.to_string())?.as_bytes(),
        )?;
        let mut st = self.state();
        st.ceiling.remove(&slug);
        self.save_state(&st)?;
        self.log(
            "publish",
            &slug,
            json!({
                "version": version,
                "confidence": entry.evidence.confidence().label(),
                "attempts": entry.provenance.attempts,
                "generatorInvocations": entry.provenance.generator_invocations,
                "repairMillis": entry.provenance.repair_millis,
            }),
        )?;
        Ok(PublishOutcome::Published(entry))
    }

    // -------------------------------------------------------------------------------
    // verify
    // -------------------------------------------------------------------------------

    pub fn verify(&self, entry: &Entry) -> VerifyReport {
        let mut checks = Vec::new();
        let mut add = |name: &'static str, ok: bool, detail: String| checks.push(Check { name, ok, detail });

        add(
            "schema",
            entry.schema == ENTRY_SCHEMA,
            if entry.schema == ENTRY_SCHEMA { "ok".into() } else { format!("unsupported schema '{}'", entry.schema) },
        );
        let ids_ok = is_safe_component(&entry.id) && is_safe_component(&entry.version) && Version::parse(&entry.version).is_ok();
        add("identifiers", ids_ok, if ids_ok { "ok".into() } else { "id or version is not a safe semver identifier".into() });

        let (sig_ok, sig_detail) = match &entry.signature {
            None => (false, "manifest is unsigned".to_string()),
            Some(sig) => match self.resolve_trusted_signer(&sig.key_id, &entry.id) {
                None => (false, format!("signer key {} is not in the trust store", sig.key_id)),
                Some((k, label)) => match entry.verify_signature(&k) {
                    Ok(()) => (true, format!("valid ed25519 signature by {label}")),
                    Err(e) => (false, e),
                },
            },
        };
        add("signature", sig_ok, sig_detail);

        match self.load_source(entry) {
            Ok(src) => {
                add("source-object", true, format!("sha256 {} matches", &entry.source_sha256[..16]));
                let p = policy_check(&src);
                add(
                    "policy-gate",
                    p.violations.is_empty(),
                    if p.violations.is_empty() { "static policy gate passed".into() } else { p.violations.join("; ") },
                );
            }
            Err(e) => {
                add("source-object", false, e);
                add("policy-gate", false, "not run: source unavailable".into());
            }
        }

        let parse_issues: Vec<String> = [
            ("moduleVersions", &entry.module_versions),
            ("runtimeReq", &entry.runtime_req),
        ]
        .iter()
        .filter_map(|(n, r)| VersionReq::parse(r).err().map(|e| format!("{n}: {e}")))
        .chain(entry.dependencies.iter().filter_map(|d| VersionReq::parse(&d.req).err().map(|e| format!("dependency {}: {e}", d.id))))
        .collect();
        add(
            "constraints",
            parse_issues.is_empty(),
            if parse_issues.is_empty() { "ok".into() } else { parse_issues.join("; ") },
        );

        let ev = &entry.evidence;
        add(
            "evidence",
            ev.confidence() != Confidence::Unverified,
            format!("{} ({})", ev.confidence().label(), ev.summary),
        );
        let st = self.state();
        match st.revoked.get(&entry.key()) {
            Some(r) => add("revocation", false, format!("revoked: {}", r.reason)),
            None => add("revocation", true, "not revoked".into()),
        }
        VerifyReport { key: entry.key(), checks }
    }

    pub fn quarantine(&self, entry: &Entry, reason: &str) -> Result<(), String> {
        let from = self.entry_path(&entry.id, &entry.version)?;
        let dest_dir = self.root.join("quarantine").join(&entry.id);
        fs::create_dir_all(&dest_dir).map_err(|e| e.to_string())?;
        if from.is_file() {
            fs::rename(&from, dest_dir.join(format!("{}.json", entry.version))).map_err(|e| e.to_string())?;
        }
        let mut st = self.state();
        st.quarantined.insert(entry.key(), reason.to_string());
        self.save_state(&st)?;
        self.log("quarantine", &entry.id, json!({ "version": entry.version, "reason": reason }))
    }

    // -------------------------------------------------------------------------------
    // resolve
    // -------------------------------------------------------------------------------

    /// Rank every stored version for `module` (highest first) and record why each one is or is
    /// not eligible. Eligibility only permits an application-specific test run; it does not
    /// establish that the adapter is correct for this application.
    pub fn resolve(&self, module: &str, ctx: &ResolveContext) -> Vec<Candidate> {
        let id = slugify(module);
        self.entries_for(&id)
            .into_iter()
            .filter(|e| e.module == module)
            .map(|e| {
                let rejections = self.evaluate(&e, ctx, true, &mut vec![e.key()]);
                Candidate { entry: e, rejections }
            })
            .collect()
    }

    fn evaluate(&self, e: &Entry, ctx: &ResolveContext, check_module_version: bool, stack: &mut Vec<String>) -> Vec<String> {
        let mut why = Vec::new();
        let report = self.verify(e);
        why.extend(report.failures());
        let ver = version_of(e);
        if let Some(cap) = self.state().ceiling.get(&e.id).and_then(|c| Version::parse(c).ok()) {
            if ver > cap {
                why.push(format!("rolled back: resolution is capped at {}@{cap}", e.id));
            }
        }
        if check_module_version {
            match (&ctx.module_version, VersionReq::parse(&e.module_versions)) {
                (Some(v), Ok(req)) if !req.matches(v) => {
                    why.push(format!("module version {v} is outside the tested range '{}'", e.module_versions))
                }
                (None, _) if !ctx.allow_unknown_version => {
                    why.push("the application's module version is unknown (use --allow-unknown-version to override)".into())
                }
                _ => {}
            }
        }
        if let Ok(req) = VersionReq::parse(&e.runtime_req) {
            if !req.matches(&ctx.runtime) {
                why.push(format!("runtime {} is outside '{}'", ctx.runtime, e.runtime_req));
            }
        }
        if e.min_android_api > ctx.android_api {
            why.push(format!("needs Android API {} but the target is {}", e.min_android_api, ctx.android_api));
        }
        let missing: Vec<&String> = e.required_capabilities.iter().filter(|c| !ctx.capabilities.contains(*c)).collect();
        if !missing.is_empty() {
            why.push(format!("requires capabilities not available: {}", missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
        }
        for dep in &e.dependencies {
            if stack.len() >= MAX_DEP_DEPTH {
                why.push(format!("dependency chain deeper than {MAX_DEP_DEPTH}"));
                break;
            }
            let Ok(req) = VersionReq::parse(&dep.req) else { continue };
            let mut satisfied = false;
            let mut dep_notes = Vec::new();
            for cand in self.entries_for(&dep.id).into_iter().filter(|c| req.matches(&version_of(c))) {
                let key = cand.key();
                if stack.contains(&key) {
                    dep_notes.push(format!("{key} forms a dependency cycle"));
                    continue;
                }
                stack.push(key.clone());
                let sub = self.evaluate(&cand, ctx, false, stack);
                stack.pop();
                if sub.is_empty() {
                    satisfied = true;
                    break;
                }
                dep_notes.push(format!("{key}: {}", sub.join("; ")));
            }
            if !satisfied {
                why.push(format!(
                    "dependency {} {} is unavailable{}",
                    dep.id,
                    dep.req,
                    if dep_notes.is_empty() { String::new() } else { format!(" ({})", dep_notes.join(" | ")) }
                ));
            }
        }
        why
    }

    // -------------------------------------------------------------------------------
    // revoke / rollback
    // -------------------------------------------------------------------------------

    pub fn revoke(&self, target: &str, reason: &str) -> Result<String, String> {
        let entry = self.find(target)?;
        let mut st = self.state();
        st.revoked.insert(entry.key(), Revocation { reason: reason.to_string(), at: now_secs() });
        self.save_state(&st)?;
        self.log("revoke", &entry.id, json!({ "version": entry.version, "reason": reason }))?;
        Ok(entry.key())
    }

    /// Cap resolution at the next lower, non-revoked version of `id`.
    pub fn rollback(&self, id: &str) -> Result<String, String> {
        let st = self.state();
        let versions: Vec<Version> = self
            .entries_for(id)
            .iter()
            .filter(|e| !st.revoked.contains_key(&e.key()))
            .map(version_of)
            .collect();
        let current = st
            .ceiling
            .get(id)
            .and_then(|c| Version::parse(c).ok())
            .or_else(|| versions.first().cloned())
            .ok_or_else(|| format!("No usable versions of '{id}'"))?;
        let previous = versions
            .into_iter()
            .find(|v| *v < current)
            .ok_or_else(|| format!("'{id}' has no non-revoked version older than {current}"))?;
        let mut st = st;
        st.ceiling.insert(id.to_string(), previous.to_string());
        self.save_state(&st)?;
        self.log("rollback", id, json!({ "from": current.to_string(), "to": previous.to_string() }))?;
        Ok(format!("{id}@{previous}"))
    }

    // -------------------------------------------------------------------------------
    // sync (from another registry directory)
    // -------------------------------------------------------------------------------

    /// Import entries from another registry directory (a shared mount, a Git checkout, or an
    /// unpacked archive). Each entry must be signed by a key in the LOCAL trust store; the remote's
    /// own trust directory is ignored. Anything else goes to quarantine.
    pub fn sync_from(&self, remote: &Path, apply_revocations: bool) -> Result<SyncReport, String> {
        if !remote.join("registry.json").is_file() {
            return Err(format!("{} is not a registry (registry.json missing)", remote.display()));
        }
        let mut report = SyncReport::default();
        let remote_entries = remote.join("entries");
        let mut dirs: Vec<PathBuf> = fs::read_dir(&remote_entries)
            .map_err(|e| format!("Failed reading {}: {e}", remote_entries.display()))?
            .flatten()
            .map(|d| d.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs {
            let mut files: Vec<PathBuf> = fs::read_dir(&dir).map_err(|e| e.to_string())?.flatten().map(|f| f.path()).collect();
            files.sort();
            for file in files {
                let label = format!("{}/{}", dir.file_name().unwrap_or_default().to_string_lossy(), file.file_name().unwrap_or_default().to_string_lossy());
                let entry: Entry = match read_bounded(&file, MAX_ENTRY_BYTES).and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string())) {
                    Ok(e) => e,
                    Err(e) => {
                        report.quarantined.push((label, format!("unreadable manifest: {e}")));
                        continue;
                    }
                };
                let key = entry.key();
                if !is_safe_component(&entry.id) || !is_safe_component(&entry.version) {
                    report.quarantined.push((label, "unsafe identifier".into()));
                    continue;
                }
                let obj_bytes = match self.object_path(&entry.source_sha256).and_then(|_| {
                    read_bounded(&remote.join("objects").join(format!("{}.js", entry.source_sha256)), MAX_OBJECT_BYTES)
                }) {
                    Ok(b) if sha256_hex(&b) == entry.source_sha256 => b,
                    Ok(_) => {
                        self.quarantine_incoming(&entry, "remote object does not match its SHA-256", &mut report)?;
                        continue;
                    }
                    Err(e) => {
                        self.quarantine_incoming(&entry, &format!("remote object unavailable: {e}"), &mut report)?;
                        continue;
                    }
                };
                if let Some(local) = self.entries_for(&entry.id).into_iter().find(|l| l.version == entry.version) {
                    if local.source_sha256 == entry.source_sha256 {
                        report.duplicates.push(key);
                    } else {
                        self.quarantine_incoming(&entry, &format!("conflicts with the local {key}: different source bytes for the same version"), &mut report)?;
                    }
                    continue;
                }
                // Stage the object locally so verify() can check it, then decide.
                let obj_dest = self.object_path(&entry.source_sha256)?;
                let had_obj = obj_dest.is_file();
                if !had_obj {
                    write_atomic(&obj_dest, &obj_bytes)?;
                }
                let vr = self.verify(&entry);
                if vr.ok() {
                    write_atomic(
                        &self.entry_path(&entry.id, &entry.version)?,
                        serde_json::to_string_pretty(&entry).map_err(|e| e.to_string())?.as_bytes(),
                    )?;
                    self.log("sync-import", &entry.id, json!({ "version": entry.version, "signer": entry.signature.as_ref().map(|s| s.key_id.clone()) }))?;
                    report.imported.push(key);
                } else {
                    if !had_obj {
                        let _ = fs::remove_file(&obj_dest);
                    }
                    self.quarantine_incoming(&entry, &vr.failures().join("; "), &mut report)?;
                }
            }
        }
        if let Ok(text) = fs::read_to_string(remote.join("state.json")) {
            if let Ok(remote_state) = serde_json::from_str::<State>(&text) {
                let mut st = self.state();
                for (k, r) in remote_state.revoked {
                    if st.revoked.contains_key(&k) {
                        continue;
                    }
                    if apply_revocations {
                        st.revoked.insert(k.clone(), r);
                        report.revocations_applied.push(k);
                    } else {
                        report.revocations_skipped.push(k);
                    }
                }
                self.save_state(&st)?;
            }
        }
        self.log(
            "sync",
            "-",
            json!({ "imported": report.imported.len(), "quarantined": report.quarantined.len(), "duplicates": report.duplicates.len() }),
        )?;
        Ok(report)
    }

    pub fn export_bundle(&self) -> Result<Value, String> {
        use base64::Engine as _;
        let entries = self.all_entries();
        let mut objects = BTreeMap::new();
        for e in &entries {
            if let Ok(p) = self.object_path(&e.source_sha256) {
                if let Ok(bytes) = read_bounded(&p, MAX_OBJECT_BYTES) {
                    objects.insert(
                        e.source_sha256.clone(),
                        base64::engine::general_purpose::STANDARD.encode(bytes),
                    );
                }
            }
        }
        Ok(json!({
            "schema": "e2a.registry.bundle/v1",
            "entries": entries,
            "objects": objects,
            "state": self.state(),
        }))
    }

    pub fn sync_http(&self, url: &str, token: Option<&str>, apply_revocations: bool) -> Result<SyncReport, String> {
        use base64::Engine as _;
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::time::Duration;

        let rest = url.strip_prefix("http://").ok_or("HTTP sync URL must start with http://")?;
        let (host_port, path) = match rest.split_once('/') {
            Some((hp, p)) => (hp, format!("/{p}")),
            None => (rest, "/v1/bundle.json".to_string()),
        };
        let path = if path == "/" { "/v1/bundle.json".to_string() } else { path };
        let mut stream = TcpStream::connect(host_port).map_err(|e| format!("Failed connecting to {host_port}: {e}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(15))).ok();
        let auth_hdr = match token {
            Some(t) if !t.is_empty() => format!("Authorization: Bearer {t}\r\n"),
            _ => String::new(),
        };
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\n{auth_hdr}Connection: close\r\n\r\n"
        )
        .map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        stream.take(16 * 1024 * 1024).read_to_end(&mut resp).map_err(|e| e.to_string())?;
        let sep = resp.windows(4).position(|w| w == b"\r\n\r\n").ok_or("Malformed HTTP response")?;
        let head = String::from_utf8_lossy(&resp[..sep]);
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            let status = head.lines().next().unwrap_or("HTTP error");
            return Err(format!("Remote registry rejected sync: {status}"));
        }
        let bundle: Value = serde_json::from_slice(&resp[sep + 4..]).map_err(|e| format!("Invalid bundle JSON: {e}"))?;
        if bundle["schema"] != "e2a.registry.bundle/v1" {
            return Err("Unsupported remote registry bundle schema".into());
        }
        let stage = tempfile::tempdir().map_err(|e| e.to_string())?;
        fs::create_dir_all(stage.path().join("entries")).map_err(|e| e.to_string())?;
        fs::create_dir_all(stage.path().join("objects")).map_err(|e| e.to_string())?;
        fs::write(stage.path().join("registry.json"), br#"{"schema":"e2a.registry/v1"}"#).map_err(|e| e.to_string())?;
        if let Some(objs) = bundle["objects"].as_object() {
            for (sha, b64) in objs {
                if sha.len() == 64 && sha.chars().all(|c| c.is_ascii_hexdigit()) {
                    if let Some(s) = b64.as_str() {
                        if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(s) {
                            let _ = fs::write(stage.path().join("objects").join(format!("{sha}.js")), raw);
                        }
                    }
                }
            }
        }
        if let Some(entries) = bundle["entries"].as_array() {
            for item in entries {
                if let (Some(id), Some(ver)) = (item["id"].as_str(), item["version"].as_str()) {
                    if is_safe_component(id) && is_safe_component(ver) {
                        let d = stage.path().join("entries").join(id);
                        let _ = fs::create_dir_all(&d);
                        let _ = fs::write(d.join(format!("{ver}.json")), serde_json::to_vec_pretty(item).unwrap_or_default());
                    }
                }
            }
        }
        if bundle.get("state").is_some() {
            let _ = fs::write(stage.path().join("state.json"), serde_json::to_vec_pretty(&bundle["state"]).unwrap_or_default());
        }
        self.sync_from(stage.path(), apply_revocations)
    }

    fn quarantine_incoming(&self, entry: &Entry, reason: &str, report: &mut SyncReport) -> Result<(), String> {
        let tag = &sha256_hex(entry.source_sha256.as_bytes())[..8];
        let dir = self.root.join("quarantine").join(&entry.id);
        write_atomic(
            &dir.join(format!("{}.{tag}.json", entry.version)),
            serde_json::to_string_pretty(entry).map_err(|e| e.to_string())?.as_bytes(),
        )?;
        let mut st = self.state();
        st.quarantined.insert(format!("{}#{tag}", entry.key()), reason.to_string());
        self.save_state(&st)?;
        self.log("quarantine", &entry.id, json!({ "version": entry.version, "reason": reason, "incoming": true }))?;
        report.quarantined.push((entry.key(), reason.to_string()));
        Ok(())
    }
}

fn version_of(e: &Entry) -> Version {
    Version::parse(&e.version).unwrap_or_else(|_| Version::new(0, 0, 0))
}

// ---------------------------------------------------------------------------------------
// Reuse inside the repair loop
// ---------------------------------------------------------------------------------------

/// Registry settings carried through `repair run`.
pub struct RunRegistry {
    pub registry: Registry,
    pub app_dir: PathBuf,
    /// Product name from the application's manifest, used in history records.
    pub app_name: String,
    pub android_api: u32,
    pub allow_unknown_version: bool,
    pub auto_approve: bool,
}

pub struct Reuse {
    pub key: String,
    pub source: String,
    pub report: TestReport,
    pub policy: PolicyResult,
    pub confidence: Confidence,
}

/// Try registry adapters for one gap module, best version first. An adapter is returned only
/// after it passed registry verification AND this application's own vectors.
#[allow(clippy::too_many_arguments)]
pub fn try_reuse(
    rr: &RunRegistry,
    spec: &str,
    slug: &str,
    vectors: &[Vector],
    harness_path: &Path,
    reference: Option<&(HarnessOutput, HarnessOutput)>,
    reference_note: &str,
    work_dir: &Path,
) -> Option<Reuse> {
    let reg = &rr.registry;
    let mut ctx = ResolveContext::new(rr.android_api, rr.allow_unknown_version);
    if let Some((v, source)) = module_version_in_app(&rr.app_dir, spec) {
        ctx.module_version = Some(v);
        ctx.module_version_source = Some(source);
    }
    let candidates = reg.resolve(spec, &ctx);
    if candidates.is_empty() {
        println!("    registry  : no entries for '{spec}'");
        return None;
    }
    let eligible: Vec<&Candidate> = candidates.iter().filter(|c| c.eligible()).collect();
    println!("    registry  : {} entr{} for '{spec}', {} eligible", candidates.len(), if candidates.len() == 1 { "y" } else { "ies" }, eligible.len());
    for c in candidates.iter().filter(|c| !c.eligible()) {
        println!("      skipped {}: {}", c.entry.key(), c.rejections.join("; "));
    }
    for (i, c) in eligible.iter().enumerate() {
        let started = std::time::Instant::now();
        let Ok(source) = reg.load_source(&c.entry) else { continue };
        let (report, policy) = test_candidate(
            spec,
            slug,
            &source,
            vectors,
            harness_path,
            reference,
            reference_note,
            &work_dir.join(format!("registry-reuse-{i}")),
        );
        let millis = started.elapsed().as_millis() as u64;
        let key = c.entry.key();
        if report.passed {
            let _ = reg.log(
                "reuse",
                &c.entry.id,
                json!({
                    "entry": key,
                    "application": rr.app_name,
                    "applicationTestMillis": millis,
                    "testMode": report.mode.label(),
                    "recordedGeneratorInvocations": c.entry.provenance.generator_invocations,
                    "recordedRepairMillis": c.entry.provenance.repair_millis,
                    "recordedAttempts": c.entry.provenance.attempts,
                }),
            );
            println!("      reused {key} ({}, verified against this application in {millis} ms)", c.entry.evidence.confidence().label());
            return Some(Reuse { key, source, report, policy, confidence: c.entry.evidence.confidence() });
        }
        let _ = reg.log("reuse-rejected", &c.entry.id, json!({ "entry": key, "summary": report.summary() }));
        println!("      rejected {key}: failed this application's vectors ({})", report.summary());
    }
    None
}

// ---------------------------------------------------------------------------------------
// CLI rendering
// ---------------------------------------------------------------------------------------

pub fn print_entry_line(e: &Entry, st: &State) {
    let flag = if st.revoked.contains_key(&e.key()) { " [REVOKED]" } else { "" };
    println!(
        "  {:<36} module={:<24} tested-for={:<18} {}{}",
        e.key(),
        e.module,
        e.module_versions,
        e.evidence.confidence().label(),
        flag
    );
}

pub fn cmd_list(reg: &Registry, query: Option<&str>) -> Result<(), String> {
    let entries = match query {
        Some(q) => reg.search(q),
        None => reg.all_entries(),
    };
    let st = reg.state();
    if entries.is_empty() {
        println!("No matching registry entries in {}", reg.root().display());
        return Ok(());
    }
    println!("Registry {} ({} entr{})", reg.root().display(), entries.len(), if entries.len() == 1 { "y" } else { "ies" });
    for e in &entries {
        print_entry_line(e, &st);
    }
    Ok(())
}

pub fn cmd_verify(reg: &Registry, target: &str, quarantine: bool) -> Result<(), String> {
    let entry = reg.find(target)?;
    let report = reg.verify(&entry);
    println!("verify {}", report.key);
    for c in &report.checks {
        println!("  [{}] {:<14} {}", if c.ok { "PASS" } else { "FAIL" }, c.name, c.detail);
    }
    println!("  Evidence class: {}", entry.evidence.confidence().label());
    println!("  Note: a passing verification checks integrity and recorded evidence. It does not prove the adapter matches desktop behavior for every input.");
    if report.ok() {
        return Ok(());
    }
    if quarantine && report.integrity_failed() {
        reg.quarantine(&entry, &report.failures().join("; "))?;
        println!("  Moved {} to quarantine.", report.key);
    }
    Err(format!("{} failed verification", report.key))
}

pub fn cmd_stats(reg: &Registry) -> Result<(), String> {
    let entries = reg.all_entries();
    let st = reg.state();
    let mut by_conf: BTreeMap<&'static str, usize> = BTreeMap::new();
    for e in &entries {
        *by_conf.entry(e.evidence.confidence().label()).or_default() += 1;
    }
    let ids: BTreeSet<&str> = entries.iter().map(|e| e.id.as_str()).collect();
    println!("Registry {}", reg.root().display());
    println!("  entries     : {} across {} adapter(s)", entries.len(), ids.len());
    for (k, v) in &by_conf {
        println!("    {k}: {v}");
    }
    println!("  revoked     : {}", st.revoked.len());
    println!("  quarantined : {}", st.quarantined.len());
    println!("  rolled back : {}", st.ceiling.len());
    let history = reg.history();
    let count = |ev: &str| history.iter().filter(|h| h["event"] == ev).count();
    println!(
        "  events      : {} publish, {} reuse, {} reuse-rejected, {} sync",
        count("publish"),
        count("reuse"),
        count("reuse-rejected"),
        count("sync")
    );
    for h in history.iter().filter(|h| h["event"] == "reuse") {
        let d = &h["detail"];
        println!(
            "  reuse       : {} for {} - verified in {} ms; original repair recorded {} generator invocation(s), {} attempt(s), {} ms",
            d["entry"].as_str().unwrap_or("?"),
            d["application"].as_str().unwrap_or("?"),
            d["applicationTestMillis"],
            d["recordedGeneratorInvocations"],
            d["recordedAttempts"],
            d["recordedRepairMillis"]
        );
    }
    println!("  (values above come from this registry's history.jsonl; nothing is estimated)");
    Ok(())
}

/// Detect gaps by launching the application on the host runtime, then report resolution per module.
pub fn cmd_resolve(reg: &Registry, input: &Path, android_api: u32, allow_unknown: bool) -> Result<(), String> {
    use super::{group_by_module, temp_dir};
    use asar_core::stage_input;
    use electron2apk_rt::session::{run_app_session, Workload};
    let stage = temp_dir("registry-stage");
    let staged = stage_input(input, &stage).map_err(|e| format!("Stage error: {e}"))?;
    let work = temp_dir("registry-session");
    let session = run_app_session(&staged.app_dir, &staged.manifest.main_script, &work, None, &Workload::default())?;
    let _ = fs::remove_dir_all(&work);
    let grouped = group_by_module(&session.gaps);
    println!("Registry resolution for {} ({} unresolved module(s))", staged.manifest.product_name, grouped.len());
    for spec in grouped.keys() {
        let mut ctx = ResolveContext::new(android_api, allow_unknown);
        if let Some((v, src)) = module_version_in_app(&staged.app_dir, spec) {
            ctx.module_version = Some(v);
            ctx.module_version_source = Some(src);
        }
        println!(
            "  {spec} (version: {})",
            match (&ctx.module_version, ctx.module_version_source) {
                (Some(v), Some(s)) => format!("{v}, {s}"),
                _ => "unknown".into(),
            }
        );
        let candidates = reg.resolve(spec, &ctx);
        if candidates.is_empty() {
            println!("    no registry entry; `repair run` would generate a candidate");
        }
        for c in &candidates {
            if c.eligible() {
                println!("    ELIGIBLE {} [{}] (still requires a passing application-specific test run)", c.entry.key(), c.entry.evidence.confidence().label());
            } else {
                println!("    REJECTED {}: {}", c.entry.key(), c.rejections.join("; "));
            }
        }
    }
    let _ = fs::remove_dir_all(&stage);
    Ok(())
}

pub fn load_key_file(path: &Path) -> Result<SigningKey, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("Failed reading signing key {}: {e}", path.display()))?;
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        let env: EncryptedKeyEnvelope = serde_json::from_str(trimmed)
            .map_err(|e| format!("Invalid encrypted key {}: {e}", path.display()))?;
        let pass = std::env::var("E2A_KEY_PASSPHRASE")
            .map_err(|_| "Signing key is encrypted; set E2A_KEY_PASSPHRASE to unlock it".to_string())?;
        return decrypt_signing_key(&env, &pass);
    }
    let raw = hex_decode(trimmed).ok_or("signing key is not valid hex")?;
    let seed: [u8; 32] = raw.try_into().map_err(|_| "signing key must be 32 bytes of hex")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn serve_http_once_or_until(
    listener: std::net::TcpListener,
    reg: &Registry,
    expected_token: &str,
    max_requests: usize,
    timeout: std::time::Duration,
) -> Result<usize, String> {
    use std::io::{Read, Write};
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + timeout;
    let mut served = 0usize;
    let expected_header = format!("Bearer {expected_token}");
    while std::time::Instant::now() < deadline && served < max_requests {
        let mut stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(15));
                continue;
            }
            Err(e) => return Err(e.to_string()),
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
        let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
        let mut req = [0u8; 4096];
        let Ok(n) = stream.read(&mut req) else { continue; };
        if n == 0 {
            continue;
        }
        served += 1;
        let text = String::from_utf8_lossy(&req[..n]);
        let mut authed = false;
        for line in text.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("authorization") {
                    authed = ct_eq(v.trim().as_bytes(), expected_header.as_bytes());
                }
            }
        }
        if !authed {
            let body = b"{\"error\":\"unauthorized\"}";
            let _ = write!(
                stream,
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
            continue;
        }
        let payload = serde_json::to_vec(&reg.export_bundle()?).map_err(|e| e.to_string())?;
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        let _ = stream.write_all(&payload);
        let _ = stream.flush();
    }
    Ok(served)
}

#[cfg(test)]
mod tests;
