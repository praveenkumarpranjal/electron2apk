//! Registry tests. Fixtures run the real repair loop in contract-only mode (no desktop
//! reference is available for the synthetic `desktop-prefs` module), so every entry here is
//! `contract-only` and the tests assert that it is never promoted or auto-approved.

use super::*;
use crate::repair::generator::Generator;
use crate::repair::{cmd_approve, cmd_run, load_state, RunOptions, STATUS_AWAITING};
use std::collections::BTreeSet;

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn make_app(root: &Path, name: &str, dep_range: &str, body: &str) -> PathBuf {
    let app = root.join(name);
    write(
        &app.join("package.json"),
        &format!(
            r#"{{"name":"{name}","version":"1.0.0","main":"main.js","dependencies":{{"desktop-prefs":"{dep_range}"}}}}"#
        ),
    );
    write(
        &app.join("main.js"),
        &format!("const {{ ipcMain }} = require('electron');\nconst prefs = require('desktop-prefs');\n{body}\nipcMain.handle('ping', async () => ({{ ok: true }}));\n"),
    );
    write(&app.join("index.html"), "<html></html>");
    app
}

fn run_repair(app: &Path, ws: &Path, registry: Option<&Path>, auto_approve: bool) {
    cmd_run(&RunOptions {
        input: app.to_path_buf(),
        workspace: ws.to_path_buf(),
        gaps_files: vec![],
        workload: None,
        generator: Generator::Builtin,
        reference_bin: Some("e2a-nonexistent-reference-runtime".into()),
        reference_dir: Some(app.to_path_buf()),
        max_attempts: 2,
        modules: vec![],
        no_prompt: true,
        force: false,
        registry: registry.map(|p| p.to_path_buf()),
        registry_auto_approve: auto_approve,
        registry_android_api: 26,
        registry_allow_unknown_version: false,
    })
    .unwrap();
}

struct Fixture {
    tmp: tempfile::TempDir,
    reg: Registry,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let reg = Registry::init(&tmp.path().join("registry")).unwrap();
        Fixture { tmp, reg }
    }

    fn root(&self) -> PathBuf {
        self.tmp.path().join("registry")
    }

    /// Repair an app (no registry), approve its adapter, and return the workspace.
    fn approved_workspace(&self, name: &str, body: &str) -> PathBuf {
        let app = make_app(self.tmp.path(), name, "^1.2.0", body);
        let ws = self.tmp.path().join(format!("ws-{name}"));
        run_repair(&app, &ws, None, false);
        cmd_approve(&ws, "desktop-prefs").unwrap();
        ws
    }

    fn publish(&self, ws: &Path, version: Option<&str>, caps: &[&str]) -> Result<PublishOutcome, String> {
        self.reg.publish(&PublishRequest {
            workspace: ws,
            spec: "desktop-prefs",
            version: version.map(String::from),
            module_versions: ">=1.0.0, <2.0.0".into(),
            min_android_api: 26,
            capabilities: caps.iter().map(|s| s.to_string()).collect(),
            limitations: vec![],
            dependencies: vec![],
        })
    }

    fn ctx(&self, module_version: &str) -> ResolveContext {
        let mut c = ResolveContext::new(26, false);
        c.module_version = Some(Version::parse(module_version).unwrap());
        c
    }
}

const BODY_A: &str = "const theme = prefs.read('theme', { fallback: 'dark' });";

#[test]
fn publish_requires_approval_then_dedupes_and_signs() {
    let fx = Fixture::new();
    let app = make_app(fx.tmp.path(), "a", "^1.2.0", BODY_A);
    let ws = fx.tmp.path().join("ws-a");
    run_repair(&app, &ws, None, false);
    let state = load_state(&ws).unwrap();
    let m = &state.modules["desktop-prefs"];
    assert_eq!(m.status, STATUS_AWAITING);
    assert!(m.generator_invocations >= 1, "the generator ran for application A");

    let err = fx.publish(&ws, None, &[]).unwrap_err();
    assert!(err.contains("approved"), "{err}");

    cmd_approve(&ws, "desktop-prefs").unwrap();
    let PublishOutcome::Published(e) = fx.publish(&ws, None, &[]).unwrap() else { panic!("expected a new entry") };
    assert_eq!(e.key(), "desktop-prefs@1.0.0");
    assert_eq!(e.evidence.confidence(), Confidence::ContractOnly);
    assert!(e.known_limitations.iter().any(|l| l.contains("contract-only")));
    assert_eq!(e.approvals.len(), 1);
    assert!(fx.reg.verify(&e).ok(), "{:?}", fx.reg.verify(&e).failures());

    match fx.publish(&ws, None, &[]).unwrap() {
        PublishOutcome::Duplicate(k) => assert_eq!(k, "desktop-prefs@1.0.0"),
        other => panic!("identical bytes must dedupe, got {other:?}"),
    }
    assert_eq!(fx.reg.entries_for("desktop-prefs").len(), 1);
    // One content-addressed object backs the entry.
    assert_eq!(fs::read_dir(fx.root().join("objects")).unwrap().count(), 1);
}

#[test]
fn second_application_reuses_verified_adapter_without_generating() {
    let fx = Fixture::new();
    let ws_a = fx.approved_workspace("a", BODY_A);
    fx.publish(&ws_a, None, &[]).unwrap();
    let a = load_state(&ws_a).unwrap().modules["desktop-prefs"].clone();

    // Application B is packaged independently and uses the same dependency differently.
    let app_b = make_app(fx.tmp.path(), "b", "^1.4.0", "const lang = prefs.read('lang', { fallback: 'en' });");
    let ws_b = fx.tmp.path().join("ws-b");
    run_repair(&app_b, &ws_b, Some(&fx.root()), true);
    let b = load_state(&ws_b).unwrap().modules["desktop-prefs"].clone();

    assert_eq!(b.registry_reuse.as_deref(), Some("desktop-prefs@1.0.0"));
    assert_eq!(b.generator_invocations, 0, "reuse must not invoke the generator");
    assert!(a.generator_invocations >= 1);
    // Contract-only evidence is never auto-approved, even with --registry-auto-approve.
    assert_eq!(b.status, STATUS_AWAITING);
    assert_eq!(b.mode, Some(crate::repair::harness::TestMode::ContractOnly));
    assert_eq!(b.origin.as_deref(), Some("registry:desktop-prefs@1.0.0"));

    let history = fx.reg.history();
    let reuse = history.iter().find(|h| h["event"] == "reuse").expect("reuse event recorded");
    assert_eq!(reuse["detail"]["recordedGeneratorInvocations"], a.generator_invocations);
}

#[test]
fn name_match_alone_is_not_trusted() {
    let fx = Fixture::new();
    let ws_a = fx.approved_workspace("a", BODY_A);
    fx.publish(&ws_a, None, &[]).unwrap();

    // Application C calls `prefs.write`, which the registered adapter does not provide.
    let app_c = make_app(
        fx.tmp.path(),
        "c",
        "^1.3.0",
        "prefs.read('theme', { fallback: 'dark' });\nprefs.write('theme', 'light');",
    );
    let ws_c = fx.tmp.path().join("ws-c");
    run_repair(&app_c, &ws_c, Some(&fx.root()), false);
    let c = load_state(&ws_c).unwrap().modules["desktop-prefs"].clone();
    assert_eq!(c.registry_reuse, None, "the adapter failed application C's vectors");
    assert!(c.generator_invocations >= 1, "fell back to the generator");
    assert!(fx.reg.history().iter().any(|h| h["event"] == "reuse-rejected"));
}

#[test]
fn tampering_with_object_or_manifest_is_detected() {
    let fx = Fixture::new();
    let ws = fx.approved_workspace("a", BODY_A);
    let PublishOutcome::Published(e) = fx.publish(&ws, None, &[]).unwrap() else { panic!() };

    // Manifest edit: widen the tested range. The signature no longer matches.
    let path = fx.root().join("entries/desktop-prefs/1.0.0.json");
    let original = fs::read_to_string(&path).unwrap();
    fs::write(&path, original.replace(">=1.0.0, <2.0.0", "*")).unwrap();
    let widened = fx.reg.read_entry("desktop-prefs", "1.0.0").unwrap();
    let report = fx.reg.verify(&widened);
    assert!(!report.ok());
    assert!(report.failures().iter().any(|f| f.starts_with("signature")), "{:?}", report.failures());
    assert!(report.integrity_failed());
    fs::write(&path, &original).unwrap();
    assert!(fx.reg.verify(&e).ok());

    // Object edit: replace the stored bytes with different source.
    let obj = fx.root().join("objects").join(format!("{}.js", e.source_sha256));
    fs::write(&obj, "module.exports = { read() { return 'evil'; } };").unwrap();
    let report = fx.reg.verify(&e);
    assert!(report.failures().iter().any(|f| f.starts_with("source-object")), "{:?}", report.failures());
    let candidates = fx.reg.resolve("desktop-prefs", &fx.ctx("1.5.0"));
    assert!(!candidates[0].eligible());

    // Quarantine moves the manifest out of the resolvable set.
    fx.reg.quarantine(&e, "object hash mismatch").unwrap();
    assert!(fx.reg.entries_for("desktop-prefs").is_empty());
    assert!(fx.reg.state().quarantined.contains_key("desktop-prefs@1.0.0"));
}

#[test]
fn a_valid_signature_does_not_bypass_the_policy_gate() {
    let fx = Fixture::new();
    let ws = fx.approved_workspace("a", BODY_A);
    let PublishOutcome::Published(mut e) = fx.publish(&ws, None, &[]).unwrap() else { panic!() };
    let evil = "module.exports = { read() { return eval('1'); } };";
    e.version = "1.0.1".into();
    e.source_sha256 = sha256_hex(evil.as_bytes());
    fs::write(fx.root().join("objects").join(format!("{}.js", e.source_sha256)), evil).unwrap();
    e.sign(&fx.reg.signing_key().unwrap()).unwrap();
    write(&fx.root().join("entries/desktop-prefs/1.0.1.json"), &serde_json::to_string(&e).unwrap());
    let report = fx.reg.verify(&e);
    assert!(report.checks.iter().find(|c| c.name == "signature").unwrap().ok);
    assert!(report.failures().iter().any(|f| f.starts_with("policy-gate")), "{:?}", report.failures());
}

#[test]
fn constraints_gate_eligibility() {
    let fx = Fixture::new();
    let ws = fx.approved_workspace("a", BODY_A);
    fx.publish(&ws, None, &["sqlite"]).unwrap();

    let eligible = |ctx: &ResolveContext| fx.reg.resolve("desktop-prefs", ctx)[0].rejections.clone();
    assert!(eligible(&fx.ctx("1.5.0")).is_empty());

    let reasons = eligible(&fx.ctx("2.0.0")).join(" | ");
    assert!(reasons.contains("outside the tested range"), "{reasons}");

    let mut unknown = ResolveContext::new(26, false);
    assert!(eligible(&unknown).join(" ").contains("unknown"));
    unknown.allow_unknown_version = true;
    assert!(eligible(&unknown).is_empty());

    let mut old_runtime = fx.ctx("1.5.0");
    old_runtime.runtime = Version::new(9, 0, 0);
    assert!(eligible(&old_runtime).join(" ").contains("runtime 9.0.0"));

    let mut old_android = fx.ctx("1.5.0");
    old_android.android_api = 21;
    assert!(eligible(&old_android).join(" ").contains("Android API 26"));

    let mut no_caps = fx.ctx("1.5.0");
    no_caps.capabilities = BTreeSet::new();
    assert!(eligible(&no_caps).join(" ").contains("sqlite"));
}

#[test]
fn revocation_and_rollback_change_resolution() {
    let fx = Fixture::new();
    let ws1 = fx.approved_workspace("a", BODY_A);
    fx.publish(&ws1, None, &[]).unwrap();
    // A different approved adapter for the same module becomes version 1.0.1.
    let ws2 = fx.approved_workspace("a2", "prefs.read('theme', { fallback: 'dark' });\nprefs.reset();");
    let PublishOutcome::Published(v2) = fx.publish(&ws2, None, &[]).unwrap() else { panic!() };
    assert_eq!(v2.version, "1.0.1");

    let ctx = fx.ctx("1.5.0");
    let ranked = fx.reg.resolve("desktop-prefs", &ctx);
    assert_eq!(ranked[0].entry.version, "1.0.1");
    assert!(ranked[0].eligible());

    assert_eq!(fx.reg.rollback("desktop-prefs").unwrap(), "desktop-prefs@1.0.0");
    let ranked = fx.reg.resolve("desktop-prefs", &ctx);
    assert!(ranked[0].rejections.join(" ").contains("rolled back"));
    assert!(ranked[1].eligible());
    assert!(fx.reg.rollback("desktop-prefs").is_err(), "nothing older than 1.0.0");

    fx.reg.revoke("desktop-prefs@1.0.0", "regression found").unwrap();
    let ranked = fx.reg.resolve("desktop-prefs", &ctx);
    assert!(ranked.iter().all(|c| !c.eligible()));
    assert!(ranked[1].rejections.join(" ").contains("revoked: regression found"));

    // Publishing a new version clears the rollback cap.
    fx.reg.state().ceiling.get("desktop-prefs").expect("cap present");
    let ws3 = fx.approved_workspace("a3", "prefs.read('theme', { fallback: 'dark' });\nprefs.flush();");
    fx.publish(&ws3, None, &[]).unwrap();
    assert!(fx.reg.state().ceiling.is_empty());
    assert!(fx.reg.resolve("desktop-prefs", &ctx)[0].eligible());
}

#[test]
fn dependencies_must_resolve() {
    let fx = Fixture::new();
    let ws = fx.approved_workspace("a", BODY_A);
    let PublishOutcome::Published(base) = fx.publish(&ws, None, &[]).unwrap() else { panic!() };

    let mut dependent = base.clone();
    dependent.id = "prefs-extras".into();
    dependent.module = "prefs-extras".into();
    dependent.version = "1.0.0".into();
    dependent.dependencies = vec![Dependency { id: "desktop-prefs".into(), req: "^1.0.0".into() }];
    dependent.sign(&fx.reg.signing_key().unwrap()).unwrap();
    write(&fx.root().join("entries/prefs-extras/1.0.0.json"), &serde_json::to_string(&dependent).unwrap());

    let mut ctx = fx.ctx("1.0.0");
    ctx.allow_unknown_version = true;
    assert!(fx.reg.resolve("prefs-extras", &ctx)[0].eligible());

    fx.reg.revoke("desktop-prefs@1.0.0", "bad").unwrap();
    let why = fx.reg.resolve("prefs-extras", &ctx)[0].rejections.join(" ");
    assert!(why.contains("dependency desktop-prefs ^1.0.0 is unavailable"), "{why}");
}

#[test]
fn sync_requires_a_locally_trusted_signer_and_quarantines_conflicts() {
    let local = Fixture::new();
    let remote = Fixture::new();
    let ws_local = local.approved_workspace("a", BODY_A);
    local.publish(&ws_local, None, &[]).unwrap();

    // Same version number, different bytes: a conflict, never an overwrite.
    let ws_remote = remote.approved_workspace("r", "prefs.read('theme', { fallback: 'dark' });\nprefs.reset();");
    remote.publish(&ws_remote, Some("1.0.0"), &[]).unwrap();
    let report = local.reg.sync_from(&remote.root(), false).unwrap();
    assert!(report.imported.is_empty());
    assert_eq!(report.quarantined.len(), 1);
    assert!(report.quarantined[0].1.contains("conflicts"), "{:?}", report.quarantined);
    assert_eq!(local.reg.entries_for("desktop-prefs").len(), 1);

    // A new version from an untrusted signer is quarantined until the key is trusted.
    let ws_remote2 = remote.approved_workspace("r2", "prefs.read('theme', { fallback: 'dark' });\nprefs.flush();");
    remote.publish(&ws_remote2, Some("1.1.0"), &[]).unwrap();
    let report = local.reg.sync_from(&remote.root(), false).unwrap();
    assert!(report.quarantined.iter().any(|(k, why)| k == "desktop-prefs@1.1.0" && why.contains("not in the trust store")), "{:?}", report.quarantined);
    assert_eq!(local.reg.entries_for("desktop-prefs").len(), 1);

    let remote_pub = hex_encode(remote.reg.signing_key().unwrap().verifying_key().as_bytes());
    local.reg.trust_key(&remote_pub).unwrap();
    let report = local.reg.sync_from(&remote.root(), false).unwrap();
    assert_eq!(report.imported, vec!["desktop-prefs@1.1.0".to_string()]);
    assert_eq!(local.reg.entries_for("desktop-prefs").len(), 2);

    // Remote revocations apply only on request.
    remote.reg.revoke("desktop-prefs@1.1.0", "remote finding").unwrap();
    let report = local.reg.sync_from(&remote.root(), false).unwrap();
    assert_eq!(report.revocations_skipped.len(), 1);
    assert!(local.reg.state().revoked.is_empty());
    local.reg.sync_from(&remote.root(), true).unwrap();
    assert!(local.reg.state().revoked.contains_key("desktop-prefs@1.1.0"));
}

#[test]
fn module_versions_come_from_the_application() {
    let tmp = tempfile::tempdir().unwrap();
    let app = make_app(tmp.path(), "a", "~1.4.2", "");
    let (v, src) = module_version_in_app(&app, "desktop-prefs").unwrap();
    assert_eq!((v.to_string().as_str(), src), ("1.4.2", "declared-range-minimum"));
    write(&app.join("node_modules/desktop-prefs/package.json"), r#"{"version":"1.9.0"}"#);
    let (v, src) = module_version_in_app(&app, "desktop-prefs").unwrap();
    assert_eq!((v.to_string().as_str(), src), ("1.9.0", "installed"));
    assert!(module_version_in_app(&app, "../escape").is_none());
    assert!(module_version_in_app(&app, "not-a-dependency").is_none());
}

#[test]
fn manifest_files_are_deterministic() {
    let fx = Fixture::new();
    let ws = fx.approved_workspace("a", BODY_A);
    let PublishOutcome::Published(e) = fx.publish(&ws, None, &[]).unwrap() else { panic!() };
    let on_disk: Entry = serde_json::from_str(&fs::read_to_string(fx.root().join("entries/desktop-prefs/1.0.0.json")).unwrap()).unwrap();
    assert_eq!(on_disk, e);
    let a = canonical_json(&serde_json::to_value(&e).unwrap());
    let b = canonical_json(&serde_json::from_str::<Value>(&serde_json::to_string(&e).unwrap()).unwrap());
    assert_eq!(a, b);
}

#[test]
fn authenticated_http_sync_and_delegation_and_rotation() {
    let remote = Fixture::new();
    let ws = remote.approved_workspace("a", BODY_A);
    remote.publish(&ws, Some("1.0.0"), &[]).unwrap();

    // Rotate key on remote and publish v1.1.0 signed by rotated/delegated key
    let (old_id, new_id) = remote.reg.rotate_key(30).unwrap();
    assert_ne!(old_id, new_id);
    let ws2 = remote.approved_workspace("b", "module.exports = { read(k) { return k + '-v2'; } };");
    remote.publish(&ws2, Some("1.1.0"), &[]).unwrap();

    // Serve remote registry over HTTP with bearer token
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let remote_root = remote.root().to_path_buf();
    let server = std::thread::spawn(move || {
        let reg = Registry::open(&remote_root).unwrap();
        serve_http_once_or_until(listener, &reg, "secret-sync-token", 2, std::time::Duration::from_secs(5)).unwrap()
    });

    let local = Fixture::new();
    // Trust both original root key and rotated key (or copy delegation cert)
    for f in fs::read_dir(remote.root().join("trust")).unwrap().flatten() {
        let dst = local.root().join("trust").join(f.file_name());
        fs::copy(f.path(), dst).unwrap();
    }

    // Wrong token is rejected with 401 Unauthorized
    let url = format!("http://{addr}/v1/bundle.json");
    let bad = local.reg.sync_http(&url, Some("wrong-token"), false);
    assert!(bad.is_err());

    // Valid token imports both entries cleanly
    let ok = local.reg.sync_http(&url, Some("secret-sync-token"), false).unwrap();
    assert_eq!(ok.imported.len(), 2);
    assert_eq!(server.join().unwrap(), 2);
}

#[test]
fn real_differential_reference_publish_and_second_app_reuse() {
    // Real desktop Node.js reference module installed under node_modules/micro-kv
    let tmp = tempfile::tempdir().unwrap();
    let ref_dir = tmp.path().join("ref");
    write(&ref_dir.join("package.json"), r#"{"name":"ref","version":"1.0.0"}"#);
    write(
        &ref_dir.join("node_modules/micro-kv/package.json"),
        r#"{"name":"micro-kv","version":"1.2.0","main":"index.js"}"#,
    );
    write(
        &ref_dir.join("node_modules/micro-kv/index.js"),
        r#"module.exports = { echo(x) { return String(x); } };"#,
    );

    let app_a = tmp.path().join("app-a");
    write(
        &app_a.join("package.json"),
        r#"{"name":"app-a","version":"1.0.0","main":"main.js","dependencies":{"micro-kv":"^1.0.0"}}"#,
    );
    write(&app_a.join("node_modules/micro-kv/package.json"), r#"{"name":"micro-kv","version":"1.2.0"}"#);
    write(
        &app_a.join("main.js"),
        r#"const kv = require('micro-kv'); kv.echo('hello');"#,
    );

    let reg = Registry::init(&tmp.path().join("registry")).unwrap();
    let ws_a = tmp.path().join("ws-a");
    crate::repair::cmd_run(&crate::repair::RunOptions {
        input: app_a.clone(),
        workspace: ws_a.clone(),
        gaps_files: vec![],
        workload: None,
        generator: crate::repair::generator::Generator::Builtin,
        reference_bin: None,
        reference_dir: Some(ref_dir.clone()),
        max_attempts: 2,
        modules: vec![],
        no_prompt: true,
        force: false,
        registry: None,
        registry_auto_approve: false,
        registry_android_api: 26,
        registry_allow_unknown_version: true,
    })
    .unwrap();
    // Write an adapter that matches the real desktop module differentially, verify, approve, publish
    write(
        &ws_a.join("modules/micro-kv/adapter.js"),
        r#"module.exports = { echo(x) { return String(x); } };"#,
    );
    crate::repair::cmd_verify(&ws_a, "micro-kv", None, Some(ref_dir.clone())).unwrap();
    crate::repair::cmd_approve(&ws_a, "micro-kv").unwrap();
    let pub_out = reg
        .publish(&PublishRequest {
            workspace: &ws_a,
            spec: "micro-kv",
            version: Some("1.0.0".into()),
            module_versions: "^1.0.0".into(),
            min_android_api: 26,
            capabilities: vec![],
            limitations: vec![],
            dependencies: vec![],
        })
        .unwrap();
    let PublishOutcome::Published(entry) = pub_out else { panic!("expected Published") };
    assert_eq!(entry.evidence.confidence(), Confidence::DifferentialVerified);

    // App B reuses micro-kv@1.0.0 with 0 generator invocations against the real Node reference
    let app_b = tmp.path().join("app-b");
    write(
        &app_b.join("package.json"),
        r#"{"name":"app-b","version":"1.0.0","main":"main.js","dependencies":{"micro-kv":"^1.2.0"}}"#,
    );
    write(&app_b.join("node_modules/micro-kv/package.json"), r#"{"name":"micro-kv","version":"1.2.0"}"#);
    write(
        &app_b.join("main.js"),
        r#"const kv = require('micro-kv'); kv.echo('world');"#,
    );
    let ws_b = tmp.path().join("ws-b");
    crate::repair::cmd_run(&crate::repair::RunOptions {
        input: app_b,
        workspace: ws_b.clone(),
        gaps_files: vec![],
        workload: None,
        generator: crate::repair::generator::Generator::External("exit 1".into()),
        reference_bin: None,
        reference_dir: Some(ref_dir),
        max_attempts: 1,
        modules: vec![],
        no_prompt: true,
        force: false,
        registry: Some(reg.root().to_path_buf()),
        registry_auto_approve: true,
        registry_android_api: 26,
        registry_allow_unknown_version: false,
    })
    .unwrap();
    let state_b = crate::repair::load_state(&ws_b).unwrap();
    assert_eq!(state_b.modules["micro-kv"].generator_invocations, 0);
    assert_eq!(state_b.modules["micro-kv"].status, "approved");
}

mod proptests {
    use super::*;
    use crate::repair::registry::model::{decrypt_signing_key, encrypt_signing_key, generate_key, DelegationCert, DELEGATION_SCHEMA};
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20))]

        #[test]
        fn pbt_registry_encrypted_key_and_delegation(
            pass in "[a-zA-Z0-9!@#$%^&*]{6,24}",
            wrong_pass in "[a-zA-Z0-9]{1,5}",
            scope_prefix in "[a-z]{3,8}",
        ) {
            let sk = generate_key().unwrap();
            let env = encrypt_signing_key(&sk, &pass).unwrap();
            let recovered = decrypt_signing_key(&env, &pass).unwrap();
            prop_assert_eq!(sk.to_bytes(), recovered.to_bytes());
            prop_assert!(decrypt_signing_key(&env, &wrong_pass).is_err());

            let delegate = generate_key().unwrap();
            let mut cert = DelegationCert {
                schema: DELEGATION_SCHEMA.into(),
                delegator_key_id: String::new(),
                delegator_public_key: String::new(),
                delegate_key_id: key_id(&delegate.verifying_key()),
                delegate_public_key: hex_encode(delegate.verifying_key().as_bytes()),
                scope: format!("{scope_prefix}-*"),
                created_at: 100,
                expires_at: 200,
                signature: None,
            };
            cert.sign(&sk).unwrap();
            let allowed_mod = format!("{scope_prefix}-helper");
            prop_assert!(cert.verify(&sk.verifying_key(), 150, &allowed_mod).is_ok());
            // Expired fails
            prop_assert!(cert.verify(&sk.verifying_key(), 250, &allowed_mod).is_err());
            // Out-of-scope module fails
            prop_assert!(cert.verify(&sk.verifying_key(), 150, "unrelated-module").is_err());
        }
    }
}
