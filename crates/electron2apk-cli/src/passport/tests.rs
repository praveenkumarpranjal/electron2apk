//! Passport tests use a synthetic APK-shaped ZIP (binary manifest, v1 signature block, adapter set,
//! bundled dependency metadata). It is a test fixture, not a built APK. The runtime library entry
//! is not an ELF, so its feature list is expected to be unavailable here.

use super::apk::test_support::{axml, pkcs7};
use super::*;
use crate::repair::registry::model::generate_key;
use std::io::Write;

const ADAPTER_SRC: &str = "module.exports = { read() { return 1; } };";

struct Fixture {
    tmp: tempfile::TempDir,
    key_path: PathBuf,
    cert_der: Vec<u8>,
}

fn zip_fixture(path: &Path, adapter_bytes: &str, extra_dep: Option<&str>, cert_body: &[u8]) -> Vec<u8> {
    let (block, cert) = pkcs7(cert_body);
    let f = fs::File::create(path).unwrap();
    let mut z = zip::ZipWriter::new(f);
    let o = zip::write::SimpleFileOptions::default();
    let mut put = |name: &str, bytes: &[u8]| {
        z.start_file(name, o).unwrap();
        z.write_all(bytes).unwrap();
    };
    let mut deps = String::from(r#""left-pad":"^1.0.0""#);
    if let Some(d) = extra_dep {
        deps.push_str(&format!(r#","{d}":"1.0.0""#));
    }
    put("AndroidManifest.xml", &axml(&["manifest", "uses-permission", "android.permission.INTERNET", "label"]));
    put("META-INF/CERT.RSA", &block);
    put("assets/app/package.json", format!(r#"{{"name":"fixture-app","version":"2.0.0","dependencies":{{{deps}}}}}"#).as_bytes());
    put("assets/app/node_modules/left-pad/package.json", br#"{"name":"left-pad","version":"1.3.0","license":"MIT"}"#);
    let declared = sha256_hex(ADAPTER_SRC.as_bytes());
    put(
        "assets/app/e2a-adapters/manifest.json",
        format!(r#"{{"schema":"e2a.adapters/v1","adapters":{{"desktop-prefs":{{"file":"desktop-prefs.js","sha256":"{declared}"}}}}}}"#).as_bytes(),
    );
    put("assets/app/e2a-adapters/desktop-prefs.js", adapter_bytes.as_bytes());
    put("assets/app/e2a-ipc-policy.json", br#"{"invoke":[],"send":[],"receive":[]}"#);
    put("assets/app/e2a-telemetry.json", b"false");
    put("lib/arm64-v8a/libelectron2apk_rt.so", b"not an elf, fixture bytes");
    z.finish().unwrap();
    cert
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("signing.key");
        fs::write(&key_path, hex_encode(&generate_key().unwrap().to_bytes())).unwrap();
        Fixture { tmp, key_path, cert_der: vec![] }
    }

    fn apk(&mut self, name: &str, adapter_bytes: &str, extra_dep: Option<&str>) -> PathBuf {
        let p = self.tmp.path().join(name);
        self.cert_der = zip_fixture(&p, adapter_bytes, extra_dep, b"fixture certificate body");
        p
    }

    fn opts(&self, apk: &Path) -> GenerateOptions {
        GenerateOptions {
            apk: apk.to_path_buf(),
            output_dir: self.tmp.path().join("out"),
            input: None,
            registry: None,
            key: Some(self.key_path.clone()),
            evidence: vec![],
        }
    }

    fn signed(&self, apk: &Path) -> Passport {
        let mut p = build_passport(&self.opts(apk)).unwrap();
        p.sign(&load_signing_key(&self.key_path).unwrap()).unwrap();
        p
    }

    fn trusted(&self) -> Vec<VerifyingKey> {
        vec![load_signing_key(&self.key_path).unwrap().verifying_key()]
    }
}

fn failed(checks: &[Check]) -> Vec<&'static str> {
    checks.iter().filter(|c| !c.ok).map(|c| c.name).collect()
}

#[test]
fn passport_records_apk_facts_and_verifies() {
    let mut fx = Fixture::new();
    let apk = fx.apk("a.apk", ADAPTER_SRC, None);
    let p = fx.signed(&apk);

    assert_eq!(p.apk.sha256, apk::hash_file(&apk).unwrap().0);
    assert_eq!(p.apk.abis, vec!["arm64-v8a".to_string()]);
    assert_eq!(p.apk.permissions, vec!["android.permission.INTERNET".to_string()]);
    assert_eq!(p.apk.signing_certificate.as_ref().unwrap().sha256, sha256_hex(&fx.cert_der));
    assert_eq!(p.apk.app_package_name.as_deref(), Some("fixture-app"));
    assert_eq!(p.apk.dependency_versions["left-pad"], "1.3.0");
    assert_eq!(p.apk.dependency_licenses["left-pad"], "MIT");
    assert_eq!(p.apk.adapters.len(), 1);
    assert!(p.apk.adapters[0].hash_verified);
    assert!(p.apk.runtime.as_ref().unwrap().features.is_none(), "not an ELF, so features are unavailable");

    let checks = verify(&apk, &p, &fx.trusted());
    assert!(failed(&checks).is_empty(), "{checks:?}");
}

#[test]
fn modified_apk_fails_verification() {
    let mut fx = Fixture::new();
    let apk = fx.apk("a.apk", ADAPTER_SRC, None);
    let p = fx.signed(&apk);

    // A copy rebuilt with different adapter bytes has a different hash.
    let copy = fx.tmp.path().join("copy.apk");
    zip_fixture(&copy, "module.exports = { read() { return 'evil'; } };", None, b"fixture certificate body");
    let checks = verify(&copy, &p, &fx.trusted());
    let f = failed(&checks);
    assert!(f.contains(&"apk-hash"), "{checks:?}");
    assert!(f.contains(&"adapter-integrity"), "{checks:?}");

    // A byte appended to the file also changes the hash.
    let appended = fx.tmp.path().join("appended.apk");
    let mut bytes = fs::read(&apk).unwrap();
    bytes.push(0);
    fs::write(&appended, bytes).unwrap();
    assert!(failed(&verify(&appended, &p, &fx.trusted())).contains(&"apk-hash"));
}

#[test]
fn modified_passport_or_foreign_signer_fails() {
    let mut fx = Fixture::new();
    let apk = fx.apk("a.apk", ADAPTER_SRC, None);
    let p = fx.signed(&apk);

    let mut edited = p.clone();
    edited.apk.permissions.clear();
    let f = failed(&verify(&apk, &edited, &fx.trusted()));
    assert!(f.contains(&"signature"), "{f:?}");

    let mut limits = p.clone();
    limits.known_limitations.clear();
    assert!(failed(&verify(&apk, &limits, &fx.trusted())).contains(&"signature"));

    // An attacker can re-sign their own edit. The signature is then valid but the signer is not trusted.
    let mut forged = edited.clone();
    forged.sign(&generate_key().unwrap()).unwrap();
    let f = failed(&verify(&apk, &forged, &fx.trusted()));
    assert_eq!(f, vec!["signer-trusted", "recorded-facts"], "{f:?}");

    // Swapping in a different embedded public key breaks the key id binding.
    let mut swapped = p.clone();
    swapped.signer.as_mut().unwrap().public_key = hex_encode(generate_key().unwrap().verifying_key().as_bytes());
    assert!(failed(&verify(&apk, &swapped, &fx.trusted())).contains(&"signature"));
}

#[test]
fn evidence_categories_stay_separate_and_unprovided_ones_are_named() {
    let mut fx = Fixture::new();
    let apk = fx.apk("a.apk", ADAPTER_SRC, None);
    let wf = fx.tmp.path().join("workflow-results.json");
    fs::write(&wf, br#"{"result":"example"}"#).unwrap();
    let mut o = fx.opts(&apk);
    o.evidence = vec![("functional-workflow".into(), wf.clone())];
    let p = build_passport(&o).unwrap();

    assert_eq!(p.evidence.keys().cloned().collect::<Vec<_>>().len(), CATEGORIES.len());
    let item = &p.evidence["functional-workflow"][0];
    assert_eq!(item.kind, "attached-file");
    assert_eq!(item.sha256.as_deref(), Some(sha256_hex(br#"{"result":"example"}"#).as_str()));
    assert!(item.summary.contains("did not read or judge"));
    assert!(p.evidence["device-performance"].is_empty());
    assert!(p.not_assessed.iter().any(|n| n.starts_with("device-performance")));
    assert!(p.not_assessed.iter().any(|n| n.starts_with("core-api-conformance")));
    // No aggregate score exists anywhere in the serialized passport.
    let json = serde_json::to_string(&p).unwrap().to_ascii_lowercase();
    assert!(!json.contains("\"score"), "{json}");

    assert!(parse_evidence_arg("functional-workflow=a.json").is_ok());
    assert!(parse_evidence_arg("everything-works=a.json").is_err());
    assert!(parse_evidence_arg("nopath").is_err());

    let mut missing = fx.opts(&apk);
    missing.evidence = vec![("functional-workflow".into(), fx.tmp.path().join("absent.json"))];
    assert!(build_passport(&missing).is_err());
}

#[test]
fn generate_requires_a_signing_key_and_writes_all_outputs() {
    let mut fx = Fixture::new();
    let apk = fx.apk("a.apk", ADAPTER_SRC, None);
    let mut o = fx.opts(&apk);
    o.key = None;
    assert!(cmd_generate(&o).unwrap_err().contains("No signing key"));

    cmd_generate(&fx.opts(&apk)).unwrap();
    let out = fx.tmp.path().join("out");
    for f in ["a.passport.json", "a.passport.md", "a.passport.html", "a.cdx.json", "a.manifest.json"] {
        assert!(out.join(f).is_file(), "missing {f}");
    }
    let p = read_passport(&out.join("a.passport.json")).unwrap();
    assert!(failed(&verify(&apk, &p, &fx.trusted())).is_empty());
    let manifest: serde_json::Value = serde_json::from_str(&fs::read_to_string(out.join("a.manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["apkSha256"], p.apk.sha256);
    assert_eq!(manifest["passportSha256"], p.hash().unwrap());
}

#[test]
fn registry_link_reports_missing_provenance() {
    let mut fx = Fixture::new();
    let apk = fx.apk("a.apk", ADAPTER_SRC, None);
    let root = fx.tmp.path().join("registry");
    Registry::init(&root).unwrap();
    let mut o = fx.opts(&apk);
    o.registry = Some(root);
    let p = build_passport(&o).unwrap();
    assert_eq!(p.registry_links.len(), 1);
    assert!(p.registry_links[0].entry.is_none());
    assert!(p.registry_links[0].note.contains("not in the supplied registry"));
}

#[test]
fn html_report_escapes_untrusted_text() {
    let mut fx = Fixture::new();
    let apk = fx.apk("a.apk", ADAPTER_SRC, Some("<img src=x onerror=alert(1)>"));
    let p = fx.signed(&apk);
    assert!(p.apk.declared_dependencies.contains_key("<img src=x onerror=alert(1)>"));
    let html = render::html(&p);
    assert!(!html.contains("<img"), "unescaped markup reached the HTML report");
    assert!(html.contains("Content-Security-Policy"));
    let md = render::markdown(&p);
    assert!(md.contains("# TrustDNA compatibility passport"));
}

#[test]
fn cyclonedx_sbom_lists_dependencies_adapters_and_runtime() {
    let mut fx = Fixture::new();
    let apk = fx.apk("a.apk", ADAPTER_SRC, None);
    let p = fx.signed(&apk);
    let bom: serde_json::Value = serde_json::from_str(&render::cyclonedx(&p).unwrap()).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.5");
    let serial = bom["serialNumber"].as_str().unwrap();
    assert!(serial.starts_with("urn:uuid:") && serial.len() == 9 + 36, "{serial}");
    let comps = bom["components"].as_array().unwrap();
    let pad = comps.iter().find(|c| c["name"] == "left-pad").unwrap();
    assert_eq!(pad["version"], "1.3.0");
    assert_eq!(pad["licenses"][0]["license"]["name"], "MIT");
    assert!(comps.iter().any(|c| c["name"] == "desktop-prefs"));
    assert!(comps.iter().any(|c| c["name"] == "libelectron2apk_rt.so"));
    assert!(comps.iter().any(|c| c["name"] == "boa_engine"));
    // Transitive runtime crates are present; android-rt's dev-dependencies are not.
    assert!(comps.iter().any(|c| c["name"] == "boa_gc"));
    assert!(!comps.iter().any(|c| c["name"] == "proptest" || c["name"] == "tempfile"));
    assert!(bom["metadata"]["properties"].to_string().contains("Cargo.lock"));
}

#[test]
fn compare_reports_differences() {
    let mut fx = Fixture::new();
    let a = fx.apk("a.apk", ADAPTER_SRC, None);
    let b = fx.apk("b.apk", "module.exports = { read() { return 2; } };", None);
    let (pa, pb) = (fx.signed(&a), fx.signed(&b));
    assert!(render::compare(&pa, &pa).is_empty());
    let d = render::compare(&pa, &pb).join("\n");
    assert!(d.contains("apk sha256"), "{d}");
    assert!(d.contains("adapters") || d.contains("apk bytes"), "{d}");
}

#[test]
fn unreadable_apk_still_reports_a_hash_mismatch() {
    let mut fx = Fixture::new();
    let apk = fx.apk("a.apk", ADAPTER_SRC, None);
    let p = fx.signed(&apk);
    let truncated = fx.tmp.path().join("truncated.apk");
    let bytes = fs::read(&apk).unwrap();
    fs::write(&truncated, &bytes[..bytes.len() - 40]).unwrap();
    let checks = verify(&truncated, &p, &fx.trusted());
    let hash = checks.iter().find(|c| c.name == "apk-hash").unwrap();
    assert!(!hash.ok && hash.detail.contains("passport describes"), "{hash:?}");
    assert!(failed(&checks).contains(&"apk-readable"), "{checks:?}");
}

#[test]
fn oversized_or_malformed_inputs_are_rejected_without_panics() {
    let fx = Fixture::new();
    let junk = fx.tmp.path().join("junk.apk");
    fs::write(&junk, b"definitely not a zip").unwrap();
    assert!(apk::inspect(&junk).unwrap_err().contains("not a readable ZIP"));
    assert!(apk::inspect(&fx.tmp.path().join("absent.apk")).is_err());
    let bad = fx.tmp.path().join("bad.passport.json");
    fs::write(&bad, "{\"schema\": 1}").unwrap();
    assert!(read_passport(&bad).is_err());
}

mod proptests {
    use super::apk::axml_permissions;
    use super::apk::test_support::axml_with_elements;
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20))]

        #[test]
        fn pbt_axml_element_permissions_no_false_positives(
            perm_suffix in "[A-Z_]{3,16}",
            decoy_suffix in "[A-Z_]{3,16}",
        ) {
            let real_perm = format!("android.permission.{perm_suffix}");
            let decoy = format!("android.permission.DECOY_{decoy_suffix}");
            let doc = axml_with_elements(&[&real_perm], &[&decoy]);
            let (perms, method) = axml_permissions(&doc);
            prop_assert_eq!(perms, vec![real_perm]);
            prop_assert!(method.contains("element-level"));
        }

        #[test]
        fn pbt_passport_signature_and_attestation_tamper(
            tool_ver in "0\\.[4-9]\\.[0-9]",
            tamper_byte in 1u8..=255,
        ) {
            let mut fx = Fixture::new();
            let apk = fx.apk("pbt.apk", ADAPTER_SRC, None);
            let mut p = build_passport(&fx.opts(&apk)).unwrap();
            p.tool_version = tool_ver;
            let sk = load_signing_key(&fx.key_path).unwrap();
            p.sign(&sk).unwrap();
            prop_assert!(p.verify_signature().is_ok());

            let att_str = render::attestation(&p).unwrap();
            let att: serde_json::Value = serde_json::from_str(&att_str).unwrap();
            prop_assert_eq!(&att["schema"], &serde_json::json!("e2a.attestation/v1"));
            use base64::Engine as _;
            let payload = base64::engine::general_purpose::STANDARD.decode(att["payload"].as_str().unwrap()).unwrap();
            prop_assert_eq!(payload.clone(), p.signing_bytes().unwrap());
            prop_assert_eq!(att["statement"]["predicate"]["payloadSha256"].as_str().unwrap(), crate::repair::registry::model::sha256_hex(&payload));
            prop_assert_eq!(att["statement"]["subject"][0]["digest"]["sha256"].as_str().unwrap(), p.apk.sha256.as_str());
            let qr = render::qr_lookup_uri(&p).unwrap();
            prop_assert!(qr.starts_with("e2a://passport/v1?apk="));

            let mut tampered = p.clone();
            let mut bytes = tampered.apk.sha256.into_bytes();
            bytes[0] = if bytes[0] == b'a' { b'b' } else { b'a' };
            let _ = tamper_byte;
            tampered.apk.sha256 = String::from_utf8(bytes).unwrap();
            prop_assert!(tampered.verify_signature().is_err());
        }
    }
}
