//! Passport renderers. All of them read the same signed `Passport`, so the formats cannot disagree.

use super::{Passport, CATEGORIES, MANIFEST_SCHEMA};
use crate::repair::registry::model::canonical_json;
use serde_json::{json, Value};

fn opt<T: std::fmt::Display>(v: &Option<T>) -> String {
    v.as_ref().map(|x| x.to_string()).unwrap_or_else(|| "unavailable".into())
}

fn features(p: &Passport) -> String {
    match p.apk.runtime.as_ref().and_then(|r| r.features.as_ref()) {
        Some(f) => format!("[{}]", f.join(", ")),
        None => "unavailable".into(),
    }
}

pub fn text(p: &Passport) -> String {
    let mut s = String::new();
    s.push_str(&format!("TrustDNA passport ({})\n", p.schema));
    s.push_str(&format!("  APK            : {} ({} bytes)\n", p.apk.file_name, p.apk.bytes));
    s.push_str(&format!("  APK sha256     : {}\n", p.apk.sha256));
    s.push_str(&format!("  Application    : {} {}\n", opt(&p.apk.app_package_name), opt(&p.apk.app_package_version)));
    s.push_str(&format!("  Signer         : {}\n", p.signer.as_ref().map(|x| x.key_id.as_str()).unwrap_or("unsigned")));
    s.push_str(&format!("  Cert sha256    : {}\n", p.apk.signing_certificate.as_ref().map(|c| c.sha256.as_str()).unwrap_or("unavailable")));
    s.push_str(&format!("  ABIs           : {}\n", p.apk.abis.join(", ")));
    s.push_str(&format!("  Runtime        : {} features {}\n", p.apk.runtime.as_ref().map(|r| r.sha256.as_str()).unwrap_or("none"), features(p)));
    s.push_str(&format!("  SDK            : min {} / target {} ({})\n", p.build_configuration.min_sdk, p.build_configuration.target_sdk, p.build_configuration.source));
    s.push_str(&format!("  Generated      : {} (unix seconds) by electron2apk {} on {}\n", p.generated_at, p.tool_version, p.host));
    s.push_str(&format!("  Permissions    : [{}]\n", p.apk.permissions.join(", ")));
    s.push_str(&format!("  Adapters       : {}\n", p.apk.adapters.len()));
    for a in &p.apk.adapters {
        s.push_str(&format!("    {} sha256 {} ({})\n", a.specifier, a.manifest_sha256, if a.hash_verified { "matches APK" } else { "MISMATCH" }));
    }
    for l in &p.registry_links {
        s.push_str(&format!("    registry: {} -> {} [{}] approvals={} verifies={}\n", l.specifier, opt(&l.entry), opt(&l.evidence_class), l.approvals, l.currently_verifies));
    }
    s.push_str("  Evidence (separate categories):\n");
    for c in CATEGORIES {
        let items = &p.evidence[c];
        if items.is_empty() {
            s.push_str(&format!("    {c}: NOT PROVIDED\n"));
        }
        for i in items {
            s.push_str(&format!("    {c}: [{}] {} - {}\n", i.kind, i.name, i.summary));
        }
    }
    s.push_str("  Known limitations:\n");
    for l in &p.known_limitations {
        s.push_str(&format!("    - {l}\n"));
    }
    s.push_str("  Not assessed:\n");
    for n in &p.not_assessed {
        s.push_str(&format!("    - {n}\n"));
    }
    s
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

pub fn markdown(p: &Passport) -> String {
    let mut s = String::new();
    s.push_str(&format!("# TrustDNA compatibility passport\n\nSchema `{}`. Generated at unix time {} by electron2apk {} on {}.\n\n", p.schema, p.generated_at, p.tool_version, md_cell(&p.host)));
    s.push_str("This passport lists measured facts and attached evidence for one APK. It is not a compatibility score, and a passing test does not prove correct behavior for every execution.\n\n");
    s.push_str("## Artifact\n\n| Field | Value |\n| --- | --- |\n");
    s.push_str(&format!("| File | `{}` |\n| Bytes | {} |\n| SHA-256 | `{}` |\n", md_cell(&p.apk.file_name), p.apk.bytes, p.apk.sha256));
    s.push_str(&format!("| Application | {} {} |\n", md_cell(&opt(&p.apk.app_package_name)), md_cell(&opt(&p.apk.app_package_version))));
    s.push_str(&format!("| Signing certificate SHA-256 | `{}` |\n", p.apk.signing_certificate.as_ref().map(|c| c.sha256.as_str()).unwrap_or("unavailable")));
    s.push_str(&format!("| ABIs | {} |\n| Runtime features | {} |\n", p.apk.abis.join(", "), features(p)));
    s.push_str(&format!("| SDK | min {}, target {} ({}) |\n| Signer key | `{}` |\n\n", p.build_configuration.min_sdk, p.build_configuration.target_sdk, md_cell(&p.build_configuration.source), p.signer.as_ref().map(|x| x.key_id.as_str()).unwrap_or("unsigned")));
    if let Some(i) = &p.input {
        s.push_str(&format!("## Input\n\n`{}` ({}): `{}`. Hash scope: {}.\n\n", md_cell(&i.file_name), md_cell(&i.app_name), i.sha256, md_cell(&i.hash_scope)));
    }
    s.push_str("## Adapters\n\n");
    if p.apk.adapters.is_empty() {
        s.push_str("None packaged.\n\n");
    } else {
        s.push_str("| Specifier | SHA-256 | Matches APK |\n| --- | --- | --- |\n");
        for a in &p.apk.adapters {
            s.push_str(&format!("| `{}` | `{}` | {} |\n", md_cell(&a.specifier), a.manifest_sha256, if a.hash_verified { "yes" } else { "NO" }));
        }
        s.push('\n');
    }
    if !p.registry_links.is_empty() {
        s.push_str("### Registry provenance\n\n| Specifier | Entry | Evidence class | Approvals | Verifies now |\n| --- | --- | --- | --- | --- |\n");
        for l in &p.registry_links {
            s.push_str(&format!("| `{}` | {} | {} | {} | {} |\n", md_cell(&l.specifier), md_cell(&opt(&l.entry)), md_cell(&opt(&l.evidence_class)), l.approvals, l.currently_verifies));
        }
        s.push('\n');
    }
    s.push_str("## Permissions\n\n");
    s.push_str(&format!("{}\n\nMethod: {}.\n\n", if p.apk.permissions.is_empty() { "None found.".to_string() } else { p.apk.permissions.iter().map(|x| format!("`{}`", md_cell(x))).collect::<Vec<_>>().join(", ") }, md_cell(&p.apk.permissions_method)));
    s.push_str("## Evidence by category\n\n");
    for c in CATEGORIES {
        s.push_str(&format!("### {c}\n\n"));
        if p.evidence[c].is_empty() {
            s.push_str("Not provided.\n\n");
        }
        for i in &p.evidence[c] {
            s.push_str(&format!("- **{}** ({}): {}{}\n", md_cell(&i.name), i.kind, md_cell(&i.summary), i.sha256.as_ref().map(|h| format!(" SHA-256 `{h}`.")).unwrap_or_default()));
        }
        s.push('\n');
    }
    s.push_str("## Known limitations\n\n");
    for l in &p.known_limitations {
        s.push_str(&format!("- {}\n", md_cell(l)));
    }
    s.push_str("\n## Not assessed\n\n");
    for n in &p.not_assessed {
        s.push_str(&format!("- {}\n", md_cell(n)));
    }
    s
}

fn esc(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            c => c.to_string(),
        })
        .collect()
}

pub fn html(p: &Passport) -> String {
    let mut b = String::new();
    b.push_str(&format!("<h1>TrustDNA compatibility passport</h1><p>Schema <code>{}</code>. Generated at unix time {} by electron2apk {} on {}.</p>", esc(&p.schema), p.generated_at, esc(&p.tool_version), esc(&p.host)));
    b.push_str("<p class=\"note\">This passport lists measured facts and attached evidence for one APK. It is not a compatibility score, and a passing test does not prove correct behavior for every execution.</p>");
    b.push_str("<h2>Artifact</h2><table>");
    let rows: Vec<(&str, String)> = vec![
        ("File", esc(&p.apk.file_name)),
        ("Bytes", p.apk.bytes.to_string()),
        ("SHA-256", format!("<code>{}</code>", esc(&p.apk.sha256))),
        ("Application", esc(&format!("{} {}", opt(&p.apk.app_package_name), opt(&p.apk.app_package_version)))),
        ("Signing certificate SHA-256", esc(p.apk.signing_certificate.as_ref().map(|c| c.sha256.as_str()).unwrap_or("unavailable"))),
        ("ABIs", esc(&p.apk.abis.join(", "))),
        ("Runtime features", esc(&features(p))),
        ("Signer key", esc(p.signer.as_ref().map(|x| x.key_id.as_str()).unwrap_or("unsigned"))),
    ];
    for (k, v) in rows {
        b.push_str(&format!("<tr><th scope=\"row\">{}</th><td>{}</td></tr>", k, v));
    }
    b.push_str("</table><h2>Adapters</h2>");
    if p.apk.adapters.is_empty() {
        b.push_str("<p>None packaged.</p>");
    } else {
        b.push_str("<table><tr><th>Specifier</th><th>SHA-256</th><th>Matches APK</th></tr>");
        for a in &p.apk.adapters {
            b.push_str(&format!("<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>", esc(&a.specifier), esc(&a.manifest_sha256), if a.hash_verified { "yes" } else { "NO" }));
        }
        b.push_str("</table>");
    }
    b.push_str(&format!("<h2>Permissions</h2><p>{}</p><p>Method: {}.</p>", esc(&p.apk.permissions.join(", ")), esc(&p.apk.permissions_method)));
    b.push_str("<h2>Evidence by category</h2>");
    for c in CATEGORIES {
        b.push_str(&format!("<h3>{}</h3>", esc(c)));
        if p.evidence[c].is_empty() {
            b.push_str("<p><strong>Not provided.</strong></p>");
        } else {
            b.push_str("<ul>");
            for i in &p.evidence[c] {
                b.push_str(&format!("<li><strong>{}</strong> ({}): {}</li>", esc(&i.name), esc(&i.kind), esc(&i.summary)));
            }
            b.push_str("</ul>");
        }
    }
    b.push_str("<h2>Known limitations</h2><ul>");
    for l in &p.known_limitations {
        b.push_str(&format!("<li>{}</li>", esc(l)));
    }
    b.push_str("</ul><h2>Not assessed</h2><ul>");
    for n in &p.not_assessed {
        b.push_str(&format!("<li>{}</li>", esc(n)));
    }
    b.push_str("</ul>");
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><title>TrustDNA passport</title><style>body{{font:15px/1.5 system-ui,sans-serif;background:#0f1117;color:#e6e8ee;max-width:960px;margin:2rem auto;padding:0 1rem}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #2c3140;padding:.4rem .6rem;text-align:left;vertical-align:top}}code{{color:#7fd6c8;word-break:break-all}}.note{{border-left:4px solid #7a6cff;padding:.5rem 1rem;background:#171a24}}h1,h2,h3{{color:#9db7ff}}</style></head><body>{b}</body></html>"
    )
}

fn uuid_from(hash: &str) -> String {
    let h: Vec<char> = hash.chars().collect();
    let variant = ['8', '9', 'a', 'b'][(h[16].to_digit(16).unwrap_or(0) % 4) as usize];
    format!(
        "{}-{}-4{}-{}{}-{}",
        h[0..8].iter().collect::<String>(),
        h[8..12].iter().collect::<String>(),
        h[13..16].iter().collect::<String>(),
        variant,
        h[17..20].iter().collect::<String>(),
        h[20..32].iter().collect::<String>()
    )
}

pub fn cyclonedx(p: &Passport) -> Result<String, String> {
    let hash = p.hash()?;
    let mut components: Vec<Value> = Vec::new();
    for (name, range) in &p.apk.declared_dependencies {
        let version = p.apk.dependency_versions.get(name).cloned();
        let mut c = json!({
            "type": "library",
            "bom-ref": format!("npm:{name}"),
            "name": name,
            "version": version.clone().unwrap_or_else(|| range.clone()),
            "properties": [{"name": "e2a:version-kind", "value": if version.is_some() { "installed" } else { "declared-range" }}],
        });
        if let Some(l) = p.apk.dependency_licenses.get(name) {
            c["licenses"] = json!([{ "license": { "name": l } }]);
        }
        components.push(c);
    }
    for a in &p.apk.adapters {
        components.push(json!({
            "type": "library",
            "bom-ref": format!("e2a-adapter:{}", a.specifier),
            "name": a.specifier,
            "description": "electron2apk compatibility adapter",
            "hashes": [{"alg": "SHA-256", "content": a.manifest_sha256}],
        }));
    }
    if let Some(r) = &p.apk.runtime {
        components.push(json!({
            "type": "library",
            "bom-ref": "e2a-runtime",
            "name": "libelectron2apk_rt.so",
            "version": p.tool_version,
            "hashes": [{"alg": "SHA-256", "content": r.sha256}],
            "properties": [{"name": "e2a:cargo-features", "value": features(p)}],
        }));
    }
    let bom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", uuid_from(&hash)),
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "electron2apk", "version": p.tool_version}]},
            "component": {
                "type": "application",
                "bom-ref": "app",
                "name": p.apk.app_package_name.clone().unwrap_or_else(|| p.apk.file_name.clone()),
                "version": p.apk.app_package_version.clone().unwrap_or_default(),
                "hashes": [{"alg": "SHA-256", "content": p.apk.sha256}],
            },
            "properties": [
                {"name": "e2a:sbom-scope", "value": "application dependencies declared in package.json, packaged adapters, and the native runtime library. Rust crate dependencies of the runtime are not enumerated."},
                {"name": "e2a:passport-sha256", "value": hash},
            ],
        },
        "components": components,
    });
    serde_json::to_string_pretty(&bom).map_err(|e| e.to_string())
}

/// A short portable summary. It is not independently signed: verify the passport itself.
pub fn manifest(p: &Passport) -> Result<String, String> {
    let signer = p.signer.as_ref().ok_or("passport is unsigned")?;
    let sig = p.signature.as_ref().ok_or("passport is unsigned")?;
    let v = json!({
        "schema": MANIFEST_SCHEMA,
        "apkSha256": p.apk.sha256,
        "passportSha256": p.hash()?,
        "signerKeyId": signer.key_id,
        "signerPublicKey": signer.public_key,
        "passportSignature": sig.value,
        "note": "Summary for lookup. Not independently signed. Verify with `electron2apk passport verify <apk> <passport>`.",
    });
    serde_json::to_string_pretty(&v).map_err(|e| e.to_string())
}

pub fn compare(a: &Passport, b: &Passport) -> Vec<String> {
    let mut d = Vec::new();
    let mut cmp = |label: &str, x: String, y: String| {
        if x != y {
            d.push(format!("{label}: {x}  ->  {y}"));
        }
    };
    cmp("apk sha256", a.apk.sha256.clone(), b.apk.sha256.clone());
    cmp("apk bytes", a.apk.bytes.to_string(), b.apk.bytes.to_string());
    cmp("runtime features", features(a), features(b));
    cmp(
        "runtime sha256",
        a.apk.runtime.as_ref().map(|r| r.sha256.clone()).unwrap_or_default(),
        b.apk.runtime.as_ref().map(|r| r.sha256.clone()).unwrap_or_default(),
    );
    cmp("permissions", a.apk.permissions.join(", "), b.apk.permissions.join(", "));
    cmp(
        "signing certificate",
        a.apk.signing_certificate.as_ref().map(|c| c.sha256.clone()).unwrap_or_default(),
        b.apk.signing_certificate.as_ref().map(|c| c.sha256.clone()).unwrap_or_default(),
    );
    cmp("signer", a.signer.as_ref().map(|s| s.key_id.clone()).unwrap_or_default(), b.signer.as_ref().map(|s| s.key_id.clone()).unwrap_or_default());
    let adapters = |p: &Passport| {
        p.apk
            .adapters
            .iter()
            .map(|x| {
                format!(
                    "{}={}{}",
                    x.specifier,
                    x.actual_sha256.as_deref().map(|h| &h[..h.len().min(12)]).unwrap_or("missing"),
                    if x.hash_verified { "" } else { " (does not match manifest)" }
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    cmp("adapters", adapters(a), adapters(b));
    for c in CATEGORIES {
        let count = |p: &Passport| p.evidence[c].iter().filter(|e| e.kind != "fact").count().to_string();
        cmp(&format!("evidence items ({c})"), count(a), count(b));
    }
    cmp("known limitations", a.known_limitations.len().to_string(), b.known_limitations.len().to_string());
    let _ = canonical_json;
    d
}
