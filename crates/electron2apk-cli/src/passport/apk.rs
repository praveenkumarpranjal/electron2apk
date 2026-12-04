//! Read-only inspection of a built APK for TrustDNA. Nothing is extracted to disk except the
//! bundled runtime library, which is written to a temp file so its Cargo features can be read.

use crate::repair::registry::model::sha256_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_APK_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ENTRIES: usize = 50_000;
const MAX_ENTRY_READ: u64 = 128 * 1024 * 1024;
const ADAPTER_DIR: &str = "assets/app/e2a-adapters/";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileFact {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdapterFact {
    pub specifier: String,
    pub file: String,
    /// Hash recorded in the APK's adapter manifest.
    pub manifest_sha256: String,
    /// Hash of the adapter bytes actually present in the APK.
    pub actual_sha256: Option<String>,
    pub hash_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeFact {
    pub entry: String,
    pub sha256: String,
    pub bytes: u64,
    /// Cargo features the library was built with, when they could be read.
    pub features: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertFact {
    pub sha256: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApkFacts {
    pub file_name: String,
    pub sha256: String,
    pub bytes: u64,
    pub entry_count: u32,
    pub abis: Vec<String>,
    pub runtime: Option<RuntimeFact>,
    pub adapters: Vec<AdapterFact>,
    pub ipc_policy: Option<FileFact>,
    pub touch_overlay_present: bool,
    /// Raw content of `assets/app/e2a-telemetry.json` when present.
    pub telemetry_setting: Option<String>,
    pub permissions: Vec<String>,
    pub permissions_method: String,
    pub signing_certificate: Option<CertFact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apksigner_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apksigner_detail: Option<String>,
    pub app_package_name: Option<String>,
    pub app_package_version: Option<String>,
    /// `dependencies` from the embedded `assets/app/package.json` (name to declared range).
    pub declared_dependencies: BTreeMap<String, String>,
    /// License strings found in `assets/app/node_modules/<name>/package.json` inside the APK.
    pub dependency_licenses: BTreeMap<String, String>,
    /// Versions from ssets/app/node_modules/<name>/package.json inside the APK.
    pub dependency_versions: BTreeMap<String, String>,
}

fn read_limited<R: Read>(r: &mut R) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    r.take(MAX_ENTRY_READ + 1).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_ENTRY_READ {
        return Err("an APK entry exceeds the read limit".into());
    }
    Ok(buf)
}

pub fn hash_file(path: &Path) -> Result<(String, u64), String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().iter().map(|b| format!("{b:02x}")).collect(), total))
}

pub fn inspect(path: &Path) -> Result<ApkFacts, String> {
    let (sha, bytes) = hash_file(path)?;
    if bytes > MAX_APK_BYTES {
        return Err(format!("{} is {bytes} bytes; the limit is {MAX_APK_BYTES}", path.display()));
    }
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| format!("{} is not a readable ZIP/APK: {e}", path.display()))?;
    if zip.len() > MAX_ENTRIES {
        return Err(format!("APK has {} entries; the limit is {MAX_ENTRIES}", zip.len()));
    }
    let mut names: Vec<String> = zip
        .file_names()
        .map(|r| r.map(|s| s.into_owned()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    names.sort();

    let mut read = |name: &str| -> Result<Option<Vec<u8>>, String> {
        match zip.by_name(name) {
            Ok(mut f) => Ok(Some(read_limited(&mut f)?)),
            Err(zip::result::ZipError::FileNotFound) => Ok(None),
            Err(e) => Err(format!("{name}: {e}")),
        }
    };

    let abis: BTreeSet<String> = names
        .iter()
        .filter_map(|n| n.strip_prefix("lib/"))
        .filter_map(|r| r.split('/').next())
        .map(String::from)
        .collect();

    let runtime_entry = names.iter().find(|n| n.starts_with("lib/") && n.ends_with("/libelectron2apk_rt.so")).cloned();
    let runtime = match runtime_entry {
        Some(entry) => {
            let data = read(&entry)?.unwrap_or_default();
            let mut tmp = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
            std::io::Write::write_all(&mut tmp, &data).map_err(|e| e.to_string())?;
            let features = crate::toolchain::inspect_runtime_so_features(tmp.path())
                .ok()
                .flatten()
                .map(|s| s.into_iter().collect::<Vec<_>>());
            Some(RuntimeFact { entry, sha256: sha256_hex(&data), bytes: data.len() as u64, features })
        }
        None => None,
    };

    let mut adapters = Vec::new();
    if let Some(raw) = read(&format!("{ADAPTER_DIR}manifest.json"))? {
        let v: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| format!("adapter manifest: {e}"))?;
        if let Some(map) = v.get("adapters").and_then(|a| a.as_object()) {
            for (spec, entry) in map {
                let file = entry.get("file").and_then(|f| f.as_str()).unwrap_or("").to_string();
                let manifest_sha = entry.get("sha256").and_then(|h| h.as_str()).unwrap_or("").to_string();
                let safe = !file.is_empty() && !file.contains('/') && !file.contains('\\') && !file.starts_with('.');
                let actual = if safe { read(&format!("{ADAPTER_DIR}{file}"))?.map(|b| sha256_hex(&b)) } else { None };
                adapters.push(AdapterFact {
                    specifier: spec.clone(),
                    file,
                    hash_verified: actual.as_deref() == Some(manifest_sha.as_str()),
                    manifest_sha256: manifest_sha,
                    actual_sha256: actual,
                });
            }
        }
    }
    adapters.sort_by(|a, b| a.specifier.cmp(&b.specifier));

    let ipc_policy = read("assets/app/e2a-ipc-policy.json")?.map(|b| FileFact {
        name: "assets/app/e2a-ipc-policy.json".into(),
        sha256: sha256_hex(&b),
        bytes: b.len() as u64,
    });
    let telemetry_setting = read("assets/app/e2a-telemetry.json")?
        .map(|b| String::from_utf8_lossy(&b).trim().chars().take(64).collect::<String>());
    let touch_overlay_present = names.iter().any(|n| n == "assets/app/e2a-touch.js");

    let (permissions, permissions_method) = match read("AndroidManifest.xml")? {
        Some(b) => axml_permissions(&b),
        None => (vec![], "AndroidManifest.xml missing".into()),
    };

    let has_classes_dex = names.iter().any(|n| n == "classes.dex");
    let (apksigner_verified, apksigner_detail, apksigner_cert) = if has_classes_dex {
        run_apksigner_verify(path)
    } else {
        (None, None, None)
    };

    let cert_entry = names
        .iter()
        .find(|n| {
            let u = n.to_ascii_uppercase();
            u.starts_with("META-INF/") && (u.ends_with(".RSA") || u.ends_with(".DSA") || u.ends_with(".EC"))
        })
        .cloned();
    let signing_certificate = match apksigner_cert {
        Some(sha256) => Some(CertFact {
            sha256,
            source: "apksigner verify --print-certs (cryptographically verified APK signature)".into(),
        }),
        None => match cert_entry {
            Some(e) => read(&e)?.and_then(|b| pkcs7_first_cert_der(&b)).map(|cert| CertFact {
                sha256: sha256_hex(&cert),
                source: format!("{e} (certificate extracted from the v1 signature block; apksigner did not validate)"),
            }),
            None => None,
        },
    };

    let mut app_package_name = None;
    let mut app_package_version = None;
    let mut declared_dependencies = BTreeMap::new();
    let mut dependency_licenses = BTreeMap::new();
    let mut dependency_versions = BTreeMap::new();
    if let Some(raw) = read("assets/app/package.json")? {
        if let Ok(pkg) = serde_json::from_slice::<serde_json::Value>(&raw) {
            app_package_name = pkg.get("name").and_then(|v| v.as_str()).map(String::from);
            app_package_version = pkg.get("version").and_then(|v| v.as_str()).map(String::from);
            if let Some(deps) = pkg.get("dependencies").and_then(|d| d.as_object()) {
                for (name, range) in deps.iter().take(2000) {
                    declared_dependencies.insert(name.clone(), range.as_str().unwrap_or("").to_string());
                }
            }
        }
    }
    for name in declared_dependencies.keys().cloned().collect::<Vec<_>>() {
        let safe = !name.is_empty()
            && name.len() <= 214
            && !name.starts_with('.')
            && name.split('/').all(|s| !s.is_empty() && s != "..")
            && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '/'));
        if !safe {
            continue;
        }
        if let Some(raw) = read(&format!("assets/app/node_modules/{name}/package.json"))? {
            if let Ok(pkg) = serde_json::from_slice::<serde_json::Value>(&raw) {
                let lic = match pkg.get("license") {
                    Some(serde_json::Value::String(s)) => Some(s.clone()),
                    Some(o) => o.get("type").and_then(|t| t.as_str()).map(String::from),
                    None => None,
                };
                if let Some(v) = pkg.get("version").and_then(|v| v.as_str()) {
                    dependency_versions.insert(name.clone(), v.chars().take(64).collect());
                }
                if let Some(l) = lic {
                    dependency_licenses.insert(name, l.chars().take(128).collect());
                }
            }
        }
    }

    Ok(ApkFacts {
        file_name: path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        sha256: sha,
        bytes,
        entry_count: names.len() as u32,
        abis: abis.into_iter().collect(),
        runtime,
        adapters,
        ipc_policy,
        touch_overlay_present,
        telemetry_setting,
        permissions,
        permissions_method,
        signing_certificate,
        apksigner_verified,
        apksigner_detail,
        app_package_name,
        app_package_version,
        declared_dependencies,
        dependency_licenses,
        dependency_versions,
    })
}

// ---------------------------------------------------------------------------------------
// Binary XML string pool
// ---------------------------------------------------------------------------------------

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

/// Strings from the string pool of an Android binary XML document. Every offset is bounds checked.
pub fn axml_strings(b: &[u8]) -> Option<Vec<String>> {
    if u16_at(b, 0)? != 0x0003 {
        return None;
    }
    let pool = usize::from(u16_at(b, 2)?); // header size of the XML chunk
    if u16_at(b, pool)? != 0x0001 {
        return None;
    }
    let header = usize::from(u16_at(b, pool + 2)?);
    let count = u32_at(b, pool + 8)? as usize;
    let flags = u32_at(b, pool + 16)?;
    let strings_start = u32_at(b, pool + 20)? as usize;
    if count > 100_000 {
        return None;
    }
    let utf8 = flags & 0x100 != 0;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = u32_at(b, pool.checked_add(header)?.checked_add(i.checked_mul(4)?)?)? as usize;
        let mut p = pool.checked_add(strings_start)?.checked_add(off)?;
        if utf8 {
            let (_, n1) = utf8_len(b, p)?;
            p += n1;
            let (bytes, n2) = utf8_len(b, p)?;
            p += n2;
            out.push(String::from_utf8_lossy(b.get(p..p.checked_add(bytes)?)?).into_owned());
        } else {
            let mut chars = usize::from(u16_at(b, p)?);
            p += 2;
            if chars & 0x8000 != 0 {
                chars = ((chars & 0x7fff) << 16) | usize::from(u16_at(b, p)?);
                p += 2;
            }
            let raw = b.get(p..p.checked_add(chars.checked_mul(2)?)?)?;
            let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            out.push(String::from_utf16_lossy(&units));
        }
    }
    Some(out)
}

fn utf8_len(b: &[u8], p: usize) -> Option<(usize, usize)> {
    let first = usize::from(*b.get(p)?);
    if first & 0x80 != 0 {
        Some((((first & 0x7f) << 8) | usize::from(*b.get(p + 1)?), 2))
    } else {
        Some((first, 1))
    }
}

/// Parse `<uses-permission>` and `<uses-permission-sdk-23>` elements directly from Android binary XML
/// (`RES_XML_START_ELEMENT_TYPE = 0x0102` + `RES_XML_RESOURCE_MAP_TYPE = 0x0180`).
/// Falls back to string-pool heuristic only if the AXML has zero element chunks (synthetic fixtures).
pub fn axml_permissions(b: &[u8]) -> (Vec<String>, String) {
    let Some(strings) = axml_strings(b) else {
        return (vec![], "AndroidManifest.xml could not be parsed".into());
    };
    let Some(xml_hdr) = u16_at(b, 2).map(usize::from) else {
        return (vec![], "AndroidManifest.xml truncated header".into());
    };
    let total_len = u32_at(b, 4).map(|v| (v as usize).min(b.len())).unwrap_or(b.len());
    let mut pos = xml_hdr;
    let mut res_ids: Vec<u32> = Vec::new();
    let mut saw_elements = false;
    let mut perms = BTreeSet::new();

    while pos.checked_add(8).is_some_and(|end| end <= total_len) {
        let Some(chunk_type) = u16_at(b, pos) else { break; };
        let Some(hdr_size) = u16_at(b, pos + 2).map(usize::from) else { break; };
        let Some(chunk_size) = u32_at(b, pos + 4).map(|v| v as usize) else { break; };
        if chunk_size < 8 || hdr_size > chunk_size {
            break;
        }
        let Some(next_pos) = pos.checked_add(chunk_size) else { break; };
        if next_pos > total_len {
            break;
        }
        match chunk_type {
            0x0180 => {
                // Resource map: array of u32 framework attribute resource IDs (0x01010003 = android:name)
                let mut r = pos.saturating_add(hdr_size);
                while r + 4 <= next_pos && res_ids.len() < 10_000 {
                    if let Some(id) = u32_at(b, r) {
                        res_ids.push(id);
                    }
                    r += 4;
                }
            }
            0x0102 => {
                // RES_XML_START_ELEMENT_TYPE
                saw_elements = true;
                if chunk_size >= 36 {
                    let elem_name_idx = u32_at(b, pos + 20).unwrap_or(u32::MAX) as usize;
                    let attr_start = usize::from(u16_at(b, pos + 24).unwrap_or(20));
                    let attr_size = usize::from(u16_at(b, pos + 26).unwrap_or(20)).max(20);
                    let attr_count = usize::from(u16_at(b, pos + 28).unwrap_or(0)).min(256);
                    let tag_name = strings.get(elem_name_idx).map(String::as_str).unwrap_or("");
                    if tag_name == "uses-permission" || tag_name == "uses-permission-sdk-23" {
                        let base = pos.saturating_add(16).saturating_add(attr_start);
                        for i in 0..attr_count {
                            let Some(a) = base.checked_add(i.saturating_mul(attr_size)) else { break; };
                            if a.saturating_add(20) > next_pos {
                                break;
                            }
                            let attr_name_idx = u32_at(b, a + 4).unwrap_or(u32::MAX) as usize;
                            let raw_val_idx = u32_at(b, a + 8).unwrap_or(u32::MAX) as usize;
                            let data_type = *b.get(a + 15).unwrap_or(&0);
                            let data_val = u32_at(b, a + 16).unwrap_or(u32::MAX) as usize;
                            let is_android_name = res_ids.get(attr_name_idx) == Some(&0x0101_0003)
                                || strings.get(attr_name_idx).map(String::as_str) == Some("name");
                            if is_android_name {
                                let resolved = strings
                                    .get(raw_val_idx)
                                    .or_else(|| (data_type == 0x03).then(|| strings.get(data_val)).flatten());
                                if let Some(val) = resolved.filter(|s| !s.is_empty()) {
                                    perms.insert(val.clone());
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        pos = next_pos;
    }

    if saw_elements {
        (
            perms.into_iter().collect(),
            "element-level parse of binary AndroidManifest.xml (<uses-permission> and <uses-permission-sdk-23> android:name attributes)".into(),
        )
    } else {
        let set: BTreeSet<String> = strings
            .into_iter()
            .filter(|s| s.starts_with("android.permission.") || s.starts_with("com.android.") && s.contains(".permission."))
            .collect();
        (
            set.into_iter().collect(),
            "string-pool fallback on synthetic AXML without element chunks".into(),
        )
    }
}

pub fn run_apksigner_verify(apk_path: &Path) -> (Option<bool>, Option<String>, Option<String>) {
    let Ok(tc) = crate::toolchain::Toolchain::discover() else {
        return (None, None, None);
    };
    let mut cmd = tc.command(&tc.apksigner);
    let Ok(out) = cmd.args(["verify", "--verbose", "--print-certs"]).arg(apk_path).output() else {
        return (None, None, None);
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        let msg = stderr.lines().next().or_else(|| stdout.lines().next()).unwrap_or("apksigner verify failed");
        return (Some(false), Some(msg.trim().to_string()), None);
    }
    let mut schemes = Vec::new();
    for line in stdout.lines() {
        let t = line.trim();
        if t.starts_with("Verified using v") {
            schemes.push(t.to_string());
        }
    }
    let cert_sha = stdout.lines().find_map(|line| {
        let (_, hex) = line.split_once("certificate SHA-256 digest:")?;
        let cleaned = hex.trim().to_ascii_lowercase();
        (cleaned.len() == 64 && cleaned.chars().all(|c| c.is_ascii_hexdigit())).then_some(cleaned)
    });
    let summary = if schemes.is_empty() {
        "apksigner verify passed".to_string()
    } else {
        schemes.join("; ")
    };
    (Some(true), Some(summary), cert_sha)
}

// ---------------------------------------------------------------------------------------
// PKCS#7 certificate extraction (structure walk only, no signature validation)
// ---------------------------------------------------------------------------------------

/// Returns (tag, content, total length including the header).
fn der_tlv(b: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *b.first()?;
    let l0 = *b.get(1)?;
    let (len, hdr) = if l0 & 0x80 == 0 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | usize::from(*b.get(2 + i)?);
        }
        (v, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    Some((tag, b.get(hdr..end)?, end))
}

/// DER bytes of the first certificate inside a PKCS#7 SignedData block.
pub fn pkcs7_first_cert_der(b: &[u8]) -> Option<Vec<u8>> {
    let (t, content_info, _) = der_tlv(b)?;
    if t != 0x30 {
        return None;
    }
    let (t, _oid, n) = der_tlv(content_info)?;
    if t != 0x06 {
        return None;
    }
    let (t, explicit, _) = der_tlv(&content_info[n..])?;
    if t != 0xA0 {
        return None;
    }
    let (t, signed_data, _) = der_tlv(explicit)?;
    if t != 0x30 {
        return None;
    }
    let mut rest = signed_data;
    // version, digestAlgorithms, encapContentInfo
    for expected in [0x02u8, 0x31, 0x30] {
        let (t, _, n) = der_tlv(rest)?;
        if t != expected {
            return None;
        }
        rest = &rest[n..];
    }
    let (t, certs, _) = der_tlv(rest)?;
    if t != 0xA0 {
        return None;
    }
    let (t, _, n) = der_tlv(certs)?;
    if t != 0x30 {
        return None;
    }
    Some(certs[..n].to_vec())
}

#[cfg(test)]
pub mod test_support {
    /// Build a UTF-8 Android binary XML document whose string pool holds `strings`.
    pub fn axml(strings: &[&str]) -> Vec<u8> {
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for s in strings {
            offsets.push(data.len() as u32);
            data.push(s.chars().count() as u8);
            data.push(s.len() as u8);
            data.extend_from_slice(s.as_bytes());
            data.push(0);
        }
        let header = 28u16;
        let strings_start = u32::from(header) + 4 * strings.len() as u32;
        let pool_size = strings_start + data.len() as u32;
        let mut pool = Vec::new();
        pool.extend_from_slice(&1u16.to_le_bytes());
        pool.extend_from_slice(&header.to_le_bytes());
        pool.extend_from_slice(&pool_size.to_le_bytes());
        pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        pool.extend_from_slice(&0x100u32.to_le_bytes());
        pool.extend_from_slice(&strings_start.to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        for o in offsets {
            pool.extend_from_slice(&o.to_le_bytes());
        }
        pool.extend_from_slice(&data);
        let mut doc = Vec::new();
        doc.extend_from_slice(&3u16.to_le_bytes());
        doc.extend_from_slice(&8u16.to_le_bytes());
        doc.extend_from_slice(&((8 + pool.len()) as u32).to_le_bytes());
        doc.extend_from_slice(&pool);
        doc
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if content.len() < 128 {
            v.push(content.len() as u8);
        } else {
            v.push(0x82);
            v.extend_from_slice(&(content.len() as u16).to_be_bytes());
        }
        v.extend_from_slice(content);
        v
    }

    /// A PKCS#7 SignedData shell around `cert_body` (the cert is any DER SEQUENCE for test purposes).
    pub fn pkcs7(cert_body: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let cert = tlv(0x30, cert_body);
        let signed_data = [
            tlv(0x02, &[1]),
            tlv(0x31, &[]),
            tlv(0x30, &tlv(0x06, &[0x2a])),
            tlv(0xA0, &cert),
        ]
        .concat();
        let content_info = [tlv(0x06, &[0x2a, 0x86]), tlv(0xA0, &tlv(0x30, &signed_data))].concat();
        (tlv(0x30, &content_info), cert)
    }

    /// Build a binary AXML containing both a string pool, resource map (`0x0180`), and real
    /// `RES_XML_START_ELEMENT_TYPE` (`0x0102`) chunks for `<uses-permission>` vs decoy elements.
    pub fn axml_with_elements(real_perms: &[&str], decoy_strings: &[&str]) -> Vec<u8> {
        let mut strings: Vec<&str> = vec!["name", "manifest", "uses-permission", "meta-data"];
        let perm_indices: Vec<u32> = real_perms
            .iter()
            .map(|p| {
                let idx = strings.len() as u32;
                strings.push(p);
                idx
            })
            .collect();
        let decoy_indices: Vec<u32> = decoy_strings
            .iter()
            .map(|d| {
                let idx = strings.len() as u32;
                strings.push(d);
                idx
            })
            .collect();

        let mut base = axml(&strings);
        // Append RES_XML_RESOURCE_MAP_TYPE (0x0180): index 0 ("name") -> 0x01010003
        let mut res_map = Vec::new();
        res_map.extend_from_slice(&0x0180u16.to_le_bytes());
        res_map.extend_from_slice(&8u16.to_le_bytes());
        res_map.extend_from_slice(&12u32.to_le_bytes());
        res_map.extend_from_slice(&0x0101_0003u32.to_le_bytes());
        base.extend_from_slice(&res_map);

        let make_elem = |tag_idx: u32, val_idx: u32| -> Vec<u8> {
            // 16-byte ResChunk_header + 20-byte ResXMLTree_attrExt + 20-byte ResXMLTree_attribute = 56 bytes
            let mut c = Vec::with_capacity(56);
            c.extend_from_slice(&0x0102u16.to_le_bytes());
            c.extend_from_slice(&16u16.to_le_bytes());
            c.extend_from_slice(&56u32.to_le_bytes());
            c.extend_from_slice(&1u32.to_le_bytes()); // lineNumber
            c.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
            // attrExt (starts at offset 16):
            c.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
            c.extend_from_slice(&tag_idx.to_le_bytes()); // name (pos + 20)
            c.extend_from_slice(&20u16.to_le_bytes()); // attributeStart (pos + 24)
            c.extend_from_slice(&20u16.to_le_bytes()); // attributeSize (pos + 26)
            c.extend_from_slice(&1u16.to_le_bytes()); // attributeCount (pos + 28)
            c.extend_from_slice(&0u16.to_le_bytes()); // idIndex
            c.extend_from_slice(&0u16.to_le_bytes()); // classIndex
            c.extend_from_slice(&0u16.to_le_bytes()); // styleIndex
            // attribute 0 (starts at pos + 36):
            c.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
            c.extend_from_slice(&0u32.to_le_bytes()); // name = index 0 ("name" / 0x01010003)
            c.extend_from_slice(&val_idx.to_le_bytes()); // rawValue
            c.extend_from_slice(&8u16.to_le_bytes()); // typedValue.size
            c.push(0); // res0
            c.push(0x03); // TYPE_STRING
            c.extend_from_slice(&val_idx.to_le_bytes()); // data
            c
        };

        for idx in perm_indices {
            base.extend_from_slice(&make_elem(2, idx)); // <uses-permission android:name="..."/>
        }
        for idx in decoy_indices {
            base.extend_from_slice(&make_elem(3, idx)); // <meta-data android:name="..."/> (NOT a permission!)
        }

        let total = base.len() as u32;
        base[4..8].copy_from_slice(&total.to_le_bytes());
        base
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    #[test]
    fn string_pool_yields_permission_strings() {
        let doc = axml(&["manifest", "uses-permission", "android.permission.CAMERA", "label"]);
        let strings = axml_strings(&doc).unwrap();
        assert_eq!(strings[2], "android.permission.CAMERA");
        assert_eq!(strings.len(), 4);
    }

    #[test]
    fn malformed_manifests_do_not_panic() {
        let doc = axml(&["a", "b"]);
        for cut in 0..doc.len() {
            let _ = axml_strings(&doc[..cut]);
        }
        let mut hostile = doc.clone();
        hostile[16..20].copy_from_slice(&u32::MAX.to_le_bytes()); // stringCount: 8-byte XML header + 8 into the pool header
        assert!(axml_strings(&hostile).is_none());
        assert!(axml_strings(b"not xml").is_none());
    }

    #[test]
    fn certificate_is_extracted_and_fingerprinted() {
        let (block, cert) = pkcs7(b"fake certificate body for structure testing");
        assert_eq!(pkcs7_first_cert_der(&block).unwrap(), cert);
        for cut in 0..block.len() {
            let _ = pkcs7_first_cert_der(&block[..cut]);
        }
        assert!(pkcs7_first_cert_der(b"\x30\x03\x01\x01\x00").is_none());
        let long = vec![7u8; 300];
        let (block, cert) = pkcs7(&long);
        assert_eq!(pkcs7_first_cert_der(&block).unwrap(), cert, "long-form lengths");
    }
}
