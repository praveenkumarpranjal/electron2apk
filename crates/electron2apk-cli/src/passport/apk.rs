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
const MAX_ENTRIES: usize = 20_000;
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
        Some(b) => match axml_strings(&b) {
            Some(strings) => {
                let set: BTreeSet<String> = strings
                    .into_iter()
                    .filter(|s| s.starts_with("android.permission.") || s.starts_with("com.android.") && s.contains(".permission."))
                    .collect();
                (
                    set.into_iter().collect(),
                    "string-pool scan of the binary AndroidManifest.xml (heuristic: lists permission-like strings, does not parse elements)".to_string(),
                )
            }
            None => (vec![], "AndroidManifest.xml could not be parsed".into()),
        },
        None => (vec![], "AndroidManifest.xml missing".into()),
    };

    let cert_entry = names
        .iter()
        .find(|n| {
            let u = n.to_ascii_uppercase();
            u.starts_with("META-INF/") && (u.ends_with(".RSA") || u.ends_with(".DSA") || u.ends_with(".EC"))
        })
        .cloned();
    let signing_certificate = match cert_entry {
        Some(e) => read(&e)?.and_then(|b| pkcs7_first_cert_der(&b)).map(|cert| CertFact {
            sha256: sha256_hex(&cert),
            source: format!("{e} (certificate extracted from the v1 signature block; the APK signature itself was not validated)"),
        }),
        None => None,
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
