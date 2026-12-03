mod ast;

use asar_core::analyzer::{classify_electron_api, classify_node_or_npm};
use asar_core::{AppManifest, CapabilityStatus, StartupViability};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const IPC_POLICY_ASSET: &str = "e2a-ipc-policy.json";
const MAX_DEPTH: usize = 16;
const MAX_FILES: usize = 512;
const MAX_SOURCE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TOTAL_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    pub file: String,
    pub byte_offset: u32,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Classification {
    AutoBridged,
    Adapter,
    NeedsShim,
    Blocked,
}

impl Classification {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoBridged => "AUTO_BRIDGED",
            Self::Adapter => "ADAPTER",
            Self::NeedsShim => "NEEDS_SHIM",
            Self::Blocked => "BLOCKED",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    Electron,
    NodeBuiltin,
    Dependency,
    NativeAddon,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub kind: Kind,
    pub name: String,
    pub classification: Classification,
    pub detail: &'static str,
    pub locations: BTreeSet<Location>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub markers: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum IpcOperation {
    Handle,
    Listen,
    Invoke,
    Send,
    Emit,
    Receive,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase", tag = "type", content = "fields")]
enum PayloadType {
    Null,
    Boolean,
    Number,
    String,
    Array,
    Object(BTreeMap<String, PayloadType>),
    Function,
    Unknown,
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct IpcSite {
    pub location: Location,
    pub operation: IpcOperation,
    pub direction: &'static str,
    pub channel: Option<String>,
    argument_types: Vec<PayloadType>,
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
struct ExposedSurface {
    location: Location,
    namespace: Option<String>,
    shape: PayloadType,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AllowList {
    pub invoke: BTreeSet<String>,
    pub send: BTreeSet<String>,
    pub receive: BTreeSet<String>,
}

impl AllowList {
    pub fn merge_reviewed(&mut self, additional: Self) -> Result<(), String> {
        if additional
            .invoke
            .iter()
            .chain(&additional.send)
            .chain(&additional.receive)
            .any(|name| !valid_channel(name))
        {
            return Err("IPC allow-list contains an invalid or reserved channel name".into());
        }
        self.invoke.extend(additional.invoke);
        self.send.extend(additional.send);
        self.receive.extend(additional.receive);
        Ok(())
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcContract {
    pub schema: &'static str,
    pub allow_list: AllowList,
    pub sites: BTreeSet<IpcSite>,
    surfaces: BTreeSet<ExposedSurface>,
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Diagnostic {
    pub location: Location,
    pub message: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    pub name: String,
    pub main: String,
    pub preloads: BTreeSet<String>,
    pub files: BTreeSet<String>,
    pub coverage_percent: u8,
    pub covered: usize,
    pub dependency_count: usize,
    pub startup_viability: &'static str,
    pub findings: Vec<Finding>,
    pub ipc: IpcContract,
    pub diagnostics: BTreeSet<Diagnostic>,
}

#[derive(Default)]
struct Scan {
    usages: BTreeMap<(Kind, String), BTreeSet<Location>>,
    diagnostics: BTreeSet<Diagnostic>,
    sites: BTreeSet<IpcSite>,
    surfaces: BTreeSet<ExposedSurface>,
}

fn valid_channel(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with("__e2a:")
        && !name.chars().any(char::is_control)
}

fn classify(kind: &Kind, name: &str) -> (Classification, &'static str) {
    use Classification::*;
    match kind {
        Kind::NativeAddon => match name {
            "keytar" => (Adapter, "AndroidKeyStore"),
            "node-pty" => (Adapter, "Android forkpty adapter"),
            "node:sqlite" => (Adapter, "Android SQLiteDatabase"),
            _ => (
                Blocked,
                "Desktop native addon has no Android adapter in this inventory",
            ),
        },
        Kind::Electron if name == "Menu" || name.starts_with("Menu.") => {
            (NeedsShim, "Desktop menus are currently stubbed")
        }
        Kind::Electron if name == "session" || name.starts_with("session.") => {
            (NeedsShim, "Electron session methods are currently stubbed")
        }
        Kind::Electron if matches!(name, "dialog.showMessageBox" | "shell.showItemInFolder") => {
            (NeedsShim, "This Electron method is currently stubbed")
        }
        Kind::NodeBuiltin if matches!(name, "net" | "http" | "https" | "tls") => {
            (Blocked, "The Android runtime operates offline")
        }
        Kind::Electron => {
            let api = name.split('.').next().unwrap_or(name);
            let (status, note) = classify_electron_api(api);
            (classification(status), note)
        }
        _ => {
            let (status, note) = classify_node_or_npm(name);
            (classification(status), note)
        }
    }
}

fn classification(status: CapabilityStatus) -> Classification {
    match status {
        CapabilityStatus::Supported => Classification::AutoBridged,
        CapabilityStatus::AdapterProvided => Classification::Adapter,
        CapabilityStatus::Unsupported => Classification::NeedsShim,
    }
}

fn display_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn native_markers(root: &Path) -> io::Result<BTreeMap<String, Vec<String>>> {
    let mut markers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in WalkDir::new(root).follow_links(false).sort_by_file_name() {
        let entry = entry.map_err(io::Error::other)?;
        let path = entry.path();
        let is_marker = if entry.file_type().is_dir() {
            entry.file_name() == "prebuilds"
        } else {
            entry.file_type().is_file()
                && (entry.file_name() == "binding.gyp"
                    || path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("node")))
        };
        if !is_marker {
            continue;
        }
        let relative = display_path(root, path);
        let mut parts = relative.split('/').collect::<Vec<_>>();
        parts.pop();
        let package = parts
            .iter()
            .rposition(|part| *part == "node_modules")
            .and_then(|i| {
                let package = parts.get(i + 1)?;
                if package.starts_with('@') {
                    Some(format!("{package}/{}", parts.get(i + 2)?))
                } else {
                    Some((*package).into())
                }
            })
            .unwrap_or_else(|| "(app)".into());
        markers.entry(package).or_default().push(relative);
    }
    for paths in markers.values_mut() {
        paths.sort();
    }
    Ok(markers)
}

fn resolve_script(root: &Path, base: &Path, name: &str) -> Option<PathBuf> {
    let direct = base.join(name);
    let mut candidates = vec![direct.clone()];
    for ext in ["js", "cjs", "mjs", "ts", "jsx", "tsx"] {
        let mut with_extension = direct.as_os_str().to_os_string();
        with_extension.push(format!(".{ext}"));
        candidates.push(with_extension.into());
        candidates.push(direct.join(format!("index.{ext}")));
    }
    candidates
        .into_iter()
        .filter(|p| p.is_file())
        .filter_map(|p| p.canonicalize().ok())
        .find(|p| p.starts_with(root))
}

/// Scan a staged application. Coverage and viability use the same analyzer result as inspect.
pub fn scan_app(app_dir: &Path, manifest: &AppManifest) -> io::Result<ScanReport> {
    let root = app_dir.canonicalize()?;
    let mut scan = Scan::default();
    let mut preloads = BTreeSet::new();
    let mut files = BTreeSet::new();
    let mut remaining_bytes = MAX_TOTAL_SOURCE_BYTES;
    let main = Location {
        file: manifest.main_script.clone(),
        byte_offset: 0,
    };
    let mut queue = VecDeque::from([(
        root.clone(),
        manifest.main_script.clone(),
        0,
        false,
        main.clone(),
    )]);
    if let Some(ref preload_rel) = manifest.preload_script {
        let trimmed = preload_rel.trim();
        if !trimmed.is_empty() {
            queue.push_back((
                root.clone(),
                trimmed.to_string(),
                0,
                true,
                main.clone(),
            ));
        }
    }

    while let Some((base, name, depth, preload, location)) = queue.pop_front() {
        if depth > MAX_DEPTH || files.len() >= MAX_FILES || remaining_bytes == 0 {
            scan.diagnostics.insert(Diagnostic {
                location,
                message: "Module traversal limit reached",
            });
            continue;
        }
        let Some(path) = resolve_script(&root, &base, &name) else {
            scan.diagnostics.insert(Diagnostic {
                location,
                message: "Local script could not be resolved within the app",
            });
            continue;
        };
        let relative = display_path(&root, &path);
        if preload {
            preloads.insert(relative.clone());
        }
        if !files.insert(relative.clone()) {
            continue;
        }
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            continue;
        }
        let limit = MAX_SOURCE_BYTES.min(remaining_bytes);
        let mut bytes = Vec::new();
        File::open(&path)?.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            scan.diagnostics.insert(Diagnostic {
                location: Location {
                    file: relative,
                    byte_offset: 0,
                },
                message: "Source byte limit reached",
            });
            continue;
        }
        remaining_bytes -= bytes.len() as u64;
        let links = ast::scan_source(&bytes, &relative, &mut scan);
        let parent = path.parent().unwrap_or(&root);
        for (name, preload, location) in links {
            queue.push_back((parent.to_path_buf(), name, depth + 1, preload, location));
        }
    }

    for name in &manifest.npm_dependencies {
        scan.usages
            .entry((Kind::Dependency, name.clone()))
            .or_default();
    }
    let mut markers = native_markers(&root)?;
    for package in markers.keys() {
        scan.usages
            .entry((Kind::NativeAddon, package.clone()))
            .or_default();
    }
    let findings = scan
        .usages
        .into_iter()
        .map(|((kind, name), locations)| {
            let (classification, detail) = classify(&kind, &name);
            let marks = if kind == Kind::NativeAddon {
                markers.remove(&name).unwrap_or_default()
            } else {
                Vec::new()
            };
            Finding {
                kind,
                name,
                classification,
                detail,
                locations,
                markers: marks,
            }
        })
        .collect();

    let mut allow_list = AllowList::default();
    for site in &scan.sites {
        let Some(name) = site.channel.as_ref().filter(|name| valid_channel(name)) else {
            continue;
        };
        let channels = match site.operation {
            IpcOperation::Handle => &mut allow_list.invoke,
            IpcOperation::Listen => &mut allow_list.send,
            IpcOperation::Emit | IpcOperation::Receive => &mut allow_list.receive,
            IpcOperation::Invoke | IpcOperation::Send => continue,
        };
        channels.insert(name.clone());
    }
    let compat = &manifest.compatibility;
    Ok(ScanReport {
        name: manifest.product_name.clone(),
        main: manifest.main_script.clone(),
        preloads,
        files,
        coverage_percent: compat.dependency_coverage_pct,
        covered: compat.supported_count + compat.adapter_count,
        dependency_count: compat.items.len(),
        startup_viability: match compat.startup_viability {
            StartupViability::Ready => "READY",
            StartupViability::NeedsReview => "NEEDS_REVIEW",
            StartupViability::Blocked => "BLOCKED",
        },
        findings,
        ipc: IpcContract {
            schema: "e2a.ipc/v1",
            allow_list,
            sites: scan.sites,
            surfaces: scan.surfaces,
        },
        diagnostics: scan.diagnostics,
    })
}
