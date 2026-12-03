use crate::asar::{extract_asar, inspect_asar};
use crate::AsarError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;
use zip::ZipArchive;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ElectronInputKind {
    Asar,
    MacApp,
    Dmg,
    Zip,
    Directory,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum CapabilityStatus {
    Supported,
    AdapterProvided,
    Unsupported,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityItem {
    pub name: String,
    pub category: String,
    pub status: CapabilityStatus,
    pub note: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum StartupViability {
    Ready,
    NeedsReview,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompatibilityReport {
    pub score_percent: u8,
    pub dependency_coverage_pct: u8,
    pub startup_viability: StartupViability,
    pub blocking_reasons: Vec<String>,
    pub api_conformance_summary: String,
    pub functional_status: String,
    pub supported_count: usize,
    pub adapter_count: usize,
    pub unsupported_count: usize,
    pub native_addons: Vec<String>,
    pub active_capabilities: Vec<String>,
    pub items: Vec<CapabilityItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppManifest {
    pub name: String,
    pub product_name: String,
    pub version: String,
    pub description: String,
    pub main_script: String,
    pub preload_script: Option<String>,
    pub entry_html: String,
    pub window_title: String,
    pub window_width: u32,
    pub window_height: u32,
    pub background_color: String,
    pub electron_apis: Vec<String>,
    pub node_modules: Vec<String>,
    pub npm_dependencies: Vec<String>,
    pub compatibility: CompatibilityReport,
    pub files_count: usize,
    pub payload_bytes: u64,
    pub bundle_bytes: Option<u64>,
    pub bloat_bytes: Option<u64>,
    pub bloat_percent: Option<f64>,
    pub icon_candidate: Option<String>,
    pub input_kind: ElectronInputKind,
}

#[derive(Debug)]
pub struct StagedApp {
    pub app_dir: PathBuf,
    pub manifest: AppManifest,
}

fn dir_size(path: &Path) -> u64 {
    WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(usize, u64), AsarError> {
    let mut count = 0usize;
    let mut bytes = 0u64;
    fs::create_dir_all(dst)?;
    for entry in WalkDir::new(src).follow_links(false) {
        let entry = entry.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let rel = entry
            .path()
            .strip_prefix(src)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let rel_str = rel.to_string_lossy();
        if rel_str.contains(".git") || rel_str.ends_with(".DS_Store") {
            continue;
        }
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(p) = target.parent() {
                fs::create_dir_all(p)?;
            }
            let copied = fs::copy(entry.path(), &target)?;
            count += 1;
            bytes += copied;
        }
    }
    Ok((count, bytes))
}

/// Resolve an `.asar`, `.dmg`, `.zip`, `.app`, or Electron app directory.
pub fn resolve_input(input: &Path) -> Result<(ElectronInputKind, PathBuf, Option<u64>), AsarError> {
    if !input.exists() {
        return Err(AsarError::UnsupportedInput(format!(
            "Path does not exist: {}",
            input.display()
        )));
    }

    if input.is_file() {
        let ext = input
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let file_len = fs::metadata(input)?.len();
        return match ext.as_str() {
            "dmg" => Ok((ElectronInputKind::Dmg, input.to_path_buf(), Some(file_len))),
            "zip" => Ok((ElectronInputKind::Zip, input.to_path_buf(), Some(file_len))),
            _ => Ok((ElectronInputKind::Asar, input.to_path_buf(), None)),
        };
    }

    if input
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("app"))
    {
        let bundle_bytes = Some(dir_size(input));
        let resources = input.join("Contents/Resources");
        let asar = resources.join("app.asar");
        if asar.is_file() {
            return Ok((ElectronInputKind::MacApp, asar, bundle_bytes));
        }
        let app_dir = resources.join("app");
        if app_dir.is_dir() {
            return Ok((ElectronInputKind::MacApp, app_dir, bundle_bytes));
        }
        return Err(AsarError::UnsupportedInput(format!(
            "Could not find Contents/Resources/app.asar or app/ inside {}",
            input.display()
        )));
    }

    if input.join("package.json").is_file() {
        return Ok((ElectronInputKind::Directory, input.to_path_buf(), None));
    }

    let nested_asar = input.join("resources/app.asar");
    if nested_asar.is_file() {
        return Ok((
            ElectronInputKind::Asar,
            nested_asar,
            Some(dir_size(input)),
        ));
    }

    Err(AsarError::UnsupportedInput(format!(
        "{} does not look like an Electron .asar, .dmg, .zip, .app, or directory with package.json",
        input.display()
    )))
}

fn hdiutil_bin() -> &'static str {
    if Path::new("/usr/bin/hdiutil").is_file() {
        "/usr/bin/hdiutil"
    } else {
        "hdiutil"
    }
}

struct DmgMountGuard {
    mount_point: PathBuf,
}

impl Drop for DmgMountGuard {
    fn drop(&mut self) {
        let _ = Command::new(hdiutil_bin())
            .args(["detach", &self.mount_point.to_string_lossy(), "-force"])
            .output();
        let _ = fs::remove_dir_all(&self.mount_point);
    }
}

fn find_app_in_mount(mount_point: &Path) -> Option<PathBuf> {
    for entry in WalkDir::new(mount_point).max_depth(2).into_iter().filter_map(Result::ok) {
        if entry.file_type().is_dir()
            && entry
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            return Some(entry.path().to_path_buf());
        }
    }
    None
}

fn stage_dmg(dmg_path: &Path, stage_dir: &Path) -> Result<(usize, u64, Option<u64>), AsarError> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let mount_point = std::env::temp_dir().join(format!("e2a-dmg-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&mount_point)?;

    let out = Command::new(hdiutil_bin())
        .args([
            "attach",
            "-nobrowse",
            "-readonly",
            "-mountpoint",
            &mount_point.to_string_lossy(),
            &dmg_path.to_string_lossy(),
        ])
        .output()
        .map_err(|e| AsarError::UnsupportedInput(format!("Failed running hdiutil: {e}")))?;

    if !out.status.success() {
        let _ = fs::remove_dir_all(&mount_point);
        return Err(AsarError::UnsupportedInput(format!(
            "hdiutil attach failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }

    let _guard = DmgMountGuard {
        mount_point: mount_point.clone(),
    };

    let app_bundle = find_app_in_mount(&mount_point).ok_or_else(|| {
        AsarError::UnsupportedInput(format!(
            "No .app bundle found inside DMG {}",
            dmg_path.display()
        ))
    })?;

    let app_size = dir_size(&app_bundle);
    let resources = app_bundle.join("Contents/Resources");
    let asar = resources.join("app.asar");
    if asar.is_file() {
        let info = inspect_asar(&asar)?;
        let report = extract_asar(&asar, stage_dir)?;
        return Ok((
            report.files_extracted + report.unpacked_copied,
            info.total_payload_bytes,
            Some(app_size),
        ));
    }

    let app_sub = resources.join("app");
    if app_sub.is_dir() {
        let (count, bytes) = copy_dir_recursive(&app_sub, stage_dir)?;
        return Ok((count, bytes, Some(app_size)));
    }

    Err(AsarError::UnsupportedInput(format!(
        "No app.asar or app/ inside mounted bundle {}",
        app_bundle.display()
    )))
}

fn sanitize_zip_rel(name: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in Path::new(name).components() {
        match c {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

fn stage_zip(zip_path: &Path, stage_dir: &Path) -> Result<(usize, u64, Option<u64>), AsarError> {
    let file = File::open(zip_path)?;
    let zip_bytes = file.metadata()?.len();
    let mut archive = ZipArchive::new(file)
        .map_err(|e| AsarError::InvalidArchive(format!("Invalid ZIP archive: {e}")))?;

    let mut asar_idx = None;
    let mut asar_prefix = String::new();
    let mut pkg_prefix = None;

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| AsarError::InvalidArchive(e.to_string()))?;
        let name = entry
            .name()
            .map_err(|e| AsarError::InvalidArchive(e.to_string()))?
            .replace('\\', "/");
        if name.ends_with("Contents/Resources/app.asar")
            || name.ends_with("resources/app.asar")
            || name == "app.asar"
        {
            asar_idx = Some(i);
            asar_prefix = name.clone();
            break;
        }
        if pkg_prefix.is_none() && (name == "package.json" || name.ends_with("/package.json")) {
            let prefix = name.trim_end_matches("package.json").to_string();
            pkg_prefix = Some(prefix);
        }
    }

    if let Some(idx) = asar_idx {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let tmp_asar_dir = std::env::temp_dir().join(format!("e2a-zip-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&tmp_asar_dir)?;
        let tmp_asar = tmp_asar_dir.join("app.asar");
        {
            let mut zf = archive
                .by_index(idx)
                .map_err(|e| AsarError::InvalidArchive(e.to_string()))?;
            let mut out = File::create(&tmp_asar)?;
            io::copy(&mut zf, &mut out)?;
        }

        let unpacked_prefix = format!("{asar_prefix}.unpacked/");
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| AsarError::InvalidArchive(e.to_string()))?;
            if entry.is_dir() {
                continue;
            }
            let name = entry
            .name()
            .map_err(|e| AsarError::InvalidArchive(e.to_string()))?
            .replace('\\', "/");
            if let Some(rel) = name.strip_prefix(&unpacked_prefix) {
                if let Some(clean) = sanitize_zip_rel(rel) {
                    let target = tmp_asar_dir.join("app.asar.unpacked").join(clean);
                    if let Some(p) = target.parent() {
                        fs::create_dir_all(p)?;
                    }
                    let mut out = File::create(&target)?;
                    io::copy(&mut entry, &mut out)?;
                }
            }
        }

        let info = inspect_asar(&tmp_asar)?;
        let report = extract_asar(&tmp_asar, stage_dir)?;
        let _ = fs::remove_dir_all(&tmp_asar_dir);
        return Ok((
            report.files_extracted + report.unpacked_copied,
            info.total_payload_bytes,
            Some(zip_bytes),
        ));
    }

    if let Some(prefix) = pkg_prefix {
        let mut count = 0usize;
        let mut total = 0u64;
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| AsarError::InvalidArchive(e.to_string()))?;
            if entry.is_dir() {
                continue;
            }
            let name = entry
            .name()
            .map_err(|e| AsarError::InvalidArchive(e.to_string()))?
            .replace('\\', "/");
            if let Some(rel) = name.strip_prefix(&prefix) {
                if let Some(clean) = sanitize_zip_rel(rel) {
                    let target = stage_dir.join(clean);
                    if let Some(p) = target.parent() {
                        fs::create_dir_all(p)?;
                    }
                    let mut out = File::create(&target)?;
                    total += io::copy(&mut entry, &mut out)?;
                    count += 1;
                }
            }
        }
        return Ok((count, total, Some(zip_bytes)));
    }

    Err(AsarError::UnsupportedInput(format!(
        "No app.asar or package.json found inside ZIP {}",
        zip_path.display()
    )))
}

fn extract_quoted_arg(text: &str, needle: &str) -> Option<String> {
    let idx = text.find(needle)?;
    let rest = &text[idx + needle.len()..];
    for quote in ['\'', '"', '`'] {
        if let Some(q_start) = rest.find(quote) {
            let after = &rest[q_start + 1..];
            if let Some(q_end) = after.find(quote) {
                let candidate = after[..q_end].trim();
                if !candidate.is_empty() && !candidate.contains('\n') {
                    return Some(candidate.to_string());
                }
            }
        }
    }
    None
}

fn resolve_rel_to_main(app_dir: &Path, main_script: &str, candidate: &str) -> String {
    let main_parent = Path::new(main_script).parent().unwrap_or_else(|| Path::new(""));
    let clean_cand = candidate
        .trim_start_matches("${__dirname}/")
        .trim_start_matches("./")
        .trim_start_matches('/');
    let joined = main_parent.join(clean_cand);
    let mut norm = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::Normal(p) => norm.push(p),
            Component::ParentDir => {
                norm.pop();
            }
            Component::CurDir => {}
            _ => {}
        }
    }
    let norm_str = norm.to_string_lossy().replace('\\', "/");
    if app_dir.join(&norm_str).is_file() {
        norm_str
    } else {
        clean_cand.to_string()
    }
}

fn scan_load_file(text: &str, app_dir: &Path, main_script: &str) -> Option<String> {
    for pattern in ["loadFile(", "loadFile ("] {
        if let Some(pos) = text.find(pattern) {
            let window = &text[pos..text.len().min(pos + 240)];
            if let Some(join_pos) = window.find("__dirname") {
                let after = &window[join_pos + "__dirname".len()..];
                let mut segments = Vec::new();
                let mut rest = after;
                while let Some(q_idx) = rest.find(['\'', '"']) {
                    let quote = rest.as_bytes()[q_idx] as char;
                    let after_q = &rest[q_idx + 1..];
                    if let Some(end_q) = after_q.find(quote) {
                        let seg = &after_q[..end_q];
                        if !seg.is_empty() {
                            segments.push(seg.trim_start_matches("./").trim_start_matches('/'));
                        }
                        rest = &after_q[end_q + 1..];
                        if rest.trim_start().starts_with(')') {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                if !segments.is_empty() {
                    return Some(resolve_rel_to_main(app_dir, main_script, &segments.join("/")));
                }
            }
            if let Some(direct) = extract_quoted_arg(window, pattern) {
                return Some(resolve_rel_to_main(app_dir, main_script, &direct));
            }
        }
    }
    None
}

fn scan_preload(text: &str, app_dir: &Path, main_script: &str) -> Option<String> {
    let pos = text.find("preload:").or_else(|| text.find("preload :"))?;
    let window = &text[pos..text.len().min(pos + 240)];
    if let Some(tpl_pos) = window.find("`${__dirname}/") {
        let after = &window[tpl_pos + "`${__dirname}/".len()..];
        if let Some(end) = after.find('`') {
            return Some(resolve_rel_to_main(app_dir, main_script, &after[..end]));
        }
    }
    if let Some(join_pos) = window.find("__dirname") {
        let after = &window[join_pos + "__dirname".len()..];
        let mut segments = Vec::new();
        let mut rest = after;
        while let Some(q_idx) = rest.find(['\'', '"']) {
            let quote = rest.as_bytes()[q_idx] as char;
            let after_q = &rest[q_idx + 1..];
            if let Some(end_q) = after_q.find(quote) {
                segments.push(after_q[..end_q].trim_start_matches("./").trim_start_matches('/'));
                rest = &after_q[end_q + 1..];
                if rest.trim_start().starts_with(')') || rest.trim_start().starts_with(',') {
                    break;
                }
            } else {
                break;
            }
        }
        if !segments.is_empty() {
            return Some(resolve_rel_to_main(app_dir, main_script, &segments.join("/")));
        }
    }
    extract_quoted_arg(window, ":")
        .filter(|s| s.ends_with(".js") || s.ends_with(".cjs") || s.ends_with(".mjs"))
        .map(|s| resolve_rel_to_main(app_dir, main_script, &s))
}

fn scan_js_apis(text: &str, electron_apis: &mut BTreeSet<String>, node_mods: &mut BTreeSet<String>) {
    for api in [
        "app",
        "BrowserWindow",
        "ipcMain",
        "ipcRenderer",
        "contextBridge",
        "dialog",
        "shell",
        "clipboard",
        "Menu",
        "Tray",
        "nativeTheme",
        "screen",
        "session",
        "globalShortcut",
    ] {
        if text.contains(api) {
            electron_apis.insert(api.to_string());
        }
    }
    for m in [
        "fs",
        "fs/promises",
        "path",
        "os",
        "crypto",
        "events",
        "url",
        "util",
        "zlib",
        "buffer",
        "sqlite",
        "child_process",
        "worker_threads",
        "vm",
        "http",
        "https",
        "net",
        "tls",
        "node-pty",
        "better-sqlite3",
        "keytar",
    ] {
        let p1 = format!("'{m}'");
        let p2 = format!("\"{m}\"");
        let p3 = format!("'node:{m}'");
        let p4 = format!("\"node:{m}\"");
        if text.contains(&p1) || text.contains(&p2) || text.contains(&p3) || text.contains(&p4) {
            node_mods.insert(m.to_string());
        }
    }
}

fn find_native_addons(app_dir: &Path) -> Vec<String> {
    let mut addons = Vec::new();
    for entry in WalkDir::new(app_dir).follow_links(false).into_iter().filter_map(Result::ok) {
        if entry.file_type().is_file()
            && entry
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("node"))
        {
            if let Ok(rel) = entry.path().strip_prefix(app_dir) {
                addons.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    addons.sort();
    addons
}

fn scan_extra_main_files(
    app_dir: &Path,
    main_script: &str,
    electron_apis: &mut BTreeSet<String>,
    node_mods: &mut BTreeSet<String>,
) {
    let main_parent = Path::new(main_script).parent().unwrap_or_else(|| Path::new(""));
    let search_root = if main_parent.as_os_str().is_empty() {
        app_dir.to_path_buf()
    } else {
        app_dir.join(main_parent)
    };

    let mut scanned = 0usize;
    for entry in WalkDir::new(&search_root)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if scanned >= 35 {
            break;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.to_string_lossy().contains("node_modules") {
            continue;
        }
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e, "js" | "mjs" | "cjs"))
        {
            if let Ok(src) = fs::read_to_string(path) {
                scan_js_apis(&src, electron_apis, node_mods);
                scanned += 1;
            }
        }
    }
}

pub fn classify_electron_api(api: &str) -> (CapabilityStatus, &'static str) {
    match api {
        "app" | "BrowserWindow" | "ipcMain" | "ipcRenderer" | "contextBridge" | "clipboard"
        | "shell" | "Menu" | "screen" | "session" | "nativeTheme" => (
            CapabilityStatus::Supported,
            "Native Rust + WebView bridge",
        ),
        "dialog" => (
            CapabilityStatus::AdapterProvided,
            "Android Storage Access Framework picker / dialog adapter",
        ),
        "Tray" | "globalShortcut" => (
            CapabilityStatus::Unsupported,
            "Desktop-only system tray / global hotkey API",
        ),
        _ => (
            CapabilityStatus::Unsupported,
            "Unimplemented Electron desktop API",
        ),
    }
}

pub fn classify_node_or_npm(dep: &str) -> (CapabilityStatus, &'static str) {
    let base = dep.strip_prefix("node:").unwrap_or(dep);
    match base {
        "fs" | "fs/promises" | "path" | "os" | "crypto" | "events" | "url" | "util"
        | "buffer" => (CapabilityStatus::Supported, "Rust sandboxed core implementation"),
        "zlib" => (CapabilityStatus::Supported, "Native flate2 Rust zlib implementation"),
        "node-pty" => (
            CapabilityStatus::AdapterProvided,
            "Bionic forkpty /dev/ptmx native kernel PTY adapter",
        ),
        "better-sqlite3" | "sqlite" | "sqlite3" => (
            CapabilityStatus::AdapterProvided,
            "Android SQLiteDatabase JNI adapter",
        ),
        "keytar" => (
            CapabilityStatus::AdapterProvided,
            "Android Keystore AES-GCM credential adapter",
        ),
        "electron-store" | "electron-log" | "electron-updater" | "electron-context-menu"
        | "crc" | "tslib" => (
            CapabilityStatus::AdapterProvided,
            "Built-in Rust/JS compatibility shim",
        ),
        "child_process" => (
            CapabilityStatus::Unsupported,
            "Limited stub; desktop subprocess spawning is sandboxed on Android",
        ),
        "http" | "https" | "net" | "tls" => (
            CapabilityStatus::Unsupported,
            "Main-process Node sockets are unavailable in the offline Android runtime",
        ),
        "worker_threads" | "vm" | "ffi-rs" | "sharp" | "usb" | "serialport"
        | "@parcel/watcher" => (
            CapabilityStatus::Unsupported,
            "Desktop-native addon / multi-isolate runtime unavailable on Android",
        ),
        _ if base.contains("node-pty") => (
            CapabilityStatus::AdapterProvided,
            "Bionic forkpty /dev/ptmx native kernel PTY adapter",
        ),
        _ if base.starts_with("@cantoo/pdf-lib") => (
            CapabilityStatus::AdapterProvided,
            "Minimal PDF compatibility stub",
        ),
        _ => (
            CapabilityStatus::Unsupported,
            "External npm/native dependency (inspect or supply pure-JS bundle)",
        ),
    }
}

fn build_compatibility_report(
    electron_apis: &BTreeSet<String>,
    node_mods: &BTreeSet<String>,
    npm_deps: &[String],
    native_addons: &[String],
) -> CompatibilityReport {
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    let mut active_caps = BTreeSet::new();
    active_caps.insert("core".to_string());

    for api in electron_apis {
        let (status, note) = classify_electron_api(api);
        if seen.insert(format!("electron:{api}")) {
            items.push(CapabilityItem {
                name: api.clone(),
                category: "Electron API".into(),
                status,
                note: note.into(),
            });
        }
        match api.as_str() {
            "dialog" => {
                active_caps.insert("dialog".into());
            }
            "clipboard" => {
                active_caps.insert("clipboard".into());
            }
            "shell" => {
                active_caps.insert("shell".into());
            }
            _ => {}
        }
    }

    for m in node_mods {
        let (status, note) = classify_node_or_npm(m);
        if seen.insert(format!("mod:{m}")) {
            items.push(CapabilityItem {
                name: m.clone(),
                category: "Node / Adapter".into(),
                status,
                note: note.into(),
            });
        }
        match m.as_str() {
            "fs" | "fs/promises" => {
                active_caps.insert("fs".into());
            }
            "zlib" => {
                active_caps.insert("zlib".into());
            }
            "node-pty" => {
                active_caps.insert("pty".into());
            }
            "better-sqlite3" | "sqlite" | "sqlite3" => {
                active_caps.insert("sqlite".into());
            }
            "keytar" => {
                active_caps.insert("keytar".into());
            }
            _ => {}
        }
    }

    for dep in npm_deps {
        if !seen.contains(&format!("mod:{dep}")) {
            let (status, note) = classify_node_or_npm(dep);
            if seen.insert(format!("npm:{dep}")) {
                items.push(CapabilityItem {
                    name: dep.clone(),
                    category: "npm Dependency".into(),
                    status,
                    note: note.into(),
                });
            }
            if dep.contains("node-pty") {
                active_caps.insert("pty".into());
            } else if dep.contains("sqlite") {
                active_caps.insert("sqlite".into());
            } else if dep == "keytar" {
                active_caps.insert("keytar".into());
            }
        }
    }

    for addon in native_addons {
        let lower = addon.to_ascii_lowercase();
        let (status, note) = if lower.contains("pty") {
            active_caps.insert("pty".into());
            (
                CapabilityStatus::AdapterProvided,
                "Replaced automatically by Rust Bionic forkpty adapter",
            )
        } else if lower.contains("sqlite") {
            active_caps.insert("sqlite".into());
            (
                CapabilityStatus::AdapterProvided,
                "Replaced automatically by Android SQLiteDatabase adapter",
            )
        } else if lower.contains("keytar") {
            active_caps.insert("keytar".into());
            (
                CapabilityStatus::AdapterProvided,
                "Replaced automatically by Android Keystore adapter",
            )
        } else {
            (
                CapabilityStatus::Unsupported,
                "Desktop native .node binary cannot execute on Android",
            )
        };
        items.push(CapabilityItem {
            name: addon.clone(),
            category: "Native .node Binary".into(),
            status,
            note: note.into(),
        });
    }

    let supported_count = items
        .iter()
        .filter(|i| i.status == CapabilityStatus::Supported)
        .count();
    let adapter_count = items
        .iter()
        .filter(|i| i.status == CapabilityStatus::AdapterProvided)
        .count();
    let unsupported_count = items
        .iter()
        .filter(|i| i.status == CapabilityStatus::Unsupported)
        .count();

    let total = items.len();
    let dependency_coverage_pct = if total == 0 {
        100u8
    } else {
        (((supported_count + adapter_count) as f64 / total as f64) * 100.0)
            .round()
            .clamp(0.0, 100.0) as u8
    };

    let mut blocking_reasons = Vec::new();
    for item in &items {
        if item.category == "Native .node Binary" && item.status == CapabilityStatus::Unsupported {
            blocking_reasons.push(format!("Unadapted native addon binary: {}", item.name));
        }
    }
    let startup_viability = if !blocking_reasons.is_empty() {
        StartupViability::Blocked
    } else if unsupported_count > 0 {
        for item in &items {
            if item.status == CapabilityStatus::Unsupported {
                blocking_reasons.push(format!("Unsupported {} ({})", item.name, item.category));
            }
        }
        StartupViability::NeedsReview
    } else {
        StartupViability::Ready
    };

    CompatibilityReport {
        score_percent: dependency_coverage_pct,
        dependency_coverage_pct,
        startup_viability,
        blocking_reasons,
        api_conformance_summary: "Run `electron2apk conformance` to measure Node.js parity".into(),
        functional_status: "UNVERIFIED (static analysis only — test save/open/IPC on device)"
            .into(),
        supported_count,
        adapter_count,
        unsupported_count,
        native_addons: native_addons.to_vec(),
        active_capabilities: active_caps.into_iter().collect(),
        items,
    }
}

fn find_first_html(app_dir: &Path) -> Option<String> {
    for candidate in [
        "index.html",
        "renderer/index.html",
        "src/index.html",
        "dist/index.html",
        "build/index.html",
        "out/renderer/index.html",
        "drawio/src/main/webapp/index.html",
    ] {
        if app_dir.join(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    for entry in WalkDir::new(app_dir).max_depth(6).into_iter().filter_map(Result::ok) {
        if entry.file_type().is_file()
            && entry
                .path()
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("index.html"))
        {
            if let Ok(rel) = entry.path().strip_prefix(app_dir) {
                return Some(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    None
}

fn find_icon_png(app_dir: &Path) -> Option<String> {
    for candidate in [
        "icon.png",
        "assets/icon.png",
        "resources/icon.png",
        "build/icon.png",
        "renderer/icon.png",
        "drawio/src/main/webapp/images/drawlogo256.png",
    ] {
        if app_dir.join(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    for entry in WalkDir::new(app_dir).max_depth(6).into_iter().filter_map(Result::ok) {
        if entry.file_type().is_file()
            && entry
                .path()
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| {
                    let lower = n.to_lowercase();
                    (lower.contains("icon") || lower.contains("logo")) && lower.ends_with(".png")
                })
        {
            if let Ok(rel) = entry.path().strip_prefix(app_dir) {
                return Some(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    None
}

/// Analyze an extracted Electron app directory.
pub fn analyze_dir(
    app_dir: &Path,
    input_kind: ElectronInputKind,
    bundle_bytes: Option<u64>,
    files_count: usize,
    payload_bytes: u64,
) -> Result<AppManifest, AsarError> {
    let pkg_path = app_dir.join("package.json");
    let pkg: Value = if pkg_path.is_file() {
        serde_json::from_str(&fs::read_to_string(&pkg_path)?)?
    } else {
        Value::Object(serde_json::Map::new())
    };

    let name = pkg
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("electron-app")
        .to_string();
    let product_name = pkg
        .get("productName")
        .and_then(|v| v.as_str())
        .unwrap_or(&name)
        .to_string();
    let version = pkg
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("1.0.0")
        .to_string();
    let description = pkg
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let main_script = pkg
        .get("main")
        .and_then(|v| v.as_str())
        .unwrap_or("main.js")
        .trim_start_matches("./")
        .to_string();

    let mut npm_dep_set = BTreeSet::new();
    for section in ["dependencies", "optionalDependencies"] {
        if let Some(obj) = pkg.get(section).and_then(|v| v.as_object()) {
            for k in obj.keys() {
                npm_dep_set.insert(k.clone());
            }
        }
    }
    let npm_dependencies: Vec<String> = npm_dep_set.into_iter().collect();

    let mut electron_apis = BTreeSet::new();
    let mut node_modules = BTreeSet::new();
    let mut entry_html = None;
    let mut preload_script = None;
    let mut window_title = product_name.clone();
    let mut window_width = 1200u32;
    let mut window_height = 800u32;
    let mut background_color = "#0b0e14".to_string();

    let main_path = app_dir.join(&main_script);
    if main_path.is_file() {
        if let Ok(main_src) = fs::read_to_string(&main_path) {
            scan_js_apis(&main_src, &mut electron_apis, &mut node_modules);
            entry_html = scan_load_file(&main_src, app_dir, &main_script);
            preload_script = scan_preload(&main_src, app_dir, &main_script);
            if let Some(bg) = extract_quoted_arg(&main_src, "backgroundColor") {
                if bg.starts_with('#') {
                    background_color = bg;
                }
            }
            if let Some(title) = extract_quoted_arg(&main_src, "title:") {
                window_title = title;
            }
            if let Some(w_pos) = main_src.find("width:") {
                let slice = &main_src[w_pos + 6..main_src.len().min(w_pos + 20)];
                if let Ok(w) = slice.trim().split([',', ' ', '\n']).next().unwrap_or("").parse::<u32>() {
                    window_width = w;
                }
            }
            if let Some(h_pos) = main_src.find("height:") {
                let slice = &main_src[h_pos + 7..main_src.len().min(h_pos + 20)];
                if let Ok(h) = slice.trim().split([',', ' ', '\n']).next().unwrap_or("").parse::<u32>() {
                    window_height = h;
                }
            }
        }
    }

    scan_extra_main_files(app_dir, &main_script, &mut electron_apis, &mut node_modules);

    if let Some(ref pre) = preload_script {
        let p = app_dir.join(pre);
        if p.is_file() {
            if let Ok(src) = fs::read_to_string(&p) {
                scan_js_apis(&src, &mut electron_apis, &mut node_modules);
            }
        }
    }

    let native_addons = find_native_addons(app_dir);
    let compatibility =
        build_compatibility_report(&electron_apis, &node_modules, &npm_dependencies, &native_addons);

    let resolved_html = entry_html
        .filter(|p| app_dir.join(p).is_file())
        .or_else(|| find_first_html(app_dir))
        .unwrap_or_else(|| "index.html".to_string());

    let (bloat_bytes, bloat_percent) = match bundle_bytes {
        Some(total) if total > payload_bytes => {
            let saved = total - payload_bytes;
            let pct = (saved as f64 / total as f64) * 100.0;
            (Some(saved), Some(pct))
        }
        _ => (None, None),
    };

    let icon_candidate = find_icon_png(app_dir);

    Ok(AppManifest {
        name,
        product_name,
        version,
        description,
        main_script,
        preload_script,
        entry_html: resolved_html,
        window_title,
        window_width,
        window_height,
        background_color,
        electron_apis: electron_apis.into_iter().collect(),
        node_modules: node_modules.into_iter().collect(),
        npm_dependencies,
        compatibility,
        files_count,
        payload_bytes,
        bundle_bytes,
        bloat_bytes,
        bloat_percent,
        icon_candidate,
        input_kind,
    })
}

/// Stage any supported Electron input (`.asar`, `.dmg`, `.zip`, `.app`, or directory) into `stage_dir` and analyze it.
pub fn stage_input(input: &Path, stage_dir: &Path) -> Result<StagedApp, AsarError> {
    let (kind, resolved, mut bundle_bytes) = resolve_input(input)?;
    if stage_dir.exists() {
        fs::remove_dir_all(stage_dir)?;
    }
    fs::create_dir_all(stage_dir)?;

    let (files_count, payload_bytes) = match kind {
        ElectronInputKind::Dmg => {
            let (c, p, mounted_app_bytes) = stage_dmg(&resolved, stage_dir)?;
            if let Some(ab) = mounted_app_bytes {
                bundle_bytes = Some(ab);
            }
            (c, p)
        }
        ElectronInputKind::Zip => {
            let (c, p, z_bytes) = stage_zip(&resolved, stage_dir)?;
            if let Some(zb) = z_bytes {
                bundle_bytes = Some(zb);
            }
            (c, p)
        }
        _ if resolved.is_file() => {
            let info = inspect_asar(&resolved)?;
            let report = extract_asar(&resolved, stage_dir)?;
            (report.files_extracted + report.unpacked_copied, info.total_payload_bytes)
        }
        _ => copy_dir_recursive(&resolved, stage_dir)?,
    };

    let manifest = analyze_dir(stage_dir, kind, bundle_bytes, files_count, payload_bytes)?;
    Ok(StagedApp {
        app_dir: stage_dir.to_path_buf(),
        manifest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn scores_compatible_and_unsupported_apps() {
        let ok_dir = tempdir().unwrap();
        fs::write(
            ok_dir.path().join("package.json"),
            r#"{"name":"clean","main":"main.js","dependencies":{"keytar":"7.9.0"}}"#,
        )
        .unwrap();
        fs::write(
            ok_dir.path().join("main.js"),
            "import { app, BrowserWindow } from 'electron'; import fs from 'fs'; import pty from 'node-pty';",
        )
        .unwrap();
        fs::write(ok_dir.path().join("index.html"), "<h1>ok</h1>").unwrap();
        let ok_manifest = analyze_dir(ok_dir.path(), ElectronInputKind::Directory, None, 3, 200).unwrap();
        assert_eq!(ok_manifest.compatibility.score_percent, 100);
        assert!(ok_manifest.compatibility.active_capabilities.contains(&"pty".to_string()));
        assert!(ok_manifest.compatibility.active_capabilities.contains(&"keytar".to_string()));

        let bad_dir = tempdir().unwrap();
        fs::create_dir_all(bad_dir.path().join("native")).unwrap();
        fs::write(
            bad_dir.path().join("package.json"),
            r#"{"name":"heavy","main":"main.js","dependencies":{"sharp":"0.33.0","ffi-rs":"1.3.7"}}"#,
        )
        .unwrap();
        fs::write(bad_dir.path().join("main.js"), "const { app } = require('electron');").unwrap();
        fs::write(bad_dir.path().join("native/custom.node"), b"ELF").unwrap();
        let bad_manifest = analyze_dir(bad_dir.path(), ElectronInputKind::Directory, None, 3, 300).unwrap();
        assert_eq!(bad_manifest.compatibility.startup_viability, StartupViability::Blocked);
        assert!(bad_manifest.compatibility.dependency_coverage_pct < 70);
        assert_eq!(bad_manifest.compatibility.native_addons, vec!["native/custom.node"]);
        assert!(bad_manifest.compatibility.unsupported_count >= 3);
    }
}
