//! Ghost Mirror: record one user workflow (a scripted IPC sequence) on two targets, compare
//! step results and the final `userData` state, and turn divergences into a regression golden
//! plus a gaps file for the repair engine.
//!
//! Targets:
//! - `runtime`: the Rust + Boa runtime that ships in the APK, running on the build host
//!   (`electron2apk_rt::session::run_app_session`). Same engine and bootstrap as on Android,
//!   but host filesystem and no WebView.
//! - `desktop`: the app's main process under real Node.js with an `electron` stub module
//!   (ipcMain, app.getPath, BrowserWindow, dialogs, ...). This is a desktop *reference*, not
//!   Electron itself: renderer code and Chromium-only APIs are not exercised.
//!
//! An `android` target (driving the installed APK over adb) is not implemented: it needs an
//! on-device IPC driver. Traces carry their target so one can be added without a format change.

use asar_core::stage_input;
use electron2apk_rt::session::{run_app_session, StepOutcome, Workload, WorkloadStep};
use electron2apk_rt::CompatGap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub const WORKFLOW_SCHEMA: &str = "e2a.mirror.workflow/v1";
pub const TRACE_SCHEMA: &str = "e2a.mirror.trace/v1";
pub const REPORT_SCHEMA: &str = "e2a.mirror.report/v1";
const VOLATILE: &str = "<volatile>";
const MAX_STATE_FILE: u64 = 16 * 1024 * 1024;
const MAX_STATE_FILES: usize = 5_000;

fn default_settle() -> u64 {
    250
}

/// `e2a.mirror.workflow/v1`
///
/// ```json
/// { "schema": "e2a.mirror.workflow/v1", "name": "notes-crud", "settleMs": 250,
///   "volatile": ["updatedAt"], "desktopStubs": ["keytar", "node-pty"],
///   "steps": [ { "invoke": "notes:save", "args": [{ "id": "n1", "title": "A", "body": "x" }] },
///              { "invoke": "notes:list" } ] }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Workflow {
    pub schema: String,
    pub name: String,
    #[serde(default = "default_settle")]
    pub settle_ms: u64,
    pub steps: Vec<WorkloadStep>,
    /// Object keys whose values differ run to run (timestamps, random ids). Redacted everywhere
    /// in step data and in JSON state files before comparison.
    #[serde(default)]
    pub volatile: Vec<String>,
    /// Bare modules replaced by an inert stub on the desktop target (native addons that are not
    /// installed on the build host). The runtime target uses its own adapters for these.
    #[serde(default)]
    pub desktop_stubs: Vec<String>,
}

impl Workflow {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("Failed reading workflow {}: {e}", path.display()))?;
        let wf: Workflow = serde_json::from_str(&text).map_err(|e| format!("Invalid workflow {}: {e}", path.display()))?;
        if wf.schema != WORKFLOW_SCHEMA {
            return Err(format!("Unsupported workflow schema '{}' (expected {WORKFLOW_SCHEMA})", wf.schema));
        }
        if wf.steps.is_empty() {
            return Err("Workflow has no steps".into());
        }
        for s in &wf.desktop_stubs {
            if s.is_empty() || s.contains("..") || s.starts_with('/') || s.contains('\\') {
                return Err(format!("Invalid desktop stub module name '{s}'"));
            }
        }
        Ok(wf)
    }

    fn workload(&self) -> Workload {
        Workload { settle_ms: self.settle_ms, steps: self.steps.clone() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Trace {
    pub schema: String,
    pub target: String,
    pub workflow: String,
    pub init_ok: bool,
    pub init_error: Option<String>,
    pub steps: Vec<StepOutcome>,
    /// `userData`-relative path -> sha256 of the (volatile-redacted, if JSON) contents.
    pub state: BTreeMap<String, String>,
    #[serde(default)]
    pub gaps: Vec<CompatGap>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Divergence {
    pub kind: String,
    pub at: String,
    pub expected: Value,
    pub actual: Value,
}

/// Replace values of volatile keys anywhere in `v`.
pub fn redact(v: &mut Value, volatile: &[String]) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                if volatile.iter().any(|x| x == k) {
                    *val = Value::String(VOLATILE.into());
                } else {
                    redact(val, volatile);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|x| redact(x, volatile)),
        _ => {}
    }
}

/// Replace absolute staging/work paths (which differ per run and per target) with placeholders.
/// Both the given and the canonical form are replaced (macOS `/var` is `/private/var`).
fn scrub_paths(v: &mut Value, pairs: &[(PathBuf, &str)]) {
    let mut needles: Vec<(String, &str)> = Vec::new();
    for (p, ph) in pairs {
        needles.push((p.to_string_lossy().into_owned(), ph));
        if let Ok(c) = p.canonicalize() {
            needles.push((c.to_string_lossy().into_owned(), ph));
        }
    }
    // Longest first so a nested path is not partially replaced by its parent.
    needles.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
    fn walk(v: &mut Value, needles: &[(String, &str)]) {
        match v {
            Value::String(s) => {
                for (n, ph) in needles {
                    if !n.is_empty() && s.contains(n.as_str()) {
                        *s = s.replace(n.as_str(), ph);
                    }
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| walk(x, needles)),
            Value::Object(m) => m.values_mut().for_each(|x| walk(x, needles)),
            _ => {}
        }
    }
    walk(v, &needles);
}

/// Engines format thrown errors differently (stack vs message, `Error: ` prefix). Compare the
/// first line of the message only.
pub fn normalize_error(e: &str) -> String {
    let first = e.lines().next().unwrap_or("").trim();
    first.strip_prefix("Error: ").unwrap_or(first).to_string()
}

fn normalize_steps(steps: &[StepOutcome], volatile: &[String]) -> Vec<StepOutcome> {
    steps
        .iter()
        .map(|s| {
            let mut data = s.data.clone();
            redact(&mut data, volatile);
            StepOutcome { label: s.label.clone(), ok: s.ok, data, error: s.error.as_deref().map(normalize_error) }
        })
        .collect()
}

fn snapshot_state(root: &Path, volatile: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    if !root.is_dir() {
        return Ok(out);
    }
    for entry in walkdir::WalkDir::new(root).follow_links(false).sort_by_file_name() {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.file_type().is_file() {
            continue;
        }
        if out.len() >= MAX_STATE_FILES {
            return Err(format!("userData has more than {MAX_STATE_FILES} files; refusing to snapshot"));
        }
        let rel = entry.path().strip_prefix(root).map_err(|e| e.to_string())?.to_string_lossy().replace('\\', "/");
        let len = entry.metadata().map_err(|e| e.to_string())?.len();
        let digest = if len > MAX_STATE_FILE {
            format!("oversized:{len}")
        } else {
            let bytes = fs::read(entry.path()).map_err(|e| e.to_string())?;
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(mut v) => {
                    redact(&mut v, volatile);
                    format!("{:x}", Sha256::digest(crate::repair::registry::model::canonical_json(&v).as_bytes()))
                }
                Err(_) => format!("{:x}", Sha256::digest(&bytes)),
            }
        };
        out.insert(rel, digest);
    }
    Ok(out)
}

struct Staged {
    _dir: tempfile::TempDir,
    app_dir: PathBuf,
    main: String,
}

fn stage(input: &Path) -> Result<Staged, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let staged = stage_input(input, &dir.path().join("stage")).map_err(|e| format!("Stage error: {e}"))?;
    Ok(Staged { app_dir: staged.app_dir.clone(), main: staged.manifest.main_script.clone(), _dir: dir })
}

/// Run on the Boa runtime that ships in the APK (host build).
pub fn record_runtime(input: &Path, wf: &Workflow) -> Result<Trace, String> {
    let staged = stage(input)?;
    let work = tempfile::tempdir().map_err(|e| e.to_string())?;
    let started = Instant::now();
    let mut rep = run_app_session(&staged.app_dir, &staged.main, work.path(), None, &wf.workload())?;
    let pairs = [(work.path().join("files").join("userData"), "<userData>"), (staged.app_dir.clone(), "<app>"), (work.path().to_path_buf(), "<work>")];
    for s in &mut rep.steps {
        scrub_paths(&mut s.data, &pairs);
    }
    Ok(Trace {
        schema: TRACE_SCHEMA.into(),
        target: "runtime".into(),
        workflow: wf.name.clone(),
        init_ok: rep.init_ok,
        init_error: rep.init_error,
        steps: rep.steps,
        state: snapshot_state(&work.path().join("files").join("userData"), &wf.volatile)?,
        gaps: rep.gaps,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

const ELECTRON_STUB: &str = r#"
const S = globalThis.__e2aMirror;
const noop = () => {};
const listeners = (map) => ({
  on: (ch, fn) => { const k = String(ch); if (!map.has(k)) map.set(k, []); map.get(k).push(fn); },
  once: (ch, fn) => { const k = String(ch); const w = (...a) => { map.set(k, (map.get(k) || []).filter((f) => f !== w)); fn(...a); }; if (!map.has(k)) map.set(k, []); map.get(k).push(w); },
  removeListener: (ch, fn) => { const k = String(ch); map.set(k, (map.get(k) || []).filter((f) => f !== fn)); },
  removeAllListeners: (ch) => { if (ch === undefined) map.clear(); else map.delete(String(ch)); },
});
export const app = {
  getPath: (n) => (n === 'temp' ? S.temp : n === 'documents' ? S.documents : S.userData),
  getName: () => S.name, getVersion: () => S.version, getAppPath: () => S.appDir, getLocale: () => 'en-US',
  whenReady: () => Promise.resolve(), isReady: () => true, on: noop, once: noop, quit: noop, exit: noop,
  isPackaged: false, requestSingleInstanceLock: () => true, setAppUserModelId: noop, setName: noop,
  commandLine: { appendSwitch: noop, hasSwitch: () => false }, dock: { hide: noop, show: noop },
};
export const ipcMain = {
  handle: (ch, fn) => { S.handlers.set(String(ch), fn); },
  handleOnce: (ch, fn) => { S.handlers.set(String(ch), (...a) => { S.handlers.delete(String(ch)); return fn(...a); }); },
  removeHandler: (ch) => { S.handlers.delete(String(ch)); },
  ...listeners(S.listeners),
};
export class BrowserWindow {
  constructor() {
    this.webContents = { send: (ch, ...args) => S.events.push({ ch, args }), on: noop, once: noop, openDevTools: noop, setWindowOpenHandler: noop, session: {} };
    S.windows.push(this);
  }
  loadFile() { return Promise.resolve(); } loadURL() { return Promise.resolve(); }
  on() {} once() {} show() {} hide() {} focus() {} close() {} setMenu() {} setMenuBarVisibility() {}
  setTitle(t) { S.title = String(t); } isDestroyed() { return false; }
  static getAllWindows() { return S.windows; } static getFocusedWindow() { return S.windows[0] || null; }
}
export const Menu = { buildFromTemplate: (items) => ({ items, popup: noop }), setApplicationMenu: noop, getApplicationMenu: () => null };
export const dialog = {
  showOpenDialog: async () => ({ canceled: true, filePaths: [] }), showSaveDialog: async () => ({ canceled: true, filePath: undefined }),
  showMessageBox: async () => ({ response: 0 }), showErrorBox: noop,
};
export const shell = { openExternal: async () => {}, openPath: async () => '', showItemInFolder: noop };
let clip = '';
export const clipboard = { readText: () => clip, writeText: (t) => { clip = String(t); } };
export const nativeTheme = { shouldUseDarkColors: false, themeSource: 'system', on: noop };
export const contextBridge = { exposeInMainWorld: noop };
export const ipcRenderer = { invoke: async () => undefined, send: noop, on: noop };
export const globalShortcut = { register: () => true, unregister: noop, unregisterAll: noop };
export const screen = { getPrimaryDisplay: () => ({ workAreaSize: { width: 1280, height: 800 }, scaleFactor: 1 }) };
export const session = { defaultSession: { webRequest: { onHeadersReceived: noop, onBeforeRequest: noop }, setPermissionRequestHandler: noop } };
export const protocol = { registerSchemesAsPrivileged: noop, handle: noop, registerFileProtocol: noop };
export const safeStorage = { isEncryptionAvailable: () => false };
export class Notification { show() {} static isSupported() { return false; } }
export default { app, ipcMain, BrowserWindow, Menu, dialog, shell, clipboard, nativeTheme, contextBridge, ipcRenderer, globalShortcut, screen, session, protocol, safeStorage, Notification };
"#;

const INERT_STUB: &str = r#"
const inert = new Proxy(function () {}, {
  get: (_t, k) => (k === 'then' ? undefined : k === Symbol.toPrimitive ? () => '' : inert),
  apply: () => inert,
  construct: () => inert,
});
export default inert;
"#;

const DRIVER: &str = r#"
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const [planPath, outPath] = process.argv.slice(2);
const plan = JSON.parse(fs.readFileSync(planPath, 'utf8'));
globalThis.__e2aMirror = { ...plan.env, handlers: new Map(), listeners: new Map(), events: [], windows: [], title: '' };
const S = globalThis.__e2aMirror;
const out = { initOk: true, initError: null, steps: [] };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
try {
  const main = path.join(plan.appDir, plan.main);
  if (plan.main.endsWith('.cjs') || (!plan.esm && !plan.main.endsWith('.mjs'))) {
    const { createRequire } = await import('node:module');
    createRequire(main)(main);
  } else {
    await import(pathToFileURL(main).href);
  }
} catch (e) {
  out.initOk = false;
  out.initError = String(e && (e.stack || e.message || e));
}
await wait(plan.settleMs);
const clone = (v) => (v === undefined ? null : JSON.parse(JSON.stringify(v)));
if (out.initOk) {
  for (const step of plan.steps) {
    if (step.invoke) {
      const label = 'invoke ' + step.invoke;
      const fn = S.handlers.get(step.invoke);
      if (!fn) { out.steps.push({ label, ok: false, data: null, error: 'No ipcMain.handle registered for channel: ' + step.invoke }); continue; }
      const timeout = step.timeoutMs || 2000;
      try {
        const res = await Promise.race([
          Promise.resolve().then(() => fn({ sender: S.windows[0]?.webContents || {} }, ...(step.args || []))),
          wait(timeout).then(() => { throw new Error('IPC handler timed out'); }),
        ]);
        out.steps.push({ label, ok: true, data: clone(res), error: null });
      } catch (e) {
        out.steps.push({ label, ok: false, data: null, error: String(e && (e.stack || e.message || e)) });
      }
    } else if (step.send) {
      for (const fn of [...(S.listeners.get(step.send) || [])]) {
        try { fn({ sender: S.windows[0]?.webContents || {}, reply: () => {} }, ...(step.args || [])); } catch (_) {}
      }
      await wait(10);
      out.steps.push({ label: 'send ' + step.send, ok: true, data: null, error: null });
    } else if (step.waitMs) {
      await wait(step.waitMs);
    }
  }
}
fs.writeFileSync(outPath, JSON.stringify(out));
process.exit(0);
"#;

/// Run the main process under real Node.js with an `electron` stub (desktop reference).
pub fn record_desktop(input: &Path, wf: &Workflow, node_bin: &str) -> Result<Trace, String> {
    let staged = stage(input)?;
    let work = tempfile::tempdir().map_err(|e| e.to_string())?;
    let nm = staged.app_dir.join("node_modules");
    let write_pkg = |name: &str, body: &str| -> Result<(), String> {
        let dir = nm.join(name);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        fs::write(
            dir.join("package.json"),
            json!({ "name": name, "version": "0.0.0-e2a-mirror", "type": "module", "main": "index.mjs" }).to_string(),
        )
        .map_err(|e| e.to_string())?;
        fs::write(dir.join("index.mjs"), body).map_err(|e| e.to_string())
    };
    write_pkg("electron", ELECTRON_STUB)?;
    for s in &wf.desktop_stubs {
        write_pkg(s, INERT_STUB)?;
    }
    let pkg: Value = fs::read_to_string(staged.app_dir.join("package.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    let user_data = work.path().join("userData");
    for d in ["userData", "temp", "documents"] {
        fs::create_dir_all(work.path().join(d)).map_err(|e| e.to_string())?;
    }
    let plan = json!({
        "appDir": staged.app_dir, "main": staged.main, "esm": pkg["type"] == "module",
        "settleMs": wf.settle_ms, "steps": wf.steps,
        "env": {
            "userData": user_data, "temp": work.path().join("temp"), "documents": work.path().join("documents"),
            "appDir": staged.app_dir, "name": pkg["productName"].as_str().or(pkg["name"].as_str()).unwrap_or("app"),
            "version": pkg["version"].as_str().unwrap_or("0.0.0"),
        },
    });
    let plan_path = work.path().join("plan.json");
    let out_path = work.path().join("out.json");
    let driver = work.path().join("driver.mjs");
    fs::write(&plan_path, plan.to_string()).map_err(|e| e.to_string())?;
    fs::write(&driver, DRIVER).map_err(|e| e.to_string())?;
    let started = Instant::now();
    let mut child = Command::new(node_bin)
        .arg(&driver)
        .arg(&plan_path)
        .arg(&out_path)
        .current_dir(work.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed starting Node.js ({node_bin}): {e}"))?;
    let budget = Duration::from_millis(wf.settle_ms + 30_000 + wf.steps.iter().map(|s| s.timeout_ms.unwrap_or(2000) + s.wait_ms.unwrap_or(0)).sum::<u64>());
    loop {
        if child.try_wait().map_err(|e| e.to_string())?.is_some() {
            break;
        }
        if started.elapsed() > budget {
            let _ = child.kill();
            return Err(format!("desktop reference exceeded {} ms", budget.as_millis()));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    let raw = fs::read_to_string(&out_path).map_err(|_| {
        format!("desktop reference produced no trace: {}", String::from_utf8_lossy(&output.stderr).lines().take(5).collect::<Vec<_>>().join(" | "))
    })?;
    let v: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    let mut steps: Vec<StepOutcome> = serde_json::from_value(v["steps"].clone()).map_err(|e| e.to_string())?;
    let pairs = [(user_data.clone(), "<userData>"), (staged.app_dir.clone(), "<app>"), (work.path().to_path_buf(), "<work>")];
    for s in &mut steps {
        scrub_paths(&mut s.data, &pairs);
    }
    Ok(Trace {
        schema: TRACE_SCHEMA.into(),
        target: "desktop".into(),
        workflow: wf.name.clone(),
        init_ok: v["initOk"].as_bool().unwrap_or(false),
        init_error: v["initError"].as_str().map(String::from),
        steps,
        state: snapshot_state(&user_data, &wf.volatile)?,
        gaps: Vec::new(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Compare `actual` against `expected` after volatile redaction and error normalization.
pub fn compare(expected: &Trace, actual: &Trace, volatile: &[String]) -> Vec<Divergence> {
    let mut d = Vec::new();
    if expected.init_ok != actual.init_ok {
        d.push(Divergence {
            kind: "init".into(),
            at: "startup".into(),
            expected: json!({ "ok": expected.init_ok, "error": expected.init_error.as_deref().map(normalize_error) }),
            actual: json!({ "ok": actual.init_ok, "error": actual.init_error.as_deref().map(normalize_error) }),
        });
    }
    let (e, a) = (normalize_steps(&expected.steps, volatile), normalize_steps(&actual.steps, volatile));
    for i in 0..e.len().max(a.len()) {
        let (x, y) = (e.get(i), a.get(i));
        if x != y {
            d.push(Divergence {
                kind: "step".into(),
                at: format!("#{i} {}", x.or(y).map(|s| s.label.as_str()).unwrap_or("?")),
                expected: serde_json::to_value(x).unwrap_or(Value::Null),
                actual: serde_json::to_value(y).unwrap_or(Value::Null),
            });
        }
    }
    let keys: std::collections::BTreeSet<&String> = expected.state.keys().chain(actual.state.keys()).collect();
    for k in keys {
        let (x, y) = (expected.state.get(k), actual.state.get(k));
        if x != y {
            d.push(Divergence { kind: "state".into(), at: format!("userData/{k}"), expected: json!(x), actual: json!(y) });
        }
    }
    d
}

fn write_json(path: &Path, v: &impl Serialize) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    fs::write(path, serde_json::to_vec_pretty(v).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

/// Record both targets, compare, and write the report, both traces, a regression golden (the
/// desktop trace that `mirror check` replays against the runtime) and, on divergence, the
/// runtime's compatibility gaps in the format `repair run --gaps` accepts.
pub fn cmd_compare(input: &Path, workflow: &Path, out: &Path, node_bin: Option<String>) -> Result<(), String> {
    let wf = Workflow::load(workflow)?;
    let node = node_bin.unwrap_or_else(crate::repair::find_node_bin);
    println!("Ghost Mirror: {} ({} steps)", wf.name, wf.steps.len());
    let desktop = record_desktop(input, &wf, &node)?;
    println!("  desktop reference : init {} · {} steps · {} state files · {} ms", ok(desktop.init_ok), desktop.steps.len(), desktop.state.len(), desktop.elapsed_ms);
    let runtime = record_runtime(input, &wf)?;
    println!("  android runtime   : init {} · {} steps · {} state files · {} gaps · {} ms (host build of the APK runtime)", ok(runtime.init_ok), runtime.steps.len(), runtime.state.len(), runtime.gaps.len(), runtime.elapsed_ms);
    let divergences = compare(&desktop, &runtime, &wf.volatile);
    fs::create_dir_all(out).map_err(|e| e.to_string())?;
    write_json(&out.join("desktop.trace.json"), &desktop)?;
    write_json(&out.join("runtime.trace.json"), &runtime)?;
    let golden = out.join(format!("{}.golden.json", safe_name(&wf.name)));
    write_json(&golden, &json!({ "workflow": wf, "expected": desktop }))?;
    let gaps_path = out.join("__e2a_compat_gaps.json");
    let has_gaps = !divergences.is_empty() && !runtime.gaps.is_empty();
    if has_gaps {
        fs::write(&gaps_path, electron2apk_rt::gaps::gap_report_json(&runtime.gaps).to_string()).map_err(|e| e.to_string())?;
    }
    let report = json!({
        "schema": REPORT_SCHEMA, "workflow": wf.name, "input": input.display().to_string(),
        "targets": ["desktop (Node.js + electron stub)", "runtime (host build of the APK runtime)"],
        "equivalent": divergences.is_empty(), "divergences": divergences,
        "golden": golden.display().to_string(),
        "repairGaps": has_gaps.then(|| gaps_path.display().to_string()),
        "notExercised": [
            "renderer / WebView",
            "Android device behavior (no android target yet)",
            "Chromium-only Electron APIs (stubbed on desktop)",
            "native adapters (sqlite, keytar, pty) on the runtime target use host fallbacks, not the Android JNI implementations",
            "modules listed in desktopStubs (inert on desktop)",
        ],
    });
    write_json(&out.join("mirror-report.json"), &report)?;
    if divergences.is_empty() {
        println!("  result            : EQUIVALENT on {} steps and {} state files", desktop.steps.len(), desktop.state.len());
    } else {
        println!("  result            : {} DIVERGENCE(S)", divergences.len());
        for dv in divergences.iter().take(10) {
            println!("    - [{}] {}", dv.kind, dv.at);
        }
        if has_gaps {
            println!("  repair handoff    : electron2apk repair run {} --gaps {}", input.display(), gaps_path.display());
        }
    }
    println!("  regression golden : {}  (replay: electron2apk mirror check {} --golden <file>)", golden.display(), input.display());
    println!("  report            : {}", out.join("mirror-report.json").display());
    if divergences.is_empty() { Ok(()) } else { Err(format!("{} divergence(s) between desktop and runtime", divergences.len())) }
}

/// Regression test: replay a golden workflow on the runtime and compare with the stored trace.
pub fn cmd_check(input: &Path, golden: &Path) -> Result<(), String> {
    let text = fs::read_to_string(golden).map_err(|e| format!("Failed reading golden {}: {e}", golden.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let wf: Workflow = serde_json::from_value(v["workflow"].clone()).map_err(|e| format!("golden workflow: {e}"))?;
    let expected: Trace = serde_json::from_value(v["expected"].clone()).map_err(|e| format!("golden trace: {e}"))?;
    let actual = record_runtime(input, &wf)?;
    let d = compare(&expected, &actual, &wf.volatile);
    if d.is_empty() {
        println!("mirror check {}: PASS ({} steps, {} state files)", wf.name, actual.steps.len(), actual.state.len());
        Ok(())
    } else {
        for dv in &d {
            println!("  - [{}] {}\n      expected {}\n      actual   {}", dv.kind, dv.at, dv.expected, dv.actual);
        }
        Err(format!("mirror check {}: {} divergence(s)", wf.name, d.len()))
    }
}

fn ok(b: bool) -> &'static str {
    if b { "ok" } else { "FAILED" }
}

fn safe_name(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn node_ok() -> bool {
        Command::new(crate::repair::find_node_bin()).arg("--version").output().is_ok_and(|o| o.status.success())
    }

    fn app(dir: &Path, main: &str) {
        fs::write(dir.join("package.json"), r#"{"name":"mirror-app","version":"1.0.0","main":"main.cjs"}"#).unwrap();
        fs::write(dir.join("main.cjs"), main).unwrap();
        fs::write(dir.join("index.html"), "<html></html>").unwrap();
    }

    const NOTES_APP: &str = r#"
const { app, ipcMain } = require('electron');
const fs = require('fs'); const path = require('path'); const crypto = require('crypto');
const dir = () => { const d = path.join(app.getPath('userData'), 'notes'); fs.mkdirSync(d, { recursive: true }); return d; };
ipcMain.handle('notes:save', (_e, n) => {
  const note = { id: n.id, body: n.body, sha: crypto.createHash('sha256').update(n.body).digest('hex'), updatedAt: Date.now() };
  fs.writeFileSync(path.join(dir(), n.id + '.json'), JSON.stringify(note));
  return note;
});
ipcMain.handle('notes:list', () => fs.readdirSync(dir()).sort());
ipcMain.handle('boom', () => { throw new Error('kaput'); });
"#;

    fn wf(steps: Vec<WorkloadStep>) -> Workflow {
        Workflow { schema: WORKFLOW_SCHEMA.into(), name: "t".into(), settle_ms: 20, steps, volatile: vec!["updatedAt".into()], desktop_stubs: vec![] }
    }

    #[test]
    fn redact_and_error_normalization() {
        let mut v = json!({ "a": 1, "updatedAt": 5, "n": [{ "updatedAt": 6, "b": 2 }] });
        redact(&mut v, &["updatedAt".into()]);
        assert_eq!(v, json!({ "a": 1, "updatedAt": VOLATILE, "n": [{ "updatedAt": VOLATILE, "b": 2 }] }));
        assert_eq!(normalize_error("Error: kaput\n    at foo (x.js:1)"), "kaput");
    }

    #[test]
    fn desktop_and_runtime_agree_on_a_notes_workflow_and_check_replays_golden() {
        if !node_ok() {
            eprintln!("skipping: Node.js not found");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("app");
        fs::create_dir_all(&a).unwrap();
        app(&a, NOTES_APP);
        let step = |ch: &str, args: Vec<Value>| WorkloadStep { invoke: Some(ch.into()), args, ..Default::default() };
        let w = wf(vec![
            step("notes:save", vec![json!({ "id": "n1", "body": "héllo" })]),
            step("notes:save", vec![json!({ "id": "n2", "body": "" })]),
            step("notes:list", vec![]),
            step("boom", vec![]),
            step("missing:channel", vec![]),
        ]);
        let wpath = tmp.path().join("wf.json");
        fs::write(&wpath, serde_json::to_string(&w).unwrap()).unwrap();
        let out = tmp.path().join("out");
        cmd_compare(&a, &wpath, &out, None).unwrap();
        let golden = out.join("t.golden.json");
        cmd_check(&a, &golden).unwrap();
        let desktop: Trace = serde_json::from_slice(&fs::read(out.join("desktop.trace.json")).unwrap()).unwrap();
        assert_eq!(desktop.state.len(), 2);
        assert_eq!(normalize_error(desktop.steps[3].error.as_deref().unwrap()), "kaput");
    }

    #[test]
    fn divergence_is_reported_with_a_golden_and_check_fails() {
        if !node_ok() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("app");
        fs::create_dir_all(&a).unwrap();
        // Behaves differently on the two targets: the desktop stub reports a fixed userData,
        // so we key behavior on an API the runtime implements differently from Node.
        app(&a, r#"
const { ipcMain } = require('electron');
ipcMain.handle('platform', () => process.platform);
"#);
        let w = wf(vec![WorkloadStep { invoke: Some("platform".into()), ..Default::default() }]);
        let wpath = tmp.path().join("wf.json");
        fs::write(&wpath, serde_json::to_string(&w).unwrap()).unwrap();
        let out = tmp.path().join("out");
        let err = cmd_compare(&a, &wpath, &out, None).unwrap_err();
        assert!(err.contains("divergence"), "{err}");
        let report: Value = serde_json::from_slice(&fs::read(out.join("mirror-report.json")).unwrap()).unwrap();
        assert_eq!(report["equivalent"], false);
        assert_eq!(report["divergences"][0]["kind"], "step");
        assert!(cmd_check(&a, &out.join("t.golden.json")).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// compare() is reflexive, symmetric in emptiness, and blind to volatile keys only.
        #[test]
        fn pbt_compare_properties(
            vals in prop::collection::vec((any::<bool>(), "[a-z]{0,6}", any::<i32>()), 0..6),
            vol in any::<i64>(),
            flip in any::<prop::sample::Index>(),
        ) {
            let steps: Vec<StepOutcome> = vals.iter().map(|(ok, s, n)| StepOutcome {
                label: format!("invoke {s}"), ok: *ok, data: json!({ "s": s, "n": n, "updatedAt": vol }), error: None,
            }).collect();
            let t = Trace { schema: TRACE_SCHEMA.into(), target: "x".into(), workflow: "w".into(), init_ok: true, init_error: None,
                steps: steps.clone(), state: BTreeMap::new(), gaps: vec![], elapsed_ms: 0 };
            let volatile = vec!["updatedAt".to_string()];
            prop_assert!(compare(&t, &t, &volatile).is_empty());
            let mut u = t.clone();
            for s in &mut u.steps { s.data["updatedAt"] = json!(vol.wrapping_add(1)); }
            prop_assert!(compare(&t, &u, &volatile).is_empty());
            if !steps.is_empty() {
                let i = flip.index(steps.len());
                let mut w = t.clone();
                w.steps[i].data["n"] = json!(vals[i].2 as i64 + 1);
                let d = compare(&t, &w, &volatile);
                prop_assert_eq!(d.len(), 1);
                prop_assert_eq!(compare(&w, &t, &volatile).len(), 1);
                let prefix = format!("#{} ", i);
                prop_assert!(d[0].at.starts_with(&prefix));
            }
        }
    }
}
