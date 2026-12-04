mod adapters;
mod bootstrap;
mod engine;
pub mod gaps;
pub mod ipc_policy;
pub mod memory;
mod module_loader;
#[cfg(all(feature = "pty", unix))]
mod pty;
pub mod session;
pub mod touch;

pub use gaps::{CompatGap, GapEvent};

/// Directory (inside the staged app) holding approved compatibility adapters.
/// Must not start with `_` or `.`: aapt2's default ignore-assets pattern drops those.
pub const ADAPTERS_DIR_NAME: &str = "e2a-adapters";
/// Adapter registry file inside [`ADAPTERS_DIR_NAME`].
pub const ADAPTERS_MANIFEST_NAME: &str = "manifest.json";

use base64::Engine as _;
use boa_engine::builtins::promise::PromiseState;
use boa_engine::module::Module;
use boa_engine::object::builtins::{JsArrayBuffer, JsTypedArray, JsUint8Array};
use boa_engine::{
    js_string, object::ObjectInitializer, property::Attribute, Context, JsArgs, JsError,
    JsNativeError, JsResult, JsValue, NativeFunction, Source,
};
use engine::JsMainEngine;
#[cfg(feature = "zlib")]
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
#[cfg(feature = "zlib")]
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
#[cfg(feature = "zlib")]
use flate2::Compression;
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use module_loader::E2AModuleLoader;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowConfig {
    pub ok: bool,
    pub title: String,
    pub entry_html: String,
    pub entry_query: String,
    pub preload_script: Option<String>,
    pub background_color: String,
    pub width: u32,
    pub height: u32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RendererEvent {
    pub channel: String,
    pub args: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcResponse {
    pub ok: bool,
    pub data: serde_json::Value,
    pub error: Option<String>,
    pub duration_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetrySnapshot {
    pub engine: String,
    pub vm_rss_kb: u64,
    pub threads: u64,
    pub uptime_ms: u64,
    pub ipc_count: u64,
    pub avg_ipc_us: u64,
    pub last_ipc_us: u64,
    pub total_ipc_us: u64,
    pub compat_gaps_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_heap_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boa_heap_bytes: Option<u64>,
    pub boa_heap_source: &'static str,
}

enum RuntimeCmd {
    Init {
        files_dir: PathBuf,
        cache_dir: PathBuf,
        app_dir: PathBuf,
        main_script_rel: String,
        app_name: String,
        app_version: String,
        allowed_caps_json: String,
        reply: mpsc::Sender<WindowConfig>,
    },
    InvokeIpc {
        channel: String,
        args_json: String,
        reply: mpsc::Sender<IpcResponse>,
    },
    SendIpc {
        channel: String,
        args_json: String,
    },
    #[cfg(all(feature = "pty", unix))]
    PtyData {
        id: u32,
        data: String,
    },
    #[cfg(all(feature = "pty", unix))]
    PtyExit {
        id: u32,
        exit_code: i32,
    },
}

struct TimerEntry {
    id: u64,
    fire_at: Instant,
    interval: Option<Duration>,
}

struct SharedBridge {
    cmd_tx: mpsc::Sender<RuntimeCmd>,
    renderer_events: Arc<Mutex<Vec<RendererEvent>>>,
    has_renderer_events: Arc<AtomicBool>,
    start_instant: Instant,
    ipc_count: AtomicU64,
    total_ipc_us: AtomicU64,
    last_ipc_us: AtomicU64,
    compat_gaps_count: AtomicU64,
}

struct WorkerState {
    files_dir: PathBuf,
    cache_dir: PathBuf,
    app_dir: PathBuf,
    user_data_dir: PathBuf,
    docs_dir: PathBuf,
    extra_allowed_roots: Vec<PathBuf>,
    app_name: String,
    app_version: String,
    allowed_caps: HashSet<String>,
    ipc_policy: Option<ipc_policy::IpcPolicy>,
    touch: touch::Features,
    window_cfg: WindowConfig,
    clipboard_text: String,
    pending_ipc: HashMap<u64, PendingInvoke>,
    timers: Vec<TimerEntry>,
    compat_gaps: Vec<CompatGap>,
    compat_gaps_counter: Option<Arc<AtomicU64>>,
    renderer_events: Arc<Mutex<Vec<RendererEvent>>>,
    has_renderer_events: Arc<AtomicBool>,
    #[allow(dead_code)]
    cmd_tx: mpsc::Sender<RuntimeCmd>,
    next_req_id: u64,
    uuid_seq: u64,
}

struct PendingInvoke {
    reply: mpsc::Sender<IpcResponse>,
    started: Instant,
    deadline: Instant,
}

// The Android picker may wait for the user for up to 180 seconds.
const IPC_HANDLER_TIMEOUT: Duration = Duration::from_secs(185);

fn ipc_failure(error: impl Into<String>) -> IpcResponse {
    IpcResponse { ok: false, data: serde_json::Value::Null, error: Some(error.into()), duration_us: 0 }
}

thread_local! {
    static WORKER_STATE: RefCell<Option<WorkerState>> = const { RefCell::new(None) };
}

static BRIDGE: OnceLock<SharedBridge> = OnceLock::new();

#[cfg(target_os = "android")]
extern "C" {
    fn __android_log_write(
        prio: i32,
        tag: *const std::ffi::c_char,
        text: *const std::ffi::c_char,
    ) -> i32;
}

fn android_log(level: &str, msg: &str) {
    #[cfg(target_os = "android")]
    {
        use std::ffi::CString;
        let prio = match level {
            "error" => 6,
            "warn" => 5,
            _ => 4,
        };
        if let (Ok(tag), Ok(cmsg)) = (CString::new("Electron2ApkRt"), CString::new(msg)) {
            unsafe {
                __android_log_write(prio, tag.as_ptr(), cmsg.as_ptr());
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        eprintln!("[Electron2ApkRt:{level}] {msg}");
    }
}

fn ensure_bridge() -> &'static SharedBridge {
    BRIDGE.get_or_init(|| {
        let (cmd_tx, cmd_rx) = mpsc::channel::<RuntimeCmd>();
        let renderer_events = Arc::new(Mutex::new(Vec::new()));
        let has_renderer_events = Arc::new(AtomicBool::new(false));
        let events_clone = Arc::clone(&renderer_events);
        let has_clone = Arc::clone(&has_renderer_events);
        let worker_tx = cmd_tx.clone();

        thread::Builder::new()
            .name("electron-main-rs".into())
            .stack_size(12 * 1024 * 1024)
            .spawn(move || run_worker_loop(cmd_rx, worker_tx, events_clone, has_clone))
            .expect("failed to spawn electron-main-rs thread");

        SharedBridge {
            cmd_tx,
            renderer_events,
            has_renderer_events,
            start_instant: Instant::now(),
            ipc_count: AtomicU64::new(0),
            total_ipc_us: AtomicU64::new(0),
            last_ipc_us: AtomicU64::new(0),
            compat_gaps_count: AtomicU64::new(0),
        }
    })
}

fn with_state<R>(f: impl FnOnce(&mut WorkerState) -> R) -> R {
    WORKER_STATE.with(|cell| {
        let mut opt = cell.borrow_mut();
        let st = opt.as_mut().expect("WorkerState not initialized");
        f(st)
    })
}

fn require_cap(cap: &str) -> Result<(), String> {
    with_state(|s| {
        if s.allowed_caps.is_empty() || s.allowed_caps.contains("*") || s.allowed_caps.contains(cap)
        {
            Ok(())
        } else {
            Err(format!(
                "Capability '{cap}' is disabled by specialized APK policy"
            ))
        }
    })
}

fn validate_ipc_channel(channel: &str) -> Result<(), String> {
    if channel.is_empty() || channel.len() > 256 {
        return Err(format!("Invalid IPC channel length: {}", channel.len()));
    }
    if channel.chars().any(|c| c.is_control()) {
        return Err("Invalid control character in IPC channel".into());
    }
    Ok(())
}

fn allow_app_ipc(channel: &str, direction: ipc_policy::Direction) -> bool {
    validate_ipc_channel(channel).is_ok()
        && !channel.starts_with("__e2a:")
        && with_state(|state| {
            state.ipc_policy.as_ref().is_none_or(|policy| policy.allows(direction, channel))
        })
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut joined = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                joined.pop();
            }
            #[cfg(windows)]
            Component::Prefix(prefix) => match prefix.kind() {
                std::path::Prefix::VerbatimDisk(drive) => {
                    joined.push(format!("{}:", char::from(drive)));
                }
                std::path::Prefix::VerbatimUNC(server, share) => {
                    let mut root = std::ffi::OsString::from(r"\\");
                    root.push(server);
                    root.push(r"\");
                    root.push(share);
                    joined.push(root);
                }
                _ => joined.push(prefix.as_os_str()),
            },
            _ => joined.push(comp.as_os_str()),
        }
    }
    joined
}

fn path_for_js(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text.into_owned()
    }
}

fn resolve_sandbox_path(state: &WorkerState, input: &str) -> Result<PathBuf, String> {
    let resolved = normalize_path(&state.app_dir.join(input));
    let allowed_roots = [
        &state.files_dir,
        &state.cache_dir,
        &state.app_dir,
        &state.user_data_dir,
        &state.docs_dir,
    ];
    let allowed = |path: &Path| {
        allowed_roots.iter().copied().chain(&state.extra_allowed_roots)
            .any(|root| path.starts_with(root))
    };
    if !allowed(&resolved) {
        return Err("EACCES: path is outside app storage".into());
    }
    for ancestor in resolved.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => {
                let canonical = ancestor.canonicalize().map_err(|e| fs_error(&e))?;
                if !allowed(&normalize_path(&canonical)) {
                    return Err("EACCES: canonical path is outside app storage".into());
                }
                return Ok(resolved);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(fs_error(&e)),
        }
    }
    Err("EACCES: path has no accessible ancestor".into())
}

fn fs_error(error: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    let code = match error.kind() {
        NotFound => "ENOENT",
        AlreadyExists => "EEXIST",
        NotADirectory => "ENOTDIR",
        IsADirectory => "EISDIR",
        PermissionDenied => "EACCES",
        _ => "EIO",
    };
    format!("{code}: {error}")
}

fn js_err(msg: impl Into<String>) -> boa_engine::JsError {
    JsNativeError::error().with_message(msg.into()).into()
}

fn arg_str(args: &[JsValue], idx: usize, ctx: &mut Context) -> JsResult<String> {
    Ok(args
        .get_or_undefined(idx)
        .to_string(ctx)?
        .to_std_string_escaped())
}

fn host_read_file(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    if path.is_dir() {
        return Err(js_err("EISDIR: illegal operation on a directory, read"));
    }
    // Node decodes invalid UTF-8 as U+FFFD instead of throwing; match that.
    let bytes = fs::read(&path).map_err(|e| js_err(fs_error(&e)))?;
    let content = String::from_utf8_lossy(&bytes);
    Ok(JsValue::from(js_string!(content.as_ref())))
}

fn extract_typed_bytes(val: &JsValue, ctx: &mut Context) -> JsResult<Vec<u8>> {
    let obj = val
        .as_object()
        .ok_or_else(|| js_err("Expected Uint8Array or TypedArray"))?;
    let ta = JsTypedArray::from_object(obj.clone())?;
    let offset = ta.byte_offset(ctx)?;
    let len = ta.byte_length(ctx)?;
    let buf_val = ta.buffer(ctx)?;
    let buf_obj = buf_val
        .as_object()
        .ok_or_else(|| js_err("TypedArray missing ArrayBuffer"))?;
    let ab = JsArrayBuffer::from_object(buf_obj.clone())?;
    let data = ab
        .data()
        .ok_or_else(|| js_err("Detached ArrayBuffer"))?;
    let end = offset.saturating_add(len).min(data.len());
    Ok(data[offset.min(end)..end].to_vec())
}

fn bytes_to_uint8_array(bytes: Vec<u8>, ctx: &mut Context) -> JsResult<JsValue> {
    let ab = JsArrayBuffer::from_byte_block(bytes, ctx)?;
    let u8a = JsUint8Array::from_array_buffer(ab, ctx)?;
    Ok(u8a.into())
}

fn host_read_file_bytes(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    if path.is_dir() {
        return Err(js_err("EISDIR: cannot read directory as a file"));
    }
    let bytes = fs::read(&path).map_err(|error| js_err(fs_error(&error)))?;
    bytes_to_uint8_array(bytes, ctx)
}

fn host_write_file_bytes(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let bytes = extract_typed_bytes(args.get_or_undefined(1), ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    if path.is_dir() {
        return Err(js_err("EISDIR: illegal operation on a directory, open"));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| js_err(fs_error(&e)))?;
    }
    fs::write(&path, &bytes).map_err(|e| js_err(fs_error(&e)))?;
    adapters::sync_saf_path(&path.to_string_lossy()).map_err(js_err)?;
    Ok(JsValue::from(true))
}

fn host_bytes_to_b64(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let bytes = extract_typed_bytes(args.get_or_undefined(0), ctx)?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
    Ok(JsValue::from(js_string!(b64)))
}

fn host_b64_to_bytes(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let raw = arg_str(args, 0, ctx)?;
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        .collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(cleaned.trim_end_matches('=').as_bytes()))
        .unwrap_or_default();
    bytes_to_uint8_array(bytes, ctx)
}

/// Lowercase hex-encoded SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes).iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn host_sha256_typed(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let bytes = extract_typed_bytes(args.get_or_undefined(0), ctx)?;
    Ok(JsValue::from(js_string!(sha256_hex(&bytes))))
}

fn host_read_file_b64(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    if path.is_dir() {
        return Err(js_err("EISDIR: cannot read directory as a file"));
    }
    let bytes = fs::read(&path).map_err(|error| js_err(fs_error(&error)))?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
    Ok(JsValue::from(js_string!(b64)))
}

fn host_write_file(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let content = arg_str(args, 1, ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    if path.is_dir() {
        return Err(js_err("EISDIR: illegal operation on a directory, open"));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| js_err(fs_error(&e)))?;
    }
    fs::write(&path, content.as_bytes()).map_err(|e| js_err(fs_error(&e)))?;
    adapters::sync_saf_path(&path.to_string_lossy()).map_err(js_err)?;
    Ok(JsValue::from(true))
}

fn host_write_file_b64(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let b64 = arg_str(args, 1, ctx)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| js_err(format!("writeFileB64 decode error: {e}")))?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    if path.is_dir() {
        return Err(js_err("EISDIR: illegal operation on a directory, open"));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| js_err(fs_error(&e)))?;
    }
    fs::write(&path, &bytes).map_err(|e| js_err(fs_error(&e)))?;
    adapters::sync_saf_path(&path.to_string_lossy()).map_err(js_err)?;
    Ok(JsValue::from(true))
}

fn host_append_file(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let content = arg_str(args, 1, ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    if path.is_dir() {
        return Err(js_err("EISDIR: illegal operation on a directory, open"));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| js_err(fs_error(&e)))?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| js_err(fs_error(&e)))?;
    f.write_all(content.as_bytes())
        .map_err(|e| js_err(fs_error(&e)))?;
    adapters::sync_saf_path(&path.to_string_lossy()).map_err(js_err)?;
    Ok(JsValue::from(true))
}

fn host_rename(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let src_str = arg_str(args, 0, ctx)?;
    let dst_str = arg_str(args, 1, ctx)?;
    let (src, dst) = with_state(|s| {
        Ok::<_, String>((
            resolve_sandbox_path(s, &src_str)?,
            resolve_sandbox_path(s, &dst_str)?,
        ))
    })
    .map_err(js_err)?;
    if !src.exists() {
        return Err(js_err(format!(
            "ENOENT: no such file or directory, rename '{}'",
            src.display()
        )));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| js_err(fs_error(&e)))?;
    }
    fs::rename(&src, &dst).map_err(|e| js_err(fs_error(&e)))?;
    adapters::sync_saf_path(&dst.to_string_lossy()).map_err(js_err)?;
    Ok(JsValue::from(true))
}

fn host_copy_file(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let src_str = arg_str(args, 0, ctx)?;
    let dst_str = arg_str(args, 1, ctx)?;
    let (src, dst) = with_state(|s| {
        Ok::<_, String>((
            resolve_sandbox_path(s, &src_str)?,
            resolve_sandbox_path(s, &dst_str)?,
        ))
    })
    .map_err(js_err)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| js_err(fs_error(&e)))?;
    }
    fs::copy(&src, &dst).map_err(|e| js_err(fs_error(&e)))?;
    adapters::sync_saf_path(&dst.to_string_lossy()).map_err(js_err)?;
    Ok(JsValue::from(true))
}

fn host_exists(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let exists = with_state(|s| resolve_sandbox_path(s, &path_str))
        .map(|p| p.exists())
        .unwrap_or(false);
    Ok(JsValue::from(exists))
}

fn host_realpath(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    let canon = fs::canonicalize(&path).map_err(|e| js_err(fs_error(&e)))?;
    Ok(JsValue::from(js_string!(canon.to_string_lossy().into_owned())))
}

fn host_readdir(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    if path.is_file() {
        return Err(js_err("ENOTDIR: not a directory, scandir"));
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(&path).map_err(|e| js_err(fs_error(&e)))? {
        let entry = entry.map_err(|e| js_err(fs_error(&e)))?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    let json = serde_json::to_string(&names).map_err(|e| js_err(e.to_string()))?;
    Ok(JsValue::from(js_string!(json)))
}

fn host_mkdir(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    let recursive = args.get_or_undefined(1).to_boolean();
    let result = if recursive { fs::create_dir_all(&path) } else { fs::create_dir(&path) };
    result.map_err(|error| js_err(fs_error(&error)))?;
    Ok(JsValue::from(true))
}

fn host_unlink(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    if !path.exists() {
        return Err(js_err(format!(
            "ENOENT: no such file or directory, unlink '{}'",
            path.display()
        )));
    }
    if path.is_dir() {
        fs::remove_dir_all(&path).map_err(|e| js_err(fs_error(&e)))?;
    } else {
        fs::remove_file(&path).map_err(|e| js_err(fs_error(&e)))?;
    }
    Ok(JsValue::from(true))
}

fn host_stat(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    let meta = fs::symlink_metadata(&path).map_err(|e| js_err(fs_error(&e)))?;
    let mtime_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let ctime_ms = meta
        .created()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(mtime_ms);
    let json = serde_json::json!({
        "size": meta.len(),
        "mtimeMs": mtime_ms,
        "ctimeMs": ctime_ms,
        "atimeMs": mtime_ms,
        "birthtimeMs": ctime_ms,
        "isFile": meta.is_file(),
        "isDirectory": meta.is_dir(),
        "isSymbolicLink": meta.file_type().is_symlink(),
    })
    .to_string();
    Ok(JsValue::from(js_string!(json)))
}

fn host_access(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let path_str = arg_str(args, 0, ctx)?;
    let path = with_state(|s| resolve_sandbox_path(s, &path_str)).map_err(js_err)?;
    if !path.exists() {
        return Err(js_err(format!(
            "ENOENT: no such file or directory, access '{}'",
            path.display()
        )));
    }
    Ok(JsValue::from(true))
}

fn host_sha256(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let data = arg_str(args, 0, ctx)?;
    Ok(JsValue::from(js_string!(sha256_hex(data.as_bytes()))))
}

fn host_sha256_bytes(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let encoded = arg_str(args, 0, ctx)?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(encoded)
        .map_err(|error| js_err(error.to_string()))?;
    Ok(JsValue::from(js_string!(sha256_hex(bytes))))
}

fn host_random_uuid(_: &JsValue, _args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    let mut bytes = [0u8; 16];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(&mut bytes);
    } else {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(42);
        let seq = with_state(|s| {
            s.uuid_seq = s.uuid_seq.wrapping_add(1);
            s.uuid_seq
        });
        bytes[..8].copy_from_slice(&(nanos as u64).to_le_bytes());
        bytes[8..].copy_from_slice(&seq.to_le_bytes());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let uuid = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    );
    Ok(JsValue::from(js_string!(uuid)))
}

fn read_proc_meminfo() -> (u64, u64) {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return (8 * 1024 * 1024 * 1024, 4 * 1024 * 1024 * 1024);
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }
    (total_kb * 1024, avail_kb * 1024)
}

fn read_proc_self_status() -> (u64, u64) {
    let Ok(text) = fs::read_to_string("/proc/self/status") else {
        return (0, 1);
    };
    let mut rss_kb = 0u64;
    let mut threads = 1u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Threads:") {
            threads = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(1);
        }
    }
    (rss_kb, threads)
}

fn host_os_info(_: &JsValue, _args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    let (totalmem, freemem) = read_proc_meminfo();
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "5.15-android".to_string());
    let cpus = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);
    let (homedir, tmpdir, app_name, app_version, app_dir, user_data, docs_dir) = with_state(|s| {
        (
            path_for_js(&s.files_dir),
            path_for_js(&s.cache_dir),
            s.app_name.clone(),
            s.app_version.clone(),
            path_for_js(&s.app_dir),
            path_for_js(&s.user_data_dir),
            path_for_js(&s.docs_dir),
        )
    });

    let info = serde_json::json!({
        "platform": "android",
        "touch": with_state(|s| s.touch),
        "windowsHost": cfg!(windows),
        "arch": "arm64",
        "release": release,
        "totalmem": totalmem,
        "freemem": freemem,
        "cpus": cpus,
        "homedir": homedir,
        "tmpdir": tmpdir,
        "appName": app_name,
        "appVersion": app_version,
        "appDir": app_dir,
        "userData": user_data,
        "documents": docs_dir,
    })
    .to_string();
    Ok(JsValue::from(js_string!(info)))
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn host_set_window_config(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let json_str = arg_str(args, 0, ctx)?;
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json_str) {
        with_state(|s| {
            if let Some(title) = val.get("title").and_then(|v| v.as_str()) {
                if !title.is_empty() {
                    s.window_cfg.title = title.to_string();
                }
            }
            if let Some(bg) = val.get("backgroundColor").and_then(|v| v.as_str()) {
                if !bg.is_empty() {
                    s.window_cfg.background_color = bg.to_string();
                }
            }
            let app_prefix = format!("{}/", path_for_js(&s.app_dir));
            if let Some(entry) = val.get("entryHtml").and_then(|v| v.as_str()) {
                if !entry.is_empty() {
                    let (raw_path, query) = match entry.split_once('?') {
                        Some((p, q)) => (p, q.to_string()),
                        None => (entry, String::new()),
                    };
                    let decoded =
                        percent_decode(raw_path.strip_prefix("file://").unwrap_or(raw_path));
                    let clean = decoded
                        .strip_prefix(&app_prefix)
                        .or_else(|| {
                            if cfg!(windows) {
                                decoded.strip_prefix('/').and_then(|p| p.strip_prefix(&app_prefix))
                            } else {
                                None
                            }
                        })
                        .unwrap_or(&decoded)
                        .trim_start_matches("./")
                        .trim_start_matches('/')
                        .to_string();
                    s.window_cfg.entry_html = clean;
                    if !query.is_empty() {
                        s.window_cfg.entry_query = query;
                    }
                }
            }
            if let Some(preload) = val.get("preloadScript").and_then(|v| v.as_str()) {
                if !preload.is_empty() {
                    let clean = preload
                        .strip_prefix(&app_prefix)
                        .unwrap_or(preload)
                        .trim_start_matches("./")
                        .trim_start_matches('/')
                        .to_string();
                    s.window_cfg.preload_script = Some(clean);
                }
            }
            if let Some(w) = val.get("width").and_then(|v| v.as_u64()) {
                s.window_cfg.width = w as u32;
            }
            if let Some(h) = val.get("height").and_then(|v| v.as_u64()) {
                s.window_cfg.height = h as u32;
            }
        });
    }
    Ok(JsValue::from(true))
}

fn host_push_renderer_event(
    _: &JsValue,
    args: &[JsValue],
    ctx: &mut Context,
) -> JsResult<JsValue> {
    let channel = arg_str(args, 0, ctx)?;
    let private_touch = channel == "__e2a:touch-menu"
        && with_state(|s| s.touch.menus_or_shortcuts());
    if channel != "__e2a:openExternal" && !private_touch
        && !allow_app_ipc(&channel, ipc_policy::Direction::Receive) {
        return Ok(JsValue::from(false));
    }
    let args_json = arg_str(args, 1, ctx)?;
    let parsed: serde_json::Value =
        serde_json::from_str(&args_json).unwrap_or(serde_json::json!([]));
    with_state(|s| {
        if let Ok(mut q) = s.renderer_events.lock() {
            q.push(RendererEvent {
                channel,
                args: parsed,
            });
            s.has_renderer_events.store(true, Ordering::Release);
        }
    });
    Ok(JsValue::from(true))
}

fn host_set_ipc_result(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let req_id = args.get_or_undefined(0).to_number(ctx)? as u64;
    let ok = args.get_or_undefined(1).to_boolean();
    let payload_str = arg_str(args, 2, ctx)?;

    let tx_opt = with_state(|s| s.pending_ipc.remove(&req_id));
    if let Some(pending) = tx_opt {
        let mut resp = if ok {
            let data = serde_json::from_str(&payload_str).unwrap_or(serde_json::Value::Null);
            IpcResponse {
                ok: true,
                data,
                error: None,
                duration_us: 0,
            }
        } else {
            IpcResponse {
                ok: false,
                data: serde_json::Value::Null,
                error: Some(payload_str),
                duration_us: 0,
            }
        };
        resp.duration_us = pending.started.elapsed().as_micros() as u64;
        let _ = pending.reply.send(resp);
    }
    Ok(JsValue::from(true))
}

fn host_clipboard_read(_: &JsValue, _args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    let text = with_state(|s| s.clipboard_text.clone());
    Ok(JsValue::from(js_string!(text)))
}

fn host_clipboard_write(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let text = arg_str(args, 0, ctx)?;
    with_state(|s| s.clipboard_text = text);
    Ok(JsValue::from(true))
}

fn host_telemetry(_: &JsValue, _args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    let json = serde_json::to_string(&runtime_get_telemetry()).unwrap_or_else(|_| "{}".into());
    Ok(JsValue::from(js_string!(json)))
}

fn host_log(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let level = arg_str(args, 0, ctx)?;
    let msg = arg_str(args, 1, ctx)?;
    android_log(&level, &msg);
    Ok(JsValue::undefined())
}

fn host_record_compat_gap(
    _: &JsValue,
    args: &[JsValue],
    ctx: &mut Context,
) -> JsResult<JsValue> {
    let module = arg_str(args, 0, ctx)?;
    let symbol = arg_str(args, 1, ctx)?;
    let detail = args.get_or_undefined(2);
    let mut event: GapEvent = if detail.is_undefined() || detail.is_null() {
        GapEvent::default()
    } else {
        serde_json::from_str(&detail.to_string(ctx)?.to_std_string_escaped()).unwrap_or_default()
    };
    if event.kind.is_empty() {
        event.kind = match symbol.as_str() {
            "<import>" => "import".into(),
            "<call>" => "call".into(),
            _ => "get".into(),
        };
    }

    // Capture the JS call stack (function names, innermost first), skipping the
    // bootstrap's own recording-stub frames.
    let stack: Vec<String> = ctx
        .stack_trace()
        .map(|f| f.code_block().name().to_std_string_escaped())
        .filter(|n| !n.starts_with("__e2a"))
        .map(|n| if n.is_empty() { "<anonymous>".to_string() } else { n })
        .take(gaps::GAP_STACK_LIMIT)
        .collect();

    let (report_path, snapshot_json, changed, is_new) = with_state(|s| {
        let before = s.compat_gaps.len();
        let changed = gaps::merge_gap_event(&mut s.compat_gaps, &module, &symbol, &event, &stack);
        let is_new = s.compat_gaps.len() > before;
        if is_new {
            if let Some(ref ctr) = s.compat_gaps_counter {
                ctr.store(s.compat_gaps.len() as u64, Ordering::Relaxed);
            }
        }
        let count = s
            .compat_gaps
            .iter()
            .find(|g| g.module == module && g.symbol == symbol)
            .map(|g| g.count)
            .unwrap_or(1);
        let path = s.user_data_dir.join("__e2a_compat_gaps.json");
        // Rewrite the report when evidence changed, and periodically to refresh counters,
        // so hot loops over a stubbed API do not hammer storage.
        let json = if changed || count % 64 == 0 {
            serde_json::to_string_pretty(&gaps::gap_report_json(&s.compat_gaps)).unwrap_or_default()
        } else {
            String::new()
        };
        (path, json, changed, is_new)
    });
    if is_new {
        android_log(
            "warn",
            &format!("[CompatGap] Missing capability accessed: {module}.{symbol}"),
        );
    }
    if changed {
        emit_gap_trace(&module, &symbol, &event, &stack);
    }
    if !snapshot_json.is_empty() {
        if let Some(parent) = report_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&report_path, snapshot_json.as_bytes());
    }
    Ok(JsValue::from(true))
}

/// Emit a single-line structured trace to logcat so `electron2apk repair pull` can harvest
/// gap evidence from release (non-debuggable) builds. Host builds stay quiet.
#[allow(unused_variables)]
fn emit_gap_trace(module: &str, symbol: &str, event: &GapEvent, stack: &[String]) {
    #[cfg(target_os = "android")]
    {
        // Keep well under the ~4 KiB logcat line limit; drop argument samples first.
        const MAX_LINE: usize = 3600;
        let mut trace = gaps::GapTrace {
            module: module.to_string(),
            symbol: symbol.to_string(),
            event: event.clone(),
            stack: stack.to_vec(),
        };
        let mut line = serde_json::to_string(&trace).unwrap_or_default();
        if line.len() > MAX_LINE {
            trace.event.args = Some(serde_json::json!([{ "$truncated": true }]));
            trace.event.path = None;
            line = serde_json::to_string(&trace).unwrap_or_default();
        }
        if line.len() <= MAX_LINE {
            android_log("warn", &format!("{}{line}", gaps::GAP_TRACE_MARKER));
        }
    }
}

fn host_schedule_timer(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let id = args.get_or_undefined(0).to_number(ctx)? as u64;
    let delay_ms = args.get_or_undefined(1).to_number(ctx).unwrap_or(0.0).max(0.0) as u64;
    let repeat = args.get_or_undefined(2).to_boolean();
    let dur = Duration::from_millis(delay_ms);
    let fire_at = Instant::now() + dur;
    with_state(|s| {
        s.timers.retain(|t| t.id != id);
        s.timers.push(TimerEntry {
            id,
            fire_at,
            interval: if repeat {
                Some(Duration::from_millis(delay_ms.max(1)))
            } else {
                None
            },
        });
    });
    Ok(JsValue::from(true))
}

fn host_cancel_timer(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let id = args.get_or_undefined(0).to_number(ctx)? as u64;
    with_state(|s| s.timers.retain(|t| t.id != id));
    Ok(JsValue::from(true))
}

#[cfg(feature = "zlib")]
fn host_zlib_transform(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let mode = arg_str(args, 0, ctx)?;
    let b64_in = arg_str(args, 1, ctx)?;
    let input = base64::engine::general_purpose::STANDARD
        .decode(b64_in.as_bytes())
        .map_err(|e| js_err(format!("zlib base64 decode error: {e}")))?;

    let out: Vec<u8> = match mode.as_str() {
        "gzip" => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&input).map_err(|e| js_err(e.to_string()))?;
            enc.finish().map_err(|e| js_err(e.to_string()))?
        }
        "gunzip" => {
            let mut dec = GzDecoder::new(input.as_slice());
            let mut v = Vec::new();
            dec.read_to_end(&mut v).map_err(|e| js_err(e.to_string()))?;
            v
        }
        "deflate" => {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&input).map_err(|e| js_err(e.to_string()))?;
            enc.finish().map_err(|e| js_err(e.to_string()))?
        }
        "inflate" => {
            let mut dec = ZlibDecoder::new(input.as_slice());
            let mut v = Vec::new();
            dec.read_to_end(&mut v).map_err(|e| js_err(e.to_string()))?;
            v
        }
        "deflateRaw" => {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&input).map_err(|e| js_err(e.to_string()))?;
            enc.finish().map_err(|e| js_err(e.to_string()))?
        }
        "inflateRaw" => {
            let mut dec = DeflateDecoder::new(input.as_slice());
            let mut v = Vec::new();
            dec.read_to_end(&mut v).map_err(|e| js_err(e.to_string()))?;
            v
        }
        _ => return Err(js_err(format!("Unsupported zlib mode: {mode}"))),
    };

    let b64_out = base64::engine::general_purpose::STANDARD.encode(&out);
    Ok(JsValue::from(js_string!(b64_out)))
}

#[cfg(not(feature = "zlib"))]
fn host_zlib_transform(_: &JsValue, _args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    Err(js_err(
        "Feature 'zlib' was stripped at compile time via --specialize",
    ))
}

fn host_sqlite_open(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("sqlite").map_err(js_err)?;
    let raw_path = arg_str(args, 0, ctx)?;
    let db_path = if raw_path == ":memory:" {
        ":memory:".to_string()
    } else {
        let p = with_state(|s| resolve_sandbox_path(s, &raw_path)).map_err(js_err)?;
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        p.to_string_lossy().into_owned()
    };
    let id = adapters::sqlite_open(&db_path).map_err(js_err)?;
    Ok(JsValue::from(id))
}

fn host_sqlite_exec(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("sqlite").map_err(js_err)?;
    let db_id = args.get_or_undefined(0).to_number(ctx)? as i32;
    let sql = arg_str(args, 1, ctx)?;
    adapters::sqlite_exec(db_id, &sql).map_err(js_err)?;
    Ok(JsValue::from(true))
}

fn host_sqlite_run(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("sqlite").map_err(js_err)?;
    let db_id = args.get_or_undefined(0).to_number(ctx)? as i32;
    let sql = arg_str(args, 1, ctx)?;
    let params_json = arg_str(args, 2, ctx)?;
    let json = adapters::sqlite_run(db_id, &sql, &params_json).map_err(js_err)?;
    Ok(JsValue::from(js_string!(json)))
}

fn host_sqlite_query(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("sqlite").map_err(js_err)?;
    let db_id = args.get_or_undefined(0).to_number(ctx)? as i32;
    let sql = arg_str(args, 1, ctx)?;
    let params_json = arg_str(args, 2, ctx)?;
    let json = adapters::sqlite_query(db_id, &sql, &params_json).map_err(js_err)?;
    Ok(JsValue::from(js_string!(json)))
}

fn host_sqlite_close(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("sqlite").map_err(js_err)?;
    let db_id = args.get_or_undefined(0).to_number(ctx)? as i32;
    adapters::sqlite_close(db_id);
    Ok(JsValue::from(true))
}

fn host_keytar_set(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("keytar").map_err(js_err)?;
    let service = arg_str(args, 0, ctx)?;
    let account = arg_str(args, 1, ctx)?;
    let password = arg_str(args, 2, ctx)?;
    adapters::keytar_set(&service, &account, &password).map_err(js_err)?;
    Ok(JsValue::from(true))
}

fn host_keytar_get(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("keytar").map_err(js_err)?;
    let service = arg_str(args, 0, ctx)?;
    let account = arg_str(args, 1, ctx)?;
    match adapters::keytar_get(&service, &account).map_err(js_err)? {
        Some(pw) => Ok(JsValue::from(js_string!(pw))),
        None => Ok(JsValue::null()),
    }
}

fn host_keytar_delete(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("keytar").map_err(js_err)?;
    let service = arg_str(args, 0, ctx)?;
    let account = arg_str(args, 1, ctx)?;
    let deleted = adapters::keytar_delete(&service, &account).map_err(js_err)?;
    Ok(JsValue::from(deleted))
}

fn host_keytar_security_level(
    _: &JsValue,
    _args: &[JsValue],
    _ctx: &mut Context,
) -> JsResult<JsValue> {
    require_cap("keytar").map_err(js_err)?;
    let lvl = adapters::keytar_security_level();
    Ok(JsValue::from(js_string!(lvl)))
}

fn host_dialog_open(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let opts_json = arg_str(args, 0, ctx)?;
    let out_json = adapters::dialog_open(&opts_json).map_err(js_err)?;
    Ok(JsValue::from(js_string!(out_json)))
}

fn host_dialog_save(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let opts_json = arg_str(args, 0, ctx)?;
    let out_json = adapters::dialog_save(&opts_json).map_err(js_err)?;
    Ok(JsValue::from(js_string!(out_json)))
}

#[cfg(all(feature = "pty", unix))]
fn host_pty_spawn(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("pty").map_err(js_err)?;
    let shell = arg_str(args, 0, ctx)?;
    let args_json = arg_str(args, 1, ctx)?;
    let cwd = arg_str(args, 2, ctx)?;
    let cols = args.get_or_undefined(3).to_number(ctx).unwrap_or(80.0) as u16;
    let rows = args.get_or_undefined(4).to_number(ctx).unwrap_or(24.0) as u16;

    let parsed_args: Vec<String> = serde_json::from_str(&args_json).unwrap_or_default();
    let (home_dir, tmp_dir, resolved_cwd, tx) = with_state(|s| {
        let target_cwd = if cwd.is_empty() {
            s.files_dir.to_string_lossy().into_owned()
        } else {
            resolve_sandbox_path(s, &cwd)
                .unwrap_or_else(|_| s.files_dir.clone())
                .to_string_lossy()
                .into_owned()
        };
        (
            s.files_dir.to_string_lossy().into_owned(),
            s.cache_dir.to_string_lossy().into_owned(),
            target_cwd,
            s.cmd_tx.clone(),
        )
    });

    let (id, pid) = pty::spawn_pty(
        &shell,
        &parsed_args,
        &resolved_cwd,
        &home_dir,
        &tmp_dir,
        cols,
        rows,
        move |ev| match ev {
            pty::PtyEvent::Data { id, data } => {
                let _ = tx.send(RuntimeCmd::PtyData { id, data });
            }
            pty::PtyEvent::Exit { id, exit_code } => {
                let _ = tx.send(RuntimeCmd::PtyExit { id, exit_code });
            }
        },
    )
    .map_err(js_err)?;

    let out = serde_json::json!({ "id": id, "pid": pid }).to_string();
    Ok(JsValue::from(js_string!(out)))
}

#[cfg(not(all(feature = "pty", unix)))]
fn pty_unavailable() -> JsError {
    js_err(if cfg!(unix) {
        "Feature 'pty' was stripped at compile time via --specialize"
    } else {
        "The PTY adapter requires Android or a Unix host"
    })
}

#[cfg(not(all(feature = "pty", unix)))]
fn host_pty_spawn(_: &JsValue, _args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    Err(pty_unavailable())
}

#[cfg(all(feature = "pty", unix))]
fn host_pty_write(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("pty").map_err(js_err)?;
    let id = args.get_or_undefined(0).to_number(ctx)? as u32;
    let data = arg_str(args, 1, ctx)?;
    pty::pty_write(id, &data).map_err(js_err)?;
    Ok(JsValue::from(true))
}

#[cfg(not(all(feature = "pty", unix)))]
fn host_pty_write(_: &JsValue, _args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    Err(pty_unavailable())
}

#[cfg(all(feature = "pty", unix))]
fn host_pty_resize(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("pty").map_err(js_err)?;
    let id = args.get_or_undefined(0).to_number(ctx)? as u32;
    let cols = args.get_or_undefined(1).to_number(ctx)? as u16;
    let rows = args.get_or_undefined(2).to_number(ctx)? as u16;
    pty::pty_resize(id, cols, rows).map_err(js_err)?;
    Ok(JsValue::from(true))
}

#[cfg(not(all(feature = "pty", unix)))]
fn host_pty_resize(_: &JsValue, _args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    Err(pty_unavailable())
}

#[cfg(all(feature = "pty", unix))]
fn host_pty_kill(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    require_cap("pty").map_err(js_err)?;
    let id = args.get_or_undefined(0).to_number(ctx)? as u32;
    pty::pty_kill(id).map_err(js_err)?;
    Ok(JsValue::from(true))
}

#[cfg(not(all(feature = "pty", unix)))]
fn host_pty_kill(_: &JsValue, _args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    Err(pty_unavailable())
}

fn host_accelerator(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let text = arg_str(args, 0, ctx)?;
    Ok(touch::accelerator(&text).map_or(JsValue::null(), |value| js_string!(value).into()))
}

fn register_host_bindings(ctx: &mut Context) -> JsResult<()> {
    let e2a = ObjectInitializer::new(ctx)
        .function(NativeFunction::from_fn_ptr(host_accelerator), js_string!("accelerator"), 1)
        .function(NativeFunction::from_fn_ptr(host_read_file), js_string!("readFile"), 1)
        .function(NativeFunction::from_fn_ptr(host_read_file_b64), js_string!("readFileB64"), 1)
        .function(NativeFunction::from_fn_ptr(host_read_file_bytes), js_string!("readFileBytes"), 1)
        .function(NativeFunction::from_fn_ptr(host_write_file), js_string!("writeFile"), 2)
        .function(NativeFunction::from_fn_ptr(host_write_file_b64), js_string!("writeFileB64"), 2)
        .function(NativeFunction::from_fn_ptr(host_write_file_bytes), js_string!("writeFileBytes"), 2)
        .function(NativeFunction::from_fn_ptr(host_bytes_to_b64), js_string!("bytesToB64"), 1)
        .function(NativeFunction::from_fn_ptr(host_b64_to_bytes), js_string!("b64ToBytes"), 1)
        .function(NativeFunction::from_fn_ptr(host_sha256_typed), js_string!("sha256Typed"), 1)
        .function(NativeFunction::from_fn_ptr(host_append_file), js_string!("appendFile"), 2)
        .function(NativeFunction::from_fn_ptr(host_rename), js_string!("rename"), 2)
        .function(NativeFunction::from_fn_ptr(host_copy_file), js_string!("copyFile"), 2)
        .function(NativeFunction::from_fn_ptr(host_exists), js_string!("exists"), 1)
        .function(NativeFunction::from_fn_ptr(host_realpath), js_string!("realpath"), 1)
        .function(NativeFunction::from_fn_ptr(host_readdir), js_string!("readdir"), 1)
        .function(NativeFunction::from_fn_ptr(host_mkdir), js_string!("mkdir"), 2)
        .function(NativeFunction::from_fn_ptr(host_unlink), js_string!("unlink"), 1)
        .function(NativeFunction::from_fn_ptr(host_stat), js_string!("stat"), 1)
        .function(NativeFunction::from_fn_ptr(host_access), js_string!("access"), 1)
        .function(NativeFunction::from_fn_ptr(host_sha256), js_string!("sha256"), 1)
        .function(NativeFunction::from_fn_ptr(host_sha256_bytes), js_string!("sha256Bytes"), 1)
        .function(NativeFunction::from_fn_ptr(host_random_uuid), js_string!("randomUuid"), 0)
        .function(NativeFunction::from_fn_ptr(host_os_info), js_string!("osInfo"), 0)
        .function(NativeFunction::from_fn_ptr(host_set_window_config), js_string!("setWindowConfig"), 1)
        .function(NativeFunction::from_fn_ptr(host_push_renderer_event), js_string!("pushRendererEvent"), 2)
        .function(NativeFunction::from_fn_ptr(host_set_ipc_result), js_string!("setIpcResult"), 3)
        .function(NativeFunction::from_fn_ptr(host_clipboard_read), js_string!("clipboardRead"), 0)
        .function(NativeFunction::from_fn_ptr(host_clipboard_write), js_string!("clipboardWrite"), 1)
        .function(NativeFunction::from_fn_ptr(host_telemetry), js_string!("telemetry"), 0)
        .function(NativeFunction::from_fn_ptr(host_log), js_string!("log"), 2)
        .function(NativeFunction::from_fn_ptr(host_record_compat_gap), js_string!("recordCompatGap"), 3)
        .function(NativeFunction::from_fn_ptr(host_schedule_timer), js_string!("scheduleTimer"), 3)
        .function(NativeFunction::from_fn_ptr(host_cancel_timer), js_string!("cancelTimer"), 1)
        .function(NativeFunction::from_fn_ptr(host_zlib_transform), js_string!("zlibTransform"), 2)
        .function(NativeFunction::from_fn_ptr(host_sqlite_open), js_string!("sqliteOpen"), 1)
        .function(NativeFunction::from_fn_ptr(host_sqlite_exec), js_string!("sqliteExec"), 2)
        .function(NativeFunction::from_fn_ptr(host_sqlite_run), js_string!("sqliteRun"), 3)
        .function(NativeFunction::from_fn_ptr(host_sqlite_query), js_string!("sqliteQuery"), 3)
        .function(NativeFunction::from_fn_ptr(host_sqlite_close), js_string!("sqliteClose"), 1)
        .function(NativeFunction::from_fn_ptr(host_keytar_set), js_string!("keytarSet"), 3)
        .function(NativeFunction::from_fn_ptr(host_keytar_get), js_string!("keytarGet"), 2)
        .function(NativeFunction::from_fn_ptr(host_keytar_delete), js_string!("keytarDelete"), 2)
        .function(NativeFunction::from_fn_ptr(host_keytar_security_level), js_string!("keytarSecurityLevel"), 0)
        .function(NativeFunction::from_fn_ptr(host_dialog_open), js_string!("dialogOpen"), 1)
        .function(NativeFunction::from_fn_ptr(host_dialog_save), js_string!("dialogSave"), 1)
        .function(NativeFunction::from_fn_ptr(host_pty_spawn), js_string!("ptySpawn"), 5)
        .function(NativeFunction::from_fn_ptr(host_pty_write), js_string!("ptyWrite"), 2)
        .function(NativeFunction::from_fn_ptr(host_pty_resize), js_string!("ptyResize"), 3)
        .function(NativeFunction::from_fn_ptr(host_pty_kill), js_string!("ptyKill"), 1)
        .build();

    ctx.register_global_property(js_string!("__e2a"), e2a, Attribute::all())?;
    Ok(())
}

fn source_looks_esm(src: &str) -> bool {
    src.contains("import.meta")
        || src.lines().any(|l| {
            let t = l.trim_start();
            t.starts_with("import ")
                || t.starts_with("import{")
                || t.starts_with("import*")
                || t.starts_with("export ")
                || t.starts_with("export{")
        })
}

pub struct BoaMainEngine {
    ctx: Option<Context>,
}

impl BoaMainEngine {
    fn dispatch_invoke(
        &mut self,
        channel: &str,
        args_json: &str,
        reply: mpsc::Sender<IpcResponse>,
        timeout: Duration,
    ) -> Option<u64> {
        if !allow_app_ipc(channel, ipc_policy::Direction::Invoke) {
            let _ = reply.send(ipc_failure("IPC channel is not allowed"));
            return None;
        }
        let Some(context) = self.ctx.as_mut() else {
            let _ = reply.send(ipc_failure("Runtime not initialized"));
            return None;
        };
        let _boa_scope = memory::BoaScopeGuard::enter();
        let started = Instant::now();
        let id = with_state(|state| {
            let id = state.next_req_id;
            state.next_req_id += 1;
            state.pending_ipc.insert(id, PendingInvoke { reply, started, deadline: started + timeout });
            id
        });
        let channel = serde_json::Value::String(channel.into());
        let args = serde_json::Value::String(args_json.into());
        let script = format!("globalThis.__e2aInvoke({id}, {channel}, {args});");
        if let Err(error) = context.eval(Source::from_bytes(script.as_bytes())) {
            if let Some(pending) = with_state(|state| state.pending_ipc.remove(&id)) {
                let _ = pending.reply.send(ipc_failure(format!("IPC eval error: {error}")));
            }
            return None;
        }
        context.run_jobs();
        Some(id)
    }
    pub fn new() -> Self {
        Self { ctx: None }
    }
}

impl JsMainEngine for BoaMainEngine {
    fn init(
        &mut self,
        files_dir: PathBuf,
        cache_dir: PathBuf,
        app_dir: PathBuf,
        main_script_rel: String,
        app_name: String,
        app_version: String,
        allowed_caps_json: String,
    ) -> WindowConfig {
        let files_dir = normalize_path(&files_dir);
        let cache_dir = normalize_path(&cache_dir);
        let app_dir = normalize_path(&app_dir);
        let user_data_dir = files_dir.join("userData");
        let docs_dir = files_dir.join("documents");
        let _ = fs::create_dir_all(&user_data_dir);
        let _ = fs::create_dir_all(&docs_dir);
        let _ = fs::create_dir_all(&cache_dir);

        let parsed_caps: Vec<String> = serde_json::from_str(&allowed_caps_json).unwrap_or_default();
        let allowed_caps: HashSet<String> = parsed_caps.into_iter().collect();

        let init_cfg = WindowConfig {
            ok: true,
            title: app_name.clone(),
            entry_html: String::new(),
            entry_query: String::new(),
            preload_script: None,
            background_color: "#0b0e14".into(),
            width: 1200,
            height: 800,
            error: None,
        };

        let mut extra_allowed_roots = Vec::new();
        for dir in [&files_dir, &cache_dir, &app_dir, &user_data_dir, &docs_dir] {
            if let Ok(canon) = fs::canonicalize(dir) {
                let canon = normalize_path(&canon);
                if canon != *dir && !extra_allowed_roots.contains(&canon) {
                    extra_allowed_roots.push(canon);
                }
            }
        }

        with_state(|s| {
            s.files_dir = files_dir.clone();
            s.cache_dir = cache_dir.clone();
            s.app_dir = app_dir.clone();
            s.user_data_dir = user_data_dir;
            s.docs_dir = docs_dir;
            s.extra_allowed_roots = extra_allowed_roots;
            s.app_name = app_name;
            s.app_version = app_version;
            s.allowed_caps = allowed_caps;
            s.ipc_policy = ipc_policy::load(&app_dir);
            s.touch = touch::Features::load(&app_dir);
            s.window_cfg = init_cfg;
            s.timers.clear();
            s.compat_gaps.clear();
        });

        let _boa_scope = memory::BoaScopeGuard::enter();
        let loader = Rc::new(E2AModuleLoader::new(app_dir.clone()));
        let mut ctx = match Context::builder().module_loader(loader.clone()).build() {
            Ok(c) => c,
            Err(e) => {
                let mut cfg = with_state(|s| s.window_cfg.clone());
                cfg.ok = false;
                cfg.error = Some(format!("Boa context build error: {e}"));
                return cfg;
            }
        };

        let result: Result<(), String> = (|| {
            register_host_bindings(&mut ctx).map_err(|e| format!("Host bind error: {e}"))?;
            ctx.eval(Source::from_bytes(bootstrap::JS_BOOTSTRAP.as_bytes()))
                .map_err(|e| format!("Bootstrap eval error: {e}"))?;

            let main_rel = main_script_rel.trim_start_matches("./");
            let main_full = app_dir.join(main_rel);
            let main_bytes = fs::read(&main_full)
                .map_err(|e| format!("Failed reading main script {}: {e}", main_full.display()))?;
            let raw_main_code = String::from_utf8_lossy(&main_bytes);

            let pkg_is_esm = fs::read_to_string(app_dir.join("package.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| {
                    v.get("type")
                        .and_then(|t| t.as_str())
                        .map(|s| s == "module")
                })
                .unwrap_or(false);

            let main_dir = path_for_js(main_full.parent().unwrap_or(&app_dir));
            let main_file = path_for_js(&main_full);

            let setup_globals = format!(
                "globalThis.__dirname = {}; globalThis.__filename = {}; globalThis.__e2aMainRequire = globalThis.__e2aMakeRequire(globalThis.__dirname);",
                serde_json::to_string(&main_dir).unwrap(),
                serde_json::to_string(&main_file).unwrap(),
            );
            ctx.eval(Source::from_bytes(setup_globals.as_bytes()))
                .map_err(|e| format!("Global setup error: {e}"))?;

            let use_esm = !main_rel.ends_with(".cjs")
                && (pkg_is_esm || main_rel.ends_with(".mjs") || source_looks_esm(&raw_main_code));

            if use_esm {
                let source = Source::from_reader(Cursor::new(main_bytes), Some(&main_full));
                let module = Module::parse(source, None, &mut ctx)
                    .map_err(|e| format!("ESM parse error: {e}"))?;
                loader.cache_module(format!("file:{}", main_full.display()), module.clone());
                let promise = module.load_link_evaluate(&mut ctx);
                ctx.run_jobs();
                match promise.state() {
                    PromiseState::Fulfilled(_) | PromiseState::Pending => {}
                    PromiseState::Rejected(err) => {
                        let js_err_obj = JsError::from_opaque(err);
                        return Err(format!("main.js ESM error: {js_err_obj}"));
                    }
                }
            } else {
                let wrapped = format!(
                    "(function(exports, require, module, __filename, __dirname) {{\n{raw_main_code}\n}})(globalThis.module.exports, globalThis.__e2aMainRequire, globalThis.module, globalThis.__filename, globalThis.__dirname);"
                );
                ctx.eval(Source::from_bytes(wrapped.as_bytes()))
                    .map_err(|e| format!("main.js error: {e}"))?;
                ctx.run_jobs();
            }
            Ok(())
        })();

        let mut cfg = with_state(|s| s.window_cfg.clone());
        if let Err(err) = result {
            android_log("error", &err);
            cfg.ok = false;
            cfg.error = Some(err);
        } else {
            android_log(
                "info",
                &format!(
                    "Initialized Electron main.js -> title='{}' entry='{}'",
                    cfg.title, cfg.entry_html
                ),
            );
        }
        self.ctx = Some(ctx);
        cfg
    }

    #[cfg(test)]
    fn invoke_ipc(&mut self, channel: String, args_json: String) -> IpcResponse {
        let (reply, result) = mpsc::channel();
        let id = self.dispatch_invoke(&channel, &args_json, reply, Duration::from_secs(1));
        result.try_recv().unwrap_or_else(|_| {
            if let Some(id) = id { with_state(|state| state.pending_ipc.remove(&id)); }
            ipc_failure("IPC handler has not settled")
        })
    }

    fn send_ipc(&mut self, channel: String, args_json: String) {
        let private_touch = channel == "__e2a:touch-select"
            && with_state(|s| s.touch.menus_or_shortcuts());
        if channel != "__e2a:did-finish-load" && !private_touch
            && !allow_app_ipc(&channel, ipc_policy::Direction::Send) {
            return;
        }
        if let Some(ref mut ctx) = self.ctx {
            let _boa_scope = memory::BoaScopeGuard::enter();
            let call_js = format!(
                "globalThis.__e2aSend({}, {});",
                serde_json::to_string(&channel).unwrap_or_else(|_| "\"\"".into()),
                serde_json::to_string(&args_json).unwrap_or_else(|_| "\"[]\"".into()),
            );
            if let Err(e) = ctx.eval(Source::from_bytes(call_js.as_bytes())) {
                android_log("error", &format!("ipcMain.on error: {e}"));
            }
            ctx.run_jobs();
        }
    }

    fn tick_timers(&mut self, expired_ids: Vec<u64>) {
        if expired_ids.is_empty() {
            return;
        }
        if let Some(ref mut ctx) = self.ctx {
            let _boa_scope = memory::BoaScopeGuard::enter();
            let json = serde_json::to_string(&expired_ids).unwrap_or_else(|_| "[]".into());
            let call_js = format!("globalThis.__e2aFireTimers && globalThis.__e2aFireTimers({json});");
            if let Err(e) = ctx.eval(Source::from_bytes(call_js.as_bytes())) {
                android_log("error", &format!("timer tick error: {e}"));
            }
            ctx.run_jobs();
        }
    }

    #[cfg(all(feature = "pty", unix))]
    fn on_pty_data(&mut self, id: u32, data: String) {
        if let Some(ref mut ctx) = self.ctx {
            let _boa_scope = memory::BoaScopeGuard::enter();
            let call_js = format!(
                "globalThis.__e2aPtyData && globalThis.__e2aPtyData({id}, {});",
                serde_json::to_string(&data).unwrap_or_else(|_| "\"\"".into()),
            );
            let _ = ctx.eval(Source::from_bytes(call_js.as_bytes()));
            ctx.run_jobs();
        }
    }

    #[cfg(all(feature = "pty", unix))]
    fn on_pty_exit(&mut self, id: u32, exit_code: i32) {
        if let Some(ref mut ctx) = self.ctx {
            let call_js =
                format!("globalThis.__e2aPtyExit && globalThis.__e2aPtyExit({id}, {exit_code});");
            let _ = ctx.eval(Source::from_bytes(call_js.as_bytes()));
            ctx.run_jobs();
        }
    }
}

fn collect_due_timers() -> Vec<u64> {
    WORKER_STATE.with(|cell| {
        let mut opt = cell.borrow_mut();
        let Some(st) = opt.as_mut() else {
            return Vec::new();
        };
        let now = Instant::now();
        let mut due = Vec::new();
        let mut retained = Vec::with_capacity(st.timers.len());
        for mut t in st.timers.drain(..) {
            if t.fire_at <= now {
                due.push(t.id);
                if let Some(iv) = t.interval {
                    t.fire_at = now + iv;
                    retained.push(t);
                }
            } else {
                retained.push(t);
            }
        }
        st.timers = retained;
        due
    })
}

fn next_timer_timeout() -> Option<Duration> {
    WORKER_STATE.with(|cell| {
        let opt = cell.borrow();
        let st = opt.as_ref()?;
        let now = Instant::now();
        st.timers
            .iter()
            .map(|t| t.fire_at.saturating_duration_since(now))
            .min()
    })
}

fn run_worker_loop(
    cmd_rx: mpsc::Receiver<RuntimeCmd>,
    cmd_tx: mpsc::Sender<RuntimeCmd>,
    renderer_events: Arc<Mutex<Vec<RendererEvent>>>,
    has_renderer_events: Arc<AtomicBool>,
) {
    let counter = BRIDGE.get().map(|b| {
        Arc::new(AtomicU64::new(b.compat_gaps_count.load(Ordering::Relaxed)))
    });
    WORKER_STATE.with(|cell| {
        *cell.borrow_mut() = Some(WorkerState {
            files_dir: PathBuf::new(),
            cache_dir: PathBuf::new(),
            app_dir: PathBuf::new(),
            user_data_dir: PathBuf::new(),
            docs_dir: PathBuf::new(),
            extra_allowed_roots: Vec::new(),
            app_name: String::new(),
            app_version: String::new(),
            allowed_caps: HashSet::new(),
            ipc_policy: None,
            touch: touch::Features::default(),
            window_cfg: WindowConfig {
                ok: false,
                title: String::new(),
                entry_html: String::new(),
                entry_query: String::new(),
                preload_script: None,
                background_color: "#0b0e14".into(),
                width: 1200,
                height: 800,
                error: None,
            },
            clipboard_text: String::new(),
            pending_ipc: HashMap::new(),
            timers: Vec::new(),
            compat_gaps: Vec::new(),
            compat_gaps_counter: counter,
            renderer_events: Arc::clone(&renderer_events),
            has_renderer_events: Arc::clone(&has_renderer_events),
            cmd_tx: cmd_tx.clone(),
            next_req_id: 1,
            uuid_seq: 1,
        });
    });

    let mut engine = BoaMainEngine::new();

    loop {
        let due = collect_due_timers();
        if !due.is_empty() {
            engine.tick_timers(due);
        }

        let ipc_timeout = with_state(|state| {
            let now = Instant::now();
            state.pending_ipc.retain(|_, pending| {
                if pending.deadline > now { return true; }
                let _ = pending.reply.send(ipc_failure("IPC handler timed out"));
                false
            });
            state.pending_ipc.values().map(|pending| pending.deadline.saturating_duration_since(now)).min()
        });
        let wait = next_timer_timeout().into_iter().chain(ipc_timeout).min();
        let cmd_opt = match wait {
            Some(wait) => match cmd_rx.recv_timeout(wait) {
                Ok(c) => Some(c),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            },
            None => match cmd_rx.recv() {
                Ok(c) => Some(c),
                Err(_) => break,
            },
        };

        let Some(cmd) = cmd_opt else { continue };
        match cmd {
            RuntimeCmd::Init {
                files_dir,
                cache_dir,
                app_dir,
                main_script_rel,
                app_name,
                app_version,
                allowed_caps_json,
                reply,
            } => {
                let cfg = engine.init(
                    files_dir,
                    cache_dir,
                    app_dir,
                    main_script_rel,
                    app_name,
                    app_version,
                    allowed_caps_json,
                );
                let _ = reply.send(cfg);
            }
            RuntimeCmd::InvokeIpc {
                channel,
                args_json,
                reply,
            } => {
                engine.dispatch_invoke(&channel, &args_json, reply, IPC_HANDLER_TIMEOUT);
            }
            RuntimeCmd::SendIpc { channel, args_json } => {
                engine.send_ipc(channel, args_json);
            }
            #[cfg(all(feature = "pty", unix))]
            RuntimeCmd::PtyData { id, data } => {
                engine.on_pty_data(id, data);
            }
            #[cfg(all(feature = "pty", unix))]
            RuntimeCmd::PtyExit { id, exit_code } => {
                engine.on_pty_exit(id, exit_code);
            }
        }
    }
}

/// Install a fresh, isolated `WorkerState` on the current thread (used by host-side
/// conformance runs, repair harnesses, and replay sessions; never by the JNI bridge).
fn install_isolated_worker_state(files_dir: &Path, cache_dir: &Path, app_dir: &Path, app_name: &str) {
    let (dummy_tx, _dummy_rx) = mpsc::channel();
    WORKER_STATE.with(|cell| {
        *cell.borrow_mut() = Some(WorkerState {
            files_dir: files_dir.to_path_buf(),
            cache_dir: cache_dir.to_path_buf(),
            app_dir: app_dir.to_path_buf(),
            user_data_dir: files_dir.join("userData"),
            docs_dir: files_dir.join("documents"),
            extra_allowed_roots: Vec::new(),
            app_name: app_name.to_string(),
            app_version: env!("CARGO_PKG_VERSION").into(),
            allowed_caps: HashSet::new(),
            ipc_policy: None,
            touch: touch::Features::default(),
            window_cfg: WindowConfig {
                ok: true,
                title: app_name.to_string(),
                entry_html: String::new(),
                entry_query: String::new(),
                preload_script: None,
                background_color: "#000000".into(),
                width: 800,
                height: 600,
                error: None,
            },
            clipboard_text: String::new(),
            pending_ipc: HashMap::new(),
            timers: Vec::new(),
            compat_gaps: Vec::new(),
            compat_gaps_counter: None,
            renderer_events: Arc::new(Mutex::new(Vec::new())),
            has_renderer_events: Arc::new(AtomicBool::new(false)),
            cmd_tx: dummy_tx,
            next_req_id: 1,
            uuid_seq: 1,
        });
    });
}

fn current_compat_gaps() -> Vec<CompatGap> {
    WORKER_STATE.with(|cell| {
        cell.borrow()
            .as_ref()
            .map(|s| s.compat_gaps.clone())
            .unwrap_or_default()
    })
}

/// Copy an adapter directory (`manifest.json` + adapter `.js` files) into
/// `<app_dir>/e2a-adapters`, replacing any previous adapter set.
pub fn install_adapters(adapters_src: &Path, app_dir: &Path) -> Result<(), String> {
    let dest = app_dir.join(ADAPTERS_DIR_NAME);
    if dest.exists() {
        fs::remove_dir_all(&dest).map_err(|e| format!("Failed clearing {}: {e}", dest.display()))?;
    }
    fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
    let manifest = adapters_src.join(ADAPTERS_MANIFEST_NAME);
    if !manifest.is_file() {
        return Err(format!("Adapter manifest missing: {}", manifest.display()));
    }
    for entry in fs::read_dir(adapters_src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let is_payload = p.is_file()
            && p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e == "js" || e == "json");
        if is_payload {
            fs::copy(&p, dest.join(entry.file_name())).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Result of running an isolated ESM script inside `BoaMainEngine`.
#[derive(Debug, Clone)]
pub struct ScriptRun {
    /// Value of `globalThis.__conformanceResultJson` once `__conformanceDone` is set.
    pub json: String,
    /// Compatibility gaps recorded while the script ran (residual gaps).
    pub gaps: Vec<CompatGap>,
}

/// Run an isolated ESM differential conformance script inside `BoaMainEngine` and return its JSON results.
pub fn run_conformance_script(script_path: &Path, work_dir: &Path) -> Result<String, String> {
    run_script_with_adapters(script_path, work_dir, None, Duration::from_secs(3)).map(|r| r.json)
}

/// Run an isolated ESM script (conformance suite or repair harness) inside `BoaMainEngine`,
/// optionally with a compatibility adapter set installed, and collect results plus residual gaps.
pub fn run_script_with_adapters(
    script_path: &Path,
    work_dir: &Path,
    adapters_dir: Option<&Path>,
    timeout: Duration,
) -> Result<ScriptRun, String> {
    let script_path = script_path
        .canonicalize()
        .map_err(|e| format!("Failed resolving script {}: {e}", script_path.display()))?;
    let work_dir = work_dir.to_path_buf();
    let adapters_dir = adapters_dir.map(Path::to_path_buf);

    let handle = thread::Builder::new()
        .name("e2a-conformance".into())
        .stack_size(12 * 1024 * 1024)
        .spawn(move || -> Result<ScriptRun, String> {
            let files_dir = work_dir.join("files");
            let cache_dir = work_dir.join("cache");
            let app_dir = work_dir.join("app");
            fs::create_dir_all(&app_dir).map_err(|e| e.to_string())?;
            fs::copy(&script_path, app_dir.join("suite.mjs")).map_err(|e| e.to_string())?;
            if let Some(ref src) = adapters_dir {
                install_adapters(src, &app_dir)?;
            }

            install_isolated_worker_state(&files_dir, &cache_dir, &app_dir, "e2a-conformance");

            let mut engine = BoaMainEngine::new();
            let cfg = engine.init(
                files_dir,
                cache_dir,
                app_dir,
                "suite.mjs".into(),
                "e2a-conformance".into(),
                env!("CARGO_PKG_VERSION").into(),
                "[]".into(),
            );
            if !cfg.ok {
                return Err(cfg.error.unwrap_or_else(|| "init failed".into()));
            }

            let deadline = Instant::now() + timeout;
            loop {
                let due = collect_due_timers();
                if !due.is_empty() {
                    engine.tick_timers(due);
                }

                if let Some(ref mut ctx) = engine.ctx {
                    let done = ctx
                        .eval(Source::from_bytes(b"Boolean(globalThis.__conformanceDone)"))
                        .map(|v| v.to_boolean())
                        .unwrap_or(false);
                    if done {
                        let json = ctx
                            .eval(Source::from_bytes(
                                b"String(globalThis.__conformanceResultJson || '[]')",
                            ))
                            .map_err(|e| format!("Failed reading __conformanceResultJson: {e}"))?
                            .to_string(ctx)
                            .map_err(|e| e.to_string())?
                            .to_std_string_escaped();
                        return Ok(ScriptRun {
                            json,
                            gaps: current_compat_gaps(),
                        });
                    }
                }

                if Instant::now() >= deadline {
                    return Err("Timed out waiting for async conformance tests to settle".into());
                }

                if let Some(wait) = next_timer_timeout() {
                    thread::sleep(wait.min(Duration::from_millis(10)));
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        })
        .map_err(|e| format!("Failed spawning conformance thread: {e}"))?;

    handle
        .join()
        .map_err(|_| "Conformance thread panicked".to_string())?
}

pub fn runtime_init_with_caps(
    files_dir: PathBuf,
    cache_dir: PathBuf,
    app_dir: PathBuf,
    main_script_rel: String,
    app_name: String,
    app_version: String,
    allowed_caps_json: String,
) -> WindowConfig {
    let bridge = ensure_bridge();
    let (tx, rx) = mpsc::channel();
    let _ = bridge.cmd_tx.send(RuntimeCmd::Init {
        files_dir,
        cache_dir,
        app_dir,
        main_script_rel,
        app_name,
        app_version,
        allowed_caps_json,
        reply: tx,
    });
    rx.recv().unwrap_or_else(|e| WindowConfig {
        ok: false,
        title: "Error".into(),
        entry_html: "index.html".into(),
        entry_query: String::new(),
        preload_script: None,
        background_color: "#0b0e14".into(),
        width: 1200,
        height: 800,
        error: Some(format!("Worker channel closed: {e}")),
    })
}

pub fn runtime_init(
    files_dir: PathBuf,
    cache_dir: PathBuf,
    app_dir: PathBuf,
    main_script_rel: String,
    app_name: String,
    app_version: String,
) -> WindowConfig {
    runtime_init_with_caps(
        files_dir,
        cache_dir,
        app_dir,
        main_script_rel,
        app_name,
        app_version,
        "[]".into(),
    )
}

pub fn runtime_invoke_ipc(channel: String, args_json: String) -> IpcResponse {
    if let Err(err) = validate_ipc_channel(&channel) {
        return IpcResponse {
            ok: false,
            data: serde_json::Value::Null,
            error: Some(err),
            duration_us: 0,
        };
    }
    let bridge = ensure_bridge();
    let started = Instant::now();
    let (tx, rx) = mpsc::channel();
    let _ = bridge.cmd_tx.send(RuntimeCmd::InvokeIpc {
        channel,
        args_json,
        reply: tx,
    });
    let resp = rx.recv_timeout(IPC_HANDLER_TIMEOUT + Duration::from_secs(5)).unwrap_or_else(|e| IpcResponse {
        ok: false,
        data: serde_json::Value::Null,
        error: Some(format!("IPC channel error: {e}")),
        duration_us: 0,
    });
    let elapsed_us = started.elapsed().as_micros().max(1) as u64;
    bridge.ipc_count.fetch_add(1, Ordering::Relaxed);
    bridge.total_ipc_us.fetch_add(elapsed_us, Ordering::Relaxed);
    bridge.last_ipc_us.store(elapsed_us, Ordering::Relaxed);
    resp
}

pub fn runtime_send_ipc(channel: String, args_json: String) {
    if validate_ipc_channel(&channel).is_err() {
        return;
    }
    let bridge = ensure_bridge();
    let _ = bridge.cmd_tx.send(RuntimeCmd::SendIpc { channel, args_json });
}

pub fn runtime_has_renderer_events() -> bool {
    ensure_bridge().has_renderer_events.load(Ordering::Acquire)
}

pub fn runtime_drain_renderer_events() -> Vec<RendererEvent> {
    let bridge = ensure_bridge();
    bridge.has_renderer_events.store(false, Ordering::Release);
    if let Ok(mut q) = bridge.renderer_events.lock() {
        std::mem::take(&mut *q)
    } else {
        Vec::new()
    }
}

pub fn runtime_get_telemetry() -> TelemetrySnapshot {
    let bridge = ensure_bridge();
    let (rss_kb, threads) = read_proc_self_status();
    let count = bridge.ipc_count.load(Ordering::Relaxed);
    let total = bridge.total_ipc_us.load(Ordering::Relaxed);
    let last = bridge.last_ipc_us.load(Ordering::Relaxed);
    let avg = if count > 0 { total / count } else { 0 };
    TelemetrySnapshot {
        runtime_heap_bytes: memory::allocated_bytes(),
        boa_heap_bytes: memory::boa_allocated_bytes(),
        boa_heap_source: if memory::INSTALLED { "boa-scope-attributed-allocator" } else { "unavailable" },
        engine: "Rust + Boa TC39 ESM (WebMessageChannel)".into(),
        vm_rss_kb: rss_kb,
        threads,
        uptime_ms: bridge.start_instant.elapsed().as_millis() as u64,
        ipc_count: count,
        avg_ipc_us: avg,
        last_ipc_us: last,
        total_ipc_us: total,
        compat_gaps_count: bridge.compat_gaps_count.load(Ordering::Relaxed),
    }
}

fn get_jstring(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s)
        .map(|js| js.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .expect("couldn't create java string")
        .into_raw()
}

#[no_mangle]
pub extern "system" fn Java_dev_electron2apk_runtime_RustBridge_nativeInit(
    mut env: JNIEnv,
    _class: JClass,
    files_dir: JString,
    cache_dir: JString,
    app_dir: JString,
    main_script_rel: JString,
    app_name: JString,
    app_version: JString,
    allowed_caps_json: JString,
) -> jstring {
    adapters::init_jni_adapters(&mut env);
    let cfg = runtime_init_with_caps(
        PathBuf::from(get_jstring(&mut env, &files_dir)),
        PathBuf::from(get_jstring(&mut env, &cache_dir)),
        PathBuf::from(get_jstring(&mut env, &app_dir)),
        get_jstring(&mut env, &main_script_rel),
        get_jstring(&mut env, &app_name),
        get_jstring(&mut env, &app_version),
        get_jstring(&mut env, &allowed_caps_json),
    );
    let json = serde_json::to_string(&cfg)
        .unwrap_or_else(|e| format!(r#"{{"ok":false,"error":"Serialization error: {e}"}}"#));
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_dev_electron2apk_runtime_RustBridge_nativeInvokeIpc(
    mut env: JNIEnv,
    _class: JClass,
    channel: JString,
    args_json: JString,
) -> jstring {
    let ch = get_jstring(&mut env, &channel);
    let args = get_jstring(&mut env, &args_json);
    let resp = runtime_invoke_ipc(ch, args);
    let json = serde_json::to_string(&resp)
        .unwrap_or_else(|e| format!(r#"{{"ok":false,"error":"Serialization error: {e}"}}"#));
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_dev_electron2apk_runtime_RustBridge_nativeSendIpc(
    mut env: JNIEnv,
    _class: JClass,
    channel: JString,
    args_json: JString,
) {
    let ch = get_jstring(&mut env, &channel);
    let args = get_jstring(&mut env, &args_json);
    runtime_send_ipc(ch, args);
}

#[no_mangle]
pub extern "system" fn Java_dev_electron2apk_runtime_RustBridge_nativeHasRendererEvents(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if runtime_has_renderer_events() {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_electron2apk_runtime_RustBridge_nativeDrainRendererEvents(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let events = runtime_drain_renderer_events();
    let json = serde_json::to_string(&events).unwrap_or_else(|_| "[]".into());
    to_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "C" fn __e2a_rt_marker_v1() -> u32 {
    1
}

#[cfg(all(feature = "pty", unix))]
#[no_mangle]
pub extern "C" fn __e2a_cap_pty() -> u32 {
    1
}

#[cfg(feature = "sqlite")]
#[no_mangle]
pub extern "C" fn __e2a_cap_sqlite() -> u32 {
    1
}

#[cfg(feature = "keytar")]
#[no_mangle]
pub extern "C" fn __e2a_cap_keytar() -> u32 {
    1
}

#[cfg(feature = "zlib")]
#[no_mangle]
pub extern "C" fn __e2a_cap_zlib() -> u32 {
    1
}

#[no_mangle]
pub extern "system" fn Java_dev_electron2apk_runtime_RustBridge_nativeGetTelemetry(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let snap = runtime_get_telemetry();
    let json = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into());
    to_jstring(&mut env, &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_ipc_policy_enforces_exact_direction_and_reserves_internal_events() {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("app");
        fs::create_dir(&app).unwrap();
        fs::write(
            app.join("e2a-ipc-policy.json"),
            r#"{"schema":"e2a.ipc/v1","allowList":{"invoke":["read"],"send":["write"],"receive":["updated"]}}"#,
        )
        .unwrap();
        fs::write(
            app.join("main.cjs"),
            r#"
                const {ipcMain, BrowserWindow} = require('electron');
                const win = new BrowserWindow();
                let value = 0;
                const write = (_, n) => {
                    value = n;
                    win.webContents.send('updated', n);
                    win.webContents.send('unlisted', n);
                };
                ipcMain.on('write', write);
                ipcMain.on('read', write);
                ipcMain.handle('read', () => value);
                ipcMain.handle('write', () => 999);
                ipcMain.handle('__e2a:did-finish-load', () => 999);
                win.webContents.on('did-finish-load', () => { value = 3; });
            "#,
        )
        .unwrap();
        let files = temp.path().join("files");
        let cache = temp.path().join("cache");
        install_isolated_worker_state(&files, &cache, &app, "policy-test");
        let mut engine = BoaMainEngine::new();
        let cfg = engine.init(
            files, cache, app, "main.cjs".into(), "policy-test".into(), "1".into(), "[]".into(),
        );
        assert!(cfg.ok, "{:?}", cfg.error);
        engine.send_ipc("read".into(), "[4]".into());
        assert_eq!(engine.invoke_ipc("read".into(), "[]".into()).data, 0);
        assert!(!engine.invoke_ipc("write".into(), "[]".into()).ok);
        assert!(!engine.invoke_ipc("__e2a:did-finish-load".into(), "[]".into()).ok);
        engine.send_ipc("write".into(), "[9]".into());
        assert_eq!(engine.invoke_ipc("read".into(), "[]".into()).data, 9);
        let events = with_state(|state| {
            state.renderer_events.lock().unwrap().iter()
                .map(|event| event.channel.clone()).collect::<Vec<_>>()
        });
        assert_eq!(events, vec!["updated"]);
        engine.send_ipc("__e2a:did-finish-load".into(), "[]".into());
        assert_eq!(engine.invoke_ipc("read".into(), "[]".into()).data, 3);
    }
    use tempfile::tempdir;

    #[test]
    fn native_esm_live_bindings_circular_adapters_and_timers() {
        let dir = tempdir().unwrap();
        let files_dir = dir.path().join("files");
        let cache_dir = dir.path().join("cache");
        let app_dir = dir.path().join("app");
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(
            app_dir.join("package.json"),
            r#"{"name":"esm-test","type":"module","main":"main.js"}"#,
        )
        .unwrap();
        fs::write(
            app_dir.join("counter.js"),
            r#"
            export let count = 1;
            export function inc() { count += 1; return count; }
            "#,
        )
        .unwrap();
        fs::write(
            app_dir.join("circ_a.js"),
            r#"
            import { bVal } from './circ_b.js';
            export const aVal = 'A';
            export function readB() { return bVal(); }
            "#,
        )
        .unwrap();
        fs::write(
            app_dir.join("circ_b.js"),
            r#"
            import { aVal } from './circ_a.js';
            export function bVal() { return 'B+' + aVal; }
            "#,
        )
        .unwrap();
        fs::write(
            app_dir.join("main.js"),
            r#"
            import { app, BrowserWindow, ipcMain } from 'electron';
            import fs from 'node:fs';
            import path from 'node:path';
            import zlib from 'node:zlib';
            import { DatabaseSync } from 'node:sqlite';
            import keytar from 'keytar';
            import missingPkg from 'nonexistent-desktop-addon';
            import { count, inc } from './counter.js';
            import { readB } from './circ_a.js';

            const before = count;
            inc();
            const after = count;
            if (typeof missingPkg.doThing === 'function') {
              missingPkg.doThing();
            }

            let timerFired = false;
            setTimeout(() => { timerFired = true; }, 15);

            app.whenReady().then(() => {
              const win = new BrowserWindow({
                width: 1000,
                height: 700,
                title: 'ESM Test App',
                webPreferences: { preload: path.join(__dirname, 'preload.js') }
              });
              win.loadFile(path.join(__dirname, 'renderer/index.html'));
              win.webContents.send('boot:ready', { meta: import.meta.url });
            });

            ipcMain.handle('selftest', async () => {
              const db = new DatabaseSync(':memory:');
              db.exec('CREATE TABLE t (x TEXT)');
              db.prepare('INSERT INTO t VALUES (?)').run('hello');
              const rows = db.prepare('SELECT * FROM t').all();

              await keytar.setPassword('voltpad', 'user', 's3cr3t');
              const secret = await keytar.getPassword('voltpad', 'user');
              const secLevel = keytar.getSecurityLevel();

              const gz = zlib.gzipSync(Buffer.from('rust-zlib-ok', 'utf8'));
              const gunz = zlib.gunzipSync(gz).toString('utf8');
              const hexCheck = Buffer.from('6869', 'hex').toString('utf8');

              const target = path.join(app.getPath('userData'), 'hello.txt');
              fs.writeFileSync(target, 'ok');
              const gapsPath = path.join(app.getPath('userData'), '__e2a_compat_gaps.json');

              return {
                liveBefore: before,
                liveAfter: after,
                circular: readB(),
                metaUrl: import.meta.url,
                sqliteRows: rows.length,
                secret,
                secLevel,
                gunz,
                hexCheck,
                timerFired,
                fsOk: fs.readFileSync(target, 'utf8'),
                gapsJson: fs.existsSync(gapsPath) ? fs.readFileSync(gapsPath, 'utf8') : '',
              };
            });

            ipcMain.handle('saf_error_propagation', async () => {
              const target = path.join(app.getPath('userData'), 'saf_err.txt');
              const capture = async (fn) => {
                try {
                  await fn();
                  return { threw: false };
                } catch (err) {
                  return {
                    threw: true,
                    code: err && err.code ? String(err.code) : null,
                    message: err && err.message ? String(err.message) : String(err),
                  };
                }
              };
              const syncRes = await capture(() => fs.writeFileSync(target, 'sync'));
              const promRes = await capture(() => fs.promises.writeFile(target, 'prom'));
              const fh = await fs.promises.open(target, 'w');
              const handleRes = await capture(() => fh.writeFile('fh'));
              await fh.close();
              return { syncRes, promRes, handleRes };
            });
            "#,
        )
        .unwrap();

        let cfg = runtime_init(
            files_dir,
            cache_dir,
            app_dir,
            "main.js".into(),
            "ESM Test".into(),
            "1.0.0".into(),
        );
        assert!(cfg.ok, "init failed: {:?}", cfg.error);
        assert_eq!(cfg.title, "ESM Test App");
        assert_eq!(cfg.entry_html, "renderer/index.html");

        // Let the real 15ms timer fire on the Rust event loop
        std::thread::sleep(Duration::from_millis(60));

        let resp = runtime_invoke_ipc("selftest".into(), "[]".into());
        assert!(resp.ok, "ipc failed: {:?}", resp.error);
        assert_eq!(resp.data["liveBefore"], 1);
        assert_eq!(resp.data["liveAfter"], 2);
        assert_eq!(resp.data["circular"], "B+A");
        assert!(resp.data["metaUrl"].as_str().unwrap().starts_with("file://"));
        assert_eq!(resp.data["sqliteRows"], 1);
        assert_eq!(resp.data["secret"], "s3cr3t");
        assert_eq!(resp.data["secLevel"], "HOST_FALLBACK");
        assert_eq!(resp.data["gunz"], "rust-zlib-ok");
        assert_eq!(resp.data["hexCheck"], "hi");
        assert_eq!(resp.data["timerFired"], true);
        assert_eq!(resp.data["fsOk"], "ok");
        assert!(resp.data["gapsJson"]
            .as_str()
            .unwrap()
            .contains("nonexistent-desktop-addon"));

        adapters::set_test_saf_sync_error(Some("EIO: simulated SAF truncation refusal".into()));
        let saf_resp = runtime_invoke_ipc("saf_error_propagation".into(), "[]".into());
        adapters::set_test_saf_sync_error(None);
        assert!(saf_resp.ok, "saf_error_propagation failed: {:?}", saf_resp.error);
        for key in ["syncRes", "promRes", "handleRes"] {
            assert_eq!(saf_resp.data[key]["threw"], true, "{key} did not throw");
            assert_eq!(saf_resp.data[key]["code"], "EIO", "{key} missing EIO code");
            assert!(
                saf_resp.data[key]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("simulated SAF truncation refusal"),
                "{key} missing SAF error message: {:?}",
                saf_resp.data[key]
            );
        }

        // Verify IPC channel validation blocks empty / control-char channels
        let bad = runtime_invoke_ipc("".into(), "[]".into());
        assert!(!bad.ok);
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
