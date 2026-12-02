//! Host-side application sessions for the Autonomous Compatibility Repair Engine.
//!
//! A session boots an Electron app's main process inside an isolated `BoaMainEngine` on the
//! build host (the same runtime that ships in `libelectron2apk_rt.so`), lets timers settle,
//! replays a scripted IPC workload, and reports the compatibility gaps it hit. Running the
//! same session with and without a candidate adapter set is how the repair engine verifies
//! that adapters actually close gaps without regressing startup or IPC behavior.

use super::*;
use serde::{Deserialize, Serialize};

fn default_settle_ms() -> u64 {
    250
}

/// A scripted main-process workload, typically stored as `e2a-workload.json`.
///
/// ```json
/// { "settleMs": 250,
///   "steps": [ { "invoke": "files:list", "args": ["/"] },
///              { "send": "telemetry:ping", "args": [] },
///              { "waitMs": 50 } ] }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Workload {
    #[serde(default = "default_settle_ms")]
    pub settle_ms: u64,
    #[serde(default)]
    pub steps: Vec<WorkloadStep>,
}

impl Default for Workload {
    fn default() -> Self {
        Self {
            settle_ms: default_settle_ms(),
            steps: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkloadStep {
    /// `ipcRenderer.invoke` channel (awaits the `ipcMain.handle` result).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invoke: Option<String>,
    /// `ipcRenderer.send` channel (fire-and-forget).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send: Option<String>,
    #[serde(default)]
    pub args: Vec<serde_json::Value>,
    /// Pump the event loop for this many milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
    /// Per-invoke settle timeout (default 2000 ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StepOutcome {
    pub label: String,
    pub ok: bool,
    pub data: serde_json::Value,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionReport {
    pub init_ok: bool,
    pub init_error: Option<String>,
    pub window_title: String,
    pub entry_html: String,
    pub steps: Vec<StepOutcome>,
    pub gaps: Vec<CompatGap>,
    /// Specifiers served by an installed compatibility adapter during the session.
    pub adapters_loaded: Vec<String>,
}

fn pump_for(engine: &mut BoaMainEngine, dur: Duration) {
    let deadline = Instant::now() + dur;
    loop {
        let due = collect_due_timers();
        if !due.is_empty() {
            engine.tick_timers(due);
        }
        if let Some(ref mut ctx) = engine.ctx {
            ctx.run_jobs();
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline - now;
        let wait = next_timer_timeout()
            .unwrap_or(Duration::from_millis(5))
            .min(Duration::from_millis(5))
            .min(remaining);
        thread::sleep(wait);
    }
}

fn invoke_and_wait(
    engine: &mut BoaMainEngine,
    channel: &str,
    args: &[serde_json::Value],
    timeout: Duration,
) -> StepOutcome {
    let label = format!("invoke {channel}");
    if let Err(e) = validate_ipc_channel(channel) {
        return StepOutcome {
            label,
            ok: false,
            data: serde_json::Value::Null,
            error: Some(e),
        };
    }
    let args_json = serde_json::to_string(args).unwrap_or_else(|_| "[]".into());
    let (tx, rx) = mpsc::channel();
    let id = engine.dispatch_invoke(channel, &args_json, tx, timeout);
    wait_for_invoke(engine, label, id, rx, Instant::now() + timeout)
}

fn wait_for_invoke(
    engine: &mut BoaMainEngine,
    label: String,
    id: Option<u64>,
    rx: mpsc::Receiver<IpcResponse>,
    deadline: Instant,
) -> StepOutcome {
    loop {
        if let Ok(resp) = rx.try_recv() {
            return StepOutcome {
                label,
                ok: resp.ok,
                data: resp.data,
                error: resp.error,
            };
        }
        if Instant::now() >= deadline {
            if let Some(id) = id { with_state(|s| s.pending_ipc.remove(&id)); }
            return StepOutcome {
                label,
                ok: false,
                data: serde_json::Value::Null,
                error: Some("IPC handler timed out".into()),
            };
        }
        pump_for(engine, Duration::from_millis(5));
    }
}

fn read_adapters_loaded(engine: &mut BoaMainEngine) -> Vec<String> {
    let Some(ref mut ctx) = engine.ctx else {
        return Vec::new();
    };
    ctx.eval(Source::from_bytes(
        b"JSON.stringify(globalThis.__e2aAdaptersLoaded || [])",
    ))
    .ok()
    .and_then(|v| v.to_string(ctx).ok())
    .and_then(|s| serde_json::from_str(&s.to_std_string_escaped()).ok())
    .unwrap_or_default()
}

/// Boot `app_dir/<main_script_rel>` in an isolated Boa runtime, settle, replay `workload`,
/// and report outcomes plus recorded compatibility gaps.
///
/// `app_dir` should be a disposable staged copy: when `adapters_dir` is given its contents
/// are installed into `<app_dir>/e2a-adapters`, replacing any previous adapter set.
pub fn run_app_session(
    app_dir: &Path,
    main_script_rel: &str,
    work_dir: &Path,
    adapters_dir: Option<&Path>,
    workload: &Workload,
) -> Result<SessionReport, String> {
    run_session(app_dir, main_script_rel, work_dir, adapters_dir, workload, false)
}

pub fn run_concurrent_invokes(
    app_dir: &Path,
    main_script_rel: &str,
    work_dir: &Path,
    workload: &Workload,
) -> Result<SessionReport, String> {
    if workload.steps.iter().any(|step| step.invoke.is_none()) {
        return Err("Concurrent workload accepts invoke steps".into());
    }
    run_session(app_dir, main_script_rel, work_dir, None, workload, true)
}

fn run_session(
    app_dir: &Path,
    main_script_rel: &str,
    work_dir: &Path,
    adapters_dir: Option<&Path>,
    workload: &Workload,
    concurrent: bool,
) -> Result<SessionReport, String> {
    let app_dir = app_dir.to_path_buf();
    let work_dir = work_dir.to_path_buf();
    let main_rel = main_script_rel.to_string();
    let adapters_dir = adapters_dir.map(Path::to_path_buf);
    let workload = workload.clone();

    let handle = thread::Builder::new()
        .name("e2a-repair-session".into())
        .stack_size(12 * 1024 * 1024)
        .spawn(move || -> Result<SessionReport, String> {
            let adapter_dest = app_dir.join(ADAPTERS_DIR_NAME);
            match adapters_dir {
                Some(ref src) => install_adapters(src, &app_dir)?,
                None => {
                    if adapter_dest.exists() {
                        fs::remove_dir_all(&adapter_dest).map_err(|e| e.to_string())?;
                    }
                }
            }
            let files_dir = work_dir.join("files");
            let cache_dir = work_dir.join("cache");
            fs::create_dir_all(&files_dir).map_err(|e| e.to_string())?;
            install_isolated_worker_state(&files_dir, &cache_dir, &app_dir, "e2a-repair-session");

            let mut engine = BoaMainEngine::new();
            let cfg = engine.init(
                files_dir,
                cache_dir,
                app_dir.clone(),
                main_rel,
                "e2a-repair-session".into(),
                env!("CARGO_PKG_VERSION").into(),
                "[]".into(),
            );

            let mut steps = Vec::new();
            if cfg.ok {
                pump_for(&mut engine, Duration::from_millis(workload.settle_ms));
                if concurrent {
                    let pending: Vec<_> = workload.steps.iter().map(|step| {
                        let channel = step.invoke.as_deref().unwrap_or_default();
                        let args = serde_json::to_string(&step.args).unwrap_or_else(|_| "[]".into());
                        let (tx, rx) = mpsc::channel();
                        let timeout = Duration::from_millis(step.timeout_ms.unwrap_or(5000));
                        let id = engine.dispatch_invoke(channel, &args, tx, timeout);
                        (format!("invoke {channel}"), id, rx, Instant::now() + timeout)
                    }).collect();
                    for (label, id, rx, deadline) in pending {
                        steps.push(wait_for_invoke(&mut engine, label, id, rx, deadline));
                    }
                } else { for step in &workload.steps {
                    if let Some(ref ch) = step.invoke {
                        let timeout = Duration::from_millis(step.timeout_ms.unwrap_or(2000));
                        steps.push(invoke_and_wait(&mut engine, ch, &step.args, timeout));
                    } else if let Some(ref ch) = step.send {
                        let args_json =
                            serde_json::to_string(&step.args).unwrap_or_else(|_| "[]".into());
                        engine.send_ipc(ch.clone(), args_json);
                        pump_for(&mut engine, Duration::from_millis(10));
                        steps.push(StepOutcome {
                            label: format!("send {ch}"),
                            ok: true,
                            data: serde_json::Value::Null,
                            error: None,
                        });
                    } else if let Some(ms) = step.wait_ms {
                        pump_for(&mut engine, Duration::from_millis(ms));
                    }
                }}
            }

            Ok(SessionReport {
                init_ok: cfg.ok,
                init_error: cfg.error.clone(),
                window_title: cfg.title.clone(),
                entry_html: cfg.entry_html.clone(),
                steps,
                gaps: current_compat_gaps(),
                adapters_loaded: read_adapters_loaded(&mut engine),
            })
        })
        .map_err(|e| format!("Failed spawning repair session thread: {e}"))?;

    handle
        .join()
        .map_err(|_| "Repair session thread panicked".to_string())?
}
