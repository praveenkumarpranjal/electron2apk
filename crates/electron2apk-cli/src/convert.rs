//! `electron2apk convert`: one resumable pipeline linking analysis, repair approval, build,
//! TrustDNA passport, Ghost Mirror verification, and a final report.
//!
//! State lives in `<out>/convert-state.json`. Each stage records `done`, `blocked`, `failed`
//! or `skipped` plus its artifacts. Rerunning resumes at the first stage that is not `done`.
//! A change to the input (fingerprint of paths, sizes and contents) restarts from the top.
//! Repair never auto-approves: when adapters await review, the pipeline stops as `blocked`
//! and prints the approval command; the next run continues once the gate is cleared.

use crate::apk_builder::{build_apk, BuildOptions};
use crate::repair;
use crate::toolchain::Toolchain;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const STATE_SCHEMA: &str = "e2a.convert.state/v1";
pub const STAGES: [&str; 6] = ["analyze", "repair", "build", "passport", "mirror", "report"];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StageState {
    pub status: String,
    pub detail: String,
    #[serde(default)]
    pub artifacts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConvertState {
    pub schema: String,
    pub input: String,
    pub input_fingerprint: String,
    pub stages: BTreeMap<String, StageState>,
}

pub struct ConvertOptions {
    pub input: PathBuf,
    pub out: PathBuf,
    pub workflow: Option<PathBuf>,
    pub registry: Option<PathBuf>,
    pub skip_repair: bool,
    pub force: bool,
}

fn update_from_reader(h: &mut Sha256, r: &mut impl std::io::Read) -> Result<(), String> {
    let mut buf = [0u8; 8192];
    loop {
        let n = r.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        h.update(&buf[..n]);
    }
}

/// Content fingerprint of a file or directory tree (relative path + bytes, sorted).
pub fn fingerprint(input: &Path) -> Result<String, String> {
    let mut h = Sha256::new();
    if input.is_file() {
        let mut f = fs::File::open(input).map_err(|e| e.to_string())?;
        update_from_reader(&mut h, &mut f)?;
    } else {
        for entry in walkdir::WalkDir::new(input).follow_links(false).sort_by_file_name() {
            let entry = entry.map_err(|e| e.to_string())?;
            let rel = entry.path().strip_prefix(input).map_err(|e| e.to_string())?;
            if rel.components().any(|c| c.as_os_str() == "node_modules" || c.as_os_str() == ".git") {
                // Dependencies are covered by package.json/lockfiles; skip them to keep this fast.
                continue;
            }
            h.update(rel.to_string_lossy().replace('\\', "/").as_bytes());
            h.update([0]);
            if entry.file_type().is_file() {
                let mut f = fs::File::open(entry.path()).map_err(|e| e.to_string())?;
                update_from_reader(&mut h, &mut f)?;
            }
            h.update([0xff]);
        }
    }
    Ok(crate::bytes_to_hex(h.finalize()))
}

/// Development passport key kept outside any output directory.
pub fn dev_passport_key() -> Result<PathBuf, String> {
    let dir = repair::registry::default_root().parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(".electron2apk"));
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let key = dir.join("dev-passport-signing.key");
    if !key.is_file() {
        let k = repair::registry::model::generate_key()?;
        fs::write(&key, repair::registry::model::hex_encode(&k.to_bytes())).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(key)
}

fn load(out: &Path) -> ConvertState {
    fs::read_to_string(out.join("convert-state.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save(out: &Path, st: &ConvertState) -> Result<(), String> {
    fs::write(out.join("convert-state.json"), serde_json::to_vec_pretty(st).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

fn stage(status: &str, detail: impl Into<String>, artifacts: Vec<PathBuf>) -> StageState {
    StageState { status: status.into(), detail: detail.into(), artifacts: artifacts.iter().map(|p| p.display().to_string()).collect() }
}

/// Repair gate: `Ok(None)` when no module awaits approval, else the awaiting module names.
fn awaiting_modules(ws: &Path) -> Result<Vec<String>, String> {
    let st = repair::load_state(ws)?;
    Ok(st.modules.iter().filter(|(_, m)| m.status == repair::STATUS_AWAITING).map(|(k, _)| k.clone()).collect())
}

fn run_stage(name: &str, o: &ConvertOptions, st: &ConvertState) -> Result<StageState, String> {
    let out = &o.out;
    match name {
        "analyze" => {
            let json_path = out.join("analysis").join("autopsy.json");
            let html_path = out.join("analysis").join("autopsy.html");
            fs::create_dir_all(out.join("analysis")).map_err(|e| e.to_string())?;
            crate::reports::autopsy(&o.input, crate::reports::ReportFormat::Json, Some(&json_path))?;
            crate::reports::autopsy(&o.input, crate::reports::ReportFormat::Html, Some(&html_path))?;
            let v: Value = serde_json::from_slice(&fs::read(&json_path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            let detail = format!(
                "coverage {}% · viability {}",
                v["coveragePercent"].as_f64().map_or("?".into(), |c| format!("{c:.0}")),
                v["startupViability"].as_str().unwrap_or("?")
            );
            Ok(stage("done", detail, vec![json_path, html_path]))
        }
        "repair" => {
            if o.skip_repair {
                return Ok(stage("skipped", "--skip-repair", vec![]));
            }
            let ws = out.join("repair");
            let previously_blocked = st.stages.get("repair").is_some_and(|s| s.status == "blocked");
            if !previously_blocked {
                repair::cmd_run(&repair::RunOptions {
                    input: o.input.clone(),
                    workspace: ws.clone(),
                    gaps_files: vec![],
                    workload: None,
                    generator: repair::generator::Generator::Builtin,
                    reference_bin: None,
                    reference_dir: None,
                    max_attempts: 2,
                    modules: vec![],
                    no_prompt: true,
                    force: false,
                    registry: o.registry.clone(),
                    registry_auto_approve: false,
                    registry_android_api: 26,
                    registry_allow_unknown_version: false,
                })?;
            }
            let waiting = awaiting_modules(&ws)?;
            if waiting.is_empty() {
                let st = repair::load_state(&ws)?;
                let approved = st.modules.values().filter(|m| m.status == repair::STATUS_APPROVED).count();
                Ok(stage("done", format!("{approved} approved adapter(s), {} module(s) total", st.modules.len()), vec![ws]))
            } else {
                let cmds: Vec<String> = waiting.iter().map(|m| format!("electron2apk repair approve {} {m}", ws.display())).collect();
                Ok(stage("blocked", format!("awaiting human approval: {}. Approve or reject, then rerun convert:\n  {}", waiting.join(", "), cmds.join("\n  ")), vec![ws]))
            }
        }
        "build" => {
            let tc = Toolchain::discover()?;
            let apk = out.join("app.apk");
            let ws = out.join("repair");
            let has_ws = ws.join("repair-state.json").is_file() || repair::load_state(&ws).map(|s| !s.modules.is_empty()).unwrap_or(false);
            let report = build_apk(
                &tc,
                &BuildOptions {
                    input: o.input.clone(),
                    output: apk.clone(),
                    package_id: None,
                    app_name: None,
                    runtime_so: None,
                    mobile_adapt: true,
                    specialize: false,
                    install: false,
                    run: false,
                    device: None,
                    adapters: (has_ws && !o.skip_repair).then_some(ws),
                    ipc_allow: None,
                    touch: crate::touch::Features::default(),
                    telemetry: false,
                    signing_keystore: None,
                    parity_report: None,
                },
            )?;
            Ok(stage("done", format!("{} bytes · package {} · adapters [{}]", report.apk_bytes, report.package_id, report.adapters.join(", ")), vec![apk]))
        }
        "passport" => {
            let dir = out.join("passport");
            let key = if o.registry.is_none() { Some(dev_passport_key()?) } else { None };
            crate::passport::cmd_generate(&crate::passport::GenerateOptions {
                apk: out.join("app.apk"),
                output_dir: dir.clone(),
                input: Some(o.input.clone()),
                registry: o.registry.clone(),
                key,
                evidence: vec![],
            })?;
            Ok(stage("done", if o.registry.is_some() { "signed with registry identity" } else { "signed with local development key" }, vec![dir]))
        }
        "mirror" => match &o.workflow {
            None => Ok(stage("skipped", "no --workflow given", vec![])),
            Some(wf) => {
                let dir = out.join("mirror");
                match crate::mirror::cmd_compare(&o.input, wf, &dir, None) {
                    Ok(()) => Ok(stage("done", "desktop reference and runtime equivalent", vec![dir])),
                    // Divergence is a finding, not a pipeline failure: record it and continue.
                    Err(e) if e.contains("divergence") => Ok(stage("diverged", e, vec![dir])),
                    Err(e) => Err(e),
                }
            }
        },
        "report" => {
            let path = out.join("CONVERT_REPORT.md");
            let mut md = format!("# electron2apk convert\n\n- Input: `{}`\n- Input fingerprint: `{}`\n\n| Stage | Status | Detail |\n| --- | --- | --- |\n", st.input, st.input_fingerprint);
            for s in STAGES.iter().filter(|s| **s != "report") {
                let x = st.stages.get(*s).cloned().unwrap_or_default();
                md.push_str(&format!("| {s} | {} | {} |\n", x.status, x.detail.replace('\n', " ").replace('|', "\\|")));
            }
            md.push_str("\nStatic coverage, host-runtime equivalence, and device behavior are separate evidence. ");
            md.push_str("This pipeline does not install or run the APK on a device.\n");
            fs::write(&path, md).map_err(|e| e.to_string())?;
            Ok(stage("done", "written", vec![path]))
        }
        other => Err(format!("unknown stage {other}")),
    }
}

pub fn cmd_convert(o: &ConvertOptions) -> Result<(), String> {
    fs::create_dir_all(&o.out).map_err(|e| e.to_string())?;
    let fp = fingerprint(&o.input)?;
    let mut st = load(&o.out);
    if o.force || st.schema != STATE_SCHEMA || st.input_fingerprint != fp {
        if !st.input_fingerprint.is_empty() && st.input_fingerprint != fp {
            println!("Input changed since the last run; starting over.");
        }
        st = ConvertState { schema: STATE_SCHEMA.into(), input: o.input.display().to_string(), input_fingerprint: fp, stages: BTreeMap::new() };
    }
    println!("electron2apk convert {} -> {}", o.input.display(), o.out.display());
    for name in STAGES {
        let prev = st.stages.get(name).map(|s| s.status.as_str());
        if matches!(prev, Some("done" | "skipped" | "diverged")) && name != "report" {
            println!("  [{name:<8}] {} (cached)", prev.unwrap_or(""));
            continue;
        }
        let result = run_stage(name, o, &st);
        let s = match result {
            Ok(s) => s,
            Err(e) => stage("failed", e, vec![]),
        };
        println!("  [{name:<8}] {}  {}", s.status, s.detail.lines().next().unwrap_or(""));
        for extra in s.detail.lines().skip(1) {
            println!("             {extra}");
        }
        let stop = matches!(s.status.as_str(), "failed" | "blocked");
        st.stages.insert(name.into(), s);
        // Later stages depend on earlier ones; anything after a stop is stale.
        if stop {
            for later in STAGES.iter().skip_while(|x| **x != name).skip(1) {
                st.stages.remove(*later);
            }
        }
        save(&o.out, &st)?;
        if stop {
            let status = st.stages[name].status.clone();
            return Err(format!("convert stopped at '{name}' ({status}); rerun the same command to resume"));
        }
    }
    println!("  state  : {}", o.out.join("convert-state.json").display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_tracks_content_and_ignores_node_modules() {
        let t = tempfile::tempdir().unwrap();
        fs::write(t.path().join("main.js"), "a").unwrap();
        let a = fingerprint(t.path()).unwrap();
        fs::create_dir_all(t.path().join("node_modules/x")).unwrap();
        fs::write(t.path().join("node_modules/x/i.js"), "z").unwrap();
        assert_eq!(a, fingerprint(t.path()).unwrap());
        fs::write(t.path().join("main.js"), "b").unwrap();
        assert_ne!(a, fingerprint(t.path()).unwrap());
    }

    #[test]
    fn repair_gate_blocks_then_resumes_after_approval() {
        let t = tempfile::tempdir().unwrap();
        let app = t.path().join("app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("package.json"), r#"{"name":"gate","version":"1.0.0","main":"main.js"}"#).unwrap();
        // electron-squirrel-startup is a module the builtin generator can satisfy -> awaiting approval.
        fs::write(app.join("main.js"), "if (require('electron-squirrel-startup')) {}\n").unwrap();
        fs::write(app.join("index.html"), "<html></html>").unwrap();
        let out = t.path().join("out");
        let o = ConvertOptions { input: app.clone(), out: out.clone(), workflow: None, registry: None, skip_repair: false, force: false };
        // Only exercise analyze + repair here (build needs the Android toolchain).
        let mut st = ConvertState { schema: STATE_SCHEMA.into(), input: app.display().to_string(), input_fingerprint: fingerprint(&app).unwrap(), stages: BTreeMap::new() };
        fs::create_dir_all(&out).unwrap();
        let a = run_stage("analyze", &o, &st).unwrap();
        assert_eq!(a.status, "done");
        st.stages.insert("analyze".into(), a);
        let r = run_stage("repair", &o, &st).unwrap();
        assert_eq!(r.status, "blocked", "{r:?}");
        assert!(r.detail.contains("electron2apk repair approve"));
        st.stages.insert("repair".into(), r);
        let waiting = awaiting_modules(&out.join("repair")).unwrap();
        for m in &waiting {
            repair::cmd_approve(&out.join("repair"), m).unwrap();
        }
        let r2 = run_stage("repair", &o, &st).unwrap();
        assert_eq!(r2.status, "done", "{r2:?}");
    }
}
