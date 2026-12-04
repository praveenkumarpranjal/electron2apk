//! Autonomous Compatibility Repair Engine.
//!
//! ```text
//! Launch application ─► Detect unsupported API ─► Generate candidate adapter ◄─┐
//!                                                          │                    │ tests failed
//!                                                          ▼                    │ (failure diff fed back)
//!                                                 Run differential tests ───────┘
//!                                                          │ passed
//!                                                          ▼
//!                                              Rebuild and replay workload
//!                                                          │
//!                                                          ▼
//!                                      Developer approval (hash-pinned) ─► build --adapters
//! ```
//!
//! A candidate is only ever packaged when (1) it passed the static policy gate, (2) it
//! passed differential (or explicitly labeled contract-only) tests, (3) the developer
//! approved it, and (4) its bytes still match the SHA-256 that was tested and approved.

pub mod generator;
pub mod harness;
pub mod kiro;
pub mod registry;

use asar_core::stage_input;
use electron2apk_rt::session::{run_app_session, SessionReport, Workload};
use electron2apk_rt::{gaps, CompatGap, ADAPTERS_MANIFEST_NAME};
use generator::{Generator, PolicyResult, RepairRequest};
use harness::{HarnessOutput, Reference, TestMode, TestReport, Vector};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STATE_SCHEMA: &str = "e2a.repair/v1";
pub const ADAPTER_SET_SCHEMA: &str = "e2a.adapters/v1";

pub const STATUS_FAILED: &str = "failed";
pub const STATUS_AWAITING: &str = "awaiting-approval";
pub const STATUS_APPROVED: &str = "approved";
pub const STATUS_REJECTED: &str = "rejected";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------------------
// Workspace state
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleState {
    pub slug: String,
    pub status: String,
    pub attempts: u32,
    pub mode: Option<TestMode>,
    pub origin: Option<String>,
    pub summary: Option<String>,
    /// SHA-256 of the `adapter.js` bytes that produced `status`.
    pub candidate_sha256: Option<String>,
    /// SHA-256 of the bytes the developer approved (what `build --adapters` packages).
    pub approved_sha256: Option<String>,
    #[serde(default)]
    pub policy: PolicyResult,
    pub updated_at: u64,
    /// Times the candidate generator ran for this module in the latest repair run.
    #[serde(default)]
    pub generator_invocations: u32,
    /// Wall-clock milliseconds the latest repair run spent on this module.
    #[serde(default)]
    pub repair_millis: u64,
    /// Registry entry (id@version) reused instead of generating a candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_reuse: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplaySummary {
    pub init_ok_before: bool,
    pub init_ok_after: bool,
    pub gap_modules_before: Vec<String>,
    pub gap_modules_after: Vec<String>,
    pub resolved: Vec<String>,
    pub regressions: Vec<String>,
    pub adapters_loaded: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairState {
    pub schema: String,
    pub app: String,
    pub reference_bin: Option<String>,
    pub reference_dir: Option<String>,
    pub modules: BTreeMap<String, ModuleState>,
    pub replay: Option<ReplaySummary>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn temp_dir(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "e2a-repair-{label}-{}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// File-system-safe, collision-resistant slug for a module specifier.
pub fn slugify(spec: &str) -> String {
    let mut s: String = spec
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    s = s.trim_matches('_').to_string();
    if s.is_empty() {
        s = "module".into();
    }
    if s != spec {
        s.push('-');
        s.push_str(&sha256_hex(spec.as_bytes())[..8]);
    }
    s
}

fn state_path(ws: &Path) -> PathBuf {
    ws.join("repair.json")
}

pub fn load_state(ws: &Path) -> Result<RepairState, String> {
    let p = state_path(ws);
    if !p.is_file() {
        return Ok(RepairState {
            schema: STATE_SCHEMA.into(),
            ..Default::default()
        });
    }
    let text = fs::read_to_string(&p).map_err(|e| format!("Failed reading {}: {e}", p.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("Invalid {}: {e}", p.display()))
}

fn save_state(ws: &Path, state: &RepairState) -> Result<(), String> {
    fs::create_dir_all(ws).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    fs::write(state_path(ws), json).map_err(|e| e.to_string())
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| format!("Failed writing {}: {e}", path.display()))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("Invalid {}: {e}", path.display()))
}

fn module_dir(ws: &Path, slug: &str) -> PathBuf {
    ws.join("modules").join(slug)
}

/// Write an adapter set (`manifest.json` + `<slug>.js`) consumable by android-rt.
pub fn write_adapter_set(dir: &Path, entries: &[(String, String, String)]) -> Result<(), String> {
    if dir.exists() {
        fs::remove_dir_all(dir).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut adapters = serde_json::Map::new();
    for (spec, slug, source) in entries {
        let file = format!("{slug}.js");
        fs::write(dir.join(&file), source).map_err(|e| e.to_string())?;
        adapters.insert(
            spec.clone(),
            serde_json::json!({ "file": file, "sha256": sha256_hex(source.as_bytes()) }),
        );
    }
    write_json(
        &dir.join(ADAPTERS_MANIFEST_NAME),
        &serde_json::json!({ "schema": ADAPTER_SET_SCHEMA, "adapters": adapters }),
    )
}

// ---------------------------------------------------------------------------------------
// Reference & testing
// ---------------------------------------------------------------------------------------

pub fn find_node_bin() -> String {
    for candidate in ["/opt/homebrew/bin/node", "/usr/local/bin/node"] {
        if Path::new(candidate).is_file() {
            return candidate.to_string();
        }
    }
    "node".to_string()
}

/// Run the desktop reference twice so nondeterministic vectors can be detected.
fn reference_outputs(
    reference: &Reference,
    harness: &Path,
) -> (Option<(HarnessOutput, HarnessOutput)>, String) {
    match harness::run_reference(reference, harness) {
        Ok((Some(first), note)) => match harness::run_reference(reference, harness) {
            Ok((Some(second), _)) => (Some((first, second)), note),
            Ok((None, n2)) => (None, n2),
            Err(e) => (None, e),
        },
        Ok((None, note)) => (None, note),
        Err(e) => (None, e),
    }
}

fn policy_failure_report(vectors: &[Vector], policy: &PolicyResult, note: Option<String>) -> TestReport {
    TestReport {
        mode: TestMode::ContractOnly,
        passed: false,
        outcomes: vectors
            .iter()
            .map(|v| harness::VectorOutcome {
                id: v.id.clone(),
                signature: v.signature.clone(),
                passed: false,
                comparison: "policy".into(),
                expected: None,
                actual: None,
                note: Some("not executed: adapter failed the static policy gate".into()),
            })
            .collect(),
        residual_gaps: Vec::new(),
        reference_note: note,
        harness_error: Some(format!("policy violations: {}", policy.violations.join("; "))),
    }
}

/// Policy-check, install and differentially test one candidate source.
fn test_candidate(
    spec: &str,
    slug: &str,
    source: &str,
    vectors: &[Vector],
    harness_path: &Path,
    reference: Option<&(HarnessOutput, HarnessOutput)>,
    reference_note: &str,
    adapters_dir: &Path,
) -> (TestReport, PolicyResult) {
    let policy = generator::policy_check(source);
    if !policy.violations.is_empty() {
        return (
            policy_failure_report(vectors, &policy, Some(reference_note.to_string())),
            policy,
        );
    }
    let set = vec![(spec.to_string(), slug.to_string(), source.to_string())];
    if let Err(e) = write_adapter_set(adapters_dir, &set) {
        let mut r = policy_failure_report(vectors, &policy, Some(reference_note.to_string()));
        r.harness_error = Some(e);
        return (r, policy);
    }
    let work = temp_dir("harness");
    let report = match harness::run_candidate(harness_path, adapters_dir, &work) {
        Ok((out, residual)) => harness::evaluate(
            vectors,
            reference.map(|(a, b)| (a, b)),
            &out,
            &residual,
            Some(reference_note.to_string()),
        ),
        Err(e) => {
            let mut r = policy_failure_report(vectors, &policy, Some(reference_note.to_string()));
            r.harness_error = Some(format!("android-rt harness run failed: {e}"));
            for o in &mut r.outcomes {
                o.comparison = "harness".into();
                o.note = Some("harness did not complete".into());
            }
            r
        }
    };
    let _ = fs::remove_dir_all(&work);
    (report, policy)
}

// ---------------------------------------------------------------------------------------
// repair run
// ---------------------------------------------------------------------------------------

pub struct RunOptions {
    pub input: PathBuf,
    pub workspace: PathBuf,
    pub gaps_files: Vec<PathBuf>,
    pub workload: Option<PathBuf>,
    pub generator: Generator,
    pub reference_bin: Option<String>,
    pub reference_dir: Option<PathBuf>,
    pub max_attempts: u32,
    pub modules: Vec<String>,
    pub no_prompt: bool,
    pub force: bool,
    /// Registry root to consult before generating candidates.
    pub registry: Option<PathBuf>,
    /// Approve a reused adapter automatically when it is differential-verified and passes here in differential mode.
    pub registry_auto_approve: bool,
    pub registry_android_api: u32,
    pub registry_allow_unknown_version: bool,
}

fn group_by_module(gaps: &[CompatGap]) -> BTreeMap<String, Vec<CompatGap>> {
    let mut map: BTreeMap<String, Vec<CompatGap>> = BTreeMap::new();
    for g in gaps {
        map.entry(g.module.clone()).or_default().push(g.clone());
    }
    map
}

fn gap_modules(report: &SessionReport) -> BTreeSet<String> {
    report.gaps.iter().map(|g| g.module.clone()).collect()
}

struct ModuleOutcome {
    status: String,
    report: TestReport,
    /// Confidence class of a reused registry entry, when one passed this application's tests.
    reused: Option<registry::model::Confidence>,
}

#[allow(clippy::too_many_arguments)]
fn repair_module(
    ws: &Path,
    spec: &str,
    module_gaps: &[CompatGap],
    reference: &Reference,
    gen: &Generator,
    max_attempts: u32,
    registry: Option<&registry::RunRegistry>,
    state: &mut RepairState,
) -> Result<ModuleOutcome, String> {
    let started = std::time::Instant::now();
    let mut generator_invocations = 0u32;
    let slug = slugify(spec);
    let mdir = module_dir(ws, &slug);
    fs::create_dir_all(&mdir).map_err(|e| e.to_string())?;

    let vectors = harness::build_vectors(module_gaps);
    write_json(&mdir.join("gaps.json"), &module_gaps)?;
    write_json(&mdir.join("vectors.json"), &vectors)?;
    let harness_path = mdir.join("harness.mjs");
    fs::write(&harness_path, harness::render_harness(spec, &vectors)).map_err(|e| e.to_string())?;

    // Desktop reference (real module on Node.js / Electron-as-Node)
    let (reference_pair, reference_note) = reference_outputs(reference, &harness_path);
    match reference_pair {
        Some((ref a, _)) => write_json(&mdir.join("reference.json"), a)?,
        None => {
            let _ = fs::remove_file(mdir.join("reference.json"));
        }
    }
    println!(
        "    reference : {}",
        if reference_pair.is_some() {
            format!("{reference_note} (differential mode)")
        } else {
            format!("{reference_note} -> contract-only mode")
        }
    );

    let mut previous = None;
    let mut last: Option<(String, String, TestReport, PolicyResult)> = None;

    // Lazarus Registry: reuse a previously approved adapter only if it passes this
    // application's own vectors. A failed reuse falls through to the generator.
    let mut reused: Option<(String, registry::model::Confidence)> = None;
    if let Some(rr) = registry {
        if let Some(hit) = registry::try_reuse(
            rr,
            spec,
            &slug,
            &vectors,
            &harness_path,
            reference_pair.as_ref(),
            &reference_note,
            &mdir,
        ) {
            last = Some((hit.source, format!("registry:{}", hit.key), hit.report, hit.policy));
            reused = Some((hit.key, hit.confidence));
        }
    }
    // A reused registry adapter already passed this application's tests: generate nothing.
    let attempts = if reused.is_some() { 0 } else { max_attempts.max(1) };
    for attempt in 1..=attempts {
        let adir = mdir.join(format!("attempt-{attempt}"));
        fs::create_dir_all(&adir).map_err(|e| e.to_string())?;
        let out_path = adir.join("adapter.js");
        let request = RepairRequest {
            schema: generator::REQUEST_SCHEMA.into(),
            module: spec.to_string(),
            attempt,
            max_attempts,
            gaps: module_gaps.to_vec(),
            vectors: vectors.clone(),
            reference: reference_pair.as_ref().map(|(a, _)| a.clone()),
            previous: previous.clone(),
            constraints: generator::RUNTIME_CONSTRAINTS.iter().map(|s| s.to_string()).collect(),
            output_path: out_path.display().to_string(),
        };
        let request_json = serde_json::to_string_pretty(&request).map_err(|e| e.to_string())?;
        let request_path = adir.join("request.json");
        let prompt_path = adir.join("prompt.md");
        fs::write(&request_path, &request_json).map_err(|e| e.to_string())?;
        fs::write(&prompt_path, generator::render_prompt(&request)).map_err(|e| e.to_string())?;

        generator_invocations += 1;
        let candidate = match gen {
            Generator::Builtin => Ok(generator::builtin_candidate(&request)),
            Generator::External(cmd) => {
                generator::run_external(cmd, &request_json, &request_path, &prompt_path, &out_path, ws)
            }
        };
        let candidate = match candidate {
            Ok(c) => c,
            Err(e) => {
                println!("    attempt {attempt}: generator error: {e}");
                continue;
            }
        };
        if previous
            .as_ref()
            .is_some_and(|p: &generator::PreviousAttempt| p.adapter_source == candidate.source)
        {
            println!(
                "    attempt {attempt}: {} produced no new candidate; stopping (hand off via Kiro spec)",
                candidate.origin
            );
            break;
        }
        fs::write(&out_path, &candidate.source).map_err(|e| e.to_string())?;

        let (report, policy) = test_candidate(
            spec,
            &slug,
            &candidate.source,
            &vectors,
            &harness_path,
            reference_pair.as_ref(),
            &reference_note,
            &adir.join("adapters"),
        );
        write_json(&adir.join("report.json"), &report)?;
        println!(
            "    attempt {attempt}: {} [{}] -> {}",
            candidate.origin,
            report.summary(),
            if report.passed { "PASS" } else { "FAIL" }
        );
        let passed = report.passed;
        previous = Some(generator::previous_from(attempt, &candidate.source, &report));
        last = Some((candidate.source, candidate.origin, report, policy));
        if passed {
            break;
        }
    }

    let (source, origin, report, policy) = last.ok_or_else(|| {
        format!("Generator produced no candidate for '{spec}' in {max_attempts} attempt(s)")
    })?;
    fs::write(mdir.join("adapter.js"), &source).map_err(|e| e.to_string())?;
    write_json(&mdir.join("report.json"), &report)?;

    let status = if report.passed {
        STATUS_AWAITING
    } else {
        STATUS_FAILED
    };
    let prev_attempts = state.modules.get(spec).map(|m| m.attempts).unwrap_or(0);
    let prev_approved = state.modules.get(spec).and_then(|m| m.approved_sha256.clone());
    state.modules.insert(
        spec.to_string(),
        ModuleState {
            slug: slug.clone(),
            status: status.into(),
            attempts: prev_attempts + previous.as_ref().map(|p| p.attempt).unwrap_or(0),
            mode: Some(report.mode),
            origin: Some(origin),
            summary: Some(report.summary()),
            candidate_sha256: Some(sha256_hex(source.as_bytes())),
            approved_sha256: prev_approved,
            policy,
            updated_at: now_secs(),
            generator_invocations,
            repair_millis: started.elapsed().as_millis() as u64,
            registry_reuse: reused.as_ref().map(|(k, _)| k.clone()),
        },
    );

    kiro::write_spec(&kiro::SpecInput {
        workspace: ws,
        module: spec,
        slug: &slug,
        gaps: module_gaps,
        vectors: &vectors,
        reference: reference_pair.as_ref().map(|(a, _)| a),
        last_report: Some(&report),
        status,
    })?;

    Ok(ModuleOutcome {
        status: status.into(),
        report,
        reused: reused.map(|(_, c)| c),
    })
}

fn load_workload(path: Option<&Path>) -> Result<Workload, String> {
    match path {
        Some(p) => read_json(p),
        None => Ok(Workload::default()),
    }
}

/// Assemble every approved (verified) + awaiting adapter into one set for replay/build.
fn assemble_adapter_set(
    ws: &Path,
    state: &RepairState,
    include_awaiting: bool,
    dest: &Path,
) -> Result<Vec<String>, String> {
    let mut entries = Vec::new();
    for (spec, m) in &state.modules {
        let path = match m.status.as_str() {
            STATUS_APPROVED => ws.join("approved").join(format!("{}.js", m.slug)),
            STATUS_AWAITING if include_awaiting => module_dir(ws, &m.slug).join("adapter.js"),
            _ => continue,
        };
        let source = fs::read_to_string(&path)
            .map_err(|e| format!("Failed reading adapter {}: {e}", path.display()))?;
        let expected = if m.status == STATUS_APPROVED {
            m.approved_sha256.as_deref()
        } else {
            m.candidate_sha256.as_deref()
        };
        if expected != Some(sha256_hex(source.as_bytes()).as_str()) {
            return Err(format!(
                "Adapter for '{spec}' at {} was modified after it was tested/approved; run `electron2apk repair verify {spec}`",
                path.display()
            ));
        }
        entries.push((spec.clone(), m.slug.clone(), source));
    }
    write_adapter_set(dest, &entries)?;
    Ok(entries.into_iter().map(|(s, _, _)| s).collect())
}

fn replay(
    app_dir: &Path,
    main_script: &str,
    workload: &Workload,
    baseline: &SessionReport,
    adapters: &Path,
) -> Result<ReplaySummary, String> {
    let work = temp_dir("replay");
    let after = run_app_session(app_dir, main_script, &work, Some(adapters), workload)?;
    let _ = fs::remove_dir_all(&work);

    let before_mods = gap_modules(baseline);
    let after_mods = gap_modules(&after);
    let mut regressions = Vec::new();
    if baseline.init_ok && !after.init_ok {
        regressions.push(format!(
            "startup now fails: {}",
            after.init_error.clone().unwrap_or_default()
        ));
    }
    for (b, a) in baseline.steps.iter().zip(after.steps.iter()) {
        if b.ok && !a.ok {
            regressions.push(format!(
                "{} regressed: {}",
                a.label,
                a.error.clone().unwrap_or_default()
            ));
        }
    }
    for m in after_mods.difference(&before_mods) {
        regressions.push(format!("new compatibility gap introduced: {m}"));
    }
    Ok(ReplaySummary {
        init_ok_before: baseline.init_ok,
        init_ok_after: after.init_ok,
        gap_modules_before: before_mods.iter().cloned().collect(),
        gap_modules_after: after_mods.iter().cloned().collect(),
        resolved: before_mods.difference(&after_mods).cloned().collect(),
        regressions,
        adapters_loaded: after.adapters_loaded,
    })
}

fn prompt_yes_no(question: &str) -> bool {
    print!("{question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn print_candidate_for_review(ws: &Path, spec: &str, m: &ModuleState) {
    let path = module_dir(ws, &m.slug).join("adapter.js");
    println!("\n  ── Review adapter for '{spec}' ({}) ──", path.display());
    println!(
        "  Tests   : {}",
        m.summary.clone().unwrap_or_default()
    );
    if m.mode == Some(TestMode::ContractOnly) {
        println!("  NOTE    : CONTRACT-ONLY — no desktop reference could load '{spec}', so behavior was NOT compared against desktop. Approve only if the adapter's semantics are correct for Android.");
    }
    for w in &m.policy.warnings {
        println!("  WARNING : {w}");
    }
    if let Ok(src) = fs::read_to_string(&path) {
        let lines: Vec<&str> = src.lines().collect();
        for l in lines.iter().take(60) {
            println!("  │ {l}");
        }
        if lines.len() > 60 {
            println!("  │ ... ({} more lines)", lines.len() - 60);
        }
    }
}

pub fn cmd_run(opts: &RunOptions) -> Result<(), String> {
    let ws = &opts.workspace;
    fs::create_dir_all(ws).map_err(|e| e.to_string())?;
    let mut state = load_state(ws)?;
    state.schema = STATE_SCHEMA.into();
    state.app = opts.input.display().to_string();

    println!("electron2apk repair — Autonomous Compatibility Repair Engine");
    println!("------------------------------------------------------------");

    // 1. Launch application (host Boa runtime)
    let stage = temp_dir("stage");
    let staged = stage_input(&opts.input, &stage).map_err(|e| format!("Stage error: {e}"))?;
    let main_script = staged.manifest.main_script.clone();
    let workload = load_workload(opts.workload.as_deref())?;
    println!(
        "[1/5] Launch application   : {} (main: {}, workload steps: {})",
        staged.manifest.product_name,
        main_script,
        workload.steps.len()
    );
    let base_work = temp_dir("baseline");
    let baseline = run_app_session(&staged.app_dir, &main_script, &base_work, None, &workload)?;
    let _ = fs::remove_dir_all(&base_work);
    if !baseline.init_ok {
        println!(
            "      startup error       : {}",
            baseline.init_error.clone().unwrap_or_default()
        );
    }
    write_json(&ws.join("baseline-session.json"), &baseline)?;

    // 2. Detect unsupported APIs (host session + device reports)
    let mut all_gaps = baseline.gaps.clone();
    for f in &opts.gaps_files {
        let text = fs::read_to_string(f).map_err(|e| format!("Failed reading {}: {e}", f.display()))?;
        for g in gaps::parse_gap_report(&text)? {
            gaps::merge_gap(&mut all_gaps, &g);
        }
    }
    write_json(&ws.join("gaps.json"), &gaps::gap_report_json(&all_gaps))?;
    let grouped = group_by_module(&all_gaps);
    println!(
        "[2/5] Detect unsupported API: {} gap(s) across {} module(s)",
        all_gaps.len(),
        grouped.len()
    );
    for (spec, gs) in &grouped {
        let syms: Vec<&str> = gs.iter().map(|g| g.symbol.as_str()).collect();
        println!("      - {spec}: {}", syms.join(", "));
    }

    let selected: Vec<(&String, &Vec<CompatGap>)> = grouped
        .iter()
        .filter(|(spec, _)| opts.modules.is_empty() || opts.modules.iter().any(|m| m == *spec))
        .filter(|(spec, _)| {
            let done = state
                .modules
                .get(*spec)
                .is_some_and(|m| m.status == STATUS_APPROVED || m.status == STATUS_REJECTED);
            if done && !opts.force {
                println!("      (skipping '{spec}': already {}; use --force to regenerate)", state.modules[*spec].status);
            }
            !done || opts.force
        })
        .collect();

    // 3+4. Generate candidate adapters, run differential tests, iterate on failure
    let reference = Reference {
        bin: opts.reference_bin.clone().unwrap_or_else(find_node_bin),
        base_dir: opts
            .reference_dir
            .clone()
            .unwrap_or_else(|| {
                if opts.input.is_dir() {
                    opts.input.clone()
                } else {
                    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
                }
            }),
    };
    state.reference_bin = Some(reference.bin.clone());
    state.reference_dir = Some(reference.base_dir.display().to_string());
    println!(
        "[3/5] Generate candidates   : generator={}, max attempts={}",
        opts.generator.label(),
        opts.max_attempts
    );
    println!("[4/5] Differential tests    : reference={} (base {})", reference.bin, reference.base_dir.display());
    let mut outcomes = Vec::new();
    let run_registry = match &opts.registry {
        Some(root) => Some(registry::RunRegistry {
            registry: registry::Registry::open(root)?,
            app_dir: staged.app_dir.clone(),
            app_name: staged.manifest.product_name.clone(),
            android_api: opts.registry_android_api,
            allow_unknown_version: opts.registry_allow_unknown_version,
            auto_approve: opts.registry_auto_approve,
        }),
        None => None,
    };
    if let Some(rr) = &run_registry {
        println!("      registry            : {}", rr.registry.root().display());
    }
    for (spec, gs) in &selected {
        println!("  • {spec}");
        let outcome = repair_module(
            ws,
            spec,
            gs,
            &reference,
            &opts.generator,
            opts.max_attempts,
            run_registry.as_ref(),
            &mut state,
        )?;
        // Auto-approval is limited to differential-verified registry entries that also passed
        // in differential mode here. Contract-only reuse always waits for a developer.
        if let (Some(rr), Some(conf)) = (&run_registry, outcome.reused) {
            if rr.auto_approve
                && outcome.status == STATUS_AWAITING
                && conf == registry::model::Confidence::DifferentialVerified
                && outcome.report.mode == TestMode::Differential
            {
                approve_in_state(ws, &mut state, spec)?;
                println!("    auto-approved '{spec}' (--registry-auto-approve; differential-verified entry, differential here)");
            }
        }
        outcomes.push(((*spec).clone(), outcome));
        save_state(ws, &state)?;
    }

    // 5. Rebuild (adapter set) and replay workload
    let replay_set = ws.join("candidates");
    let included = assemble_adapter_set(ws, &state, true, &replay_set)?;
    state.replay = None;
    if included.is_empty() {
        println!("[5/5] Rebuild & replay      : skipped (no passing or approved adapters)");
    } else {
        let summary = replay(&staged.app_dir, &main_script, &workload, &baseline, &replay_set)?;
        println!(
            "[5/5] Rebuild & replay      : adapters [{}] -> gaps {} before / {} after, resolved [{}]",
            included.join(", "),
            summary.gap_modules_before.len(),
            summary.gap_modules_after.len(),
            summary.resolved.join(", ")
        );
        for r in &summary.regressions {
            println!("      REGRESSION: {r}");
        }
        state.replay = Some(summary);
    }
    save_state(ws, &state)?;
    refresh_existing_approvals(ws, &state)?;
    let _ = fs::remove_dir_all(&stage);

    // Developer approval
    let awaiting: Vec<String> = state
        .modules
        .iter()
        .filter(|(_, m)| m.status == STATUS_AWAITING)
        .map(|(s, _)| s.clone())
        .collect();
    let has_regressions = state.replay.as_ref().is_some_and(|r| !r.regressions.is_empty());
    let interactive = !opts.no_prompt && std::io::stdin().is_terminal();
    if !awaiting.is_empty() {
        if interactive {
            for spec in &awaiting {
                let m = state.modules[spec].clone();
                print_candidate_for_review(ws, spec, &m);
                if has_regressions {
                    println!("  WARNING : the replay reported regressions (see above).");
                }
                if prompt_yes_no(&format!("  Approve adapter for '{spec}'?")) {
                    approve_in_state(ws, &mut state, spec)?;
                    println!("  ✔ approved '{spec}'");
                } else {
                    println!("  (left awaiting approval)");
                }
            }
            save_state(ws, &state)?;
        } else {
            println!("\nAwaiting developer approval:");
            for spec in &awaiting {
                println!(
                    "  electron2apk repair approve {spec} --workspace {}",
                    ws.display()
                );
            }
        }
    }

    write_report(ws, &state)?;
    for (spec, o) in &outcomes {
        if o.status == STATUS_FAILED {
            println!(
                "\n'{spec}' could not be repaired automatically ({}). Kiro spec: {}",
                o.report.summary(),
                ws.join(".kiro/specs")
                    .join(format!("e2a-repair-{}", slugify(spec)))
                    .display()
            );
        }
    }
    println!("\nReport    : {}", ws.join("REPORT.md").display());
    if state.modules.values().any(|m| m.status == STATUS_APPROVED) {
        println!(
            "Next      : electron2apk build {} -o <out.apk> --adapters {}",
            opts.input.display(),
            ws.display()
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// verify / approve / reject / status / pull
// ---------------------------------------------------------------------------------------

/// Re-test the current `modules/<slug>/adapter.js` (e.g. after editing it in Kiro).
pub fn cmd_verify(
    ws: &Path,
    spec: &str,
    reference_bin: Option<String>,
    reference_dir: Option<PathBuf>,
) -> Result<(), String> {
    let mut state = load_state(ws)?;
    let slug = state
        .modules
        .get(spec)
        .map(|m| m.slug.clone())
        .unwrap_or_else(|| slugify(spec));
    let mdir = module_dir(ws, &slug);
    let vectors: Vec<Vector> = read_json(&mdir.join("vectors.json"))?;
    let harness_path = mdir.join("harness.mjs");
    let source = fs::read_to_string(mdir.join("adapter.js"))
        .map_err(|e| format!("Failed reading adapter for '{spec}': {e}"))?;
    let reference = Reference {
        bin: reference_bin
            .or_else(|| state.reference_bin.clone())
            .unwrap_or_else(find_node_bin),
        base_dir: reference_dir
            .or_else(|| state.reference_dir.clone().map(PathBuf::from))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))),
    };
    let (pair, note) = reference_outputs(&reference, &harness_path);
    let (report, policy) = test_candidate(
        spec,
        &slug,
        &source,
        &vectors,
        &harness_path,
        pair.as_ref(),
        &note,
        &mdir.join("verify-adapters"),
    );
    write_json(&mdir.join("report.json"), &report)?;
    println!("verify '{spec}': {} -> {}", report.summary(), if report.passed { "PASS" } else { "FAIL" });
    for f in report.failures() {
        println!(
            "  ✗ {} {} expected={} actual={}",
            f.id,
            f.signature,
            f.expected.as_ref().map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            f.actual.as_ref().map(|v| v.to_string()).unwrap_or_else(|| "-".into())
        );
    }
    let entry = state.modules.entry(spec.to_string()).or_insert_with(|| ModuleState {
        slug: slug.clone(),
        ..Default::default()
    });
    entry.status = if report.passed { STATUS_AWAITING } else { STATUS_FAILED }.into();
    entry.mode = Some(report.mode);
    entry.origin = Some("developer-edited / Kiro-assisted".into());
    entry.summary = Some(report.summary());
    entry.candidate_sha256 = Some(sha256_hex(source.as_bytes()));
    entry.approved_sha256 = None;
    entry.policy = policy;
    entry.updated_at = now_secs();
    state.replay = None;
    save_state(ws, &state)?;
    refresh_existing_approvals(ws, &state)?;
    write_report(ws, &state)?;
    if report.passed {
        println!("Approve with: electron2apk repair approve {spec} --workspace {}", ws.display());
        Ok(())
    } else {
        Err(format!("Adapter for '{spec}' failed verification"))
    }
}

fn approve_in_state(ws: &Path, state: &mut RepairState, spec: &str) -> Result<(), String> {
    let m = state
        .modules
        .get(spec)
        .cloned()
        .ok_or_else(|| format!("No repair candidate for '{spec}' in {}", ws.display()))?;
    if m.status != STATUS_AWAITING {
        return Err(format!(
            "'{spec}' is '{}'; only candidates that passed testing ({STATUS_AWAITING}) can be approved",
            m.status
        ));
    }
    let src_path = module_dir(ws, &m.slug).join("adapter.js");
    let source = fs::read(&src_path).map_err(|e| format!("Failed reading {}: {e}", src_path.display()))?;
    let digest = sha256_hex(&source);
    if m.candidate_sha256.as_deref() != Some(digest.as_str()) {
        return Err(format!(
            "{} changed after testing; run `electron2apk repair verify {spec} --workspace {}` first",
            src_path.display(),
            ws.display()
        ));
    }
    let approved_dir = ws.join("approved");
    fs::create_dir_all(&approved_dir).map_err(|e| e.to_string())?;
    fs::write(approved_dir.join(format!("{}.js", m.slug)), &source).map_err(|e| e.to_string())?;
    let entry = state.modules.get_mut(spec).expect("checked above");
    entry.status = STATUS_APPROVED.into();
    entry.approved_sha256 = Some(digest);
    entry.updated_at = now_secs();
    sync_approved_manifest(ws, state)
}

fn sync_approved_manifest(ws: &Path, state: &RepairState) -> Result<(), String> {
    let approved_dir = ws.join("approved");
    fs::create_dir_all(&approved_dir).map_err(|e| e.to_string())?;
    let mut adapters = serde_json::Map::new();
    for (spec, m) in &state.modules {
        let file = format!("{}.js", m.slug);
        if m.status == STATUS_APPROVED {
            adapters.insert(
                spec.clone(),
                serde_json::json!({
                    "file": file,
                    "sha256": m.approved_sha256,
                    "mode": m.mode.map(|x| x.label()),
                }),
            );
        } else {
            let _ = fs::remove_file(approved_dir.join(&file));
        }
    }
    write_json(
        &approved_dir.join(ADAPTERS_MANIFEST_NAME),
        &serde_json::json!({ "schema": ADAPTER_SET_SCHEMA, "adapters": adapters }),
    )
}

fn refresh_existing_approvals(ws: &Path, state: &RepairState) -> Result<(), String> {
    if ws.join("approved").is_dir() {
        sync_approved_manifest(ws, state)?;
    }
    Ok(())
}

pub fn cmd_approve(ws: &Path, spec: &str) -> Result<(), String> {
    let mut state = load_state(ws)?;
    approve_in_state(ws, &mut state, spec)?;
    save_state(ws, &state)?;
    write_report(ws, &state)?;
    let m = &state.modules[spec];
    println!(
        "Approved '{spec}' ({}, sha256 {}).",
        m.mode.map(|x| x.label()).unwrap_or("?"),
        m.approved_sha256.as_deref().unwrap_or("?")
    );
    println!(
        "Package with: electron2apk build <app> -o <out.apk> --adapters {}",
        ws.display()
    );
    Ok(())
}

pub fn cmd_reject(ws: &Path, spec: &str) -> Result<(), String> {
    let mut state = load_state(ws)?;
    let m = state
        .modules
        .get_mut(spec)
        .ok_or_else(|| format!("No repair candidate for '{spec}'"))?;
    m.status = STATUS_REJECTED.into();
    m.approved_sha256 = None;
    m.updated_at = now_secs();
    sync_approved_manifest(ws, &state)?;
    save_state(ws, &state)?;
    write_report(ws, &state)?;
    println!("Rejected '{spec}'; it will not be packaged.");
    Ok(())
}

pub fn cmd_status(ws: &Path) -> Result<(), String> {
    let state = load_state(ws)?;
    if state.modules.is_empty() {
        println!("No repair state in {}", ws.display());
        return Ok(());
    }
    println!("Repair workspace: {}", ws.display());
    for (spec, m) in &state.modules {
        println!(
            "  {:<32} {:<18} {:<14} {}",
            spec,
            m.status,
            m.mode.map(|x| x.label()).unwrap_or("-"),
            m.summary.clone().unwrap_or_default()
        );
    }
    if let Some(ref r) = state.replay {
        println!(
            "  replay: resolved [{}], remaining gap modules [{}], regressions: {}",
            r.resolved.join(", "),
            r.gap_modules_after.join(", "),
            r.regressions.len()
        );
    }
    Ok(())
}

/// Harvest `[CompatGapTrace]` lines from a device's logcat into a gap report.
pub fn cmd_pull(device: Option<&str>, output: &Path, clear: bool) -> Result<(), String> {
    let adb = crate::toolchain::find_adb();
    let mut cmd = Command::new(&adb);
    if let Some(d) = device {
        cmd.args(["-s", d]);
    }
    cmd.args(["logcat", "-d", "-v", "brief", "-s", "Electron2ApkRt:W"]);
    let out = cmd
        .output()
        .map_err(|e| format!("Failed running {} logcat: {e}", adb.display()))?;
    if !out.status.success() {
        return Err(format!(
            "adb logcat failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let pulled = gaps::gaps_from_logcat(&text);
    write_json(output, &gaps::gap_report_json(&pulled))?;
    println!(
        "Pulled {} gap(s) from device logcat -> {}",
        pulled.len(),
        output.display()
    );
    if clear {
        let mut c = Command::new(&adb);
        if let Some(d) = device {
            c.args(["-s", d]);
        }
        let _ = c.args(["logcat", "-c"]).output();
    }
    Ok(())
}

/// Verify and stage the exact bytes of each approved adapter.
pub fn stage_approved_adapters(ws: &Path, dest: &Path) -> Result<Vec<String>, String> {
    let state = load_state(ws)?;
    let dir = ws.join("approved");
    let manifest: serde_json::Value = read_json(&dir.join(ADAPTERS_MANIFEST_NAME))
        .map_err(|e| format!("No approved adapters in {} ({e})", ws.display()))?;
    if manifest.get("schema").and_then(|schema| schema.as_str()) != Some(ADAPTER_SET_SCHEMA) {
        return Err("Invalid approved adapter manifest schema".into());
    }
    let entries = manifest
        .get("adapters")
        .and_then(|a| a.as_object())
        .ok_or_else(|| "Invalid entries in approved adapter manifest".to_string())?;
    let mut payloads = Vec::new();
    let mut specs = Vec::new();
    for (spec, entry) in entries {
        let m = state
            .modules
            .get(spec)
            .filter(|m| m.status == STATUS_APPROVED)
            .ok_or_else(|| format!("Adapter '{spec}' in manifest is not approved in repair.json"))?;
        let file = entry.get("file").and_then(|f| f.as_str()).unwrap_or("");
        if file != format!("{}.js", slugify(spec)) {
            return Err(format!("Adapter '{spec}' has an unexpected file name '{file}'"));
        }
        let bytes = fs::read(dir.join(file)).map_err(|e| format!("Failed reading adapter '{spec}': {e}"))?;
        let digest = sha256_hex(&bytes);
        let manifest_hash = entry.get("sha256").and_then(|h| h.as_str());
        if manifest_hash != Some(digest.as_str()) || m.approved_sha256.as_deref() != Some(digest.as_str()) {
            return Err(format!(
                "Approved adapter '{spec}' does not match its approved SHA-256; refusing to package. Re-run `electron2apk repair verify` and `approve`."
            ));
        }
        payloads.push((file, bytes));
        specs.push(spec.clone());
    }
    let approved_count = state
        .modules
        .values()
        .filter(|m| m.status == STATUS_APPROVED)
        .count();
    if specs.len() != approved_count {
        return Err(
            "The approved manifest and repair.json disagree about which adapters were approved".into(),
        );
    }
    fs::create_dir(dest).map_err(|e| format!("Failed staging adapters in {}: {e}", dest.display()))?;
    for (file, bytes) in payloads {
        fs::write(dest.join(file), bytes).map_err(|e| e.to_string())?;
    }
    write_json(&dest.join(ADAPTERS_MANIFEST_NAME), &manifest)?;
    Ok(specs)
}

fn write_report(ws: &Path, state: &RepairState) -> Result<(), String> {
    let mut md = String::from("# `electron2apk` Compatibility Repair Report\n\n");
    md.push_str(&format!("App: `{}`\n\n", state.app));
    md.push_str("| Module | Status | Test mode | Attempts | Result | Origin |\n| :--- | :--- | :--- | :---: | :--- | :--- |\n");
    for (spec, m) in &state.modules {
        md.push_str(&format!(
            "| `{spec}` | {} | {} | {} | {} | {} |\n",
            m.status,
            m.mode.map(|x| x.label()).unwrap_or("-"),
            m.attempts,
            m.summary.clone().unwrap_or_default().replace('|', "\\|"),
            m.origin.clone().unwrap_or_default().replace('|', "\\|"),
        ));
    }
    if let Some(ref r) = state.replay {
        md.push_str(&format!(
            "\n## Rebuild & replay\n\n- Startup: {} → {}\n- Gap modules before: [{}]\n- Gap modules after: [{}]\n- Resolved: [{}]\n- Adapters loaded: [{}]\n- Regressions: {}\n",
            if r.init_ok_before { "ok" } else { "failed" },
            if r.init_ok_after { "ok" } else { "failed" },
            r.gap_modules_before.join(", "),
            r.gap_modules_after.join(", "),
            r.resolved.join(", "),
            r.adapters_loaded.join(", "),
            if r.regressions.is_empty() {
                "none".to_string()
            } else {
                r.regressions.join("; ")
            }
        ));
    }
    md.push_str("\nContract-only results were not compared against a desktop reference; review those adapters' semantics before approving.\n");
    fs::write(ws.join("REPORT.md"), md).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, s: &str) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, s).unwrap();
    }

    #[test]
    fn slugs_are_safe_and_distinct() {
        assert_eq!(slugify("keytar"), "keytar");
        let a = slugify("@scope/pkg");
        let b = slugify("scope/pkg");
        assert!(a.starts_with("scope_pkg-") && b.starts_with("scope_pkg-"));
        assert_ne!(a, b);
    }

    /// End-to-end: launch → detect → generate → test → replay → approve → hash-pinned set.
    /// Runs without Node.js (contract-only when no desktop reference is available).
    #[test]
    fn end_to_end_repair_loop_with_approval_and_tamper_detection() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("app");
        write(
            &app.join("package.json"),
            r#"{"name":"repair-demo","version":"1.0.0","main":"main.js"}"#,
        );
        write(
            &app.join("main.js"),
            r#"
            const { app, ipcMain } = require('electron');
            if (require('electron-squirrel-startup')) app.quit();
            const prefs = require('desktop-prefs');
            const theme = prefs.read('theme', { fallback: 'dark' });
            ipcMain.handle('ping', async () => ({ pong: true, hasTheme: theme !== undefined }));
            "#,
        );
        write(&app.join("index.html"), "<html></html>");
        let ws = tmp.path().join("ws");
        let workload = tmp.path().join("workload.json");
        write(&workload, r#"{"settleMs": 20, "steps": [{"invoke": "ping", "args": []}]}"#);

        let opts = RunOptions {
            input: app.clone(),
            workspace: ws.clone(),
            gaps_files: vec![],
            workload: Some(workload),
            generator: Generator::Builtin,
            // Force contract-only mode deterministically.
            reference_bin: Some("e2a-nonexistent-reference-runtime".into()),
            reference_dir: Some(tmp.path().to_path_buf()),
            max_attempts: 2,
            modules: vec![],
            no_prompt: true,
            force: false,
            registry: None,
            registry_auto_approve: false,
            registry_android_api: 26,
            registry_allow_unknown_version: false,
        };
        cmd_run(&opts).unwrap();

        let state = load_state(&ws).unwrap();
        let squirrel = &state.modules["electron-squirrel-startup"];
        assert_eq!(squirrel.status, STATUS_AWAITING, "{:?}", squirrel);
        assert_eq!(squirrel.origin.as_deref(), Some("builtin recipe"));
        assert_eq!(squirrel.mode, Some(TestMode::ContractOnly));
        let prefs = &state.modules["desktop-prefs"];
        assert_eq!(prefs.status, STATUS_AWAITING, "{:?}", prefs);
        assert!(prefs.policy.warnings.iter().any(|w| w.contains("TODO")));

        let gaps_json = fs::read_to_string(ws.join("gaps.json")).unwrap();
        assert!(gaps_json.contains("read()"), "{gaps_json}");
        assert!(gaps_json.contains("fallback"), "{gaps_json}");

        let replay = state.replay.as_ref().unwrap();
        assert!(replay.regressions.is_empty(), "{:?}", replay.regressions);
        assert!(replay.resolved.contains(&"desktop-prefs".to_string()));
        assert!(replay.gap_modules_after.is_empty(), "{:?}", replay);

        let spec_dir = ws.join(".kiro/specs/e2a-repair-desktop-prefs");
        for f in ["requirements.md", "design.md", "tasks.md"] {
            assert!(spec_dir.join(f).is_file(), "missing Kiro spec file {f}");
        }
        let reqs = fs::read_to_string(spec_dir.join("requirements.md")).unwrap();
        assert!(reqs.contains("WHEN the app evaluates `read(\"theme\""), "{reqs}");

        let staged = tmp.path().join("staged");
        // Nothing is packageable before approval.
        assert!(stage_approved_adapters(&ws, &staged).is_err());

        // Tampering after testing blocks approval.
        let adapter = module_dir(&ws, &prefs.slug).join("adapter.js");
        let original = fs::read_to_string(&adapter).unwrap();
        fs::write(&adapter, format!("{original}\n// edited\n")).unwrap();
        assert!(cmd_approve(&ws, "desktop-prefs").is_err());
        fs::write(&adapter, &original).unwrap();

        cmd_approve(&ws, "desktop-prefs").unwrap();
        cmd_approve(&ws, "electron-squirrel-startup").unwrap();
        let dir = ws.join("approved");
        fs::write(dir.join("unlisted.js"), "module.exports = false;").unwrap();
        let specs = stage_approved_adapters(&ws, &staged).unwrap();
        assert_eq!(specs.len(), 2);
        assert!(!staged.join("unlisted.js").exists());
        assert_eq!(
            fs::read(staged.join(format!("{}.js", prefs.slug))).unwrap(),
            original.as_bytes()
        );

        // Tampering with an approved adapter blocks packaging.
        let approved_file = dir.join(format!("{}.js", prefs.slug));
        fs::write(&approved_file, "module.exports = { read() { return 'evil'; } };").unwrap();
        assert!(stage_approved_adapters(&ws, &tmp.path().join("tampered")).is_err());
        fs::write(&approved_file, &original).unwrap();
        assert!(stage_approved_adapters(&ws, &tmp.path().join("restored")).is_ok());

        cmd_reject(&ws, "desktop-prefs").unwrap();
        let specs = stage_approved_adapters(&ws, &tmp.path().join("after-rejection")).unwrap();
        assert_eq!(specs, vec!["electron-squirrel-startup".to_string()]);
    }

    /// Differential mode against a real desktop reference (host Node.js). Skips when Node.js
    /// is not installed; CI provides it.
    #[test]
    fn differential_mode_against_real_node_reference() {
        let node = find_node_bin();
        if Command::new(&node).arg("--version").output().map(|o| !o.status.success()).unwrap_or(true) {
            eprintln!("skipping differential_mode_against_real_node_reference: Node.js not found");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        // The real desktop module exists only in the reference dir, not in the app.
        let reference_dir = tmp.path().join("reference");
        write(
            &reference_dir.join("node_modules/desktop-lib/index.js"),
            r#"
            exports.VERSION = '2.1.0';
            exports.platformName = () => 'desktop';
            exports.format = (x) => '<' + String(x).toUpperCase() + '>';
            "#,
        );
        let app = tmp.path().join("app");
        write(&app.join("package.json"), r#"{"name":"diff-demo","version":"1.0.0","main":"main.js"}"#);
        write(
            &app.join("main.js"),
            r#"
            const lib = require('desktop-lib');
            globalThis.__seen = [lib.VERSION, lib.platformName(), lib.format('abc')];
            "#,
        );
        write(&app.join("index.html"), "<html></html>");
        let ws = tmp.path().join("ws");
        cmd_run(&RunOptions {
            input: app,
            workspace: ws.clone(),
            gaps_files: vec![],
            workload: None,
            generator: Generator::Builtin,
            reference_bin: Some(node.clone()),
            reference_dir: Some(reference_dir.clone()),
            max_attempts: 2,
            modules: vec![],
            no_prompt: true,
            force: false,
            registry: None,
            registry_auto_approve: false,
            registry_android_api: 26,
            registry_allow_unknown_version: false,
        })
        .unwrap();

        let state = load_state(&ws).unwrap();
        let m = &state.modules["desktop-lib"];
        assert_eq!(m.mode, Some(TestMode::Differential), "{m:?}");
        // The synthesizer adopts VERSION and platformName() but must NOT fit format('abc').
        assert_eq!(m.status, STATUS_FAILED, "{m:?}");
        let report: TestReport = read_json(&module_dir(&ws, &m.slug).join("report.json")).unwrap();
        let failing: Vec<&str> = report.failures().iter().map(|f| f.signature.as_str()).collect();
        assert_eq!(failing, vec!["format(\"abc\")"], "{report:?}");

        // Developer / Kiro implements the adapter, then closes the loop with `verify`.
        fs::write(
            module_dir(&ws, &m.slug).join("adapter.js"),
            "module.exports = {\n  VERSION: '2.1.0',\n  platformName: () => 'desktop',\n  format: (x) => '<' + String(x).toUpperCase() + '>',\n};\n",
        )
        .unwrap();
        cmd_verify(&ws, "desktop-lib", Some(node), Some(reference_dir)).unwrap();
        let state = load_state(&ws).unwrap();
        assert_eq!(state.modules["desktop-lib"].status, STATUS_AWAITING);
        assert_eq!(state.modules["desktop-lib"].mode, Some(TestMode::Differential));
        cmd_approve(&ws, "desktop-lib").unwrap();
        assert_eq!(
            stage_approved_adapters(&ws, &tmp.path().join("staged")).unwrap(),
            vec!["desktop-lib".to_string()]
        );
    }

    #[test]
    fn policy_violations_are_never_executed() {
        let tmp = tempfile::tempdir().unwrap();
        let vectors = vec![Vector {
            id: "v001".into(),
            op: "load".into(),
            path: vec![],
            args: None,
            signature: "<module>".into(),
        }];
        let harness_path = tmp.path().join("harness.mjs");
        fs::write(&harness_path, harness::render_harness("m", &vectors)).unwrap();
        let (report, policy) = test_candidate(
            "m",
            "m",
            "module.exports = __e2a.readFile('/etc/passwd');",
            &vectors,
            &harness_path,
            None,
            "none",
            &tmp.path().join("adapters"),
        );
        assert!(!report.passed);
        assert!(!policy.violations.is_empty());
        assert!(!tmp.path().join("adapters").exists());
    }
}
