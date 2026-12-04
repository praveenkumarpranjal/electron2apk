use proptest::prelude::*;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const HARNESS: &str = include_str!("../../../conformance/generated.mjs");
const PROPERTIES: &[&str] = &["binarySha256", "filesystemTree", "filesystemErrors", "sandboxContainment", "asyncOrder", "ipcCorrelation"];

#[derive(Clone, Debug, Serialize)]
struct Case {
    name: String,
    bytes: Vec<u8>,
    small: usize,
    medium: usize,
    large: usize,
    fill: u8,
    delays: Vec<u64>,
}

fn vectors() -> impl Strategy<Value = Case> {
    (
        prop::sample::select(vec!["plain".to_string(), "é".into(), "e\u{301}".into(), "🦇".into(),
            "مرحبا".into(), "c\u{327}".into(), "a".repeat(255)]),
        prop::collection::vec(any::<u8>(), 0..96),
        prop_oneof![Just(0usize), Just(1usize), 2usize..128],
        128usize..4096,
        4096usize..24576,
        any::<u8>(),
        prop::collection::vec(2u64..20, 3..6),
    ).prop_map(|(name, bytes, small, medium, large, fill, delays)| {
        Case {name, bytes, small, medium, large, fill, delays}
    })
}

fn runner(seed: u64) -> TestRunner {
    let mut expanded = [0u8; 32];
    for (i, part) in expanded.chunks_exact_mut(8).enumerate() {
        part.copy_from_slice(&seed.wrapping_add(i as u64).to_le_bytes());
    }
    TestRunner::new_with_rng(
        Config { failure_persistence: None, ..Config::default() },
        TestRng::from_seed(RngAlgorithm::ChaCha, &expanded),
    )
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
struct Observation {
    id: usize,
    property: String,
    ok: bool,
    #[serde(default)]
    value: Value,
    #[serde(default)]
    code: Option<String>,
}

fn compare(cases: &[Case], properties: &[&str]) -> Result<(Vec<Observation>, Vec<Observation>), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let script = tmp.path().join("parity.mjs");
    let input = serde_json::json!({"cases": cases, "names": properties});
    fs::write(&script, format!("globalThis.__e2aParityInput = {input};\n{HARNESS}"))
        .map_err(|e| e.to_string())?;
    let node = Command::new(crate::repair::find_node_bin())
        .arg(&script)
        .output()
        .map_err(|e| format!("Failed to run Node.js: {e}"))?;
    if !node.status.success() {
        return Err(format!("Node parity harness failed: {}", String::from_utf8_lossy(&node.stderr)));
    }
    let reference = serde_json::from_slice(&node.stdout).map_err(|e| format!("Node parity JSON: {e}"))?;
    let candidate = electron2apk_rt::run_script_with_adapters(
        &script, &tmp.path().join("boa"), None, Duration::from_secs(180),
    )?;
    let mut actual: Vec<Observation> =
        serde_json::from_str(&candidate.json).map_err(|e| format!("Boa parity JSON: {e}"))?;
    if properties.contains(&"ipcCorrelation") {
        let outcomes = run_ipc_cases(cases, tmp.path())?;
        for observed in actual.iter_mut().filter(|item| item.property == "ipcCorrelation") {
            observed.value = serde_json::json!(outcomes.get(observed.id).ok_or("IPC case is missing")?);
        }
    }
    Ok((reference, actual))
}

fn run_ipc_cases(cases: &[Case], root: &Path) -> Result<Vec<Vec<Value>>, String> {
    use electron2apk_rt::session::{run_concurrent_invokes, Workload, WorkloadStep};
    let app = root.join("ipc-app");
    fs::create_dir(&app).map_err(|error| error.to_string())?;
    fs::write(app.join("main.cjs"), r#"
const { ipcMain } = require('electron');
let active = 0;
let maxActive = 0;
ipcMain.handle('parity:invoke', async (_, packet) => {
  active++;
  maxActive = Math.max(active, maxActive);
  await new Promise(resolve => setTimeout(resolve, packet.delay));
  active--;
  if (packet.fail) throw new Error('generated IPC failure');
  return packet.data;
});
ipcMain.handle('parity:overlap', () => maxActive);
"#).map_err(|error| error.to_string())?;
    let mut steps = Vec::new();
    for (id, case) in cases.iter().enumerate() {
        for (slot, delay) in case.delays.iter().enumerate() {
            let packet = serde_json::json!({
                "delay": delay, "fail": (usize::from(case.fill) + slot) % 7 == 0,
                "data": [id, slot, case.name, case.bytes]
            });
            steps.push(WorkloadStep { invoke: Some("parity:invoke".into()), args: vec![packet], ..Default::default() });
        }
    }
    steps.push(WorkloadStep { invoke: Some("parity:overlap".into()), ..Default::default() });
    let results = run_concurrent_invokes(&app, "main.cjs", &root.join("ipc-run"), &Workload { settle_ms: 0, steps })?;
    if !results.init_ok {
        return Err(results.init_error.unwrap_or_else(|| "IPC parity fixture did not initialize".into()));
    }
    let mut results = results.steps.into_iter();
    let mut cases_output = Vec::new();
    for case in cases {
        let mut outputs = Vec::new();
        for slot in 0..case.delays.len() {
            let result = results.next().ok_or("IPC reply is missing")?;
            outputs.push(if result.ok {
                serde_json::json!({"slot":slot, "ok":true, "data":result.data})
            } else {
                let error = result.error.as_deref().unwrap_or("missing error");
                let error = if error.contains("generated IPC failure") { "generated IPC failure" } else { error };
                serde_json::json!({"slot":slot, "ok":false, "error":error})
            });
        }
        cases_output.push(outputs);
    }
    if results.next().and_then(|result| result.data.as_u64()).unwrap_or(0) < 2 {
        return Err("No concurrent overlap observed in the actual IPC worker".into());
    }
    Ok(cases_output)
}

#[derive(Serialize)]
struct Difference {
    case: usize,
    property: String,
    node: Observation,
    runtime: Observation,
    minimized: Option<Case>,
    known_reason: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    schema: &'static str,
    seed: u64,
    platform: &'static str,
    arch: &'static str,
    replay_command: String,
    generated_cases: usize,
    boundary_cases: usize,
    properties: Vec<&'static str>,
    differences: Vec<Difference>,
    known_rules: Vec<&'static str>,
    unexplained_failures: usize,
}

fn is_dir_err(v: Option<&str>) -> bool {
    matches!(v, Some("EISDIR" | "EACCES"))
}

fn is_parent_err(v: Option<&str>) -> bool {
    matches!(v, Some("ENOTDIR" | "ENOENT"))
}

fn known(reference: &Observation, actual: &Observation) -> Option<&'static str> {
    if reference.property == "filesystemErrors" && reference.ok && actual.ok
        && reference.value["missing"] == actual.value["missing"]
        && reference.value["exists"] == actual.value["exists"]
        && is_dir_err(reference.value["directory"].as_str())
        && is_dir_err(actual.value["directory"].as_str())
        && is_dir_err(reference.value["directoryUtf8"].as_str())
        && is_dir_err(actual.value["directoryUtf8"].as_str())
        && is_dir_err(reference.value["writeDirectory"].as_str())
        && is_dir_err(actual.value["writeDirectory"].as_str())
        && is_parent_err(reference.value["readdirFile"].as_str())
        && is_parent_err(actual.value["readdirFile"].as_str())
        && is_parent_err(reference.value["parent"].as_str())
        && is_parent_err(actual.value["parent"].as_str())
        && is_parent_err(reference.value["statParent"].as_str())
        && is_parent_err(actual.value["statParent"].as_str()) {
        Some("Host filesystem directory and non-directory errors vary between operating systems")
    } else {
        None
    }
}

fn shrink(tree: &mut impl ValueTree<Value = Case>, property: &str) -> Option<Case> {
    let mut smallest = tree.current();
    let mut shrunk = false;
    for _ in 0..24 {
        if !tree.simplify() { break; }
        let trial = tree.current();
        let (node, boa) = compare(std::slice::from_ref(&trial), &[property]).ok()?;
        if node.first().zip(boa.first()).is_some_and(|(reference, actual)| mismatch(reference, actual) && known(reference, actual).is_none()) {
            smallest = trial;
            shrunk = true;
        } else if !tree.complicate() { break; }
    }
    shrunk.then_some(smallest)
}

fn write_report(out: &Path, report: &Report) -> Result<(), String> {
    fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
    fs::write(out.join("parity.json"), &json).map_err(|e| e.to_string())?;
    let count = report.differences.len();
    let label = if report.unexplained_failures == 0 { "Parity Verified".into() } else { format!("Parity: {count} divergences") };
    let color = if report.unexplained_failures == 0 { "#1c7055" } else { "#a43a39" };
    let badge = format!(r##"<svg xmlns="http://www.w3.org/2000/svg" width="220" height="28" role="img" aria-label="{label}"><rect width="220" height="28" rx="5" fill="{color}"/><text x="110" y="19" fill="white" text-anchor="middle" font-family="system-ui" font-size="14">{label}</text></svg>"##);
    fs::write(out.join("parity.svg"), badge).map_err(|e| e.to_string())?;
    let html = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>electron2apk parity</title><main><h1>Parity report</h1><p>Seed {} · {} properties · {} generated cases · {} boundary cases</p><p>{count} divergences · {} unexplained</p><h2>Results and divergences</h2><pre>{}</pre></main></html>",
        report.seed, report.properties.len(), report.generated_cases, report.boundary_cases,
        report.unexplained_failures, crate::templates::xml_escape(&json));
    fs::write(out.join("parity.html"), html).map_err(|e| e.to_string())
}

pub fn summary(path: &Path) -> Result<String, String> {
    let report: Value = serde_json::from_slice(&fs::read(path).map_err(|error| error.to_string())?)
        .map_err(|error| format!("Invalid parity report: {error}"))?;
    if report["schema"] != "e2a.parity/v1" {
        return Err("Unsupported parity report schema".into());
    }
    let seed = report["seed"].as_u64().ok_or("Parity report needs a seed")?;
    let cases = report["generatedCases"].as_u64().ok_or("Parity report needs a generated case count")?;
    let failures = report["unexplainedFailures"].as_u64().ok_or("Parity report needs an unexplained failure count")?;
    Ok(format!("seed {seed}, {cases} generated cases, {failures} unexplained failures"))
}

pub fn run(seed: u64, cases: usize, out: &Path, large_buffer: bool) -> Result<(), String> {
    if !(1..=512).contains(&cases) {
        return Err("Choose a case count from 1 through 512".into());
    }
    let strategy = vectors();
    let mut random = runner(seed);
    let mut trees = (0..cases).map(|_| strategy.new_tree(&mut random).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut inputs: Vec<Case> = trees.iter().map(ValueTree::current).collect();
    if large_buffer {
        let mut boundary = inputs[0].clone();
        boundary.large = 16 * 1024 * 1024;
        inputs.push(boundary);
    }
    let (node, boa) = compare(&inputs, PROPERTIES)?;
    if node.len() != inputs.len() * PROPERTIES.len() || node.len() != boa.len() {
        return Err(format!("Incomplete parity output. Node returned {} results and Boa returned {}", node.len(), boa.len()));
    }
    let mut differences = Vec::new();
    let mut unexplained_failures = 0;
    let mut shrunk_properties = std::collections::BTreeSet::new();
    for (reference, actual) in node.into_iter().zip(boa) {
        if !mismatch(&reference, &actual) { continue; }
        let known_reason = known(&reference, &actual);
        let mut minimized = None;
        if known_reason.is_none() {
            unexplained_failures += 1;
            if shrunk_properties.insert(reference.property.clone()) {
                if let Some(tree) = trees.get_mut(reference.id) {
                    minimized = shrink(tree, &reference.property);
                }
            }
        }
        differences.push(Difference { case: reference.id, property: reference.property.clone(),
            node: reference, runtime: actual, minimized, known_reason });
    }
    let report = Report {
        schema: "e2a.parity/v1",
        seed,
        platform: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        replay_command: format!(
            "electron2apk parity --seed {seed} --cases {cases}{}",
            if large_buffer { " --large-buffer" } else { "" }
        ),
        generated_cases: cases,
        boundary_cases: usize::from(large_buffer),
        properties: PROPERTIES.to_vec(),
        differences,
        unexplained_failures,
        known_rules: vec!["Host filesystem directory and non-directory errors vary between operating systems"],
    };
    write_report(out, &report)?;
    println!("Parity seed {seed}, {} properties, {cases} generated cases, {} differences, {unexplained_failures} unexplained",
        report.properties.len(), report.differences.len());
    if unexplained_failures == 0 { Ok(()) } else { Err(format!("{unexplained_failures} unexplained parity differences")) }
}

fn mismatch(reference: &Observation, actual: &Observation) -> bool {
    reference != actual || !reference.ok || !actual.ok
}

#[cfg(test)]
mod tests {
    use super::*;

    proptest! {
        #[test]
        fn pbt_parity_seed_reproduction(seed in any::<u64>(), cases in 1usize..12) {
            let strategy = vectors();
            let mut r1 = runner(seed);
            let mut r2 = runner(seed);
            let v1: Vec<Case> = (0..cases)
                .map(|_| strategy.new_tree(&mut r1).unwrap().current())
                .collect();
            let v2: Vec<Case> = (0..cases)
                .map(|_| strategy.new_tree(&mut r2).unwrap().current())
                .collect();
            prop_assert_eq!(
                serde_json::to_value(&v1).unwrap(),
                serde_json::to_value(&v2).unwrap()
            );
        }

        #[test]
        fn pbt_parity_observation_comparison(
            id in 0usize..32,
            hash_a in "[0-9a-f]{8}",
            hash_b in "[0-9a-f]{8}",
            code_a in prop::sample::select(vec!["ENOENT", "EISDIR", "ENOTDIR", "EACCES"]),
            code_b in prop::sample::select(vec!["ENOENT", "EISDIR", "ENOTDIR", "EACCES"]),
        ) {
            let obs_a = Observation {
                id,
                property: "binarySha256".into(),
                ok: true,
                value: serde_json::json!({ "hash": hash_a, "code": code_a }),
                code: None,
            };
            let obs_b = Observation {
                id,
                property: "binarySha256".into(),
                ok: true,
                value: serde_json::json!({ "hash": hash_b, "code": code_b }),
                code: None,
            };
            let should_differ = hash_a != hash_b || code_a != code_b;
            prop_assert_eq!(mismatch(&obs_a, &obs_b), should_differ);
        }

        #[test]
        fn pbt_parity_report_consistency(
            seed in any::<u64>(),
            cases in 1usize..64,
            known_count in 0usize..5,
            unexplained_count in 0usize..5,
        ) {
            let dir = tempfile::tempdir().unwrap();
            let mut differences = Vec::new();
            for i in 0..known_count {
                differences.push(Difference {
                    case: i,
                    property: "filesystemErrors".into(),
                    node: Observation { id: i, property: "filesystemErrors".into(), ok: true, value: serde_json::json!("EISDIR"), code: None },
                    runtime: Observation { id: i, property: "filesystemErrors".into(), ok: true, value: serde_json::json!("EACCES"), code: None },
                    minimized: None,
                    known_reason: Some("Host filesystem directory and non-directory errors vary between operating systems"),
                });
            }
            for i in 0..unexplained_count {
                let idx = known_count + i;
                differences.push(Difference {
                    case: idx,
                    property: "binarySha256".into(),
                    node: Observation { id: idx, property: "binarySha256".into(), ok: true, value: serde_json::json!("a"), code: None },
                    runtime: Observation { id: idx, property: "binarySha256".into(), ok: true, value: serde_json::json!("b"), code: None },
                    minimized: None,
                    known_reason: None,
                });
            }
            let report = Report {
                schema: "e2a.parity/v1",
                seed,
                platform: std::env::consts::OS,
                arch: std::env::consts::ARCH,
                replay_command: format!("electron2apk parity --seed {seed} --cases {cases}"),
                generated_cases: cases,
                boundary_cases: 0,
                properties: PROPERTIES.to_vec(),
                differences,
                unexplained_failures: unexplained_count,
                known_rules: vec!["Host filesystem directory and non-directory errors vary between operating systems"],
            };
            write_report(dir.path(), &report).unwrap();
            let svg = fs::read_to_string(dir.path().join("parity.svg")).unwrap();
            if unexplained_count == 0 {
                prop_assert!(svg.contains("Parity Verified"));
            } else {
                let expected_badge = format!("Parity: {} divergences", known_count + unexplained_count);
                prop_assert!(svg.contains(&expected_badge));
            }
            let summary_text = summary(&dir.path().join("parity.json")).unwrap();
            let expected_cases = format!("{cases} generated cases");
            let expected_unexplained = format!("{unexplained_count} unexplained failures");
            prop_assert!(summary_text.contains(&expected_cases));
            prop_assert!(summary_text.contains(&expected_unexplained));
        }
    }
}
