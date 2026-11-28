//! Candidate adapter generation.
//!
//! Generators are pluggable:
//!
//! * **`builtin`** — a small library of vetted recipes for desktop-only Electron ecosystem
//!   modules whose Android semantics are unambiguous, then a *shape synthesizer* that emits an
//!   explicit adapter matching the observed access paths. The synthesizer only adopts values
//!   it can justify: property constants and zero-argument results that the desktop reference
//!   returned deterministically. It never fits outputs of calls with arguments, so semantic
//!   gaps fail differential testing and are handed to a developer / AI-assisted workflow.
//! * **external command** (`--generator "<cmd>"`) — e.g. a Kiro CLI wrapper or any agent.
//!   The command receives a JSON repair request on stdin and via `E2A_REPAIR_REQUEST`, a
//!   Markdown prompt via `E2A_REPAIR_PROMPT`, and writes adapter source to
//!   `E2A_REPAIR_OUTPUT` (or stdout). Failure diffs from previous attempts are included so
//!   the generator can iterate.

use super::harness::{HarnessOutput, TestReport, Vector, VectorOutcome};
use electron2apk_rt::CompatGap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

pub const REQUEST_SCHEMA: &str = "e2a.repair.request/v1";

/// Runtime constraints every generator must honor (also rendered into prompts/Kiro specs).
pub const RUNTIME_CONSTRAINTS: &[&str] = &[
    "The adapter is a CommonJS module: assign the public API to `module.exports`.",
    "It runs inside electron2apk's Rust + Boa ES2023 runtime on Android, not Node.js/V8.",
    "Available built-ins: electron, fs, fs/promises, path, os, crypto, events, url, util, zlib, buffer, child_process (limited), node-pty, better-sqlite3/node:sqlite, keytar, electron-store, electron-log.",
    "File access is confined to app storage (app.getPath('userData'), filesDir, cacheDir, documents).",
    "Do not use eval, new Function, process.binding, or any `__e2a*` runtime internals.",
    "Match the desktop module's observable behavior for the captured call signatures; prefer documented Android-appropriate behavior (e.g. no auto-update, packaged app) where desktop semantics do not apply.",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviousAttempt {
    pub attempt: u32,
    pub adapter_source: String,
    pub summary: String,
    pub failures: Vec<VectorOutcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairRequest {
    pub schema: String,
    pub module: String,
    pub attempt: u32,
    pub max_attempts: u32,
    pub gaps: Vec<CompatGap>,
    pub vectors: Vec<Vector>,
    /// Desktop reference results for each vector (absent in contract-only mode).
    pub reference: Option<HarnessOutput>,
    pub previous: Option<PreviousAttempt>,
    pub constraints: Vec<String>,
    pub output_path: String,
}

#[derive(Debug, Clone)]
pub enum Generator {
    Builtin,
    External(String),
}

impl Generator {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            None | Some("") | Some("builtin") => Generator::Builtin,
            Some(cmd) => Generator::External(cmd.to_string()),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Generator::Builtin => "builtin".into(),
            Generator::External(cmd) => format!("external: {cmd}"),
        }
    }
}

/// A generated candidate plus provenance.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub source: String,
    pub origin: String,
}

// ---------------------------------------------------------------------------------------
// Built-in generator
// ---------------------------------------------------------------------------------------

/// Vetted adapters for desktop-only modules with unambiguous Android semantics.
pub fn recipe_for(module: &str) -> Option<&'static str> {
    Some(match module {
        // Squirrel.Windows install hooks never run on Android.
        "electron-squirrel-startup" => {
            "// electron2apk recipe: Squirrel.Windows install events never occur on Android.\nmodule.exports = false;\n"
        }
        // An APK is always a packaged, production build.
        "electron-is-dev" => {
            "// electron2apk recipe: APK builds are always packaged production apps.\nmodule.exports = false;\n"
        }
        // Electron's asar-unaware fs: electron2apk extracts the asar, so plain fs is equivalent.
        "original-fs" => {
            "// electron2apk recipe: assets are extracted from asar, so original-fs === fs.\nmodule.exports = require('fs');\n"
        }
        "electron-window-state" => {
            r#"// electron2apk recipe: Android windows are always full-screen activities;
// window geometry persistence is a no-op.
module.exports = function windowStateKeeper(opts) {
  const o = opts || {};
  return {
    x: undefined,
    y: undefined,
    width: o.defaultWidth || 800,
    height: o.defaultHeight || 600,
    displayBounds: undefined,
    isMaximized: false,
    isFullScreen: false,
    manage() {},
    unmanage() {},
    saveState() {},
    resetStateToDefault() {},
  };
};
"#
        }
        _ => return None,
    })
}

#[derive(Debug, Default)]
struct Node {
    children: BTreeMap<String, Node>,
    called: bool,
    constructed: bool,
    ret: Option<Box<Node>>,
    inst: Option<Box<Node>>,
    constant: Option<Value>,
    adopted: bool,
}

impl Node {
    fn descend<'a>(&'a mut self, path: &[Value]) -> &'a mut Node {
        let mut cur = self;
        for seg in path {
            cur = match seg.get("t").and_then(Value::as_str) {
                Some("get") => {
                    let k = seg.get("k").and_then(Value::as_str).unwrap_or("").to_string();
                    cur.children.entry(k).or_default()
                }
                Some("call") => {
                    cur.called = true;
                    cur.ret.get_or_insert_with(Default::default)
                }
                Some("new") => {
                    cur.constructed = true;
                    cur.inst.get_or_insert_with(Default::default)
                }
                _ => cur,
            };
        }
        cur
    }
}

fn is_plain_json(v: &Value) -> bool {
    match v {
        Value::Object(m) => !m.contains_key("$t") && m.values().all(is_plain_json),
        Value::Array(a) => a.iter().all(is_plain_json),
        _ => true,
    }
}

fn js_key(k: &str) -> String {
    serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into())
}

fn indent(depth: usize) -> String {
    "  ".repeat(depth)
}

fn emit(node: &Node, depth: usize) -> String {
    if let Some(ref c) = node.constant {
        if node.children.is_empty() && !node.called && !node.constructed {
            let lit = if c.get("$t").and_then(Value::as_str) == Some("undefined") {
                "undefined".to_string()
            } else {
                serde_json::to_string(c).unwrap_or_else(|_| "undefined".into())
            };
            return if node.adopted {
                format!("{lit} /* adopted from desktop reference */")
            } else {
                lit
            };
        }
    }
    let statics = emit_object(&node.children, depth);
    if node.called || node.constructed {
        let ret = match node.ret {
            Some(ref r) => emit(r, depth + 2),
            None => "undefined".into(),
        };
        let inst = match node.inst {
            Some(ref i) => emit_object(&i.children, depth + 2),
            None => "{}".into(),
        };
        let i1 = indent(depth + 1);
        let i2 = indent(depth + 2);
        return format!(
            "Object.assign(function e2aAdapted(...args) {{\n{i1}if (new.target) {{\n{i2}Object.assign(this, {inst});\n{i2}return this;\n{i1}}}\n{i1}return {ret};\n{}}}, {statics})",
            indent(depth)
        );
    }
    if node.children.is_empty() {
        return "undefined /* TODO: desktop value unknown — implement */".into();
    }
    statics
}

fn emit_object(children: &BTreeMap<String, Node>, depth: usize) -> String {
    if children.is_empty() {
        return "{}".into();
    }
    let mut s = String::from("{\n");
    for (k, child) in children {
        s.push_str(&format!(
            "{}{}: {},\n",
            indent(depth + 1),
            js_key(k),
            emit(child, depth + 1)
        ));
    }
    s.push_str(&indent(depth));
    s.push('}');
    s
}

/// Synthesize an explicit adapter from observed access shapes (+ justified reference values).
pub fn synthesize(module: &str, vectors: &[Vector], reference: Option<&HarnessOutput>) -> String {
    let mut root = Node::default();
    for v in vectors {
        let node = root.descend(&v.path);
        match v.op.as_str() {
            "call" => node.called = true,
            "construct" => node.constructed = true,
            _ => {}
        }
    }
    if let Some(r) = reference {
        for v in vectors {
            let Some(res) = r.results.iter().find(|x| x.id == v.id) else {
                continue;
            };
            if !res.ok {
                continue;
            }
            match v.op.as_str() {
                "get" => {
                    let node = root.descend(&v.path);
                    if res.value == serde_json::json!({ "$t": "function" }) {
                        node.called = true;
                    } else if is_plain_json(&res.value)
                        || res.value == serde_json::json!({ "$t": "undefined" })
                    {
                        node.constant = Some(res.value.clone());
                        node.adopted = true;
                    }
                }
                "call" => {
                    let zero_args = v.args.as_ref().and_then(Value::as_array).is_none_or(|a| a.is_empty());
                    if zero_args && is_plain_json(&res.value) {
                        let node = root.descend(&v.path);
                        node.called = true;
                        let ret = node.ret.get_or_insert_with(Default::default);
                        if ret.children.is_empty() {
                            ret.constant = Some(res.value.clone());
                            ret.adopted = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let body = if root.children.is_empty() && !root.called && !root.constructed {
        "{}".to_string()
    } else {
        emit(&root, 0)
    };
    format!(
        "// electron2apk synthesized adapter for '{module}'.\n// Generated from captured access shapes; values marked TODO are unknown and must be\n// implemented (e.g. via the Kiro spec in .kiro/specs/) before differential tests can pass.\n'use strict';\n\nmodule.exports = {body};\n"
    )
}

/// Built-in generation strategy: recipe on attempt 1 (if any), then synthesis.
pub fn builtin_candidate(req: &RepairRequest) -> Candidate {
    let recipe_already_failed = req
        .previous
        .as_ref()
        .is_some_and(|p| recipe_for(&req.module) == Some(p.adapter_source.as_str()));
    if let (Some(src), false) = (recipe_for(&req.module), recipe_already_failed) {
        return Candidate {
            source: src.to_string(),
            origin: "builtin recipe".into(),
        };
    }
    Candidate {
        source: synthesize(&req.module, &req.vectors, req.reference.as_ref()),
        origin: "builtin shape synthesizer".into(),
    }
}

// ---------------------------------------------------------------------------------------
// External generator protocol
// ---------------------------------------------------------------------------------------

fn strip_code_fences(text: &str) -> String {
    if !text.contains("```") {
        return text.trim().to_string() + "\n";
    }
    let mut inside = false;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            if inside {
                break;
            }
            inside = true;
            continue;
        }
        if inside {
            out.push(line);
        }
    }
    out.join("\n") + "\n"
}

/// Invoke an external generator command (Kiro CLI wrapper, agent script, ...).
pub fn run_external(
    cmd: &str,
    request_json: &str,
    request_path: &Path,
    prompt_path: &Path,
    output_path: &Path,
    cwd: &Path,
) -> Result<Candidate, String> {
    let _ = std::fs::remove_file(output_path);
    let mut command = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.arg("/C").arg(cmd);
        c
    } else {
        let mut c = Command::new("sh");
        c.arg("-c").arg(cmd);
        c
    };
    command
        .current_dir(cwd)
        .env("E2A_REPAIR_REQUEST", request_path)
        .env("E2A_REPAIR_PROMPT", prompt_path)
        .env("E2A_REPAIR_OUTPUT", output_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = command
        .spawn()
        .map_err(|e| format!("Failed launching generator `{cmd}`: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(request_json.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("Generator `{cmd}` failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Generator `{cmd}` exited with status {:?}",
            out.status.code()
        ));
    }
    let from_file = std::fs::read_to_string(output_path).unwrap_or_default();
    let raw = if from_file.trim().is_empty() {
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        from_file
    };
    let source = strip_code_fences(&raw);
    if source.trim().is_empty() {
        return Err(format!("Generator `{cmd}` produced no adapter source"));
    }
    Ok(Candidate {
        source,
        origin: format!("external generator `{cmd}`"),
    })
}

// ---------------------------------------------------------------------------------------
// Policy gate & prompt rendering
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PolicyResult {
    pub violations: Vec<String>,
    pub warnings: Vec<String>,
}

fn contains_call(src: &str, name: &str) -> bool {
    let bytes = src.as_bytes();
    let mut start = 0;
    while let Some(pos) = src[start..].find(name) {
        let i = start + pos;
        let before_ok = i == 0 || {
            let c = bytes[i - 1] as char;
            !(c.is_alphanumeric() || c == '_' || c == '$' || c == '.')
        };
        let rest = src[i + name.len()..].trim_start();
        if before_ok && rest.starts_with('(') {
            return true;
        }
        start = i + name.len();
    }
    false
}

/// Static gate applied before any generated code is executed or packaged.
pub fn policy_check(src: &str) -> PolicyResult {
    let mut r = PolicyResult::default();
    if src.len() > 256 * 1024 {
        r.violations.push("adapter exceeds 256 KiB".into());
    }
    if src.contains("__e2a") {
        r.violations.push("references electron2apk runtime internals (`__e2a*`)".into());
    }
    if contains_call(src, "eval") {
        r.violations.push("uses eval()".into());
    }
    if src.contains("new Function") || contains_call(src, "Function") {
        r.violations.push("constructs code via Function()".into());
    }
    for banned in ["process.binding", "process.dlopen", "require.cache", "globalThis.require"] {
        if src.contains(banned) {
            r.violations.push(format!("uses `{banned}`"));
        }
    }
    if !src.contains("module.exports") && !src.contains("exports.") {
        r.violations
            .push("is not a CommonJS module (no module.exports / exports.*)".into());
    }
    for (needle, why) in [
        ("child_process", "spawns processes"),
        ("writeFile", "writes files"),
        ("appendFile", "writes files"),
        ("unlink", "deletes files"),
        ("fetch(", "performs network I/O"),
        ("require('http", "performs network I/O"),
        ("require(\"http", "performs network I/O"),
        ("require('net'", "performs network I/O"),
        ("TODO", "contains unimplemented TODO placeholders"),
    ] {
        if src.contains(needle) {
            let w = format!("{why} (`{needle}`) — review carefully");
            if !r.warnings.contains(&w) {
                r.warnings.push(w);
            }
        }
    }
    r
}

/// Render the Markdown prompt handed to external / AI-assisted generators.
pub fn render_prompt(req: &RepairRequest) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "# electron2apk compatibility repair: `{}` (attempt {}/{})\n\n",
        req.module, req.attempt, req.max_attempts
    ));
    s.push_str("Write a CommonJS adapter module that replaces the missing desktop module below inside the electron2apk Android runtime. Output **only** the JavaScript source (write it to `$E2A_REPAIR_OUTPUT` or print it).\n\n");
    s.push_str("## Runtime constraints\n\n");
    for c in &req.constraints {
        s.push_str(&format!("- {c}\n"));
    }
    s.push_str("\n## Captured unsupported API usage\n\n");
    for g in &req.gaps {
        s.push_str(&format!(
            "- `{}` — kinds: [{}], count: {}\n",
            g.symbol,
            g.kinds.join(", "),
            g.count
        ));
        if !g.samples.is_empty() {
            s.push_str(&format!(
                "  - argument samples: `{}`\n",
                serde_json::to_string(&g.samples).unwrap_or_default()
            ));
        }
        if !g.stack.is_empty() {
            s.push_str(&format!("  - JS stack: {}\n", g.stack.join(" ← ")));
        }
        if let Some(ref from) = g.required_from {
            s.push_str(&format!("  - required from: `{from}`\n"));
        }
        if let Some(ref o) = g.observed {
            s.push_str(&format!("  - observed on Android: {o}\n"));
        }
    }
    s.push_str("\n## Differential test vectors\n\n| id | access | desktop reference result |\n| :--- | :--- | :--- |\n");
    for v in &req.vectors {
        let reference = req
            .reference
            .as_ref()
            .and_then(|r| r.results.iter().find(|x| x.id == v.id))
            .map(|x| {
                serde_json::to_string(&serde_json::json!({"ok": x.ok, "value": x.value, "errorCode": x.error_code}))
                    .unwrap_or_default()
            })
            .unwrap_or_else(|| "(no desktop reference — contract checks only)".into());
        s.push_str(&format!(
            "| {} | `{}` | `{}` |\n",
            v.id,
            v.signature.replace('|', "\\|"),
            reference.replace('|', "\\|")
        ));
    }
    if let Some(ref p) = req.previous {
        s.push_str(&format!(
            "\n## Previous attempt {} failed: {}\n\n```js\n{}\n```\n\nFailures:\n\n",
            p.attempt,
            p.summary,
            p.adapter_source.trim_end()
        ));
        for f in &p.failures {
            s.push_str(&format!(
                "- {} `{}`: expected `{}`, got `{}`{}\n",
                f.id,
                f.signature,
                f.expected
                    .as_ref()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
                f.actual
                    .as_ref()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
                f.note
                    .as_ref()
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default()
            ));
        }
    }
    s
}

/// Build the `previous` block from a failed attempt.
pub fn previous_from(attempt: u32, source: &str, report: &TestReport) -> PreviousAttempt {
    PreviousAttempt {
        attempt,
        adapter_source: source.to_string(),
        summary: report.summary(),
        failures: report.failures().into_iter().cloned().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repair::harness::CaseResult;
    use serde_json::json;

    fn v(id: &str, op: &str, path: Value, args: Option<Value>) -> Vector {
        Vector {
            id: id.into(),
            op: op.into(),
            path: path.as_array().cloned().unwrap(),
            args,
            signature: id.into(),
        }
    }

    #[test]
    fn synthesizer_emits_shapes_and_adopts_only_justified_reference_values() {
        let vectors = vec![
            v("v1", "load", json!([]), None),
            v("v2", "get", json!([{"t":"get","k":"VERSION"}]), None),
            v("v3", "call", json!([{"t":"get","k":"platformName"}]), Some(json!([]))),
            v("v4", "call", json!([{"t":"get","k":"format"}]), Some(json!(["x"]))),
            v("v5", "get", json!([{"t":"new","args":[]},{"t":"get","k":"size"}]), None),
        ];
        let reference = HarnessOutput {
            loaded: true,
            load_error: None,
            results: vec![
                CaseResult { id: "v2".into(), ok: true, value: json!("1.2.3"), error_code: None },
                CaseResult { id: "v3".into(), ok: true, value: json!("desktop"), error_code: None },
                CaseResult { id: "v4".into(), ok: true, value: json!("<x>"), error_code: None },
            ],
        };
        let src = synthesize("demo", &vectors, Some(&reference));
        assert!(src.contains("\"VERSION\": \"1.2.3\" /* adopted from desktop reference */"), "{src}");
        assert!(src.contains("return \"desktop\" /* adopted from desktop reference */"), "{src}");
        // Calls with arguments are never output-fitted.
        assert!(!src.contains("<x>"), "{src}");
        assert!(src.contains("if (new.target)"), "{src}");
        assert!(policy_check(&src).violations.is_empty());
    }

    #[test]
    fn recipes_pass_policy_and_retry_moves_to_synthesizer() {
        for m in ["electron-squirrel-startup", "electron-is-dev", "original-fs", "electron-window-state"] {
            let src = recipe_for(m).unwrap();
            let p = policy_check(src);
            assert!(p.violations.is_empty(), "{m}: {:?}", p);
        }
        let mut req = RepairRequest {
            schema: REQUEST_SCHEMA.into(),
            module: "electron-is-dev".into(),
            attempt: 1,
            max_attempts: 3,
            gaps: vec![],
            vectors: vec![v("v1", "load", json!([]), None)],
            reference: None,
            previous: None,
            constraints: vec![],
            output_path: String::new(),
        };
        assert_eq!(builtin_candidate(&req).origin, "builtin recipe");
        req.previous = Some(PreviousAttempt {
            attempt: 1,
            adapter_source: recipe_for("electron-is-dev").unwrap().into(),
            summary: String::new(),
            failures: vec![],
        });
        assert_eq!(builtin_candidate(&req).origin, "builtin shape synthesizer");
    }

    #[test]
    fn policy_blocks_dangerous_constructs() {
        let bad = "module.exports = eval('1'); __e2a.readFile('/x'); new Function('x');";
        let p = policy_check(bad);
        assert_eq!(p.violations.len(), 3, "{:?}", p);
        assert!(policy_check("module.exports = { evaluate() {} };").violations.is_empty());
        assert!(!policy_check("const x = 1;").violations.is_empty());
    }

    #[test]
    fn strips_markdown_fences_from_generator_output() {
        let raw = "Here you go:\n```js\nmodule.exports = 1;\n```\nthanks";
        assert_eq!(strip_code_fences(raw), "module.exports = 1;\n");
    }
}
