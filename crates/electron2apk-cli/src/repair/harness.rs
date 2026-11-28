//! Differential test generation and evaluation for compatibility adapters.
//!
//! Captured gaps are turned into replayable *vectors* (load / property read / call /
//! construct, with the sanitized arguments observed at runtime). One self-contained ESM
//! harness executes those vectors:
//!
//! * on the **desktop reference** — host Node.js, or desktop Electron via
//!   `ELECTRON_RUN_AS_NODE=1` — against the real npm module, and
//! * on **`android-rt` (Rust + Boa)** with the candidate adapter installed,
//!
//! and both emit identical normalized result records that are compared exactly (or by
//! shape when the reference itself is nondeterministic across two runs).

use electron2apk_rt::CompatGap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Vector {
    pub id: String,
    /// `load`, `get`, `call`, or `construct`.
    pub op: String,
    /// Access path segments (`{"t":"get","k":..}`, `{"t":"call","args":[..]}`, `{"t":"new","args":[..]}`).
    pub path: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Value>,
    /// Human-readable access signature, e.g. `new Store().get("theme")`.
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CaseResult {
    pub id: String,
    pub ok: bool,
    pub value: Value,
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HarnessOutput {
    pub loaded: bool,
    #[serde(default)]
    pub load_error: Option<String>,
    #[serde(default)]
    pub results: Vec<CaseResult>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TestMode {
    /// Candidate compared against the real module on desktop Node.js / Electron.
    Differential,
    /// No desktop reference could load the module: structural contract checks only.
    ContractOnly,
}

impl TestMode {
    pub fn label(self) -> &'static str {
        match self {
            TestMode::Differential => "differential",
            TestMode::ContractOnly => "contract-only",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VectorOutcome {
    pub id: String,
    pub signature: String,
    pub passed: bool,
    /// `exact`, `shape` (nondeterministic reference), or `contract`.
    pub comparison: String,
    pub expected: Option<Value>,
    pub actual: Option<Value>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TestReport {
    pub mode: TestMode,
    pub passed: bool,
    pub outcomes: Vec<VectorOutcome>,
    pub residual_gaps: Vec<String>,
    pub reference_note: Option<String>,
    pub harness_error: Option<String>,
}

impl TestReport {
    pub fn failures(&self) -> Vec<&VectorOutcome> {
        self.outcomes.iter().filter(|o| !o.passed).collect()
    }

    pub fn summary(&self) -> String {
        let pass = self.outcomes.iter().filter(|o| o.passed).count();
        let mut s = format!(
            "{}/{} vectors passing ({})",
            pass,
            self.outcomes.len(),
            self.mode.label()
        );
        if !self.residual_gaps.is_empty() {
            s.push_str(&format!(", residual gaps: {}", self.residual_gaps.join(", ")));
        }
        if let Some(ref e) = self.harness_error {
            s.push_str(&format!(", harness error: {e}"));
        }
        s
    }
}

fn seg_get(k: &str) -> Value {
    json!({ "t": "get", "k": k })
}

fn render_args(args: &Value) -> String {
    match args {
        Value::Array(items) => items
            .iter()
            .map(|a| serde_json::to_string(a).unwrap_or_default())
            .collect::<Vec<_>>()
            .join(", "),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// Render a path the way an application developer would write it.
pub fn render_signature(path: &[Value]) -> String {
    let mut s = String::new();
    for seg in path {
        match seg.get("t").and_then(Value::as_str) {
            Some("get") => {
                let k = seg.get("k").and_then(Value::as_str).unwrap_or("?");
                if s.is_empty() {
                    s = k.to_string();
                } else {
                    s = format!("{s}.{k}");
                }
            }
            Some("call") => {
                let a = seg.get("args").map(render_args).unwrap_or_default();
                s = format!("{s}({a})");
            }
            Some("new") => {
                let a = seg.get("args").map(render_args).unwrap_or_default();
                s = format!("new {s}({a})");
            }
            _ => {}
        }
    }
    if s.is_empty() {
        "<module>".into()
    } else {
        s
    }
}

/// Fallback path reconstruction for v1 gaps (no structured path): `a.b.c` → gets.
fn path_from_symbol(symbol: &str) -> Option<Vec<Value>> {
    let valid = !symbol.is_empty()
        && symbol
            .split('.')
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$'));
    valid.then(|| symbol.split('.').map(seg_get).collect())
}

/// Build the deduplicated differential test vectors for one module's gaps.
pub fn build_vectors(gaps: &[CompatGap]) -> Vec<Vector> {
    let mut out: Vec<Vector> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut push = |op: &str, path: Vec<Value>, args: Option<Value>, out: &mut Vec<Vector>| {
        let key = serde_json::to_string(&(op, &path, &args)).unwrap_or_default();
        if !seen.insert(key) {
            return;
        }
        let base = render_signature(&path);
        let signature = match (op, &args) {
            ("call", Some(a)) => format!("{base}({})", render_args(a)),
            ("construct", Some(a)) => format!("new {base}({})", render_args(a)),
            ("load", _) => "<module>".into(),
            _ => base,
        };
        out.push(Vector {
            id: format!("v{:03}", out.len() + 1),
            op: op.into(),
            path,
            args,
            signature,
        });
    };

    // Always verify the module itself loads.
    push("load", Vec::new(), None, &mut out);

    for g in gaps {
        let path: Option<Vec<Value>> = g
            .path
            .as_ref()
            .and_then(|p| p.as_array().cloned())
            .or_else(|| {
                if g.symbol == "<import>" {
                    Some(Vec::new())
                } else if g.symbol == "<call>" {
                    Some(Vec::new())
                } else {
                    path_from_symbol(&g.symbol)
                }
            });
        let Some(path) = path else { continue };

        let kinds: Vec<&str> = if g.kinds.is_empty() {
            match g.symbol.as_str() {
                "<import>" => vec!["import"],
                "<call>" => vec!["call"],
                _ => vec!["get"],
            }
        } else {
            g.kinds.iter().map(String::as_str).collect()
        };

        for kind in kinds {
            match kind {
                "get" if !path.is_empty() => push("get", path.clone(), None, &mut out),
                "call" | "construct" => {
                    let op = if kind == "call" { "call" } else { "construct" };
                    if g.samples.is_empty() {
                        push(op, path.clone(), Some(json!([])), &mut out);
                    }
                    for s in &g.samples {
                        push(op, path.clone(), Some(s.clone()), &mut out);
                    }
                }
                _ => {}
            }
        }
    }
    out
}

const HARNESS_TEMPLATE: &str = r#"// Generated by `electron2apk repair` — differential adapter harness.
// Runs unchanged on desktop Node.js/Electron (reference) and android-rt (candidate).
import { Buffer } from 'node:buffer';

const SPEC = __SPEC__;
const VECTORS = __VECTORS__;
const IS_E2A = typeof globalThis.__e2a !== 'undefined';

function hex(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i++) s += (u8[i] < 16 ? '0' : '') + u8[i].toString(16);
  return s;
}

function revive(v) {
  if (v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map(revive);
  if (v.$undefined) return undefined;
  if (typeof v.$function === 'string') return function e2aCallbackProbe() {};
  if (typeof v.$bytes === 'string') return Buffer.from(v.$bytes, 'hex');
  if (typeof v.$number === 'string') return Number(v.$number);
  if (typeof v.$bigint === 'string') return BigInt(v.$bigint);
  if (typeof v.$symbol === 'string') return Symbol(v.$symbol);
  const out = {};
  for (const k of Object.keys(v)) {
    if (k === '$object' || k === '$truncated' || k === '$unserializable') continue;
    out[k] = revive(v[k]);
  }
  return out;
}

function norm(v, d) {
  if (v === null) return null;
  const t = typeof v;
  if (t === 'undefined') return { $t: 'undefined' };
  if (t === 'number') return Number.isFinite(v) ? v : { $t: 'number', v: String(v) };
  if (t === 'string' || t === 'boolean') return v;
  if (t === 'bigint') return { $t: 'bigint', v: String(v) };
  if (t === 'symbol') return { $t: 'symbol' };
  if (t === 'function') return { $t: 'function' };
  if (v instanceof Uint8Array) return { $t: 'bytes', v: hex(v) };
  if (typeof v.then === 'function') return { $t: 'promise' };
  if (d >= 4) return { $t: 'object' };
  if (Array.isArray(v)) return v.slice(0, 64).map((x) => norm(x, d + 1));
  if (v instanceof Date) return { $t: 'date', v: Number.isNaN(v.getTime()) ? 'invalid' : v.toISOString() };
  if (v instanceof Error) return { $t: 'error', code: v.code === undefined ? null : String(v.code) };
  const proto = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null) return { $t: 'instance' };
  const out = {};
  for (const k of Object.keys(v).sort()) out[k] = norm(v[k], d + 1);
  return out;
}

async function settle(v) {
  if (!v || typeof v.then !== 'function') return v;
  let timer;
  const timeout = new Promise((_, rej) => {
    timer = setTimeout(() => {
      const e = new Error('promise did not settle within 1000ms');
      e.code = 'E2A_TIMEOUT';
      rej(e);
    }, 1000);
  });
  try {
    return await Promise.race([v, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

function walk(root, segs) {
  let cur = root;
  let recv = undefined;
  for (const seg of segs) {
    if (seg.t === 'get') {
      recv = cur;
      cur = cur == null ? undefined : cur[seg.k];
      if (cur === undefined && recv == null) {
        const e = new TypeError('cannot read ' + seg.k + ' of ' + recv);
        e.code = 'E2A_NULL_RECEIVER';
        throw e;
      }
    } else if (seg.t === 'call') {
      cur = Reflect.apply(cur, recv, revive(seg.args || []));
      recv = undefined;
    } else if (seg.t === 'new') {
      cur = Reflect.construct(cur, revive(seg.args || []));
      recv = undefined;
    }
  }
  return { value: cur, recv };
}

async function loadTarget() {
  if (IS_E2A) return globalThis.require(SPEC);
  const { createRequire } = await import('node:module');
  const pathMod = await import('node:path');
  const base = process.env.E2A_REF_BASE || process.cwd();
  const req = createRequire(pathMod.join(base, '__e2a_reference__.js'));
  try {
    return req(SPEC);
  } catch (err) {
    if (err && err.code === 'ERR_REQUIRE_ESM') {
      const url = await import('node:url');
      const ns = await import(url.pathToFileURL(req.resolve(SPEC)).href);
      return ns.default !== undefined ? ns.default : ns;
    }
    throw err;
  }
}

async function runVector(mod, v) {
  if (v.op === 'load') return { kind: typeof mod };
  if (v.op === 'get') return norm(walk(mod, v.path).value, 0);
  const { value: fn, recv } = walk(mod, v.path);
  const args = revive(v.args || []);
  if (v.op === 'call') return norm(await settle(Reflect.apply(fn, recv, args)), 0);
  if (v.op === 'construct') {
    const inst = Reflect.construct(fn, args);
    return { kind: typeof inst };
  }
  throw new Error('unknown vector op ' + v.op);
}

const output = { loaded: false, loadError: null, results: [] };
let mod;
try {
  mod = await loadTarget();
  output.loaded = true;
} catch (err) {
  output.loadError = String((err && (err.code || err.message)) || err);
}

if (output.loaded) {
  for (const v of VECTORS) {
    try {
      const value = await runVector(mod, v);
      output.results.push({ id: v.id, ok: true, value, errorCode: null });
    } catch (err) {
      output.results.push({ id: v.id, ok: false, value: null, errorCode: String((err && err.code) || 'ERROR') });
    }
  }
}

const jsonOut = JSON.stringify(output);
globalThis.__conformanceResultJson = jsonOut;
globalThis.__conformanceDone = true;
if (!IS_E2A) console.log(jsonOut);
"#;

/// Render the self-contained harness for `spec` and `vectors`.
pub fn render_harness(spec: &str, vectors: &[Vector]) -> String {
    HARNESS_TEMPLATE
        .replace("__SPEC__", &serde_json::to_string(spec).unwrap_or_default())
        .replace(
            "__VECTORS__",
            &serde_json::to_string(vectors).unwrap_or_else(|_| "[]".into()),
        )
}

/// Desktop reference runtime used for differential comparison.
#[derive(Debug, Clone)]
pub struct Reference {
    /// Node.js, or a desktop Electron binary (run with `ELECTRON_RUN_AS_NODE=1`).
    pub bin: String,
    /// Directory whose `node_modules` provides the real desktop modules.
    pub base_dir: std::path::PathBuf,
}

/// Run the harness on the desktop reference. `Ok(None)` means the reference runtime could
/// not load the module (or is not installed), so only contract testing is possible.
pub fn run_reference(
    reference: &Reference,
    harness: &Path,
) -> Result<(Option<HarnessOutput>, String), String> {
    let out = Command::new(&reference.bin)
        .arg(harness)
        .env("E2A_REF_BASE", &reference.base_dir)
        .env("ELECTRON_RUN_AS_NODE", "1")
        .current_dir(&reference.base_dir)
        .output();
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            return Ok((
                None,
                format!("desktop reference '{}' unavailable: {e}", reference.bin),
            ))
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'))
        .unwrap_or("");
    let parsed: HarnessOutput = match serde_json::from_str(line) {
        Ok(p) => p,
        Err(_) => {
            return Ok((
                None,
                format!(
                    "desktop reference '{}' produced no harness output (exit {:?}): {}",
                    reference.bin,
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ))
        }
    };
    if !parsed.loaded {
        return Ok((
            None,
            format!(
                "desktop reference could not load the module from {} ({})",
                reference.base_dir.display(),
                parsed.load_error.clone().unwrap_or_default()
            ),
        ));
    }
    Ok((Some(parsed), format!("desktop reference: {}", reference.bin)))
}

/// Run the harness inside android-rt (Rust + Boa) with `adapters_dir` installed.
pub fn run_candidate(
    harness: &Path,
    adapters_dir: &Path,
    work_dir: &Path,
) -> Result<(HarnessOutput, Vec<CompatGap>), String> {
    let _ = std::fs::remove_dir_all(work_dir);
    std::fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
    let run = electron2apk_rt::run_script_with_adapters(
        harness,
        work_dir,
        Some(adapters_dir),
        Duration::from_secs(15),
    )?;
    let parsed: HarnessOutput = serde_json::from_str(&run.json)
        .map_err(|e| format!("Invalid candidate harness output: {e}"))?;
    Ok((parsed, run.gaps))
}

/// Replace every primitive with its type tag (used for nondeterministic reference values).
pub fn shape_of(v: &Value) -> Value {
    match v {
        Value::Null => Value::Null,
        Value::Bool(_) => json!("boolean"),
        Value::Number(_) => json!("number"),
        Value::String(_) => json!("string"),
        Value::Array(items) => Value::Array(items.iter().map(shape_of).collect()),
        Value::Object(map) => {
            if map.contains_key("$t") {
                json!({ "$t": map.get("$t").cloned().unwrap_or(Value::Null) })
            } else {
                Value::Object(map.iter().map(|(k, v)| (k.clone(), shape_of(v))).collect())
            }
        }
    }
}

fn result_view(r: &CaseResult) -> Value {
    json!({ "ok": r.ok, "value": r.value, "errorCode": r.error_code })
}

/// Compare candidate output against the reference (or contract rules when no reference).
pub fn evaluate(
    vectors: &[Vector],
    reference: Option<(&HarnessOutput, &HarnessOutput)>,
    candidate: &HarnessOutput,
    residual_gaps: &[CompatGap],
    reference_note: Option<String>,
) -> TestReport {
    let mode = if reference.is_some() {
        TestMode::Differential
    } else {
        TestMode::ContractOnly
    };
    let find = |out: &HarnessOutput, id: &str| out.results.iter().find(|r| r.id == id).cloned();

    // Paths that the application *called*: in contract mode, reads of these must be functions.
    let called_paths: BTreeSet<String> = vectors
        .iter()
        .filter(|v| v.op == "call" || v.op == "construct")
        .map(|v| serde_json::to_string(&v.path).unwrap_or_default())
        .collect();

    let mut outcomes = Vec::new();
    for v in vectors {
        let cand = find(candidate, &v.id);
        let outcome = match (reference, cand) {
            (_, None) => VectorOutcome {
                id: v.id.clone(),
                signature: v.signature.clone(),
                passed: false,
                comparison: "missing".into(),
                expected: None,
                actual: None,
                note: Some(if candidate.loaded {
                    "candidate produced no result".into()
                } else {
                    format!(
                        "adapter failed to load: {}",
                        candidate.load_error.clone().unwrap_or_default()
                    )
                }),
            },
            (Some((r1, r2)), Some(c)) => {
                let a = find(r1, &v.id);
                let b = find(r2, &v.id);
                match (a, b) {
                    (Some(a), Some(b)) => {
                        let deterministic = a == b;
                        let (expected, actual, comparison) = if deterministic {
                            (result_view(&a), result_view(&c), "exact")
                        } else {
                            (
                                shape_of(&result_view(&a)),
                                shape_of(&result_view(&c)),
                                "shape",
                            )
                        };
                        VectorOutcome {
                            id: v.id.clone(),
                            signature: v.signature.clone(),
                            passed: expected == actual,
                            comparison: comparison.into(),
                            expected: Some(expected),
                            actual: Some(actual),
                            note: (!deterministic).then(|| {
                                "reference value differs between runs; compared by shape".into()
                            }),
                        }
                    }
                    _ => VectorOutcome {
                        id: v.id.clone(),
                        signature: v.signature.clone(),
                        passed: false,
                        comparison: "missing".into(),
                        expected: None,
                        actual: Some(result_view(&c)),
                        note: Some("reference produced no result for this vector".into()),
                    },
                }
            }
            (None, Some(c)) => {
                let key = serde_json::to_string(&v.path).unwrap_or_default();
                let (passed, note) = match v.op.as_str() {
                    "load" => (
                        c.ok && c.value.get("kind").and_then(Value::as_str) != Some("undefined"),
                        "module must load to a defined value",
                    ),
                    "get" if called_paths.contains(&key) => (
                        c.ok && c.value == json!({ "$t": "function" }),
                        "symbol is called by the app, so it must be a function",
                    ),
                    "get" => (c.ok, "property read must not throw"),
                    _ => (c.ok, "call with captured arguments must not throw"),
                };
                VectorOutcome {
                    id: v.id.clone(),
                    signature: v.signature.clone(),
                    passed,
                    comparison: "contract".into(),
                    expected: None,
                    actual: Some(result_view(&c)),
                    note: Some(note.into()),
                }
            }
        };
        outcomes.push(outcome);
    }

    let residual: Vec<String> = residual_gaps
        .iter()
        .map(|g| format!("{}:{}", g.module, g.symbol))
        .collect();
    let harness_error = (!candidate.loaded).then(|| {
        format!(
            "adapter failed to load: {}",
            candidate.load_error.clone().unwrap_or_default()
        )
    });
    let passed = harness_error.is_none()
        && residual.is_empty()
        && !outcomes.is_empty()
        && outcomes.iter().all(|o| o.passed);

    TestReport {
        mode,
        passed,
        outcomes,
        residual_gaps: residual,
        reference_note,
        harness_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gap(symbol: &str, kinds: &[&str], path: Value, samples: Vec<Value>) -> CompatGap {
        CompatGap {
            module: "m".into(),
            symbol: symbol.into(),
            count: 1,
            kinds: kinds.iter().map(|s| s.to_string()).collect(),
            path: Some(path),
            samples,
            ..Default::default()
        }
    }

    #[test]
    fn vectors_cover_load_get_call_construct_and_dedupe() {
        let gaps = vec![
            gap("<import>", &["import"], json!([]), vec![]),
            gap("isDev", &["get"], json!([{"t":"get","k":"isDev"}]), vec![]),
            gap(
                "fmt()",
                &["call"],
                json!([{"t":"get","k":"fmt"}]),
                vec![json!([1]), json!([2])],
            ),
            gap(
                "new ()",
                &["construct"],
                json!([]),
                vec![json!([{"name": "cfg"}])],
            ),
            gap("v1.style.symbol", &[], Value::Null, vec![]),
        ];
        let mut gaps = gaps;
        gaps[4].path = None;
        let v = build_vectors(&gaps);
        let ops: Vec<(&str, &str)> = v.iter().map(|x| (x.op.as_str(), x.signature.as_str())).collect();
        assert_eq!(
            ops,
            vec![
                ("load", "<module>"),
                ("get", "isDev"),
                ("call", "fmt(1)"),
                ("call", "fmt(2)"),
                ("construct", "new <module>({\"name\":\"cfg\"})"),
                ("get", "v1.style.symbol"),
            ]
        );
    }

    #[test]
    fn signature_renders_chains() {
        let p = vec![
            json!({"t":"new","args":[]}),
            json!({"t":"get","k":"get"}),
            json!({"t":"call","args":["theme"]}),
        ];
        assert_eq!(render_signature(&p), "new ().get(\"theme\")");
    }

    fn out(results: Vec<(&str, bool, Value)>) -> HarnessOutput {
        HarnessOutput {
            loaded: true,
            load_error: None,
            results: results
                .into_iter()
                .map(|(id, ok, value)| CaseResult {
                    id: id.into(),
                    ok,
                    value,
                    error_code: None,
                })
                .collect(),
        }
    }

    fn vec_of(id: &str, op: &str, path: Value) -> Vector {
        Vector {
            id: id.into(),
            op: op.into(),
            path: path.as_array().cloned().unwrap_or_default(),
            args: None,
            signature: id.into(),
        }
    }

    #[test]
    fn differential_exact_and_shape_comparison() {
        let vectors = vec![
            vec_of("v1", "get", json!([{"t":"get","k":"a"}])),
            vec_of("v2", "call", json!([{"t":"get","k":"now"}])),
        ];
        let r1 = out(vec![("v1", true, json!(42)), ("v2", true, json!(1000))]);
        let r2 = out(vec![("v1", true, json!(42)), ("v2", true, json!(2000))]);
        let good = out(vec![("v1", true, json!(42)), ("v2", true, json!(7))]);
        let rep = evaluate(&vectors, Some((&r1, &r2)), &good, &[], None);
        assert_eq!(rep.mode, TestMode::Differential);
        assert!(rep.passed, "{:?}", rep);
        assert_eq!(rep.outcomes[1].comparison, "shape");

        let bad = out(vec![("v1", true, json!(41)), ("v2", true, json!("7"))]);
        let rep = evaluate(&vectors, Some((&r1, &r2)), &bad, &[], None);
        assert!(!rep.passed);
        assert_eq!(rep.failures().len(), 2);
    }

    #[test]
    fn contract_mode_requires_functions_for_called_paths_and_no_residual_gaps() {
        let vectors = vec![
            vec_of("v1", "get", json!([{"t":"get","k":"f"}])),
            vec_of("v2", "call", json!([{"t":"get","k":"f"}])),
        ];
        let cand = out(vec![
            ("v1", true, json!({"$t": "undefined"})),
            ("v2", true, Value::Null),
        ]);
        let rep = evaluate(&vectors, None, &cand, &[], None);
        assert_eq!(rep.mode, TestMode::ContractOnly);
        assert!(!rep.passed);

        let cand = out(vec![("v1", true, json!({"$t": "function"})), ("v2", true, Value::Null)]);
        assert!(evaluate(&vectors, None, &cand, &[], None).passed);

        let residual = vec![CompatGap {
            module: "other".into(),
            symbol: "<import>".into(),
            count: 1,
            ..Default::default()
        }];
        let rep = evaluate(&vectors, None, &cand, &residual, None);
        assert!(!rep.passed);
        assert_eq!(rep.residual_gaps, vec!["other:<import>".to_string()]);
    }
}
