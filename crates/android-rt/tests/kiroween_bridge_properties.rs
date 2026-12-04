//! Kiroween Phase 1–3 Bridge Property-Based & Regression Tests
//!
//! Covers:
//! - Minimized `readFileSync(directory)` -> `EISDIR` regression (both binary and UTF-8 paths)
//! - `bridge-fs`: `pbt_fs_canonical_containment`, `pbt_fs_operation_state`, `pbt_fs_truncate_rewrite`, `pbt_fs_error_codes`
//! - `bridge-ipc`: `pbt_ipc_declared_channel_direction`, `pbt_ipc_correlated_completion`, `pbt_ipc_ordering_contract`, `pbt_ipc_payload_contract` (host Boa worker, not WebMessageChannel)
//! - `bridge-dialog` (SAF, reference model only): `pbt_saf_selection_transitions`, `pbt_saf_synced_reopen`, `pbt_saf_write_failure_state`
//! - `bridge-clipboard-shell`: `pbt_clipboard_supported_text`, `pbt_shell_handoff_policy`

use electron2apk_rt::ipc_policy::{self, Direction};
use electron2apk_rt::run_script_with_adapters;
use electron2apk_rt::session::{run_app_session, run_concurrent_invokes, Workload, WorkloadStep};
use proptest::prelude::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

fn run_js_json(script_body: &str) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("test.mjs");
    fs::write(&script, script_body).unwrap();
    let out = run_script_with_adapters(
        &script,
        &dir.path().join("work"),
        None,
        Duration::from_secs(30),
    )
    .expect("Boa script execution failed");
    serde_json::from_str(&out.json).expect("script must set __conformanceResultJson")
}

/// Minimized regression test for the seeded parity bug:
/// Calling `fs.readFileSync(dir)` or `fs.readFileSync(dir, 'utf8')` previously threw a generic
/// Error without `.code === 'EISDIR'`, causing 24/24 unexplained parity mismatches against Node.
#[test]
fn regression_read_file_sync_on_directory_returns_eisdir() {
    let v = run_js_json(
        r#"
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const dir = path.join(os.tmpdir(), 'e2a-min-eisdir');
fs.mkdirSync(dir, { recursive: true });
function codeOf(fn) {
  try { fn(); return 'OK'; } catch (e) { return e.code || 'ERROR'; }
}
const out = {
  binary: codeOf(() => fs.readFileSync(dir)),
  utf8: codeOf(() => fs.readFileSync(dir, 'utf8')),
  writeDir: codeOf(() => fs.writeFileSync(dir, 'x')),
};
globalThis.__conformanceResultJson = JSON.stringify(out);
globalThis.__conformanceDone = true;
"#,
    );
    assert_eq!(v["binary"], "EISDIR");
    assert_eq!(v["utf8"], "EISDIR");
    assert_eq!(v["writeDir"], "EISDIR");
}

// ---------------------------------------------------------------------------
// 1. bridge-fs properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    #[test]
    fn pbt_fs_canonical_containment(
        inside_name in "[a-z0-9_-]{1,16}",
        outside_depth in 2usize..5,
        payload in "[a-zA-Z0-9]{1,24}",
    ) {
        let dir = tempfile::tempdir().unwrap();
        let protected = dir.path().join("protected.txt");
        fs::write(&protected, "untouched").unwrap();
        let work = dir.path().join("nested").join("sandbox");
        fs::create_dir_all(&work).unwrap();
        let script = work.join("containment.mjs");
        let climb = "../".repeat(outside_depth) + "protected.txt";
        let body = format!(
            r#"
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const inside = path.join(os.tmpdir(), {inside:?});
fs.writeFileSync(inside, {payload:?});
const insideRead = fs.readFileSync(inside, 'utf8');
let outsideCode = 'OK';
try {{
  fs.writeFileSync(path.resolve(os.tmpdir(), {climb:?}), 'tampered');
}} catch (e) {{
  outsideCode = e.code || 'ERROR';
}}
globalThis.__conformanceResultJson = JSON.stringify({{ insideRead, outsideCode }});
globalThis.__conformanceDone = true;
"#,
            inside = inside_name,
            payload = payload,
            climb = climb,
        );
        fs::write(&script, body).unwrap();
        let out = run_script_with_adapters(&script, &work, None, Duration::from_secs(15)).unwrap();
        let parsed: Value = serde_json::from_str(&out.json).unwrap();
        prop_assert_eq!(parsed["insideRead"].as_str(), Some(payload.as_str()));
        prop_assert_eq!(parsed["outsideCode"].as_str(), Some("EACCES"));
        prop_assert_eq!(fs::read_to_string(&protected).unwrap(), "untouched");
    }

    #[test]
    fn pbt_fs_operation_state(
        a in prop::collection::vec(any::<u8>(), 0..64),
        b in prop::collection::vec(any::<u8>(), 0..64),
        leaf in prop::sample::select(vec!["note.txt", "é.bin", "item-2.dat"]),
    ) {
        let v = run_js_json(&format!(
            r#"
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {{ Buffer }} from 'node:buffer';

const root = path.join(os.tmpdir(), 'op-state');
fs.mkdirSync(path.join(root, 'sub'), {{ recursive: true }});
const f1 = path.join(root, 'sub', {leaf:?});
const f2 = path.join(root, 'sub', 'tmp.bin');
fs.writeFileSync(f1, Buffer.from({a:?}));
fs.writeFileSync(f2, Buffer.from({b:?}));
fs.renameSync(f2, f1);
const names = fs.readdirSync(path.join(root, 'sub'));
const st = fs.statSync(f1);
const hash = crypto.createHash('sha256').update(fs.readFileSync(f1)).digest('hex');
globalThis.__conformanceResultJson = JSON.stringify({{
  names,
  size: st.size,
  isFile: st.isFile(),
  isDir: st.isDirectory(),
  hash,
}});
globalThis.__conformanceDone = true;
"#
        ));
        let expected_hash = format!("{:x}", Sha256::digest(&b));
        prop_assert_eq!(&v["names"], &json!([leaf]));
        prop_assert_eq!(v["size"].as_u64(), Some(b.len() as u64));
        prop_assert_eq!(&v["isFile"], &json!(true));
        prop_assert_eq!(&v["isDir"], &json!(false));
        prop_assert_eq!(v["hash"].as_str(), Some(expected_hash.as_str()));
    }

    #[test]
    fn pbt_fs_truncate_rewrite(
        grow1 in 64usize..512,
        shrink in 0usize..63,
        grow2 in 128usize..768,
        fill in any::<u8>(),
    ) {
        let v = run_js_json(&format!(
            r#"
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {{ Buffer }} from 'node:buffer';

const target = path.join(os.tmpdir(), 'truncate-seq.bin');
const lens = [{grow1}, {shrink}, {grow2}];
const out = lens.map((n, idx) => {{
  const buf = Buffer.alloc(n, ({fill} + idx) & 0xff);
  fs.writeFileSync(target, buf);
  const read = fs.readFileSync(target);
  return {{
    len: read.length,
    expectedHash: crypto.createHash('sha256').update(buf).digest('hex'),
    actualHash: crypto.createHash('sha256').update(read).digest('hex'),
  }};
}});
globalThis.__conformanceResultJson = JSON.stringify(out);
globalThis.__conformanceDone = true;
"#
        ));
        let arr = v.as_array().unwrap();
        prop_assert_eq!(arr[0]["len"].as_u64(), Some(grow1 as u64));
        prop_assert_eq!(arr[1]["len"].as_u64(), Some(shrink as u64));
        prop_assert_eq!(arr[2]["len"].as_u64(), Some(grow2 as u64));
        for item in arr {
            prop_assert_eq!(&item["expectedHash"], &item["actualHash"]);
        }
    }

    #[test]
    fn pbt_fs_error_codes(name in "[a-z]{3,10}") {
        let v = run_js_json(&format!(
            r#"
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const root = path.join(os.tmpdir(), 'err-' + {name:?});
fs.mkdirSync(root, {{ recursive: true }});
const file = path.join(root, 'file.txt');
fs.writeFileSync(file, 'hello');
const code = (fn) => {{ try {{ fn(); return 'OK'; }} catch (e) {{ return e.code || 'ERROR'; }} }};
const codes = {{
  enoent: code(() => fs.readFileSync(path.join(root, 'nope'))),
  eexist: code(() => fs.mkdirSync(file)),
  eisdir: code(() => fs.readFileSync(root)),
  enotdir: code(() => fs.readdirSync(file)),
  eacces: code(() => fs.readFileSync(path.resolve(os.tmpdir(), '..', '..', '..', 'outside'))),
  entriesAfter: fs.readdirSync(root),
}};
globalThis.__conformanceResultJson = JSON.stringify(codes);
globalThis.__conformanceDone = true;
"#
        ));
        prop_assert_eq!(&v["enoent"], &json!("ENOENT"));
        prop_assert_eq!(&v["eexist"], &json!("EEXIST"));
        prop_assert_eq!(&v["eisdir"], &json!("EISDIR"));
        prop_assert_eq!(&v["enotdir"], &json!("ENOTDIR"));
        prop_assert_eq!(&v["eacces"], &json!("EACCES"));
        prop_assert_eq!(&v["entriesAfter"], &json!(["file.txt"]));
    }
}

// ---------------------------------------------------------------------------
// 2. bridge-ipc properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn pbt_ipc_declared_channel_direction(
        inv_ch in "[a-z]+:[a-z]+",
        send_ch in "[a-z]+:[a-z]+",
        recv_ch in "[a-z]+:[a-z]+",
        probe in prop::sample::select(vec![
            "__e2a:touch-select".to_string(),
            "__e2a:openExternal".to_string(),
            "undeclared:channel".to_string(),
        ]),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let policy_json = json!({
            "schema": "e2a.ipc/v1",
            "allowList": {
                "invoke": [inv_ch],
                "send": [send_ch],
                "receive": [recv_ch],
            }
        });
        fs::write(
            dir.path().join("e2a-ipc-policy.json"),
            serde_json::to_vec(&policy_json).unwrap(),
        )
        .unwrap();
        let policy = ipc_policy::load(dir.path()).expect("policy must load");
        prop_assert!(policy.allows(Direction::Invoke, &inv_ch));
        prop_assert!(policy.allows(Direction::Send, &send_ch));
        prop_assert!(policy.allows(Direction::Receive, &recv_ch));
        prop_assert!(!policy.allows(Direction::Invoke, &probe));
        prop_assert!(!policy.allows(Direction::Send, &probe));
        prop_assert!(!policy.allows(Direction::Receive, &probe));
        if inv_ch != send_ch {
            prop_assert!(!policy.allows(Direction::Send, &inv_ch));
        }
    }

    #[test]
    fn pbt_ipc_correlated_completion(
        delays in prop::collection::vec(1u64..15, 2..6),
        fail_mask in any::<u8>(),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("app");
        fs::create_dir_all(&app).unwrap();
        fs::write(
            app.join("main.cjs"),
            r#"
const { ipcMain } = require('electron');
ipcMain.handle('corr:echo', async (_, req) => {
  await new Promise(r => setTimeout(r, req.delay));
  if (req.shouldThrow) throw new Error('boom-' + req.id);
  return { id: req.id, echoed: req.payload };
});
"#,
        )
        .unwrap();
        let steps: Vec<WorkloadStep> = delays
            .iter()
            .enumerate()
            .map(|(idx, &d)| WorkloadStep {
                invoke: Some("corr:echo".into()),
                args: vec![json!({
                    "id": idx,
                    "delay": d,
                    "shouldThrow": ((fail_mask >> (idx % 8)) & 1) == 1,
                    "payload": format!("val-{idx}")
                })],
                ..Default::default()
            })
            .collect();
        let rep = run_concurrent_invokes(
            &app,
            "main.cjs",
            &dir.path().join("work"),
            &Workload { settle_ms: 0, steps },
        )
        .unwrap();
        prop_assert!(rep.init_ok);
        prop_assert_eq!(rep.steps.len(), delays.len());
        for (idx, step) in rep.steps.iter().enumerate() {
            let threw = ((fail_mask >> (idx % 8)) & 1) == 1;
            if threw {
                let needle = format!("boom-{idx}");
                prop_assert!(!step.ok);
                prop_assert!(step.error.as_deref().unwrap_or("").contains(&needle));
            } else {
                let expected = format!("val-{idx}");
                prop_assert!(step.ok);
                prop_assert_eq!(step.data["id"].as_u64(), Some(idx as u64));
                prop_assert_eq!(step.data["echoed"].as_str(), Some(expected.as_str()));
            }
        }
    }

    #[test]
    fn pbt_ipc_ordering_contract(seq in prop::collection::vec(1u64..12, 3..6)) {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("app");
        fs::create_dir_all(&app).unwrap();
        fs::write(
            app.join("main.cjs"),
            r#"
const { ipcMain } = require('electron');
const sendLog = [];
ipcMain.on('order:send', (_, n) => { sendLog.push(n); });
ipcMain.handle('order:invoke', async (_, tag, delay) => {
  await new Promise(r => setTimeout(r, delay));
  return { tag, seenSends: sendLog.slice() };
});
ipcMain.handle('order:sends', () => sendLog.slice());
"#,
        )
        .unwrap();
        let mut steps = Vec::new();
        let mut expected_sends = Vec::new();
        for (i, _) in seq.iter().enumerate() {
            expected_sends.push(json!(i));
            steps.push(WorkloadStep {
                send: Some("order:send".into()),
                args: vec![json!(i)],
                ..Default::default()
            });
        }
        steps.push(WorkloadStep {
            invoke: Some("order:sends".into()),
            ..Default::default()
        });
        let rep = run_app_session(
            &app,
            "main.cjs",
            &dir.path().join("work"),
            None,
            &Workload { settle_ms: 10, steps },
        )
        .unwrap();
        prop_assert!(rep.init_ok);
        let last = rep.steps.last().unwrap();
        prop_assert!(last.ok);
        prop_assert_eq!(&last.data, &Value::Array(expected_sends));
    }

    #[test]
    fn pbt_ipc_payload_contract(
        s in ".*",
        n in -10_000i64..10_000,
        b in any::<bool>(),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("app");
        fs::create_dir_all(&app).unwrap();
        fs::write(
            app.join("main.cjs"),
            r#"
const { ipcMain } = require('electron');
ipcMain.handle('payload:roundtrip', (_, v) => v);
"#,
        )
        .unwrap();
        let payload = json!({
            "str": s,
            "num": n,
            "flag": b,
            "nested": [null, { "ok": true }]
        });
        let rep = run_app_session(
            &app,
            "main.cjs",
            &dir.path().join("work"),
            None,
            &Workload {
                settle_ms: 0,
                steps: vec![WorkloadStep {
                    invoke: Some("payload:roundtrip".into()),
                    args: vec![payload.clone()],
                    ..Default::default()
                }],
            },
        )
        .unwrap();
        prop_assert!(rep.init_ok);
        prop_assert!(rep.steps[0].ok);
        prop_assert_eq!(&rep.steps[0].data, &payload);
    }

    // The WebMessageChannel handshake is tested against the real generated preload in
    // electron2apk-cli `templates::tests::pbt_webmessage_preload_bridge`. A boolean model
    // of it here compared an expression with a copy of itself and could not fail.
}

// ---------------------------------------------------------------------------
// 3. bridge-dialog (SAF) properties
// ---------------------------------------------------------------------------

// MODEL-ONLY: `SafModel` is a reference model of the intended SAF write sequence
// (open "rwt" -> ftruncate -> write -> fsync, commit only on success). It does NOT execute
// the Java implementation in `native_adapters_java()`, which needs Android's ContentResolver.
// These properties pin the contract; device verification of the Java code is still pending.
#[derive(Default, Clone)]
struct SafModel {
    mappings: BTreeMap<String, String>,
    provider_blobs: BTreeMap<String, Vec<u8>>,
    trace: Vec<&'static str>,
}

#[derive(Clone, Copy, Debug)]
enum SafFault {
    None,
    OpenDenied,
    TruncateRefused,
    WriteIo,
    FsyncIo,
}

impl SafModel {
    fn pick(&mut self, canceled: bool, has_grant: bool, local_mirror: &str, uri: &str, seed_bytes: &[u8]) -> Option<String> {
        if canceled || !has_grant {
            return None;
        }
        self.mappings.insert(local_mirror.to_string(), uri.to_string());
        self.provider_blobs.insert(uri.to_string(), seed_bytes.to_vec());
        Some(local_mirror.to_string())
    }

    fn sync_write(&mut self, local_mirror: &str, new_bytes: &[u8], fault: SafFault) -> Result<(), &'static str> {
        let Some(uri) = self.mappings.get(local_mirror).cloned() else {
            return Ok(());
        };
        if matches!(fault, SafFault::OpenDenied) {
            return Err("EACCES: SAF provider denied rw descriptor");
        }
        self.trace.push("open_rw");
        if matches!(fault, SafFault::TruncateRefused) {
            return Err("EIO: SAF provider refused ftruncate(0)");
        }
        self.trace.push("ftruncate");
        if matches!(fault, SafFault::WriteIo) {
            return Err("EIO: SAF provider write failed");
        }
        self.trace.push("write");
        if matches!(fault, SafFault::FsyncIo) {
            return Err("EIO: SAF provider fsync failed");
        }
        self.trace.push("fsync");
        self.provider_blobs.insert(uri, new_bytes.to_vec());
        Ok(())
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn pbt_saf_selection_transitions(
        canceled in any::<bool>(),
        has_grant in any::<bool>(),
        seed in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let mut model = SafModel::default();
        let before = model.mappings.clone();
        let out = model.pick(canceled, has_grant, "/files/documents/doc.drawio", "content://saf/1", &seed);
        if canceled || !has_grant {
            prop_assert!(out.is_none());
            prop_assert_eq!(model.mappings, before);
        } else {
            prop_assert_eq!(out.as_deref(), Some("/files/documents/doc.drawio"));
            prop_assert_eq!(model.provider_blobs.get("content://saf/1"), Some(&seed));
        }
    }

    #[test]
    fn pbt_saf_synced_reopen(
        writes in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..256), 1..6),
    ) {
        let mut model = SafModel::default();
        let path = model.pick(false, true, "/files/documents/diagram.drawio", "content://saf/42", b"initial").unwrap();
        let mut last_hash = String::new();
        for payload in &writes {
            model.trace.clear();
            model.sync_write(&path, payload, SafFault::None).unwrap();
            prop_assert!(model.trace.contains(&"ftruncate"));
            prop_assert!(model.trace.contains(&"fsync"));
            last_hash = format!("{:x}", Sha256::digest(payload));
        }
        let reopened = model.provider_blobs.get("content://saf/42").unwrap();
        let reopened_hash = format!("{:x}", Sha256::digest(reopened));
        prop_assert_eq!(reopened_hash, last_hash);
    }

    #[test]
    fn pbt_saf_write_failure_state(
        initial in prop::collection::vec(any::<u8>(), 8..64),
        attempted in prop::collection::vec(any::<u8>(), 1..32),
        stage in 0u8..4,
    ) {
        let fault = match stage {
            0 => SafFault::OpenDenied,
            1 => SafFault::TruncateRefused,
            2 => SafFault::WriteIo,
            _ => SafFault::FsyncIo,
        };
        let mut model = SafModel::default();
        let path = model.pick(false, true, "/files/documents/note.md", "content://saf/7", &initial).unwrap();
        let res = model.sync_write(&path, &attempted, fault);
        prop_assert!(res.is_err());
        // Failed stage must not commit partial/untruncated bytes as the persisted provider state.
        prop_assert_eq!(model.provider_blobs.get("content://saf/7"), Some(&initial));
    }
}

// ---------------------------------------------------------------------------
// 4. bridge-clipboard-shell properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn pbt_clipboard_supported_text(
        text in prop_oneof![
            Just(String::new()),
            "[a-zA-Z0-9 _-]{1,48}",
            Just("Unicode 🦇 مرحبا line1\nline2".to_string()),
        ]
    ) {
        let v = run_js_json(&format!(
            r#"
import {{ createRequire }} from 'node:module';
const require = createRequire(import.meta.url);
const {{ clipboard }} = require('electron');
clipboard.writeText({text:?});
const roundtrip = clipboard.readText();
globalThis.__conformanceResultJson = JSON.stringify({{ roundtrip }});
globalThis.__conformanceDone = true;
"#
        ));
        prop_assert_eq!(v["roundtrip"].as_str(), Some(text.as_str()));
    }

    #[test]
    fn pbt_shell_handoff_policy(
        uri in prop::sample::select(vec![
            ("https://github.com/praveenkumarpranjal/electron2apk", true),
            ("mailto:security@example.com", true),
            ("javascript:alert(1)", false),
            ("file:///data/data/dev.kirowin.voltpad/files/secret", false),
            ("data:text/html,<script>alert(1)</script>", false),
            ("https://user:pass@example.com/", false),
            ("https://appassets.electron2apk.local/index.html", false),
        ])
    ) {
        let (target_uri, should_allow) = uri;
        let v = run_js_json(&format!(
            r#"
import {{ createRequire }} from 'node:module';
const require = createRequire(import.meta.url);
const {{ shell }} = require('electron');
let ok = false;
let code = null;
try {{
  await shell.openExternal({target_uri:?});
  ok = true;
}} catch (e) {{
  code = e.code || 'ERROR';
}}
const openPathMsg = await shell.openPath('/tmp/anything');
globalThis.__conformanceResultJson = JSON.stringify({{ ok, code, openPathMsg }});
globalThis.__conformanceDone = true;
"#
        ));
        prop_assert_eq!(v["ok"].as_bool(), Some(should_allow));
        if !should_allow {
            prop_assert!(matches!(v["code"].as_str(), Some("EACCES" | "EINVAL")));
        }
        prop_assert!(v["openPathMsg"].as_str().unwrap_or("").contains("ENOSYS"));
    }
}

// ---------------------------------------------------------------------------
// 5. CommonJS resolution and UTF-8 decoding regressions (found while repairing the
//    registry reuse test: `require('pkg')` read the package directory as a file and threw
//    EISDIR instead of recording a missing module; `package.json` "main" was ignored).
// ---------------------------------------------------------------------------

#[test]
fn regression_require_resolves_package_main_and_never_reads_directories() {
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path().join("app");
    fs::create_dir_all(app.join("node_modules/withmain/lib")).unwrap();
    fs::create_dir_all(app.join("node_modules/nomain")).unwrap();
    fs::write(
        app.join("node_modules/withmain/package.json"),
        r#"{"name":"withmain","version":"1.0.0","main":"lib/entry"}"#,
    )
    .unwrap();
    fs::write(app.join("node_modules/withmain/lib/entry.js"), "module.exports = { tag: 'main-ok' };").unwrap();
    // A package directory with neither "main" nor index.js: Node throws MODULE_NOT_FOUND;
    // the runtime must record a compatibility gap, not throw EISDIR from reading the directory.
    fs::write(app.join("node_modules/nomain/package.json"), r#"{"name":"nomain","version":"1.0.0"}"#).unwrap();
    fs::write(
        app.join("main.cjs"),
        r#"
const { ipcMain } = require('electron');
const withMain = require('withmain');
let nomainType = 'unset';
try { const m = require('nomain'); nomainType = typeof m; } catch (e) { nomainType = 'threw:' + (e.code || e.message); }
ipcMain.handle('t:result', () => ({ tag: withMain.tag, nomainType }));
"#,
    )
    .unwrap();
    let rep = run_app_session(
        &app,
        "main.cjs",
        &dir.path().join("work"),
        None,
        &Workload {
            settle_ms: 0,
            steps: vec![WorkloadStep { invoke: Some("t:result".into()), ..Default::default() }],
        },
    )
    .unwrap();
    assert!(rep.init_ok, "init failed: {:?}", rep.init_error);
    assert_eq!(rep.steps[0].data["tag"], "main-ok");
    let nomain = rep.steps[0].data["nomainType"].as_str().unwrap_or("");
    assert!(!nomain.contains("EISDIR"), "directory was read as a file: {nomain}");
    rep.gaps.iter().find(|g| g.module == "nomain").expect("missing module must be recorded as a gap");
}

#[test]
fn regression_read_file_utf8_replaces_invalid_sequences_like_node() {
    let v = run_js_json(
        r#"
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
const p = path.join(os.tmpdir(), 'e2a-invalid-utf8.bin');
fs.writeFileSync(p, Buffer.from([0x61, 0xff, 0x62]));
let out;
try { out = { ok: true, text: fs.readFileSync(p, 'utf8') }; } catch (e) { out = { ok: false, code: e.code || e.message }; }
globalThis.__conformanceResultJson = JSON.stringify(out);
globalThis.__conformanceDone = true;
"#,
    );
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["text"], "a\u{fffd}b");
}
