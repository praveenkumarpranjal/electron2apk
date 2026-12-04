use e2a_scan::{scan_app, Classification, Kind};
use proptest::prelude::*;
use std::fs;
use std::path::Path;

fn write(root: &Path, name: &str, contents: &str) {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
}

#[test]
fn golden_policy_tracks_esm_cjs_preload_and_dynamic_channels() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("input");
    write(
        &input,
        "package.json",
        r#"{"name":"fixture","type":"module","main":"main.mjs","dependencies":{"keytar":"*","@fixture/addon":"*"}}"#,
    );
    write(
        &input,
        "main.mjs",
        r#"
import { ipcMain as main, BrowserWindow } from 'electron';
import path from 'node:path';
import './local';
const NAME = 'prefs:read';
main.handle(NAME, () => 42);
main.on('prefs:write', () => {});
main.on(process.env.UNKNOWN_CHANNEL, () => {});
main.handle('__e2a:did-finish-load', () => {});
const win = new BrowserWindow({
  webPreferences: { preload: path.join(path.dirname(import.meta.filename), 'preload.cjs') }
});
win.webContents.send('prefs:changed', { value: 42 });
function unrelated(main) { main.handle('shadowed', () => {}); }
// main.handle('comment', () => {});
"#,
    );
    write(
        &input,
        "local.js",
        "export * from './main.mjs'; import fs from 'node:fs/promises'; import net from 'net';",
    );
    write(
        &input,
        "preload.cjs",
        r#"
const { contextBridge, ipcRenderer: renderer } = require('electron');
const { invoke } = renderer;
contextBridge.exposeInMainWorld('prefs', {
  read: () => invoke('prefs:read'),
  write: () => renderer.send('prefs:write', 42),
  listen: (fn) => renderer.on('prefs:changed', fn),
  dynamic: (name) => renderer.invoke(name),
  undeclared: () => invoke('renderer-only')
});
"#,
    );
    write(
        &input,
        "node_modules/keytar/prebuilds/os/keytar.node",
        "fixture",
    );
    write(&input, "node_modules/@fixture/addon/binding.gyp", "{}");
    let staged = asar_core::stage_input(&input, &tmp.path().join("stage")).unwrap();
    let report = scan_app(&staged.app_dir, &staged.manifest).unwrap();
    let contract = serde_json::to_value(&report.ipc).unwrap();
    let golden: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/ipc-policy.json")).unwrap();
    assert_eq!(contract["allowList"], golden);
    assert!(contract["surfaces"][0]["shape"]["fields"]["read"]["type"] == "function");
    assert!(report.preloads.contains("preload.cjs"));
    assert_eq!(report.files.len(), 3);
    assert!(report
        .diagnostics
        .iter()
        .any(|item| item.message.contains("Dynamic IPC channel")));
    assert!(report
        .findings
        .iter()
        .any(|item| item.kind == Kind::NativeAddon
            && item.name == "@fixture/addon"
            && item.classification == Classification::Blocked));
    assert!(report
        .findings
        .iter()
        .any(|item| item.name == "keytar" && item.detail == "AndroidKeyStore"));
    assert!(report
        .findings
        .iter()
        .any(|item| item.kind == Kind::NodeBuiltin && item.name == "fs/promises"));
    assert_eq!(
        report.coverage_percent,
        staged.manifest.compatibility.dependency_coverage_pct
    );
    let second = scan_app(&staged.app_dir, &staged.manifest).unwrap();
    assert_eq!(
        serde_json::to_vec(&report).unwrap(),
        serde_json::to_vec(&second).unwrap()
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn pbt_scan_arbitrary_source_no_panic(bytes in prop_oneof![
        prop::collection::vec(any::<u8>(), 0..1024),
        prop::collection::vec(0u8..128, 0..1024),
    ]) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root, "package.json", r#"{"name":"fixture","main":"main.js"}"#);
        fs::write(root.join("main.js"), bytes).unwrap();
        let manifest = asar_core::analyze_dir(
            root, asar_core::ElectronInputKind::Directory, None, 0, 0
        ).unwrap();
        let report = scan_app(root, &manifest).unwrap();
        prop_assert!(serde_json::to_vec(&report).is_ok());
    }

    #[test]
    fn pbt_scan_bounded_entrypoints(
        depth in 1usize..6,
        has_cycle in any::<bool>(),
        has_unresolved in any::<bool>(),
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root, "package.json", r#"{"name":"graph","main":"m0.js"}"#);
        for i in 0..depth {
            let next = if i + 1 < depth {
                format!("require('./m{}.js');", i + 1)
            } else if has_cycle {
                "require('./m0.js');".to_string()
            } else {
                String::new()
            };
            let dyn_req = if i == 0 && has_unresolved {
                "const p = process.env.DYN; require(p);"
            } else {
                ""
            };
            write(root, &format!("m{i}.js"), &format!("{next}\n{dyn_req}\n"));
        }
        let manifest = asar_core::analyze_dir(
            root, asar_core::ElectronInputKind::Directory, None, 0, 0
        ).unwrap();
        let r1 = scan_app(root, &manifest).unwrap();
        let r2 = scan_app(root, &manifest).unwrap();
        prop_assert_eq!(r1.files.len(), depth);
        prop_assert_eq!(serde_json::to_vec(&r1).unwrap(), serde_json::to_vec(&r2).unwrap());
        if has_unresolved {
            prop_assert!(!r1.diagnostics.is_empty());
        }
    }

    #[test]
    fn pbt_scan_symbol_and_channel_inventory(
        inv_a in "[a-z]{2,8}:[a-z]{2,8}",
        inv_b in "[a-z]{2,8}:[a-z]{2,8}",
        send_c in "[a-z]{2,8}:[a-z]{2,8}",
        has_native in any::<bool>(),
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let deps = if has_native {
            r#"{"@test/native":"1.0.0"}"#
        } else {
            r#"{}"#
        };
        write(
            root,
            "package.json",
            &format!(r#"{{"name":"inv","main":"main.mjs","dependencies":{deps}}}"#),
        );
        write(
            root,
            "main.mjs",
            &format!(
                r#"
import {{ ipcMain as m, BrowserWindow }} from 'electron';
import crypto from 'node:crypto';
m.handle({inv_b:?}, () => crypto.randomUUID());
m.handle({inv_a:?}, () => 1);
m.on({send_c:?}, () => {{}});
const w = new BrowserWindow({{ webPreferences: {{ preload: 'preload.js' }} }});
"#
            ),
        );
        write(
            root,
            "preload.js",
            &format!(
                r#"
const {{ ipcRenderer }} = require('electron');
ipcRenderer.invoke({inv_a:?});
ipcRenderer.invoke({inv_b:?});
ipcRenderer.send({send_c:?});
"#
            ),
        );
        if has_native {
            write(root, "node_modules/@test/native/binding.gyp", "{}");
        }
        let manifest = asar_core::analyze_dir(
            root, asar_core::ElectronInputKind::Directory, None, 0, 0
        ).unwrap();
        let report = scan_app(root, &manifest).unwrap();
        let allow = serde_json::to_value(&report.ipc.allow_list).unwrap();
        let mut expected_inv = vec![inv_a.clone(), inv_b.clone()];
        expected_inv.sort();
        expected_inv.dedup();
        prop_assert_eq!(&allow["invoke"], &serde_json::json!(expected_inv));
        prop_assert_eq!(&allow["send"], &serde_json::json!([send_c]));
        if has_native {
            let blocked = report.findings.iter().any(|f| {
                f.kind == Kind::NativeAddon && f.classification == Classification::Blocked
            });
            prop_assert!(blocked);
        }
    }

    #[test]
    fn pbt_scan_coverage_matches_inspect(
        use_zlib in any::<bool>(),
        use_keytar in any::<bool>(),
        use_native_blocker in any::<bool>(),
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mut deps = Vec::new();
        if use_keytar { deps.push(r#""keytar":"7.9.0""#); }
        if use_native_blocker { deps.push(r#""@unshimmed/native":"1.0.0""#); }
        write(
            root,
            "package.json",
            &format!(r#"{{"name":"cov","main":"main.js","dependencies":{{{}}}}}"#, deps.join(",")),
        );
        let mut body = String::from("const { app, BrowserWindow } = require('electron');\n");
        if use_zlib { body.push_str("const zlib = require('zlib');\n"); }
        if use_keytar { body.push_str("const keytar = require('keytar');\n"); }
        write(root, "main.js", &body);
        if use_native_blocker {
            write(root, "node_modules/@unshimmed/native/addon.node", "ELF");
        }
        let manifest = asar_core::analyze_dir(
            root, asar_core::ElectronInputKind::Directory, None, 0, 0
        ).unwrap();
        let report = scan_app(root, &manifest).unwrap();
        prop_assert_eq!(report.coverage_percent, manifest.compatibility.dependency_coverage_pct);
        if use_native_blocker {
            prop_assert_eq!(report.startup_viability, "BLOCKED");
        }
    }
}
