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
}
