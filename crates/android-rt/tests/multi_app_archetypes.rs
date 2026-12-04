use electron2apk_rt::session::{run_app_session, Workload, WorkloadStep};
use serde_json::json;
use std::fs;
use tempfile::tempdir;

#[test]
fn boots_and_exercises_five_electron_app_archetypes() {
    let root = tempdir().unwrap();

    // 1. CJS Desktop Notes App (single-instance lock, Menu, loadURL(file://...), electron-store)
    {
        let app = root.path().join("notes-cjs");
        let work = root.path().join("work-notes");
        fs::create_dir_all(app.join("renderer")).unwrap();
        fs::write(app.join("package.json"), r#"{"name":"notes-cjs","main":"main.js"}"#).unwrap();
        fs::write(app.join("renderer/index.html"), "<h1>Notes</h1>").unwrap();
        fs::write(
            app.join("main.js"),
            r#"
const { app, BrowserWindow, Menu, ipcMain } = require('electron');
const path = require('path');
const Store = require('electron-store');
const fs = require('fs');

if (!app.requestSingleInstanceLock()) app.quit();
let readyToShow = false;
const store = new Store({ name: 'notes-prefs' });
store.set('theme', 'dark');

app.whenReady().then(() => {
  Menu.setApplicationMenu(Menu.buildFromTemplate([{ label: 'File', submenu: [{ label: 'Save' }] }]));
  const win = new BrowserWindow({ width: 900, height: 600, title: 'Notes' });
  win.once('ready-to-show', () => { readyToShow = true; });
  win.loadURL('file://' + path.join(__dirname, 'renderer', 'index.html'));
});

ipcMain.handle('notes:check', () => {
  const f = path.join(app.getPath('userData'), 'note.md');
  fs.writeFileSync(f, '# Hello');
  return {
    theme: store.get('theme'),
    note: fs.readFileSync(f, 'utf8'),
    readyToShow,
  };
});
"#,
        )
        .unwrap();

        let rep = run_app_session(
            &app,
            "main.js",
            &work,
            None,
            &Workload {
                settle_ms: 80,
                steps: vec![WorkloadStep {
                    invoke: Some("notes:check".into()),
                    ..Default::default()
                }],
            },
        )
        .unwrap();
        assert!(rep.init_ok, "notes-cjs init failed: {:?}", rep.init_error);
        assert_eq!(rep.entry_html, "renderer/index.html");
        assert!(rep.steps[0].ok, "notes:check failed: {:?}", rep.steps[0].error);
        assert_eq!(rep.steps[0].data["theme"], "dark");
        assert_eq!(rep.steps[0].data["note"], "# Hello");
        assert_eq!(rep.steps[0].data["readyToShow"], true);
    }

    // 2. ESM Diagramming App (protocol, zlib, ipcMain.on + event.reply)
    {
        let app = root.path().join("diagram-esm");
        let work = root.path().join("work-diagram");
        fs::create_dir_all(&app).unwrap();
        fs::write(
            app.join("package.json"),
            r#"{"name":"diagram-esm","type":"module","main":"main.mjs"}"#,
        )
        .unwrap();
        fs::write(
            app.join("main.mjs"),
            r#"
import { app, BrowserWindow, protocol, ipcMain } from 'electron';
import zlib from 'node:zlib';

protocol.registerSchemesAsPrivileged([{ scheme: 'app', privileges: { standard: true } }]);
app.whenReady().then(() => {
  const win = new BrowserWindow({ width: 1200, height: 800, title: 'Diagram' });
  win.loadFile('index.html');
});

let lastDiagram = null;
ipcMain.on('diagram:compress', (event, xml) => {
  const gz = zlib.gzipSync(Buffer.from(String(xml), 'utf8')).toString('base64');
  const restored = zlib.gunzipSync(Buffer.from(gz, 'base64')).toString('utf8');
  lastDiagram = { bytes: gz.length, restored };
  event.reply('diagram:compressed', lastDiagram);
});
ipcMain.handle('diagram:last', () => lastDiagram);
"#,
        )
        .unwrap();

        let rep = run_app_session(
            &app,
            "main.mjs",
            &work,
            None,
            &Workload {
                settle_ms: 50,
                steps: vec![
                    WorkloadStep {
                        send: Some("diagram:compress".into()),
                        args: vec![json!("<mxfile/>")],
                        ..Default::default()
                    },
                    WorkloadStep {
                        wait_ms: Some(30),
                        ..Default::default()
                    },
                    WorkloadStep {
                        invoke: Some("diagram:last".into()),
                        ..Default::default()
                    },
                ],
            },
        )
        .unwrap();
        assert!(rep.init_ok, "diagram-esm init failed: {:?}", rep.init_error);
        assert_eq!(rep.steps[1].data["restored"], "<mxfile/>");
    }

    // 3. Bundled Productivity App (safeStorage, nativeTheme, clipboard)
    {
        let app = root.path().join("prod-cjs");
        let work = root.path().join("work-prod");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("package.json"), r#"{"name":"prod-cjs","main":"main.js"}"#).unwrap();
        fs::write(
            app.join("main.js"),
            r#"
const { app, BrowserWindow, safeStorage, nativeTheme, clipboard, ipcMain } = require('electron');
app.whenReady().then(() => {
  const win = new BrowserWindow({ title: 'Prod' });
  win.loadFile('app.html');
});
ipcMain.handle('prod:probe', () => {
  const enc = safeStorage.encryptString('token-123');
  const dec = safeStorage.decryptString(enc);
  clipboard.writeText('copied');
  return { dec, dark: nativeTheme.shouldUseDarkColors, clip: clipboard.readText() };
});
"#,
        )
        .unwrap();

        let rep = run_app_session(
            &app,
            "main.js",
            &work,
            None,
            &Workload {
                settle_ms: 50,
                steps: vec![WorkloadStep {
                    invoke: Some("prod:probe".into()),
                    ..Default::default()
                }],
            },
        )
        .unwrap();
        assert!(rep.init_ok);
        assert_eq!(rep.steps[0].data["dec"], "token-123");
        assert_eq!(rep.steps[0].data["dark"], true);
        assert_eq!(rep.steps[0].data["clip"], "copied");
    }

    // 4. Developer Tool App (node-pty, node:sqlite, keytar)
    {
        let app = root.path().join("devtool");
        let work = root.path().join("work-devtool");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("package.json"), r#"{"name":"devtool","main":"main.js"}"#).unwrap();
        fs::write(
            app.join("main.js"),
            r#"
const { app, ipcMain } = require('electron');
const { DatabaseSync } = require('node:sqlite');
const keytar = require('keytar');
const pty = require('node-pty');

ipcMain.handle('dev:check', async () => {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE kv (k TEXT, v TEXT)');
  db.prepare('INSERT INTO kv VALUES (?, ?)').run('a', '1');
  const rows = db.prepare('SELECT * FROM kv').all();
  await keytar.setPassword('devtool', 'acct', 'pw');
  const pw = await keytar.getPassword('devtool', 'acct');
  let pidOk = false;
  let ptyError = null;
  try {
    const term = pty.spawn('/bin/sh', ['-c', 'echo pty-ok'], {});
    return { rows: rows.length, pw, pidOk: typeof term.pid === 'number', ptyError: null };
  } catch (e) {
    return { rows: rows.length, pw, pidOk, ptyError: String(e && e.message || e) };
  }
});
"#,
        )
        .unwrap();

        let rep = run_app_session(
            &app,
            "main.js",
            &work,
            None,
            &Workload {
                settle_ms: 50,
                steps: vec![WorkloadStep {
                    invoke: Some("dev:check".into()),
                    ..Default::default()
                }],
            },
        )
        .unwrap();
        assert!(rep.init_ok);
        assert!(rep.steps[0].ok, "dev:check failed: {:?}", rep.steps[0].error);
        assert_eq!(rep.steps[0].data["rows"], 1);
        assert_eq!(rep.steps[0].data["pw"], "pw");
        if cfg!(unix) {
            assert_eq!(rep.steps[0].data["pidOk"], true);
        } else {
            let err = rep.steps[0].data["ptyError"].as_str().unwrap_or("");
            assert!(
                err.contains("PTY adapter requires Android or a Unix host"),
                "unexpected Windows PTY error: {err}"
            );
        }
    }

    // 5. Unsupported Native Addon App (verifies graceful gap recording without crash)
    {
        let app = root.path().join("unsupported-app");
        let work = root.path().join("work-unsupported");
        fs::create_dir_all(&app).unwrap();
        fs::write(
            app.join("package.json"),
            r#"{"name":"unsupported-app","main":"main.js"}"#,
        )
        .unwrap();
        fs::write(
            app.join("main.js"),
            r#"
const { app, BrowserWindow } = require('electron');
const hw = require('custom-usb-dongle');
hw.openDevice('vid_1234');
app.whenReady().then(() => {
  const win = new BrowserWindow({ title: 'Fallback' });
  win.loadFile('index.html');
});
"#,
        )
        .unwrap();

        let rep = run_app_session(&app, "main.js", &work, None, &Workload::default()).unwrap();
        assert!(rep.init_ok);
        assert!(
            rep.gaps.iter().any(|g| g.module == "custom-usb-dongle" && g.symbol.contains("openDevice")),
            "expected recorded gap for custom-usb-dongle, got {:?}",
            rep.gaps
        );
    }
}
