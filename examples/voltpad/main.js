import { app, BrowserWindow, Menu, ipcMain, dialog } from 'electron';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { DatabaseSync } from 'node:sqlite';
import keytar from 'keytar';
import pty from 'node-pty';

let mainWindow = null;
let ptyProc = null;
let timerReady = false;

setTimeout(() => {
  timerReady = true;
}, 20);

function notesDir() {
  const dir = path.join(app.getPath('userData'), 'voltpad-notes');
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir);
  }
  return dir;
}

function seedStarterNote() {
  const dir = notesDir();
  const existing = fs.readdirSync(dir);
  if (existing.length === 0) {
    const welcomePath = path.join(dir, 'welcome-android.json');
    const content =
      '# Welcome to VoltPad v0.3 on Android\n\n' +
      'Native TC39 ESM main.js (`"type": "module"`) + `preload.js` + `ipcMain`\n' +
      'compiled into a standalone Android APK by electron2apk.\n\n' +
      '- Engine: Rust + Boa TC39 ESM (Zero Node.js, Zero Chromium)\n' +
      '- Adapters: Android SQLiteDatabase, Android Keystore AES-GCM, Bionic forkpty, Rust flate2 zlib\n' +
      '- Security: Capability-token-gated WebView bridge + origin navigation lock';
    const hash = crypto.createHash('sha256').update(content).digest('hex');
    fs.writeFileSync(
      welcomePath,
      JSON.stringify({
        id: 'welcome-android',
        title: 'Welcome to VoltPad (Rust + WebView)',
        body: content,
        sha256: hash,
        updatedAt: new Date().toISOString(),
      })
    );
  }
}

app.whenReady().then(() => {
  seedStarterNote();

  mainWindow = new BrowserWindow({
    width: 1120,
    height: 760,
    title: 'VoltPad',
    backgroundColor: '#090d16',
    webPreferences: {
      preload: path.join(path.dirname(import.meta.filename), 'preload.js'),
      contextIsolation: true,
    },
  });

  mainWindow.loadFile(path.join(path.dirname(import.meta.filename), 'renderer/index.html'));
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    {
      label: 'Notes',
      submenu: [
        {
          id: 'new-note',
          label: 'New note',
          accelerator: 'CmdOrCtrl+N',
          click: () => mainWindow.webContents.send('ui:command', 'new-note'),
        },
        {
          id: 'export-note',
          label: 'Export note',
          click: () => mainWindow.webContents.send('ui:command', 'export-note'),
        },
      ],
    },
  ]));
  mainWindow.webContents.send('runtime:booted', {
    platform: os.platform(),
    arch: os.arch(),
    release: os.release(),
    metaUrl: import.meta.url,
  });
});

ipcMain.handle('system:telemetry', async () => {
  const rt =
    typeof globalThis.__e2aRuntimeTelemetry === 'function'
      ? globalThis.__e2aRuntimeTelemetry()
      : { engine: 'Desktop Electron', vmRssKb: 0, threads: 0, ipcCount: 0, avgIpcUs: 0, lastIpcUs: 0 };

  return {
    appName: app.getName(),
    appVersion: app.getVersion(),
    platform: os.platform(),
    arch: os.arch(),
    kernelRelease: os.release(),
    cpuCount: os.cpus().length,
    totalMemMb: Math.round(os.totalmem() / (1024 * 1024)),
    freeMemMb: Math.round(os.freemem() / (1024 * 1024)),
    userDataPath: app.getPath('userData'),
    runtime: rt,
  };
});

ipcMain.handle('adapters:selftest', async () => {
  const dbPath = path.join(app.getPath('userData'), 'voltpad.db');
  const db = new DatabaseSync(dbPath);
  db.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)');
  db.prepare('INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)').run('engine', 'electron2apk-v0.4');
  const rows = db.prepare('SELECT k, v FROM kv WHERE k = ?').all('engine');
  db.close();

  await keytar.setPassword('dev.kirowin.voltpad', 'keystore-check', 'aes256-gcm-android');
  const secret = await keytar.getPassword('dev.kirowin.voltpad', 'keystore-check');
  const keySecurityLevel =
    typeof keytar.getSecurityLevel === 'function' ? keytar.getSecurityLevel() : 'UNKNOWN';

  const rawBuf = Buffer.from('electron2apk-zlib-ok', 'utf8');
  const gz = zlib.gzipSync(rawBuf);
  const gunz = zlib.gunzipSync(gz).toString('utf8');

  return {
    esmUrl: import.meta.url,
    sqliteRow: rows[0] || null,
    keytarMatch: secret === 'aes256-gcm-android',
    keySecurityLevel,
    zlibRoundtrip: gunz === 'electron2apk-zlib-ok',
    gzBytes: gz.length,
    realTimerFired: timerReady,
  };
});

ipcMain.handle('notes:importSaf', async () => {
  const res = await dialog.showOpenDialog(mainWindow, {
    title: 'Import Markdown or Text File',
    filters: [{ name: 'Notes', extensions: ['md', 'txt', 'json', 'drawio'] }],
  });
  if (res.canceled || !res.filePaths || res.filePaths.length === 0) {
    return { canceled: true };
  }
  const picked = res.filePaths[0];
  const body = fs.readFileSync(picked, 'utf8');
  const title = path.basename(picked);
  const id = crypto.randomUUID();
  const sha256 = crypto.createHash('sha256').update(body).digest('hex');
  const note = { id, title, body, sha256, updatedAt: new Date().toISOString() };
  fs.writeFileSync(path.join(notesDir(), id + '.json'), JSON.stringify(note));
  return { canceled: false, note, pickedPath: picked };
});

ipcMain.handle('notes:exportSaf', async (_event, payload) => {
  const title = (payload && payload.title ? String(payload.title) : 'voltpad-note')
    .replace(/[^a-zA-Z0-9._-]/g, '_');
  const res = await dialog.showSaveDialog(mainWindow, {
    defaultPath: title + '.md',
    filters: [{ name: 'Markdown', extensions: ['md'] }],
  });
  if (res.canceled || !res.filePath) {
    return { canceled: true };
  }
  fs.writeFileSync(res.filePath, String((payload && payload.body) || ''), 'utf8');
  return { canceled: false, savedPath: res.filePath };
});

ipcMain.handle('notes:list', async () => {
  const dir = notesDir();
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json'));
  const notes = [];
  for (const file of files) {
    try {
      const raw = fs.readFileSync(path.join(dir, file), 'utf8');
      notes.push(JSON.parse(raw));
    } catch (_) {}
  }
  notes.sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)));
  return notes;
});

ipcMain.handle('notes:save', async (_event, payload) => {
  const dir = notesDir();
  const id = payload && payload.id ? String(payload.id) : crypto.randomUUID();
  const title = payload && payload.title ? String(payload.title) : 'Untitled Note';
  const body = payload && payload.body ? String(payload.body) : '';
  const sha256 = crypto.createHash('sha256').update(body).digest('hex');
  const note = {
    id,
    title,
    body,
    sha256,
    updatedAt: new Date().toISOString(),
  };
  fs.writeFileSync(path.join(dir, id + '.json'), JSON.stringify(note));
  return note;
});

ipcMain.handle('notes:delete', async (_event, id) => {
  const safeId = String(id).replace(/[^a-zA-Z0-9_-]/g, '');
  const target = path.join(notesDir(), safeId + '.json');
  if (fs.existsSync(target)) {
    fs.unlinkSync(target);
    return true;
  }
  return false;
});

ipcMain.handle('bench:ipc', async (_event, seq) => {
  return { seq, echo: true };
});

ipcMain.handle('terminal:start', async () => {
  if (ptyProc) {
    return { pid: ptyProc.pid, shell: ptyProc.process };
  }
  ptyProc = pty.spawn('/system/bin/sh', [], {
    cols: 80,
    rows: 20,
    cwd: app.getPath('userData'),
  });
  ptyProc.onData((chunk) => {
    if (mainWindow) {
      mainWindow.webContents.send('terminal:data', chunk);
    }
  });
  ptyProc.onExit((ev) => {
    if (mainWindow) {
      mainWindow.webContents.send('terminal:exit', ev.exitCode);
    }
    ptyProc = null;
  });
  return { pid: ptyProc.pid, shell: ptyProc.process };
});

ipcMain.handle('terminal:write', async (_event, data) => {
  if (ptyProc) {
    ptyProc.write(String(data));
    return true;
  }
  return false;
});

ipcMain.handle('terminal:resize', async (_event, cols, rows) => {
  if (ptyProc) {
    ptyProc.resize(cols, rows);
    return true;
  }
  return false;
});
