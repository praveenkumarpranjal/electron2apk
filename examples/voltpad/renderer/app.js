let activeNoteId = null;

async function refreshTelemetry() {
  const t = await window.voltpad.getTelemetry();
  const rt = window.voltpad.getNativeTelemetry() || t.runtime;

  const rssMb = rt && rt.vmRssKb ? (rt.vmRssKb / 1024).toFixed(1) : '--';
  document.getElementById('m-rss').textContent = rssMb + ' MB';
  document.getElementById('m-ipc').textContent = (rt.avgIpcUs || 0) + ' µs';
  document.getElementById('m-ipc-count').textContent =
    (rt.ipcCount || 0) + ' calls · last ' + (rt.lastIpcUs || 0) + ' µs';
  document.getElementById('m-arch').textContent = t.platform + ' / ' + t.arch;
  document.getElementById('m-kernel').textContent = 'Kernel ' + t.kernelRelease;
  document.getElementById('m-mem').textContent =
    t.freeMemMb + ' / ' + t.totalMemMb + ' MB';
  document.getElementById('m-cpus').textContent = t.cpuCount + ' ARM64 cores';
}

function selectNote(note) {
  activeNoteId = note.id;
  document.getElementById('note-title').value = note.title;
  document.getElementById('note-body').value = note.body;
  document.getElementById('note-hash').textContent =
    'SHA-256: ' + String(note.sha256 || '').slice(0, 16) + '...';
}

async function refreshNotes() {
  const notes = await window.voltpad.listNotes();
  const list = document.getElementById('notes-list');
  list.innerHTML = '';

  if (notes.length > 0 && !activeNoteId) {
    selectNote(notes[0]);
  }

  for (const n of notes) {
    const row = document.createElement('div');
    row.className = 'note-item';

    const info = document.createElement('div');
    info.style.flex = '1';
    info.style.cursor = 'pointer';
    info.onclick = () => selectNote(n);

    const title = document.createElement('div');
    title.className = 'note-item-title';
    title.textContent = n.title;

    const meta = document.createElement('div');
    meta.className = 'note-item-meta';
    meta.textContent = 'sha256:' + String(n.sha256 || '').slice(0, 12) + ' · ' + n.body.length + ' chars';

    info.appendChild(title);
    info.appendChild(meta);

    const delBtn = document.createElement('button');
    delBtn.className = 'btn btn-danger';
    delBtn.textContent = 'Delete';
    delBtn.onclick = async () => {
      await window.voltpad.deleteNote(n.id);
      if (activeNoteId === n.id) {
        activeNoteId = null;
        document.getElementById('note-title').value = '';
        document.getElementById('note-body').value = '';
      }
      await refreshNotes();
    };

    row.appendChild(info);
    row.appendChild(delBtn);
    list.appendChild(row);
  }
}

document.getElementById('btn-new').onclick = () => {
  activeNoteId = null;
  document.getElementById('note-title').value = '';
  document.getElementById('note-body').value = '';
  document.getElementById('note-hash').textContent = 'SHA-256: (unsaved)';
};

document.getElementById('btn-save').onclick = async () => {
  const title = document.getElementById('note-title').value.trim() || 'Quick Note';
  const body = document.getElementById('note-body').value;
  const saved = await window.voltpad.saveNote({ id: activeNoteId, title, body });
  selectNote(saved);
  await refreshNotes();
  await refreshTelemetry();
};

document.getElementById('btn-refresh').onclick = refreshTelemetry;

async function runSelfTest() {
  const out = document.getElementById('bench-out');
  try {
    const res = await window.voltpad.runAdaptersSelfTest();
    const tp = window.voltpad.getTransportInfo();
    out.textContent =
      'IPC:' + tp.transport + '(jsIf:' + tp.jsInterfaceExposed + ')' +
      ' | SQLite:' + (res.sqliteRow && res.sqliteRow.v) +
      ' | Keystore:' + res.keytarMatch + '(' + res.keySecurityLevel + ')' +
      ' | zlib:' + res.zlibRoundtrip +
      ' | timer:' + res.realTimerFired;
  } catch (e) {
    out.textContent = 'Self-test error: ' + e.message;
  }
}

document.getElementById('btn-import-saf').onclick = async () => {
  const out = document.getElementById('bench-out');
  const res = await window.voltpad.importNoteSaf();
  if (!res.canceled && res.note) {
    selectNote(res.note);
    await refreshNotes();
    out.textContent = 'SAF imported: ' + res.pickedPath;
  } else {
    out.textContent = 'SAF import canceled';
  }
};

document.getElementById('btn-export-saf').onclick = async () => {
  const out = document.getElementById('bench-out');
  const title = document.getElementById('note-title').value.trim() || 'voltpad-note';
  const body = document.getElementById('note-body').value;
  const res = await window.voltpad.exportNoteSaf({ title, body });
  if (!res.canceled) {
    out.textContent = 'SAF exported: ' + res.savedPath;
  } else {
    out.textContent = 'SAF export canceled';
  }
};

document.getElementById('btn-selftest').onclick = runSelfTest;

document.getElementById('btn-bench').onclick = async () => {
  const out = document.getElementById('bench-out');
  out.textContent = 'Running 100 IPC round-trips...';
  const t0 = performance.now();
  for (let i = 0; i < 100; i++) {
    await window.voltpad.benchPing(i);
  }
  const dt = performance.now() - t0;
  const perCall = (dt / 100).toFixed(2);
  out.textContent =
    '100 IPC round-trips completed in ' + dt.toFixed(1) + ' ms (' + perCall + ' ms/call avg)';
  await refreshTelemetry();
};

window.voltpad.onCommand((command) => {
  const buttons = { 'new-note': 'btn-new', 'export-note': 'btn-export-saf' };
  if (Object.prototype.hasOwnProperty.call(buttons, command)) {
    document.getElementById(buttons[command]).click();
  }
});

window.voltpad.onBooted((info) => {
  document.getElementById('engine-pill').textContent =
    'RUST + BOA · ' + String(info.arch || 'arm64').toUpperCase();
});

window.voltpad.onTerminalData((chunk) => {
  const pre = document.getElementById('term-out');
  // Strip basic ANSI escape CSI sequences for crisp display inside <pre>
  const clean = String(chunk).replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '');
  pre.textContent += clean;
  if (pre.textContent.length > 6000) {
    pre.textContent = pre.textContent.slice(-5000);
  }
  pre.scrollTop = pre.scrollHeight;
});

async function runTermCmd(cmd) {
  if (!cmd) return;
  await window.voltpad.writeTerminal(cmd + '\n');
}

document.getElementById('btn-term-send').onclick = async () => {
  const input = document.getElementById('term-cmd');
  const cmd = input.value.trim();
  input.value = '';
  await runTermCmd(cmd);
};

document.getElementById('term-cmd').addEventListener('keydown', async (e) => {
  if (e.key === 'Enter') {
    const cmd = e.target.value.trim();
    e.target.value = '';
    await runTermCmd(cmd);
  }
});

document.querySelectorAll('.chip').forEach((btn) => {
  btn.onclick = () => runTermCmd(btn.getAttribute('data-cmd'));
});

window.addEventListener('DOMContentLoaded', async () => {
  await refreshNotes();
  await runSelfTest();
  try {
    const ptyInfo = await window.voltpad.startTerminal();
    document.getElementById('pty-status').textContent =
      'PTY PID ' + ptyInfo.pid + ' · ' + ptyInfo.shell;
    await runTermCmd('uname -a && id');
  } catch (e) {
    document.getElementById('pty-status').textContent = 'PTY error: ' + e.message;
  }
  await refreshTelemetry();
});
