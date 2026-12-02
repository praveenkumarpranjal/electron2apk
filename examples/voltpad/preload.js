const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('voltpad', {
  getTelemetry: () => ipcRenderer.invoke('system:telemetry'),
  listNotes: () => ipcRenderer.invoke('notes:list'),
  saveNote: (note) => ipcRenderer.invoke('notes:save', note),
  deleteNote: (id) => ipcRenderer.invoke('notes:delete', id),
  importNoteSaf: () => ipcRenderer.invoke('notes:importSaf'),
  exportNoteSaf: (note) => ipcRenderer.invoke('notes:exportSaf', note),
  benchPing: (seq) => ipcRenderer.invoke('bench:ipc', seq),
  runAdaptersSelfTest: () => ipcRenderer.invoke('adapters:selftest'),
  startTerminal: () => ipcRenderer.invoke('terminal:start'),
  writeTerminal: (data) => ipcRenderer.invoke('terminal:write', data),
  resizeTerminal: (cols, rows) => ipcRenderer.invoke('terminal:resize', cols, rows),
  onTerminalData: (cb) => ipcRenderer.on('terminal:data', (_evt, data) => cb(data)),
  onBooted: (cb) => ipcRenderer.on('runtime:booted', (_evt, data) => cb(data)),
  onCommand: (cb) => ipcRenderer.on('ui:command', (_evt, command) => cb(command)),
  getNativeTelemetry: () =>
    window.__electron2apk ? window.__electron2apk.getTelemetry() : null,
  getTransportInfo: () =>
    window.__electron2apk
      ? {
          transport: window.__electron2apk.transport,
          jsInterfaceExposed: window.__electron2apk.hasJavascriptInterface(),
        }
      : { transport: 'Desktop', jsInterfaceExposed: false },
});
