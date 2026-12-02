# IPC Chimera scanner, autopsy, and bloat tasks

- [ ] Prototype parser support and reuse `asar-core` staging. Add scoped traversal and deterministic fixture tests for ESM and CommonJS.
- [ ] Inventory app, BrowserWindow, dialog, clipboard, shell, Menu, Tray, Notification, globalShortcut, protocol, session, screen, and powerMonitor.
- [ ] Inventory fs, fs/promises, path, os, child_process, net, zlib, and crypto. Detect `.node`, `binding.gyp`, and `prebuilds` by package.
- [ ] Collect `ipcMain.handle/on`, `ipcRenderer.invoke/send/on`, `contextBridge.exposeInMainWorld`, and identifiable main-to-renderer sends. Export the typed contract and allow-list.
- [ ] Render text, JSON, and HTML autopsy, and implement bloat byte accounting. Limit replacement hints to keytar → AndroidKeyStore, node-pty → forkpty, and node:sqlite → SQLiteDatabase.
- [ ] Run golden-file tests, verify ordering and arbitrary-byte behavior, and benchmark VoltPad against the requested two-second limit. Compare VoltPad and the pinned Draw.io fixture with inspect and retain the measured outputs.
- [ ] Implement the one-to-one property tests in [the design](design.md) and record verification in [the evidence log](../../../docs/KIRO_USAGE.md).
