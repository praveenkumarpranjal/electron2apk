# Opt-in touch layer tasks

- [ ] Measure the VoltPad baseline and record the limits in WebView steering before implementation.
  - 2026-12-04: emulator baseline measured and provisional limits recorded in [webview-budget.md](../../steering/webview-budget.md). Physical-device run still open.
- [ ] Add opt-in feature flags, shadow-DOM UI, and menu serialization for `buildFromTemplate`, `setApplicationMenu`, and `popup`.
- [ ] Add the swipeable command pill, accelerator parser, and permitted command dispatch.
- [ ] Add long-press, allow-listed `e2a.haptic`, and Back priority for `[role=dialog]`, `[aria-modal=true]`, and `<dialog open>`, history, and exit.
- [ ] Compare VoltPad and an app with its own mobile styles. Measure injected bytes, long tasks, and PSS on-device. Treat the desktop and touch preview with labeled mock/recorded IPC as stretch.
  - 2026-12-04: VoltPad measured on the emulator (bytes, long frames, PSS) and every control exercised with real input; see [the evidence log](../../../docs/KIRO_USAGE.md#emulator-run-same-day). Open: the overlay exceeds the injected-bytes budget, double haptic on long-press, no comparison app with its own mobile styles yet, physical device.
- [ ] Implement the one-to-one property tests in [the design](design.md) and record verification in [the evidence log](../../../docs/KIRO_USAGE.md).
