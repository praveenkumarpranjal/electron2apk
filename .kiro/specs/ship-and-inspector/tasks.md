# QR ship and IPC inspector tasks

- [ ] Add `ship <app>` with `--keystore`, `--touch`, and `--adb`. Reuse persistent or ephemeral signing under `~/.electron2apk/` and protect credentials.
- [ ] Add tokenized LAN serving, terminal and host-page QR codes, SHA-256 and size output, first-download or timeout shutdown, and the sideload and Play Protect note.
- [ ] Implement opt-in ring-buffered IPC logging with ID, channel, direction, payload size, round-trip time, handler time, and result. Keep new telemetry off by default in release.
- [ ] Sample app PSS and Boa heap independently. Build the live inspector over filtered ADB logcat with p50/p95, rate, and memory history.
- [ ] Wire full MCP tool coverage across the phases. Enforce path, confirmation, timeout, output-cap, tag-filter, and redaction policies for build, parity, install, gaps, and diagnostics.
- [ ] Run the QR install and inspector demo on the target device and save the measured evidence.
- [ ] Implement the one-to-one property tests in [the design](design.md) and record verification in [the evidence log](../../../docs/KIRO_USAGE.md).
