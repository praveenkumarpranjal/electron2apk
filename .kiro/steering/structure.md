# Repository structure and phase order

Start with the [repository map](../../docs/KIROWEEN_REPO_MAP.md). Keep steering, specs, hooks, and workspace MCP configuration under the tracked `.kiro/` directory. Put generated build and report artifacts under `dist/`. Keep approval state, approved code, and temporary output from each repair run in its chosen repair workspace. Preserve the repair engine's separate `e2a-repair-*` spec format.

## Review checklist

- [ ] **Phase 1.** Finish kickoff documentation and obtain task-list approval. Register the stdio MCP server. Bring up `scan_app`, `read_logcat`, and `build_apk`. Wire the new-API hook to draft an EARS stub, adapter skeleton, and property test from scanner or gap evidence. Keep draft artifacts outside the approved adapter set. Exercise the tracking and approval path with a benign fixture.
- [ ] **Phase 2.** Implement AST scanning, typed contracts, channel enforcement, offline WebView defaults, `autopsy`, and `bloat`. Add structured golden cases and compare VoltPad and Draw.io to `inspect`. [Scanner tasks](../specs/ast-scanner-autopsy/tasks.md) · [IPC tasks](../specs/bridge-ipc/tasks.md)
- [ ] **Phase 3.** Implement seeded fs and IPC parity, SAF contract checks, the signed-build report integration, and the parity badge. Record any reproduced and minimized bug with its fix and rerun. Record explicitly if the suite found none. [Parity tasks](../specs/parity-pbt/tasks.md)
- [ ] **Phase 4.** Measure the VoltPad device baseline, then implement and verify opt-in menus, shortcuts, long-press, haptics, and Back handling under the WebView budget. [Touch tasks](../specs/touch-layer/tasks.md)
- [ ] **Phase 5.** Build and verify QR shipping and opt-in IPC telemetry and inspection. Demonstrate the transfer and inspector on the target device. [Ship and inspector tasks](../specs/ship-and-inspector/tasks.md)
- [ ] **Phase 6.** Wire the build-failure hook to tool failures and device crashes. Complete the parity CI job, docs, hosted reports, and judges' test. Run the fresh-checkout and target-device verification. Prepare release assets, README evidence, the video, and the Devpost write-up.

At each phase boundary, run `cargo test --workspace --locked`, build VoltPad, install and launch it on Android 15 arm64, and record the observed result. Commit the slice when its gate passes.

## MCP and hook milestones

- Register `crates/electron2apk-mcp` in the workspace MCP config. Start with `scan_app`, `read_logcat(filter, lines, since)`, and `build_apk`. Wire `autopsy_report` after the scanner, `run_parity(seed, cases)` after the parity harness, and `list_gaps` and `install_apk` before the final hook demo. Apply the [Android security steering](android-security.md) to each tool.
- The new-API hook consumes unresolved Electron or Node observations from scanner output or `__e2a_compat_gaps.json`. Deduplicate by API and write an EARS requirement, tagged correctness property, adapter skeleton, and matching property-test draft. Send candidates to the existing repair workflow for verification and approval.
- The build-failure hook handles failures from Cargo, aapt2, d8, apksigner, and ADB installation, plus device crashes. Use bounded process output and relevant, redacted project logcat through MCP. Show the observed failure, its evidence, and a minimal proposed diff without applying it.
