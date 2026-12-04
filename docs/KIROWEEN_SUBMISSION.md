# Kiroween 2026 Submission: `electron2apk`

- **Project name:** `electron2apk`
- **Category:** Frankenstein
- **Team:** `praveenkumarpranjal`, `kaushikkr-dev092005`
- **Built with:** `rust`, `boa`, `android`, `webview`, `electron`, `mcp`, `kiro`
- **Repository:** https://github.com/praveenkumarpranjal/electron2apk
- **Release (`v0.5.0`):** https://github.com/praveenkumarpranjal/electron2apk/releases/tag/v0.5.0

---

## Part 1: Devpost Story

### Inspiration

Desktop Electron applications routinely ship ~180 MB of Chromium and ~80 MB of Node.js/V8 just to run a few thousand lines of JavaScript and HTML. When moving those apps to Android, existing approaches either rewrite the app from scratch or bundle heavy Linux containers. We wanted to see if a desktop Electron app could run natively on Android `arm64-v8a` with **zero** bundled Chromium and **zero** bundled Node.js—stitching together a Rust runtime, an embedded ES2023 engine, the device's own System WebView, and a zero-Gradle APK compiler.

### What it does

`electron2apk` takes a desktop Electron bundle (`.asar`, `.dmg`, `.zip`, `.app`, or unpacked directory) and compiles it into a signed, 16 KiB-aligned Android `arm64-v8a` APK in ~1.5–2 seconds (without Gradle):

- **Diagnoses compatibility (`inspect`, `autopsy`, `bloat`):** Uses an Oxc AST scanner to inventory Electron/Node APIs, native addon markers, preload diagnostics, and typed IPC channels (`invoke`, `send`, `receive`).
- **Executes Electron main-process JS without Node.js (`android-rt`):** Runs CommonJS and ESM in Rust + Boa (`libelectron2apk_rt.so`, `4.22 MB`), backed by Android adapters for `forkpty`, `SQLiteDatabase`, `AndroidKeyStore` (`KeyInfo.getSecurityLevel()`), `zlib`, and Android's Storage Access Framework (`dialog.showOpenDialog` / `showSaveDialog`).
- **Isolates Renderer ↔ Main IPC:** Eliminates `@JavascriptInterface` (`addJavascriptInterface`) completely and routes all IPC over `WebView.createWebMessageChannel()` with origin restriction (`https://appassets.electron2apk.local`), a per-launch handshake secret, strict CSP headers, and directional channel allow-lists.
- **Verifies parity (`conformance`, `parity`, `mirror`):** Runs the same test vectors and workflows against host Node.js and Rust + Boa (`46/46`, `100.0%` in [conformance/REPORT.md](../conformance/REPORT.md), plus seeded `proptest` parity and Ghost Mirror state comparison).
- **Repairs and attests (`repair`, `registry`, `passport`, `ship`, `inspector`):** Captures missing API gaps, synthesizes and differentially tests adapters with an explicit approval gate, publishes signed adapters to the Lazarus Registry (Ed25519 + Argon2id/ChaCha20-Poly1305 key encryption), generates TrustDNA passports (CycloneDX 1.5 SBOM + in-toto Statement), and ships APKs over LAN via QR code (`ship`) with an opt-in live IPC/heap inspector.

### How we built it

The workspace is structured into five Rust crates:

- `crates/asar-core`: ASAR packing/inspection, dependency coverage scoring, and staging.
- `crates/e2a-scan`: Oxc-based AST scanner, IPC channel extraction, and offline HTML autopsy reports.
- `crates/android-rt`: `cdylib`/`rlib` Rust + Boa ES2023 runtime, scope-attributed Boa heap allocator, Node/Electron shims, JNI bridges, and opt-in touch overlay.
- `crates/electron2apk-cli`: Zero-Gradle APK compiler (`aapt2`, `javac`, `d8`, `zipalign`, `apksigner`), differential conformance/parity runners, Lazarus repair/registry, TrustDNA passport, Ghost Mirror, `convert` pipeline, LAN QR `ship`, and `inspector`.
- `crates/electron2apk-mcp`: Stdio MCP server exposing `scan_app`, `autopsy_report`, `read_logcat`, `build_apk`, `install_apk`, `run_parity`, `list_gaps`, `registry_search`, `registry_verify`, and `passport_verify`.

### Challenges we ran into

- **Strict WebView security vs. Electron preload:** Replacing `@JavascriptInterface` required coordinating a `WebView.createWebMessageChannel()` handshake with `ev.source === null`, a per-launch secret, and strict CSP headers, tested under Node's real `MessageChannel` in `templates::tests::pbt_webmessage_preload_bridge`.
- **macOS/Windows socket inheritance in `ship`:** On the Android 15 emulator, LAN APK transfers were truncated at 319–515 KB of 4.47 MB because accepted sockets inherited the listener's non-blocking `WouldBlock` mode. Fixing it and adding `ship_delivers_large_apk_to_late_slow_client` (8 MiB, late slow reader) resolved the truncation.
- **MCP `read_logcat` redaction bypass:** Testing a deliberate `main.js` startup crash on the emulator revealed that `read_logcat` filtered raw lines *before* redaction, allowing a client to probe redacted text. Filtering *after* redaction and adding `logcat_filter_cannot_probe_redacted_text` closed the leak.
- **Touch overlay vs. WebView budget:** Measured on the Android 15 emulator, the opt-in touch overlay stays within the PSS RAM and long-task ceilings, but its `7,771`-byte injected script exceeds the `5,877`-byte bridge budget and its fixed pill covers VoltPad's Run button—both are documented honestly in [webview-budget.md](../.kiro/steering/webview-budget.md) and [KIRO_USAGE.md](KIRO_USAGE.md).

### Accomplishments that we're proud of

- **Zero-Gradle APK compilation in ~1.5–2 seconds** producing signed, 16 KiB-aligned `arm64-v8a` APKs (`4.27 MB` for VoltPad).
- **46/46 (100.0%) differential conformance** between Node.js and Rust + Boa, plus 6 seeded `proptest` parity properties (24 generated cases + 16 MiB boundary case, 0 differences).
- **Real bugs caught by tests and emulator runs:** `require()` directory-as-file `EISDIR` bug, strict UTF-8 `readFileSync` divergence from Node's `U+FFFD` replacement, `ship` socket truncation, MCP `read_logcat` redaction bypass, and silent-pass timeout handling in `pbt_webmessage_preload_bridge`.

### What we learned

- Property-based testing (`proptest`) and differential execution against Node.js catch subtle compatibility bugs that example-based tests miss—provided the test harness itself cannot silently pass on timeouts.
- Emulator testing is essential for catching host-specific OS behavior (like non-blocking socket inheritance) and WebView timing/budget constraints, while still keeping physical-device verification distinct.

### What's next

- Physical-device verification on Android 15 `arm64` (iQOO `I2301`) for the touch layer, QR camera scan, and inspector.
- Addressing the documented emulator findings: moving the touch pill into the safe area, shrinking the overlay below the `5,877`-byte budget, removing the duplicate long-press haptic, scoping `user-select: none`, and rendering a visible error page when `main.js` throws at startup.
- Completing the remaining designed-but-unstarted Lazarus modules (`Morph UI`, `Quantum Handoff`, `FrankenBridge`, `Adaptive Runtime`, `Lazarus Studio`, and Ghost Mirror's Android-device target).

---

## Part 2: How We Used Kiro

All Kiro artifacts are tracked in [`.kiro/`](../.kiro/) and every claim below is backed by files in the repository and recorded runs in [docs/KIRO_USAGE.md](KIRO_USAGE.md).

### Spec-Driven Development (10 Specs)

We organized the feature set into 10 EARS specs under [`.kiro/specs/`](../.kiro/specs/), each with `requirements.md`, `design.md` (with requirement-to-property mappings), and `tasks.md`:

- [ast-scanner-autopsy](../.kiro/specs/ast-scanner-autopsy/) · [bridge-clipboard-shell](../.kiro/specs/bridge-clipboard-shell/) · [bridge-dialog](../.kiro/specs/bridge-dialog/) · [bridge-fs](../.kiro/specs/bridge-fs/) · [bridge-ipc](../.kiro/specs/bridge-ipc/) · [lazarus-registry](../.kiro/specs/lazarus-registry/) · [parity-pbt](../.kiro/specs/parity-pbt/) · [ship-and-inspector](../.kiro/specs/ship-and-inspector/) · [touch-layer](../.kiro/specs/touch-layer/) · [trustdna](../.kiro/specs/trustdna/)

**Worked examples (`lazarus-registry` and `trustdna`):**
- In [`lazarus-registry/tasks.md`](../.kiro/specs/lazarus-registry/tasks.md), tasks 1–10 (manifest model, Ed25519 signing, content-addressed store, publish/verify/resolve, reuse inside `repair run`, revoke/rollback/quarantine, local sync, and CLI) are ticked (`[x]`) with matching unit/integration tests, while tasks 11–15 remain unticked (`[ ]`).
- In [`trustdna/tasks.md`](../.kiro/specs/trustdna/tasks.md), tasks 1–7 (APK reader, canonical signing, evidence categories, text/Markdown/HTML/CycloneDX 1.5 renderers, CLI, tampering tests, and real-APK demonstration) are ticked (`[x]`), while follow-ups 8–15 remain unticked in that spec file (some later implemented in the macOS continuation session and noted in [LAZARUS_PROGRESS.md](LAZARUS_PROGRESS.md)).
- Other spec `tasks.md` files retain unticked boxes where physical-device verification or remaining work is still pending, in accordance with our honesty steering rules.

### Steering Docs (6 Files)

Six steering files in [`.kiro/steering/`](../.kiro/steering/) constrained every implementation and documentation decision:

1. [`product.md`](../.kiro/steering/product.md): Keeps `inspect`, `conformance`, `repair`, SAF dialogs, and `--specialize` working, preserves the zero-Gradle path, and assigns the submission to the Frankenstein category.
2. [`tech.md`](../.kiro/steering/tech.md): Enforces Rust host tooling, Boa in `android-rt`, origin-restricted `WebMessageChannel`, seeded `proptest` parity vectors, Oxc AST scanning, and stdio MCP transport.
3. [`structure.md`](../.kiro/steering/structure.md): Maps the 6-phase review checklist, `.kiro/` layout, `dist/` artifacts, and MCP/hook milestones.
4. [`android-security.md`](../.kiro/steering/android-security.md): Requires `WebMessageChannel` + strict CSP, zero `@JavascriptInterface`, path canonicalization, offline runtime defaults, and redaction in MCP/logcat outputs.
5. [`honesty.md`](../.kiro/steering/honesty.md):
   > "Source every numeric claim in reports, the UI, and the README from an actual measured run. Keep the command, input fingerprint, host and device details, and artifact path with the value."
   > "Record actual use of specs, steering, hooks, MCP, and PBT in KIRO_USAGE.md. Only cite Kiro runs with recorded Kiro evidence."
6. [`webview-budget.md`](../.kiro/steering/webview-budget.md): Defines the 3 WebView budgets measured on the Android 15 `arm64` emulator (`sdk_gphone64_arm64`, WebView `124.0.6367.219`):
   - **Injected JavaScript:** Limit `<= 5,877` bytes (generated bridge in touch-off build); measured touch-on overlay `7,771` bytes (**over budget**, reported openly).
   - **Long tasks:** `0` overlay-attributed long tasks; per-scenario counts within touch-off envelope (`cold 1, idle 0, edit 0, IPC bench 0–1`).
   - **RAM (app + renderer PSS):** Ceilings `124,910 KB` (cold), `132,984 KB` (warm idle), `135,429 KB` (note edit), `137,029 KB` (IPC bench); touch-on maxima stayed within (`123,383 / 128,788 / 134,525 / 136,647 KB`). Boa heap reported separately (`2.61–2.64 MB` via `boa-scope-attributed-allocator`).

### Agent Hooks (3 Files)

Three hook definitions live under [`.kiro/hooks/`](../.kiro/hooks/):

1. [`build-failure.json`](../.kiro/hooks/build-failure.json): `PostToolUse` hook matching Cargo, `aapt2`, `javac`, `d8`, `zipalign`, `apksigner`, ADB, and MCP build/install/logcat failures. As recorded in [KIRO_USAGE.md](KIRO_USAGE.md), during the Kiro CLI Lazarus session it fired after every shell call and acted on **four real Cargo failures** (a missing `mod` declaration with exit 101, two failing passport tests, and an MCP executable locked by Kiro's own running server on Windows), proposing a minimal diff and verification command while leaving the working tree untouched until approved.
2. [`new-api-detected.json`](../.kiro/hooks/new-api-detected.json): `PostToolUse` on `mcp_electron2apk_scan_app` / `mcp_electron2apk_list_gaps` and `PostFileSave` on `__e2a_compat_gaps.json`, drafting `.kiro/specs/e2a-repair-<slug>/` (`requirements.md`, `design.md`, `tasks.md`, `adapter.js`, and property-test draft) outside the approved adapter set.
3. [`lazarus-registry-passport.json`](../.kiro/hooks/lazarus-registry-passport.json): Four propose-only hooks (propose `registry publish` after `repair approve`, propose `passport generate/verify` after `build`, propose `repair verify` after `adapter.js` edit, propose `cargo test` + `conformance` + `parity` after `android-rt/src/*.rs` edit). Validated as loading and firing in the Kiro CLI session (producing no output when trigger conditions were not met).

### MCP (`electron2apk-mcp`)

[`.kiro/settings/mcp.json`](../.kiro/settings/mcp.json) registers the stdio MCP server `crates/electron2apk-mcp` (`cargo run --quiet --locked -p electron2apk-mcp --`), exposing `scan_app`, `autopsy_report`, `read_logcat`, `build_apk`, `install_apk`, `run_parity`, `list_gaps`, `registry_search`, `registry_verify`, and `passport_verify`.

- **Lazarus session:** `registry_search`, `registry_verify`, and `passport_verify` were exercised over stdio JSON-RPC covering valid use, a tampered APK, a flag-shaped argument, a `..` path, and a non-registry directory.
- **Concrete bug found via MCP on the Android 15 emulator:** A fixture whose `main.js` throws was built and installed via MCP `build_apk` and `install_apk` (with `confirm: true`; without it, `install_apk` refused). Calling `read_logcat` surfaced `Electron2ApkRt: main-process startup error` and exposed a redaction bypass where `filter` matched raw lines before redaction (`"fixture: deliberate"` returned 2 records while `"fixture: deliberatX"` returned 0). Moving the filter after redaction and adding `logcat_filter_cannot_probe_redacted_text` fixed the bypass and was re-verified on the emulator.

### Vibe Coding & Session Scope

Per [docs/KIRO_USAGE.md](KIRO_USAGE.md) and [honesty.md](../.kiro/steering/honesty.md), only the recorded Kiro CLI Lazarus Engine session (specs for `lazarus-registry` and `trustdna`, `build-failure` hook responses, `lazarus-registry-passport` hook validation, and `electron2apk-mcp` stdio calls) is cited as Kiro session evidence. Subsequent macOS continuation work (emulator verification, `ship` socket fix, `read_logcat` redaction fix, Ghost Mirror, `convert`, and `v0.5.0` release prep) is recorded separately in `docs/KIRO_USAGE.md` without attributing unrecorded Kiro sessions.
