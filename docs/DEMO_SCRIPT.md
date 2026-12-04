# `electron2apk` — Kiroween 2026 Demo Video Script (2:40)

- **Target runtime:** `2:40` (strictly under Devpost's `3:00` limit)
- **Category:** Frankenstein
- **On-screen label rule:** Label all emulator footage clearly as **"Android 15 emulator (sdk_gphone64_arm64)"**. Never claim physical-device execution for emulator clips.
- **Shot framing rule:** In the touch-overlay shot, show the menu sheet, `Ctrl+N` pill, or long-press context menu on a note—avoid framing the shot where the fixed overlay pill covers VoltPad's terminal **Run** button.

---

## Shot List & Narration

### 0:00–0:15 — Hook
- **Visual:** Split title card / terminal showing an Electron app (`examples/voltpad`) on the left and a `4.27 MB` signed Android APK (`voltpad.apk`) running on the **Android 15 emulator** on the right.
- **Narration:**
  > "Desktop Electron apps usually carry 180 MB of Chromium and 80 MB of Node.js. `electron2apk` compiles compatible Electron apps into 4-megabyte signed Android arm64 APKs—using Rust, the Boa JS engine, and the Android System WebView, with zero Gradle."

### 0:15–0:45 — Diagnosis (`inspect` / `autopsy`)
- **Visual:** Terminal running:
  ```bash
  ./target/release/electron2apk inspect examples/voltpad
  ./target/release/electron2apk autopsy examples/voltpad
  ```
- **Narration:**
  > "First, our Oxc AST scanner inspects the app. It separates dependency coverage, startup viability, and typed IPC channels—showing 100% coverage and `READY` for VoltPad, across `fs`, `ipc`, `dialog`, `pty`, `sqlite`, `keytar`, and `zlib`."

### 0:45–1:15 — Build & Ship (`pack-asar`, `build`, `ship`)
- **Visual:** Terminal running `pack-asar` + `build` (~1.5–2 seconds, zero-Gradle) followed by `ship` printing the LAN QR code and SHA-256, and `adb install` on the **Android 15 emulator**.
- **Narration:**
  > "Next, `electron2apk build` links our `4.22 MB` Rust + Boa runtime `.so`, compiles the origin-restricted `WebMessageChannel` bridge, and signs a 16 KiB-aligned APK in under two seconds. `electron2apk ship` serves that APK over LAN with a one-time QR token and SHA-256 verification."

### 1:15–1:45 — The App on Android 15 Emulator
- **Visual:** `dist/video/clip1-voltpad-default.mp4` and `dist/video/clip2-voltpad-touch.mp4` on **Android 15 emulator** (labeled on screen). Show VoltPad launching, editing a note over IPC, opening the opt-in touch menu sheet, and dismissing with Back.
- **Narration:**
  > "On the Android 15 emulator, VoltPad launches cleanly in the System WebView with zero `@JavascriptInterface`. Notes persist through our Rust and SQLite adapters, and the opt-in `--touch` layer maps mobile gestures—menu sheets, `Ctrl+N`, long-press context menus, and Back navigation—directly to Electron handlers."

### 1:45–2:10 — Proof (`conformance`, `parity`, `passport`, `inspector`)
- **Visual:** Terminal running:
  ```bash
  ./target/release/electron2apk conformance
  ./target/release/electron2apk passport generate dist/release-v0.5.0/voltpad.apk -o dist/demo-passport --input examples/voltpad
  ```
- **Narration:**
  > "Every build is backed by differential proof: 46 out of 46 core Node.js vs. Rust+Boa conformance vectors pass at 100%, seeded property tests verify parity, and TrustDNA generates a signed CycloneDX 1.5 SBOM and in-toto Statement passport for the APK."

### 2:10–2:35 — Kiro Workflow (`.kiro/`)
- **Visual:** Editor/terminal showing `.kiro/` tree (10 specs, 6 steering docs, 3 hooks, `mcp.json`), opening `.kiro/specs/lazarus-registry/tasks.md`, `.kiro/steering/webview-budget.md`, `.kiro/hooks/build-failure.json`, and `crates/electron2apk-mcp/src/main.rs`.
- **Narration:**
  > "We built this with Kiro: 10 EARS specs with property-to-test tables, 6 steering docs including strict honesty and WebView byte/RAM budgets, 3 agent hooks for build failures and repair drafting, and our `electron2apk-mcp` stdio server for scanning, building, and redacted logcat inspection."

### 2:35–2:45 — Close
- **Visual:** End card showing repository URL (`github.com/praveenkumarpranjal/electron2apk`) and `v0.5.0` release URL.
- **Narration:**
  > "Check out `electron2apk` `v0.5.0` on GitHub—all specs, steering docs, release binaries, and emulator evidence are in the repo."
