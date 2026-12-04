# `electron2apk`

> **Desktop apps. Mobile devices. No desktop runtime.**

## For judges

**`electron2apk`** (`v0.5.0`) converts desktop Electron applications into signed, 16 KiB-aligned Android `arm64-v8a` APKs without bundling Node.js (~80 MB) or Chromium (~180 MB). It is a **Frankenstein** entry because it stitches together five distinct technologies into one offline-capable mobile runtime: **Electron/Node.js APIs**, a **Rust** host/runtime (`android-rt`), the **Boa** ES2023 JavaScript engine, the **Android System WebView** over an origin-restricted `WebMessageChannel` bridge, and a **Model Context Protocol (MCP)** server (`electron2apk-mcp`).

### Try it in 5 minutes

- **Option A — Install the prebuilt VoltPad APK (`v0.5.0`) on an Android 15 `arm64-v8a` device or emulator:**
  1. Download `voltpad.apk` (or `voltpad-touch.apk` for the opt-in touch overlay) from the [v0.5.0 release](https://github.com/praveenkumarpranjal/electron2apk/releases/tag/v0.5.0).
  2. Install and launch via `adb`:
     ```bash
     adb install -r voltpad.apk
     adb shell am start -W -n dev.kirowin.voltpad/dev.electron2apk.runtime.MainActivity
     ```
     For `voltpad-touch.apk`, use package `dev.kirowin.voltpad.touch`:
     ```bash
     adb install -r voltpad-touch.apk
     adb shell am start -W -n dev.kirowin.voltpad.touch/dev.electron2apk.runtime.MainActivity
     ```
- **Option B — Download the macOS `arm64` CLI + Android runtime from `v0.5.0`:**
  1. Download `electron2apk-macos-arm64` and `libelectron2apk_rt.so` from the [v0.5.0 release](https://github.com/praveenkumarpranjal/electron2apk/releases/tag/v0.5.0) and verify `SHA256SUMS`.
  2. Clone this repository (for `examples/voltpad`), make the CLI executable, and run `doctor`, `inspect`, `pack-asar`, and `build`:
     ```bash
     chmod +x electron2apk-macos-arm64
     ./electron2apk-macos-arm64 doctor
     ./electron2apk-macos-arm64 inspect examples/voltpad
     ./electron2apk-macos-arm64 pack-asar examples/voltpad -o dist/voltpad.asar
     ./electron2apk-macos-arm64 build dist/voltpad.asar -o dist/voltpad.apk \
       --package dev.kirowin.voltpad --name "VoltPad" --runtime-so ./libelectron2apk_rt.so
     ```
- **Option C — Build from source:** See [Fresh Checkout Build (Apple Silicon macOS → Android `arm64-v8a`)](#fresh-checkout-build-apple-silicon-macos--android-arm64-v8a) or [Fresh Checkout Build on Windows x64](#fresh-checkout-build-on-windows-x64).

### Submission links

- **Demo video:** _[Demo video link — to be added by owner before cutoff]_
- **Release (`v0.5.0`):** [github.com/praveenkumarpranjal/electron2apk/releases/tag/v0.5.0](https://github.com/praveenkumarpranjal/electron2apk/releases/tag/v0.5.0)
- **Kiro submission write-up:** [docs/KIROWEEN_SUBMISSION.md](docs/KIROWEEN_SUBMISSION.md)
- **Kiro evidence log:** [docs/KIRO_USAGE.md](docs/KIRO_USAGE.md)
- **Tracked Kiro workspace (`.kiro/`):** [.kiro/](.kiro/)
- **Emulator release verification evidence:** [docs/evidence/2026-12-04-release/](docs/evidence/2026-12-04-release/)

### Known limitations

- **Physical-device verification for `v0.5.0` is pending:** The touch-layer, QR ship, inspector, and `v0.5.0` APK checks were verified on the Android 15 `arm64` emulator (`sdk_gphone64_arm64`, WebView 124), not a physical phone. Camera QR scanning, system package-installer prompts, and physical haptics were not exercised.
- **Touch overlay (`--touch`, opt-in):**
  - The fixed touch overlay pill covers VoltPad's terminal **Run** button.
  - The injected overlay script is `7,771` bytes against the `5,877`-byte bridge budget (see [.kiro/steering/webview-budget.md](.kiro/steering/webview-budget.md)).
  - Long-press vibrates twice (50 ms apart) because both the overlay and Chromium's cancelled-`contextmenu` haptic fire, and long-press on text also triggers native text selection.
- **Default build (`--touch` off):** Long-press fires `contextmenu` twice (pre-existing: native trusted event plus mobile-adapt hook).
- **Startup errors:** When `main.js` throws at startup, the app logs `Electron2ApkRt: main-process startup error` to logcat and displays a blank screen instead of an error page.

---

**`electron2apk`** (`v0.5.0`) is a Rust-powered Electron compatibility runtime and zero-Gradle Android APK compiler that runs compatible desktop Electron applications (`.asar`, macOS `.dmg`, `.zip`, `.app`, or unpacked directories) on `arm64-v8a` Android devices without bundling Node.js, Chromium, or `proot`/VMs.

The compiler targets Android `arm64-v8a` from Apple Silicon macOS and x64 Windows. DMG inputs require macOS.

---

## Architecture (`v0.5.0`)

Instead of shipping ~180 MB of Chromium and ~80 MB of Node.js/V8 inside every APK:

| Desktop Electron | `electron2apk` on Android |
| :--- | :--- |
| HTML / CSS / JS Renderer | Same HTML / CSS / JS Renderer |
| Bundled Chromium (~180 MB) | **Android System WebView** (Zygote-shared, `0 MB` APK overhead) |
| Node.js + V8 (~80 MB) | **Rust + Boa ES2023 Native Runtime** (`libelectron2apk_rt.so`, **`4.13 MB`** full / **`4.00 MB`** minimal / **`4.10 MB`** specialized) |
| Renderer ↔ Main IPC | **Origin-restricted `WebView.createWebMessageChannel()`** (zero `@JavascriptInterface`) |
| Native `.node` & OS APIs | **Android Adapters** (`forkpty`, `SQLiteDatabase`, `AndroidKeyStore`, Storage Access Framework) |

### Key Capabilities (`v0.4.0` → `v0.5.0`)
1. **Engine-Level Origin-Restricted IPC & Strict CSP (`MainActivity.java`)**:
   - Eliminated `@JavascriptInterface` (`addJavascriptInterface`) completely so subframes and untrusted contexts have **zero** bridge surface at the Chromium engine level.
   - All `ipcRenderer` / `ipcMain` traffic travels over `WebView.createWebMessageChannel()` transferred exclusively to `https://appassets.electron2apk.local` (`ev.source === null` + per-launch random handshake secret + capture-phase listener).
   - Injects strict HTTP security headers (`Content-Security-Policy` with `form-action 'none'; object-src 'none'; base-uri 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`) in `shouldInterceptRequest`.
2. **Differential Conformance Engine (`electron2apk conformance`)**:
   - Executes [conformance/suite.mjs](conformance/suite.mjs) identically on host **Node.js `v26.3.0`** and **`android-rt` (`BoaMainEngine`)**, comparing every return value, binary output, error `.code`, and async ordering vector (`46/46`, **`100.0%`** parity in [conformance/REPORT.md](conformance/REPORT.md)).
3. **Hardware Keystore Verification (`KeyInfo.getSecurityLevel()`)**:
   - `keytar.getSecurityLevel()` queries `SecretKeyFactory` / `KeyInfo` on Android rather than assuming hardware backing — verified live on iQOO `I2301` (MediaTek Dimensity 7200, Android 15) as **`TRUSTED_ENVIRONMENT`**.
4. **4-Metric Compatibility Analyzer, Gap Recorder & `--specialize` Builds**:
   - `electron2apk inspect` separates **Dependency Coverage %** (`round((supported + adapter) / total * 100)`), **Startup Viability** (`READY` / `NEEDS_REVIEW` / `BLOCKED`), **Core API Conformance**, and **Functional Status**.
   - Missing external modules/APIs are recorded in `<userData>/__e2a_compat_gaps.json` instead of silent no-ops.
   - `electron2apk build --specialize` compiles `libelectron2apk_rt.so` with Cargo `--no-default-features --features <needed>`, stripping unused `pty` / `sqlite` / `keytar` / `zlib` Rust code into isolated `<target-dir>/specialized/<features>` directories.
5. **Native Android Storage Access Framework File Picker**:
   - `dialog.showOpenDialog` and `dialog.showSaveDialog` launch Android's `Intent.ACTION_OPEN_DOCUMENT` and `Intent.ACTION_CREATE_DOCUMENT`, mapping sandboxed mirrors in `filesDir/documents/` back to persistent SAF `content://` URIs with mandatory truncation (`ftruncate` + `fsync`) and end-to-end `EIO` write-failure propagation across `fs.writeFile` / `fsPromises.open` / `fs.rename` (verified on both growing and shrinking Draw.io saves).

6. **Autonomous Compatibility Repair Engine (`electron2apk repair`)**:
   - Missing APIs are captured with call signature, sanitized argument samples, Boa JS stack, requiring directory, and observed behavior (`__e2a_compat_gaps.json` v2 + `[CompatGapTrace]` logcat lines harvested by `repair pull`).
   - `repair run` launches the app's main process on the host, generates candidate adapters (built-in recipes/shape synthesizer or any external generator such as a Kiro CLI wrapper), and runs **differential tests** of the same harness on desktop Node.js/Electron (real module) vs `android-rt` (candidate). Failures loop back to the generator, and passing sets are replayed against the workload.
   - Adapters ship only after a static policy gate, passing tests, **explicit developer approval**, and SHA-256 re-verification at `build --adapters`. Kiro specs (`.kiro/specs/e2a-repair-*`) are written for each module. See [docs/REPAIR_ENGINE.md](docs/REPAIR_ENGINE.md).

```bash
./target/release/electron2apk repair run dist/myapp.asar --workspace e2a-repair --workload e2a-workload.json
./target/release/electron2apk repair approve electron-squirrel-startup --workspace e2a-repair
./target/release/electron2apk build dist/myapp.asar -o dist/myapp.apk --adapters e2a-repair
```

---

## Fresh Checkout Build (Apple Silicon macOS → Android `arm64-v8a`)

### Supported Prerequisites
- **Rust**: `rustup` toolchain with `aarch64-linux-android` target installed (`rustup target add aarch64-linux-android`)
- **Host C Compiler**: Apple Xcode Command Line Tools (`xcode-select --install`, providing `clang` to build `scripts/unwind_stub.c`)
- **JDK**: OpenJDK 17+ (`brew install openjdk`)
- **Node.js**: 22 or later for differential conformance and desktop repair references
- **Android SDK Tools**: `android-commandlinetools` (`platforms;android-34`, `build-tools;35.0.0`, `platform-tools`)
- **Android Link Libraries (either source)**:
  - Android NDK (`$ANDROID_NDK_HOME` or `$ANDROID_HOME/ndk/*`), **or**
  - Any connected `arm64-v8a` Android device over `adb`

```bash
# 1. Populate .android-sysroot/lib64 (libc/libm/libdl/liblog + unwind_stub.o)
./scripts/setup-sysroot.sh

# 2. Build the full-feature Android runtime .so and host CLI (run from repo root)
cargo build --release -p android-rt --target aarch64-linux-android
cargo build --release -p electron2apk-cli

# 3. Verify toolchain
./target/release/electron2apk doctor

# 4. Run Node.js vs Rust+Boa differential conformance suite
./target/release/electron2apk conformance

# 5. Inspect VoltPad & build a signed, 16 KiB-aligned APK
./target/release/electron2apk inspect examples/voltpad
./target/release/electron2apk pack-asar examples/voltpad -o dist/voltpad.asar
./target/release/electron2apk build dist/voltpad.asar -o dist/voltpad.apk \
  --package dev.kirowin.voltpad --name "VoltPad"

# (Optional) Build an app with isolated compile-time feature specialization
./target/release/electron2apk build /tmp/MyApp.dmg -o dist/myapp.apk \
  --specialize --install --run
```

> **Runtime Selection Rules:** `--runtime-so <path>` overrides `ELECTRON2APK_RT_SO`, which overrides managed runtime selection. `--specialize` compiles into isolated `<target-dir>/specialized/<features>` directories, while ordinary workspace builds invoke Cargo incrementally using Cargo's configured target directory and reported artifact path so `libelectron2apk_rt.so` stays source-current and verified against all 4 default feature markers.

## IPC Chimera

Use `autopsy` to see the Electron and Node API inventory, native addon markers, preload diagnostics, and typed IPC observations. Its overall coverage and startup viability come from the same analyzer as `inspect`. JSON includes the contract and exact channel allow-list. The HTML report opens offline.

```bash
electron2apk autopsy examples/voltpad
electron2apk autopsy examples/voltpad --format json -o dist/voltpad-autopsy.json
electron2apk autopsy examples/voltpad --format html -o dist/voltpad-autopsy.html
electron2apk bloat examples/voltpad dist/voltpad.apk
```

Generated APKs load bundled WebView content offline and enforce channel names and directions on the existing WebMessageChannel. If a channel is computed at runtime, review the autopsy and pass its exact name in an `--ipc-allow` JSON file. The supported keys are `invoke` and `send` for renderer-to-main calls, and `receive` for main-to-renderer events.

```json
{"invoke": ["preferences:read"], "send": [], "receive": ["preferences:changed"]}
```

## Fresh Checkout Build on Windows x64

Install Rust with the MSVC toolchain and Visual Studio C++ Build Tools, JDK 17 or later, Node.js 22 or later, and the Android SDK command-line tools. Set `JAVA_HOME` to the JDK directory and `ANDROID_HOME` to the SDK directory. Run these commands in PowerShell from the repository root.

```powershell
& "$env:ANDROID_HOME\cmdline-tools\latest\bin\sdkmanager.bat" 'platforms;android-34' 'build-tools;35.0.0' 'ndk;28.2.13676358' 'platform-tools'
rustup target add aarch64-linux-android
cargo test --workspace --locked
cargo build --locked --release -p electron2apk-cli

$e2a = '.\target\release\electron2apk.exe'
& $e2a doctor
& $e2a conformance --report dist/conformance.md
& $e2a pack-asar examples/voltpad -o dist/voltpad.asar
& $e2a build dist/voltpad.asar -o dist/voltpad.apk --package dev.kirowin.voltpad --name VoltPad
```

`build` uses the installed NDK to compile the Android runtime and checks the APK signature and 16 KiB ZIP alignment. The APK uses the local debug signing key. Host replay on Windows reports PTY operations as unavailable. The Android runtime in the APK includes the native PTY adapter when enabled.

---

## Measured Results (Verified Live on iQOO `I2301`, Android 15 `aarch64`)

| Target App | Input Size | 4-Metric `inspect` | Specialization | Output APK | Key Observations |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VoltPad v0.4** (ESM + `node-pty` + `node:sqlite` + `keytar` + `zlib` + SAF) | `24.4 KB` `.asar` | `100%` coverage · `READY` | Full features (`4.13 MB` `.so`) | **`4.17 MB`** | `WebMessageChannel`, `jsIf: false`, `KeyInfo: TRUSTED_ENVIRONMENT`, live `/dev/ptmx` `sh` |
| **Official Draw.io Desktop v32.7.4** | `378.59 MB` `.app` (`65.41 MB` extracted) | `93%` coverage (`18+8/28`) · `NEEDS_REVIEW` | `--features [zlib]` (`4.10 MB` `.so`) | **`32.79 MB`** | Full main-process boot (`src/main/electron.js`), `WebMessageChannel` + strict CSP, and verified Android SAF open → edit → save (grow & shrink) → force-stop → reopen persistence |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/COMPATIBILITY_MATRIX.md](docs/COMPATIBILITY_MATRIX.md), [docs/REPRODUCING_DRAWIO.md](docs/REPRODUCING_DRAWIO.md), and [conformance/REPORT.md](conformance/REPORT.md) for full reproduction steps and details.
