# `electron2apk` Architecture & Contributor Guide (`v0.4.0`)

## Scope & Philosophy

`electron2apk` is a **Wine-style compatibility runtime for desktop Electron applications on Android** (`arm64-v8a`), paired with a zero-Gradle APK compiler. Rather than emulating Linux/X11 or bundling ~180 MB of Chromium and ~80 MB of Node.js/V8 inside every APK, `electron2apk` runs the application's UI in the device's Zygote-shared **Android System WebView** and runs the Electron main process inside an embedded Rust native library (**`libelectron2apk_rt.so`**) powered by the `JsMainEngine` trait and Android JNI/POSIX adapters.

It targets **compatible desktop Electron apps** whose dependencies run in ES2023/CJS or map to an Android native adapter — not universal V8 C++ ABI binary emulation.

## System Architecture

```mermaid
flowchart LR
    subgraph Input["1. Package Ingestion (asar-core)"]
        A[".asar / .dmg / .zip / .app / dir"] --> B["ASAR & Bundle Extractor"]
        B --> C["4-Metric Analyzer & Feature Map"]
    end

    subgraph Compiler["2. Zero-Gradle APK Pipeline (electron2apk-cli)"]
        C --> D["Generated AndroidManifest + Java Shell"]
        D --> E["aapt2 -> javac -> d8"]
        F["libelectron2apk_rt.so (--specialize)"] --> G["ZIP Assembly + zipalign -P 16 + apksigner"]
        E --> G
    end

    subgraph Runtime["3. On-Device Execution (Android 15 arm64-v8a)"]
        G --> H["System WebView + Strict CSP"]
        H <-->|"Origin-locked WebMessageChannel"| I["MainActivity Java Shell"]
        I <-->|"JNI"| J["libelectron2apk_rt.so (JsMainEngine / Boa ESM)"]
        J -->|"Bionic forkpty"| K["/dev/ptmx Kernel PTY"]
        J -->|"JNI NativeAdapters"| L["SQLite + AndroidKeyStore (KeyInfo) + SAF Picker"]
        J -->|"Rust std::fs + flate2"| M["Sandboxed Storage + zlib"]
    end
```

## Security & Isolation Model

- **Zero `@JavascriptInterface`:** `MainActivity` registers no Java objects on `WebView`. Untrusted subframes, `data:` URLs, and third-party scripts have no direct Java bridge handles.
- **Origin-Restricted `WebMessageChannel`:** On page load for `https://appassets.electron2apk.local/`, `MainActivity` creates a `WebMessageChannel` and posts `channel[1]` with `targetOrigin = https://appassets.electron2apk.local` alongside a per-launch handshake secret. The isolated preload script accepts the port only when `ev.source === null`, strips the event (`stopImmediatePropagation()`), and flushes queued early IPC calls into the private closure port.
- **Response Hardening:** `shouldInterceptRequest` attaches `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: SAMEORIGIN`, and `Content-Security-Policy` (`form-action 'none'; object-src 'none'; base-uri 'self'`) on HTML documents.
- **IPC & Storage Validation:** `android-rt` validates IPC channel names (`1..=256` bytes, no control characters), enforces `--specialize` capability policies, and confines `fs` operations to internal app storage directories (`filesDir`, `cacheDir`, `appDir`, `userData`, `documents`).
- **Packaged IPC policy:** `e2a-scan` crawls local JavaScript from package main and statically resolved preload expressions. `ipcMain.handle` and `ipcMain.on` declare renderer ingress and remain separate from main-to-renderer events. The compiler places the generated policy in `assets/app/e2a-ipc-policy.json`. Java checks ingress and egress at the port, and the Rust worker checks app dispatch and emitted events. Dynamic names require exact reviewed entries through `--ipc-allow`. Private lifecycle and OS handoff messages stay outside the app channel policy.
- **Offline WebView:** The generated manifest omits network permissions. The local asset interceptor serves the app-assets origin and denies other network resources. External web links hand off to the system browser only after user action.

The autopsy contract records inferred types for literal arguments and marks unresolved expressions as unknown. Channel access is checked by exact name and direction. The parity slice covers the payload and concurrent invoke behavior of the JSON-based wire format.

## Binary Specialization (`Cargo [features]`)

`crates/android-rt/Cargo.toml` defines compile-time Cargo features:
- `default = ["pty", "sqlite", "keytar", "zlib"]`
- `--specialize` passes `--no-default-features --features <detected>` so unused native adapters and `flate2` compression tables are stripped at link time (`4.13 MB` full → `4.00 MB` minimal / `4.10 MB` Draw.io).

## Autonomous Compatibility Repair

Missing modules resolve to path-aware recording stubs ([bootstrap.rs](../crates/android-rt/src/bootstrap.rs)). These record the call signature, sanitized argument samples, Boa stack, and observed behavior into the gap model in [gaps.rs](../crates/android-rt/src/gaps.rs). `electron2apk repair` ([repair/](../crates/electron2apk-cli/src/repair/)) does the following:

1. Boots the main process on the host through [session.rs](../crates/android-rt/src/session.rs).
2. Generates candidate JS adapters.
3. Differentially tests each candidate against desktop Node.js/Electron, looping on failure.
4. Replays the workload with the candidate set.
5. Packages approved, hash-pinned adapters into `assets/app/e2a-adapters/`. The runtime then prefers them over `node_modules` for their exact specifier, but never over built-ins.

See [REPAIR_ENGINE.md](REPAIR_ENGINE.md).

## Adding a Native Adapter (Contributor Guide)

1. **Expose the Android API** in `native_adapters_java()` inside [templates.rs](../crates/electron2apk-cli/src/templates.rs). Because the JS engine runs on the `"electron-main-rs"` pthread, JNI calls use the `JavaVM` and `GlobalRef` cached during `nativeInit`.
2. **Add the Rust wrapper & feature gate** in [adapters.rs](../crates/android-rt/src/adapters.rs) (with a host fallback for `cargo test`) and register it on `__e2a` in [lib.rs](../crates/android-rt/src/lib.rs).
3. **Wire the JS module shim** in [bootstrap.rs](../crates/android-rt/src/bootstrap.rs) and register its specifier in [module_loader.rs](../crates/android-rt/src/module_loader.rs).
4. **Register static detection & differential conformance vectors** in [analyzer.rs](../crates/asar-core/src/analyzer.rs) and [conformance/suite.mjs](../conformance/suite.mjs).
