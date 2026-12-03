# Multi-App Compatibility Matrix (Android 15 `arm64-v8a`)

This document records measured static analysis (`inspect`, `autopsy`), specialized zero-Gradle APK builds (`build --specialize`), TrustDNA signing (`passport generate` / `passport verify`), and live Android 15 (`arm64-v8a`, API 35) emulator execution across 7 Electron applications.

## 1. Host Verification Baseline

- **Workspace Tests**: `cargo test --workspace --locked` (including `crates/android-rt/tests/multi_app_archetypes.rs`, covering 5 desktop Electron archetypes: CJS notes, ESM diagram, productivity, devtool with `node-pty`/`node:sqlite`/`keytar`, and native-addon gap capture).
- **Differential Conformance**: `electron2apk conformance` — **46/46 (`100.0%`)** parity against host Node.js (see [conformance/REPORT.md](../conformance/REPORT.md)).
- **Property-Based Parity**: `electron2apk parity --seed 2026 --cases 24` — **0 differences, 0 unexplained** across 6 filesystem/buffer/path/crypto properties.

---

## 2. Seven-App Corpus Results

| Application | Input Format & Desktop Size | Extracted Payload | Specialized APK Size (`.so`) | `inspect` Coverage & Viability | `autopsy` IPC (`sites` / `diag`) | TrustDNA `passport verify` | Live Android 15 `arm64-v8a` Result |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **VoltPad (`v1.1.0`)** | Directory (`25.2 KB`, 6 files) | `25.2 KB` | **`4.26 MB`** (`4.20 MB` `.so`, `[keytar, pty, sqlite, zlib]`) | **`100%`** (`16/16`) · `READY` | `30` sites (`11` invoke, `4` receive), `0` diag | **PASS** (`e2a.passport/v1`, Ed25519) | **Full Render & Interactive**: `225.9 MB` VMRSS, `WebMessageChannel (jsIf: false)`, live `/dev/ptmx` `sh` (`uname -a && id`), SQLite + Keystore |
| **Draw.io (`v32.7.4`)** | `.dmg` (`378.59 MB` `.app`) | `65.41 MB` (4,073 files, `82.7%` bloat saved) | **`32.88 MB`** (`4.17 MB` `.so`, `[zlib]`) | **`93%`** (`26/28`) · `NEEDS_REVIEW` | `44` sites (`26` send, `9` receive), `7` diag | **PASS** (`e2a.passport/v1`, Ed25519) | **Full Render**: Dark-mode workspace (`Untitled Diagram`, File/Edit/View/Arrange/Extras/Help menu, toolbar, grid canvas, `Page-1`) |
| **Notable (`v1.8.4`)** | `.dmg` (`158.18 MB` `.app`) | `6.56 MB` (113 files, `95.9%` bloat saved) | **`6.18 MB`** (`4.08 MB` `.so`, `[]`) | **`76%`** (`16/21`) · `NEEDS_REVIEW` | `49` sites (`42` receive), `1` diag | **PASS** (`e2a.passport/v1`, Ed25519) | **Partial UI Shell**: Process alive (`PID` active, zero `AndroidRuntime` crashes); 3-pane shell rendered while missing unbundled desktop npm deps |
| **Min Browser (`v1.35.8`)** | `.zip` (`126.51 MB` `.zip`) | `24.43 MB` (829 files, `80.7%` bloat saved) | **`13.16 MB`** (`4.08 MB` `.so`, `[]`) | **`44%`** (`16/36`) · `NEEDS_REVIEW` | `57` sites (`18` invoke, `29` send, `7` receive), `3` diag | **PASS** (`e2a.passport/v1`, Ed25519) | **Partial UI**: Top-right `+ ≡` tab-bar controls rendered; main viewport blank because Min relies on desktop `BrowserView` / `WebContentsView` |
| **Simplenote (`v2.27.2`)** | `.dmg` (`615.74 MB` `.app`) | `183.43 MB` (24,255 files, `70.2%` bloat saved) | **`52.83 MB`** (`4.08 MB` `.so`, `[]`) | **`21%`** (`15/73`) · `NEEDS_REVIEW` | `18` sites (`7` send, `4` receive), `3` diag | **Cap Limit** (`24,141` APK entries > `20,000` limit) | **Blank Renderer**: Process alive without Java/native crash; React bundle did not hydrate due to missing unbundled desktop dependencies (`21%` coverage) |
| **MarkText (`v0.24.0`)** | `.dmg` (`428.40 MB` `.app`) | `171.68 MB` (20,375 files, `59.9%` bloat saved) | **`64.60 MB`** (`4.08 MB` `.so`, `[keytar]`) | **`34%`** (`26/76`) · **`BLOCKED`** | `218` sites (`62` invoke, `67` send, `58` receive), `12` diag | **Cap Limit** (`20,257` APK entries > `20,000` limit) | **Statically Blocked** (build succeeded, not expected to boot): ships desktop native `.node` binaries (`@electron-internal/extract-zip`, `fontmanager`, `spdlog`, etc.) + desktop binaries |
| **LosslessCut (`v3.70.2`)** | `.dmg` (`401.08 MB` `.app`) | `79.02 MB` (3,368 files, `80.3%` bloat saved) | **`28.05 MB`** (`4.08 MB` `.so`, `[]`) | **`39%`** (`18/46`) · **`BLOCKED`** | `1` site, `1` diag | **PASS** (`e2a.passport/v1`, Ed25519) | **Statically Blocked** (build succeeded, not expected to boot): requires external desktop `ffmpeg` / `ffprobe` binaries and native `.node` extract-zip binaries |

---

## 3. Honest Compatibility Boundaries

`electron2apk` intentionally reports unsupported APIs and native desktop binaries instead of faking compatibility:

1. **Multi-view / Chromium-embedding APIs (`BrowserView`, `WebContentsView`)**: Apps like **Min Browser** that embed external web pages via Electron's desktop `BrowserView` API cannot project desktop child Chromium views into a single Android `WebView` without an explicit multi-WebView adapter.
2. **Desktop `.node` Native Addons & External Binaries**: Apps like **MarkText** (`fontmanager`, `spdlog`, `@electron-internal/extract-zip`) and **LosslessCut** (`ffmpeg`, `ffprobe`, `@electron-internal/extract-zip`) are flagged `BLOCKED` by `inspect` and recorded in `<userData>/__e2a_compat_gaps.json` at runtime.
3. **Unbundled `node_modules` Entry Cap in `passport`**: `electron2apk passport generate` enforces a `20,000` ZIP-entry DoS bound, which **Simplenote** (`24,141` entries) and **MarkText** (`20,257` entries) exceed when unbundled `node_modules` trees are packaged verbatim.
