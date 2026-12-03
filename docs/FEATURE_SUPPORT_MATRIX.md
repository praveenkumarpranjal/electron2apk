# Feature support matrix

Levels: **implemented** (works and has tests), **partial** (a narrower slice works), **planned** (specified or discussed, no code), **unsupported**.

This file lists what exists in the repository today. It does not claim universal Electron compatibility.

| Feature | Level | What exists | What does not |
| --- | --- | --- | --- |
| Lazarus Registry | implemented (local) | Signed content-addressed store, publish from approved repairs, verify, constraint-based resolution, reuse with per-application re-testing, revoke, rollback, quarantine, local-directory sync, stats. See [LAZARUS_REGISTRY.md](LAZARUS_REGISTRY.md). | Network sync, host key protection, key rotation, property-based tests, a demonstration with a differential reference. |
| Ghost Mirror | planned | The main-process differential suite (46 conformance cases) and the repair harness exist. | Desktop and Android controllers, workflow recording and replay, state comparators, repair loop. |
| Morph UI | planned | The opt-in touch overlay (menus, shortcuts, long-press, Back) exists from earlier work. | Interface analysis, adaptation manifests, preview, validation. |
| Quantum Handoff | planned | QR-based APK shipping exists. It transfers an APK, not application state. | State capsules, pairing, encrypted transfer, restore. |
| FrankenBridge | partial (existing) | Android adapters for SQLite, Keystore, SAF, PTY and zlib exist. | Biometric, camera, NFC, location, sensors and the declarative capability manifest. |
| TrustDNA | implemented (generation and verification) | Signed passport bound to APK SHA-256, facts read from the APK, seven separate evidence categories with no score, registry provenance links, Markdown and HTML reports, CycloneDX 1.5 SBOM, portable manifest, `passport generate/verify/inspect/compare/export`. See [TRUSTDNA.md](TRUSTDNA.md). | `apksigner` validation, element-level permission parsing, runtime Rust crates in the SBOM, QR lookup, attestation envelope, reproducibility check, automatic generation at the end of `build`. |
| Adaptive Runtime | partial (existing) | `--specialize` strips unused native adapters at link time. | Device profiles, profile-guided optimization, benchmarks. |
| Unified orchestration | planned | Individual commands exist. | A single resumable `convert` pipeline. |
| Lazarus Studio | planned | None. | Dashboard. |

## Device-dependent verification

No Android device or `adb` was available when this was written. Android install, launch, on-device IPC, and WebView measurements are **not executed**. The reproducible commands remain in [KIROWEEN_REPO_MAP.md](KIROWEEN_REPO_MAP.md) and the phase gates in `.kiro/steering/structure.md`.
