# Lazarus Engine progress

Branch: `feat/lazarus-engine` (from `feat/kiroween-ipc-chimera` at `d4bda81`).

## Baseline

| Item | Value |
| --- | --- |
| Command | `cargo test --workspace --locked` |
| Host | Windows, rustc 1.98.1, Node.js v22.23.4 |
| Result | exit 0, 27 passed, 0 failed, 1 ignored (`device_smoke`, needs a device) |
| Duration | 43 s on a warm build |
| Log | `dist/lazarus/baseline-cargo-test.log` (gitignored) |
| Pre-existing failures | none observed |

## Completed

- Repository investigation: workspace layout, CLI, repair engine (`repair/mod.rs`, `generator.rs`, `harness.rs`, `kiro.rs`), existing specs, hooks, steering, MCP server.
- Feature 1 (Lazarus Registry), local scope. Spec: `.kiro/specs/lazarus-registry/`. Doc: [LAZARUS_REGISTRY.md](LAZARUS_REGISTRY.md).
- MCP tools `registry_search`, `registry_verify`, `passport_verify` and four propose-only hooks (`.kiro/hooks/lazarus-registry-passport.json`).
- Feature 6 (TrustDNA), generation and verification. Spec: `.kiro/specs/trustdna/`. Doc: [TRUSTDNA.md](TRUSTDNA.md).

## Test evidence for the registry slice

| Command | Result |
| --- | --- |
| `cargo test -p electron2apk-cli --locked registry` | exit 0, 15 passed |
| `cargo test --workspace --locked` | exit 0, 42 passed, 0 failed, 1 ignored. Includes the 15 new tests. The CLI crate went from 16 to 31 tests. |
| `cargo test --workspace --locked` after TrustDNA | exit 0, 56 passed, 0 failed, 1 ignored, no warnings. The CLI crate has 45 tests (31 + 14 passport). Log: `dist/lazarus/phase1b-final-cargo-test.log`. An earlier draft of this line said 87; that was a summing error. |
| `cargo test --workspace --locked` after the MCP tools (built in `%TEMP%\e2a-verify-target`) | exit 0, 59 passed, 0 failed, 1 ignored, no warnings. Adds 3 MCP tests. Log: `dist/lazarus/final-cargo-test.log`. |
| `passport generate/verify` on `dist/emulator/voltpad.apk` (earlier-session build) | original verifies (exit 0); a one-byte-flipped copy fails `apk-hash`; an edited passport fails `signature`. One run. |
| CLI demonstration (A repairs, publishes; B reuses) | all steps exit 0. B: 0 generator invocations. See the registry doc for conditions. |

## Not executed

- Android build, install, launch on a device. No `adb` on PATH and `ANDROID_HOME` unset.
- VoltPad APK build for the phase gate.
- Release-profile builds.
- `scripts/*.sh` (macOS or Linux shell scripts).

## Architectural decisions

1. The registry is a child module of the repair engine, so it reuses private helpers without refactoring them.
2. Ed25519 through `ed25519-dalek`, hashing through `sha2`, versions through `semver`. No hand-written cryptography.
3. Reuse always re-tests against the consuming application.
4. Contract-only evidence is never auto-approved and never labelled as equivalence.
5. Sync source is a local directory. A network transport needs its own authentication design.

## Known limitations

See "Security notes" in [LAZARUS_REGISTRY.md](LAZARUS_REGISTRY.md) and [FEATURE_SUPPORT_MATRIX.md](FEATURE_SUPPORT_MATRIX.md).

- `scripts/` PowerShell execution is blocked by this machine's execution policy, so the demonstration was run as direct CLI commands and no script is shipped.
- Only one timing run exists per application. There is no variability estimate.
- The earlier `KIRO_USAGE.md` line of 15 of 15 coverage for VoltPad differs from today's 16 of 16 (12 supported, 4 adapter-provided) from `inspect` on the same input. The analyzer changed in between; not investigated further.
- The Kiro-launched MCP server holds `target/debug/electron2apk-mcp.exe`, so rebuilds in `target/` fail on Windows. Tests for this work used `CARGO_TARGET_DIR=%TEMP%\e2a-verify-target`.
- `main.rs` has mixed line endings (CRLF original, LF blocks added during this work). Not normalized, to keep the diff small.

## Remaining work, in priority order

1. Ghost Mirror MVP on VoltPad (workflow format, desktop and Android controllers, comparators, regression test generation). Needs a device and `adb`.
2. TrustDNA follow-ups: `apksigner` validation, element-level permissions, runtime crates in the SBOM, automatic generation after `build`.
3. Exercise the new hooks on their real triggers and record the results.
5. Features 3, 4, 5, 7, then Lazarus Studio and the unified `convert` pipeline.

## Next action

Ghost Mirror, which needs an Android device and `adb`. Without a device, a narrower desktop-only slice (workflow format, replay of the host Boa session, IPC trace comparison against Node) can proceed.

## 2026-12-04 continuation (macOS)

Status of each Lazarus feature as of this session, by evidence on this host:

| Feature | State |
| --- | --- |
| Ghost Mirror | MVP: `mirror compare` / `mirror check`, workflow format `e2a.mirror.workflow/v1`, desktop target (Node.js + `electron` stub) and runtime target (host build of the APK runtime), step and `userData` state comparison with volatile-key redaction and path scrubbing, golden regression files, and a `__e2a_compat_gaps.json` handoff for `repair run --gaps`. Missing: Android-device target, renderer/WebView recording. |
| TrustDNA | Added in the inherited diff and checked against real APKs here: apksigner verification, element-level `<uses-permission>` parsing, transitive runtime crates in the SBOM, `build --passport`, terminal QR, `passport reproduce`, and an attestation. The attestation is an in-toto Statement plus the passport Ed25519 signature. It is not DSSE, and the code says so. The QR encodes an offline `e2a://` identifier; no lookup service exists. |
| Lazarus Registry | The inherited diff added HTTP sync with a Bearer token, key encryption at rest (now Argon2id + ChaCha20-Poly1305 instead of a hand-written iterated SHA-256), rotation, and scoped delegation certificates. HTTP sync is plaintext: the token can be observed on the network. Entry integrity still comes from Ed25519 signatures. |
| Convert | Resumable pipeline: analyze → repair (stops at the approval gate) → build → passport → mirror → report. |
| Morph UI, Quantum Handoff, FrankenBridge, Adaptive Runtime profiles/PGO, Lazarus Studio dashboard | Not started. |
