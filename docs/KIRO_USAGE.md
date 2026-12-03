# Kiroween evidence log

## 2026-12-02

| Area | Observed work and evidence |
| --- | --- |
| AI-assisted kickoff | Used Codex to read the existing documentation and Cargo workspace, trace IPC, filesystem, SAF, inspect, and repair to their source, and write the [repository map](KIROWEEN_REPO_MAP.md). |
| Steering | Added and linked [product](../.kiro/steering/product.md), [technical](../.kiro/steering/tech.md), [structure](../.kiro/steering/structure.md), [Android security](../.kiro/steering/android-security.md), [WebView budget](../.kiro/steering/webview-budget.md), and [honesty](../.kiro/steering/honesty.md) steering. |
| Specs | Drafted EARS requirements, requirement-to-property mappings, and implementation task lists. The [phase review checklist](../.kiro/steering/structure.md) links to the planned slices. |
| Kiro sessions, MCP, and hooks | The checklist records the planned registrations and hook triggers. Actual Kiro IDE or CLI sessions, MCP calls, and hook executions are pending. |
| PBT | Wrote property and test mappings in the spec designs. Generated parity runs and bug findings are pending. |
| Verification | `cargo test --workspace --locked` passed on the current Windows checkout, including the existing Node.js/Boa differential test. A documentation check verified the local links, Git visibility of the Kiro files, and one-to-one mappings from numbered requirements to named property tests. |
| Device | ADB returned an empty device list. The VoltPad PSS and WebView performance baseline remains pending. |

### Phase 2 checkpoint

- Ran `cargo test --workspace --locked` on Windows. The scanner golden fixture, arbitrary-byte property, directional IPC policy regression, and Windows APK asset path regression passed. The scanner property reported no counterexample.
- Compared `inspect examples/voltpad` with `autopsy examples/voltpad --format json`. Both measured 100% coverage (15 of 15 entries) and reported READY. Three consecutive first-use and warm launches of the Windows debug CLI took 2,871 ms, 21 ms, and 24 ms. The first launch exceeded the target. Release-host timing and the pinned Draw.io comparison remain pending.
- Ran `conformance --report dist/phase2/conformance.md` against Node.js v22.23.4 and Boa. The fixed suite matched 46 of 46 cases.
- Cross-compiled the runtime and built `dist/phase2/voltpad.apk` from the packed VoltPad ASAR. APK inspection exposed backslashes in Windows aapt2 asset paths. Corrected them during ZIP assembly and verified the rebuilt APK's renderer assets, IPC policy, empty permissions list, signature, and 16 KiB ZIP alignment.
- Ran `bloat dist/phase2/voltpad.asar dist/phase2/voltpad.apk`. It measured 26,132 input bytes, 25,828 staged bytes, 4,473,898 APK bytes, and 4,414,288 runtime bytes. The sample ASAR is smaller than the APK.
- ADB returned no ready device during this checkpoint. Android launch, on-device offline IPC and SAF, and the target-device baseline remain pending.

## Lazarus Engine session (Kiro CLI)

| Area | Observed work and evidence |
| --- | --- |
| Specs | Wrote EARS requirements, design with property-to-test tables, and tasks for [lazarus-registry](../.kiro/specs/lazarus-registry/) and [trustdna](../.kiro/specs/trustdna/) before or alongside the code. The specs for the other features were not written. |
| Hooks | The existing build-failure hook ran after every shell call in the session. It acted on four real Cargo failures: a missing `mod` declaration (exit 101), two failing passport tests, and an MCP executable locked by Kiro's own running server (os error 5). In each case a diff and verification command were proposed and the tree was left untouched until the user replied "apply". Several PowerShell exit codes of 1 and a missing `pwsh` were pipeline or environment artifacts and were not treated as build failures. |
| New hooks | [lazarus-registry-passport.json](../.kiro/hooks/lazarus-registry-passport.json) adds four propose-only hooks (publish after approval, passport after build, verify after adapter edit, conformance after runtime edit). They loaded and fired immediately after the command that validated them. Their conditions were not met, so they correctly produced no output. Their real triggers have not been exercised. |
| MCP | Added `registry_search`, `registry_verify` and `passport_verify` to `electron2apk-mcp`. They were exercised over stdio with JSON-RPC lines sent by a PowerShell script, not through Kiro's MCP client, because Kiro's own server process held the old binary. The calls covered valid use, a tampered APK, a flag-shaped argument, a `..` path, and a non-registry directory. |
| PBT | None for the registry or passport. Their tests are example-based. Existing parity and conformance suites were run unchanged as part of `cargo test --workspace --locked`. No property-based bug finding is claimed. |
| Verification | `cargo test --workspace --locked` exited 0 on Windows. See [LAZARUS_PROGRESS.md](LAZARUS_PROGRESS.md). |
| Device | `adb` and the Android SDK are absent on this host. Install, launch, on-device IPC and WebView measurements were not executed. |