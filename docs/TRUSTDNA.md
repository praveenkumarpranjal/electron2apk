# TrustDNA

A signed passport for one built APK. It records facts read from the APK, the input's static analysis, links to adapter provenance, and hashes of evidence files you attach. It keeps seven evidence categories apart and has no overall score.

Support level: **implemented for generation and verification on any APK**. Several items remain planned. See [FEATURE_SUPPORT_MATRIX.md](FEATURE_SUPPORT_MATRIX.md).

## Commands

```bash
electron2apk passport generate <apk> -o <dir> \
    [--input <app.asar|dir>] [--registry <dir>] [--key <hexfile>] \
    [--evidence functional-workflow=results.json ...]
electron2apk passport verify <apk> <passport.json> [--trusted-key <hex|file>] [--registry <dir>] [--allow-untrusted]
electron2apk passport inspect <passport.json>
electron2apk passport compare <a.json> <b.json>
electron2apk passport export <passport.json> --format md|html|cyclonedx|manifest [-o <file>]
```

`generate` signs with `--key`, or with the identity of `--registry`. It writes `<name>.passport.json`, `.passport.md`, `.passport.html`, `.cdx.json` and `.manifest.json`.

Evidence categories: `static-dependency-coverage`, `startup-viability`, `core-api-conformance`, `functional-workflow`, `native-capability`, `security-policy`, `device-performance`.

## What a passport establishes

- Which APK bytes it describes (SHA-256).
- Who signed the description, checked against keys you trust.
- That the recorded facts matched the APK when verified.

## What it does not establish

- That the application behaves correctly. Attached evidence files are hashed, and their contents are not read or judged.
- That the APK signature is valid. The certificate fingerprint comes from the v1 signature block, and `apksigner` is not run.
- That the build is reproducible.
- Behavior on any device. `device-performance` stays empty until you attach measured evidence.

## Measured demonstration

A real APK built in an earlier session, `dist/emulator/voltpad.apk` (VoltPad 1.1.0, 4,494,593 bytes, SHA-256 `be1675ad…528fbb`). Input: `examples/voltpad`. Host: Windows, debug build of the CLI, one run. The signing identity is the throwaway key of the demonstration registry from [LAZARUS_REGISTRY.md](LAZARUS_REGISTRY.md), not a release identity. Output is under `dist/lazarus/passport-voltpad/` (gitignored).

| Step | Result |
| --- | --- |
| `passport generate` | exit 0 |
| `passport verify` on the original APK | exit 0, all six checks pass |
| `passport verify` on a copy with one flipped byte | exit 1, `apk-hash` fails: recorded and actual hashes differ |
| `passport verify` on a passport whose permissions were edited | exit 1, `signature` fails |

Facts recorded for that APK: ABI `arm64-v8a`, runtime Cargo features `[keytar, pty, sqlite, zlib]`, 0 packaged adapters, 0 permission strings found, IPC policy present (312 bytes), and static coverage of 16 of 16 detected entries with startup viability `READY`. Core API conformance, functional workflow, native capability and device performance are listed as not provided.

The permission count comes from a string-pool scan of the binary manifest, not from `aapt2`. The Android SDK is not installed on this machine, so no cross-check was run.

## Tests

14 tests cover tampering, a forged signer, HTML escaping, SBOM content, malformed archives and parsers. Run them with `cargo test -p electron2apk-cli --locked passport`. They use a synthetic APK-shaped ZIP, not a built APK.
