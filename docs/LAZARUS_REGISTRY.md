# Lazarus Registry

A local, signed, versioned store of developer-approved compatibility adapters. A repair approved for one application can be reused by another, but only after verification and a fresh test against the new application.

Support level: **implemented for local registries and local-directory sync**. Network sync, host key protection, and key rotation are planned. See [FEATURE_SUPPORT_MATRIX.md](FEATURE_SUPPORT_MATRIX.md).

## Commands

```bash
electron2apk registry init                       # create the registry and a local Ed25519 identity
electron2apk registry publish <workspace> <module> \
    --module-versions ">=1.0.0, <2.0.0" [--capability sqlite] [--depends-on other@^1] [--limitation "..."]
electron2apk registry list | search <query>
electron2apk registry verify <id>[@version] [--quarantine]
electron2apk registry resolve <application>     # which entries could apply, and why others cannot
electron2apk registry sync <dir> [--apply-revocations]
electron2apk registry revoke <id@version> --reason "..."
electron2apk registry rollback <id>
electron2apk registry trust <public-key-hex-or-file>
electron2apk registry stats
electron2apk repair run <app> --registry <dir> [--registry-auto-approve] [--android-api 26] [--allow-unknown-version]
```

The registry root defaults to `$E2A_REGISTRY`, then `~/.electron2apk/registry`. `--root <dir>` overrides it.

The proposed `publish <adapter>` form takes a repair workspace plus a module here, because approval state lives in the workspace.

## What reuse requires

For each module with a gap, `repair run --registry` ranks the stored versions and requires all of the following:

1. A valid Ed25519 signature from a key in the local trust store.
2. A source object whose SHA-256 matches the manifest.
3. A pass of the static policy gate on the stored source.
4. The application's module version inside the adapter's tested range.
5. The running runtime version inside the adapter's runtime range.
6. The target Android API at or above the adapter's minimum.
7. Every required native capability available.
8. Resolvable adapter dependencies.
9. No revocation and no rollback cap below the version.
10. A pass of **this application's own vectors** against the adapter.

A name match alone never reaches step 10. A failure at step 10 is logged as `reuse-rejected`, and the normal generator loop runs.

A reused adapter is `awaiting-approval`. `--registry-auto-approve` approves it only when the entry is differential-verified and this application's run was also differential.

## Evidence classes

| Class | Meaning |
| --- | --- |
| `differential-verified` | Every stored vector matched a desktop reference run, and at least one vector went beyond the load check. This covers the captured vectors only. It is not proof of semantic equivalence. |
| `contract-only` | No desktop reference loaded the module. The adapter loaded, the called symbols were functions, and the captured calls did not throw. |
| `unverified` | The recorded evidence does not support either class. |

The class is computed when read, not stored in the manifest.

## Measured demonstration

Isolated demonstration fixtures, not production applications. Two independently packaged synthetic apps (`app-a` with `^1.2.0`, `app-b` with `^1.4.0`) depend on the same desktop-only module `desktop-prefs`. The module is not installed anywhere, so the evidence is `contract-only`. The generator is the built-in shape synthesizer, not an AI model, so "AI calls" below means generator invocations.

| Item | Value |
| --- | --- |
| Command source | The steps in this section, run through `target\debug\electron2apk.exe` |
| Host | Windows, debug build, rustc 1.98.1, Node.js v22.23.4 (not used as a reference here) |
| Runs | 1 per application (no repetition, so no variability estimate) |
| Raw log | `dist/lazarus/demo/` on the machine that ran it (gitignored) |

| | Application A (no registry) | Application B (registry) |
| --- | --- | --- |
| Generator invocations | 1 | 0 |
| Per-module repair time recorded by the engine | 117 ms | 114 ms |
| Registry entry used | none | `desktop-prefs@1.0.0` |
| Application-specific verification | not applicable | 90 ms |
| Result status | awaiting-approval | awaiting-approval |

What this shows: B made no generator call and reused a verified entry. What it does not show: a time saving. The built-in generator is nearly instant, so the two times are close. A saving in time and model calls would appear with an external generator such as a Kiro wrapper. That has not been measured.

## Security notes

- The signing seed lives in `identity/signing.key`. On Unix it is set to mode 0600. On Windows it relies on the user profile ACL. It is not encrypted, and any process running as the same user can read it.
- Sync trusts only keys already in the local trust store. Adding a key is an explicit `registry trust` command.
- Remote revocations are ignored unless `--apply-revocations` is set, since a hostile remote could otherwise revoke everything.
- The static policy gate is a text-level filter. It is not a sandbox. Registry reuse keeps the existing developer approval step for that reason.
- Entry fields such as `approver` come from environment variables and are not authenticated identities.

## Tests

15 registry tests cover signing, tampering, policy bypass, constraints, dependencies, reuse, fallback, revocation, rollback, quarantine, sync trust, and module-version discovery. Run them with `cargo test -p electron2apk-cli --locked registry`.

## MCP tools and hooks

Read-only MCP tools (`electron2apk-mcp`): `registry_search`, `registry_verify`, and `passport_verify`. They run the CLI with an argument array, accept only workspace paths and short tokens that cannot start with `-`, never pass `--quarantine` or `--allow-untrusted`, and need no `confirm` because they change nothing.

The hooks in `.kiro/hooks/lazarus-registry-passport.json` only propose commands for review. Publishing, signing and passport generation stay manual.