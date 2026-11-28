# Autonomous Compatibility Repair Engine (`electron2apk repair`)

Up to v0.4, `electron2apk` only recorded APIs it could not provide. The repair engine now
closes those gaps. It captures how the app used each missing API, generates a candidate adapter,
runs differential tests against desktop Node.js or Electron, and iterates until the tests pass.
It then replays the app with the adapters, and it packages an adapter only after a developer
approves it.

```mermaid
flowchart TD
    A[Launch application] --> B[Detect unsupported API]
    B --> C[Generate candidate adapter]
    C --> D[Run differential tests]
    D -- test failed: failure diff fed back --> C
    D -- passed --> E[Rebuild and replay workload]
    E --> F{Developer approval}
    F -- approve: SHA-256 pinned --> G[build --adapters]
    F -- reject --> H[Never packaged]
```

## 1. Capture: what the runtime records

When an app requires a module that the runtime can't resolve, the runtime no longer hands back
an opaque no-op. It returns a **path-aware recording stub**. Every property read, call, and
`new` on the stub is recorded in `<userData>/__e2a_compat_gaps.json` (schema
`e2a.compat-gaps/v2`):

| Field | Meaning |
| :--- | :--- |
| `module`, `symbol` | e.g. `electron-store`, `new ().get()` |
| `kinds` | `import`, `get`, `call`, `construct` |
| `path` | Structured access path, including the arguments of intermediate calls |
| `samples` | Up to 5 distinct **sanitized** argument lists (strings ≤ 512 chars, depth ≤ 3, functions/bytes/non-finite numbers tagged) |
| `stack` | Boa JS call stack (function names, innermost first) at first observation |
| `requiredFrom` | Directory of the module that issued the `require`/`import` |
| `observed` | What the runtime did instead of the desktop behavior |

On a device, each new piece of evidence is also written to logcat as a single-line
`[CompatGapTrace] {json}` entry, so you can collect it from release (non-debuggable) builds:

```bash
electron2apk repair pull -o device-gaps.json [--device <serial>] [--clear]
```

> **Privacy:** argument samples can contain app data. Capture is bounded and sanitized, but
> review gap reports before you share them.

## 2. Run the loop

```bash
electron2apk repair run path/to/MyApp.asar \
  --workspace e2a-repair \
  --workload e2a-workload.json \   # optional IPC replay
  --gaps device-gaps.json \        # optional device evidence (repeatable)
  --reference-dir path/with/node_modules \
  --generator builtin              # or an external command, see below
```

1. **Launch application.** The app is staged and its main process boots on the host inside the
   same Rust + Boa runtime that ships in `libelectron2apk_rt.so`. Timers settle, then the
   workload is replayed:
   ```json
   { "settleMs": 250,
     "steps": [ { "invoke": "files:list", "args": ["/"] },
                { "send": "telemetry:ping" },
                { "waitMs": 50 } ] }
   ```
2. **Detect unsupported APIs.** Gaps from the host session and any `--gaps` reports are merged
   and grouped by module.
3. **Generate a candidate adapter.** See [Generators](#generators).
4. **Run differential tests.** Vectors are synthesized from the captured signatures (load,
   property reads, and calls/constructs with the captured arguments). One self-contained harness,
   `modules/<slug>/harness.mjs`, runs:
   - on the **desktop reference**: `node` by default, or a desktop Electron binary through
     `--reference-bin` (always run with `ELECTRON_RUN_AS_NODE=1`), loading the **real** module
     from `--reference-dir`;
   - on **android-rt** with the candidate installed.

   Results are compared exactly. The reference runs twice, and any vector whose reference result
   differs between the two runs (time, randomness) is compared **by shape** instead. A candidate
   passes only if every vector passes, the adapter loads, and the run records **no residual
   gaps**. On failure, the failure diff goes back to the generator and the loop repeats, up to
   `--max-attempts` (default 3).

   If no desktop reference can load the module (it isn't installed, or it needs a real Electron
   main process), the module is tested in **contract-only** mode. The module must load, every
   symbol the app called must be a function, and every captured call must complete without
   throwing. Contract-only results are labeled as such everywhere.
5. **Rebuild and replay the workload.** All passing and approved adapters are installed and the
   app is re-launched with the same workload. The engine reports which gap modules were resolved
   and flags regressions: startup that now fails, an IPC step that used to succeed and now
   fails, or a newly introduced gap.
6. **Developer approval.** In an interactive terminal, each passing candidate is shown with its
   test mode, its policy warnings, and its source, followed by an approval prompt. Otherwise:
   ```bash
   electron2apk repair status  --workspace e2a-repair
   electron2apk repair approve <module> --workspace e2a-repair
   electron2apk repair reject  <module> --workspace e2a-repair
   ```
   Approval records the SHA-256 of the exact bytes that passed testing. If the file changed after
   testing, approval is refused.
7. **Package:**
   ```bash
   electron2apk build MyApp.asar -o dist/myapp.apk --adapters e2a-repair
   ```
   `build` re-verifies each adapter's hash against both `approved/manifest.json` and
   `repair.json`, and refuses to package anything that doesn't match. Adapters are installed to
   `assets/app/e2a-adapters/`. The directory name avoids aapt2's default ignore rules for names
   starting with `_` or `.`.

## Safety gates

A generated adapter can reach an APK only after it clears all four gates:

1. **Static policy gate.** This check runs before any code executes. It rejects `__e2a*` runtime
   internals, `eval`, `Function()` construction, `process.binding`/`dlopen`, `require.cache`,
   non-CommonJS output, and sources over 256 KiB. Process spawning, file writes, network I/O, and
   leftover `TODO`s are shown as review warnings.
2. **Differential or contract tests**, plus the residual-gap check.
3. **Explicit developer approval.**
4. **Hash pinning** from test, through approval, to build.

At runtime, an adapter overrides `node_modules` resolution only for its **exact** specifier. It
can never replace built-in runtime modules (`fs`, `electron`, and so on), and adapter file names
containing path separators or starting with `.` are rejected.

## Generators

### `builtin` (default)

1. **Vetted recipes** cover desktop-only modules whose Android semantics are unambiguous:
   `electron-squirrel-startup` → `false`, `electron-is-dev` → `false`, `original-fs` → `fs`, and
   `electron-window-state` → a fixed full-screen geometry with no-op persistence.
2. **Shape synthesizer.** It emits an explicit adapter that mirrors the observed access paths:
   objects, functions, constructors, and chained results. It adopts only values it can justify:
   property constants and **zero-argument** call results that the desktop reference returned
   deterministically. It **never** fits the outputs of calls that take arguments. Semantic gaps
   therefore fail differential testing and go to a developer or an AI-assisted workflow, rather
   than being papered over.

### External command (Kiro or any agent)

```bash
electron2apk repair run MyApp.asar --generator './scripts/kiro-generate.sh'
```

The command runs from the workspace directory and receives:

| Channel | Content |
| :--- | :--- |
| stdin, `$E2A_REPAIR_REQUEST` | JSON request (`e2a.repair.request/v1`): module, gaps, vectors, desktop reference results, previous attempt + failure diff, runtime constraints |
| `$E2A_REPAIR_PROMPT` | The same request rendered as a Markdown prompt |
| `$E2A_REPAIR_OUTPUT` | Path where the adapter source should be written. If nothing is written there, stdout is used (Markdown code fences are stripped) |

For example, a wrapper around the Kiro CLI might look like this. Check the flags against your
installed Kiro CLI version:

```bash
#!/bin/sh
kiro-cli chat --no-interactive --trust-all-tools \
  "$(cat "$E2A_REPAIR_PROMPT") Write only the adapter source to $E2A_REPAIR_OUTPUT."
```

### Kiro spec workflow (IDE)

For every module, the engine writes a Kiro spec at
`<workspace>/.kiro/specs/e2a-repair-<slug>/`:

- `requirements.md`: one EARS acceptance criterion per captured access. For example: *WHEN the app
  evaluates `read("theme")` THEN the adapter SHALL return a value equal to `"dark"`*.
- `design.md`: runtime constraints, the captured evidence (signatures, samples, stacks, observed
  behavior), and the latest failures.
- `tasks.md`: implement `modules/<slug>/adapter.js`, then run `repair verify`, then `approve`.

Open the workspace in Kiro and run the tasks. Then close the loop:

```bash
electron2apk repair verify <module> --workspace e2a-repair
```

## Workspace layout

```
e2a-repair/
  repair.json               # state: status, test mode, hashes per module
  gaps.json                 # merged gap evidence (v2)
  baseline-session.json     # host launch outcome before repair
  REPORT.md
  modules/<slug>/
    gaps.json  vectors.json  harness.mjs  reference.json
    attempt-N/{request.json, prompt.md, adapter.js, report.json}
    adapter.js  report.json # latest candidate + result
  candidates/               # adapter set used for replay
  approved/                 # manifest.json + approved adapters (what `build --adapters` packages)
  .kiro/specs/e2a-repair-<slug>/{requirements,design,tasks}.md
```

## Limitations

- Gaps are captured for **missing modules**, not for missing members of built-in modules such as
  `os` or `fs`.
- The host replay boots only the **main process**. The renderer and preload aren't executed, so
  renderer-only usage has to come from device reports (`repair pull`).
- Contract-only mode can't detect semantic differences. Treat those adapters as reviewed
  Android-specific shims, not as verified desktop equivalents.
- Callback arguments are replayed as no-op probes, and constructed instances are compared by
  type. Instance methods the app actually used are tested as their own vectors.
