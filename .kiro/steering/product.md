# Product steering

electron2apk converts compatible Electron applications to Android APKs. The Kiroween demo uses VoltPad to show a compatibility diagnosis, touch controls, a measured parity run, APK handoff, and on-device IPC inspection. Use the pinned Draw.io fixture to verify that the scanner agrees with the existing analyzer on a larger application.

- Keep `inspect`, `conformance`, `repair`, SAF dialogs, and `--specialize` working throughout the build.
- Keep the build and device demonstration on Apple Silicon macOS and Android 15 arm64. Preserve the zero-Gradle path.
- Use the existing build and runtime as the implementation base. Preserve default app behavior whenever an opt-in feature is disabled.
- Submission belongs in the Frankenstein category. Confirm the official video time limit before recording or publishing. Publish a Draw.io APK only after its license and attribution requirements are verified.
- Prioritize the tracked Kiro workflow and the reproducible test evidence. If time is short, cut the side-by-side preview, then clipboard and shell contract depth, then the parity CI job, then TUI polish. Keep the specs, steering, MCP, both hooks, and PBT.
