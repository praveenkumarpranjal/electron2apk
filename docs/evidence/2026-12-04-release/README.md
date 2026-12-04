# Release Verification Evidence (2026-12-04)

**Target device:** Android 15 `arm64-v8a` emulator (`sdk_gphone64_arm64`, `emulator-5554`), **not a physical phone**. Physical-device verification of the `v0.5.0` touch layer and ship/inspector flows remains pending.

## Artifacts Verified

| Artifact | Package ID | Cold Start (`am start -W`) | SHA-256 |
| --- | --- | --- | --- |
| `voltpad.apk` (default) | `dev.kirowin.voltpad` | `331 ms` | `c455c20ffb3d5d5a028cf0359c2127b7c0b93c1870597337079ded6c38e969f8` |
| `voltpad-touch.apk` (`--touch`) | `dev.kirowin.voltpad.touch` | `235 ms` | `f512f28c7f46e7d986fb0c20765b7240c076297d7be5b97487f8ede0e2fdfef8` |

Runtime `.so` (`libelectron2apk_rt.so`, `arm64-v8a`, `4.22 MB`) SHA-256: `847b1ea26e5e0410f152c4e07b45d48d3e16d02ae11518a9af8af3277d5adc17`.

## Commands Run

```bash
./target/release/electron2apk pack-asar examples/voltpad -o dist/release-v0.5.0/voltpad.asar
./target/release/electron2apk build dist/release-v0.5.0/voltpad.asar -o dist/release-v0.5.0/voltpad.apk \
  --package dev.kirowin.voltpad --name "VoltPad" --runtime-so target/aarch64-linux-android/release/libelectron2apk_rt.so
./target/release/electron2apk build dist/release-v0.5.0/voltpad.asar -o dist/release-v0.5.0/voltpad-touch.apk \
  --package dev.kirowin.voltpad.touch --name "VoltPad Touch" --touch --runtime-so target/aarch64-linux-android/release/libelectron2apk_rt.so

adb install -r dist/release-v0.5.0/voltpad.apk
adb shell am start -W -n dev.kirowin.voltpad/dev.electron2apk.runtime.MainActivity

adb install -r dist/release-v0.5.0/voltpad-touch.apk
adb shell am start -W -n dev.kirowin.voltpad.touch/dev.electron2apk.runtime.MainActivity
```

## Files in This Folder

- [voltpad-default-emulator.png](voltpad-default-emulator.png) — Screenshot on Android 15 emulator (default build)
- [voltpad-default-logcat.txt](voltpad-default-logcat.txt) — Startup logcat (`Initialized Electron main.js -> title='VoltPad' entry='renderer/index.html'`)
- [voltpad-touch-emulator.png](voltpad-touch-emulator.png) — Screenshot on Android 15 emulator (`--touch` build)
- [voltpad-touch-logcat.txt](voltpad-touch-logcat.txt) — Startup logcat (`Initialized Electron main.js -> title='VoltPad' entry='renderer/index.html'`)
