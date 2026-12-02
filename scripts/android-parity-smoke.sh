#!/usr/bin/env bash
set -euo pipefail

APK="${1:-dist/voltpad.apk}"
PACKAGE="${E2A_TEST_PACKAGE:-dev.kirowin.voltpad}"
ADB="${ADB_BIN:-adb}"

if [[ "$("$ADB" shell getprop ro.product.cpu.abi | tr -d '\r')" != arm64-v8a ]]; then
  echo "Connect an arm64-v8a Android device." >&2
  exit 1
fi

"$ADB" install -r "$APK"
"$ADB" shell am start -W -n "$PACKAGE/dev.electron2apk.runtime.MainActivity"
echo "On-device, import a text file via SAF, edit and export it, and save a shorter revision."
echo "Force-stop and relaunch, then import the same file and check that only the saved revision remains."
echo "With touch enabled, open Menu and try its accelerator, long-press a note, then test Back."
echo "With telemetry enabled, run electron2apk inspector during the same operations."
"$ADB" logcat -d -s Electron2Apk:I Electron2ApkRt:I E2aInspector:I
