# WebView budget steering

Measure VoltPad on Android 15 arm64 before the touch slice. Record the device, WebView version, build and APK hashes, scenario, sample interval, and raw evidence. Repeat cold launch, warm idle, note editing, and the existing IPC benchmark with touch disabled before comparing the same workload with touch enabled. Include the WebView renderer when attributing memory.

| Budget | Limit and measurement |
| --- | --- |
| Injected JavaScript | Use the measured raw byte count of the existing generated bridge as the upper bound for new injected overlay code. Report bridge, application preload, and overlay bytes separately. Measure the exact bytes served to WebView. |
| Long tasks | The paired run may add no overlay-attributed long tasks and must stay within the baseline run-to-run envelope for the same scenario. Measure with WebView performance traces or a supported long-task observer. Save traces for any overage. |
| RAM | For each scenario, calculate the ceiling from the maximum baseline app-plus-renderer PSS plus the measured spread between baseline run peaks. Record app and renderer PSS separately where available. Report Boa heap separately and identify the measurement source. |

Publish the numeric limits once the device baseline exists. Device performance evidence remains pending until that run.

## Measured limits (emulator baseline, 2026-12-04)

Provisional: measured on the Android 15 arm64 emulator (`sdk_gphone64_arm64`, WebView 124.0.6367.219), not a physical phone. Replace with physical-device numbers when that run exists. Raw data: [touch off](../../docs/evidence/2026-12-04-emulator/budget-touch-off.json), [touch on](../../docs/evidence/2026-12-04-emulator/budget-touch-on.json). Method: [webview-budget.mjs](../../scripts/webview-budget.mjs), 3 cold-start runs per build, each running all four scenarios.

| Budget | Limit | Touch-on result |
| --- | --- | --- |
| Injected JavaScript | Overlay ≤ 5,877 bytes (the generated bridge served in the touch-off build, excluding the 1,443-byte app preload) | **Over budget:** overlay 7,771 bytes (14,070 bytes served in total). Whitespace stripping alone gives 6,732, still over. |
| Long tasks | 0 overlay-attributed long tasks or long animation frames, and per-scenario counts within the touch-off envelope (cold 1, idle 0, edit 0, IPC bench 0–1) | Within: no entry carried overlay script attribution; counts cold 1, idle 0, edit 0, IPC bench 0–1 |
| RAM, app + renderer PSS | cold 124,910 KB · warm idle 132,984 KB · note edit 135,429 KB · IPC bench 137,029 KB | Within: maxima 123,383 / 128,788 / 134,525 / 136,647 KB |

Boa heap, reported separately by the runtime (`boaHeapSource: boa-scope-attributed-allocator`): 2.61–2.64 MB after the IPC benchmark in all six runs.
