# WebView budget steering

Measure VoltPad on Android 15 arm64 before the touch slice. Record the device, WebView version, build and APK hashes, scenario, sample interval, and raw evidence. Repeat cold launch, warm idle, note editing, and the existing IPC benchmark with touch disabled before comparing the same workload with touch enabled. Include the WebView renderer when attributing memory.

| Budget | Limit and measurement |
| --- | --- |
| Injected JavaScript | Use the measured raw byte count of the existing generated bridge as the upper bound for new injected overlay code. Report bridge, application preload, and overlay bytes separately. Measure the exact bytes served to WebView. |
| Long tasks | The paired run may add no overlay-attributed long tasks and must stay within the baseline run-to-run envelope for the same scenario. Measure with WebView performance traces or a supported long-task observer. Save traces for any overage. |
| RAM | For each scenario, calculate the ceiling from the maximum baseline app-plus-renderer PSS plus the measured spread between baseline run peaks. Record app and renderer PSS separately where available. Report Boa heap separately and identify the measurement source. |

Publish the numeric limits once the device baseline exists. Device performance evidence remains pending until that run.
