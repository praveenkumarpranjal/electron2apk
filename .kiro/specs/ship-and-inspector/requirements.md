# QR ship and IPC inspector requirements

Deliver a verified APK from the host and make opt-in device IPC timing visible during the demonstration.

## Requirement 1

### 1.1

WHEN ship completes a build successfully, it SHALL verify the APK signature and report the digest and length of the exact APK it offers.

### 1.2

WHILE the LAN transfer is active, the server SHALL authorize only the random-token APK route and SHALL stop after a successful download or the deadline.

### 1.3

WHEN telemetry is enabled, the runtime SHALL emit bounded payload-free IPC events and periodic separately labeled PSS and runtime heap samples.

### 1.4

WHEN inspector receives structured logcat records, it SHALL display independent round-trip and handler statistics, calls per second, and memory history.
