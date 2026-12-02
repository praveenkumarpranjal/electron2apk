# IPC bridge and channel enforcement requirements

Retain the existing WebMessageChannel transport and put the scanner's typed contract on the build-to-runtime path.

## Requirement 1

### 1.1

WHEN an app IPC message reaches the bridge, the bridge SHALL accept it only if its channel and direction are present in the packaged allow-list.

### 1.2

WHEN concurrent invokes complete or fail, the bridge SHALL settle each caller once with its matching reply or documented rejection shape.

### 1.3

WHEN the bridge dispatches messages, it SHALL preserve send order from the same sender while correlating invoke replies independently of completion order.

### 1.4

WHEN an IPC payload falls within the supported serialization subset, the bridge SHALL preserve its declared shape and values. IF a payload is outside that subset, THEN the bridge SHALL report the documented rejection or divergence.

### 1.5

IF WebView traffic falls outside the app-assets origin or the authenticated port flow, THEN the bridge SHALL prevent access to native app IPC.
