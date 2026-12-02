# Clipboard and shell bridge contracts requirements

Cover the current text clipboard and permitted external-intent surface at the contract level.

## Requirement 1

### 1.1

WHEN an app writes supported text to the clipboard and reads it back without an intervening write, the bridge SHALL return the same text.

### 1.2

WHEN an app requests an external OS handoff, the shell bridge SHALL dispatch it only for a permitted URI scheme and an explicit foreground user action.
