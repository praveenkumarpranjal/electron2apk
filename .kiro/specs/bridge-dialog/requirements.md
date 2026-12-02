# SAF dialog bridge requirements

Preserve the select, edit, save, and reopen workflow through Android Storage Access Framework grants and app-owned mirrors.

## Requirement 1

### 1.1

WHEN a user selects a document through an open or save dialog, the bridge SHALL expose an app-owned mirror bound to the granted URI. IF the user cancels, THEN the bridge SHALL leave document state unchanged.

### 1.2

WHEN a mapped document is written successfully, the bridge SHALL truncate to the exact new length, sync the write, and reopen with the saved bytes.

### 1.3

IF truncation or provider sync fails, THEN the bridge SHALL surface EIO to the caller and SHALL avoid reporting the attempted save as successful.
