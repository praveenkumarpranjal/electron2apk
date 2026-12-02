# Filesystem bridge requirements

Preserve the existing `fs` and `fs/promises` entry points and make the sandbox and file effects observable in the parity harness.

## Requirement 1

### 1.1

WHEN an app submits a relative or absolute filesystem path, the bridge SHALL allow access only within canonical app-owned roots and SHALL reject escaping paths before I/O.

### 1.2

WHEN an app runs a sequence of supported filesystem operations, the bridge SHALL preserve the reference-visible file contents, metadata shape, directory entries, and relevant error codes.

### 1.3

WHEN an app grows, shrinks, or rewrites a file, the bridge SHALL return the exact bytes and length of the latest successful write.

### 1.4

IF a bridged operation encounters a missing entry, an existing entry, a directory/file type mismatch, or a permission failure, THEN the bridge SHALL expose the corresponding stable error code for covered operations.
