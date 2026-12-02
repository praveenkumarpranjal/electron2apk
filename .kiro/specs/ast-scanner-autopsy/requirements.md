# IPC Chimera scanner, autopsy, and bloat requirements

Add a Rust AST scanner and make the resulting diagnosis available in text, JSON, and self-contained HTML.

## Requirement 1

### 1.1

WHEN an Electron input can be staged, the scanner SHALL resolve its main and statically recognizable preloads, follow local requires and imports within a documented bound, and flag dynamic or unresolved sites.

### 1.2

WHEN the scanner encounters Electron or Node usage, package-native markers, or IPC declarations, the scanner SHALL emit ordered evidence, the required classifications, and a typed IPC contract with dynamic sites identified.

### 1.3

IF parser input contains arbitrary bytes or malformed syntax, THEN the scanner SHALL return a diagnostic or partial result without panicking.

### 1.4

WHEN autopsy renders a supported app report, it SHALL agree with inspect on coverage and startup viability and SHALL use replacement hints only for repository adapters.

### 1.5

WHEN bloat analyzes an input and an APK, it SHALL compute input, extracted, APK, runtime, and reduction values from the supplied files.
