# IPC Chimera scanner, autopsy, and bloat design

Create `e2a-scan` around a bounded resolver for staged app files. Parse package main, preload expressions, and local imports or requires. Collect syntax-backed provenance and classify observations with the existing analyzer. Reports use the existing score inputs and startup viability rules. Bloat reads the input file size or a bundle's file-size sum, the staged payload total, the APK file size, and the uncompressed size of the arm64 runtime ZIP entry. Compute reduction against the input size and report an unavailable reduction for an empty input.

## Correctness properties

### Property 1

**Validates: Requirements 1.1**

Generate local module graphs, resolution expressions, and cycles. Check stable bounded traversal and explicit unresolved-site diagnostics.

Property-based test `pbt_scan_bounded_entrypoints`.

### Property 2

**Validates: Requirements 1.2**

Generate aliases, imports, calls, native package markers, and IPC edges. Assert provenance, classifications, directions, and deterministic ordering.

Property-based test `pbt_scan_symbol_and_channel_inventory`.

### Property 3

**Validates: Requirements 1.3**

Generate valid and invalid source bytes independently of filenames and assert deterministic, bounded failure behavior.

Property-based test `pbt_scan_arbitrary_source_no_panic`.

### Property 4

**Validates: Requirements 1.4**

Generate analyzer inputs and compare the report model in every output format. Native markers without a repository adapter remain blocked.

Property-based test `pbt_scan_coverage_matches_inspect`.

### Property 5

**Validates: Requirements 1.5**

Generate small staged trees and APK fixtures and compare reported values to independent byte counts and reductions.

Property-based test `pbt_bloat_from_artifact_bytes`.
