# Seeded property-based parity design

Use Rust proptest for deterministic seeded vector generation. Execute identical JSON vectors against Node and Boa with isolated filesystem roots. Normalize reference results to shapes, byte hashes, error codes, file trees, and ordering. Persist seeds and minimized reproductions. Compare dialog, clipboard, and shell at the contract level. Emit “Parity Verified” after a completed run with zero unexplained failures. Otherwise emit “Parity: N divergences” with the observed divergence count and retain the full breakdown in the report.

## Correctness properties

### Property 1

**Validates: Requirements 1.1**

Generate independent seed and case count inputs. Repeated runs agree on vectors and replay an intentionally failing fixture's minimized case.

Property-based test `pbt_parity_seed_reproduction`.

### Property 2

**Validates: Requirements 1.2**

Generate results with equal and differing return shapes, hashes, error codes, final trees, and async order. Comparison identifies the correct differing field.

Property-based test `pbt_parity_observation_comparison`.

### Property 3

**Validates: Requirements 1.3**

Generate summaries with known and unexplained divergences. The badge text depends on unexplained failures and the report keeps property and generated case counts separate.

Property-based test `pbt_parity_report_consistency`.
