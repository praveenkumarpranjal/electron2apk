# SAF dialog bridge design

Model picker selection, cancellation, mirror association, write, sync, and reopen separately. Keep Android intents and provider interaction in generated Java behind the existing Rust adapter. Verify provider behavior on-device and use a deterministic model for host-generated cases.

## Correctness properties

### Property 1

**Validates: Requirements 1.1**

Generated picker outcomes and grant states yield only the expected association or a cancellation with unchanged state.

Property-based test `pbt_saf_selection_transitions`.

### Property 2

**Validates: Requirements 1.2**

Generate write lengths and sequences. A successful provider trace includes truncate and sync, and reopening matches the last persisted hash.

Property-based test `pbt_saf_synced_reopen`.

### Property 3

**Validates: Requirements 1.3**

Generate faults at each write stage and assert the correct error outcome and observable state transitions.

Property-based test `pbt_saf_write_failure_state`.
