# Filesystem bridge design

Route filesystem operations through the Rust host callbacks in `android-rt`. Resolve existing targets and ancestors of new targets against canonical app roots before opening files, and validate both sides of a rename. Keep the SAF mirror update and error path in the existing adapter. Use isolated roots for each parity case.

## Correctness properties

### Property 1

**Validates: Requirements 1.1**

Generated paths inside or outside the allowed roots yield the corresponding policy decision, and protected fixture state stays identical on denial.

Property-based test `pbt_fs_canonical_containment`.

### Property 2

**Validates: Requirements 1.2**

Compare operation results and the sorted final tree for generated reads, writes, recursive mkdir, rename-over-existing, readdir, and stat, with binary content represented by hashes.

Property-based test `pbt_fs_operation_state`.

### Property 3

**Validates: Requirements 1.3**

Generated grow, shrink, and grow-again sequences preserve the expected hash and length at every checkpoint.

Property-based test `pbt_fs_truncate_rewrite`.

### Property 4

**Validates: Requirements 1.4**

Generated operation and fixture pairs compare ENOENT, EEXIST, EISDIR, ENOTDIR, and EACCES outcomes and ensure a failed operation has no unexpected final effects.

Property-based test `pbt_fs_error_codes`.
