# Lazarus Registry requirements

Scope: a persistent, signed, versioned store of developer-approved compatibility adapters that later conversions can reuse. The registry extends the `e2a-repair-*` workflow. It does not replace its approval gates.

## Requirement 1: Signed, content-addressed entries

### 1.1
WHEN an approved adapter is published, the registry SHALL store its bytes under their SHA-256 and SHALL write a manifest in the `e2a.registry.entry/v1` format signed with Ed25519 over a canonical JSON form.

### 1.2
WHEN an adapter with identical source bytes is published again for the same adapter id, the registry SHALL report a duplicate and SHALL NOT create a new version.

### 1.3
IF a published version is requested again with different content, THEN the registry SHALL refuse it, because published versions are immutable.

## Requirement 2: Publication only after approval

### 2.1
WHEN `registry publish` runs, the registry SHALL require that the repair workspace records the module as approved, that the approved bytes match the pinned SHA-256, that the static policy gate passes, and that the latest test report passed.

## Requirement 3: Verification before reuse

### 3.1
WHEN an entry is verified, the registry SHALL check the schema, identifiers, signature against the local trust store, source-object hash, static policy gate, constraint syntax, evidence class, and revocation status.

### 3.2
IF a manifest or its object is modified after signing, THEN verification SHALL fail on the signature or source-object check.

### 3.3
WHERE an entry carries a valid signature, the registry SHALL still reject it when its source fails the static policy gate.

## Requirement 4: Eligibility constraints

### 4.1
WHEN resolving an adapter, the registry SHALL reject a candidate whose tested module-version range excludes the application's module version, whose runtime range excludes the running runtime, whose minimum Android API exceeds the target, or whose required capabilities are unavailable.

### 4.2
IF the application's module version cannot be determined, THEN the registry SHALL reject candidates unless the developer passes `--allow-unknown-version`.

### 4.3
WHEN an adapter declares dependencies on other adapters, the registry SHALL accept it only if each dependency resolves to an eligible entry, and SHALL stop on a dependency cycle or at depth 8.

## Requirement 5: No trust by name

### 5.1
WHEN a registry adapter is eligible, `repair run` SHALL run the application's own vectors against it before use.

### 5.2
IF the adapter fails the application's vectors, THEN `repair run` SHALL record a `reuse-rejected` event and SHALL fall back to the generator.

### 5.3
WHEN a reused adapter passes, its module status SHALL be `awaiting-approval`.

### 5.4
WHERE `--registry-auto-approve` is set, the engine SHALL approve a reused adapter only if the entry is differential-verified and the application's run was also differential. Contract-only reuse SHALL always wait for a developer.

## Requirement 6: Evidence honesty

### 6.1
The registry SHALL derive the evidence class (`unverified`, `contract-only`, `differential-verified`) from the stored evidence at read time and SHALL NOT accept a stored class.

### 6.2
Output that mentions `differential-verified` SHALL state that it covers the captured vectors only. The registry SHALL NOT claim semantic equivalence.

## Requirement 7: Revocation, rollback, quarantine

### 7.1
WHEN an entry is revoked, resolution SHALL reject it and SHALL keep the signed manifest unchanged.

### 7.2
WHEN `registry rollback` runs, resolution SHALL cap at the next lower non-revoked version until a newer version is published.

### 7.3
WHEN an entry fails an integrity check under `verify --quarantine`, or an incoming entry fails sync, the registry SHALL move or hold it in quarantine and SHALL record the reason.

## Requirement 8: Sync from another registry

### 8.1
WHEN `registry sync` imports an entry, the registry SHALL verify its signature against the LOCAL trust store and SHALL ignore the remote's trust directory.

### 8.2
IF an incoming entry has the same id and version as a local entry but different source bytes, THEN the registry SHALL quarantine the incoming entry and SHALL NOT overwrite the local one.

### 8.3
WHERE the remote lists revocations, the registry SHALL apply them only when `--apply-revocations` is set.

## Requirement 9: Measurement

### 9.1
WHEN a module is repaired, the engine SHALL record the generator invocation count and wall-clock milliseconds in the repair state.

### 9.2
WHEN `registry stats` reports reuse, it SHALL print only values recorded in `history.jsonl`.

## Out of scope for this slice

- HTTP or other network sync. The sync source is a local directory.
- Hardware-backed or encrypted storage of the signing key on the host.
- Cross-registry key distribution and key rotation.
- Proving semantic equivalence of adapters.
