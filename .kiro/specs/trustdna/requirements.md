# TrustDNA requirements

Scope: a signed compatibility passport for one built APK. The passport records measured facts and attached evidence. It does not score compatibility and does not prove correct behavior.

## Requirement 1: Binding to the APK

### 1.1
WHEN a passport is generated, the generator SHALL record the SHA-256 and byte length of the APK file.

### 1.2
The passport SHALL NOT be embedded in the APK it describes, so that no artifact contains its own hash.

### 1.3
WHEN `passport verify` runs, it SHALL fail if the APK's SHA-256 differs from the recorded value, and it SHALL report the mismatch even when the archive is unreadable.

## Requirement 2: Signature and trust

### 2.1
The passport SHALL be signed with Ed25519 over a canonical JSON form that excludes the signature field.

### 2.2
WHEN any signed field changes, verification SHALL fail on the signature check.

### 2.3
IF the signature is valid but the signer key is not in the trusted set, THEN verification SHALL fail unless `--allow-untrusted` is given, and the output SHALL show the check as waived.

### 2.4
IF a passport carries a public key whose id differs from the recorded signer id, THEN verification SHALL fail.

## Requirement 3: Recorded facts

### 3.1
The passport SHALL record, from the APK itself: ABIs, runtime library hash and Cargo features, packaged adapters with manifest and actual hashes, the IPC policy hash, the touch overlay presence, the telemetry setting, the permission strings, the signing certificate SHA-256, and the bundled dependency names, versions and licenses.

### 3.2
WHEN a packaged adapter's bytes differ from its manifest hash, the passport SHALL record the mismatch and a limitation, and verification SHALL fail the adapter-integrity check.

### 3.3
WHEN a fact cannot be read, the passport SHALL say it is unavailable instead of omitting it silently.

## Requirement 4: Separate evidence categories

### 4.1
The passport SHALL keep seven categories separate: static dependency coverage, startup viability, core API conformance, functional workflow, native capability, security policy, and device performance.

### 4.2
The passport SHALL NOT contain an aggregate compatibility score.

### 4.3
WHEN an evidence file is attached, the passport SHALL record its SHA-256 and size and SHALL state that its contents were not read or judged.

### 4.4
WHEN a category has no evidence, the passport SHALL list it under "not assessed".

### 4.5
WHEN `--input` is given, the passport SHALL record static coverage as a numerator and denominator and the startup viability label, and SHALL label both as static estimates.

## Requirement 5: Provenance and limitations

### 5.1
WHERE a registry is supplied, the passport SHALL link each packaged adapter to a registry entry by source hash, with its evidence class, approval count and current verification result.

### 5.2
WHEN a linked adapter has contract-only evidence, the passport SHALL list that as a limitation.

### 5.3
The passport SHALL always list what was not assessed, including reproducibility and APK signature validation.

## Requirement 6: Outputs

### 6.1
`passport generate` SHALL write the signed JSON, a Markdown report, an HTML report, a CycloneDX 1.5 SBOM, and a portable manifest, all derived from the same passport.

### 6.2
The HTML report SHALL escape every dynamic string and SHALL carry a restrictive Content-Security-Policy.

### 6.3
The portable manifest SHALL state that it is a summary and not independently signed.

### 6.4
The SBOM SHALL state its scope, including that the native runtime's Rust crates are not enumerated.

## Requirement 7: Untrusted input

### 7.1
The APK reader SHALL bound file size, entry count and per-entry read size, and SHALL bounds-check every offset in the binary manifest and certificate parsers.

### 7.2
Malformed or truncated archives SHALL produce an error and SHALL NOT panic.

## Out of scope for this slice

- QR-based passport lookup.
- Validating the APK signature (needs `apksigner`, absent here).
- Parsing the binary manifest into elements. Permissions come from a string-pool scan.
- Enumerating the Rust crate dependencies of the runtime in the SBOM.
- Reproducible-build comparison.
- Interpreting attached evidence files.
- An in-toto or SLSA attestation envelope.
