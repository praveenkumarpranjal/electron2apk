# TrustDNA design

## Placement

`crates/electron2apk-cli/src/passport/` is a new module. It reuses the registry's canonical JSON, hashing and Ed25519 helpers, the repair engine's `Registry` for provenance links, the toolchain's runtime-feature reader, and the analyzer for input facts.

| File | Role |
| --- | --- |
| `apk.rs` | Read-only APK inspection: zip facts, adapters, binary-manifest string pool, v1 certificate block |
| `mod.rs` | Passport model, generation, signing, verification, inspect, compare, export |
| `render.rs` | Text, Markdown, HTML, CycloneDX 1.5 and manifest renderers |
| `tests.rs` | Behavior tests on a synthetic APK-shaped ZIP |

## Binding without circular hashing

The passport lives outside the APK and records the APK's SHA-256. The passport's own SHA-256 appears only in the manifest and SBOM, which are derived from it.

```text
APK bytes -> sha256 -> passport.apk.sha256 -> canonical JSON -> Ed25519 signature
```

## Decisions

1. **One passport, many views.** Every renderer reads the same `Passport`, so reports cannot disagree with the signed data.
2. **Embedded signer key, external trust.** The passport carries the signer's public key so its signature can be checked offline. Trust is a separate decision made with `--trusted-key` or a registry trust store.
3. **Hash first.** `verify` hashes the file before parsing it, so an unreadable archive still reports a hash mismatch. A separate `apk-readable` check covers parse failures.
4. **Evidence is attached, not judged.** Attached files are hashed. The generator does not parse conformance or workflow results, because a reader that guesses at formats could mark a failing run as passing.
5. **Facts versus results.** The `security-policy` category holds static facts (permission strings, IPC policy hash). It does not claim a policy test ran.
6. **Bounded parsing.** APK size, entry count and read sizes are capped. Binary-manifest and DER readers use checked offsets.

## Correctness properties

| Tag | Property | Test |
| --- | --- | --- |
| P1 (Req 1.1, 3.1) | Facts match the APK bytes and a fresh inspection. | `passport_records_apk_facts_and_verifies` |
| P2 (Req 1.3) | A modified or truncated APK fails the hash check. | `modified_apk_fails_verification`, `unreadable_apk_still_reports_a_hash_mismatch` |
| P3 (Req 2.2) | Editing any signed field fails the signature check. | `modified_passport_or_foreign_signer_fails` |
| P4 (Req 2.3, 2.4) | A valid signature from an untrusted or mismatched key fails. | `modified_passport_or_foreign_signer_fails` |
| P5 (Req 3.2) | Adapter bytes that differ from the manifest fail adapter integrity. | `modified_apk_fails_verification` |
| P6 (Req 4.1-4.4) | Categories stay separate, there is no score, and unprovided categories are listed. | `evidence_categories_stay_separate_and_unprovided_ones_are_named` |
| P7 (Req 5.1) | A missing registry entry is reported, not assumed. | `registry_link_reports_missing_provenance` |
| P8 (Req 6.1, 6.3) | All five outputs are written and agree. | `generate_requires_a_signing_key_and_writes_all_outputs` |
| P9 (Req 6.2) | Untrusted text is escaped in HTML. | `html_report_escapes_untrusted_text` |
| P10 (Req 6.4) | The SBOM lists dependencies, adapters and the runtime with versions and licenses. | `cyclonedx_sbom_lists_dependencies_adapters_and_runtime` |
| P11 (Req 7) | Truncated or hostile manifests, certificates and archives do not panic. | `malformed_manifests_do_not_panic`, `certificate_is_extracted_and_fingerprinted`, `oversized_or_malformed_inputs_are_rejected_without_panics` |

These are example-based tests. The truncation loops in P11 sweep every prefix of a fixture but are not randomized.

## Known weaknesses

- The permission list is a string scan. A permission-like string that is not a `uses-permission` element would be listed, and an unusual encoding could be missed.
- The certificate fingerprint comes from the v1 signature block. APKs signed only with v2 or v3 schemes may have no such block, and the passport then reports the certificate as unavailable.
- Signing keys are plain hex files. See the registry's security notes.
