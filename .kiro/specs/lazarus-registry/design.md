# Lazarus Registry design

## Placement

`crates/electron2apk-cli/src/repair/registry/` is a child module of the repair engine. It reuses the engine's `test_candidate`, `module_dir`, `read_json`, `load_state`, `slugify`, and the static `policy_check`. No repair behavior changes when `--registry` is absent.

| File | Role |
| --- | --- |
| `model.rs` | Entry schema, canonical JSON, Ed25519 signing (`ed25519-dalek`), SHA-256 (`sha2`), evidence classes |
| `mod.rs` | Store: init, trust, publish, verify, resolve, revoke, rollback, quarantine, sync, stats, `try_reuse` |
| `tests.rs` | Behavior tests that run the real repair loop on fixture apps |

## Store layout

```text
registry.json  state.json  history.jsonl
objects/<sha256>.js            content-addressed adapter bytes
entries/<id>/<version>.json    signed manifests
trust/<keyId>.pub              accepted signers
identity/signing.key           local seed, never synced
quarantine/<id>/*.json
```

Revocation, rollback caps, and quarantine live in `state.json`, outside the signed manifest.

## Resolution pipeline

```text
gap module -> entries for slug(module) -> verify -> constraints -> dependencies
          -> eligible candidates (best version first)
          -> run THIS application's vectors against each (test_candidate)
          -> first pass: reuse, status awaiting-approval
          -> none: existing generator loop
```

## Decisions

1. **Signature plus local trust store.** A manifest is accepted only if its signer key id is in `trust/`. Sync never imports the remote's trust.
2. **Evidence class is derived.** `Evidence::confidence()` computes the class from counts and mode. A manifest cannot assert a higher class.
3. **Reuse re-tests.** Eligibility only permits a test run. Version ranges and signatures say nothing about whether the adapter satisfies a different application's calls.
4. **Module version source is labelled.** `installed` comes from `node_modules`. `declared-range-minimum` is the lowest version a `package.json` range allows, an estimate.
5. **Canonical JSON.** Keys sorted recursively, compact separators. The `signature` field is excluded from the signed bytes.
6. **Immutable versions.** Re-publishing different bytes under an existing version fails. Identical bytes dedupe.
7. **Bounded reads.** Manifests are limited to 1 MiB and objects to 256 KiB. Identifiers are checked as single path components.

## Correctness properties

| Tag | Property | Test |
| --- | --- | --- |
| P1 (Req 1.1, 3.2) | Any change to a signed manifest field invalidates verification. | `model::tests::signature_round_trip_and_tamper_detection`, `tampering_with_object_or_manifest_is_detected` |
| P2 (Req 1.2) | Publishing identical bytes twice yields one entry and one object. | `publish_requires_approval_then_dedupes_and_signs` |
| P3 (Req 2.1) | Unapproved adapters cannot be published. | `publish_requires_approval_then_dedupes_and_signs` |
| P4 (Req 3.3) | A valid signature does not bypass the policy gate. | `a_valid_signature_does_not_bypass_the_policy_gate` |
| P5 (Req 4.1, 4.2) | Each constraint independently makes a candidate ineligible. | `constraints_gate_eligibility` |
| P6 (Req 4.3) | A revoked dependency makes its dependent ineligible. | `dependencies_must_resolve` |
| P7 (Req 5.1-5.3, 9.1) | A second application reuses a verified adapter with zero generator invocations. | `second_application_reuses_verified_adapter_without_generating` |
| P8 (Req 5.2) | An adapter that fails this application's vectors is not used. | `name_match_alone_is_not_trusted` |
| P9 (Req 5.4, 6.1) | Contract-only reuse is never auto-approved. | `second_application_reuses_verified_adapter_without_generating` |
| P10 (Req 7.1, 7.2) | Revocation and rollback change resolution, and a new publish clears the cap. | `revocation_and_rollback_change_resolution` |
| P11 (Req 8.1-8.3) | Sync requires a locally trusted signer, quarantines conflicts, and applies revocations only on request. | `sync_requires_a_locally_trusted_signer_and_quarantines_conflicts` |
| P12 (Req 1.1) | Manifest serialization is canonical and stable. | `manifest_files_are_deterministic`, `canonical_form_ignores_key_order_and_whitespace` |

These are example-based tests. No proptest suite covers the registry yet.

## Failure conditions

- Unknown registry root: every command except `init` fails with an explicit message.
- Unreadable or oversized manifests are skipped during listing and quarantined during sync.
- A sync source without `registry.json` is refused.
