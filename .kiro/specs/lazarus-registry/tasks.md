# Lazarus Registry tasks

- [x] 1. Manifest model, canonical JSON, Ed25519 signing, derived evidence class (Req 1, 6)
- [x] 2. Store: init, trust, content-addressed objects, bounded reads (Req 1)
- [x] 3. Publish from an approved repair workspace with dedupe and immutable versions (Req 1.2, 1.3, 2)
- [x] 4. Verify: signature, object hash, policy gate, constraints, revocation (Req 3)
- [x] 5. Resolve with version, runtime, Android API, capability, and dependency constraints (Req 4)
- [x] 6. Reuse inside `repair run` with application-specific re-testing and fallback (Req 5)
- [x] 7. Revoke, rollback, quarantine (Req 7)
- [x] 8. Sync from a local registry directory with local-trust verification (Req 8)
- [x] 9. Measurement fields in repair state and `registry stats` (Req 9)
- [x] 10. CLI: `registry init|list|search|publish|verify|resolve|sync|revoke|rollback|trust|stats` and `repair run --registry`
- [ ] 11. Property-based tests for canonical JSON and version resolution (`proptest`)
- [ ] 12. Network sync with transport authentication
- [ ] 13. Encrypted or OS-keystore storage for the host signing key
- [ ] 14. Key rotation and trust delegation
- [ ] 15. Draw.io-scale reuse demonstration with a differential reference (needs the real desktop module installed)
