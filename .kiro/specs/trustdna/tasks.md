# TrustDNA tasks

- [x] 1. APK reader: zip facts, adapters, runtime features, binary-manifest strings, certificate block (Req 3, 7)
- [x] 2. Passport model, canonical signing, trust-separated verification (Req 1, 2)
- [x] 3. Evidence categories, input facts, registry links, limitations (Req 4, 5)
- [x] 4. Renderers: text, Markdown, HTML, CycloneDX 1.5, manifest (Req 6)
- [x] 5. CLI: `passport generate|verify|inspect|compare|export`
- [x] 6. Tests for tampering, forged signer, escaping, malformed input
- [x] 7. Demonstration on a real APK with a tampered copy and a tampered passport
- [ ] 8. Run `apksigner verify` when the Android SDK is present and record the result
- [ ] 9. Parse `uses-permission` elements from the binary manifest instead of scanning strings
- [ ] 10. Enumerate the runtime's Rust crates in the SBOM from `Cargo.lock`
- [ ] 11. QR-based passport lookup
- [ ] 12. In-toto or SLSA attestation envelope
- [ ] 13. Generate a passport automatically at the end of `build` (needs the unified pipeline)
- [ ] 14. Reproducible-build comparison
- [ ] 15. Property-based tests for the canonical form and parsers
