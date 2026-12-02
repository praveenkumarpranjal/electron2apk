# Seeded property-based parity tasks

- [ ] Expose `parity --seed S --cases N` and keep the existing fixed suite intact. Add seed, case, platform, runtime, and replay metadata.
- [ ] Implement fs sequences covering dot segments, duplicate separators, trailing slashes, NFC/NFD, emoji, RTL, combining marks, 255-byte names, empty and one-byte buffers, and buffers up to 16 MB. Reuse the fs bridge properties.
- [ ] Exercise concurrent IPC through the actual dispatch path with generated delays and payloads. Reuse the IPC bridge properties and cover the SAF, clipboard, and shell contracts.
- [ ] Produce JSON, HTML, and SVG from the measured run. Include the parity result or its explicit availability in the build report.
- [ ] Retain and document one real minimized defect if found, fix it through its owning slice, and rerun. Report an empty defect list if exploration finds none. Add a host-side macos-14 CI job in phase 6.
- [ ] Implement the one-to-one property tests in [the design](design.md) and record verification in [the evidence log](../../../docs/KIRO_USAGE.md).
