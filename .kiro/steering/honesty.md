# Measurement and evidence steering

- Source every numeric claim in reports, the UI, and the README from an actual measured run. Keep the command, input fingerprint, host and device details, and artifact path with the value. Attribute historical results to their recorded run.
- Keep static coverage, startup viability, differential parity, and device-tested behavior distinct. Show the actual coverage numerator and denominator alongside the percentage when available.
- Count properties and generated cases separately. Include the seed, failed and minimized cases, exact known divergence rules, and any skipped scope. A known divergence remains visible even when classified as expected.
- Report handler duration and renderer round-trip separately. Report app PSS and runtime heap under their own labels. Show unavailable samples as unavailable.
- Record actual use of specs, steering, hooks, MCP, and PBT in [KIRO_USAGE.md](../../docs/KIRO_USAGE.md). Only cite Kiro runs with recorded Kiro evidence. If PBT finds a bug, retain the minimized case, fix, and green rerun. If it finds none, record that result.
