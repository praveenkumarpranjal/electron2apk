# Seeded property-based parity requirements

Extend `conformance/suite.mjs` with a shared vector path while preserving its existing fixed cases and command behavior.

## Requirement 1

### 1.1

WHEN parity runs with a recorded seed and case count, the runner SHALL reproduce the vector order and SHALL shrink an unexplained failure to a replayable case.

### 1.2

WHEN Node and Boa run the same vector, the parity runner SHALL compare every configured observation and SHALL classify any difference explicitly.

### 1.3

WHEN parity writes JSON, HTML, and SVG, each output SHALL derive its result from the same run and SHALL show or link to the complete divergence record.
