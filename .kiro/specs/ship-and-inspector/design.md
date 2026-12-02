# QR ship and IPC inspector design

Reuse the zero-Gradle builder and verify signatures before serving. Host a tokenized LAN transfer and a small page with the same QR target. Keep this separate from the Android runtime's offline policy. The `--telemetry` runtime path uses bounded structured records and tagged logcat. Correlate timings by request ID while retaining independent renderer and handler clocks.

## Correctness properties

### Property 1

**Validates: Requirements 1.1**

Generate artifact and signing outcomes. Only the verified artifact is offered and the reported digest and size match the bytes served.

Property-based test `pbt_ship_artifact_identity`.

### Property 2

**Validates: Requirements 1.2**

Generate requests, tokens, partial transfers, and time advances. Serving and shutdown follow the transfer state machine.

Property-based test `pbt_ship_transfer_lifecycle`.

### Property 3

**Validates: Requirements 1.3**

Generate event streams, sizes, failures, and overflow. Validate required fields, eviction behavior, redaction, and disabled logging.

Property-based test `pbt_inspector_bounded_event_recording`.

### Property 4

**Validates: Requirements 1.4**

Generate timing, sampling, and loss scenarios. Statistics use only the appropriate measured series and identify absent or incomplete samples.

Property-based test `pbt_inspector_rolling_summary`.
