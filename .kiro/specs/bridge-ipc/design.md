# IPC bridge and channel enforcement design

Version the contract and record channel, direction, known argument or event shape, source locations, and type uncertainty. Package a deterministic policy derived from it. Enforce app permissions at renderer ingress and native runtime dispatch, and enforce event direction before renderer delivery. Keep private protocol messages in a separate explicit table. Use exact reviewed entries for dynamic channels.

## Correctness properties

### Property 1

**Validates: Requirements 1.1**

Generate contract entries and message directions. Only exact declared pairs reach app dispatch, including when private message names are present.

Property-based test `pbt_ipc_declared_channel_direction`.

### Property 2

**Validates: Requirements 1.2**

Generate request IDs, payloads, handler delays, and throws. Each request has one terminal result with the same correlation ID and expected payload or error shape.

Property-based test `pbt_ipc_correlated_completion`.

### Property 3

**Validates: Requirements 1.3**

Generate mixed sends and delayed invokes. Send delivery follows the defined order, and completion order never changes reply ownership.

Property-based test `pbt_ipc_ordering_contract`.

### Property 4

**Validates: Requirements 1.4**

Generate nested supported values and explicit unsupported cases. Exercise the same limits and error normalization across transports.

Property-based test `pbt_ipc_payload_contract`.

### Property 5

**Validates: Requirements 1.5**

Generate origin, frame, and handshake states for the policy model. Exercise the generated shell's binding and denial on the target device separately.

Property-based test `pbt_ipc_handshake_policy`.
