# Opt-in touch layer design

Keep callbacks in the main process. Serialize menu data, use opaque item IDs, and route selection on allow-listed messages. Normalize accelerators before making them available to the command pill. Use the native activity for Back forwarding and platform haptic feedback. Isolate overlay styles and deduplicate gesture handling with the existing preload.

## Correctness properties

### Property 1

**Validates: Requirements 1.1**

Generate nested templates and selections. Menu data has a stable shape and each enabled ID resolves to exactly its own handler.

Property-based test `pbt_touch_menu_selection_identity`.

### Property 2

**Validates: Requirements 1.2**

Generate token forms, aliases, duplicates, and malformed strings. CmdOrCtrl normalizes to Ctrl, and accepted forms keep a deterministic command identity.

Property-based test `pbt_touch_accelerator_normalization`.

### Property 3

**Validates: Requirements 1.3**

Generate pointer and timer sequences including movement, cancellation, and an existing handler. Only an eligible interaction fires once.

Property-based test `pbt_touch_long_press_state`.

### Property 4

**Validates: Requirements 1.4**

Generate modal, history, and press-timing states. Each press chooses one action in the declared priority order.

Property-based test `pbt_touch_back_priority`.

### Property 5

**Validates: Requirements 1.5**

Generate feature flag combinations and compare injected code and message policy against the selected feature set.

Property-based test `pbt_touch_feature_isolation`.
