# Clipboard and shell bridge contracts design

Reuse the `electronMod` clipboard functions and the existing external intent routing. Keep clipboard contents out of logs. Evaluate shell requests against the offline policy, including allowed schemes and the requirement for explicit user action. Hold richer support until the required features are complete.

## Correctness properties

### Property 1

**Validates: Requirements 1.1**

Generate empty, Unicode, multiline, and ordinary text. Verify the round-trip and verify that the contract emits no clipboard contents in logs.

Property-based test `pbt_clipboard_supported_text`.

### Property 2

**Validates: Requirements 1.2**

Generate URI shapes and action states. Confirm that only the intended platform handoff is recorded and no app runtime networking is initiated.

Property-based test `pbt_shell_handoff_policy`.
