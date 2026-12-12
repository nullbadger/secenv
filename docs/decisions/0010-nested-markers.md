# ADR 0010 · Encrypt a complete marker inside the password marker

**Implemented · 2026-12-12 · `sealed`, `manifest::sealed`**

Supersedes the wire format in [ADR 0009](0009-password.md#wire-format).

## Context

Combined labels encode every pair of entry and password algorithms. Both entry algorithms already have a complete, parseable representation. The outer layer can protect that representation without knowing which entry algorithm it contains.

## Decision

`seal` and `seal --wrap` use `ENC[PASSWORD.V1,<base64>]`. The encrypted message is the exact UTF-8 text of one `ENC[SSH,…]` or `ENC[ARGON2ID.XCHACHA20.POLY1305,…]` marker, including the brackets and standard base64 payload, without quotes or a trailing newline. The version byte, salt, nonce, Argon2id parameters and XChaCha20-Poly1305 layout follow ADR 0009. The AEAD associated data is the ASCII string `PASSWORD.V1`.

`unlock` authenticates the outer envelope and parses the recovered text once. It requires one key-only `sealed::Entry` whose algorithm matches the configured secret. Plaintext, concatenated markers, another password envelope and malformed input fail before entry decryption. The final decrypted value is application data, even if it resembles a marker. No recursive evaluation occurs.

## Alternatives and consequences

Putting an intact entry marker visibly inside the outer brackets would expose it to anyone with the entry key alone. Encrypting it hides the label in the marker, though the configuration can still identify the algorithm. The second base64 encoding increases storage size. The algorithm check for a nested entry moves from config loading to unlock.

Earlier combined labels remain readable with their original authenticated labels and binary payloads. There is no fallback between formats. Both protected formats require both credentials. `--wrap` rejects either protected format to prevent accidental double wrapping.

**Verification:** [X54](../assurance/evidence.md#x54) covers an independent vector, exact inner text, invalid nesting, algorithm mismatch and compatibility. Revisit before allowing any additional nesting depth.
