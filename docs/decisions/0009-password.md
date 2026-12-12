# ADR 0009 · Add profile password encryption to sealed markers

**Implemented · 2026-12-12 · `auth`, `sealed`, `password`, `cli`**

Supersedes the profile password decision in [ADR 0003](0003-keys.md). [ADR 0010](0010-nested-markers.md) supersedes the combined label format below. [ADR 0011](0011-password-updates.md) supersedes the original manual password rotation procedure. Both retain the two required credentials and the key derivation described here.

## Context

The previous verifier stopped an ordinary invocation with the wrong password. A holder of the entry key could still open the ciphertext directly. A protected marker must require the profile password **and** the entry key even if someone deletes the verifier or replaces it with one for a different password.

## Decision

After any required system check, verify the supplied password against the configured Argon2id PHC string. The resulting session owns the verified password in zeroizing storage and the SSH keyring. Neither the verifier nor any part of its hash is an encryption key. The session is dropped before printing exports or launching the command.

`seal` first encrypts with the entry key exactly as before. The resulting binary payload is either an age file (including for PKCS#11) or the original Argon2id payload. With `auth.password`, encrypt the entire payload again. Store only the outer ciphertext and its public metadata. This applies to sealed variables, in-place files and templates. Other sources and system authentication retain their existing access checks.

### Wire format

This original format is now read-only. New writes use [nested markers](0010-nested-markers.md).

`ENC[label,base64]` uses standard base64. The label is `SSH+PASSWORD.V1` or `ARGON2ID.XCHACHA20.POLY1305+PASSWORD.V1`. The decoded payload is:

| Bytes | Meaning |
|---|---|
| 0 | Version byte `0x01` |
| 1–16 | Fresh random salt |
| 17–40 | Fresh random XChaCha20 nonce |
| 41 onward | Encrypted binary inner payload followed by the 16-byte Poly1305 tag |

Derive 32 bytes from the exact UTF-8 password using Argon2id v19, 19,456 KiB, two passes and one lane, with Argon2 associated data `secenv:profile:v1`. This separates the key from the verifier and the entry passphrase derivation even if salts coincide. Use XChaCha20-Poly1305 with the exact ASCII label as AEAD associated data. The outer cost is fixed by the format, independent of the verifier's configurable cost.

### Unlock and migration

| Profile | Key-only marker | Password-wrapped marker |
|---|---|---|
| Without `auth.password` | Open with the entry key | Refuse |
| With `auth.password` | Refuse and suggest `seal --wrap` | Authenticate and decrypt the envelope, then open the inner payload with the entry key |

There is no retry with a weaker policy. Unknown versions, a changed label, a failed tag or a failed inner decryption stop the operation. All documents must decrypt before new plaintext files are written. [Explicit migration](../README.md#migrating-existing-markers) verifies a key-only marker in memory with its original decryption key, drops the recovered text and wraps the original payload. It preserves the recipient set and requires no plaintext staging file. Migration verifies decryptability, not authorship. Review the original before wrapping it.

## Alternatives and consequences

Replacing the entry key with the password would remove a required secret. Storing two independent ways to open the same data key would allow either one to suffice. Nesting authenticated encryption preserves existing recipients, supports sealing with the SSH public key plus password, and avoids changing the age format. It adds one memory-hard derivation per protected marker, including repeated markers. The verifier and each envelope permit offline guessing. Use independent, high-entropy secrets.

Old binaries cannot open the new labels. Existing key-only copies in history remain usable with their old keys. Changing the password requires resealing; a new verifier alone cannot recover data. Someone who already saw a secret, or who saved the inner ciphertext after unwrapping, retains that access. The envelope does not establish a signer, field, profile or generation, and an editable checkout still controls the policy for future seals. `auth.system` is still local. See [T-002](../security/execution.md#t-002), [T-014](../security/identity.md#t-014) and [T-015](../security/identity.md#t-015).

**Revisit:** before changing the KDF, header, rotation workflow or source types. Check compatibility with independent vectors, each missing credential, relabeling, partial migration and failed rendering. See [verification](../security/verification.md#test-05).
