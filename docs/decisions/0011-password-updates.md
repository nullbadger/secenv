# ADR 0011 · Change the password layer across a profile

**Implemented · 2026-12-12 · `auth::change`, `cli::password`, `manifest::edit`, `render::password`**

## Context

Copying a new verifier into a profile cannot change the password on its ciphertext. Updating each marker separately risks leaving a mixture that no single invocation can unlock. The [nested marker format](0010-nested-markers.md) lets the operator update these markers without decrypting the application secret.

## Decision

`auth password set` and `unset` select one profile. Require its current system check and verify any existing password before authorizing the change. The default terminal workflow confirms a new password twice. `--password-stdin` accepts a bounded sequence of lines from a non-terminal. Print neither credentials nor the verifier.

| Operation | Inputs | Result |
|---|---|---|
| First `set` | New password | New verifier and one fresh envelope around each entry marker |
| Subsequent `set` | Current and new passwords | Authenticate each existing envelope, check the inner algorithm, then rewrap. Also wrap key-only entries left from a verifier-only profile |
| `unset` | Current password | Authenticate each envelope, retain the entry marker and remove `auth.password`. Refuse absent protection or mixed key-only entries |

The operation never resolves entry keys. It verifies the password layer and marker shape, not whether the intended entry key can decrypt the inner payload. `seal --wrap` remains available to verify and wrap an individual key-only value using its decryption key. Neither operation proves authorship.

## Persistence and recovery

Locate literal fields in the original config, apply narrow text edits and reparse. Compare the full resolved HOCON tree with the expected change, including helper sections and other profiles. Refuse ambiguous substitutions, duplicate targeted assignments and shared sealed sources. For documents, replace quoted markers and compare the parsed trees after accounting for the password layer. Do not render templates, launch the application or invoke providers.

Prepare the replacements in memory. Lock the input files, check original bytes and permissions again before each publication and record the original in the private journal. Publish document sources first and the config last. Use an atomic replacement for each path. On success, discard the journal to commit. On failure, attempt reverse-order undo. The guard and later recovery use the [existing journal protocol](0004-recovery.md).

This is not a filesystem transaction. Another reader can see a mixed revision. A crash, unreachable path, concurrent editor or loss of the state directory can defeat rollback. The journal can contain an entire previous config, including literal secrets it already contained, and old key-only markers. Protect the state directory accordingly. Retain both passwords until the complete update is verified. See [interruption response](../operations.md#after-interruption).

## Alternatives and consequences

Resealing application plaintext would require the entry keys and expose plaintext during rotation. Serializing the entire resolved config would discard comments and freeze substitutions. Targeted editing preserves unrelated text but can refuse valid complex inputs. A password update cannot revoke access to older copies. Rotate upstream credentials separately where needed.

**Revisit:** before widening HOCON editing, changing recovery scope or allowing concurrent project updates. See [X55](../assurance/evidence.md#x55) and [X56](../assurance/evidence.md#x56).
