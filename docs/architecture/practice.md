# Comparison with current practice

This chapter compares the 2026-12-12 design with established patterns for secret delivery. It is a design comparison, not a compliance assessment. External references describe techniques; the [control inventory](../security/controls.md) records what secenv actually does.

## Choose the smallest exposure window

| Pattern | What it improves | What it costs or leaves exposed | Fit for secenv |
|---|---|---|---|
| Short-lived workload identity | Avoids distributing a long-lived private key to every job; credentials expire | Requires an issuer and narrow trust policy. A compromised job can still act until expiry | Prefer for CI where the consumer supports federation. Keep the privilege decision outside the checkout |
| Direct secret retrieval by the consumer | Removes a wrapper and the work-tree copy | The application must implement identity, renewal and redaction. Its memory and output remain in scope | Prefer when the application can already use its platform identity |
| Anonymous pipe or inherited file descriptor | No ordinary pathname to commit, copy or lose on process death | Requires consumer support, deliberate descriptor inheritance and control of descendants | Candidate for new integrations. No such public delivery mode today |
| Verified private memory-backed file | Supports pathname-based tools without a persistent project output | Swap, hibernation, open handles and copies remain. A directory name alone does not prove backing storage | Proposed in [ADR 0008](../decisions/0008-delivery.md). Fail closed if the requested storage class is unavailable |
| Environment scoped to a command | Works with existing applications without modifying files | Process inspection, subprocess inheritance and accidental logging | Implemented. Prefer this to exporting into a long-lived shell when the tool supports it |
| Temporary work-tree file with undo | Compatible with tools that require fixed paths | Requires durable state, exclusive access and reachable paths. Git and backup copies are independent | Implemented in [ADR 0004](../decisions/0004-recovery.md). Choose separate ignored outputs before in-place replacement |

The decision turns on the consumer interface and the storage requirement. `0600` controls other accounts' access; it does not control processes running under the same account. Unlinking removes a name. Overwriting affects a live inode. Neither operation recalls an independent copy.

## Confidentiality, origin and freshness

The [age format](https://age-encryption.org/v1) protects encrypted content. A recipient public key is sufficient to create an age ciphertext. [Profile encryption](../decisions/0009-password.md) additionally requires the password to produce a valid envelope. A shared password identifies no individual author. Neither layer detects replay under the same credentials.

For multi-writer deployments, verify a signature against an independently trusted signer. Cover the intended profile, field, recipient and surrounding policy as well as the ciphertext. Authenticate the context of each entry. A previous valid signature can still be replayed; rollback resistance requires independent state about the minimum accepted generation. These controls have distinct test cases in [REQ-020](../security/requirements.md#req-020) and [REQ-022](../security/requirements.md#req-022).

Use separate keys per privilege domain. Removing a recipient from future ciphertext does not revoke their copy of an old key or invalidate credentials in history. Rotate the actual upstream secrets too. Compare the [SOPS design](https://github.com/getsops/sops#how-it-works) for per-document data keys, multiple recipients and integrity checks. A document integrity check alone is not a publisher identity or a freshness policy.

## Standards and engineering consequences

| Reference | Consequence for this design |
|---|---|
| [RFC 9106: Argon2](https://www.rfc-editor.org/rfc/rfc9106) and [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) | The current 19 MiB, two-pass, one-lane setting matches one OWASP minimum profile. It is not a universal target. Benchmark verification on supported hosts; version any change to the sealed format. A public verifier or encrypted history enables offline guessing |
| [RFC 6901: JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901) and [RFC 8259: JSON interoperability](https://www.rfc-editor.org/rfc/rfc8259) | Validate pointer syntax independently of selecting a string. Define behavior for duplicate keys, large numbers and ambiguous HOCON conversions before promising round-trip fidelity |
| [XDG Base Directory specification](https://specifications.freedesktop.org/basedir-spec/latest/) and [Linux tmpfs](https://docs.kernel.org/filesystems/tmpfs.html) | Durable recovery state and ephemeral output require different lifetimes. Runtime directories do not guarantee non-swappable memory. Verify mounts and expiry assumptions |
| [OWASP secrets management guidance](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) | Limit identity scope, prefer short leases, make rotation operational and keep values out of telemetry. Verify what provider tools persist, not only what the parent logs |
| [SLSA build provenance](https://slsa.dev/spec/v1.1/provenance) and [The Update Framework](https://theupdateframework.github.io/specification/latest/) | Bind artifacts to reviewed source and the expected builder. Distribution also needs a trusted root, signer verification and freshness. A checksum from the same download location is insufficient |

## How to decide on a change

Start with an observed problem in the [finding register](../assurance/findings.md). Identify the trust boundary and the owner who can enforce the improvement. Record the rejected alternatives and a falsifiable acceptance test in an [ADR](../decisions/index.md). Reassess the remaining threat after testing on each supported platform.
