# ADR 0002 · Share the host policy and separate executable lookup

**Implemented · 2026-12-12 · `environment`, `provider`, `child`**

## Context

The child and providers need a small common operating environment. Broad inheritance can expose unrelated credentials. Secret-source names may be declared on a different profile in the same config.

## Decision

Capture and remove all declared source variables before workers start. Choose inheritance or a built-in allowlist extended by whole-name patterns. Apply imports in order, remove source names from imported values, then apply explicit profile variables. A same-named explicit variable supplies its own value. It does not restore the captured bytes.

Providers use the host search path to locate their executable, then receive a restricted search path and the allowed host environment. Only the final child gets the profile values. Its initial bare program name uses its own effective `PATH`.

## Alternatives and consequences

Separate vendor-specific credential lists would create divergent inheritance rules. Using the operator's path for the first child lookup would reduce one redirection risk but change existing profiles and leave subsequent helper lookup uncontrolled. An absolute executable path addresses only that first lookup.

**Revisit:** use [independent approval](0007-approval.md) before relying on untrusted imports. Compare [X21](../assurance/evidence.md#x21) with [X43](../assurance/evidence.md#x43) and [X47](../assurance/evidence.md#x47). See [T-001](../security/execution.md#t-001), [T-010](../security/execution.md#t-010), [T-027](../security/identity.md#t-027) and [REQ-021](../security/requirements.md#req-021).
