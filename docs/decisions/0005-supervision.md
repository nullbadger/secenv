# ADR 0005 · Preserve terminal access while supervising the command

**Implemented · 2026-12-12 · `child`, `process`**

## Context

Placing an interactive command in a background process group stopped terminal reads. Immediately killing a command prevented its own cleanup. On macOS a separate launch issue could end a child before its executable started ([F2](../assurance/findings.md#f2), [F9](../assurance/findings.md#f9), [F28](../assurance/findings.md#f28)).

## Decision

With a controlling terminal the command starts in the wrapper's group. Without one the command leads its own group. Forward stop requests unless presumed already delivered, allow five seconds for shutdown and escalate on expiry or a second stop. Start Unix candidates by path to avoid the observed pre-exec failure while retaining lookup semantics.

## Alternatives and consequences

Always creating a group would require taking and returning terminal foreground ownership and managing stopped jobs. Always sharing a group would limit unattended group cleanup. The present heuristic cannot distinguish a typed interrupt from every supervisor signal. Returning a numeric status does not reproduce every shell consequence of terminating by signal.

**Revisit:** the terminal contract is unresolved. Compare interactive and supervised runs, inherited ignored signals and caller continuation before changing it. See [X17](../assurance/evidence.md#x17)–[X19](../assurance/evidence.md#x19), [X39](../assurance/evidence.md#x39), [X48](../assurance/evidence.md#x48), [T-013](../security/platform.md#t-013) and [REQ-025](../security/requirements.md#req-025).
