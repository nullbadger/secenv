# ADR 0007 · Bind approval to reviewed inputs outside the checkout

**Proposed · 2026-12-12 · Decision owner: maintainer**

## Context

The original security goal considered repository contributors untrusted. The current executable permits configuration to choose runtime inputs and program behavior. Schema validation and Unix mode bits do not resolve this conflict ([F10](../assurance/findings.md#f10), [F11](../assurance/findings.md#f11)).

## Proposed decision

For a protected workflow, keep trust roots and approvals outside the checkout. Bind approval to the reviewed bytes, project, profile, allowed key sources, execution policy and recipient. Consume those same bytes after approval. Require separately authenticated origin and generation for sealed values where writers have different authority. Reject unattended changes without accessing sensitive resources.

## Alternatives and consequences

The lower-cost alternative is to restrict support to fully trusted writers and deployments. A warning alone cannot enforce that scope in CI. Independent approval adds provisioning, revocation, migration and rollback-state responsibilities. It cannot make an intentionally selected untrusted program safe.

**Acceptance evidence needed:** Vary one reviewed input at a time and verify that no key fetch, module load, render, export or launch occurs. Include a change between review and use. See [T-001](../security/execution.md#t-001), [T-002](../security/execution.md#t-002), [T-019](../security/platform.md#t-019), [REQ-020](../security/requirements.md#req-020)–[REQ-022](../security/requirements.md#req-022) and [TEST-05](../security/verification.md#test-05). The maintainer must choose the supported trust boundary before implementation.
