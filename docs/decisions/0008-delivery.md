# ADR 0008 · Make persistent delivery an explicit choice

**Proposed · 2026-12-12 · Decision owner: maintainer with deploying operators**

## Context

The product goal is to leave no decrypted secrets on disk after a command. The current [write and recovery protocol](0004-recovery.md) does not control copies and can lose the path to an interrupted write. Some tools require a fixed filename.

## Proposed decision

Prefer command-scoped variables or an anonymous descriptor where the consumer supports them. For tools needing paths, provide an explicit private, verified memory-backed mode. If the requested storage cannot be established, refuse the render. Require a distinct opt-in before using persistent or in-place outputs. Include journals, partials and fallback behavior in the storage contract.

## Alternatives and consequences

Keeping the current work-tree behavior maximizes compatibility but retains [F4](../assurance/findings.md#f4) and [F24](../assurance/findings.md#f24). Requiring only ignored templates reduces accidental commits, not backups or storage persistence. Memory-backed files need platform-specific verification and still expose data to readers, swap and copying during the run.

**Acceptance evidence needed:** On each supported host and container combination, use synthetic values to inspect project, staging, state and provider storage during use and after interruption. Demonstrate refusal when the requested storage is unavailable. See [T-004](../security/storage.md#t-004), [T-005](../security/storage.md#t-005), [T-026](../security/storage.md#t-026), [REQ-023](../security/requirements.md#req-023), [REQ-034](../security/requirements.md#req-034) and [TEST-06](../security/verification.md#test-06).
