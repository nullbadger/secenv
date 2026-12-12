# ADR 0004 · Record undo before rendering and retain live handles

**Implemented · 2026-12-12 · `render`, `render::storage`, `render::recovery`**

## Context

Tools can require an exact path. A command may replace an inode while saving. The wrapper may itself die. A second run can encounter an unfinished write. These cases need different guarantees ([F3](../assurance/findings.md#f3), [F5](../assurance/findings.md#f5), [F24](../assurance/findings.md#f24), [F27](../assurance/findings.md#f27)).

## Decision

Validate the plan and decrypt all documents before the first render. For each path record either removal or the prior bytes and permission bits. Lock and publish the journal, start a guard and sync each undo entry before its write. Lock temporary files, check identity when sweeping and publish by an atomic filesystem operation. Undo in reverse order. While alive, the wrapper retains the descriptor for the actual rendered inode.

## Alternatives and consequences

Drop-only cleanup cannot run after a kill. Path-only cleanup misses renamed inodes. A guard survives some parent deaths, and a journal can outlive both processes. Neither can follow renamed files with the current protocol. The journal is itself sensitive and has write authority. A claim scan followed by an append is not an exclusive, cross-volume reservation.

**Revisit:** [X31](../assurance/evidence.md#x31)–[X38](../assurance/evidence.md#x38) and [X45](../assurance/evidence.md#x45)–[X46](../assurance/evidence.md#x46) separate the fixed sweep race from unresolved replay and identity risks. See the [recovery cases](../assurance/history.md#recovery-cases), [T-005](../security/storage.md#t-005), [T-007](../security/storage.md#t-007), [T-008](../security/storage.md#t-008) and [ADR 0008](0008-delivery.md).
