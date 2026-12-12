# Decision register

These records explain the tradeoffs behind the [execution model](../architecture/runtime.md). **Implemented** is a retrospective description of behavior observed in the working tree on 2026-12-12. **Proposed** requires an owner decision. Neither label accepts residual risk. See the [disposition register](../security/treatment.md#33-risk-disposition-summary) for owners and review dates.

| ADR | Status | Decision | Revisit when |
|---|---|---|---|
| [0001](0001-configuration.md) | Implemented | Convert configuration into validated domain types | Changing grammar or parser |
| [0002](0002-environment.md) | Implemented | Share a host policy; keep command and provider lookup distinct | Supporting less trusted inputs |
| [0003](0003-keys.md) | Implemented | Keep key possession separate from optional local gates | Changing recipients, format or access policy |
| [0004](0004-recovery.md) | Implemented | Record undo before rendering and keep live file handles | Changing storage, concurrency or crash behavior |
| [0005](0005-supervision.md) | Implemented | Retain foreground terminal access; isolate non-interactive process groups | Changing job control or termination semantics |
| [0006](0006-providers.md) | Implemented | Delegate cloud access to installed CLIs | Changing SDK versions or response handling |
| [0007](0007-approval.md) | Proposed | Require approval independent of editable input | Before relying on multiple writers or automated unlocks |
| [0008](0008-delivery.md) | Proposed | Require explicit consent for persistent rendering | Before promising non-persistence |

When a decision changes, add a successor ADR and link in both directions. Keep the original rationale and evidence. See [how to maintain this handbook](../maintaining.md).
