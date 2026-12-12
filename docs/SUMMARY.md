# Summary

[User guide and CLI reference](README.md)

- [Operating safely](operations.md)

# Architecture

- [Execution model](architecture/runtime.md)
- [Actors, assets and trust boundaries](architecture/trust.md)
- [Data flows and recovery](architecture/flows.md)
- [Assumptions and dependencies](architecture/assumptions.md)
- [Comparison with current practice](architecture/practice.md)

# Architectural decisions

- [Decision register](decisions/index.md)
  - [0001 · Typed configuration](decisions/0001-configuration.md)
  - [0002 · Environment and lookup](decisions/0002-environment.md)
  - [0003 · Keys and profile gates](decisions/0003-keys.md)
  - [0004 · Rendering and recovery](decisions/0004-recovery.md)
  - [0005 · Terminal and process groups](decisions/0005-supervision.md)
  - [0006 · Cloud provider processes](decisions/0006-providers.md)
  - [0007 · Independent input approval](decisions/0007-approval.md)
  - [0008 · Non-persistent delivery](decisions/0008-delivery.md)
  - [0009 · Profile password encryption](decisions/0009-password.md)
  - [0010 · Nested sealed markers](decisions/0010-nested-markers.md)
  - [0011 · Password updates](decisions/0011-password-updates.md)

# Threat model

- [Scope and top risks](THREAT_MODEL.md)
- [Existing controls](security/controls.md)
- [Method and risk matrix](security/analysis.md)
- [Threat catalog](security/catalog.md)
  - [Execution and input integrity](security/execution.md)
  - [Storage and recovery](security/storage.md)
  - [Identity, keys and disclosure](security/identity.md)
  - [Operations and supply chain](security/platform.md)
- [Attack trees and abuse cases](security/paths.md)
- [Mitigations and risk decisions](security/treatment.md)
- [Security requirements](security/requirements.md)
- [Verification and release gates](security/verification.md)
- [Residual risk and review log](security/roadmap.md)

# Assurance

- [Finding register](assurance/findings.md)
- [Evidence ledger](assurance/evidence.md)
- [Review history and limitations](assurance/history.md)
- [Maintaining this handbook](maintaining.md)
