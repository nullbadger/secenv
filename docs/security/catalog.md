# 2.3 Threat catalog

**6 High · 18 Medium · 3 Low.** Each record explains a design-level risk. The [finding register](../assurance/findings.md) tracks individual defects. See [how we rate risk](analysis.md) and the [mitigation map](treatment.md#32-threat-and-mitigation-map) for the proposed response.

Impact letters: c confidentiality, i integrity, a availability. `tenancy_breach` is `N` everywhere because there is one user per run, and is left out below. `privacy` is `n/a` unless stated.

## Execution and input integrity

| Threat | Risk | Outcome |
|---|---|---|
| [T-001](execution.md#t-001) | High | A repository contributor makes the operator's own command run their program with the decrypted secrets |
| [T-002](execution.md#t-002) | High | A repository contributor replaces, forges, or moves a sealed value |
| [T-003](execution.md#t-003) | Medium | A contributor swaps the recipient, so the next secret is sealed to their key |
| [T-010](execution.md#t-010) | Medium | A planted helper program takes the cloud identity or the fetched secrets |
| [T-011](execution.md#t-011) | Medium | The parser changes or drops a value, and nobody is told |
| [T-017](execution.md#t-017) | Medium | Native code that the config selects runs inside secenv |
| [T-018](execution.md#t-018) | Medium | Whoever can write a cloud secret controls what the operator's command receives |

## Storage and recovery

| Threat | Risk | Outcome |
|---|---|---|
| [T-004](storage.md#t-004) | High | Plaintext stays on persistent storage through paths that secenv does not control |
| [T-005](storage.md#t-005) | High | Plaintext stays on disk after secenv dies in a way that recovery cannot handle |
| [T-006](storage.md#t-006) | Medium | A planted journal makes the operator's next run overwrite or delete their own files |
| [T-007](storage.md#t-007) | Medium | Recovery puts old content over newer work |
| [T-008](storage.md#t-008) | Medium | Runs that share a directory damage or expose each other's files |
| [T-022](storage.md#t-022) | Medium | A link or a rename in the project directory turns a write or a cleanup against another file |
| [T-026](storage.md#t-026) | Medium | Plaintext that was "overwritten" is still on the medium |

## Identity, keys and disclosure

| Threat | Risk | Outcome |
|---|---|---|
| [T-009](identity.md#t-009) | Medium | Another user of the host reads a secret or a key while secenv runs |
| [T-012](identity.md#t-012) | Medium | A secret reaches a log through an error message or through output |
| [T-014](identity.md#t-014) | Medium | Local checks are bypassed or a profile password is guessed |
| [T-015](identity.md#t-015) | Medium | Leaked credentials expose current and historical values |
| [T-021](identity.md#t-021) | Low | A secret stays readable in memory longer than it is needed |
| [T-027](identity.md#t-027) | Medium | Material of one profile, or of the host session, reaches the command of another |

## Operations and supply chain

| Threat | Risk | Outcome |
|---|---|---|
| [T-013](platform.md#t-013) | Medium | A stop signal does not reach the command, or the caller goes on after an interrupt |
| [T-016](platform.md#t-016) | High | Users install or build something other than the reviewed source |
| [T-019](platform.md#t-019) | High | An AI agent or other automation unlocks or leaks on instructions from text it read |
| [T-020](platform.md#t-020) | Medium | An unlock is blocked or stalled |
| [T-023](platform.md#t-023) | Low | Nothing records what was unlocked or what recovery changed |
| [T-024](platform.md#t-024) | Medium | A mistake of the operator becomes an exposure because nothing objects |
| [T-025](platform.md#t-025) | Low | The guard acts on the wrong process or the wrong file |
