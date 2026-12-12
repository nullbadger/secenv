# 2. Threat analysis

## 2.1 Adversary set and objectives

| Adversary | Objective | Capability assumed |
|-----------|-----------|--------------------|
| [A-02](../architecture/trust.md#a-02), [A-03](../architecture/trust.md#a-03) Repository contributor or content supplier | Read the profile's secrets. Run code as the operator. Redirect the application | Can change files in a branch that the operator unlocks. Cannot read the key |
| [A-04](../architecture/trust.md#a-04) Other OS user | Read secrets, or change what the operator's tools do | Own login on the same host. No access to the operator's 0600 and 0700 files |
| [A-05](../architecture/trust.md#a-05) Process of the same user, confined | Reach outside its confinement through something the operator runs later | Can write some of the operator's directories |
| [A-06](../architecture/trust.md#a-06) Steered agent | None of its own. Carries out instructions from text it read | The operator's session |
| [A-09](../architecture/trust.md#a-09) Cloud principal | Control what a profile receives from the cloud | Can write a secret that a profile reads |
| [A-13](../architecture/trust.md#a-13) Offline holder of the medium | Read what was left at rest | A disk, a backup, or a snapshot |
| [A-14](../architecture/trust.md#a-14) Former key holder | Read values sealed after they left, and the history | An old copy of a shared key |
| [A-11](../architecture/trust.md#a-11), [A-03](../architecture/trust.md#a-03) Supply-chain attacker | Run code on every machine that installs secenv | A package, or the project's stale URL |

Not modelled as an adversary: root on the operator's machine, and an unconfined process of the same user. Both can read the key and the memory of secenv directly.

## 2.2 Methodology notes

- STRIDE was applied to each tuple in 1.10 and then to the elements that no single flow shows: the journal, the state directory, the guard, the parser, and the release path.
- The [coverage matrix](paths.md#26-pack-coverage-matrix) records each review domain, with a reason where a pack does not apply.
- Evidence comes from three places: the code on 2026-12-12, the runs of that day (tests, a mutation check, the end-to-end script, repro scripts), and the consolidated [review history](../assurance/history.md). A defect number (F or L) is evidence, not a threat.
- Likelihood was set after the controls inventory. A control counts only where a test or a run shows that it works.
- Risk is Impact × Likelihood by the matrix below. No threat meets an automatic-Critical rule: there are no tenants, no control plane, and no hosted secret plane. [T-016](platform.md#t-016) comes closest and is discussed there.
- Depth is `deep`: attack trees for every High threat, technique references on High threats, and the LINDDUN prompts in Pack P.

**Scoring.** Impact is the maximum of confidentiality, integrity, availability and applicable privacy impact. High means loss of a production secret, arbitrary control of a trusted process or irrecoverable critical data. Medium means a limited disclosure, rollback or blocked deployment. Low means limited disruption or loss of supporting evidence. High likelihood requires ordinary access and little friction, Medium a plausible additional action or failure, Low a narrower privilege or uncommon condition. Effort appears in §3.1.

| Impact / likelihood | H | M | L |
|---|---|---|---|
| H | Critical | High | Medium |
| M | High | Medium | Low |
| L | Medium | Low | Low |

The baseline assumes a local user and a scoped cloud identity. **Re-score as Critical** if an untrusted change routinely runs with usable credentials (H/H), or if a path grants cloud-account takeover, signing authority or broad secret-plane access. No production rights inventory was available. There is no cross-tenant or hosted admin plane. Confidence in local paths is higher than confidence in their frequency in deployments.

**STRIDE review trace.** S = impersonation, T = tampering, R = repudiation, I = disclosure, D = denial, E = elevation. Each row records the material outcomes of considering all six. Omitted categories add no distinct path under the stated actor and privilege assumptions. For example a local pipe has no independent account to impersonate; impersonation of the executable belongs to the lookup flow.

| Flow | Material classes | Cases after deduplication |
|---|---|---|
| [TU-001](../architecture/flows.md#tu-001) | S,T,D,E,I | [T-001](execution.md#t-001), [T-003](execution.md#t-003), [T-011](execution.md#t-011), [T-014](identity.md#t-014), [T-017](execution.md#t-017), [T-020](platform.md#t-020) |
| [TU-002](../architecture/flows.md#tu-002) | S,T,I,D | [T-002](execution.md#t-002), [T-011](execution.md#t-011), [T-015](identity.md#t-015), [T-027](identity.md#t-027) |
| [TU-003](../architecture/flows.md#tu-003) | S,T,E,I | [T-001](execution.md#t-001), [T-003](execution.md#t-003), [T-009](identity.md#t-009), [T-015](identity.md#t-015) |
| [TU-004](../architecture/flows.md#tu-004) | T,I,E | [T-010](execution.md#t-010), [T-021](identity.md#t-021), [T-027](identity.md#t-027) |
| [TU-005](../architecture/flows.md#tu-005) | S,I,E,D | [T-010](execution.md#t-010), [T-018](execution.md#t-018), [T-020](platform.md#t-020) |
| [TU-006](../architecture/flows.md#tu-006) | T,I,D | [T-004](storage.md#t-004), [T-012](identity.md#t-012), [T-018](execution.md#t-018), [T-020](platform.md#t-020) |
| [TU-007](../architecture/flows.md#tu-007) | S,T,R,I,E | [T-018](execution.md#t-018), [T-023](platform.md#t-023) |
| [TU-008](../architecture/flows.md#tu-008) | T,I,D | [T-004](storage.md#t-004), [T-005](storage.md#t-005), [T-008](storage.md#t-008), [T-022](storage.md#t-022), [T-026](storage.md#t-026) |
| [TU-009](../architecture/flows.md#tu-009) | T,I,D | [T-005](storage.md#t-005), [T-008](storage.md#t-008), [T-020](platform.md#t-020) |
| [TU-010](../architecture/flows.md#tu-010) | S,T,R,I,D,E | [T-005](storage.md#t-005), [T-006](storage.md#t-006), [T-007](storage.md#t-007), [T-020](platform.md#t-020), [T-023](platform.md#t-023) |
| [TU-011](../architecture/flows.md#tu-011) | T,D | [T-005](storage.md#t-005), [T-025](platform.md#t-025) |
| [TU-012](../architecture/flows.md#tu-012) | S,T,I,E | [T-001](execution.md#t-001), [T-010](execution.md#t-010), [T-027](identity.md#t-027) |
| [TU-013](../architecture/flows.md#tu-013) | T,I,D | [T-004](storage.md#t-004), [T-005](storage.md#t-005), [T-022](storage.md#t-022) |
| [TU-014](../architecture/flows.md#tu-014) | T,D | [T-013](platform.md#t-013), [T-025](platform.md#t-025) |
| [TU-015](../architecture/flows.md#tu-015) | S,I | [T-009](identity.md#t-009), [T-014](identity.md#t-014), [T-021](identity.md#t-021) |
| [TU-016](../architecture/flows.md#tu-016) | S,E | [T-014](identity.md#t-014) |
| [TU-017](../architecture/flows.md#tu-017) | S,T,I,E | [T-003](execution.md#t-003), [T-017](execution.md#t-017) |
| [TU-018](../architecture/flows.md#tu-018) | I,E | [T-012](identity.md#t-012), [T-019](platform.md#t-019), [T-024](platform.md#t-024) |
| [TU-019](../architecture/flows.md#tu-019) | I,R | [T-012](identity.md#t-012), [T-023](platform.md#t-023) |
| [TU-020](../architecture/flows.md#tu-020) | I | [T-009](identity.md#t-009), [T-012](identity.md#t-012), [T-024](platform.md#t-024) |
| [TU-021](../architecture/flows.md#tu-021) | S,T,I | [T-002](execution.md#t-002), [T-003](execution.md#t-003), [T-026](storage.md#t-026) |
| [TU-022](../architecture/flows.md#tu-022) | S,T,E | [T-016](platform.md#t-016) |
| [TU-023](../architecture/flows.md#tu-023) | S,T,E | [T-016](platform.md#t-016) |
| [TU-024](../architecture/flows.md#tu-024) | T,E,I,R | [T-001](execution.md#t-001), [T-006](storage.md#t-006), [T-019](platform.md#t-019), [T-023](platform.md#t-023) |

**Element pass.** Look beyond individual transfers. Persistent history links rotations ([T-015](identity.md#t-015)). Parser CPU, stack and normalization affect all profiles ([T-011](execution.md#t-011), [T-020](platform.md#t-020)). The state directory is one shared failure domain ([T-006](storage.md#t-006), [T-007](storage.md#t-007), [T-020](platform.md#t-020)). The guard loses open descriptors and has no visible stderr ([T-005](storage.md#t-005), [T-023](platform.md#t-023), [T-025](platform.md#t-025)). Persistent media and process images outlive handles ([T-021](identity.md#t-021), [T-026](storage.md#t-026)). Generated manuals and completions may follow links in untrusted output directories ([T-022](storage.md#t-022), [L22](../assurance/findings.md#l22)). A release identity is shared across every installation ([T-016](platform.md#t-016)). Local tools can combine privileges that are separate in the design ([T-019](platform.md#t-019)).
