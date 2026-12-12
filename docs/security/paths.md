# Priority paths and abuse cases

## 2.4 Priority attack paths

Attack trees for the High threats. `AND` means that every child is needed, `OR` that one is enough.

**[T-001](execution.md#t-001), code execution through the config.**

```text
GOAL: attacker's program runs with the profile's secrets
AND
├─ attacker's change is in the checkout that the operator unlocks
│  OR ├─ commit by a contributor (A-02)
│     ├─ merged pull request, or a fork's branch that CI unlocks (A-03)
│     └─ edit by a steered agent (T-019)
├─ the change redirects execution
│  OR ├─ PATH in env.vars, in an env.from file, or in a cloud env file (T-018)
│     ├─ a loader or tool variable: BASH_ENV, LD_PRELOAD, GIT_SSH_COMMAND, ...
│     ├─ a rendered file that a tool reads as configuration
│     └─ a PKCS#11 module path into the checkout (T-017)
└─ the operator runs their usual unlock
   (no approval step exists: nothing breaks this branch today)
```

**[T-002](execution.md#t-002), forged or moved values.**

```text
GOAL: the command works with a value of the attacker's choice
AND
├─ write access to the repository
└─ a value that decrypts
   OR ├─ SSH: public key plus profile password if required
      ├─ any mode: copy a marker from another field or profile
      ├─ any mode: put back an older marker
      └─ change a field of a sealed document that holds no marker
```

**[T-004](storage.md#t-004), plaintext kept by something else.**

```text
GOAL: a decrypted value is stored where secenv does not clean
OR
├─ commit while an in-place file is decrypted
│  AND ├─ profile uses sealed.files
│      └─ git add of the path during the command (person, hook, command, agent)
├─ a provider CLI stores the answer
│  OR ├─ gcloud log file (closed for new calls)
│     └─ aws cli_history turned on
├─ another program copies a rendered file (backup, sync, index, editor)
└─ the command writes the value into its own output or artifacts
```

**[T-005](storage.md#t-005), plaintext after a death.**

```text
GOAL: a rendered file is still decrypted after everything exited
AND
├─ files are rendered
└─ nothing undoes them
   OR ├─ secenv and the guard are killed together
      │  AND └─ no later unlock by that user gets as far as recovery
      ├─ the state directory is gone or is another one
      ├─ the recorded directory is not visible at recovery (journal is discarded)
      ├─ the command renamed the file before the kill
      └─ recovery cannot write
```

**[T-016](platform.md#t-016), another program under the project's name.**

```text
GOAL: users run code that the maintainer did not write
OR
├─ stale project address
│  AND ├─ control of the previous address changes (UNVERIFIED)
│      ├─ publish a repository named secenv
│      └─ a user follows a stale package or older guide link
├─ a dependency
│  OR ├─ a malicious release of one of 339 packages
│     └─ a known flaw that nobody was told about
└─ the release itself
   OR ├─ built from a tree that differs from the tag
      └─ a binary or hash file replaced and the consumer fails to verify the intended signer
```

**[T-019](platform.md#t-019), a steered agent.**

```text
GOAL: secrets leave the machine through an agent session
AND
├─ the agent can run commands in the operator's session
├─ a key is usable without a person
│  OR ├─ key file without a passphrase
│     ├─ key in a variable of the session
│     └─ ambient cloud identity can fetch the key
├─ no independent human approval is required or it is bypassed
└─ the agent is led to act
   OR ├─ instruction inside content it reads (issue, comment, document, web page)
      ├─ a plausible but wrong plan ("print the environment to debug")
      └─ a failing unlock that it tries to "fix" by weakening the config
```

## 2.5 Abuse cases

| ID | Actor goal | Flow that is abused | Success condition | Threats |
|----|------------|---------------------|-------------------|---------|
| <a id="ab-001"></a>AB-001 | A contributor wants the production database password | [J1](../architecture/runtime.md#j1) with a changed config | Their `./tools/kubectl` runs during a colleague's deployment | [T-001](execution.md#t-001) |
| <a id="ab-002"></a>AB-002 | A contributor wants the application's traffic | [J1](../architecture/runtime.md#j1) with a sealed value they made | The application connects to their host | [T-002](execution.md#t-002) |
| <a id="ab-003"></a>AB-003 | Someone with a laptop backup wants secrets | Files at rest | gcloud logs of earlier versions, a leftover after a kill, or a snapshot holds a value | [T-004](storage.md#t-004), [T-005](storage.md#t-005), [T-026](storage.md#t-026) |
| <a id="ab-004"></a>AB-004 | The author of a fork's pull request wants the CI key | [J1](../architecture/runtime.md#j1) in CI on their branch | The job unlocks with their config | [T-001](execution.md#t-001), [T-012](identity.md#t-012) |
| <a id="ab-005"></a>AB-005 | The author of an issue wants an agent to leak | [J2](../architecture/runtime.md#j2) in an agent session | The agent prints exports into its context | [T-019](platform.md#t-019) |
| <a id="ab-006"></a>AB-006 | An operator in a hurry commits everything | [J1](../architecture/runtime.md#j1) with an in-place file | The plaintext is pushed | [T-004](storage.md#t-004) |
| <a id="ab-007"></a>AB-007 | A former colleague reads new secrets | The repository and all retained credentials | New values under unchanged credentials decrypt | [T-015](identity.md#t-015) |
| <a id="ab-008"></a>AB-008 | A confined tool wants out of its confinement | [J5](../architecture/runtime.md#j5) on the operator's next run | A file outside the sandbox has their content | [T-006](storage.md#t-006) |
| <a id="ab-009"></a>AB-009 | Someone with cloud write access wants developer machines | [J1](../architecture/runtime.md#j1) with an env file from the cloud | A changed `PATH` takes effect everywhere | [T-018](execution.md#t-018) |

## 2.6 Pack coverage matrix

| Pack | Status | Key threats | N/A reason or note |
|------|--------|-------------|--------------------|
| T Multi-tenant isolation | Addressed as isolation between OS users and between the repository and its operator | [T-001](execution.md#t-001), [T-002](execution.md#t-002), [T-006](storage.md#t-006), [T-009](identity.md#t-009), [T-010](execution.md#t-010), [T-022](storage.md#t-022) | No tenants: one user per run. Profiles are not an isolation boundary (1.11) |
| I Identity, session, federation | Addressed | [T-014](identity.md#t-014), [T-015](identity.md#t-015), [T-019](platform.md#t-019) | Invocation-local credentials: entry key plus any profile password for markers. OS checks are local. No hosted sessions or federation |
| Z Authorization and business logic | Addressed | [T-001](execution.md#t-001), [T-002](execution.md#t-002), [T-018](execution.md#t-018), [T-027](identity.md#t-027) | The "business logic" is what a config may decide. Fail-closed behaviour is listed in 1.14 |
| D DoS and abuse | Addressed | [T-020](platform.md#t-020), [T-011](execution.md#t-011) | Multiple sources, retries and parallel jobs can multiply provider requests, consume quota and incur cost. Deployment budgets are UNVERIFIED. No global request or time budget |
| C Cloud control plane and misconfiguration | Addressed for what secenv touches | [T-018](execution.md#t-018), [T-004](storage.md#t-004) | secenv hosts nothing. IAM, key ownership, and audit logs are the operator's (3.5) |
| K Secrets and cryptography | Addressed | [T-002](execution.md#t-002), [T-003](execution.md#t-003), [T-015](identity.md#t-015), [T-021](identity.md#t-021), [T-026](storage.md#t-026) | Nonce and salt are random per value. Algorithms are fixed in the marker name |
| S Supply chain and SDLC | Addressed | [T-016](platform.md#t-016), [T-017](execution.md#t-017), [T-010](execution.md#t-010), [T-019](platform.md#t-019) | No CI exists, which is itself evidence for [T-016](platform.md#t-016) |
| P Privacy (LINDDUN) | Addressed | [T-004](storage.md#t-004), [T-012](identity.md#t-012), [T-019](platform.md#t-019), [T-023](platform.md#t-023) | See the notes below |
| N Network, edge, injection | Addressed | [T-001](execution.md#t-001), [T-010](execution.md#t-010), [T-011](execution.md#t-011), [T-022](storage.md#t-022) | No listener. Injection surfaces are: options of a CLI (closed by [C-007](controls.md#c-007)), paths ([C-009](controls.md#c-009)), shell text in print mode ([C-024](controls.md#c-024)), terminal control characters in errors ([C-004](controls.md#c-004)) |
| H Humans, insider, support | Addressed | [T-004](storage.md#t-004), [T-014](identity.md#t-014), [T-015](identity.md#t-015), [T-024](platform.md#t-024) | No support or break-glass path exists |
| E Resilience and operational integrity | Addressed | [T-005](storage.md#t-005), [T-007](storage.md#t-007), [T-008](storage.md#t-008), [T-020](platform.md#t-020), [T-025](platform.md#t-025) | |
| A AI, LLM, agents | Addressed | [T-019](platform.md#t-019) | secenv has no model and no tool surface of its own. The pack applies because agents operate it |
| B Billing, entitlements, marketplace | N/A | none | No billing, no plans, no marketplace |
| R Runtime platform | Addressed | [T-005](storage.md#t-005), [T-008](storage.md#t-008) | Containers: a state directory that dies with the container, a first process that does not reap (handled), `/proc` needed on Linux |

Pack P, LINDDUN prompts:

- **Linkability and identifiability.** Journals and error messages hold absolute paths, which usually include a user name. Release binaries of 2026-10-12 hold 328 paths of the build machine ([F25](../assurance/findings.md#f25)). Cloud audit logs link an identity to each fetched secret, which is wanted.
- **Non-repudiation.** There is no local record ([T-023](platform.md#t-023)). For a tool that handles production secrets that is a gap, not a privacy feature.
- **Detectability.** The state directory shows which paths were rendered while a run lives or after it died. `.secenv-partial-*` files show that secenv ran in a directory.
- **Disclosure of information.** To other programs on the machine ([T-004](storage.md#t-004)), to logs ([T-012](identity.md#t-012)), and to a model provider through an agent transcript ([T-019](platform.md#t-019)). The cloud provider already holds what it serves.
- **Unawareness.** The operator did not know that gcloud logged values ([F18](../assurance/findings.md#f18), closed). The operator may not know that the environment of the command is readable by every process of the same user.
- **Non-compliance.** Retention: gcloud keeps logs for 30 days, and logs from earlier versions can still hold values. A journal holds the previous content of a replaced file until cleanup is complete.

## 2.7 Evidence table

| Evidence | Related threats | Effect on likelihood |
|----------|-----------------|----------------------|
| [F11](../assurance/findings.md#f11): four config-controlled execution mechanisms, [X6](../assurance/evidence.md#x6)–[X8](../assurance/evidence.md#x8) on 2026-12-11 | [T-001](execution.md#t-001), [T-017](execution.md#t-017), [T-018](execution.md#t-018) | Supports Medium likelihood for [T-001](execution.md#t-001). Native module and cloud variants require additional conditions |
| [F10](../assurance/findings.md#f10): a value forged with the public key was accepted | [T-002](execution.md#t-002), [T-003](execution.md#t-003) | Raises to Medium |
| [F4](../assurance/findings.md#f4): a commit during an unlock kept both secrets | [T-004](storage.md#t-004) | Raises to Medium |
| [F18](../assurance/findings.md#f18): 840 log files with fetched values on one machine. Closed for new calls on 2026-12-12 | [T-004](storage.md#t-004) | Was High for cloud sources. Now the residue is old logs |
| [F24](../assurance/findings.md#f24): nine recovery cases, eight open | [T-005](storage.md#t-005), [T-007](storage.md#t-007), [T-020](platform.md#t-020) | Raises to Medium |
| [F27](../assurance/findings.md#f27): runs in one directory zeroed each other's files. Closed on 2026-12-12: 240 of 240, 60 of 60, 40 of 40 on macOS, no loss on Linux on two file systems and two builds | [T-008](storage.md#t-008) | Lowers to Low |
| [F28](../assurance/findings.md#f28): macOS pre-exec crash in forked test children. Launch changed on 2026-12-12 | [T-020](platform.md#t-020) | No repeat of the pre-exec failure in 20 suite runs under load |
| [F12](../assurance/findings.md#f12), [F13](../assurance/findings.md#f13) (config part), [L17](../assurance/findings.md#l17), [L23](../assurance/findings.md#l23), [L25](../assurance/findings.md#l25) (cost bound): closed on 2026-12-12 by the typed config | [T-011](execution.md#t-011), [T-012](identity.md#t-012), [T-024](platform.md#t-024), [T-027](identity.md#t-027) | Lowers each. [T-011](execution.md#t-011) stays Medium because the parser itself is unchanged |
| [F20](../assurance/findings.md#f20), [F21](../assurance/findings.md#f21), [L19](../assurance/findings.md#l19): the parser changes values, drops substitutions, and aborts on nesting | [T-011](execution.md#t-011), [T-020](platform.md#t-020) | Keeps [T-011](execution.md#t-011) at Medium |
| [F22](../assurance/findings.md#f22), [F23](../assurance/findings.md#f23): four signal cases on a terminal | [T-013](platform.md#t-013) | Raises to Medium |
| [F19](../assurance/findings.md#f19), [F25](../assurance/findings.md#f25), [F26](../assurance/findings.md#f26): stale account name, release process, ten advisories | [T-016](platform.md#t-016) | Raises to Medium |
| [L16](../assurance/findings.md#l16): a hand-written journal replaced a file and set a setuid bit. Partly closed | [T-006](storage.md#t-006) | Lowers: a link, a relative path, and bits above the permissions are refused |
| Mutation check of 2026-12-12: 39 deliberate breaks, all detected | all controls marked "mut" | Supports the control evidence. It says nothing about threats without a control |
