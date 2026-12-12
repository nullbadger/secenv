# 3. Mitigations and decisions

## 3.1 Mitigation catalog

Owner is the maintainer unless otherwise specified. Effort: S = local change, M = component or workflow change, L = protocol, format or platform change. “Done” means present in this working tree, not released. Proposed work has no committed delivery date. [Requirements](requirements.md) are proposed acceptance criteria. A completed improvement can reduce one path while the parent threat stays open.

| ID | Threats | Type | Component and invariant | Verification | Effort | Status | Requirement |
|---|---|---|---|---|---|---|---|
| <a id="m-001"></a>M-001 | [T-001](execution.md#t-001), [T-011](execution.md#t-011), [T-012](identity.md#t-012) | prevent | `manifest`: deserialize into exclusive content and validated names, paths and reference types. Reject ambiguous profile fields without quoting their values | [C-001](controls.md#c-001), [C-004](controls.md#c-004) | M | done | [REQ-001](requirements.md#req-001) |
| <a id="m-002"></a>M-002 | [T-001](execution.md#t-001), [T-024](platform.md#t-024), [T-027](identity.md#t-027) | prevent | `environment`: inherit or extend the allowlist. Capture source names across profiles before starting workers | [C-005](controls.md#c-005), [C-006](controls.md#c-006) | M | done | [REQ-002](requirements.md#req-002) |
| <a id="m-003"></a>M-003 | [T-005](storage.md#t-005), [T-008](storage.md#t-008) | prevent | `render::storage`: lock partials before writing. Recheck identity before sweeping. Retry lost names | [C-016](controls.md#c-016), concurrent process trials | M | done | [REQ-003](requirements.md#req-003) |
| <a id="m-004"></a>M-004 | [T-004](storage.md#t-004) | prevent | `provider::gcp`: set file logging off on each call, regardless of host policy | [C-008](controls.md#c-008). Live payload behavior unverified | S | done | [REQ-004](requirements.md#req-004) |
| <a id="m-005"></a>M-005 | [T-005](storage.md#t-005), [T-006](storage.md#t-006), [T-020](platform.md#t-020) | prevent | `journal`: verify state directory, enforce absolute paths and permission bits, isolate unreadable journals during recovery | [C-012](controls.md#c-012), [C-015](controls.md#c-015) | M | done | [REQ-005](requirements.md#req-005) |
| <a id="m-006"></a>M-006 | [T-020](platform.md#t-020) | prevent | `child`: spawn candidates by path and preserve argument zero, search order and script behavior | [C-017](controls.md#c-017) on macOS and Linux | M | done | [REQ-006](requirements.md#req-006) |
| <a id="m-007"></a>M-007 | [T-014](identity.md#t-014), [T-020](platform.md#t-020) | prevent | `auth`: require a usable, cost-bounded Argon2id verifier before prompting | [C-023](controls.md#c-023), malformed salt and parameter tests | S | done | [REQ-007](requirements.md#req-007) |
| <a id="m-008"></a>M-008 | [T-002](execution.md#t-002), [T-011](execution.md#t-011), [T-014](identity.md#t-014), [T-015](identity.md#t-015) | prevent | `sealed`: reject malformed markers and algorithm mismatches. Encrypt the inner payload with the profile password when required. Refuse downgrade and require explicit migration | [C-019](controls.md#c-019), [C-020](controls.md#c-020), [X53](../assurance/evidence.md#x53) | M | done | [REQ-008](requirements.md#req-008) |
| <a id="m-009"></a>M-009 | [T-001](execution.md#t-001), [T-018](execution.md#t-018), [T-020](platform.md#t-020) | prevent | `provider`: validate argument shape and GCP version agreement. Bound accepted decoded responses | [C-007](controls.md#c-007), [C-025](controls.md#c-025) | S | done | [REQ-009](requirements.md#req-009) |
| <a id="m-010"></a>M-010 | [T-001](execution.md#t-001), [T-017](execution.md#t-017) | prevent | `ssh::pkcs11`: require an absolute module path and parse selectors at load. Does not authenticate library code | [C-027](controls.md#c-027) | S | done | [REQ-010](requirements.md#req-010) |
| <a id="m-011"></a>M-011 | [T-004](storage.md#t-004), [T-022](storage.md#t-022), [T-024](platform.md#t-024) | prevent | `cli`: validated command-only options, JSON Pointer syntax, no print with files, no NUL in process values. Exclusive create for `init` | [C-024](controls.md#c-024), [C-026](controls.md#c-026), CLI tests | M | done | [REQ-011](requirements.md#req-011) |
| <a id="m-012"></a>M-012 | [T-005](storage.md#t-005), [T-008](storage.md#t-008), [T-013](platform.md#t-013), [T-016](platform.md#t-016) | detect | Regression tests use separate project/state directories, provider stand-ins and controlled child groups | [C-029](controls.md#c-029), mutation results | M | done | [REQ-012](requirements.md#req-012) |
| <a id="m-020"></a>M-020 | [T-001](execution.md#t-001), [T-002](execution.md#t-002), [T-003](execution.md#t-003), [T-017](execution.md#t-017), [T-018](execution.md#t-018), [T-019](platform.md#t-019) | prevent | `cli` before resolution: external approval bound to identity, checkout and digest of security-relevant inputs. Consume the approved bytes. Unattended changes fail closed | Change source, system gate, module, key reference or checkout independently | L | proposed | [REQ-020](requirements.md#req-020) |
| <a id="m-021"></a>M-021 | [T-001](execution.md#t-001), [T-010](execution.md#t-010), [T-017](execution.md#t-017), [T-018](execution.md#t-018) | prevent | `child` and `environment`: select initial executable from operator-controlled path. Require explicit external permission for execution-affecting inputs from any source. Inspect the final merged environment | Compare a synthetic host command, profile override and imported variables | M | proposed | [REQ-021](requirements.md#req-021) |
| <a id="m-022"></a>M-022 | [T-002](execution.md#t-002), [T-003](execution.md#t-003), [T-027](identity.md#t-027) | prevent | `sealed`: versioned signed manifest of ciphertext, purpose, profile, document, field, recipient and generation. Anchor signer and minimum generation independently. Pin the recipient for sealing | Wrong signer, swapped destination, old generation and changed recipient refused | L | proposed | [REQ-022](requirements.md#req-022) |
| <a id="m-023"></a>M-023 | [T-004](storage.md#t-004), [T-005](storage.md#t-005), [T-026](storage.md#t-026) | prevent | `render`: default to non-tracked outputs; require explicit consent for in-place use. Offer a verified memory-backed mode with no quiet fallback. A VCS check is supplemental | Check staged files, working tree, journals and storage type during a synthetic run | L | proposed | [REQ-023](requirements.md#req-023) |
| <a id="m-024"></a>M-024 | [T-005](storage.md#t-005), [T-007](storage.md#t-007), [T-008](storage.md#t-008), [T-020](platform.md#t-020), [T-022](storage.md#t-022), [T-025](platform.md#t-025) | respond | `recovery`: durable per-entry completion, identity-aware undo, retained conflicts, safe guard handles and diagnostics. Add `status` and explicit `recover` independent of profile parsing | Interrupted-run matrix in §4.1. Retry twice without applying completed actions again | L | proposed | [REQ-024](requirements.md#req-024) |
| <a id="m-025"></a>M-025 | [T-013](platform.md#t-013) | prevent | `child`: choose one signal recipient model. Preserve inherited ignores, job control and signal termination where supported | PTY and non-PTY supervisor matrix, including nested shell | L | proposed | [REQ-025](requirements.md#req-025) |
| <a id="m-026"></a>M-026 | [T-011](execution.md#t-011), [T-020](platform.md#t-020) | prevent | `manifest`, `sealed`: bound file size and parse depth before recursive work. Prefer strict JSON or a maintained, bounded HOCON subset. Reject unresolved concatenations | Golden documents, quoted identifiers, malformed inputs and resource budgets | L | proposed | [REQ-026](requirements.md#req-026) |
| <a id="m-027"></a>M-027 | [T-016](platform.md#t-016) | prevent | Release owner: canonical URLs, one clean revision and version, locked inputs, signed manifest and pinned signer verification at distribution | Offline release rehearsal and independent verification against expected key identity | M | proposed | [REQ-027](requirements.md#req-027) |
| <a id="m-028"></a>M-028 | [T-016](platform.md#t-016) | detect | Release owner: required offline tests per platform and locked dependency/advisory review. Isolate fork jobs from secrets and publication | A failing fixture blocks publication. Untrusted job has no signing access | M | proposed | [REQ-028](requirements.md#req-028) |
| <a id="m-029"></a>M-029 | [T-015](identity.md#t-015), [T-027](identity.md#t-027) | prevent | `seal`: separate keys by privilege, support named recipients and document rekey plus upstream credential rotation | Revoke one synthetic member and verify new material only opens for remaining members | L | proposed | [REQ-029](requirements.md#req-029) |
| <a id="m-030"></a>M-030 | [T-009](identity.md#t-009), [T-012](identity.md#t-012), [T-024](platform.md#t-024) | prevent | `cli`, `provider`: use safe error categories instead of raw provider stderr; avoid argv secrets. Document export error checks and trusted reference output directories | Canary scan of stdout, stderr, history fixtures and docs | M | proposed | [REQ-030](requirements.md#req-030) |
| <a id="m-031"></a>M-031 | [T-004](storage.md#t-004), [T-020](platform.md#t-020) | prevent | `provider`: bounded stream reads and deadline, stop and reap on cancellation. Disable response history or refuse unsafe provider settings | Stand-ins for long output, timeout, failure, and history. Dedicated dummy-value SDK acceptance test | M | proposed | [REQ-031](requirements.md#req-031) |
| <a id="m-032"></a>M-032 | [T-019](platform.md#t-019), [T-023](platform.md#t-023) | detect | Optional local events with fixed fields, protected access, short retention and no values. Independent operator sink for deployments requiring attribution | Schema and retention tests, account for denied and failed use | M | proposed | [REQ-032](requirements.md#req-032) |
| <a id="m-033"></a>M-033 | [T-019](platform.md#t-019) | prevent | Operator and maintainer: separate agent and key-bearing sessions. Deny unattended unlock, config approval and key use outside repository control | A disposable agent role cannot reach synthetic key, approve config or receive exports | M | proposed | [REQ-033](requirements.md#req-033) |
| <a id="m-034"></a>M-034 | [T-005](storage.md#t-005), [T-008](storage.md#t-008) | prevent | `render`: reserve outputs across runs and state roots; detect case aliases. Check `seal --path` against the same reservation | Synchronize writers to the same synthetic output and check raw journal contents | L | proposed | [REQ-034](requirements.md#req-034) |
| <a id="m-035"></a>M-035 | [T-026](storage.md#t-026) | prevent | `seal --path`: retain a handle to the old inode and scrub after durable replacement, subject to identity checks | Pre-opened descriptor contains no old canary after success; failure preserves original | M | proposed | [REQ-035](requirements.md#req-035) |
| <a id="m-036"></a>M-036 | [T-006](storage.md#t-006) | prevent | `journal`: require trusted regular files, size and count bounds, authenticated origin outside editable state, scoped target identity and a private guard channel | Refuse unauthenticated, oversized, linked or out-of-scope fixtures without side effects | L | proposed | [REQ-036](requirements.md#req-036) |
| <a id="m-037"></a>M-037 | [T-021](identity.md#t-021) | prevent | `unlock`: end key and PIN lifetimes before waiting for child. Reduce plaintext copies; prefer file descriptors or token handles | Instrument object drops with synthetic keys; inspect what children inherit | M | proposed | [REQ-037](requirements.md#req-037) |
| <a id="m-038"></a>M-038 | [T-001](execution.md#t-001), [T-009](identity.md#t-009), [T-010](execution.md#t-010), [T-017](execution.md#t-017), [T-022](storage.md#t-022) | prevent | `manifest`, `provider`, `ssh`, `cli::reference`: check ownership, directory chain and effective write rights on opened objects. Reject link destinations where writing | Synthetic owner, mode, ACL and link cases, including path replacement | M | proposed | [REQ-038](requirements.md#req-038) |
| <a id="m-039"></a>M-039 | [T-014](identity.md#t-014) | prevent | Optional policy requiring hardware authorization for actual key use, enforced outside the checkout | Removing the local gate does not permit key use | L | proposed | [REQ-039](requirements.md#req-039) |

## 3.2 Threat and mitigation map

The first column of measures lists changes in this tree. Other pre-existing controls are in §1.17. A dash means no new measure in that column.

| Threat | Implemented changes | Further work |
|---|---|---|
| [T-001](execution.md#t-001) | [M-001](#m-001), [M-002](#m-002), [M-009](#m-009), [M-010](#m-010) | [M-020](#m-020), [M-021](#m-021), [M-038](#m-038) |
| [T-002](execution.md#t-002) | [M-008](#m-008) | [M-022](#m-022), [M-020](#m-020) |
| [T-003](execution.md#t-003) | — | [M-022](#m-022), [M-020](#m-020) |
| [T-004](storage.md#t-004) | [M-004](#m-004), [M-011](#m-011) | [M-023](#m-023), [M-031](#m-031) |
| [T-005](storage.md#t-005) | [M-003](#m-003), [M-005](#m-005), [M-012](#m-012) | [M-024](#m-024), [M-023](#m-023), [M-034](#m-034) |
| [T-006](storage.md#t-006) | [M-005](#m-005) | [M-036](#m-036) |
| [T-007](storage.md#t-007) | — | [M-024](#m-024) |
| [T-008](storage.md#t-008) | [M-003](#m-003), [M-012](#m-012) | [M-034](#m-034), [M-024](#m-024) |
| [T-009](identity.md#t-009) | — | [M-038](#m-038), [M-030](#m-030) |
| [T-010](execution.md#t-010) | — | [M-038](#m-038), [M-021](#m-021) |
| [T-011](execution.md#t-011) | [M-001](#m-001), [M-008](#m-008) | [M-026](#m-026) |
| [T-012](identity.md#t-012) | [M-001](#m-001) | [M-030](#m-030) |
| [T-013](platform.md#t-013) | [M-012](#m-012) | [M-025](#m-025) |
| [T-014](identity.md#t-014) | [M-007](#m-007), [M-008](#m-008) | [M-039](#m-039) |
| [T-015](identity.md#t-015) | [M-008](#m-008) | [M-029](#m-029) |
| [T-016](platform.md#t-016) | [M-012](#m-012) | [M-027](#m-027), [M-028](#m-028) |
| [T-017](execution.md#t-017) | [M-010](#m-010) | [M-020](#m-020), [M-021](#m-021), [M-038](#m-038) |
| [T-018](execution.md#t-018) | [M-009](#m-009) | [M-021](#m-021), [M-020](#m-020) |
| [T-019](platform.md#t-019) | — | [M-033](#m-033), [M-020](#m-020), [M-032](#m-032) |
| [T-020](platform.md#t-020) | [M-005](#m-005), [M-006](#m-006), [M-007](#m-007), [M-009](#m-009) | [M-031](#m-031), [M-024](#m-024), [M-026](#m-026) |
| [T-021](identity.md#t-021) | — | [M-037](#m-037) |
| [T-022](storage.md#t-022) | [M-011](#m-011) | [M-024](#m-024), [M-038](#m-038) |
| [T-023](platform.md#t-023) | — | [M-032](#m-032) |
| [T-024](platform.md#t-024) | [M-002](#m-002), [M-011](#m-011) | [M-030](#m-030) |
| [T-025](platform.md#t-025) | — | [M-024](#m-024) |
| [T-026](storage.md#t-026) | — | [M-023](#m-023), [M-035](#m-035) |
| [T-027](identity.md#t-027) | [M-002](#m-002) | [M-022](#m-022), [M-029](#m-029) |

Control families: identity, privilege and isolation [M-002](#m-002)/020/021/033/038/039; validation and external calls [M-001](#m-001)/006/007/008/009/010/011/026/031; cryptography and key handling [M-022](#m-022)/029/036/037/039; recovery and retention [M-003](#m-003)/004/005/023/024/034/035; availability [M-007](#m-007)/025/026/031; supply chain [M-012](#m-012)/027/028; privacy, audit and response [M-030](#m-030)/032; agent safety [M-020](#m-020)/033. Network edge, hosted administrative access, IaC and billing integrity: N/A — no such surfaces in this product.

## 3.3 Risk disposition summary

**0 Critical, 6 High, 18 Medium, 3 Low.** Primary proposals: 24 mitigate, 2 accept, 1 open. All remain open pending decisions or implementation. “Before” describes a proposed release condition; TBD means no scheduled date. The review date applies also to the partial duties below.

| ID | Risk | Primary disposition | Accountable owner | Target date or condition | Review by |
|---|---|---|---|---|---|
| [T-001](execution.md#t-001) | High | mitigate | Maintainer | Before shared-checkout use | Next release |
| [T-002](execution.md#t-002) | High | mitigate | Maintainer | Before multi-writer use | Next release |
| [T-003](execution.md#t-003) | Medium | mitigate | Maintainer | With [T-002](execution.md#t-002) | Next release |
| [T-004](storage.md#t-004) | High | mitigate | Maintainer | Before claiming non-persistence | 2027-06-30 |
| [T-005](storage.md#t-005) | High | mitigate | Maintainer | Before claiming crash safety | Next release |
| [T-006](storage.md#t-006) | Medium | mitigate | Maintainer | TBD | On sandbox use |
| [T-007](storage.md#t-007) | Medium | mitigate | Maintainer | With [T-005](storage.md#t-005) | Next release |
| [T-008](storage.md#t-008) | Medium | mitigate | Maintainer | Before shared-volume support | On shared use |
| [T-009](identity.md#t-009) | Medium | mitigate | Maintainer | TBD | 2027-06-30 |
| [T-010](execution.md#t-010) | Medium | mitigate | Maintainer | With [T-001](execution.md#t-001) | Next release |
| [T-011](execution.md#t-011) | Medium | mitigate | Maintainer | Before parser expansion | Next release |
| [T-012](identity.md#t-012) | Medium | mitigate | Maintainer | TBD | On logging change |
| [T-013](platform.md#t-013) | Medium | open | Maintainer | Choose terminal contract | Next release |
| [T-014](identity.md#t-014) | Medium | accept, proposed | Product owner | Pending sign-off | 2027-06-30 |
| [T-015](identity.md#t-015) | Medium | mitigate | Maintainer | TBD | On team use |
| [T-016](platform.md#t-016) | High | mitigate | Release owner | Before next publication | Next release |
| [T-017](execution.md#t-017) | Medium | mitigate | Maintainer | With [T-001](execution.md#t-001) | Next release |
| [T-018](execution.md#t-018) | Medium | mitigate | Maintainer | Before shared cloud use | 2027-06-30 |
| [T-019](platform.md#t-019) | High | mitigate | Maintainer | Before agent access | 2027-06-30 |
| [T-020](platform.md#t-020) | Medium | mitigate | Maintainer | TBD | On CI adoption |
| [T-021](identity.md#t-021) | Low | accept, proposed | Security owner | Pending sign-off | 2027-06-30 |
| [T-022](storage.md#t-022) | Medium | mitigate | Maintainer | With [T-005](storage.md#t-005) | Next release |
| [T-023](platform.md#t-023) | Low | mitigate | Maintainer | TBD | On audit requirement |
| [T-024](platform.md#t-024) | Medium | mitigate | Maintainer | Next documentation release | Next release |
| [T-025](platform.md#t-025) | Low | mitigate | Maintainer | With [T-005](storage.md#t-005) | On guard redesign |
| [T-026](storage.md#t-026) | Medium | mitigate | Maintainer | TBD | 2027-06-30 |
| [T-027](identity.md#t-027) | Medium | mitigate | Maintainer | With [T-015](identity.md#t-015) | On team use |

## 3.4 Accepted risks

No acceptance is approved. Proposed exceptions apply only to trusted, single-user workstations. They expire on the date below or earlier if the assumptions change.

| ID | Acceptor | Rationale and residual risk | Review by |
|---|---|---|---|
| [T-014](identity.md#t-014) | Product owner | Password encryption applies to wrapped markers. OS checks and checks on other sources remain local. Revisit if a deployment requires independent authorization, password recovery or unattended use | 2027-06-30 |
| [T-021](identity.md#t-021) | Security owner | The same OS account is already trusted with usable keys. Zeroization does not erase initial environment pages, swap, copies in dependencies or kernel artifacts. Reopen for shared users, long-lived processes or forensic-erasure requirements | 2027-06-30 |

## 3.5 Transferred risks

These are proposed operator duties, not completed transfers. The maintainer retains the primary disposition in §3.3. For all five, obtain an operator acknowledgment and evidence before relying on them; review by **2027-06-30**.

| ID | Receiving owner | Precise duty and evidence | What secenv must communicate |
|---|---|---|---|
| [T-004](storage.md#t-004) | Workstation or CI operator | Exclude outputs from Git, build contexts, logs, sync and backup. Assess historic SDK logs and rotate exposed values. Supply exclusion and rotation records without contents | Identify persistent sinks and explain that cleaning a path cannot recall a copy |
| [T-009](identity.md#t-009) | Host operator | Use prompts or protected stdin, not sensitive arguments. Isolate users and check key file permissions | Show safe input forms first; explain argv visibility |
| [T-018](execution.md#t-018) | Cloud IAM owner | Separate readers from writers, scope identities to the minimum resources and monitor version changes. Review grants and audit policy | Explain ambient identity and the authority of imported environment files |
| [T-019](platform.md#t-019) | Agent platform owner | Enforce keyless execution and separate approval privileges outside the checkout. Confirm no agent-readable credentials or private transcript export | Label both print and command modes as secret-bearing |
| [T-026](storage.md#t-026) | Endpoint owner | Encrypt devices, swap and backups; control snapshot retention and disposal. Verify policy on each supported storage class | Distinguish logical cleanup, memory-backed rendering and media erasure |
