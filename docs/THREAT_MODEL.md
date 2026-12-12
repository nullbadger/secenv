# Threat Model: secenv

| Field | Value |
|------|-------|
| Mode / depth | `bootstrap` / `deep` |
| Provenance | Code and three rounds of [review evidence](assurance/history.md). No owner interview |
| Target / ref | `secenv` working tree on top of `2ceb8b3`, including the profile encryption change |
| Cloud / tenancy | None hosted. Calls GCP Secret Manager and AWS Secrets Manager through `gcloud` and `aws`. Tenancy: `single` (one OS user per run) |
| Status | draft |
| Authors / reviewers | Drafted by an AI agent for the maintainer. No human review yet |
| Date | 2026-12-12 |
| Parent model | Draft 3. [Password update delta](security/roadmap.md#7-changelog) |
| Skill | saas-threat-model@2 |

**Decision for operators:** unlock only reviewed checkouts with trusted commands and sources. If a deployment cannot tolerate a persistent plaintext copy, do not render files on a persistent volume. Even a successful exit cannot establish that no copy exists. See [Operating safely](operations.md).

This is a single, multi-chapter model. Architecture chapters supply its system description. The assessment ledger records observations by revision; the threat catalog describes ways the design can fail across revisions. A fixed finding can reduce the likelihood of a threat without eliminating it.

| Section | Read for |
|---|---|
| 0 · [Executive summary](#0-executive-summary) | Six High risks and decisions for the owner |
| 1 · [Execution model](architecture/runtime.md) · [Boundaries](architecture/trust.md) · [Flows](architecture/flows.md) · [Assumptions](architecture/assumptions.md) · [Controls](security/controls.md) | What the binary, operator, dependencies and OS each enforce |
| 2 · [Method](security/analysis.md) · [Catalog](security/catalog.md) · [Priority paths](security/paths.md) | STRIDE, privacy, attack trees and abuse cases |
| 3 · [Mitigations and decisions](security/treatment.md) · [Requirements](security/requirements.md) | Implemented versus proposed controls, owners and residual duties |
| 4 · [Detection and verification](security/verification.md) | Test oracles, response targets and failed release gates |
| 5–7 · [Roadmap and review log](security/roadmap.md) | Remaining risks, review triggers, open questions and version history |
| Supporting records · [ADRs](decisions/index.md) · [Findings](assurance/findings.md) · [Evidence](assurance/evidence.md) | Why the design works this way, and what was actually tested |

## 0. Executive summary

**Scope.** secenv keeps ciphertext in a repository and the key elsewhere. For one command it decrypts values into environment variables and into files in the project directory, runs the command, and takes the files away again. This model covers the secenv binary and every process it starts (the command, the cleanup guard, the cloud CLIs, `chmod`), its inputs (the config, sealed documents, key and env files, the process environment, the terminal), its state directory with the crash journals, and the path from source to released binary.

**Top risks.**

| ID | Risk | One line |
|----|------|----------|
| [T-001](security/execution.md#t-001) | High | Whoever can change the repository can make the operator's own command run their program with the decrypted secrets. The config is code, and nothing asks the operator whether a changed config is still trusted |
| [T-002](security/execution.md#t-002) | High | A public key alone can create a key-only SSH marker. [Password encryption](decisions/0009-password.md) adds a required secret, but still allows moving or replaying markers under the same credentials |
| [T-004](security/storage.md#t-004) | High | Plaintext stays on persistent storage through paths that secenv does not control: a commit during an unlock, logs and caches of other tools, copies by backup or sync |
| [T-005](security/storage.md#t-005) | High | Plaintext stays on disk after secenv dies in a way that neither it nor its guard can handle, or when recovery cannot find or trust what it recorded |
| [T-016](security/platform.md#t-016) | High | Package metadata still uses a former account name. The release workflow does not bind the reviewed tree, tag, signer and distributed version together |
| [T-019](security/platform.md#t-019) | High | An AI coding agent or other automation with the operator's rights runs `secenv unlock`, or edits the config, on instructions that come from repository content |
| [T-011](security/execution.md#t-011) | Medium | The parser changes values that are not quoted and drops parts of substitutions. A command then gets another host or a weaker passphrase than the file shows |

**Decisions needed.**

1. **Is the repository trusted?** The code treats it as trusted. The original design goal includes protection from untrusted writers. Either accept [T-001](security/execution.md#t-001) and [T-002](security/execution.md#t-002) for repositories with one writer and say so in the README, or fund an approval step for the config ([M-020](security/treatment.md#m-020)) and authenticity for sealed values ([M-022](security/treatment.md#m-022)).
2. **Where is the program looked up?** The profile can currently select the program via `PATH`. Using an independently trusted operator path would change profiles that rely on that feature. It would protect only the initial lookup, not the command's own helpers or loading of code ([M-021](security/treatment.md#m-021)).
3. **In-place decryption and git.** Keep it, make it an explicit choice, or remove it in favour of templates ([M-023](security/treatment.md#m-023)).
4. **The signal model on a terminal** ([T-013](security/platform.md#t-013), [M-025](security/treatment.md#m-025)).
5. **The project URLs** ([T-016](security/platform.md#t-016), [M-027](security/treatment.md#m-027)). Confirm the canonical publisher and update metadata, docs and the next published crate.
6. Sign-off for the accepted and transferred risks in sections 3.4 and 3.5.

**Residual risk headline.** The working tree does not guarantee that plaintext disappears from persistent storage. Use trusted checkouts, commands and sources only. Keep keys away from untrusted branch jobs and agent sessions. Even in a trusted checkout a crash, log, snapshot or commit can outlive cleanup.

**Review roles (proposed).** The maintainer owns engineering, release and product decisions. A security reviewer challenges the boundaries and evidence. The deploying operator owns host isolation, IAM, detection and incident response. A data owner sets retention and reviews disclosures. No reviewer or operator has signed off. Success means a test and an owner for each High path, and an explicit decision for each remaining exposure.

**Scope expansion.** This model applies the SaaS threat-modeling method to a local CLI. One OS account runs each invocation. The relevant isolation boundaries are OS users, the caller and the checkout. The cloud services are external dependencies. Risk ratings assume a scoped cloud identity; reassess before granting automated jobs broader rights.
