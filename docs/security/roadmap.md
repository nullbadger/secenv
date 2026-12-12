# 5. Residual risk and roadmap

## 5.1 Residual risk statement

At rest, a wrapped marker requires the entry key and the profile password. During an unlock, confidentiality depends on the invoking account, its tools and the inputs that determine their behavior. A config can be perfectly well typed and still direct secrets to the wrong program. Encryption alone does not identify the intended author, field or revision. Cleanup reduces the lifetime of specific files. It does not recall a copy, guarantee erasure of blocks or recover a file that is no longer reachable. Treat the journal as sensitive data and as authority to modify files.

For a user who cannot tolerate any persistent plaintext, avoid file rendering on persistent storage. Even environment-only use requires confidence in provider side effects, command output, dumps and session recording. Do not use a successful exit status as evidence that no other copy exists.

## 5.2 Sequencing (leverage first)

1. **Now:** assess old SDK logs and rotation. Confirm the canonical publisher. Separate untrusted CI and agent jobs from usable keys. These measures address existing exposure without a format migration.
2. **Before publishing:** [M-027](treatment.md#m-027)/[M-028](treatment.md#m-028), then [M-030](treatment.md#m-030)/[M-031](treatment.md#m-031). Tie verified binaries to the tested source and contain helper side effects.
3. **Before stronger cleanup claims:** [M-024](treatment.md#m-024)/[M-034](treatment.md#m-034)/[M-036](treatment.md#m-036). Fix recovery identity and idempotency before expanding file features. [M-023](treatment.md#m-023) removes persistent writes from the preferred path.
4. **Before multi-writer use:** [M-020](treatment.md#m-020)/[M-021](treatment.md#m-021)/[M-038](treatment.md#m-038). Approval must be independent of the files being approved. Add [M-022](treatment.md#m-022) with an explicit migration plan and no silent downgrade to older formats.
5. **Platform and lifecycle:** [M-025](treatment.md#m-025)/[M-026](treatment.md#m-026), [M-029](treatment.md#m-029), [M-032](treatment.md#m-032)/[M-033](treatment.md#m-033) and the deferred changes in §3.7. Reassess likelihood after deployment evidence, not on merge alone.

## 5.3 Open questions

1. Who can change an unlocked checkout and its referenced files? Should the initial executable always come from an operator-controlled search path? This determines [T-001](execution.md#t-001)/[T-002](execution.md#t-002) and compatibility policy.
2. Do CI jobs unlock contributions from untrusted branches? Which cloud and release identities are reachable? A routine path to privileged keys can change the rating to Critical.
3. Is temporary persistent plaintext permitted? Which storage classes, state-directory lifetimes, backups, helper histories and recovery deadlines must be supported? Are historical credentials rotated?
4. Can agents use the operator's shell, influence approvals or read outputs while credentials are usable? Which transcript retention and egress rules apply?
5. Who controls the canonical repository and release key, and who can approve exceptions, choose terminal semantics and own follow-up reviews?

## 5.4 Next review triggers

Update this model with a delta on new sources, output modes, identity checks, working-directory assumptions, remote automation, signing or dependency changes, journal changes, new platforms or a credible incident. Keep existing IDs. Reference the parent version and list additions, changes and retirements. Review proposed exceptions by 2027-06-30. Schedule a full review by 2027-12-12 or before the first expanded deployment, whichever comes first.

## 6. Quality gate results

These gates assess the **model**. Product release results are separate in §4.4.

| Check | Result | Evidence or blocker |
|---|---|---|
| Context, process and sensitive-flow diagrams | Pass | §1.9. Admin, impersonation, hosted uploads, billing and webhooks N/A — no such services |
| Critical interactions | Pass | 24 tuples in §1.10 |
| Boundaries and authentication | Pass | §1.7–1.10, including unauthenticated inputs |
| Actor classes | Pass | §1.3, §2.1 |
| STRIDE per flow and major element | Pass | §2.2 trace and element pass |
| Mandatory and conditional packs | Pass | §2.6. Billing N/A — no billable service |
| Isolation model | Pass | §1.11. Profiles confer no isolation |
| Availability and cost | Pass | [T-011](execution.md#t-011), [T-020](platform.md#t-020) and Pack D. Quotas unverified |
| Operator and CI/release paths | Pass | [T-001](execution.md#t-001), [T-004](storage.md#t-004), [T-016](platform.md#t-016), [T-019](platform.md#t-019) |
| Personal and secret data | Pass | §1.4–1.5 and LINDDUN in §2.6 |
| Subprocessors and egress | Pass | §1.5, §1.13. Deployment recipients need confirmation |
| Controls before likelihood | Pass | §1.17 with code and run evidence |
| Threats distinct from defects | Pass | §2.3 and §2.7; defects retain F/L IDs |
| One primary disposition per threat | Pass | §3.3, including explicit open [T-013](platform.md#t-013) |
| Accept and transfer owners and review dates | Pass for proposals | §3.4–3.5. Roles and dates specified; human agreement pending |
| High dispositions | Pass for proposals | All six have mitigation proposals. No silent acceptance |
| Testable mitigations and requirements | Pass | §3.1–3.6 and §4.1 |
| Residual risk | Pass | §5.1 |
| High detection and response | Pass for design | §4.2. Targets are not operational measurements |
| Assumptions and verification state | Pass | §1.15 |
| In/out scope | Pass | §1.2 and local CLI scope expansion |
| Provenance and version | Pass | [Model header](../THREAT_MODEL.md). Working tree, pending immutable revision |
| Open questions | Pass | §5.3 |
| Parent and stable IDs | N/A — first model | Baseline IDs established |
| Changelog | Pass | §7 |
| No secret material in artifact | Pass | Synthetic examples and aggregate counts only |
| Owner agreement and calendar review | **Fail** | No human sign-off, assigned individual or confirmed calendar review |

**Model release: blocked.** The draft is ready for owner review. Resolve §5.3, confirm the dispositions, assign owners and calendar reviews, and bind the model to the reviewed revision before marking it approved. An approved model alone cannot turn a failed product gate into a pass.

## 7. Changelog

| Date | Ref | Summary | Author |
|---|---|---|---|
| 2026-12-12 | Draft 1, working tree based on `6f4a191` | Bootstrap for the local CLI. Added [T-001](execution.md#t-001)–[T-027](identity.md#t-027), 24 interactions, 29 existing controls, nine abuse cases, six priority trees, requirements, residual duties and gates | AI engineering assistant, pending maintainer review |
| 2026-12-12 | Handbook edition, Draft 1 | Combined the original review, assessment and reassessment. Preserved threat and evidence IDs, separated observed behavior from proposed decisions, and linked controls to requirements. Verification scenarios now use [TEST-01](verification.md#test-01)–[TEST-10](verification.md#test-10) to distinguish the historical V series. No risk accepted or retired | AI assistant, pending review |
| 2026-12-12 | Draft 2, delta from handbook Draft 1 | [ADR 0009](../decisions/0009-password.md) adds password envelopes and explicit migration. Revised T-002, T-003, T-014, T-015 and T-027, C-019, M-008, REQ-008 and TEST-05. Added [X53](../assurance/evidence.md#x53). No threat added, retired or re-rated: key-only deployments and old copies remain in scope | AI assistant, pending review |
| 2026-12-12 | Draft 3, delta from Draft 2 | [ADR 0010](../decisions/0010-nested-markers.md) nests a complete entry marker in the password envelope. Updated C-019 and key flow. [X54](../assurance/evidence.md#x54) verifies strict depth and compatibility. No threat added, retired or re-rated | AI assistant, pending review |
| 2026-12-12 | Draft 4, delta from Draft 3 | [ADR 0011](../decisions/0011-password-updates.md) adds journaled password updates. Changed TU-015, TU-021, C-012, C-023, T-015 and REQ-007. [X55](../assurance/evidence.md#x55) and [X56](../assurance/evidence.md#x56) cover rotation, rollback and prompt timing. No threat added, retired or re-rated | AI assistant, pending review |
