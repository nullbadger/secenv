# Review history and limitations

The [finding register](findings.md) is the current judgment. This chapter preserves how earlier conclusions changed, including negative results and methodological limits. The [evidence ledger](evidence.md) retains the original run numbers.

## Scope and corrections

| Review | Baseline | What changed in the assessment |
|---|---|---|
| Original file and environment review, reassessed 2026-12-09 | Earlier implementation, ten numbered observations | Established the disk-lifetime goal. Exposure to the intended command while running was in scope as intended use. No claim of protection against a compromised account |
| Whole application, 2026-12-10 | `4ec56f3` and subsequent working-tree fixes | Recorded [F1](findings.md#f1)–[F17](findings.md#f17), [L1](findings.md#l1)–[L15](findings.md#l15), [E1](evidence.md#e1)–[E22](evidence.md#e22) and [V1](evidence.md#v1)–[V7](evidence.md#v7). Distinguished initial environment visibility, process groups, journal state and live cleanup |
| Whole application, 2026-12-11 | `6f4a191` | Added [F18](findings.md#f18)–[F27](findings.md#f27), [L16](findings.md#l16)–[L31](findings.md#l31) and [X1](evidence.md#x1)–[X42](evidence.md#x42). Raised config trust to High. Added provider persistence, parser, concurrency and recovery evidence |
| Refactor, 2026-12-12 | Working tree over `6f4a191` | Added [F28](findings.md#f28) and [X43](evidence.md#x43)–[X52](evidence.md#x52). Rechecked the typed boundaries, local concurrency, provider request construction and launch behavior |
| Password encryption, 2026-12-12 | Working tree over `2ceb8b3` | Updated [F16](findings.md#f16) after [X53](evidence.md#x53). Password-protected markers require both credentials. Earlier copies retain their original protection |

The original owner scope excludes copies by backup and indexing software ([F7](findings.md#f7)). The [threat model](../THREAT_MODEL.md) still tracks the consequences for operators. Historical tolerance of same-user visibility during a run does not constitute current sign-off on [T-021](../security/identity.md#t-021). The goal of resisting an untrusted repository writer remains stronger than the present implementation.

Four earlier conclusions were corrected: removing a variable does not erase the kernel's initial environment image; named macOS partials use the reserved prefix; disabling substitutions does not prevent literal marker relocation; and normal exit alone does not establish successful cleanup. Older verdicts and line numbers should not be used as operating instructions.

## Original review crosswalk

The original numbers are independent of F numbers. This table retains all ten subjects.

| Original | Observation and resolution | Follow-up |
|---|---|---|
| 1 | Source variables in the wrapper. Capture protects helper inheritance; the initial image can persist | [F17](findings.md#f17), [L13](findings.md#l13) |
| 2 | Environment inheritance failed open. The default now uses an allowlist; full inheritance remains explicit | [F8](findings.md#f8), [F12](findings.md#f12), [L21](findings.md#l21) |
| 3 | Termination skipped cleanup. Handled signals expanded. Terminal inference remains imperfect | [F6](findings.md#f6), [F22](findings.md#f22), [F23](findings.md#f23), [L1](findings.md#l1), [L30](findings.md#l30) |
| 4 | Named temporary files and unscrubbed inodes. Live descriptors, locks, sweep and recovery now have separate jobs | [F3](findings.md#f3), [F5](findings.md#f5), [F24](findings.md#f24), [F27](findings.md#f27), [L2](findings.md#l2), [L3](findings.md#l3) |
| 5 | Plaintext in the project. Print mode refuses file profiles; concurrent copies and Git history remain | [F4](findings.md#f4), [F7](findings.md#f7), [L18](findings.md#l18), [L20](findings.md#l20) |
| 6 | No document authentication. Rejecting HOCON substitutions limits one aliasing mechanism only | [F10](findings.md#f10), [F15](findings.md#f15) |
| 7 | Import quoting and whitespace could change variables. Parsing and ordinary error redaction improved; trusted imports still control values | [F12](findings.md#f12), [F13](findings.md#f13), [L21](findings.md#l21) |
| 8 | Relative paths and weak permissions. Relative paths now start at the config directory. File mode is not an identity check | [F11](findings.md#f11), [L9](findings.md#l9), [L22](findings.md#l22) |
| 9 | Only the direct child was stopped. Process group changes addressed one case and caused a terminal regression | [F2](findings.md#f2), [F9](findings.md#f9), [F22](findings.md#f22), [F28](findings.md#f28) |
| 10 | Combined execution and cleanup errors, size limits, decoding, diagnostics and memory hygiene. Both errors can now be reported; bounds and wiping remain selective | [F13](findings.md#f13), [L8](findings.md#l8), [L13](findings.md#l13), [L26](findings.md#l26) |

## Journal and guard corrections

Nine defects surfaced while implementing the first fixes on 2026-12-10. They were corrected before that pass was recorded. These observations explain why the implementation has the following constraints:

1. Cleanup reporting must survive closed stderr. A panic once dropped pending actions and lost the journal. Undo now precedes removal from the pending list.
2. Publish a journal only after locking it. Before the change, one of ten trials lost a live journal. The corrected order passed forty trials on each tested platform.
3. A Linux guard can observe an exited, unreaped process. Checking `/proc` avoided an unnecessary five-second wait in a container without a reaping first process.
4. A failed undo must not block other journals. This is distinct from an unreadable journal, addressed later in [F24](findings.md#f24).
5. Warn on a missing directory. The warning does not preserve the journal or make a guard's stderr visible.
6. Ignore relative `XDG_STATE_HOME` and explain an unavailable state directory when rendering requires it.
7. Open journal files for writing where locking requires it. Network filesystem behavior remains unverified.
8. Generate shell completions and manuals from public commands, excluding the internal guard.
9. Tests signal controlled processes and observe output closure rather than assuming an exited process disappears immediately.

## Recovery cases

[F24](findings.md#f24) aggregates nine observations at `6f4a191`. The final column distinguishes observed behavior from the later code change.

| Case | Evidence | Outcome and current status |
|---|---|---|
| Missing or moved directory | [X35](evidence.md#x35) | **Open.** An inaccessible parent may be treated as nothing to restore. State can be discarded with plaintext still present |
| Same condition in guard | [X36](evidence.md#x36) | **Open.** The guard's stderr is discarded. An original can be lost without a visible warning |
| Output renamed before death | [X13](evidence.md#x13) | **Open.** Recovery has the path but lacks the live descriptor |
| Recovery eligibility | [X12](evidence.md#x12) | **Open.** Version checks, failed selection, unreadable config or failed authentication do not reach project open |
| One unreadable journal | [X37](evidence.md#x37), [X43](evidence.md#x43) | **Fixed for independent recovery.** Other valid journals are attempted. New renders may still be refused |
| Two state roots | [X38](evidence.md#x38) | **Open.** The second invocation can treat a decrypted file as its own original |
| Replacement cannot be restored | [X38](evidence.md#x38) | **Open.** A read-only parent can delay cleanup; the journal remains for retry |
| Rollback over newer work | [X11](evidence.md#x11) | **Open.** A stale entry can replace a newly rotated sealed value |
| Repeat of completed actions | [X37](evidence.md#x37) | **Open.** A retained journal can replay successful entries over subsequent edits |

## Provider log investigation

The 2026-12-11 review inspected SDK 565.0.0 formatting and logging code and counted existing files. An explicit output format changed the SDK's normal treatment of private output. Of 851 logged access calls, 850 used the format then requested and 840 had a logged output line. Of those lines, 602 decoded as base64: 345 single printable values and 257 assignment lists, ten distinct decoded values in all. The other lines were not classified. Files spanned 2026-11-12 to 2026-12-11 and had mode `0644`. These are observations on one host, not an estimate of all users affected.

[X5](evidence.md#x5) establishes the historical exposure. [X47](evidence.md#x47) checks the new request setting, a simulated helper and an installed version call. It does not establish the behavior of every SDK version or a live payload. See [the operator response](../operations.md#earlier-cloud-cli-use).

## Launch investigation

Two child reports from the macOS test binary identified a failure after `fork` and before `exec` in the system fork hooks. The production command path shared the relevant bare-name and changed-`PATH` conditions. [X48](evidence.md#x48) records the repeat runs after launching by path and removing test `pre_exec` callbacks. Production incidence was not measured. Explicitly unlocking journal handles also avoids relying on the last inherited descriptor closing immediately.

## Dependency snapshot

[X4](evidence.md#x4) queried 339 registry packages on 2026-12-11. The table captures the historical applicability assessment. Recheck the resolved tree, enabled features and advisories before relying on it for another revision.

| Package in the assessed tree | Advisory | Assessment at that revision |
|---|---|---|
| `rpassword` 7.4.0 | GHSA-2p6r-x3vv-xqm2 | Applicable to interrupted prompts. Fix reported in 7.5.0 |
| `serde_json` 1.0.145 | RUSTSEC-2026-0649, -0650, -0659 | Relevant features or map key types were not used. Historical fixture did not crash |
| `tokio` 1.47.1 | RUSTSEC-2026-0386 | Affected `AsyncFd` constructors were not called directly |
| `rsa` 0.9.10 | RUSTSEC-2023-0071 | Present via `ssh-key`. Assessed decryption path used `rsa` 0.10 via `age` |
| `curve25519-dalek` 4.1.3 | RUSTSEC-2026-0620 | Required a nightly compiler in that configuration |
| `p521` 0.14.0 | RUSTSEC-2026-0662 | Required a different `ecdsa` version |
| `rustix` 1.0.8 | RUSTSEC-2026-0486 | `tempfile` was not using the affected calls |
| `crypto-bigint` 0.5.5 | RUSTSEC-2026-0387 | In the lock file, outside the assessed build |
| `encoding` 0.2.33 | RUSTSEC-2021-0153 | Unmaintained; included through the HOCON dependency chain |
| `basic-toml` 0.1.10 | RUSTSEC-2026-0374 | Unmaintained build dependency |

## Coverage limits and side effects

The 2026-12-11 assessment used five independent review areas. Some observations came from a reviewer or from source inspection only. The `Run` label applies to the observation, not every inference drawn from it. Earlier release artifacts were also inspected. There was no real power-loss trial, network-volume qualification, physical token test, graphical or PAM authentication test, Windows qualification, or verification of erasure inside dependencies. The latest pass did not rerun all x86_64 artifacts. No production usage, retention or CI configuration was inferred from local tests.

- One earlier probe invoked an installed AWS CLI and failed due to expired credentials. One broad cleanup command could have stopped unrelated matching user processes. Later provider tests used isolated stand-ins.
- Historical gcloud logs were read for aggregate counts. A reviewer's working output included resource identifiers. No payloads are included here. The later installed `gcloud version` check requested file logging and update checks off. No existing logs or SDK configuration were removed.
- Network requests in the earlier assessment went to OSV for package versions, GitHub for project and account metadata, and crates.io for metadata. Container tests used offline disposable environments, temporary bind mounts and scratch artifacts. A reviewer also mounted and removed temporary disk images.
- Diagnostic reports from deliberate failure and signal tests remained on macOS. [X42](evidence.md#x42) describes the earlier reports. Later runs produced reports for test children and signal fixtures. Selected reports were inspected for diagnosis and retained.
- No release, publication, signature or credential rotation resulted from the assessment. The independent reproduction scripts and mutation runner were local evidence, not project CI jobs.
