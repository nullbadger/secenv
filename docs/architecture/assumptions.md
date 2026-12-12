# Assumptions and dependencies

Before adopting secenv, answer the [deployment questions](../security/roadmap.md#53-open-questions). A successful local test is evidence for a specific version and environment. It does not establish the same property on a different filesystem, provider, key device or CI runner.

## 1.11 Tenancy and isolation model

Single user. Every run acts with the rights of the OS user who started it, and nothing in secenv separates one user's data from another's except the OS: file modes, directory ownership, and process boundaries. Isolation that secenv adds on top:

- The config rejects group or world write bits. Checks on the project base and provider path target world write bits. These are not proof of ownership or authorship.
- The state directory must be a real directory of the current user, and is set to mode 0700.
- Rendered files are mode 0600. On macOS an inherited access control list is removed.
- Profiles are **not** an isolation boundary. They share one config, one user, and often one key. The secret-source variables of every profile are kept from every command.

Pack T is therefore answered with the isolation between OS users ([T-009](../security/identity.md#t-009), [T-010](../security/execution.md#t-010), [T-022](../security/storage.md#t-022)) and between the repository and its operator ([T-001](../security/execution.md#t-001), [T-002](../security/execution.md#t-002)).

## 1.12 Identity and access model

- There are no secenv accounts. A key-only marker needs the entry key. A [password-wrapped marker](../decisions/0009-password.md) also needs the profile password. Password protection of one copy does not extend to older copies in history.
- OS authentication is a local check. The profile password check also applies to sources outside the marker format, but those sources retain their original encryption. Config changes can bypass local checks and alter future seals ([T-014](../security/identity.md#t-014)).
- Cloud access uses the operator's ambient identity. The CLI owns authentication. Credentials may still be in the inherited environment or the returned payload.
- A PKCS#11 token checks its own PIN and counts wrong attempts.
- Enforcement points: the gate runs before any source is resolved. The environment policy is applied where each child process is built. Path containment is applied when the plan is made and again when each file is written.
- There is no break-glass and no impersonation.

## 1.13 Dependencies and shared responsibility

| Dependency | What it gets | Auth | If it fails | If it is compromised | Owner |
|------------|--------------|------|-------------|----------------------|-------|
| `gcloud`, `aws` (installed by the operator) | Secret names as arguments, the allowed environment, the operator's cloud identity | Cloud IAM | The unlock ends before anything is written. A hang blocks secenv | Reads every value it fetches and the cloud identity | Vendor and operator |
| Cloud secret stores | Nothing from secenv. They return payloads | Cloud IAM | As above | Whoever can write a secret controls a key or an env file ([T-018](../security/execution.md#t-018)) | CSP for the service, operator for IAM |
| `age`, `ssh-key`, `argon2`, `chacha20poly1305` | Keys and plaintext | n/a | Decryption fails closed | Full loss of confidentiality | Upstream, pinned by `Cargo.lock` |
| `hocon` 0.9 (unmaintained since 2022) | The config and every sealed document | n/a | Parse error. Stack overflow on deep nesting | Changes values, drops text ([T-011](../security/execution.md#t-011)) | Upstream. No maintainer |
| `cryptoki` and a vendor PKCS#11 module | PIN, ciphertext. The module runs in the process | Token PIN | The unlock ends | Reads process memory ([T-017](../security/execution.md#t-017)) | Vendor and operator |
| `libpam` (loaded by name), LocalAuthentication | The reason text. On Linux the account password passes through secenv to PAM | OS | The gate fails closed | Gate bypass, password capture | OS vendor |
| `rpassword` | Typed secrets | n/a | No prompt, the unlock ends | Reads typed secrets. One advisory is open ([F26](../assurance/findings.md#f26)) | Upstream |
| `tokio`, `tempfile`, `clap`, `serde` and others | Process control, temporary files, arguments | n/a | Varies | Code execution in secenv | Upstream |
| `/bin/chmod` (macOS) | A path | n/a | The write is undone and fails | Wrong ACL left on a file | OS vendor |
| The file system | Locks, atomic rename, `O_TMPFILE`, `/proc` on Linux | n/a | Without locks the sweep goes by file age. Without `/proc` rendering fails on Linux | n/a | OS and operator |
| Git hosting, crates.io | Source, releases, package metadata | Hosting accounts | No updates | A taken-over name serves another program ([T-016](../security/platform.md#t-016)) | Hosting and maintainer |

Shared responsibility: the cloud provider guarantees the store and its API. The operator owns IAM, which secrets a profile may name, and what the CLI writes on the machine. secenv owns what it asks the CLI to do: the gcloud log file was a consequence of a flag that secenv passed.

## 1.14 Security-relevant design and code properties

Properties that remove a class of defect, as the code stands on 2026-12-12:

1. **Memory safety.** Safe Rust, except 35 `unsafe` blocks and 2 `unsafe` functions, each with a `SAFETY` comment: the PAM integration (22 blocks and both functions, Linux only), LocalAuthentication (7, macOS only), `kill`, `setrlimit`, `tcgetpgrp`, `geteuid`, `linkat`, and one `remove_var`.
2. **The config is parsed into types that hold only what secenv can act on.** An entry has exactly one kind of content. Each visible entry algorithm matches its secret. `inherit = true` cannot accompany a nonempty `keep`. A variable name is a shell identifier. A cloud reference cannot be an option. A PKCS#11 module path is absolute. A sealed value cannot be the content of a temporary file. Config loading checks these properties for every profile before a gate, provider or prompt. Only the [nested marker](../decisions/0010-nested-markers.md) hides the algorithm until the password opens the envelope.
3. **An error at the config boundary names a path and an expectation, never a value.**
4. **Source capture precedes Tokio.** `Startup` is single-use, cannot cross threads and is consumed to create the runtime. This enforces ordering within secenv. The safety of environment mutation still depends on no other code starting threads before capture.
5. **Cleanup cannot be followed by a write.** Finishing a project consumes it.
6. **An undo decides how its path is written.** A path that did not exist is created and never replaced. A path that is restored afterwards is replaced. The two cannot be mixed up.
7. **Write-ahead recovery.** The entry must be appended and sync must succeed before rendering. A real power-loss test is outstanding.
8. **Live cleanup holds a descriptor** across renames. Crash recovery uses paths and cannot guarantee this ([T-005](../security/storage.md#t-005)).
9. **Memory hygiene.** Selected secret buffers use `Zeroizing` and debug formatting redacts literals. Parser, OS and library copies are not all covered.
10. **Failure policy.** Required terminal prompts must succeed. A missing state directory configuration or unreadable journal prevents new file renders. This is different from reporting a failed recovery: that can be only a warning.
11. **Child launch by path** avoids the observed macOS fork fallback. The standard library and OS ultimately choose the spawn mechanism.
12. **No network listener, no daemon, no telemetry.**

Properties that the design does **not** have, and that the threats below depend on:

- The repository is not authenticated ([T-001](../security/execution.md#t-001), [T-002](../security/execution.md#t-002)).
- SSH-mode values prove nothing about who sealed them ([T-002](../security/execution.md#t-002)).
- Plaintext is written to persistent storage by design ([T-004](../security/storage.md#t-004), [T-005](../security/storage.md#t-005), [T-026](../security/storage.md#t-026)).
- The parser is not under the project's control ([T-011](../security/execution.md#t-011)).
- There is no record of what happened ([T-023](../security/platform.md#t-023)).

## 1.15 Assumptions

| # | Assumption | State |
|---|------------|-------|
| 1 | The operator's OS account is not compromised when secenv runs | UNVERIFIED. Required trust assumption |
| 2 | Only people the operator trusts can change a repository that the operator unlocks | UNVERIFIED. [T-001](../security/execution.md#t-001), [T-002](../security/execution.md#t-002), and [T-019](../security/platform.md#t-019) are High because this is not enforced. Open question 1 |
| 3 | secenv is not run by CI on branches that untrusted people can change | UNVERIFIED. Open question 2 |
| 4 | The state directory is on local storage that lives as long as the project does | UNVERIFIED. The README advises it. Containers break it ([T-005](../security/storage.md#t-005)) |
| 5 | Advisory locks work and writers observe the same files | VERIFIED for the tested local concurrency cases on macOS, Linux overlayfs and a host bind mount. UNVERIFIED on NFS/SMB. The five-minute fallback is a heuristic, not mutual exclusion |
| 6 | `gcloud` honours `CLOUDSDK_CORE_DISABLE_FILE_LOGGING` from the environment | VERIFIED for the installed SDK: one local run left no new log file. Read in the SDK source for 565.0.0 |
| 7 | `aws` does not store responses | UNVERIFIED. Its `cli_history` setting stores them when it is on. It is off by default (reviewer, source) |
| 8 | The cryptographic libraries are correct and wipe what they should | UNVERIFIED |
| 9 | Overwriting a file removes its content from the medium | REJECTED as a general assumption. Copy-on-write filesystems, flash translation and snapshots can preserve old data ([T-026](../security/storage.md#t-026)) |
| 10 | The released binary is built from the reviewed source | UNVERIFIED. See [T-016](../security/platform.md#t-016) |
| 11 | No AI agent can run commands in a session that holds keys | UNVERIFIED. Open question 4 |
| 12 | A profile password is independent of the entry key and resists offline guessing against either a verifier or an encrypted envelope | UNVERIFIED. No password inventory or owner interview |

## 1.16 Compliance / contractual drivers

No product-specific legal obligation was provided. The operator must assess identifiers in paths and any personal data carried in secrets. For users under SOC 2, ISO 27001, or similar, the relevant points are: secrets must not be stored in the clear ([T-004](../security/storage.md#t-004), [T-005](../security/storage.md#t-005), [T-026](../security/storage.md#t-026)), access to secrets must be attributable ([T-023](../security/platform.md#t-023)), and software must come from a controlled source ([T-016](../security/platform.md#t-016)). These raise impact for such users. They replace no analysis.

## What to verify on a deployment

| Assumptions | Who can check | Useful evidence | If the assumption fails |
|---|---|---|---|
| 1, 2, 3, 11 | Repository and CI owners | Review rules, runner identity, agent permissions and key visibility | Isolate untrusted jobs and withhold usable keys. Re-score [T-001](../security/execution.md#t-001) and [T-019](../security/platform.md#t-019) |
| 4, 5, 9 | Endpoint operator | Mount lifetime, locking behavior, backup policy and an interruption drill with synthetic data | Avoid persistent outputs and shared paths. Recovery needs the original state root |
| 6, 7 | Cloud operator | SDK version, effective logging and history configuration, synthetic log check | Treat old responses as exposed until scoped. Follow the [operator guide](../operations.md) |
| 8, 10, 12 | Release and key owners | Locked dependency review, artifact provenance, rotation and passphrase policy | Decline the artifact or key until its origin and intended authority are established |
