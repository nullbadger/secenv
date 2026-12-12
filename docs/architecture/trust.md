# Actors, assets and trust boundaries

Read the tables as a deployment inventory. An operator may also be a maintainer or a repository contributor. The roles remain distinct because their authority over code, ciphertext, keys and releases differs. For the order of checks, see [Data flows](flows.md).

## 1.3 Actors and trust levels

| ID | Actor | Type | Trust | AuthN | Notes |
|----|-------|------|-------|-------|-------|
| <a id="a-01"></a>A-01 | Operator | internal | high | OS login. Optional profile gate | Types the command. Owns the keys |
| <a id="a-02"></a>A-02 | Repository contributor | internal or external | partial, can be hostile | Git hosting account | Can change `secenv.conf`, sealed documents, and any file the config names. Counterpart of a "malicious tenant user" |
| <a id="a-03"></a>A-03 | Remote attacker who can deliver content into a checkout | adversarial | hostile | none | A pull request from a fork, a compromised dependency of the project that writes files, a poisoned template |
| <a id="a-04"></a>A-04 | Other OS user on the same host | adversarial | hostile | their own login | Shared build hosts and CI runners |
| <a id="a-05"></a>A-05 | Process of the same OS user | adversarial | hostile, same rights | none | Malware, a package install script, an editor plug-in. Can already read the operator's files. Relevant where it is confined by a sandbox |
| <a id="a-06"></a>A-06 | AI coding agent in the operator's session | automation | acts with operator rights on instructions that can come from untrusted text | the operator's session | Can edit files and run commands. A remote model may receive transcripts; retention is UNVERIFIED |
| <a id="a-07"></a>A-07 | The command and its child processes | internal | trusted with the secrets, not with cleanup | none | Receives variables and files. May copy, rename, or commit them |
| <a id="a-08"></a>A-08 | Provider CLI (`gcloud`, `aws`) | supply-chain | trusted program with side effects of its own | cloud identity of the operator | Writes logs and caches under the home directory |
| <a id="a-09"></a>A-09 | Principal who can write a cloud secret that a profile reads | internal or external | partial | cloud IAM | Controls an env file, a key, or a value |
| <a id="a-10"></a>A-10 | Maintainer and release process | internal | high | hosting account, signing key | Builds and publishes |
| <a id="a-11"></a>A-11 | Authors of dependencies | supply-chain | partial | registry account | 339 locked packages. `hocon` is unmaintained |
| <a id="a-12"></a>A-12 | Backup, sync, snapshot, and indexing software | automation | uncontrolled | none | Copies files while they are rendered |
| <a id="a-13"></a>A-13 | Holder of a lost device or of a disk image | adversarial | hostile, offline | none | Reads what is at rest: leftovers, journals, logs, swap, snapshots |
| <a id="a-14"></a>A-14 | Former team member who kept a shared key | adversarial | hostile | none | Reads every value in the history that was sealed to that key |
| <a id="a-15"></a>A-15 | CI system that runs `unlock` | automation | high, runs untrusted branches in some setups | CI identity | `UNVERIFIED`: no CI use is known |

Mandatory actor classes: anonymous internet and tenant admin are `N/A` because secenv listens on nothing and has no tenants. Authenticated user is [A-01](#a-01). Malicious tenant user is [A-02](#a-02). External integrator is [A-08](#a-08). Platform operator is [A-10](#a-10). Support with impersonation is `N/A`: there is no support path. CI/CD is [A-10](#a-10) and [A-15](#a-15). Compromised dependency is [A-11](#a-11). Stolen cloud admin credentials is [A-09](#a-09). Careless insider is [A-01](#a-01) in [T-004](../security/storage.md#t-004) and [T-024](../security/platform.md#t-024).

## 1.4 Assets

| ID | Asset | C | I | A | Where it is | Lawful accessors |
|----|-------|---|---|---|-------------|------------------|
| <a id="as-01"></a>AS-01 | Decrypted values | H | H | M | Memory of secenv, environment of the command, rendered files for the time of the command | [A-01](#a-01), [A-07](#a-07) |
| <a id="as-02"></a>AS-02 | Key material: SSH private keys, passphrases, a token PIN, the profile password | H | H | M | Key files, cloud stores, variables, the token, typed at the terminal | [A-01](#a-01) |
| <a id="as-03"></a>AS-03 | The config and the sealed ciphertext in the repository | L | H | M | Repository | [A-01](#a-01), [A-02](#a-02) to change |
| <a id="as-04"></a>AS-04 | The operator's own files in the project directory: sealed originals, and files that `--force` puts aside | M | H | H | Project directory. A copy in the journal while rendered | [A-01](#a-01) |
| <a id="as-05"></a>AS-05 | The state directory and its journals | M | H | M | `$XDG_STATE_HOME/secenv` or `~/.local/state/secenv`, mode 0700 | [A-01](#a-01) |
| <a id="as-06"></a>AS-06 | The operator's cloud identity | H | H | M | Configuration of the CLIs under the home directory | [A-01](#a-01), [A-08](#a-08) |
| <a id="as-07"></a>AS-07 | What runs as the command, and with which environment | n/a | H | M | Decided by argv, the profile, and the host environment | [A-01](#a-01) |
| <a id="as-08"></a>AS-08 | Any other file that secenv's user can write | M | H | H | Reachable through a journal entry, which names a path | [A-01](#a-01) |
| <a id="as-09"></a>AS-09 | Integrity of the released binary | n/a | H | M | Release assets, crates.io | [A-10](#a-10) |
| <a id="as-10"></a>AS-10 | A record of what was unlocked and what recovery changed | L | M | L | Does not exist. Cloud audit logs show the CLI call only | [A-01](#a-01) |

Cross-user access rule: none. One user's secenv never needs another user's files.

## 1.5 Data classification

| Data | Class | Residency | Retention | Crypto at rest / in transit | Cross-user | Subprocessors |
|------|-------|-----------|-----------|-----------------------------|------------|---------------|
| Decrypted values | Restricted | Operator's machine | Life of the command. Longer after a failure, see [T-005](../security/storage.md#t-005) | None at rest while rendered (mode 0600). In transit: none, they stay local | none | The command. An agent transcript if one sees them |
| SSH private keys, passphrases, PIN, profile password | Restricted | Where the operator keeps them | Life of the secenv process in memory | As stored by the source. TLS by the CLI for cloud sources | none | Cloud store, CLI |
| Journal: paths and the previous content of replaced files | Confidential | State directory | Until cleanup is complete | None (mode 0600 in a 0700 directory) | none | none |
| Config: names of secrets, cloud resource names, key paths, a password verifier | Confidential | Repository | Repository history | None | repository readers | Git hosting |
| Sealed markers and age files | Internal. Encrypted history permits offline guessing | Repository | Repository history, for good | age or Argon2id with XChaCha20-Poly1305. Markers can additionally carry a [password envelope](../decisions/0009-password.md) | repository readers | Git hosting |
| Error text and warnings | Internal. Can carry provider error text | Terminal, CI log | As the log keeps it | None | log readers | CI provider |

Paths can identify local users. Payloads can include personal data. The operator must classify payloads and determine any applicable retention, export and deletion duties.

## 1.6 Entry and exit points

Entry points:

| ID | Entry | Carries |
|----|-------|---------|
| <a id="e-01"></a>E-01 | argv | Subcommand, profile, config path, `--password`, a plaintext `VALUE`, the command |
| <a id="e-02"></a>E-02 | Process environment | `PATH`, `HOME`, `XDG_STATE_HOME`, secret-source variables, everything a policy passes on |
| <a id="e-03"></a>E-03 | `secenv.conf` | HOCON or JSON from the repository |
| <a id="e-04"></a>E-04 | Sealed documents and templates | HOCON or JSON from the project directory |
| <a id="e-05"></a>E-05 | Files that the config names | Key files, env files, content files. Absolute paths are allowed for sources |
| <a id="e-06"></a>E-06 | stdin and `/dev/tty` | Plaintext to seal. Passphrase, PIN and password at prompts. Explicit `--password-stdin` for password changes |
| <a id="e-07"></a>E-07 | Output of a provider CLI | Secret payloads on stdout, error text on stderr |
| <a id="e-08"></a>E-08 | A PKCS#11 module and its token | Native code that is loaded into the process |
| <a id="e-09"></a>E-09 | OS authentication | LocalAuthentication on macOS. `libpam`, loaded at run time, on Linux |
| <a id="e-10"></a>E-10 | The state directory | Journals of earlier runs. Read at project open by `unlock`, `seal --for` and password updates |
| <a id="e-11"></a>E-11 | The guard's pipe and the hidden `cleanup-guard` subcommand | Which command to stop, and which journal to undo |
| <a id="e-12"></a>E-12 | Signals and the terminal | HUP, INT, QUIT, TERM, job control |
| <a id="e-13"></a>E-13 | The project directory | Existing outputs, and files named `.secenv-partial-*` |

Exit points:

| ID | Exit | Carries |
|----|------|---------|
| <a id="x-01"></a>X-01 | Environment and argv of the command | Decrypted values |
| <a id="x-02"></a>X-02 | Rendered files in the project directory | Decrypted documents and generated files, mode 0600 |
| <a id="x-03"></a>X-03 | stdout | `export` lines, markers |
| <a id="x-04"></a>X-04 | stderr | Errors and warnings: paths, keys of documents, up to 1,024 bytes of a provider's error text |
| <a id="x-05"></a>X-05 | Journal files | Paths and previous contents |
| <a id="x-06"></a>X-06 | Provider CLI calls | Project, secret name, version, region as arguments. The environment that the policy allows |
| <a id="x-07"></a>X-07 | Exit status | The command's status, 124, or 128 plus a signal number |
| <a id="x-08"></a>X-08 | Rewritten sources | Sealed document after `seal --path`; verifier and sealed markers in config and documents after password updates |
| <a id="x-09"></a>X-09 | Files from `init`, `man`, `autocomplete` | An example config, reference pages |

## 1.7 Trust boundaries

| ID | Boundary | What crosses | AuthN | AuthZ | Validation | On failure |
|----|----------|--------------|-------|-------|------------|------------|
| <a id="tb-1"></a>TB-1 | Repository content ↔ the operator's process | Config, sealed documents, named files | None. The config must not be writable by group or others | None. Content decides what is fetched, rendered, and run | Typed, strict parsing of the config. Markers are checked. Containment checks cover outputs, in-place sources and templates | Closed: a config that does not fit is refused as a whole |
| <a id="tb-2"></a>TB-2 | secenv ↔ the command | Values out. Exit status and file changes back. Signals both ways | None | The environment policy | Variable names and values are checked | Cleanup runs on every exit path that secenv survives |
| <a id="tb-3"></a>TB-3 | secenv ↔ a provider CLI | Arguments and environment out. Payload and error text in | No signer verification. World-writable paths refused | The CLI uses the operator's cloud identity | Argument and response validation after capture | Errors stop resolution. Hangs and excess memory use remain possible |
| <a id="tb-4"></a>TB-4 | secenv's memory ↔ persistent storage in the project | Rendered plaintext | n/a | Mode 0600, ACL cleared on macOS | Atomic write, journal entry first | Journal and guard. See [T-005](../security/storage.md#t-005) |
| <a id="tb-5"></a>TB-5 | secenv ↔ the state directory and the guard | Journal entries, the command to stop | Directory owned by the user, mode 0700. Lock on the journal | Whoever can write the directory | Entry format, absolute paths, permission bits only | An unreadable journal stops rendering. Other journals are still undone |
| <a id="tb-6"></a>TB-6 | The operator's account ↔ other OS users | Files, process listings, `/proc` | OS | File modes | World-writable locations are refused for the project, the config, and provider binaries | Closed |
| <a id="tb-7"></a>TB-7 | A person at the terminal ↔ secenv | Passphrase, PIN, password | OS authentication if configured | Profile gate | Text prompts read the terminal. macOS uses a system dialog | A required prompt that cannot run fails the operation |
| <a id="tb-8"></a>TB-8 | secenv ↔ a PKCS#11 module | PIN in. Key operations | The module path must be absolute | None. The module runs in the process | None on the module | Closed |
| <a id="tb-9"></a>TB-9 | The operator's machine ↔ the cloud store | Secret payloads | Owned by the CLI | Cloud IAM | Owned by the CLI | Closed |
| <a id="tb-10"></a>TB-10 | Build and release ↔ users' machines | Source, crates, binaries | Hosting accounts. Signature check does not pin a signer | n/a | Lock file | Open: see [T-016](../security/platform.md#t-016) |
| <a id="tb-11"></a>TB-11 | A confined tool or agent ↔ the operator's unconfined session | Edits to the checkout or the state directory that a later secenv run acts on | None | None | Same as [TB-1](#tb-1) and [TB-5](#tb-5) | See [T-006](../security/storage.md#t-006) and [T-019](../security/platform.md#t-019) |
| <a id="tb-12"></a>TB-12 | Process memory ↔ what the kernel shows of it | The initial environment block, core dumps, swap | OS | Same user and root, subject to OS policy | Best-effort core limit. Source variables removed from the C environment | See [T-021](../security/identity.md#t-021) |

Encryption at the crossings: [TB-1](#tb-1) includes encrypted markers but also unprotected config, names and unmarked fields. [TB-9](#tb-9) delegates TLS and server verification to the installed CLI. [TB-10](#tb-10) relies on download transport and release verification by the operator. The other crossings are local and carry no extra secenv transport encryption. OS disk, swap and backup encryption are deployment properties, `UNVERIFIED`.

Boundaries from the mandatory list without a counterpart: Internet ↔ Edge, Edge ↔ App compute, App ↔ Data stores, App ↔ Async workers, Customer IdP ↔ App, Control plane ↔ Data plane, Non-prod ↔ Prod, Browser ↔ App are `N/A` because secenv has no network listener, no service tiers, and no environments. Tenant A ↔ Tenant B is `N/A` because there is one user per run. [TB-6](#tb-6) and [TB-1](#tb-1) are the nearest counterparts. CI/CD ↔ Production is [TB-10](#tb-10). Human operators ↔ Production is [TB-7](#tb-7). Third-party integrations ↔ App is [TB-3](#tb-3) and [TB-8](#tb-8). CSP management plane ↔ workloads is [TB-9](#tb-9). Agent or tool runtime ↔ privileged APIs is [TB-11](#tb-11).
