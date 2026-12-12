# Execution model

The [threat model](../THREAT_MODEL.md) starts here. The primary requirement is to leave no decrypted secret on disk after a command. The current implementation shortens the lifetime of specific paths. It cannot establish that requirement across arbitrary tools, storage systems and interruptions.

## 1.1 Purpose and business context

A profile describes values, key sources and output paths. A typical repository contains ciphertext and keeps the key separately, but the format also accepts literals. There is no server and no daemon.

Primary journeys:

| ID | Journey |
|----|---------|
| <a id="j1"></a>J1 | `unlock -- <command>`: load the config, pass the profile gate, fetch and decrypt, render files, run the command, undo the files |
| <a id="j2"></a>J2 | `unlock` without a command: print `export` lines for `eval`. Profiles that render files are refused |
| <a id="j3"></a>J3 | `seal`: make a marker for a variable or a document, or replace a string in a document by its marker |
| <a id="j4"></a>J4 | Profile authentication: optional OS check, profile password or both. The verified password also encrypts sealed markers |
| <a id="j5"></a>J5 | Recovery: the guard process undoes the journal when secenv is killed. A later eligible project open tries again when the guard is gone too |
| <a id="j6"></a>J6 | `init`, `man`, `autocomplete`: local helpers. `auth password set` and `unset`: authenticated, persistent updates to a profile and its sealed sources |

Machine-to-machine journeys: a provider CLI is called for a value, an env file, an SSH key, or a passphrase. A CI job runs [J1](#j1) without a terminal (`UNVERIFIED` whether anyone does). An AI coding agent runs commands in the checkout with the operator's rights.

Availability matters where a deployment waits for an unlock. There is no SLO.

## 1.2 In scope / out of scope

In scope:

- The `secenv` binary: `cli`, `manifest`, `environment`, `provider`, `sealed`, `ssh`, `password`, `auth`, `render` (with `cleanup`, `storage`, `recovery`), `child`, `process`.
- The processes it starts: the command, the cleanup guard, `gcloud`, `aws`, `/bin/chmod`.
- Its inputs and outputs, listed in 1.6.
- The state directory and the crash journals.
- Build, test, and release: `Cargo.toml`, `Cargo.lock`, `neomake.conf`, the published crate and binaries.

Out of scope:

- The cloud services behind the CLIs, and the transport that the CLIs own.
- The kernel, the shell, and the terminal emulator.
- What the command does with the secrets it was given.
- Firmware of a PKCS#11 token.
- Physical access to a running, unlocked machine.
- Windows: file rendering is refused there, and no part of it was run.

## Code map

The entry point in `crates/secenv/src/main.rs` delegates to `cli::Command`. `unlock` starts a Tokio runtime after source capture and authentication. `seal` uses the same profile and key types but has no command to supervise. Rendering and [password updates](../decisions/0011-password-updates.md) start a recovery guard before writing.

| Module | Role | Trust-relevant property |
|--------|------|-------------------------|
| `cli` (`unlock`, `seal`, `init`, `reference`) | Arguments to typed requests, and the order of the steps | A printed profile cannot render files. A JSON Pointer goes with a document only |
| `manifest` (`node`, `profile`, `content`, `secret`, `sealed`) | The config as types | Strict: unknown keys, two kinds of content, and misplaced keys are errors. Errors never repeat a value |
| `environment` (`policy`, `sources`) | Variables for the command, the host policy, secret-source variables | Allowlist or inherit, never both. Sources of every profile are removed before any thread starts |
| `provider` (`gcp`, `aws`) | Calls to the cloud CLIs | Option-like arguments and world-writable paths refused. Requests gcloud file logging off |
| `sealed` (`document`), `ssh` (`pkcs11`), `password` | Marker encryption, migration and decryption | The entry algorithm and password layer must match the profile on unlock. [ADR 0010](../decisions/0010-nested-markers.md) specifies the format |
| `auth` (`system`) | Profile authentication and invocation credentials | Verifier cost has bounds. System prompt takes no injected credential. A successful check returns a session with the verified password when required |
| `render` (`cleanup`, `storage`, `recovery::{journal, guard}`) | Plan, write, undo, recover | Journal entry before each write. Undo through the open descriptor. Locks on temporary files |
| `child`, `process` | The command, signals, the terminal | Spawn by path. Terminal signal delivery is inferred ([T-013](../security/platform.md#t-013)) |

## Where the types stop

The wire representation is temporary. A constructor or deserializer checks each input before domain code sees it. A valid shape says nothing about who supplied the bytes. Checks on mutable files, keys and process identity still belong at the point of use.

| Invariant | Boundary and owner | What still needs a run-time check |
|---|---|---|
| A request selects one action and has its required operands | `cli::seal::Request`, `cli::unlock::Action`, `NonZeroU64`, `sealed::Pointer`, private `Unlock` construction | Whether a pointer selects a string, the requested profile exists and its gate succeeds |
| A profile entry selects one source and one representation | `manifest::node`, `manifest::content`, `manifest::secret`, `manifest::sealed::Value`. Raw wire shapes are converted to validated domain types | Valid ciphertext for the actual key, source availability and HOCON semantics before conversion |
| Policy is either inheritance or a compiled allowlist | `environment::Policy`, `Name`, `SourceName`, `Variables`. `process::Startup` orders capture before runtime construction | The host environment and referenced values, including NUL checks, are external inputs |
| Unresolved documents cannot enter the production render method | `render::Plan` changes its key and content types on resolution. `Project::finish(self)` consumes the project | Path identity and permissions can change. An alias, crash or failed write needs storage checks |
| Undo data matches its operation | `journal::Entry::Restore` carries original content and mode. `Remove` cannot carry either. The entry selects overwrite versus exclusive creation | Journal origin, applicability after a move and simultaneous claim races are separate questions |
| Only valid process targets enter signal dispatch | `process::Target` requires a checked `Id`. `child::Stage` and `Outcome` distinguish completion, signal and timeout | PID reuse and terminal delivery remain external facts |

## Reading the implementation

For a particular invocation follow `cli::Command::parse` → `Unlock::new` → `Unlock::run` → `Project::plan` → `Plan::resolve` → `Project::render` → `child::Command::spawn` → `Project::finish`. The last method consumes the project. Drop provides a best-effort fallback for early returns. The [flow diagrams](flows.md) show which branches can reach storage. The [decision register](../decisions/index.md) records the tradeoffs.
