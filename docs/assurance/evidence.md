# Evidence ledger

Check a result against its date and revision. “Run” means an observed outcome, “Code” a source-level conclusion. Historical commands describe controlled checks, not instructions to use a real account. Reported results are not reruns for this handbook. See [limits and side effects](history.md) and [current finding status](findings.md).

## 2026-12-12 · Password encryption on the refactored working tree

| ID | Basis and check | Result |
|---|---|---|
| <a id="x56"></a>X56 | Run. macOS pseudo-terminal with immediate synthetic replies and a custom config and profile | Before the fix, the terminal echoed a reply sent as soon as the prompt appeared. After disabling echo before printing, confirmation mismatch, first set, incorrect current password, rotation and unset behaved as expected. Echo was restored after each invocation. No verifier or password appeared in the transcript. Abrupt termination and OS authentication were not tested |
| <a id="x55"></a>X55 | Run. [Password changes](../decisions/0011-password-updates.md). `cargo test --locked --offline` on macOS arm64 and non-root Linux glibc aarch64 (offline container) | 223 passed on each. Exercised JSON and HOCON updates, repeated markers, other profiles, nested templates, missing keys, wrong credentials, alias refusal, tampering, restoration of inner markers and rollback on a late config edit. Clippy with warnings denied passed for macOS and Linux GNU and musl aarch64 |
| <a id="x54"></a>X54 | Run. Nested markers ([ADR 0010](../decisions/0010-nested-markers.md)). `cargo test --locked --offline` on macOS arm64 and non-root Linux glibc aarch64 (offline container) | 218 passed on each. Opened an independent OpenSSL/libsodium vector, recovered exact inner marker text, read both combined formats and rejected malformed, repeated or mismatched layers. CLI tests exercised nested writes, migration and cleanup |
| <a id="x53"></a>X53 | Run. `cargo test --locked --offline` on macOS arm64 and non-root Linux glibc aarch64 (offline container). New cases in `sealed::tests` and `cli::end_to_end` for [ADR 0009](../decisions/0009-password.md) | 217 passed on each. Independent OpenSSL Argon2id and libsodium XChaCha20-Poly1305 vectors opened. Checked SSH and passphrase round trips, wrong or missing credentials, removed/replaced verifier, altered envelope and label, explicit migration, mixed templates, child suppression, restoration and cleanup. No hardware token test |

The first Linux fixture put the provider stand-ins below world-writable `/tmp`. The provider trust check refused both. The successful run used the test account's home for the build directory. Provider checks used stand-ins throughout.

## 2026-12-12 · Refactor on 6f4a191

These checks predate profile password encryption. [X49](#x49) and [X50](#x50) are intermediate results. The independent script and mutation runner are not part of the repository.

| ID | Basis and check | Result |
|---|---|---|
| <a id="x43"></a>X43 | Run. Final `cargo test --locked --offline` on macOS and on Linux glibc, aarch64, non-root container without network | 212 passed, 0 failed, 0 ignored on each. Baseline [X1](#x1) was 119. The earlier 209-test revision passed three times in the Linux container |
| <a id="x44"></a>X44 | Run. Final macOS suite launched in a pseudo-terminal | 212 passed. No prompt or hang |
| <a id="x45"></a>X45 | Run. Original [F27](findings.md#f27) reproduction scripts on macOS after the locking change | 30 groups of eight successful unlocks. 60 of 60 documents sealed correctly. 40 of 40 originals restored |
| <a id="x46"></a>X46 | Run. Linux concurrency checks with local overlayfs and host bind mount without `O_TMPFILE` | Debug: 40 of 40 unlocks and 30 of 30 seals on each. Static musl release on bind mount: 40 of 40 unlocks and 40 of 40 seals |
| <a id="x47"></a>X47 | Run. Stand-in providers; one installed `gcloud version` with file logging and update checks disabled | Stand-in saw the logging switch and filtered environment. Installed command exited 0. File count 4,409 before and after. This is not a live Secret Manager test |
| <a id="x48"></a>X48 | Run. Two macOS reports from the test executable and repeated full runs under rebuild load during development | Pre-exec failure before the launch change. No repeat in two batches of ten runs afterwards. An unrelated SIGQUIT report for a test `touch` led to using shell builtins instead |
| <a id="x49"></a>X49 | Run. Separate script of 209 end-to-end assertions during the refactor | 209 passed on each of macOS debug, Linux glibc debug and Linux static musl release. These are separate from `cargo test` and predate the final pointer, verifier and size checks |
| <a id="x50"></a>X50 | Run. 39 deliberate mutations in scratch copies during development | 34 initially caught on macOS. Added tests caught four more. The last, removal of the explicit shell fallback, failed the expected test on Linux glibc. This is a sample, not a coverage percentage |
| <a id="x51"></a>X51 | Run. Synthetic parser inputs in a separate crate using `hocon` 0.9 | Unquoted `10.10.0.5` became the string `10.1.0.5`. An unresolved substitution concatenated with `"/x"` yielded `"/x"` |
| <a id="x52"></a>X52 | Code, Run. Function and safety review, stable `cargo fmt --all -- --check`, Clippy with warnings denied for all targets on macOS and aarch64 Linux GNU and musl | No loose production function other than `main`. Format and lint checks passed. Stable rustfmt ignored nightly-only settings. Cargo reports a future-incompatibility warning in `nom` 4.2.3 |

## 2026-12-11 · 6f4a191

mac = macOS arm64 with Rust 1.94.0. lin = Linux aarch64 with Rust 1.94.1 in a non-root container unless stated otherwise. Five reviewers covered cleanup, crypto, config trust, authentication and release. Some checks used prebuilt binaries.

| ID | Check | Result |
|---|---|---|
| <a id="x1"></a>X1 | `cargo test`, no terminal, mac and lin | 119 passed on each |
| <a id="x2"></a>X2 | `cargo test` from a terminal, mac, at `6f4a191` and at `4ec56f3` | `6f4a191`: one test fails after 8 s, the next hangs with the child in state `T`. `4ec56f3`: the same test waits for Enter and passes |
| <a id="x3"></a>X3 | End-to-end script, 209 checks, lin | 209 passed |
| <a id="x4"></a>X4 | OSV query for 339 packages | 10 with advisories, see [F26](findings.md#f26) |
| <a id="x5"></a>X5 | gcloud SDK source, and counts in `~/.config/gcloud/logs` | See [F18](findings.md#f18) |
| <a id="x6"></a>X6 | Config sets `PATH`; the same through `env.from`; `BASH_ENV`, mac | The repository's program ran with the secrets |
| <a id="x7"></a>X7 | Config renders `.git/commondir`, mac | `git status` ran the repository's command. The file was removed afterwards |
| <a id="x8"></a>X8 | Config names a PKCS#11 module, lin glibc and musl | glibc: the library's constructor ran in secenv. musl: "Dynamic loading not supported" |
| <a id="x9"></a>X9 | `curl` to the old and the new repository URL, and the crates.io API | 301 to the new name, 404 for the old account, metadata with the old URL |
| <a id="x10"></a>X10 | `git commit` during an unlock, mac | Both secrets are in the commit |
| <a id="x11"></a>X11 | Rollback after an interrupted run, with git, mac | The old file was restored over the new commit. The command saw the old secret |
| <a id="x12"></a>X12 | Leftover, then `--version`, unknown profile, missing config, wrong password, mac | The leftover stayed until an unlock succeeded |
| <a id="x13"></a>X13 | The command renames its file, then SIGKILL, mac | The path was removed, the renamed file kept the secret, no journal left |
| <a id="x14"></a>X14 | Forged value with the public key only; marker copied; a marker with a leading space, mac | All accepted, exit 0 |
| <a id="x15"></a>X15 | Unquoted values in the config and in a document; `seal --path`; large numbers in JSON, mac | See [F20](findings.md#f20) |
| <a id="x16"></a>X16 | `${HOME}` alone and inside a concatenation; passphrase with a substitution, mac | Alone: rejected. Inside: empty. The marker opens with `team-` |
| <a id="x17"></a>X17 | Ctrl-C with a command that calls `setpgrp`, mac; with `timeout`, `timeout --foreground`, `setsid -w`, and `sleep`, lin | Swallowed for `setpgrp`, `timeout`, `setsid`. Correct for the two others |
| <a id="x18"></a>X18 | bash script with two steps, Ctrl-C in the first, mac | Without secenv it stops. With secenv it runs the second step |
| <a id="x19"></a>X19 | Interactive shell as the command, inside an interactive shell, mac | Correct, exit status 5 passed on, file removed |
| <a id="x20"></a>X20 | `kill` with ABRT, USR1, USR2, ALRM, SEGV, BUS during an unlock, mac | secenv ends (SEGV and BUS at the second signal), the guard cleans up within 0.1 s |
| <a id="x21"></a>X21 | `inherit = true` with `keep`; a second profile's source variable, mac | No `PATH`, `./deploytool` ran. The variable reached the command |
| <a id="x22"></a>X22 | Config of the wrong shape, mac | The passphrase is in the error text |
| <a id="x23"></a>X23 | Unknown keys at six places; `auth` at three places; two kinds of content, mac | See [L17](findings.md#l17) |
| <a id="x24"></a>X24 | Nested config and documents; a 158 KB HOCON document on a release build; the `serde_json` payload, mac and lin | Abort at about 5,000 levels, before rendering. 18 s. No crash for the payload |
| <a id="x25"></a>X25 | `cleanup-guard --journal` with a hand-written file; journal content with `--force`, mac | One file deleted, one overwritten. The journal held the user's own file |
| <a id="x26"></a>X26 | `seal --path` with a descriptor that was opened before, mac | The old inode still holds the plaintext |
| <a id="x27"></a>X27 | Provider that sleeps, with `--timeout 2`, then SIGTERM, mac | secenv waits. After SIGTERM the provider keeps running |
| <a id="x28"></a>X28 | `XDG_STATE_HOME` as a secret source; `init` through links; a carriage return in a comment, mac | The journal moved to `$HOME`. A file outside was created and one replaced. The hidden line was active |
| <a id="x29"></a>X29 | Config owned by another user; mode 0664; a group-writable directory; `/proc/<pid>/environ`; core limits, lin | Loaded. Refused. Accepted. The passphrase is there. Limit 0 |
| <a id="x30"></a>X30 | `git archive HEAD` in `neomake.conf`; `--version` of the binary of 2026-10-12 and of a release build of `6f4a191`; `strings` | As in [F25](findings.md#f25) |
| <a id="x31"></a>X31 | Two unlocks, and eight unlocks, of different profiles and files, started together in one directory, mac | Two: 48 of 120 commands read NUL bytes, exit 0. Eight: 11 of 24, and one run failed |
| <a id="x32"></a>X32 | Eight unlocks together on lin, with a debug build and a musl release build: on overlayfs, and on a bind mount from the Mac without `O_TMPFILE` | overlayfs: 0 of 80. Bind mount: 7 of 40 |
| <a id="x33"></a>X33 | `seal --path` during loops of unlocks without files, mac and lin; with one unlock at the same moment, mac | mac: 9 of 12 documents are NUL bytes, seal exit 0. One unlock: 0 of 40. lin overlayfs: 0 of 32. lin bind mount: 4 of 12 |
| <a id="x34"></a>X34 | Crash leftover, then six unlocks together, mac | 2 of 12: the sealed original is NUL bytes, and the journal is gone |
| <a id="x35"></a>X35 | Crash leftover, the project directory renamed away, an unlock in another project; then `unlock --force`, mac | Warnings, exit 0, journal deleted. The plaintext stays, also after `--force` |
| <a id="x36"></a>X36 | The command renames the directory of an in-place file; secenv is killed while a parent directory has mode 000, mac | The journal was gone both times. First: NUL bytes and no original. Second: the rendered file with its secret |
| <a id="x37"></a>X37 | A journal that cannot be read beside a valid one; a journal that was kept, and later edits, mac | No recovery, exit 0 for a profile without files. The user's edits were removed twice |
| <a id="x38"></a>X38 | The command replaces the in-place file by rename and sets the directory to 555; two runs with two state directories and `--force`, mac | Plaintext until the next unlock, journal kept. The secret stays, both exit 0, and the second journal held the first run's secret |
| <a id="x39"></a>X39 | `kill -INT`, `-INT`, `-QUIT` to secenv on a terminal; `kill -INT %1` and `kill -TERM %%` in bash; `nohup`, mac | Ignored, the command finished, exit 0. The command got each signal twice. Exit 129, and the command had the default action for SIGHUP |
| <a id="x40"></a>X40 | A state directory that is a symbolic link, with a hand-written journal; `cleanup-guard` with other files and a process on its input, mac | One file replaced and given the setuid bit, one deleted, one zero-filled through its links. The linked directory got mode 700. The other files were deleted and the process was stopped |
| <a id="x41"></a>X41 | Hard link at the rendered path; extended attributes and ACL; `seal --path` during an unlock; Ctrl-C at the passphrase prompt; two names that differ in case with `--force`, mac | See [L31](findings.md#l31), [L26](findings.md#l26), and [L18](findings.md#l18) |
| <a id="x42"></a>X42 | The crash reports for secenv in `~/Library/Logs/DiagnosticReports`, mac | 17 reports. No arguments, no environment, no test secret |

[X31](#x31) and [X33](#x33)–[X41](#x41) used the cleanup reviewer's scripts. [X32](#x32) and the smaller concurrency variations were separate checks. See [the provider log investigation and advisory snapshot](history.md#provider-log-investigation).

## 2026-12-10 · Working tree after the first fixes

Historical V numbers identify runs on the changed working tree over `4ec56f3`. The [verification plan](../security/verification.md) now labels its independent scenarios [TEST-01](../security/verification.md#test-01)–[TEST-10](../security/verification.md#test-10).

| # | Check | Result |
| --- | --- | --- |
| <a id="v1"></a>V1 | macOS arm64, rustc 1.94.0: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` | Clean. 119 passed. |
| <a id="v2"></a>V2 | `cargo clippy --all-targets -- -D warnings` for `x86_64-unknown-linux-gnu` and `x86_64-unknown-linux-musl`, from macOS | Clean. |
| <a id="v3"></a>V3 | Linux aarch64, glibc, rustc 1.94.1, in a `rust:1.94-slim-bookworm` container, not root: `cargo test` | 119 passed. |
| <a id="v4"></a>V4 | The release command from `neomake.conf`, `cargo zigbuild --release --target <target> -p secenv` with its `RUSTFLAGS`, for all five targets | All build. |
| <a id="v5"></a>V5 | End-to-end script, 209 checks, against six binaries: macOS debug and release, Linux debug, and the release artifacts for `aarch64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, and `x86_64-unknown-linux-musl` | 209 passed for each. |
| <a id="v6"></a>V6 | The two controls under [journal and guard corrections](history.md#journal-and-guard-corrections) | As described there. |
| <a id="v7"></a>V7 | `secenv man` in both formats and `secenv autocomplete` for five shells | Generated. The internal command is not mentioned. |

The container for [V3](#v3) and [V5](#v5) runs `sleep infinity` as its first process, which does not reap. It has no `kill` and no `ps` program. The x86_64 artifact ran under emulation in that container.

The script for [V5](#v5) is not part of the repository. It repeats the runs [E5](#e5), [E6](#e6), [E8](#e8) to [E13](#e13), and [E20](#e20) from the original ledger below, and adds these:

- On a terminal: Ctrl-C with and without a handler in the command, Ctrl-\, Ctrl-Z followed by `fg`, SIGTERM from outside, a timeout, and a terminal that is closed while a replaced file exists.
- Cleanup with stderr closed. The command moves its file away and keeps a hard link.
- `secenv` and its guard are killed together, then `unlock` with and without `--force`, and `unlock` of a profile without files.
- Eight runs that start together with one state directory. A second run on a rendered path, with and without `--force`.
- No state directory. A relative `XDG_STATE_HOME`. A journal that cannot be read. A project directory that was moved.
- `secenv` found through `PATH` and started by a relative path. Output through a pipe.
- After every run: no file in the project holds either secret, no journal is left, and no guard process is left.

Results that differ from the first assessment: [E5](#e5) reads the line and exits 0. [E6](#e6) exits 0 with a warning and leaves no file. [E8](#e8) is clean 0.1 s after the kill, the command is stopped, and the next `unlock` works. [E9](#e9) exits 0 and does not keep the leftover. [E10](#e10) exits 131, restores the file, and stops the command. [E12](#e12) accepts the link, and refuses a link to a world-writable file. [E13](#e13) runs the handler. [E20](#e20) still fails with a message that does not name the other run.

Not verified:

- The `x86_64-unknown-linux-gnu` artifact. It builds. It was not run.
- A real power loss. It was simulated by SIGKILL for `secenv`, its guard, and the command.
- A state directory on NFS or another network file system.
- Window-size changes on a terminal. They follow from the shared process group and were not run.
- `gcloud`, and `aws` against the real service. A stand-in script was used for `aws`.
- Windows. A Rust version other than 1.94.

## 2026-12-10 · 4ec56f3 baseline

All runs used a scratch directory and throwaway containers. The Linux runs used the commit plus the one-line fix from [F1](findings.md#f1), because the commit itself does not build there.

| # | Check | Result |
| --- | --- | --- |
| <a id="e1"></a>E1 | macOS: `cargo test`, `cargo clippy --all-targets -- -D warnings` | 98 passed. Clean. |
| <a id="e2"></a>E2 | `cargo check --target x86_64-unknown-linux-gnu` on `4ec56f3` | `E0425` at `sealed.rs:1490`. |
| <a id="e3"></a>E3 | With `Self::persist_named`: `cargo check` for gnu and musl, `cargo clippy -D warnings` for gnu | Pass. |
| <a id="e4"></a>E4 | `cargo test` in a `rust:1.94` container, non-root | 96 passed. 1 failed on `stat -f %Lp` in the test's own shell snippet. |
| <a id="e5"></a>E5 | macOS pty: `unlock --timeout 6 -- sh -c 'read x; echo got:$x'` | Child state `T`, own process group, nothing read, exit 124. The same child reads without secenv, and with stdin from a pipe. |
| <a id="e6"></a>E6 | Child copies its rendered file and renames the copy over it | Exit 1. File left with the secret. |
| <a id="e7"></a>E7 | `git commit -am` inside `unlock` of an in-place profile | The commit holds the plaintext. The work file is sealed again afterwards. |
| <a id="e8"></a>E8 | `kill -9` of secenv during an in-place unlock | Plaintext left. Child still running. Next unlock exits 1 and leaves the plaintext. |
| <a id="e9"></a>E9 | `unlock --force` on a leftover generated file | Exit 0. Leftover kept, mode 600. |
| <a id="e10"></a>E10 | SIGQUIT with default disposition during an in-place unlock | Status 131. Plaintext left. Child still running. No core file. |
| <a id="e11"></a>E11 | SIGTERM during an in-place unlock | Exit 143. Sealed file restored. Child gone. |
| <a id="e12"></a>E12 | Linux: `aws` on `PATH` as a symlink, then as a regular file | Symlink refused. Regular file works. |
| <a id="e13"></a>E13 | Child with a SIGTERM handler, then SIGTERM to secenv | Handler never ran. Exit 143. |
| <a id="e14"></a>E14 | `keep = ["^AWS_"]`, `keep = ["FOO\|FOOBAR", "AWS_.*?"]`, `inherit = true` with `keep` | As described in [F12](findings.md#f12). |
| <a id="e15"></a>E15 | `env.from` file that holds a URL with a password | Password in the error text. |
| <a id="e16"></a>E16 | Secret-source variable after capture: `ps eww` on macOS, `/proc/<pid>/environ` on Linux | Still present for secenv. Absent for the child. The child has the decrypted variable. |
| <a id="e17"></a>E17 | Linux: limits of the child | `Max core file size 0 0`. |
| <a id="e18"></a>E18 | Linux: rendered file | Mode 600. Removed at exit. No `.secenv-partial-*` left. |
| <a id="e19"></a>E19 | A file named `.secenv-partial-user-notes` in the config directory, then any unlock | File deleted. |
| <a id="e20"></a>E20 | Second unlock of an in-place profile while the first runs | Fails with "Document contains no supported ENC[...] values". |
| <a id="e21"></a>E21 | Config with `include`, config with `${HOME}` | Both rejected. |
| <a id="e22"></a>E22 | Config with mode 0644. Print mode on a profile with files | Loaded. Refused. |
