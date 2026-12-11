# Security assessment: secenv

Date: 2026-12-10. Commit assessed: `4ec56f3`.

This is the current assessment of the whole application: the implementation and the concept. It supersedes the "Reassessment" section of [security-review.md](security-review.md). The ten findings in that file remain the record of what was reported first. Their status is under [Earlier findings](#earlier-findings).

The verdict and the findings describe commit `4ec56f3` and are kept as written. Fixes were made after that. [Status after the fixes](#status-after-the-fixes) says what changed and what did not.

## Status after the fixes

Date: 2026-12-10. Tree: `4ec56f3` plus changes in the working tree that are not committed yet.

Scope of the fixes, as set by the project owner: fix the release blockers, and make sure that decrypted secrets do not stay on disk. Copies that backup and indexing software makes (F7) are excluded.

### Result

- Both blockers are fixed. All five release targets build with the release command, and four of the five artifacts were run.
- `secenv` now removes or restores its decrypted files on every exit path that was found: a normal exit, a failure, a timeout, SIGINT, SIGTERM, SIGHUP, SIGQUIT, a command that replaces or moves its file, and SIGKILL or a crash of `secenv`. After a power loss the next run does it.
- One way to leave a secret on disk is not closed. A commit that is made while an in-place file is unlocked still stores the plaintext in the repository history (F4).
- The new mechanism has limits. They are under [Limits of the new design](#limits-of-the-new-design).

### Status of each finding

| ID | Status | Change |
| --- | --- | --- |
| F1 | Fixed | `SecretTempFile` has one `impl`. The Linux case is a `cfg` arm of the same `match`, so it cannot drift from the rest again. |
| F2 | Fixed | With a controlling terminal, the command stays in the process group of `secenv`. Without one, it leads its own group. `secenv` does not pass on a Ctrl-C or Ctrl-\ that the terminal already sent to the command. |
| F3 | Fixed | `secenv` keeps the descriptor of each file it renders. At cleanup it overwrites that inode wherever it is, removes or restores what the path holds now, and prints a warning. |
| F4 | Not changed | The README now says not to commit during an unlock. Nothing enforces it. |
| F5 | Fixed, with limits | Each path is recorded in a per-user journal before the secret is written. A guard process undoes the journal when `secenv` dies. The next `unlock` undoes any journal that is left. A path that another journal names is refused, also with `--force`. A leftover from a version without the journal is still taken for the user's own file. |
| F6 | Fixed | SIGQUIT is handled like SIGINT, SIGTERM, and SIGHUP. Exit status 131. |
| F7 | Excluded | By decision of the project owner. |
| F8 | Fixed | A link is judged by its target. The directory that holds the link is still checked. "Not found" and "refused" are separate errors. |
| F9 | Fixed | The stop request is passed on as the same signal. The command has 5 seconds, then it is killed. A second signal kills at once. |
| F10 to F13, F15 to F17 | Not changed | |
| F14 | Partly | New tests cover a command on a terminal, SIGQUIT, SIGKILL with the guard, a replaced file, a linked provider, and an unwritable stderr. The test that was not portable is fixed. No CI was added, so Linux is still only checked by hand. |
| L2 | Fixed | After a failure that follows the rename, the new file is overwritten and removed at once. |
| L3 | Partly | A second run cannot take a rendered path any more. The sweep, and the misleading message for a second run of an in-place profile, are unchanged. |
| L11 | Partly | `process.rs` and `sealed.rs` have `// SAFETY:` comments. `system/linux.rs` does not. |
| L15 | Partly | The README no longer says that print mode creates files, or that a timeout reaps the immediate child. The print-format example is unchanged. |
| L1, L4 to L10, L12 to L14 | Not changed | |

### Defects in the fixes

These were introduced by the fixes above and were found and corrected before this status was written. None of them is in a commit.

1. **A cleanup notice could abort the cleanup and delete the journal.** The notice for a replaced file was written with `eprintln!`, which panics when stderr cannot be written, for example after the terminal was closed. The panic dropped the list of pending files. The retry on drop then saw an empty list and removed the journal. Reproduced: the replaced file kept the secret, and no journal was left. Now a notice is written after the work and cannot panic, and a file leaves the list only after it was undone, so the journal is removed only when the list is empty. Control: with the panicking print put back, `secenv` exits 101 and the file and the journal are still cleaned up.
2. **Another run could delete a new journal.** A journal had its name before it was locked. A run that started in between took it for the journal of a dead run. Now the file is created under another name, locked, and then renamed. Control: with the old order the new test failed in 1 of 10 runs. With the new order it failed in 0 of 40 on each platform.
3. **The guard waited 5 seconds for a command that had already exited.** After `secenv` is killed, the command belongs to the first process of the system. In a container that process often does not reap, and `kill` still finds such a process. Measured in such a container: the guard test took 6 s. It now takes 1 s, and the files are clean 0.1 s after the kill. On Linux the guard reads the process state from `/proc`.
4. **One journal that could not be undone blocked all others.** Each journal is now tried on its own.
5. **A journal for a directory that no longer exists was dropped without a word.** If the directory was moved, the file in it still holds the secret. `secenv` now prints a warning that names the old path.
6. **A relative `XDG_STATE_HOME` was an error, and the error was hidden.** It is now ignored, as the XDG specification says, and the refusal to render states its reason.
7. **Journals of other runs were opened read-only and then locked.** That fails where `flock` is emulated with `fcntl` locks, as on NFS. They are now opened for writing. This was derived from the documentation and not tested on NFS.
8. **Shell completions offered the internal `cleanup-guard` command.** The manual and the completions are now generated from the public commands only.
9. **Two tests needed a `kill` program and treated a process that had exited as alive.** They now signal through the product's own code and wait for the command's output to close.

### Limits of the new design

- After a power loss, the plaintext stays until that user runs `secenv unlock` again. The same is true when `secenv` and its guard are killed together: `killall -9 secenv`, a job runner that kills the process tree, a logout that ends the session.
- Recovery needs the journal, and the journal is in the user's state directory. If a container is destroyed after a kill and the project is on a mount, the journal is gone and the file stays. `XDG_STATE_HOME` has to point to storage that lives as long as the project.
- Recovery goes by path. It cannot follow a project directory that was moved, and it replaces a file that the user changed after an interrupted run.
- On a terminal, a timeout or a signal that is sent to `secenv` alone reaches the command but not the processes the command started. `timeout --foreground` has the same limit.
- A journal holds a copy of each file that `--force` replaced, for the time of the run. It is deleted afterwards and not overwritten.
- The check "does another journal name this path" and the write of the own entry are not one step. Two runs that start at the same instant on the same path can both pass. Neither leaves plaintext behind, but one of them finds its file restored under it. This is derived from the code and was not run.
- The guard signals the command by process id. If the command exits and its id is reused within the grace period, the guard would signal another process of the same user. No case was observed.
- After a kill, a directory that `secenv` created for an output can stay behind, empty.
- Crash recovery exists on Unix only. Elsewhere a profile that renders files is now refused (code, not run).
- The journal lock uses `File::lock`, which needs Rust 1.89. The workspace declares no `rust-version`.

### Verification

| # | Check | Result |
| --- | --- | --- |
| V1 | macOS arm64, rustc 1.94.0: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` | Clean. 119 passed. |
| V2 | `cargo clippy --all-targets -- -D warnings` for `x86_64-unknown-linux-gnu` and `x86_64-unknown-linux-musl`, from macOS | Clean. |
| V3 | Linux aarch64, glibc, rustc 1.94.1, in a `rust:1.94-slim-bookworm` container, not root: `cargo test` | 119 passed. |
| V4 | The release command from `neomake.conf`, `cargo zigbuild --release --target <target> -p secenv` with its `RUSTFLAGS`, for all five targets | All build. |
| V5 | End-to-end script, 209 checks, against six binaries: macOS debug and release, Linux debug, and the release artifacts for `aarch64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, and `x86_64-unknown-linux-musl` | 209 passed for each. |
| V6 | The two controls under [Defects in the fixes](#defects-in-the-fixes) | As described there. |
| V7 | `secenv man` in both formats and `secenv autocomplete` for five shells | Generated. The internal command is not mentioned. |

The container for V3 and V5 runs `sleep infinity` as its first process, which does not reap. It has no `kill` and no `ps` program. The x86_64 artifact ran under emulation in that container.

The script for V5 is not part of the repository. It repeats the runs E5, E6, E8 to E13, and E20 from [Evidence](#evidence), and adds these:

- On a terminal: Ctrl-C with and without a handler in the command, Ctrl-\, Ctrl-Z followed by `fg`, SIGTERM from outside, a timeout, and a terminal that is closed while a replaced file exists.
- Cleanup with stderr closed. The command moves its file away and keeps a hard link.
- `secenv` and its guard are killed together, then `unlock` with and without `--force`, and `unlock` of a profile without files.
- Eight runs that start together with one state directory. A second run on a rendered path, with and without `--force`.
- No state directory. A relative `XDG_STATE_HOME`. A journal that cannot be read. A project directory that was moved.
- `secenv` found through `PATH` and started by a relative path. Output through a pipe.
- After every run: no file in the project holds either secret, no journal is left, and no guard process is left.

Results that differ from the first assessment: E5 reads the line and exits 0. E6 exits 0 with a warning and leaves no file. E8 is clean 0.1 s after the kill, the command is stopped, and the next `unlock` works. E9 exits 0 and does not keep the leftover. E10 exits 131, restores the file, and stops the command. E12 accepts the link, and refuses a link to a world-writable file. E13 runs the handler. E20 still fails with a message that does not name the other run.

Not verified:

- The `x86_64-unknown-linux-gnu` artifact. It builds. It was not run.
- A real power loss. It was simulated by SIGKILL for `secenv`, its guard, and the command.
- A state directory on NFS or another network file system.
- Window-size changes on a terminal. They follow from the shared process group and were not run.
- `gcloud`, and `aws` against the real service. A stand-in script was used for `aws`.
- Windows. A Rust version other than 1.94.

### What is left

1. Add CI that builds, lints, and tests on Linux and macOS (F14). F1, F2, and F8 arrived because nothing ran there, and two of the defects listed above showed only on Linux.
2. Decide on in-place mode and git (F4): an explicit opt-in, a warning, or a check that the file is not tracked.
3. Report env-source errors by line number only (F13).
4. The integrity and trust items: F10, F11, F12, F15.

## Verdict

The cryptography is sound and the normal unlock path is careful. secenv cannot yet promise the goal it is measured against here: that a decrypted secret is not left on disk after the command.

The goal holds when the command exits, times out, or is stopped by SIGINT, SIGTERM, or SIGHUP, and nothing else touched the rendered file. It fails on paths that need no attacker:

- The child rewrites its rendered file by rename. The file stays on disk after a normal exit (F3).
- A commit is made while an in-place sealed file is unlocked. The secret is then in git history (F4).
- secenv is killed, crashes, or receives SIGQUIT. The plaintext stays, and no later run removes it (F5, F6).
- Backup, sync, or index software copies the file during the command (F7).

Two defects block a release whatever the goal is. The commit does not compile for Linux (F1). On Unix, a child that uses the terminal is stopped, and secenv waits for it forever (F2). Both arrived with commit `4ec56f3`. Nothing builds Linux or runs a child on a terminal before a push, so nothing caught them (F14).

The largest conceptual gap: secenv writes secrets as regular files on persistent storage inside the project, and keeps its cleanup state only in memory. Scrubbing, sweeping, and signal handling compensate for that choice. None of them covers a dead process or a copy.

## Scope and method

Read: every Rust module that handles secrets, files, processes, config, or authentication. That is about 6,000 lines outside the test modules. `reference.rs` (manual and completion output) was not reviewed.

Run on macOS (arm64, rustc 1.94.0):

- `cargo test`: 98 passed. `cargo clippy --all-targets -- -D warnings`: clean.
- The built binary, in a scratch directory, for every behaviour marked "Run" below.

Run for Linux:

- `cargo check --target x86_64-unknown-linux-gnu` on the commit: fails (F1).
- The same tree with the one-line fix from F1, in a scratch copy: `cargo check` for gnu and musl passes, and `cargo clippy -D warnings` passes for gnu. `cargo test` in a `rust:1.94` container (aarch64, glibc, non-root): 96 passed, 1 failed (F14). A static musl build was run in an Alpine container for the Linux-only behaviour.

Not checked:

- Windows. No Windows target is built, tested, or released.
- Touch ID, PAM, and PKCS#11 against a real prompt or token. `gcloud` and `aws` against real services.
- Dependency advisories as a whole. `cargo audit` is not installed here.
- Items marked "Code" were derived from the source and not reproduced.

The checks and their results are listed under [Evidence](#evidence).

## Goal and threat model

Primary goal, as set by the project owner: decrypted secrets must not stay on disk after the command.

Accepted: exposure while the command runs. That covers the child's environment in `/proc/<pid>/environ`, a same-user process that reads a rendered file, and `ptrace` where the kernel allows it.

Trusted: the operator, the secenv binary, and the child command. Not trusted: other local users, anyone who can change files in the repository without holding the key, and software that copies files (backup, sync, indexing, editors).

The config file sits on that boundary. secenv treats it as trusted. In practice it arrives through `git pull` (F11).

## State by area

| Area | State | Why |
| --- | --- | --- |
| Cryptography | Sound | Standard primitives from maintained crates. Random salt and nonce. No home-made construction. |
| Sealed format | Weak on integrity | Each value is authenticated. Its position and the document are not (F10). |
| Keys and recipients | Adequate for one person | One recipient per value. No rotation path (F15). |
| Config trust | Weak | The config is code. The only check is its mode bits (F11). |
| Rendering and cleanup | Good on handled exits, weak elsewhere | F3 to F7. |
| Process, signals, terminal | Broken for interactive use | F2, F6, F9. |
| Environment | Sound default | Allowlist by default. `keep` and `inherit` are confusing (F12). |
| Cloud providers | Works on macOS, broken for common Linux installs | F8. |
| Profile authentication | As documented | A local policy check, not access control (F16). |
| PKCS#11 | Reasonable, not run | One PIN attempt per run. The module path is loaded as configured (F11). |
| Memory, dumps, error text | Adequate | F13, F17, L1. |
| Build, test, release | Weak | F1, F14. |
| Documentation | Partly stale | F12, L7, L15. |

## What holds

- Sealing produces an age file for an `ssh-ed25519` or `ssh-rsa` recipient, or uses Argon2id with XChaCha20-Poly1305. Salts and nonces come from the OS. Tampered and truncated values are rejected (tests).
- Unlock order is right: config, profile gate, secret-source capture, providers, then files. Files are written only after every secret has loaded. Restore runs on success, failure, timeout, SIGINT, SIGTERM, and SIGHUP. Run: SIGTERM restored the sealed file, stopped the child, and exited 143.
- Rendered files are confined to the config directory, refuse symlinks and hard links, are mode 0600, are created without clobbering, and are overwritten with zeros before unlink (test, macOS and Linux). On Linux the write goes through `O_TMPFILE` and `linkat`, so a crash before the link leaves no name (code).
- Print mode refuses a profile that renders files (run).
- The child and the providers start from a small allowlist. Secret-source names are not passed on (run, macOS and Linux).
- Config parsing is strict. `include` and `${ENV}` substitution fail (run). A group- or world-writable config is refused (test). Unknown keys in a profile or its `auth` block are rejected, so a misspelled `auth` cannot silently remove the gate (run).
- Commands are spawned with argument vectors, never a shell.
- With PKCS#11 the private key stays on the token. A wrong PIN is tried once and is not cached.
- Release artifacts are hashed and signed. `Cargo.lock` is committed. `hocon` is built without its URL-include feature.

## Findings

Severity is relative to the goal. Blocker: the release cannot ship. High: a decrypted secret is left on disk on a path that needs no attacker. Medium: a control is weaker than stated, a supported setup breaks, or an attacker needs repository or local access. Low: hardening, hygiene, documentation.

| ID | Finding | Severity | Basis |
| --- | --- | --- | --- |
| F1 | Does not compile for Linux | Blocker | Run |
| F2 | A child that uses the terminal is stopped, and secenv waits | Blocker | Run |
| F3 | A rendered file that the child replaces is left on disk | High | Run |
| F4 | An in-place file is plaintext in the work tree, and a commit keeps it | High | Run |
| F5 | No recovery after SIGKILL, a crash, or power loss. `--force` keeps the leftover | High | Run |
| F6 | SIGQUIT skips cleanup | High | Run |
| F7 | Copies and snapshots made by other software outlive cleanup | High, by design | Reasoning |
| F8 | Provider CLIs installed as symlinks are refused on Linux | Medium | Run |
| F9 | Termination gives the child no grace period | Medium | Run |
| F10 | Sealed values are not bound to a location. Documents are not authenticated | Medium | Code |
| F11 | The config is executable policy with a mode-bit check only | Medium | Code, run |
| F12 | `env.keep` and `env.inherit` do not behave as documented | Medium | Run |
| F13 | Error text can contain secret-source content | Medium | Run |
| F14 | No CI. Linux and terminal paths are untested. One test is not portable | Medium | Run |
| F15 | One recipient per value, and no rotation path | Medium, by design | Code |
| F16 | Profile authentication is advisory | Low, documented | Code |
| F17 | Secret-source values stay readable in secenv's own environment block | Low, accepted | Run |

### Plaintext on disk

**F3. A rendered file that the child replaces is left on disk.** `FileStorage::remove_plaintext` (`sealed.rs:1259`) removes a generated file or template output only if the file at the path is still the inode secenv wrote. Otherwise it reports an error and leaves the file. Run: the child ran `cp secret.txt t && mv t secret.txt`. secenv exited 1 with "changed while the command ran and was left in place", and `secret.txt` still held the secret. Many tools save by rename. This is a normal exit, not a crash. For in-place files the same situation restores the sealed content and reports an error, which is the right outcome. Fix: for a path secenv created, remove what is there at exit and say so.

**F4. An in-place file is plaintext in the work tree, and a commit keeps it.** In-place mode replaces the tracked, sealed file with its decrypted form for the whole command. Run: `git status` showed the file as modified, a `git commit -am` made during the command stored the plaintext, and after the command the work file was sealed again while the history kept the secret. A long `secenv unlock -- dev-server` in one terminal and a commit in another is enough. Template outputs and generated files are new files instead. `git add -A` stages them unless the path is ignored, and secenv does not check that.

**F5. No recovery after SIGKILL, a crash, or power loss.** The list of rendered files exists only in memory. Run: after `kill -9` during an in-place unlock the file stayed decrypted. The child kept running, because nothing ties its life to secenv's. The next `unlock` exited 1 with "Document contains no supported ENC[...] values" and left the plaintext in place. The message does not say that this is a leftover. For a leftover generated file the next run fails with "already exists". With `--force` secenv took the leftover for the user's own file, rendered over it, put the leftover back, and exited 0 (run). A script that always passes `--force` therefore keeps the secret on disk and reports success.

**F6. SIGQUIT skips cleanup.** `Application::shutdown_signal` (`main.rs:403`) handles SIGINT, SIGTERM, and SIGHUP. Ctrl-\ sends SIGQUIT. Run with `kill -QUIT`: secenv ended with status 131, the file stayed decrypted, the child kept running, and no core file was written. Fix: add SIGQUIT to the handled set.

**F7. Copies and snapshots made by other software outlive cleanup.** Rendered files are in the project directory. iCloud, Dropbox, and similar clients run as the same user and can upload a file that exists for seconds. With Time Machine on, macOS takes hourly local snapshots of the volume, and a snapshot taken during the command holds the file. Spotlight can index its content. Editors can write swap and backup files when the file is opened. Overwriting the inode protects against open descriptors and hard links. It does not erase old blocks on a copy-on-write filesystem or an SSD, and it cannot reach a snapshot. This is inherent to rendering in the project tree. See [Conceptual approach](#conceptual-approach), point 1.

### Process, signals, and the terminal

**F2. A child that uses the terminal is stopped, and secenv waits.** `main.rs:630` puts the child in its own process group. secenv never makes that group the terminal's foreground group. A background group that reads the terminal is stopped with SIGTTIN. One that changes terminal settings is stopped with SIGTTOU. Run on a macOS pty: `secenv unlock --timeout 6 -- sh -c 'read x; echo got:$x'`. The child's state was `T`, its process group was not the terminal's foreground group, nothing was read, and secenv exited 124. Without `--timeout` it does not return. With stdin from a pipe the same command works. Linux applies the same job-control rule. It was not run there. This affects shells, `psql`, the `terraform apply` prompt, `ssh`, editors, and every password prompt. Rendered files stay on disk for as long as it hangs. By the same rule, Ctrl-C, Ctrl-Z, and window-size changes reach secenv and not the child. Those three were not run. Fix: when stdin is a terminal, hand the terminal to the child's group with `tcsetpgrp` and take it back before cleanup, or do not create a process group in that case.

**F9. Termination gives the child no grace period.** `CommandExecutor::terminate` (`main.rs:673`) sends SIGTERM to the group and then calls `start_kill()` at once. Run: a child with a SIGTERM handler printed "ready" and its handler never ran. A child cannot release a lock or finish a write, for example a `terraform` state lock. Together with F2 this pushes interactive users to `eval "$(secenv unlock)"`, which exports the secrets into a long-lived shell. Fix: signal the group, wait a grace period, then SIGKILL.

### Environment

**F12. `env.keep` and `env.inherit` do not behave as documented.** Run:

- `keep = ["^AWS_"]`, the example at README line 76, did not pass `AWS_PROFILE`. A pattern has to match the whole name.
- `keep = ["FOO|FOOBAR", "AWS_.*?"]` passed `FOO`. It did not pass `FOOBAR` or `AWS_PROFILE`. `ChildEnvironment::matches_full` (`process.rs:203`) takes the first match that `Regex::find` returns and requires it to span the name. A pattern that can match the whole name through another branch is rejected.
- `inherit = true` with `keep = ["^AWS_PROFILE$"]` produced an environment of `AWS_PROFILE` and the profile variables only. No `PATH`, no `HOME`. The README says `inherit` keeps the full environment and `keep` adds to it.

`env` also ignores unknown keys, so `inhert = true` is dropped without a message (run). All of this fails closed. It matters because credentials that are passed in variables now reach `gcloud` and `aws` only through `keep` or `inherit`. A `keep` that does not work leads to `inherit = true`, which passes everything, `LD_PRELOAD` included. Fix: model the two cases as one enum, allowlist or inherit, and compile each pattern once at load as `^(?:pattern)$`.

**F17. Secret-source values stay readable in secenv's own environment block.** `SecretSources::capture` (`process.rs:86`) copies the values and calls `remove_var`. That removes them from the C environment, which is what children inherit. It does not change the bytes the kernel shows. Run: after capture, `ps eww` on macOS and `/proc/<pid>/environ` on Linux still showed the passphrase for the secenv process. The child did not have it. This is runtime exposure and is accepted. It is listed because the earlier text said the value was removed from this process. Overwriting the original bytes before `remove_var` is the way to close it.

### Cloud providers

**F8. Provider CLIs installed as symlinks are refused on Linux.** `TrustedBinary::is_trusted` (`process.rs:343`) tests the world-writable bit with `symlink_metadata` on the candidate itself. Linux reports every symlink as mode 0777. Run in a container: with `/usr/local/bin/aws` as a symlink, unlock failed with "Could not find a trusted 'aws' executable on PATH. Refusing to run a provider from a world-writable directory." The same script as a regular file worked. The AWS CLI v2 installer creates `/usr/local/bin/aws` as a symlink, and distribution packages and Homebrew commonly do the same. macOS reports the link's own mode, normally 0755, so macOS is not affected. The error text also blames a directory that is not world-writable. Fix: check the resolved target, and tell "not found" apart from "not trusted".

Provider commands have no timeout, and their output is read in full before the size limit is applied (L8).

### Config trust

**F11. The config is executable policy with a mode-bit check only.** A config can:

- load a shared library into secenv: `Pkcs11::new(spec.module.clone())` (`pkcs11.rs:80`). A relative path is resolved by the dynamic loader, from the working directory or its search path.
- set any variable for the child. Names only have to match `[A-Za-z_][A-Za-z0-9_]*`, so `PATH`, `LD_PRELOAD`, and `KUBECONFIG` qualify.
- read any file the user can read into the child's environment or a rendered file.
- fetch any cloud secret the user's identity can read.

The only check is `mode & 0o022` (`manifest.rs:323`). The owner is not checked, so a file owned by another user with mode 0644 passes. Mode 0644 loads (run). The directory is checked for the world-writable bit only. The same check also refuses a harmless case: under a umask of 002, which systems with user-private groups use, every checkout writes the config as 0664 and secenv rejects it. The default path is `./secenv.conf`. After a `git pull`, `secenv unlock -p prod -- kubectl apply` runs whatever the pulled config says, even though `kubectl` itself is trusted. Fix: require the owner to be the user or root, require an absolute `pkcs11.module`, and record an approval per config hash that is asked for again when the file changes.

### Sealed format and cryptography

**F10. Sealed values are not bound to a location. Documents are not authenticated.** A marker carries a ciphertext and nothing about where it belongs. The Argon2id mode uses one constant as associated data (`password/cipher.rs:20`). Unmarked strings pass through unchanged, and unlock needs only one marker in the document. Someone who can edit a sealed file without the key can:

- copy a marker into another field, or another file that uses the same key. The secret then appears where the application logs it or sends it. The substitution check stops `${...}`. It does not stop a literal copy, and its error message recommends one.
- replace a sealed value with a plaintext of their choice, for example a signing secret they know.
- put back an old marker after a rotation.

Unlock succeeds in all three cases. A `sealed` profile variable has to be a marker, so the second case applies to documents only. Fix: a second marker version that binds profile, file, and JSON pointer into the authenticated data, plus authentication of the whole document, as `sops` does.

**F15. One recipient per value, and no rotation path.** `SshKeyManager::encrypt` builds the age file for a single recipient. A team shares one private key or passphrase, usually through a secret manager. Everyone who ever fetched it can decrypt every sealed value in the repository history. There is no command to re-seal after a rotation. age supports several recipients.

The Argon2id parameters are at the floor for ciphertext that can be attacked offline (L6).

### Profile authentication

**F16. Profile authentication is advisory.** The verifier and the `system` flag live in the config they protect, and the check runs in the binary the user chose. Anyone with the key and the ciphertext can decrypt with `age`. README line 361 says this. The gate stops accidents and unattended use. Enforcement has to come from the key: a passphrase-protected key, a token with a PIN or touch policy, or an OS keychain item bound to user presence.

### Memory, dumps, and error text

**F13. Error text can contain secret-source content.** `Environment::parse_assignment` (`main.rs:537`) puts the text before the first `=` into its error. Run: an `env.from` source that held `postgres://user:hunter2-e7@db.internal/app?sslmode=require` produced `Invalid environment variable name 'postgres://user:hunter2-e7@db.internal/app?sslmode'`. A source in the wrong format is a likely mistake, and the error goes to the terminal or a CI log. Fix: report the line number only.

### Build, tests, and release

**F1. Does not compile for Linux.** `crates/secenv/src/sealed.rs:1490` calls `persist_named(...)` as a free function inside the `#[cfg(target_os = "linux")]` block. It has been an associated function since the last refactor, so the Linux build stops with `E0425`. A macOS build never compiles that block. Four of the five release targets are Linux. Fix: `Self::persist_named(...)`. With that one change `cargo check` passes for the gnu and musl targets and clippy is clean for gnu.

**F14. No CI. Linux and terminal paths are untested.** `.github` holds only `dependabot.yaml`. The pre-push hook in `neomake.conf` builds and tests on the host. The release job cross-compiles Linux and tests on the host only. F1, F2, and F8 came in together in commit `4ec56f3`. On Linux, `cli::tests::temporary_file_is_private_and_removed_after_the_command` fails. Its shell snippet uses `stat -f %Lp`, which prints filesystem status with GNU `stat`. The behaviour it checks is correct on Linux (mode 600, file removed). No test runs a child on a pty, a symlinked provider, a child that replaces its file, or SIGQUIT.

### Lower-severity items

| ID | Item | Basis |
| --- | --- | --- |
| L1 | Core dumps. `RLIMIT_CORE` is set to 0 and the child inherits it (run). On Linux the limit is ignored when core dumps are piped to a handler such as `systemd-coredump` (`core(5)`). Nothing else marks the process non-dumpable. | Run, man page |
| L2 | If the directory sync fails after the rename (`sealed.rs:1218`), the write is reported as failed, the cleanup entry for a new output is dropped (`sealed.rs:431`, `701`), and the file stays. | Code |
| L3 | The sweep deletes any regular file named `.secenv-partial-*` in the config directory (run). No lock serialises two runs. A second unlock of an in-place profile fails with the misleading "no supported ENC[...]" message (run). | Run, code |
| L4 | `--password` and `seal VALUE` are in the process list, which other local users can read. The README says so. There is no stdin or file alternative for `--password`. | Code |
| L5 | PAM replies are allocated with `CString::into_raw` (`system/linux.rs:238`) and freed by libpam with `free`. That works with the default allocator. It is outside what `CString::into_raw` documents. | Code |
| L6 | Argon2id runs at 19 MiB and 2 passes, once per value. That is the usual minimum, and the ciphertext is in the repository. Use a high-entropy passphrase. | Code |
| L7 | README line 355 and the comment at `system/macos.rs:21` say Apple Watch is not accepted. Apple documents that `deviceOwnerAuthentication` accepts Apple Watch on macOS. Not tested with a watch. | Vendor docs |
| L8 | Provider commands have no timeout. Their output is read in full before the size limit is applied. Their own logs, caches, and config are outside secenv's control. | Code |
| L9 | A group-writable project directory is accepted. Checks and writes go by path, so another group member can race them. | Code |
| L10 | Dependencies. `hocon` 0.9.0 had its last release in April 2022 and pulls `nom` 4.2.3, which rustc flags as future-incompatible. `rsa` 0.9.10 arrives through `ssh-key` and is covered by RUSTSEC-2023-0071. Decryption goes through `rsa` 0.10 in `age`. The lock file has 340 crates, and the workflow has no advisory check. | Lock file |
| L11 | `unsafe` blocks in `process.rs` (`setrlimit`, `kill`), `sealed.rs` (`linkat`), and `system/linux.rs` have no `// SAFETY:` comment. | Code |
| L12 | Print mode writes secrets to stdout even when stdout is a terminal. | Code |
| L13 | Secrets are zeroized on a best-effort basis. Several are copied into plain `String` values on the way, and nothing is locked against swap. | Code |
| L14 | Windows code paths exist. They are not built, tested, or released, and they have no mode 0600 and no process group. | Repository |
| L15 | Stale README text: lines 312 to 316 (print format), 376 and 729 (print mode creates files), 731 ("immediate child"). | Code |

## Conceptual approach

The base idea is good. Ciphertext lives in the repository, the key lives elsewhere, and decryption happens for one command. It needs no server, it uses keys people already have, and the ciphertext is safe to commit. Seven properties of the design limit what the implementation can achieve.

1. **Secrets are rendered as regular files on persistent storage, inside the project.** This is the product contract (`KUBECONFIG=./kubeconfig`). It is also the cause of F3 to F7. Mode 0600, scrubbing, sweeping, and signal handling shorten the window. They cannot cover a dead process, a snapshot, or a copy. The durable answer is to keep plaintext off persistent storage. Render into memory-backed storage where the platform has it (`$XDG_RUNTIME_DIR` on Linux) and leave a symlink at the configured path, or offer a FIFO at the configured path for tools that read the file once. `sops exec-file` uses a FIFO by default. macOS has no per-user tmpfs. There the choice is a RAM disk, or disk plus recovery (point 3).

2. **In-place mode turns the committed ciphertext into plaintext in the work tree.** Templates give the same capability with a separate output path. In-place mode adds the git risk (F4) and the worst crash leftover (F5). It should be an explicit opt-in with a warning, or be removed.

3. **Cleanup state lives only in process memory.** If the process dies, nothing knows what was rendered. A small state file written before the first render fixes that. It needs the paths, the file identities, and the original ciphertext of in-place files. It needs no secret. The next start, or a `secenv restore` command, can then finish the cleanup.

4. **Integrity is per value.** A marker proves that someone with the key sealed that value. It says nothing about where the value belongs, or whether the document around it is the one that was reviewed (F10).

5. **The config is code, and it travels with the repository.** File mode bits do not express whether the operator has seen this version of it (F11). Tools in the same position ask for an approval per file and ask again when the file changes. `direnv allow` is the common example.

6. **Access control is whoever holds the key.** Profile auth is a local policy check (F16). One recipient per value means a team shares one key, cannot revoke it for past ciphertext, and has no re-seal tool (F15).

7. **The surface is wide for the test coverage.** One binary carries age, a second cipher, HOCON, PKCS#11, PAM over FFI, LocalAuthentication, `O_TMPFILE`, process groups, and two cloud CLIs. The platform-specific parts are the least tested, and F1, F2, and F8 appeared there. Two formats for one job, `secure` age files and `sealed` markers, add to the surface.

Environment variables as the transport, and same-user visibility while the command runs, are accepted and are not counted against the design.

## Earlier findings

Status of the ten findings in [security-review.md](security-review.md) at `4ec56f3`:

| # | Original finding | Status |
| --- | --- | --- |
| 1 | Secret-source variables stay in this process | The child and the providers no longer inherit them (run). The value is still readable in secenv's own environment block (F17). Accepted. |
| 2 | Environment fails open | Fixed by default. The child, `gcloud`, and `aws` get an allowlist. `inherit = true` restores full inheritance. New: F8, F12. |
| 3 | Signals other than SIGINT and SIGTERM skip cleanup | SIGHUP is handled. SIGQUIT still skips cleanup (F6). The core limit is set (L1). |
| 4 | Named temp files, and cleanup that does not scrub | Scrub before unlink is in place and tested. Temp files are unnamed on Linux (`O_TMPFILE`) and are named `.secenv-partial-*` elsewhere. Leftover names are swept. The rendered destination is not recovered after a crash (F5). |
| 5 | Plaintext in the project tree | Kept as the product contract. Print mode no longer writes files (run). F3, F4, and F7 are what remains. |
| 6 | Documents are not authenticated | HOCON substitutions are rejected. Copying a marker, replacing one with plaintext, and replaying an old one still work (F10). |
| 7 | `env.from` parsing | Quoting and whitespace are fixed. Errors echo source text (F13). |
| 8 | Secret paths relative to the working directory, and config permissions | Relative paths resolve from the config directory. `init` writes mode 0600. A group- or world-writable config is refused. There is no owner check, and mode 0644 loads (F11). |
| 9 | Only the direct child is killed | The child has its own process group, and the group is killed. That change caused F2 and exposed F9. |
| 10 | Smaller gaps | Both errors are reported. Sizes are capped. GCP base64 is fixed. Provider stderr is truncated. Config literals are zeroized. |

Four statements in the previous reassessment were wrong:

- It said secret-source variables are stripped from secenv's own environment. They are removed from the C environment only (F17).
- It said macOS temp files do not use the `.secenv-partial-` prefix and escape the sweep. They do use it (`SecretTempFile::create`), and the sweep removes them.
- It said rejecting `${...}` stops a marker from being copied into another field. It stops a substitution. A literal copy works (F10).
- It said cleanup meets the goal on every path that can still run. F3 is a normal exit that leaves the secret on disk.

## Recommended order

Before any release:

1. Fix the Linux build (F1) and the non-portable test. Add CI that builds, lints, and tests on Linux and macOS (F14).
2. Give the child the terminal when stdin is one, or do not create a process group in that case (F2). Add a pty test.
3. Terminate in two steps: signal the group, wait, then SIGKILL (F9). Handle SIGQUIT (F6).
4. Check the resolved provider binary, not the link (F8).

For the primary goal:

5. Remove outputs that secenv created even when the inode changed, and report it (F3).
6. Write a state file before rendering and recover from it at the next start. Make `--force` refuse a file that the state names (F5).
7. Make in-place mode an explicit opt-in, warn about git, and check that outputs are ignored when the directory is a work tree (F4).
8. Offer memory-backed rendering where the platform has it (F7).
9. Report env-source errors by line number only (F13).

For integrity and trust:

10. Marker version 2: bind profile, file, and JSON pointer into the authenticated data, and authenticate the document. Refuse plaintext where a sealed value is expected (F10).
11. Require the config to be owned by the user or root, require an absolute `pkcs11.module`, and record an approval per config hash (F11).
12. Model `env` as allowlist or inherit, and compile each pattern once at load as `^(?:pattern)$`. Correct README line 76 (F12).
13. Accept several recipients and add a re-seal command (F15).

Then the lower-severity table, starting with L1, L2, L5, and L7.

## Evidence

All runs used a scratch directory and throwaway containers. The Linux runs used the commit plus the one-line fix from F1, because the commit itself does not build there.

| # | Check | Result |
| --- | --- | --- |
| E1 | macOS: `cargo test`, `cargo clippy --all-targets -- -D warnings` | 98 passed. Clean. |
| E2 | `cargo check --target x86_64-unknown-linux-gnu` on `4ec56f3` | `E0425` at `sealed.rs:1490`. |
| E3 | With `Self::persist_named`: `cargo check` for gnu and musl, `cargo clippy -D warnings` for gnu | Pass. |
| E4 | `cargo test` in a `rust:1.94` container, non-root | 96 passed. 1 failed on `stat -f %Lp` in the test's own shell snippet. |
| E5 | macOS pty: `unlock --timeout 6 -- sh -c 'read x; echo got:$x'` | Child state `T`, own process group, nothing read, exit 124. The same child reads without secenv, and with stdin from a pipe. |
| E6 | Child copies its rendered file and renames the copy over it | Exit 1. File left with the secret. |
| E7 | `git commit -am` inside `unlock` of an in-place profile | The commit holds the plaintext. The work file is sealed again afterwards. |
| E8 | `kill -9` of secenv during an in-place unlock | Plaintext left. Child still running. Next unlock exits 1 and leaves the plaintext. |
| E9 | `unlock --force` on a leftover generated file | Exit 0. Leftover kept, mode 600. |
| E10 | SIGQUIT with default disposition during an in-place unlock | Status 131. Plaintext left. Child still running. No core file. |
| E11 | SIGTERM during an in-place unlock | Exit 143. Sealed file restored. Child gone. |
| E12 | Linux: `aws` on `PATH` as a symlink, then as a regular file | Symlink refused. Regular file works. |
| E13 | Child with a SIGTERM handler, then SIGTERM to secenv | Handler never ran. Exit 143. |
| E14 | `keep = ["^AWS_"]`, `keep = ["FOO\|FOOBAR", "AWS_.*?"]`, `inherit = true` with `keep` | As described in F12. |
| E15 | `env.from` file that holds a URL with a password | Password in the error text. |
| E16 | Secret-source variable after capture: `ps eww` on macOS, `/proc/<pid>/environ` on Linux | Still present for secenv. Absent for the child. The child has the decrypted variable. |
| E17 | Linux: limits of the child | `Max core file size 0 0`. |
| E18 | Linux: rendered file | Mode 600. Removed at exit. No `.secenv-partial-*` left. |
| E19 | A file named `.secenv-partial-user-notes` in the config directory, then any unlock | File deleted. |
| E20 | Second unlock of an in-place profile while the first runs | Fails with "Document contains no supported ENC[...] values". |
| E21 | Config with `include`, config with `${HOME}` | Both rejected. |
| E22 | Config with mode 0644. Print mode on a profile with files | Loaded. Refused. |
