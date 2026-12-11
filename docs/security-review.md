# Security review: temporary file rendering, cleanup, and environment management

The findings below are the review as written. The implementation has since been changed to address them: secret-source variables are removed from this process before the runtime starts; the child and cloud CLIs get an explicit environment; SIGHUP and console-close run cleanup; core dumps are disabled; plaintext inodes are scrubbed before unlink; partial files are swept; print mode does not render files; HOCON substitutions in sealed documents are rejected; `env.from` no longer trims or splits quoted values into extra assignments; relative secret paths resolve from the config directory; and group- or world-writable configs are refused. The current judgment is in [security-assessment.md](security-assessment.md).



Review of `secenv` against its stated job: decrypt secrets, render them into environment variables and files for one command, then remove them.

Reviewed code:

- `crates/secenv/src/main.rs`
- `crates/secenv/src/sealed.rs`
- `crates/secenv/src/process.rs`
- `crates/secenv/src/manifest.rs`
- `crates/secenv/src/gcp.rs`
- `crates/secenv/src/aws.rs`

## Threat model

The operator is trusted. The child command is mostly trusted. Other processes running as the same user are not.

A malicious `secenv.conf` is a separate trust boundary and is called out where it matters. Same-user `ptrace` is not treated as in scope on Linux with the usual Yama default (`kernel.yama.ptrace_scope = 1`). `/proc/<pid>/environ` is in scope: that file is readable by the same user even when `ptrace` is not.

## What holds up

Several controls are implemented correctly and are covered by tests.

- The child and the cloud CLIs are spawned with argument vectors, not a shell. GCP versions that start with `-` are rejected, so they cannot be smuggled in as flags.
- Secret-source variables are removed from `gcloud`, `aws`, and the final child. A profile value reintroduces a name only if that name is set again in `env.vars`. Both cases are tested.
- Print mode quotes values for POSIX `eval`, including `'` and `$(...)`. Names must match `[A-Za-z_][A-Za-z0-9_]*`.
- Rendered outputs are confined to the config directory. Existing symlinks and Unix hard links are rejected. Decrypted files are mode `0600` on Unix. `persist_noclobber` avoids clobbering a file that appears after validation.
- Cleanup is registered before the plaintext rename. `Drop` retries it. A lifecycle flag blocks further secret writes after restoration starts. SIGINT and SIGTERM terminate the direct child and then restore.
- Sealed documents are decrypted in memory before any plaintext file is written. HOCON `include` is rejected because parsing uses strict `load_str`. `${PATH}` is not expanded. There is a test for that. Each marker is authenticated, and the marker algorithm must match the configured secret.

## Findings

### 1. Secret-source variables stay in this process

Severity: high.

`SECENV_SSH_KEY`, an Argon2id passphrase, or any other `secret.*.env` value is read with `std::env::var` and never removed from `secenv` itself. `env_remove` applies only to children (`process.rs`, `CommandExecutor::configure_env`).

On Linux that value remains visible in `/proc/<pid>/environ` for the whole child lifetime. With `kernel.yama.ptrace_scope = 1`, another process of the same user often cannot `ptrace` `secenv`, but it can still read that file. A long `unlock -- deploy` therefore leaves the unlocking key or passphrase exposed for much longer than the decrypted application secret, which lives on the heap and in the child, not in `secenv`'s own environment block.

The docs say the original value remains in the parent shell. That is unavoidable. Leaving it in `secenv` is not.

`#[tokio::main]` starts worker threads before this code runs, so a late `std::env::remove_var` is the wrong fix. As of recent stable Rust that function is `unsafe` if any other thread is reading the environment. Resolve the secret-source names, copy the values into `Zeroizing` buffers, and unset them on the main thread before the runtime starts.

### 2. Environment filtering fails open

Severity: high.

If `env.keep` is omitted, the child inherits the full host environment. Only the configured secret-source names are removed. `GITHUB_TOKEN`, cloud credentials, `NPM_TOKEN`, and session cookies all pass through. So do process-injection variables: `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, `ENV`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `GIT_SSH_COMMAND`.

That matches the README, but it is the wrong default for a tool whose job is to inject secrets into a command. `gcloud` and `aws` have the same shape: full inheritance, minus the denylist. A denylist misses every secret that is not a configured source. Those CLIs also honor inherited debug and log settings (`CLOUDSDK_CORE_VERBOSITY`, `CLOUDSDK_CORE_LOG_DIR`, AWS debug output) and can write a fetched key or passphrase into a log file. Both are looked up on `PATH`.

`env.keep` is a raw regex, and `Regex::is_match` is unanchored:

```rust
// crates/secenv/src/main.rs
for (env_key, env_value) in std::env::vars_os() {
    for pattern in &compiled_patterns {
        if env_key.to_str().is_some_and(|key| pattern.is_match(key)) {
            command.env(&env_key, &env_value);
            break;
        }
    }
}
```

`PATH` also matches `MY_PATH`, `PATH_TO_SECRET`, and `LD_PRELOAD_PATH`. The examples use `^PATH$`, but the implementation does not require a full-string match. Rust's `regex` crate will not ReDoS. The hazard is over-matching, not catastrophic backtracking.

Prefer the `sudo` model: clear the environment, keep a small built-in set (`PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`, `TERM`, `TMPDIR`), and require an explicit opt-in for anything else. Compile keep patterns as full-string matches. For cloud CLIs, start from `env_clear` and pass only the variables those tools need to authenticate. Resolve `gcloud` and `aws` from a trusted path, and unset their debug and log variables.

### 3. Terminating signals other than SIGINT and SIGTERM skip cleanup

Severity: high.

Only SIGINT and SIGTERM are caught. SIGHUP still has the default action, which is to terminate without running destructors. Closing a terminal, dropping an SSH session, or closing a laptop lid commonly delivers SIGHUP to the foreground process group. The decrypted in-place file and template outputs are then left on disk. SIGQUIT has the same cleanup gap and can also write a core dump that contains the secrets.

Handle SIGHUP on the same path as SIGTERM. Disable core dumps before any secret is resolved (`setrlimit(RLIMIT_CORE, 0)`), and do it before the first decrypt, not after.

### 4. Crash leftovers are named secret files, and cleanup does not scrub the inode

Severity: high.

`FileStorage::write_atomic` creates a `tempfile::NamedTempFile` beside the destination, writes the plaintext, and `rename`s it into place. That is the right crash behavior for not tearing a file, and the temp file is created mode `0600`, which ignores umask. Two gaps remain.

- SIGKILL, power loss, or a panic that aborts the process skips `Drop`. The decrypted destination is left behind, which the README already states. The `.tmpXXXXXX` file in the same directory is not mentioned, and nothing sweeps it on the next run. That file is the plaintext.
- Cleanup is another `rename`, or `remove_file`. Neither overwrites the plaintext inode. A child, grandchild, or indexer that already opened the file keeps a live file descriptor to the old inode after the directory entry is gone. `unlink` does not revoke descriptors. A hard link created during the window keeps the plaintext inode as well. Free-space remnants are also left for disk recovery. On Linux, `fs.protected_hardlinks` blocks cross-user links. It does not block a same-user process.

On Linux, prefer `O_TMPFILE` and `linkat` so a crash before the link leaves no directory entry. After the command, open the plaintext inode, overwrite it with zeros or the original ciphertext, `fsync`, and only then replace or unlink the name. `fsync` the parent directory after the final rename so a crash cannot lose the restored ciphertext while keeping the plaintext.

Tradeoff: in-place overwrite is not atomic. A crash during that overwrite can leave a mixed file. For a secret tool, a mixed file is still better than a silent surviving plaintext inode. Do the scrub only after the command has exited, and keep the original ciphertext in the restore buffer so a failed scrub can still attempt a rename restore.

### 5. Plaintext is rendered inside the project tree

Severity: high in practice.

Destinations are intentionally inside the config directory so tools can open `./kubeconfig` or `./application.conf`. On a developer machine that directory is often covered by iCloud, Dropbox, OneDrive, Google Drive, Time Machine, Spotlight, or an editor watcher. Those clients run as the same user, so mode `0600` does not stop them. They can upload the short-lived plaintext file and the `.tmpXXXXXX` sibling. Deletion does not remove copies already synced or indexed.

`unlock` with no command has the same write path. Files are created, exports are printed, and the files are deleted immediately. The exports then point at paths that no longer exist, and the disk write was pure exposure.

Render command-scoped files under `$XDG_RUNTIME_DIR/secenv` (mode `0700`, ideally a tmpfs) and point `KUBECONFIG` and similar variables at that path. Keep in-place project files as an explicit opt-in, with a warning that sync and search indexes can retain plaintext. Do not materialize files in print mode. If a profile has files or sealed outputs and no command was given, fail instead of writing. Refuse to render into a world-writable base such as `/tmp`. If the config path is `/secenv.conf`, `source_directory()` is `/`, and `starts_with` no longer confines anything.

Also create parent directories mode `0700`, and remove directories that this process created. `create_dir_all` uses the umask, so a `000` umask yields mode `777` parents. After `chmod 0600`, clear inherited ACLs and fail if the effective mode is broader than `0600`. `chmod` does not strip macOS ACLs, and a default ACL on Linux can otherwise grant group read. Windows currently gets no equivalent of `0600` at all. The signal code supports Windows, but a rendered secret there inherits the directory DACL.

### 6. Sealed documents are not authenticated as documents

Severity: medium.

Each `ENC[...]` marker is authenticated. The surrounding HOCON or JSON is not. `unlock` resolves in-document substitutions before decryption, on purpose, so this is accepted:

```hocon
password = "ENC[SSH,...]"
copy = ${password}
```

Someone who can edit the sealed file but does not have the key cannot invent plaintext. They can copy a marker into another field. After render, the secret appears in a logging field, a URL, or a command string the application treats differently. Unmarked fields can also be rewritten freely. `sops` MACs the whole file for this reason.

Reject `${` at unlock, or attach a document MAC that covers the pre-decryption bytes. Path sealing already refuses substitutions. Unlock should not be looser than seal.

### 7. `env.from` parsing can corrupt or inject variables

Severity: medium.

```rust
// crates/secenv/src/main.rs
fn extend_from(&mut self, value: &str) -> Result<()> {
    for (line_number, line) in value.lines().enumerate() {
        let line = line.trim();
        // ...
        let line = line.strip_prefix("export ").unwrap_or(line);
        let (name, value) = line.split_once('=')?;
        self.insert(name.trim().to_string(), value.trim().to_string())?;
    }
}
```

`value.trim()` drops significant whitespace. Quotes are kept, so `KEY='secret'` becomes the value `'secret'`, including the quotes. The test in `main.rs` asserts that behavior. Only the exact prefix `export ` is recognized. There is no multiline quoting.

A cloud secret or env file that contains a PEM, JSON, or a multiline token is split on newlines. A continuation line that looks like `LD_PRELOAD=/tmp/evil.so` or `PATH=/attacker/bin` becomes another assignment and is passed to the child. The parser does not shell-evaluate, so `$(id)` is not executed. The injection is into the environment, which is enough for dynamic-linker and interpreter variables.

Use a real env-file parser, or accept only `NAME=value` lines that do not need quotes and reject embedded newlines in values. Do not trim values.

### 8. Secret file paths are not resolved like rendered paths

Severity: medium.

Rendered paths go through `SealedFileManager::resolve` and stay under the config directory. `secret.ssh.file`, `Content::File`, and `env.from` file sources are `std::fs::read_to_string` of the configured string, so they are relative to the process cwd:

```rust
// crates/secenv/src/manifest.rs
SecretAllocation::File(file_path) => {
    std::fs::read_to_string(file_path).context(format!("Failed to read file: {}", file_path))
}
```

The README says relative file paths are resolved from the config directory. A user who runs `secenv` from another directory can read a different `./secenv_ed25519` or env file than the one beside the config. Absolute paths can also read any file the user can read. That is reasonable for an operator-authored config and dangerous for a config that arrived in a repository. `init` writes that config with the default umask, usually `0644`, and a group- or world-writable config only produces a warning.

Resolve secret and env-file paths from the config directory unless they are absolute. Create new configs as mode `0600`. Refuse to load a config that is group- or world-writable instead of warning. State in the docs that `secenv.conf` is fully trusted: it can read local files into the child environment and into rendered outputs.

### 9. Timeout and signal cleanup cover only the direct child

Severity: medium.

`terminate` calls `start_kill` on the immediate child. `kill_on_drop(true)` does the same. A shell script's grandchildren keep running, and they can still hold descriptors to the plaintext inode after the path is restored. The README mentions the direct child only. The resulting exposure is larger than that sentence suggests, because of finding 4.

Put the child in its own process group (`process_group(0)` before spawn) and signal the group on timeout, SIGINT, SIGTERM, and SIGHUP. That still cannot catch a descendant that has already called `setsid`. It does cover ordinary shell scripts. A grandchild that double-forks out of the group is the same class of problem as a child that copies the file: the same user can always retain a secret it was handed. The process-group kill is still worth doing because it closes the accidental case.

### 10. Smaller gaps

| Issue | Why it matters |
| --- | --- |
| Restore errors replace the command error (`restore_result?` before `execution_result?`) | The operator can miss that the child already ran with plaintext on disk. Return both errors. |
| No size cap on sealed documents, env files, or secret payloads | A hostile or accidentally huge source is read entirely into memory, and the original is retained for restore. Bound it. |
| `gcloud` payload is decoded with `URL_SAFE` | Secret Manager's `payload.data` is standard base64. Values that contain `+` or `/` fail closed, which is safe, but it will push people toward plaintext workarounds. Confirm the alphabet. |
| Provider stderr is interpolated into the error string | A verbose CLI can echo key material into the terminal. Keep stderr in a zeroizing buffer and print only the exit status by default. |
| Config and manifest secret fields are not zeroized on drop | Literals in `secenv.conf` stay on the heap until exit. `Zeroizing` is already used on the read buffer. The deserialized `SecretAllocation::Literal` and `Content` values are ordinary `String`s. |

## Recommended order

1. Unset secret-source variables in this process before the tokio runtime starts, and add a regression test that `/proc/self/environ` does not contain them after resolution.
2. Catch SIGHUP. Disable core dumps before the first decrypt.
3. Stop writing plaintext in print mode.
4. Scrub the plaintext inode before unlink, and stop using named temp files that can survive a crash. Use `O_TMPFILE` on Linux, and a private `0700` directory elsewhere.
5. Change the default environment to a minimal allowlist. Make `env.keep` full-string. Give cloud CLIs a minimal environment.
6. Fix or replace `extend_from`. Resolve secret file paths from the config directory. Create and require mode `0600` configs.
7. Kill the child process group, not only the direct child.
8. Add a document MAC, or reject substitutions at unlock. Document that cleanup restores paths, not copies made by the child, a sync client, or an open file descriptor.

## Residual risk

No cleanup design survives SIGKILL or a same-user process that reads the file and writes it elsewhere. The child is given the secret on purpose. The achievable guarantee is narrower, and it is the one worth implementing: plaintext exists only as mode `0600` in a non-synced directory, only while the direct child process group is alive, secret-source material is not in any process environment block, and every normal termination path, including SIGHUP, either scrubs those bytes or fails the command.

## Reassessment

Superseded on 2026-12-10 by [security-assessment.md](security-assessment.md). Four statements in this section are wrong and are corrected there: that secret-source variables are gone from secenv's own environment, that macOS temp files escape the sweep, that rejecting `${...}` stops a marker from being copied, and that cleanup meets the goal on every path that still runs.

2026-12-09. This was the judgment of the whole application on that date, including the findings above. Those findings are kept as written.

The goal is that decrypted secrets are not left on disk after the command. Runtime exposure while the command is running is accepted. That includes `/proc/<pid>/environ`, a same-user process reading the rendered file, an open descriptor held by the child, and `ptrace` where the kernel allows it. The child is given the secret on purpose. A missing `/proc/self/environ` test is not a gap.

### Verdict

For a single-user Unix machine, cleanup meets that goal on every path that can still run. Success, failure, timeout, SIGINT, SIGTERM, SIGHUP, and Windows console-close overwrite the plaintext inode and then restore or unlink the name. Print mode does not write files.

It does not meet the goal when cleanup cannot run. SIGKILL, SIGQUIT, power loss, and an abort leave the rendered file in place. A sync client that copies the file during the command can keep that copy after the local path is gone. Those are the limits that still matter.

### Previous findings

| # | Then | Now |
| --- | --- | --- |
| 1. Secret sources left in this process | High | Fixed in code. `SecretSources::capture` runs on the main thread before the runtime, copies the values, and `remove_var`s the names. Residual visibility in `/proc/self/environ` during the process is accepted. |
| 2. Environment fails open | High | Fixed by default. The child gets a small allowlist. `env.inherit = true` restores full inheritance, on purpose. `keep = [".*"]` does the same without `inherit`. |
| 3. SIGHUP skips cleanup | High | Fixed for SIGHUP, SIGINT, SIGTERM, and Windows console-close. SIGQUIT and anything uncatchable still skip cleanup. Core dumps are disabled first; a failed `setrlimit` is ignored. |
| 4. Named temp files and unscrubbed inodes | High | Live descriptors and hard links are scrubbed, and that is tested. Crash leftovers are smaller, not gone. Platforms without `O_TMPFILE`, including macOS, still use a named temp file. Linux overwrite still names a `.secenv-partial-*` between `linkat` and `rename`. |
| 5. Plaintext in the project tree | High in practice | Accepted for the command window. The configured path is the feature. Print mode refuses a profile that renders files. A sync or index copy taken during the window can outlive cleanup, and secenv cannot recall it. |
| 6. Document not authenticated | Medium | HOCON `${...}` substitutions in sealed documents are rejected. Unmarked fields are still attacker-controlled. There is no document MAC. |
| 7. `env.from` parser | Medium | Quotes, whitespace, and unclosed quotes are fixed. A real env line can still set `LD_PRELOAD`. That is the format. |
| 8. Cwd-relative secret paths | Medium | Relative secret and env-file paths resolve from the config directory. Absolute paths are still unconstrained. On Unix, `init` creates mode `0600`. A group- or world-writable config is refused. A mode `0644` config is still loaded. |
| 9. Only the direct child is killed | Medium | The child is its own process group, and timeout or signal kills that group. A grandchild that has called `setsid` still escapes. Normal exit does not kill the group. |
| 10. Smaller gaps | Low–medium | Both the command error and the restore error are returned. Reads are capped. GCP accepts standard base64. Provider stderr is truncated to 1024 bytes, then zeroized. `EncodedValue` is zeroized on drop. |

### What is solid

The crypto choices are the right ones. SSH sealing is an age file to `ssh-ed25519` or `ssh-rsa`. Argon2id uses a random salt and a random nonce, with AAD bound to the format. Profile passwords are Argon2id verifiers, not stored secrets. PKCS#11 keeps the private key on the token. The child and the cloud CLIs are spawned with argument vectors, not a shell.

The unlock order is right. The config is loaded, secret-source variables are snapshotted and removed, providers run after that, plaintext files are written only after every secret has loaded, and restore runs on success, failure, timeout, and the handled signals. Cleanup is registered before the rename. A file that appears after validation is not clobbered. Decrypted files are mode `0600` on Unix, and on macOS the ACL is cleared or the write fails.

The default environment is one policy for the child and for `gcloud` and `aws`: `PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`, `TERM`, and `TMPDIR`. There is no cloud-vendor allowlist. `env.keep` and `env.inherit` are the only way to pass anything else. Provider binaries are still refused from a world-writable directory, and their `PATH` is that binary's directory plus system directories.

`env.keep` patterns must match the whole variable name. A bad keep regex, a missing provider binary, a world-writable project directory, a writable config, an identity mismatch on a temp file, an unclosed env quote, and a HOCON substitution all fail closed.

### What still matters

**Cleanup that cannot run leaves plaintext on disk.** After a successful rename, the destination is the secret. SIGKILL, SIGQUIT, power loss, and an abort skip `Drop`. The next `unlock` does not scrub that destination. It only sweeps `.secenv-partial-*` in the config directory, and in a parent directory it is about to write. A partial in a directory the profile no longer touches is never swept. On macOS and other platforms without `O_TMPFILE`, a crash before `persist` leaves a named temp file that does not use that prefix, so the sweep misses it. `scrub_and_remove` returns success if unlink fails, so a sweep can report a clean directory and leave the file.

In-place files are the worse leftover. A crash replaces the sealed document with plaintext at the path the operator already uses. The next run may fail to decrypt it and still leave the plaintext there. Generated files at least fail the next `unlock` with "already exists" until someone removes them.

**A copy taken during the command can outlive the path.** iCloud, Dropbox, OneDrive, Time Machine, Spotlight, and an editor run as the same user. Mode `0600` does not stop them. Cleanup cannot recall a copy that already left the machine. Rendering at `KUBECONFIG=./kubeconfig` accepts that. Do not move those files unless the path contract changes.

**Windows cleanup is weaker.** There is no mode `0600` and no `O_NOFOLLOW`. A rendered secret inherits the directory ACL for the command, and unlink is the only removal. Treat Windows as best-effort for the disk goal.

These are not disk-lifetime bugs, and they are not part of the goal:

- The child environment holds decrypted values for the command. Same-user `/proc/<pid>/environ` is accepted.
- A sealed file is not a sealed document. Each `ENC[...]` marker is authenticated. Unmarked fields are not. Rejecting `${...}` stops marker relocation. It does not stop an edit to `host` or a command string beside the marker. A document MAC would be a format change.
- Mode `0644` configs are still loaded. A literal private key in that file is a secret the operator stored, not a render leftover. On a shared machine, other users can read it.
- `env.inherit = true` and `keep = [".*"]` restore full inheritance, including `LD_PRELOAD`. That is an explicit opt-in. Nothing warns.
- Group-writable project directories are accepted. Only the world-writable bit is refused.

### Whole application

The trust boundary is the config and the binary. Profile auth checks that a person is present for this binary. It does not re-encrypt anything.

On the paths secenv can still run, the disk goal holds: plaintext is mode `0600` on Unix, only while the command runs, and cleanup overwrites the inode before the name is restored or removed. The open hole is a process that dies before that cleanup, plus any copy a sync client already made. Everything else in the original review is either fixed, accepted for the command window, or outside this goal.
