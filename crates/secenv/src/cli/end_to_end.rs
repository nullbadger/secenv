//! End-to-end checks against the built secenv binary. These cover the paths a
//! user actually runs: seal, unlock, restore, and refusal to leak key material.

#[cfg(unix)]
use crate::process::Target;
use {
    crate::{auth::PasswordVerifier, ssh::Keyring},
    std::{
        fs,
        path::{Path, PathBuf},
        process::{Command, Output, Stdio},
        time::{Duration, Instant},
    },
};

struct Cli;

impl Cli {
    fn binary() -> PathBuf {
        // Unit tests do not rebuild the runnable binary. Build it once so these
        // checks run the same code as the test harness.
        static BUILD: std::sync::Once = std::sync::Once::new();
        BUILD.call_once(|| {
            let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("workspace root");
            let mut cargo = Command::new("cargo");
            cargo.args(["build", "--bin", "secenv", "--offline", "--quiet"]);
            if !cfg!(debug_assertions) {
                cargo.arg("--release");
            }
            let status = cargo.current_dir(workspace).status().expect("failed to build secenv");
            assert!(status.success(), "secenv binary failed to build");
        });

        let mut path = std::env::current_exe().expect("current test executable");
        path.pop();
        if path.file_name().is_some_and(|name| name == "deps") {
            path.pop();
        }
        path.push("secenv");
        path
    }

    /// secenv in `directory`, with its crash journals kept inside `directory`.
    ///
    /// It has no terminal, so a prompt fails instead of waiting for whoever
    /// started the tests. It leads a process group of its own, so a signal that a
    /// test sends is the only one the run sees.
    fn command(directory: &Path) -> Command {
        let mut command = Command::new(Self::binary());
        command
            .current_dir(directory)
            .env("XDG_STATE_HOME", Self::state_directory(directory));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            Self::leave_terminal();
            command.process_group(0);
        }
        command
    }

    /// Give up the controlling terminal of the test process, once. What the tests
    /// start afterwards has none either.
    ///
    /// The terminal is not taken from each secenv with `setsid` between `fork` and
    /// `exec`: a process with many threads, as this one is, cannot `fork` safely on
    /// macOS, and the standard library forks for every command that has such a
    /// step.
    #[cfg(unix)]
    fn leave_terminal() {
        static LEFT: std::sync::Once = std::sync::Once::new();
        LEFT.call_once(|| {
            use std::os::fd::AsRawFd;

            let Ok(terminal) = fs::File::open("/dev/tty") else {
                return;
            };
            #[cfg(target_vendor = "apple")]
            let request = libc::c_ulong::from(libc::TIOCNOTTY);
            #[cfg(not(target_vendor = "apple"))]
            let request = libc::TIOCNOTTY;
            // SAFETY: `TIOCNOTTY` takes no argument and reads no memory. The descriptor
            // is open for the whole call.
            unsafe { libc::ioctl(terminal.as_raw_fd(), request) };
        });
    }

    fn state_directory(directory: &Path) -> PathBuf {
        directory.join(".state")
    }

    fn journal_paths(directory: &Path) -> Vec<PathBuf> {
        fs::read_dir(Self::state_directory(directory).join("secenv"))
            .map(|entries| entries.filter_map(|entry| Some(entry.ok()?.path())).collect())
            .unwrap_or_default()
    }

    /// The number of crash journals that runs in `directory` have left.
    fn journals(directory: &Path) -> usize {
        Self::journal_paths(directory).len()
    }

    fn run(directory: &Path, args: &[&str]) -> Output {
        Self::command(directory)
            .args(args)
            .output()
            .expect("failed to run secenv")
    }

    /// `secenv unlock` of the profile `local` in the config of `directory`.
    fn unlock(directory: &Path, args: &[&str]) -> Output {
        Self::command(directory)
            .args(["unlock", "--config", "secenv.conf", "--profile", "local"])
            .args(args)
            .output()
            .expect("failed to run secenv")
    }

    /// `secenv seal` for the profile `local` in the config of `directory`.
    fn seal(directory: &Path, args: &[&str]) -> Output {
        Self::command(directory)
            .args(["seal", "--config", "secenv.conf", "--profile", "local"])
            .args(args)
            .output()
            .expect("failed to run secenv")
    }

    fn password(directory: &Path, action: &str, input: &str) -> Output {
        use std::io::Write;
        let mut child = Self::command(directory)
            .args([
                "auth",
                "password",
                action,
                "--config",
                "secenv.conf",
                "--profile",
                "local",
                "--password-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.stdout.is_empty());
        for line in input.lines().filter(|line| !line.is_empty()) {
            assert!(!Self::stderr(&output).contains(line));
        }
        output
    }

    /// Poll until `done` holds. False when it still does not after ten seconds.
    fn eventually(mut done: impl FnMut() -> bool) -> bool {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(10) {
            if done() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        done()
    }

    fn write_config(directory: &Path, body: &str) -> PathBuf {
        let path = directory.join("secenv.conf");
        fs::write(&path, Self::dedent(body)).expect("write config");
        path
    }

    fn dedent(body: &str) -> String {
        let indent = body
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| line.len() - line.trim_start().len())
            .min()
            .unwrap_or(0);
        body.lines()
            .map(|line| {
                if line.len() >= indent {
                    &line[indent..]
                } else {
                    line.trim()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn stderr(output: &Output) -> String {
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    fn assert_success(output: &Output) {
        assert!(
            output.status.success(),
            "stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            Self::stderr(output)
        );
    }

    /// The run failed as secenv reports a failure of its own, and said `expected`.
    fn assert_refused(output: &Output, expected: &str) {
        let stderr = Self::stderr(output);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(expected), "expected {expected:?} in:\n{stderr}");
    }

    /// The names in `directory` that a run must not leave behind.
    fn leftovers(directory: &Path) -> Vec<String> {
        fs::read_dir(directory)
            .expect("read directory")
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| name.starts_with(".secenv-partial-"))
            .collect()
    }
}

#[test]
fn init_creates_a_config_and_refuses_to_clobber_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("secenv.conf");
    let created = Cli::run(directory.path(), &["init", "--path", path.to_str().unwrap()]);
    Cli::assert_success(&created);
    assert!(path.is_file());
    let original = fs::read(&path).unwrap();

    let refused = Cli::run(directory.path(), &["init", "--path", path.to_str().unwrap()]);
    Cli::assert_refused(&refused, "already exists");
    assert_eq!(fs::read(&path).unwrap(), original);

    fs::write(&path, "mine").unwrap();
    let forced = Cli::run(directory.path(), &["init", "--path", path.to_str().unwrap(), "--force"]);
    Cli::assert_success(&forced);
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn seal_and_unlock_round_trip_ssh_and_do_not_leak_the_key_to_the_child() {
    let directory = tempfile::tempdir().unwrap();
    let (public_key, private_key) = Keyring::generate_ed25519();
    let public_key = public_key.trim();

    let sealing = Cli::write_config(
        directory.path(),
        &format!(
            r#"
            version = "0.0.0"
            profiles.local.env.vars.TOKEN.sealed {{
              secret.ssh.literal.literal = "{public_key}"
              value = ""
            }}
            "#
        ),
    );
    let sealed = Cli::seal(directory.path(), &["--env-var", "TOKEN", "database-password"]);
    Cli::assert_success(&sealed);
    let marker = String::from_utf8(sealed.stdout).unwrap();
    let marker = marker.trim();
    assert!(marker.starts_with("ENC[SSH,"), "{marker}");
    assert!(!marker.contains("database-password"));
    assert_eq!(fs::read_to_string(&sealing).unwrap().matches("value = \"\"").count(), 1);

    // A value that is not sealed yet says what to do, and asks for no key.
    let not_yet = Cli::unlock(directory.path(), &[]);
    Cli::assert_refused(&not_yet, "not sealed yet");

    Cli::write_config(
        directory.path(),
        &format!(
            r#"
            version = "0.0.0"
            profiles.local.env.vars.TOKEN.sealed {{
              secret.ssh.env = "SECENV_CLI_SSH_KEY"
              value = "{marker}"
            }}
            profiles.local.env.vars.QUOTED.plain.literal = "it's $(id)"
            "#
        ),
    );
    let printed = Cli::command(directory.path())
        .args(["unlock", "--profile", "local"])
        .env("SECENV_CLI_SSH_KEY", &private_key)
        .output()
        .unwrap();
    Cli::assert_success(&printed);
    let stdout = String::from_utf8(printed.stdout).unwrap();
    assert!(stdout.contains("export 'TOKEN'='database-password'\n"), "{stdout}");
    assert!(stdout.contains("export 'QUOTED'='it'\\''s $(id)'\n"), "{stdout}");

    let child = Cli::command(directory.path())
        .args(["unlock", "--profile", "local", "--", "sh", "-c"])
        .arg("[ -z \"${SECENV_CLI_SSH_KEY+x}\" ] && printf %s \"$TOKEN\"")
        .env("SECENV_CLI_SSH_KEY", &private_key)
        .env_remove("TOKEN")
        .output()
        .unwrap();
    Cli::assert_success(&child);
    assert_eq!(String::from_utf8(child.stdout).unwrap(), "database-password");

    let missing = Cli::unlock(directory.path(), &[]);
    Cli::assert_refused(&missing, "Environment variable 'SECENV_CLI_SSH_KEY' is not set");
}

#[test]
fn public_key_can_seal_but_cannot_unlock() {
    let directory = tempfile::tempdir().unwrap();
    let (public_key, _) = Keyring::generate_ed25519();
    let public_key = public_key.trim();
    let config = |value: &str| {
        format!(
            r#"
            version = "0.0.0"
            profiles.local.env.vars.TOKEN.sealed {{
              secret.ssh.literal.literal = "{public_key}"
              value = "{value}"
            }}
            "#
        )
    };
    Cli::write_config(directory.path(), &config(""));
    let sealed = Cli::seal(directory.path(), &["--env-var", "TOKEN", "hidden"]);
    Cli::assert_success(&sealed);
    let marker = String::from_utf8_lossy(&sealed.stdout).trim().to_string();

    Cli::write_config(directory.path(), &config(&marker));
    let unlocked = Cli::unlock(directory.path(), &[]);
    Cli::assert_refused(&unlocked, "private key");
}

#[test]
fn passphrase_protected_key_fails_closed_without_a_terminal() {
    let directory = tempfile::tempdir().unwrap();
    let (public_key, private_key) = Keyring::generate_ed25519();
    let public_key = public_key.trim();
    let key = ssh_key::PrivateKey::from_openssh(private_key.as_bytes()).unwrap();
    let encrypted = key.encrypt(&mut rand::rngs::OsRng, "test-passphrase").unwrap();
    let encrypted = encrypted.to_openssh(ssh_key::LineEnding::LF).unwrap().to_string();
    let key_path = directory.path().join("encrypted_key");
    fs::write(&key_path, encrypted).unwrap();

    Cli::write_config(
        directory.path(),
        &format!(
            r#"
            version = "0.0.0"
            profiles.local.env.vars.TOKEN.sealed {{
              secret.ssh.literal.literal = "{public_key}"
              value = ""
            }}
            "#
        ),
    );
    let sealed = Cli::seal(directory.path(), &["--env-var", "TOKEN", "hidden"]);
    Cli::assert_success(&sealed);
    let marker = String::from_utf8_lossy(&sealed.stdout).trim().to_string();
    Cli::write_config(
        directory.path(),
        &format!(
            r#"
            version = "0.0.0"
            profiles.local.env.vars.TOKEN.sealed {{
              secret.ssh.file = "{}"
              value = "{marker}"
            }}
            "#,
            key_path.display()
        ),
    );

    let mut child = Cli::command(directory.path())
        .args(["unlock", "--profile", "local"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let status = loop {
        if started.elapsed() > Duration::from_secs(8) {
            let _ = child.kill();
            panic!("unlock hung while waiting for an SSH key passphrase");
        }
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        use std::io::Read;
        pipe.read_to_string(&mut stderr).unwrap();
    }
    assert!(!status.success(), "{stderr}");
    assert!(stderr.contains("passphrase") || stderr.contains("terminal"), "{stderr}");
}

#[test]
fn sealed_file_is_restored_after_success_and_failure() {
    let directory = tempfile::tempdir().unwrap();
    let (_, private_key) = Keyring::generate_ed25519();
    let key_path = directory.path().join("key");
    fs::write(&key_path, &private_key).unwrap();
    let document = directory.path().join("application.json");
    fs::write(&document, "{\n  \"password\": \"plaintext\"\n}\n").unwrap();
    Cli::write_config(
        directory.path(),
        &format!(
            r#"
            version = "0.0.0"
            profiles.local.sealed.files {{
              "./application.json" {{
                secret.ssh.file = "{}"
              }}
            }}
            profiles.empty.env.vars.APP.plain.literal = "demo"
            "#,
            key_path.display()
        ),
    );
    let sealed = Cli::seal(
        directory.path(),
        &["--for", "./application.json", "--path", "/password"],
    );
    Cli::assert_success(&sealed);
    let stored = fs::read_to_string(&document).unwrap();
    assert!(stored.contains("ENC[SSH,"), "{stored}");
    assert!(!stored.contains("plaintext"));
    assert_eq!(String::from_utf8_lossy(&sealed.stdout).trim(), {
        let value: serde_json::Value = serde_json::from_str(&stored).unwrap();
        value["password"].as_str().unwrap().to_string()
    });

    let opened = Cli::unlock(
        directory.path(),
        &["--", "sh", "-c", "grep -q plaintext ./application.json"],
    );
    Cli::assert_success(&opened);
    let restored = fs::read_to_string(&document).unwrap();
    assert_eq!(restored, stored);

    let failed = Cli::unlock(directory.path(), &["--", "false"]);
    assert_eq!(failed.status.code(), Some(1));
    assert_eq!(fs::read_to_string(&document).unwrap(), restored);

    // A document that is not configured, and a profile that has none.
    let unknown = Cli::seal(directory.path(), &["--for", "./other.json", "value"]);
    Cli::assert_refused(&unknown, "is not configured in the selected profile");
    let none = Cli::run(
        directory.path(),
        &["seal", "--profile", "empty", "--for", "./application.json", "value"],
    );
    Cli::assert_refused(&none, "has no sealed files");
    let plain = Cli::run(
        directory.path(),
        &["seal", "--profile", "empty", "--env-var", "APP", "value"],
    );
    Cli::assert_refused(&plain, "is not configured as a sealed value");
    assert!(Cli::leftovers(directory.path()).is_empty());
}

#[test]
fn password_protected_ssh_requires_both_secrets_even_after_config_edits() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let (public, private) = Keyring::generate_ed25519();
    let verifier = PasswordVerifier::generate("profile-secret").unwrap();
    let configure = |key: &str, password: Option<&PasswordVerifier>, marker: &str| {
        let mut profile = serde_json::json!({"env":{"vars":{"TOKEN":{"sealed":{
            "secret":{"ssh":{"literal":{"literal":key}}}, "value":marker
        }}}}});
        if let Some(password) = password {
            profile["auth"] = serde_json::json!({"password": password.as_str()});
        }
        Cli::write_config(
            dir,
            &serde_json::json!({"version":"0.0.0", "profiles":{"local":profile}}).to_string(),
        );
    };
    let authenticate = ["--password", "profile-secret"];
    configure(&public, Some(&verifier), "");
    let seal = |args: &[&str]| {
        let mut command = vec!["--env-var", "TOKEN", "sensitive-token"];
        command.extend_from_slice(args);
        Cli::seal(dir, &command)
    };
    for (args, message) in [(&[][..], "Pass --password"), (&["--password", "wrong"][..], "rejected")] {
        let refused = seal(args);
        Cli::assert_refused(&refused, message);
        assert!(refused.stdout.is_empty());
    }
    let sealed = seal(&authenticate);
    Cli::assert_success(&sealed);
    let marker = String::from_utf8(sealed.stdout).unwrap();
    let marker = marker.trim();
    assert!(marker.starts_with("ENC[PASSWORD.V1,"));
    let refuse = |args: &[&str], message: &str| {
        let output = Cli::unlock(dir, args);
        Cli::assert_refused(&output, message);
        assert!(output.stdout.is_empty());
        for sensitive in ["profile-secret", "sensitive-token", marker, verifier.as_str(), &private] {
            assert!(!Cli::stderr(&output).contains(sensitive));
        }
    };
    configure(&public, Some(&verifier), marker);
    refuse(&authenticate, "private key");
    configure(&private, Some(&verifier), marker);
    refuse(&[], "Pass --password");
    refuse(&["--password", "wrong"], "rejected");
    configure(&private, None, marker);
    refuse(&[], "requires auth.password");
    let replacement = PasswordVerifier::generate("replacement").unwrap();
    configure(&private, Some(&replacement), marker);
    refuse(&["--password", "replacement"], "authenticate sealed value");

    // The verifier salt is independent of the encryption key.
    let fresh = PasswordVerifier::generate("profile-secret").unwrap();
    configure(&private, Some(&fresh), marker);
    let unlocked = Cli::unlock(dir, &authenticate);
    Cli::assert_success(&unlocked);
    assert_eq!(unlocked.stdout, b"export 'TOKEN'='sensitive-token'\n");
}

#[test]
fn legacy_variable_requires_explicit_migration_with_the_original_key() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let configure = |marker: &str, key: &str, auth: &str| {
        Cli::write_config(
            dir,
            &format!(
                r#"
            version = "0.0.0"
            profiles.local {{
              {auth}
              env.vars.TOKEN.sealed {{
                secret.argon2id.xchacha20.poly1305.literal.literal = "{key}"
                value = "{marker}"
              }}
            }}
        "#
            ),
        )
    };
    configure("", "original", "");
    let sealed = Cli::seal(dir, &["--env-var", "TOKEN", "sensitive"]);
    Cli::assert_success(&sealed);
    let marker = String::from_utf8(sealed.stdout).unwrap();
    let marker = marker.trim();
    configure(marker, "original", "");
    Cli::assert_success(&Cli::unlock(dir, &[]));
    Cli::assert_refused(
        &Cli::seal(dir, &["--wrap", "--env-var", "TOKEN"]),
        "requires auth.password",
    );
    let verifier = PasswordVerifier::generate("outer").unwrap();
    let auth = format!("auth.password = \"{}\"", verifier.as_str());
    let wrap = || Cli::seal(dir, &["--wrap", "--password", "outer", "--env-var", "TOKEN"]);
    configure(marker, "wrong", &auth);
    let refused = wrap();
    Cli::assert_refused(&refused, "verify original");
    assert!(refused.stdout.is_empty());
    let config = configure(marker, "original", &auth);
    let original = fs::read(&config).unwrap();
    let unlock = || Cli::unlock(dir, &["--password", "outer"]);
    let refused = unlock();
    Cli::assert_refused(&refused, "seal --wrap");
    assert!(refused.stdout.is_empty());
    let wrapped = wrap();
    Cli::assert_success(&wrapped);
    assert_eq!(fs::read(config).unwrap(), original);
    let protected = String::from_utf8(wrapped.stdout).unwrap();
    assert!(protected.starts_with("ENC[PASSWORD.V1,"));
    configure(protected.trim(), "original", &auth);
    Cli::assert_refused(&wrap(), "already has profile password protection");
    let result = unlock();
    Cli::assert_success(&result);
    assert_eq!(result.stdout, b"export 'TOKEN'='sensitive'\n");
}

#[cfg(unix)]
#[test]
fn password_protected_documents_migrate_fail_closed_and_restore_the_exact_ciphertext() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let in_place = dir.join("app.json");
    let template = dir.join("template.json");
    let output = dir.join("output.json");
    fs::write(&in_place, r#"{"value":"app-secret"}"#).unwrap();
    fs::write(&template, "{}").unwrap();
    let configure = |auth: &str| {
        Cli::write_config(
            dir,
            &format!(
                r#"
            version = "0.0.0"
            profiles.local {{
              {auth}
              sealed.files {{
                "app.json" {{ secret.argon2id.xchacha20.poly1305.literal.literal = "first" }}
              }}
              sealed.templates {{
                "output.json" {{
                  source = "template.json"
                  secret.argon2id.xchacha20.poly1305.literal.literal = "second"
                }}
              }}
            }}
        "#
            ),
        );
    };
    configure("");
    let legacy = Cli::seal(dir, &["--for", "output.json", "template-secret"]);
    Cli::assert_success(&legacy);
    let legacy = String::from_utf8(legacy.stdout).unwrap();
    let verifier = PasswordVerifier::generate("profile").unwrap();
    configure(&format!("auth.password = \"{}\"", verifier.as_str()));
    let in_place_sealed = Cli::seal(dir, &["--for", "app.json", "--path", "/value", "--password", "profile"]);
    Cli::assert_success(&in_place_sealed);
    let original = fs::read_to_string(&in_place).unwrap();
    assert!(original.contains("ENC[PASSWORD.V1,"));
    assert!(!original.contains("app-secret"));
    let fresh = Cli::seal(dir, &["--for", "output.json", "other-secret", "--password", "profile"]);
    Cli::assert_success(&fresh);
    let fresh = String::from_utf8(fresh.stdout).unwrap();
    assert!(fresh.starts_with("ENC[PASSWORD.V1,"));
    let mixed = serde_json::json!({"items":[fresh.trim(), legacy.trim()]}).to_string();
    fs::write(&template, &mixed).unwrap();
    let no_output = || {
        assert_eq!(fs::read_to_string(&in_place).unwrap(), original);
        assert!(!output.exists());
        assert!(!dir.join("ran").exists());
        assert_eq!(Cli::journals(dir), 0);
        assert!(Cli::leftovers(dir).is_empty());
    };
    let fail = || Cli::unlock(dir, &["--password", "profile", "--", "sh", "-c", "touch ran"]);
    let refused = fail();
    Cli::assert_refused(&refused, "seal --wrap");
    assert!(refused.stdout.is_empty());
    no_output();
    let wrap = |password: &str| {
        Cli::seal(
            dir,
            &[
                "--wrap",
                "--for",
                "output.json",
                "--path",
                "/items/1",
                "--password",
                password,
            ],
        )
    };
    Cli::assert_refused(&wrap("wrong"), "rejected");
    assert_eq!(fs::read_to_string(&template).unwrap(), mixed);
    let migrated = wrap("profile");
    Cli::assert_success(&migrated);
    let stored = fs::read_to_string(&template).unwrap();
    assert_eq!(stored.matches("ENC[PASSWORD.V1,").count(), 2);
    assert!(!stored.contains("template-secret"));
    assert!(!stored.contains(legacy.trim()));
    let run = Cli::unlock(
        dir,
        &[
            "--password",
            "profile",
            "--",
            "sh",
            "-c",
            "grep -q app-secret app.json && grep -q template-secret output.json && grep -q other-secret output.json",
        ],
    );
    Cli::assert_success(&run);
    no_output();
    assert_eq!(fs::read_to_string(&template).unwrap(), stored);
    // Corrupt the last envelope's tag. No earlier output or child may survive.
    let end = stored.rfind("]\"").unwrap();
    let mut modified = stored.into_bytes();
    let tag = &mut modified[end - 5];
    *tag = if *tag == b'A' { b'B' } else { b'A' };
    fs::write(&template, &modified).unwrap();
    Cli::assert_refused(&fail(), "authenticate sealed value");
    assert_eq!(fs::read(&template).unwrap(), modified);
    no_output();
}

#[test]
fn password_set_rotate_and_unset_preserve_entry_encryption_and_other_profiles() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let (public, private) = Keyring::generate_ed25519();
    fs::write(dir.join("key"), &public).unwrap();
    let config = Cli::write_config(
        dir,
        r#"
        version = "0.0.0"
        profiles.local.env.vars.TOKEN.sealed { secret.ssh.file = "key", value = "" }
    "#,
    );
    let sealed = Cli::seal(dir, &["--env-var", "TOKEN", "application-secret"]);
    Cli::assert_success(&sealed);
    let marker = String::from_utf8(sealed.stdout).unwrap();
    let marker = marker.trim();
    let variable = serde_json::json!({"sealed":{"secret":{"ssh":{"file":"key"}}, "value":marker}});
    let other = serde_json::json!({"env":{"vars":{"TOKEN":variable}}});
    let original = serde_json::json!({"version":"0.0.0", "profiles":{
        "local":{"env":{"vars":{"TOKEN":variable, "EMPTY":{"sealed":{"secret":{"ssh":{"file":"key"}},"value":""}}}}},
        "other":other
    }});
    fs::write(&config, original.to_string()).unwrap();
    fs::remove_file(dir.join("key")).unwrap();
    let read = || serde_json::from_slice::<serde_json::Value>(&fs::read(&config).unwrap()).unwrap();
    let token = "/profiles/local/env/vars/TOKEN/sealed/value";
    let verifier = "/profiles/local/auth/password";
    Cli::assert_success(&Cli::password(dir, "set", "first-profile-pass\n"));
    let first = read();
    assert_eq!(first["profiles"]["other"], other);
    assert!(first
        .pointer(token)
        .unwrap()
        .as_str()
        .unwrap()
        .starts_with("ENC[PASSWORD.V1,"));
    assert_eq!(
        first["profiles"]["local"]["env"]["vars"]["EMPTY"]["sealed"]["value"],
        ""
    );
    assert!(first
        .pointer(verifier)
        .unwrap()
        .as_str()
        .unwrap()
        .starts_with("$argon2id$"));
    assert!(!first.to_string().contains("first-profile-pass"));
    for (action, input) in [
        ("set", "wrong-profile-pass\nnew-profile-pass"),
        ("unset", "wrong-profile-pass"),
        ("set", "first-profile-pass\n"),
    ] {
        assert!(!Cli::password(dir, action, input).status.success());
        assert_eq!(read(), first);
    }
    Cli::assert_success(&Cli::password(dir, "set", "first-profile-pass\nsecond-profile-pass\n"));
    let mut second = read();
    assert_ne!(second.pointer(verifier), first.pointer(verifier));
    assert_ne!(second.pointer(token), first.pointer(token));
    second["profiles"]["local"]["env"]["vars"]
        .as_object_mut()
        .unwrap()
        .remove("EMPTY");
    fs::write(&config, second.to_string()).unwrap();
    fs::write(dir.join("key"), private).unwrap();
    Cli::assert_refused(&Cli::unlock(dir, &["--password", "first-profile-pass"]), "rejected");
    let output = Cli::unlock(dir, &["--password", "second-profile-pass"]);
    Cli::assert_success(&output);
    assert_eq!(output.stdout, b"export 'TOKEN'='application-secret'\n");
    Cli::assert_success(&Cli::password(dir, "unset", "second-profile-pass"));
    let final_config = read();
    assert!(final_config.pointer(verifier).is_none());
    assert_eq!(final_config.pointer(token), original.pointer(token));
    assert_eq!(final_config["profiles"]["other"], other);
    Cli::assert_success(&Cli::unlock(dir, &[]));
    assert_eq!(Cli::journals(dir), 0);
}

#[test]
fn password_change_rewrites_hocon_files_and_template_sources_as_one_batch() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let config = Cli::write_config(
        dir,
        r#"
        version = "0.0.0"
        helper = "retain-me"
        profiles.local {
          # keep this comment and the substitution
          auth.system = false
          env.vars.APP.plain.literal = ${helper}
          env.vars.TOKEN.sealed { secret.argon2id.xchacha20.poly1305.literal.literal = "entry-key", value = "" }
          sealed.files { "app.conf" { secret.argon2id.xchacha20.poly1305.literal.literal = "entry-key" } }
          sealed.templates { "out.json" { source = "template.json", secret.argon2id.xchacha20.poly1305.literal.literal = "entry-key" } }
        }
    "#,
    );
    let sealed = Cli::seal(dir, &["--env-var", "TOKEN", "synthetic-value"]);
    Cli::assert_success(&sealed);
    let marker = String::from_utf8(sealed.stdout).unwrap();
    let marker = marker.trim();
    let original = fs::read_to_string(&config)
        .unwrap()
        .replace("value = \"\"", &format!("value = \"{marker}\""));
    fs::write(&config, &original).unwrap();
    let file = dir.join("app.conf");
    let template = dir.join("template.json");
    let app = format!("# comment\npassword = \"{marker}\"\n");
    let source = format!(r#"{{"a":["{marker}",{{"k":"{marker}"}}]}}"#);
    fs::write(&file, &app).unwrap();
    fs::write(&template, r#"{"a":"ENC[SSH,YWJj]"}"#).unwrap();
    let failed = Cli::password(dir, "set", "new-profile-pass");
    Cli::assert_refused(&failed, "configured for ARGON2ID");
    assert_eq!(fs::read_to_string(&config).unwrap(), original);
    assert_eq!(fs::read_to_string(&file).unwrap(), app);
    fs::write(&template, &source).unwrap();
    Cli::assert_success(&Cli::password(dir, "set", "new-profile-pass"));
    let protected = fs::read_to_string(&config).unwrap();
    assert!(protected.contains("# keep this comment"));
    assert!(protected.contains("${helper}"));
    assert!(protected.contains("ENC[PASSWORD.V1,"));
    assert!(fs::read_to_string(&file).unwrap().contains("ENC[PASSWORD.V1,"));
    assert_eq!(
        fs::read_to_string(&template)
            .unwrap()
            .matches("ENC[PASSWORD.V1,")
            .count(),
        2
    );
    assert!(!dir.join("out.json").exists());
    Cli::assert_success(&Cli::password(dir, "set", "new-profile-pass\nnext-profile-pass"));
    let run = Cli::unlock(dir, &["--password", "next-profile-pass", "--", "sh", "-c",
        "test \"$APP\" = retain-me && test \"$TOKEN\" = synthetic-value && grep -q synthetic-value app.conf && grep -q synthetic-value out.json"]);
    Cli::assert_success(&run);
    Cli::assert_success(&Cli::password(dir, "unset", "next-profile-pass"));
    assert_eq!(fs::read_to_string(&file).unwrap(), app);
    assert_eq!(fs::read_to_string(&template).unwrap(), source);
    let restored = fs::read_to_string(&config).unwrap();
    assert!(restored.contains(marker));
    assert!(restored.contains("auth.system = false"));
    assert!(!restored.contains("$argon2id$"));
    assert!(!dir.join("out.json").exists());
    assert!(Cli::leftovers(dir).is_empty());
    assert_eq!(Cli::journals(dir), 0);
}

#[test]
fn password_change_refuses_aliased_fields_and_a_tampered_outer_layer() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let config = Cli::write_config(
        dir,
        r#"
        version = "0.0.0"
        profiles.local.env.vars.TOKEN.sealed { secret.ssh.env = "KEY", value = "ENC[SSH,YWJj]" }
        profiles.other.env.vars.TOKEN.sealed = ${profiles.local.env.vars.TOKEN.sealed}
    "#,
    );
    let original = fs::read_to_string(&config).unwrap();
    Cli::assert_refused(
        &Cli::password(dir, "set", "profile-credential"),
        "other settings or profiles",
    );
    assert_eq!(fs::read_to_string(&config).unwrap(), original);
    fs::write(&config, original.split("profiles.other").next().unwrap()).unwrap();
    Cli::assert_success(&Cli::password(dir, "set", "profile-credential"));
    let mut damaged = fs::read(&config).unwrap();
    let index = damaged.iter().position(|&c| c == b']').unwrap() - 5;
    damaged[index] = if damaged[index] == b'A' { b'B' } else { b'A' };
    fs::write(&config, &damaged).unwrap();
    Cli::assert_refused(
        &Cli::password(dir, "unset", "profile-credential"),
        "authenticate sealed value",
    );
    assert_eq!(fs::read(&config).unwrap(), damaged);
    assert_eq!(Cli::journals(dir), 0);
}

#[test]
fn password_change_refuses_shared_sources_and_invalid_password_input() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let config = Cli::write_config(
        dir,
        r#"
        version="0.0.0"
        profiles.local.sealed.files { "source" { secret.ssh.env="KEY" } }
        profiles.other.sealed.templates { "result" { source="./source", secret.ssh.env="OTHER" } }
    "#,
    );
    let original = fs::read(&config).unwrap();
    fs::write(dir.join("source"), "{}").unwrap();
    for input in ["", "\n", "pass-one\npass-two\n"] {
        assert!(!Cli::password(dir, "set", input).status.success());
    }
    Cli::assert_refused(
        &Cli::password(dir, "set", "new-profile-pass"),
        "shared by another profile",
    );
    Cli::assert_refused(&Cli::password(dir, "unset", ""), "no password to unset");
    assert_eq!(fs::read(&config).unwrap(), original);
    assert_eq!(Cli::journals(dir), 0);
}

#[test]
fn profile_password_gates_unlock_and_a_missing_profile_is_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let verifier = PasswordVerifier::generate("profile-secret").unwrap();
    // JSON avoids HOCON treating the leading `$` in the PHC string as a
    // substitution.
    let config = directory.path().join("secenv.conf");
    fs::write(
        &config,
        serde_json::json!({
            "version": "0.0.0",
            "profiles": {
                "local": {
                    "auth": { "password": verifier.as_str() },
                    "env": { "vars": { "APP": { "plain": { "literal": "demo" } } } }
                },
                "open": {
                    "env": { "vars": { "APP": { "plain": { "literal": "demo" } } } }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    // Nobody can be asked, so a missing password fails and does not wait.
    let missing_password = Cli::unlock(directory.path(), &[]);
    Cli::assert_refused(&missing_password, "Pass --password");

    let wrong = Cli::unlock(directory.path(), &["--password", "nope"]);
    Cli::assert_refused(&wrong, "rejected");
    assert!(wrong.stdout.is_empty(), "a rejected unlock printed something");

    let accepted = Cli::unlock(directory.path(), &["--password", "profile-secret"]);
    Cli::assert_success(&accepted);
    assert!(String::from_utf8(accepted.stdout)
        .unwrap()
        .contains("export 'APP'='demo'\n"));

    let unknown = Cli::run(
        directory.path(),
        &["unlock", "--profile", "missing", "--password", "profile-secret"],
    );
    Cli::assert_refused(&unknown, "not found");

    // A password for a profile that asks for none is a mistake, and is not ignored.
    let unasked = Cli::run(directory.path(), &["unlock", "--profile", "open", "--password", "x"]);
    Cli::assert_refused(&unasked, "does not require a password");

    let verifier = Cli::run(directory.path(), &["auth", "password"]);
    assert!(!verifier.status.success());
    assert!(verifier.stdout.is_empty());
}

#[test]
fn rejects_a_sealed_path_outside_the_project_and_a_symlink() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    let outside = directory.path().join("outside.json");
    fs::write(&outside, "{}\n").unwrap();
    Cli::write_config(
        &project,
        &format!(
            r#"
            version = "0.0.0"
            profiles.local.sealed.files {{
              "{}" {{
                secret.ssh.literal.literal = "ssh-ed25519 AAAA comment"
              }}
            }}
            "#,
            outside.display()
        ),
    );
    let escaped = Cli::unlock(&project, &["--", "true"]);
    Cli::assert_refused(&escaped, "escapes");

    let real = project.join("real.json");
    fs::write(&real, "{}\n").unwrap();
    let link = project.join("link.json");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    Cli::write_config(
        &project,
        r#"
        version = "0.0.0"
        profiles.local.sealed.files {
          "./link.json" {
            secret.ssh.literal.literal = "ssh-ed25519 AAAA comment"
          }
        }
        "#,
    );
    let rejected = Cli::unlock(&project, &["--", "true"]);
    Cli::assert_refused(&rejected, "symbolic link");
}

#[test]
fn temporary_file_is_private_and_removed_after_the_command() {
    let directory = tempfile::tempdir().unwrap();
    Cli::write_config(
        directory.path(),
        r#"
        version = "0.0.0"
        profiles.local.files {
          "./secret.txt" {
            plain.literal = "hidden"
          }
          "./made/by/secenv/nested.txt" {
            plain.base64 = "bmVzdGVk"
          }
        }
        "#,
    );
    // `ls -l` prints the mode the same way everywhere. `stat` does not.
    let script =
        "[ \"$(ls -l ./secret.txt | cut -c1-10)\" = '-rw-------' ] && grep -q hidden ./secret.txt && [ \"$(cat \
                  made/by/secenv/nested.txt)\" = nested ] && [ \"$(ls -ld made | cut -c1-10)\" = 'drwx------' ]";
    let output = Cli::unlock(directory.path(), &["--", "sh", "-c", script]);
    Cli::assert_success(&output);
    assert!(!directory.path().join("secret.txt").exists());
    assert!(
        !directory.path().join("made").exists(),
        "a directory made for a file was left"
    );
    assert_eq!(Cli::journals(directory.path()), 0);

    // Printing would leave the file with nobody to take it away again.
    let printed = Cli::unlock(directory.path(), &[]);
    Cli::assert_refused(&printed, "Pass a command");
    assert!(printed.stdout.is_empty());
    assert!(!directory.path().join("secret.txt").exists());

    // The file is there for the command only: not for one that could not be started.
    let missing = Cli::unlock(directory.path(), &["--", "secenv-test-no-such-program"]);
    Cli::assert_refused(&missing, "Failed to execute command: secenv-test-no-such-program");
    assert!(!directory.path().join("secret.txt").exists());
    assert_eq!(Cli::journals(directory.path()), 0);

    // An existing file is kept, unless --force says to put it aside for the run.
    fs::write(directory.path().join("secret.txt"), "mine").unwrap();
    let refused = Cli::unlock(directory.path(), &["--", "true"]);
    Cli::assert_refused(&refused, "already exists. Use --force");
    let forced = Cli::unlock(
        directory.path(),
        &["--force", "--", "grep", "-q", "hidden", "secret.txt"],
    );
    Cli::assert_success(&forced);
    assert_eq!(fs::read_to_string(directory.path().join("secret.txt")).unwrap(), "mine");
    assert!(Cli::leftovers(directory.path()).is_empty());
}

#[test]
fn a_template_is_rendered_to_its_output_and_the_output_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let template = directory.path().join("credentials.json.sealed");
    fs::write(&template, "{\n  \"token\": \"plaintext\"\n}\n").unwrap();
    Cli::write_config(
        directory.path(),
        r#"
        version = "0.0.0"
        profiles.local.sealed.templates {
          "./credentials.json" {
            source = "./credentials.json.sealed"
            secret.argon2id.xchacha20.poly1305.literal.literal = "local-passphrase"
          }
        }
        "#,
    );
    // A template is named by its output, and the source is what is rewritten.
    let sealed = Cli::seal(directory.path(), &["--for", "./credentials.json", "--path", "/token"]);
    Cli::assert_success(&sealed);
    let stored = fs::read_to_string(&template).unwrap();
    assert!(
        stored.contains("ENC[ARGON2ID.XCHACHA20.POLY1305,") && !stored.contains("plaintext"),
        "{stored}"
    );
    assert!(!directory.path().join("credentials.json").exists());

    let script = "grep -q plaintext credentials.json && ! grep -q plaintext credentials.json.sealed";
    let opened = Cli::unlock(directory.path(), &["--", "sh", "-c", script]);
    Cli::assert_success(&opened);
    assert!(!directory.path().join("credentials.json").exists());
    assert_eq!(fs::read_to_string(&template).unwrap(), stored);
    assert_eq!(Cli::journals(directory.path()), 0);
}

/// The host environment reaches the command through the policy of the profile,
/// and a variable that holds key material never does.
#[test]
fn the_command_gets_the_allowed_host_variables_and_no_secret_source() {
    let directory = tempfile::tempdir().unwrap();
    let config = |environment: &str| {
        format!(
            r#"
            version = "0.0.0"
            profiles.local.env {{
              {environment}
              vars.APP.plain.literal = "demo"
            }}
            profiles.other.env.vars.TOKEN.secure {{
              secret.ssh.env = "SECENV_CLI_OTHER_PROFILE_KEY"
              value.literal = "encrypted"
            }}
            "#
        )
    };
    let script = "printf '%s|%s|%s|%s' \"${SECENV_CLI_KEPT-unset}\" \"${SECENV_CLI_DROPPED-unset}\" \
                  \"${SECENV_CLI_OTHER_PROFILE_KEY-unset}\" \"$APP\"";
    let unlock = || {
        let output = Cli::command(directory.path())
            .args(["unlock", "--profile", "local", "--", "sh", "-c", script])
            .env("SECENV_CLI_KEPT", "kept")
            .env("SECENV_CLI_DROPPED", "dropped")
            .env("SECENV_CLI_OTHER_PROFILE_KEY", "key-material")
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            Cli::stderr(&output),
        )
    };

    Cli::write_config(directory.path(), &config(""));
    assert_eq!(unlock(), (Some(0), "unset|unset|unset|demo".to_string(), String::new()));

    Cli::write_config(
        directory.path(),
        &config("keep = [\"SECENV_CLI_KEPT|SECENV_CLI_UNUSED\"]"),
    );
    assert_eq!(unlock(), (Some(0), "kept|unset|unset|demo".to_string(), String::new()));

    // The key of a profile that is not selected is as secret as the one of this profile.
    Cli::write_config(directory.path(), &config("inherit = true"));
    assert_eq!(
        unlock(),
        (Some(0), "kept|dropped|unset|demo".to_string(), String::new())
    );

    // Both keys together used to pass the whole environment while they looked like a filter.
    Cli::write_config(
        directory.path(),
        &config("inherit = true\nkeep = [\"^SECENV_CLI_KEPT$\"]"),
    );
    let (code, stdout, stderr) = unlock();
    assert_eq!((code, stdout.as_str()), (Some(1), ""), "{stderr}");
    assert!(
        stderr.contains("profiles.local.env: `inherit = true` passes every host variable"),
        "{stderr}"
    );
}

/// Stand-ins for the cloud CLIs. Each one notes how it was called, and answers
/// like the real one. No test reaches a real provider.
#[cfg(unix)]
struct Providers {
    directory: tempfile::TempDir,
}

#[cfg(unix)]
impl Providers {
    const AWS: &'static str = r#"#!/bin/sh
{
  printf 'args:'; for argument in "$@"; do printf ' [%s]' "$argument"; done; printf '\n'
} >> "$(dirname "$0")/aws.calls"
printf '"secret-from-aws"\n'
"#;
    /// `c2VjcmV0LWZyb20tZ2Nw` is base64 of `secret-from-gcp`.
    const GCLOUD: &'static str = r#"#!/bin/sh
{
  printf 'args:'; for argument in "$@"; do printf ' [%s]' "$argument"; done; printf '\n'
  printf 'logging:%s\n' "${CLOUDSDK_CORE_DISABLE_FILE_LOGGING-unset}"
  printf 'source:%s\n' "${SECENV_CLI_OTHER_PROFILE_KEY-unset}"
  printf 'kept:%s\n' "${SECENV_CLI_KEPT-unset}"
  printf 'dropped:%s\n' "${SECENV_CLI_DROPPED-unset}"
  printf 'path:%s\n' "$PATH"
} >> "$(dirname "$0")/gcloud.calls"
case "$*" in
  *denied*) echo "ERROR: (gcloud.secrets.versions.access) PERMISSION_DENIED" >&2; exit 1 ;;
esac
printf 'c2VjcmV0LWZyb20tZ2Nw\n'
"#;

    /// The directory is beside the test binary. secenv runs no provider from
    /// below a directory that everybody can write to, and on Linux the system's
    /// temporary directory is one.
    fn install() -> Self {
        use std::os::unix::fs::PermissionsExt;

        let beside = Cli::binary();
        let directory = tempfile::tempdir_in(beside.parent().expect("target directory")).unwrap();
        for (name, script) in [("gcloud", Self::GCLOUD), ("aws", Self::AWS)] {
            let path = directory.path().join(name);
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { directory }
    }

    /// The stand-ins first, then the system directories. Fail before spawning
    /// secenv if lookup would fall through to a real CLI.
    fn search_path(&self) -> String {
        let search = format!("{}:/usr/bin:/bin", self.directory.path().display());
        for name in ["aws", "gcloud"] {
            crate::provider::Command::assert_stand_in(name, search.as_ref(), self.directory.path());
        }
        search
    }

    fn unlock(&self, directory: &Path, profile: &str) -> Output {
        Cli::command(directory)
            .args(["unlock", "--profile", profile])
            .env("PATH", self.search_path())
            .env("SECENV_CLI_KEPT", "kept")
            .env("SECENV_CLI_DROPPED", "dropped")
            .env("SECENV_CLI_OTHER_PROFILE_KEY", "key-material")
            .output()
            .expect("failed to run secenv")
    }

    fn calls(&self, name: &str) -> String {
        fs::read_to_string(self.directory.path().join(format!("{name}.calls"))).unwrap_or_default()
    }
}

/// A value in a cloud store is fetched through the vendor's CLI. The CLI gets
/// the environment that the policy of the profile allows, no key material, and
/// for gcloud the switch that keeps the answer out of its log file.
#[cfg(unix)]
#[test]
fn a_cloud_value_is_fetched_through_the_provider_cli() {
    let directory = tempfile::tempdir().unwrap();
    let providers = Providers::install();
    Cli::write_config(
        directory.path(),
        r#"
        version = "0.0.0"
        profiles.local.env {
          keep = ["SECENV_CLI_KEPT"]
          vars.FROM_GCP.gcs.secret = "projects/demo/secrets/token/versions/7"
          vars.FROM_AWS.aws { secret = "app/token", region = "eu-west-1", version = "AWSPREVIOUS" }
        }
        profiles.other.env.vars.TOKEN.secure {
          secret.ssh.env = "SECENV_CLI_OTHER_PROFILE_KEY"
          value.literal = "encrypted"
        }
        "#,
    );
    let unlocked = providers.unlock(directory.path(), "local");
    Cli::assert_success(&unlocked);
    let stdout = String::from_utf8(unlocked.stdout).unwrap();
    assert!(stdout.contains("export 'FROM_GCP'='secret-from-gcp'\n"), "{stdout}");
    assert!(stdout.contains("export 'FROM_AWS'='secret-from-aws'\n"), "{stdout}");

    let gcloud = providers.calls("gcloud");
    let expected = "args: [secrets] [versions] [access] [7] [--quiet] [--format=get(payload.data)] [--secret] [token] \
                    [--project] [demo]\n";
    assert!(gcloud.starts_with(expected), "{gcloud}");
    assert!(gcloud.contains("logging:1\n"), "gcloud would log the secret:\n{gcloud}");
    assert!(
        gcloud.contains("source:unset\n"),
        "key material reached the provider:\n{gcloud}"
    );
    assert!(gcloud.contains("kept:kept\ndropped:unset\n"), "{gcloud}");
    let own = format!("path:{}:", providers.directory.path().canonicalize().unwrap().display());
    assert!(gcloud.contains(&own), "{gcloud}");
    assert_eq!(
        providers.calls("aws"),
        "args: [secretsmanager] [get-secret-value] [--secret-id] [app/token] [--query] [SecretString] [--output] [json] \
         [--version-stage] [AWSPREVIOUS] [--region] [eu-west-1]\n"
    );
}

#[cfg(unix)]
#[test]
fn a_provider_that_fails_ends_the_unlock_before_rendering() {
    let directory = tempfile::tempdir().unwrap();
    let providers = Providers::install();
    Cli::write_config(
        directory.path(),
        r#"
        version = "0.0.0"
        profiles.local.env.vars.TOKEN.gcs.secret = "projects/demo/secrets/denied"
        profiles.files.files {
          "./secret.txt" {
            gcs.secret = "projects/demo/secrets/denied"
          }
        }
        "#,
    );
    let failed = providers.unlock(directory.path(), "local");
    Cli::assert_refused(
        &failed,
        "gcloud failed: ERROR: (gcloud.secrets.versions.access) PERMISSION_DENIED",
    );
    assert!(failed.stdout.is_empty());
    assert!(Cli::stderr(&failed).contains("Failed to resolve environment variable 'TOKEN'"));

    // The content of a file is fetched before anything is written.
    let rendered = Cli::command(directory.path())
        .args(["unlock", "--profile", "files", "--", "true"])
        .env("PATH", providers.search_path())
        .output()
        .unwrap();
    Cli::assert_refused(&rendered, "gcloud failed");
    assert!(!directory.path().join("secret.txt").exists());
    assert_eq!(Cli::journals(directory.path()), 0);
}

/// A config that secenv cannot act on is refused as a whole, before a gate, a
/// provider, or a prompt.
#[test]
fn a_config_with_a_mistake_is_refused_and_the_error_says_where() {
    let directory = tempfile::tempdir().unwrap();
    for (body, expected) in [
        (
            "profiles.local.env.vars.TOKEN.plian.literal = \"hunter2-the-secret\"",
            "profiles.local.env.vars.TOKEN: unknown variant `plian`",
        ),
        (
            "profiles.local.env.vars.TOKEN = \"hunter2-the-secret\"",
            "profiles.local.env.vars.TOKEN: expected an object with one of",
        ),
        (
            "profiles.local.env.vars.A.plain.literal = \"x\"\nprofiles.other.auth.sytem = true",
            "profiles.other.auth.sytem: unknown field",
        ),
        (
            "profiles.local.env.vars.A.plain.literal = \"x\"\nenv.keep = [\"hunter2-the-secret\"]",
            "`env` has no effect at the top level",
        ),
    ] {
        Cli::write_config(directory.path(), &format!("version = \"0.0.0\"\n{body}"));
        let refused = Cli::unlock(directory.path(), &["--", "true"]);
        Cli::assert_refused(&refused, expected);
        let stderr = Cli::stderr(&refused);
        assert!(stderr.contains("Invalid config file"), "{stderr}");
        assert!(
            !stderr.contains("hunter2"),
            "the error repeats a value of the config:\n{stderr}"
        );
    }
}

/// Arguments that mean nothing together are a usage error, with the exit code
/// of one.
#[test]
fn arguments_that_do_not_fit_together_are_a_usage_error() {
    let directory = tempfile::tempdir().unwrap();
    Cli::write_config(
        directory.path(),
        "version = \"0.0.0\"\nprofiles.local.env.vars.APP.plain.literal = \"demo\"",
    );
    for arguments in [
        &[][..],
        &["unlock", "--force"],
        &["unlock", "--timeout", "5"],
        &["unlock", "--timeout", "0", "--", "true"],
        &["seal", "value"],
        &["seal", "--env-var", "APP", "--path", "/a"],
        &["seal", "--env-var", "1INVALID", "value"],
        &["seal", "--for", "file.json", "--path", "/a~2b"],
        &["man", "--out", "manual", "--format", "html"],
        &["auth"],
    ] {
        let output = Cli::run(directory.path(), arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}: {}", Cli::stderr(&output));
    }
    assert!(!directory.path().join("manual").exists());
}

/// A profile with one generated file and one in-place sealed file, and a command
/// that stays alive until it is asked to stop.
#[cfg(unix)]
struct LongRun {
    directory: tempfile::TempDir,
    sealed: String,
    secenv: std::process::Child,
    /// Gets a message once secenv and the command have closed their output.
    output_closed: std::sync::mpsc::Receiver<()>,
}

#[cfg(unix)]
impl LongRun {
    /// A command that notes when it is asked to stop, and then exits. Its `sleep`
    /// stays behind in the process group.
    ///
    /// The notes are written by the shell itself. A program in the foreground
    /// would take a forwarded SIGQUIT in the shell's place, and macOS files a
    /// crash report for every process that dies of that signal.
    const COMMAND: &'static str =
        "trap ': > command.stopped; exit 0' HUP INT QUIT TERM; : > command.started; sleep 30 & wait";

    fn start() -> Self {
        Self::start_with(&[])
    }

    fn start_with(arguments: &[&str]) -> Self {
        let directory = tempfile::tempdir().unwrap();
        Cli::write_config(
            directory.path(),
            r#"
            version = "0.0.0"
            profiles.local.files {
              "./secret.txt" {
                plain.literal = "hidden"
              }
            }
            profiles.local.sealed.files {
              "./application.json" {
                secret.argon2id.xchacha20.poly1305.literal.literal = "local-passphrase"
              }
            }
            "#,
        );
        fs::write(
            directory.path().join("application.json"),
            "{\n  \"password\": \"plaintext\"\n}\n",
        )
        .unwrap();
        Cli::assert_success(&Cli::seal(
            directory.path(),
            &["--for", "./application.json", "--path", "/password"],
        ));
        let sealed = fs::read_to_string(directory.path().join("application.json")).unwrap();
        assert!(sealed.contains("ENC[") && !sealed.contains("plaintext"), "{sealed}");

        let mut secenv = Cli::command(directory.path())
            .args(["unlock", "--profile", "local"])
            .args(arguments)
            .args(["--", "sh", "-c", Self::COMMAND])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = secenv.stdout.take().unwrap();
        let (closed, output_closed) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut output, &mut std::io::sink());
            let _ = closed.send(());
        });
        let run = Self {
            directory,
            sealed,
            secenv,
            output_closed,
        };
        assert!(
            Cli::eventually(|| run.path("command.started").exists() && run.is_rendered()),
            "the secret files were not rendered"
        );
        run
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn is_rendered(&self) -> bool {
        self.path("secret.txt").exists()
            && fs::read_to_string(self.path("application.json")).is_ok_and(|document| document.contains("plaintext"))
    }

    fn is_cleaned_up(&self) -> bool {
        !self.path("secret.txt").exists()
            && fs::read_to_string(self.path("application.json")).is_ok_and(|document| document == self.sealed)
    }

    /// True once secenv and the command are both gone. False when one of them
    /// still holds the output after ten seconds.
    ///
    /// The pipe is used because `kill -0` still finds a process that exited and
    /// was not reaped. A killed secenv leaves the command in that state in a
    /// container whose first process does not reap.
    fn command_has_exited(&self) -> bool {
        self.output_closed.recv_timeout(Duration::from_secs(10)).is_ok()
    }

    fn journals(&self) -> usize {
        Cli::journals(self.directory.path())
    }
}

#[cfg(unix)]
impl Drop for LongRun {
    /// A failed assertion must not leave the run behind.
    fn drop(&mut self) {
        let _ = self.secenv.kill();
        let _ = self.secenv.wait();
    }
}

/// SIGKILL cannot be handled. The guard process sees secenv go and does the
/// cleanup in its place.
#[cfg(unix)]
#[test]
fn a_killed_run_is_cleaned_up_by_its_guard() {
    let mut run = LongRun::start();
    assert_eq!(run.journals(), 1);

    run.secenv.kill().unwrap();
    run.secenv.wait().unwrap();

    assert!(run.command_has_exited(), "the command was left running");
    assert!(
        run.path("command.stopped").exists(),
        "the guard did not ask the command to stop"
    );
    assert!(
        Cli::eventually(|| run.is_cleaned_up()),
        "the secret files stayed on disk"
    );
    assert!(
        Cli::eventually(|| run.journals() == 0),
        "the crash journal was not removed"
    );
}

/// The guard stops the command when secenv is killed. Once the command has
/// ended, there is nothing left for it to stop: what the command left running
/// in its process group is not secenv's to end.
#[cfg(unix)]
#[test]
fn the_guard_leaves_alone_what_a_finished_command_left_running() {
    let directory = tempfile::tempdir().unwrap();
    Cli::write_config(
        directory.path(),
        r#"
        version = "0.0.0"
        profiles.local.files {
          "./secret.txt" {
            plain.literal = "hidden"
          }
        }
        "#,
    );
    let script = "(sleep 1; : > outlived) >/dev/null 2>&1 & exit 0";
    let output = Cli::unlock(directory.path(), &["--", "sh", "-c", script]);
    Cli::assert_success(&output);
    assert!(!directory.path().join("secret.txt").exists());
    assert_eq!(Cli::journals(directory.path()), 0);
    assert!(
        Cli::eventually(|| directory.path().join("outlived").exists()),
        "a process was stopped after the command had ended"
    );
}

/// The journal is what a later run acts on. It is the owner's alone, and it
/// holds what was at each path before, never what secenv decrypted.
#[cfg(unix)]
#[test]
fn the_journal_of_a_run_is_private_and_holds_no_decrypted_secret() {
    use {base64::Engine, std::os::unix::fs::PermissionsExt};

    let run = LongRun::start();
    let state = Cli::state_directory(run.directory.path()).join("secenv");
    assert_eq!(fs::metadata(&state).unwrap().permissions().mode() & 0o777, 0o700);
    let journals = Cli::journal_paths(run.directory.path());
    let [journal] = journals.as_slice() else {
        panic!("expected one journal, found {journals:?}");
    };
    assert_eq!(fs::metadata(journal).unwrap().permissions().mode() & 0o777, 0o600);

    let text = fs::read_to_string(journal).unwrap();
    let entries: Vec<serde_json::Value> = text.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let [restore, remove] = entries.as_slice() else {
        panic!("expected two entries: {text}");
    };
    let document = fs::canonicalize(run.path("application.json")).unwrap();
    assert_eq!(restore["restore"]["path"], document.to_str().unwrap());
    let original = base64::engine::general_purpose::STANDARD
        .decode(restore["restore"]["contents"].as_str().unwrap())
        .unwrap();
    assert_eq!(String::from_utf8(original).unwrap(), run.sealed);
    assert!(
        remove["remove"]["path"].as_str().unwrap().ends_with("/secret.txt"),
        "{text}"
    );
    for secret in ["plaintext", "hidden", "local-passphrase"] {
        assert!(!text.contains(secret), "the journal holds {secret:?}");
    }
}

/// A signal for secenv ends the command, puts every file back, and is reported
/// the way a shell reports it.
#[cfg(unix)]
#[test]
fn a_stop_signal_stops_the_command_and_cleans_up() {
    for (signal, code) in [
        (libc::SIGHUP, 129),
        (libc::SIGINT, 130),
        (libc::SIGQUIT, 131),
        (libc::SIGTERM, 143),
    ] {
        let mut run = LongRun::start();
        let secenv = Target::process(run.secenv.id()).unwrap();
        assert!(secenv.signal(signal));
        let status = run.secenv.wait().unwrap();

        assert_eq!(status.code(), Some(code), "signal {signal}");
        assert!(
            run.path("command.stopped").exists(),
            "signal {signal}: the command was not asked to stop"
        );
        assert!(run.is_cleaned_up(), "signal {signal}: the secret files stayed on disk");
        assert!(
            run.command_has_exited(),
            "signal {signal}: the command was left running"
        );
        assert_eq!(run.journals(), 0, "signal {signal}");
        assert!(Cli::leftovers(run.directory.path()).is_empty(), "signal {signal}");
    }
}

#[cfg(unix)]
#[test]
fn a_command_that_runs_out_of_time_is_stopped_and_cleaned_up_after() {
    let mut run = LongRun::start_with(&["--timeout", "1"]);
    let status = run.secenv.wait().unwrap();

    assert_eq!(status.code(), Some(124));
    assert!(
        run.path("command.stopped").exists(),
        "the command was not asked to stop"
    );
    assert!(run.is_cleaned_up(), "the secret files stayed on disk");
    assert!(run.command_has_exited(), "the command was left running");
    assert_eq!(run.journals(), 0);
}

/// Runs of one user in one directory, at the same time. A run used to scrub the
/// half-written file of another one. That run then failed, or its document came
/// out as zeros.
#[cfg(unix)]
#[test]
fn runs_in_one_directory_do_not_destroy_each_others_files() {
    const RUNS: usize = 6;
    const ROUNDS: usize = 3;

    let directory = tempfile::tempdir().unwrap();
    let profiles: String = (0..RUNS)
        .map(|run| {
            format!(
                "profiles.run{run} {{\n files {{ \"./secret-{run}.txt\" {{ plain.literal = \"hidden-{run}\" }} }}\n \
                 sealed.files {{ \"./application-{run}.json\" {{ secret.argon2id.xchacha20.poly1305.literal.literal = \
                 \"local-passphrase\" }} }}\n}}\n"
            )
        })
        .collect();
    Cli::write_config(directory.path(), &format!("version = \"0.0.0\"\n{profiles}"));
    let sealed: Vec<String> = (0..RUNS)
        .map(|run| {
            let document = directory.path().join(format!("application-{run}.json"));
            fs::write(&document, format!("{{\n  \"password\": \"plaintext-{run}\"\n}}\n")).unwrap();
            let profile = format!("run{run}");
            let file = format!("./application-{run}.json");
            Cli::assert_success(&Cli::run(
                directory.path(),
                &["seal", "--profile", &profile, "--for", &file, "--path", "/password"],
            ));
            fs::read_to_string(&document).unwrap()
        })
        .collect();

    for round in 0..ROUNDS {
        let running: Vec<_> = (0..RUNS)
            .map(|run| {
                let script = format!(
                    "grep -q plaintext-{run} application-{run}.json && grep -q hidden-{run} secret-{run}.txt && sleep \
                     0.2"
                );
                Cli::command(directory.path())
                    .args(["unlock", "--profile", &format!("run{run}"), "--", "sh", "-c", &script])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for (run, child) in running.into_iter().enumerate() {
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "round {round}, run {run}: {}",
                Cli::stderr(&output)
            );
        }
        for (run, original) in sealed.iter().enumerate() {
            let document = fs::read_to_string(directory.path().join(format!("application-{run}.json"))).unwrap();
            assert_eq!(
                &document, original,
                "round {round}: the document of run {run} was not restored"
            );
            assert!(!directory.path().join(format!("secret-{run}.txt")).exists());
        }
    }
    assert!(Cli::leftovers(directory.path()).is_empty());
    assert_eq!(Cli::journals(directory.path()), 0);
}

/// stderr is gone once the terminal was closed. The notice about a replaced file
/// cannot be written then, and the cleanup has to finish all the same.
#[cfg(unix)]
#[test]
fn cleanup_does_not_need_a_writable_stderr() {
    let directory = tempfile::tempdir().unwrap();
    Cli::write_config(
        directory.path(),
        r#"
        version = "0.0.0"
        profiles.local.files {
          "./secret.txt" {
            plain.literal = "hidden"
          }
        }
        "#,
    );
    let mut secenv = Cli::command(directory.path())
        .args(["unlock", "--profile", "local", "--"])
        .args(["sh", "-c", "cp secret.txt copy && mv copy secret.txt"])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Nobody reads this pipe, so every write to it fails.
    drop(secenv.stderr.take());
    let status = secenv.wait().unwrap();

    assert!(status.success(), "{status}");
    assert!(
        !directory.path().join("secret.txt").exists(),
        "the replaced secret file stayed on disk"
    );
    assert_eq!(Cli::journals(directory.path()), 0);
}

/// A command that prompts has to be able to read the terminal it runs on.
#[cfg(unix)]
#[test]
fn a_command_can_read_the_terminal() {
    use std::io::{Read, Write};

    let directory = tempfile::tempdir().unwrap();
    let config = Cli::write_config(
        directory.path(),
        r#"
        version = "0.0.0"
        profiles.local.env.vars.APP.plain.literal = "demo"
        "#,
    );
    let binary = Cli::binary();
    let prompt = "read answer; echo \"got:$answer\"";

    // `script` gives the run a terminal of its own, with secenv in the foreground.
    let mut script = Command::new("script");
    if cfg!(target_os = "linux") {
        script.arg("-qec").arg(format!(
            "'{}' unlock --config '{}' --profile local --timeout 20 -- sh -c '{prompt}'",
            binary.display(),
            config.display()
        ));
        script.arg("/dev/null");
    } else {
        script.args(["-q", "/dev/null"]).arg(&binary);
        script.args(["unlock", "--config", config.to_str().unwrap(), "--profile", "local"]);
        script.args(["--timeout", "20", "--", "sh", "-c", prompt]);
    }
    let spawned = script
        .current_dir(directory.path())
        .env("XDG_STATE_HOME", Cli::state_directory(directory.path()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut script) = spawned else {
        eprintln!("skipped: `script` is not installed");
        return;
    };

    // The pipe stays open, so `script` does not hang up before the command answers.
    let mut keyboard = script.stdin.take().unwrap();
    keyboard.write_all(b"hello\n").unwrap();
    let mut screen = script.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        let _ = screen.read_to_end(&mut output);
        String::from_utf8_lossy(&output).into_owned()
    });
    let finished = Cli::eventually(|| script.try_wait().unwrap().is_some());
    if !finished {
        let _ = script.kill();
    }
    drop(keyboard);
    let output = reader.join().unwrap();
    assert!(finished, "the command could not read the terminal: {output}");
    assert!(output.contains("got:hello"), "{output}");
}

#[test]
fn timeout_stops_a_child_and_insecure_config_permissions_are_reported() {
    let directory = tempfile::tempdir().unwrap();
    let config = Cli::write_config(
        directory.path(),
        r#"
        version = "0.0.0"
        profiles.local.env.vars.APP.plain.literal = "demo"
        "#,
    );
    let timed_out = Cli::unlock(directory.path(), &["--timeout", "1", "--", "sleep", "30"]);
    assert_eq!(
        timed_out.status.code(),
        Some(124),
        "stderr:\n{}",
        Cli::stderr(&timed_out)
    );

    // The code of the command is the code of secenv.
    let exited = Cli::unlock(directory.path(), &["--", "sh", "-c", "exit 7"]);
    assert_eq!(exited.status.code(), Some(7));
    let signalled = Cli::unlock(directory.path(), &["--", "sh", "-c", "kill -TERM $$"]);
    assert_eq!(signalled.status.code(), Some(143));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o666)).unwrap();
        let refused = Cli::unlock(directory.path(), &[]);
        Cli::assert_refused(&refused, "group- or world-writable");
    }
}

#[test]
fn manual_and_completion_files_are_created() {
    let directory = tempfile::tempdir().unwrap();
    let manual = directory.path().join("manual");
    let completions = directory.path().join("completions");
    Cli::assert_success(&Cli::run(
        directory.path(),
        &["man", "--out", manual.to_str().unwrap(), "--format", "markdown"],
    ));
    Cli::assert_success(&Cli::run(
        directory.path(),
        &["autocomplete", "--out", completions.to_str().unwrap(), "--shell", "zsh"],
    ));
    assert!(manual.join("secenv-unlock.md").is_file());
    assert!(completions.join("secenv.zsh").is_file() || completions.read_dir().unwrap().next().is_some());
}
