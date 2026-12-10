//! End-to-end checks against the built secenv binary. These cover the paths a
//! user actually runs: seal, unlock, restore, and refusal to leak key material.

use {
    crate::{auth::ProfilePasswordVerifier, ssh::SshKeyManager},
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
            let status = Command::new("cargo")
                .args(["build", "--bin", "secenv", "--offline", "--quiet"])
                .current_dir(workspace)
                .status()
                .expect("failed to build secenv");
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

    fn run(directory: &Path, args: &[&str]) -> Output {
        Command::new(Self::binary())
            .args(args)
            .current_dir(directory)
            .output()
            .expect("failed to run secenv")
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

    fn assert_success(output: &Output) {
        assert!(
            output.status.success(),
            "stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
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
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("already exists"));
    assert_eq!(fs::read(&path).unwrap(), original);

    let forced = Cli::run(directory.path(), &["init", "--path", path.to_str().unwrap(), "--force"]);
    Cli::assert_success(&forced);
}

#[test]
fn seal_and_unlock_round_trip_ssh_and_do_not_leak_the_key_to_the_child() {
    let directory = tempfile::tempdir().unwrap();
    let (public_key, private_key) = SshKeyManager::generate_ed25519();
    let public_key = public_key.trim();
    let key_path = directory.path().join("secenv_ed25519");
    fs::write(&key_path, &private_key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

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
    let sealed = Cli::run(
        directory.path(),
        &[
            "seal",
            "--config",
            sealing.to_str().unwrap(),
            "--profile",
            "local",
            "--env-var",
            "TOKEN",
            "database-password",
        ],
    );
    Cli::assert_success(&sealed);
    let marker = String::from_utf8(sealed.stdout).unwrap();
    let marker = marker.trim();
    assert!(marker.starts_with("ENC[SSH,"), "{marker}");
    assert!(!marker.contains("database-password"));
    assert_eq!(fs::read_to_string(&sealing).unwrap().matches("value = \"\"").count(), 1);

    let unlocking = Cli::write_config(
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
    let printed = Command::new(Cli::binary())
        .args(["unlock", "--config", unlocking.to_str().unwrap(), "--profile", "local"])
        .env("SECENV_CLI_SSH_KEY", &private_key)
        .current_dir(directory.path())
        .output()
        .unwrap();
    Cli::assert_success(&printed);
    let stdout = String::from_utf8(printed.stdout).unwrap();
    assert!(stdout.contains("export 'TOKEN'='database-password'\n"), "{stdout}");
    assert!(stdout.contains("export 'QUOTED'='it'\\''s $(id)'\n"), "{stdout}");

    let child = Command::new(Cli::binary())
        .args([
            "unlock",
            "--config",
            unlocking.to_str().unwrap(),
            "--profile",
            "local",
            "--",
            "sh",
            "-c",
            "[ -z \"${SECENV_CLI_SSH_KEY+x}\" ] && printf %s \"$TOKEN\"",
        ])
        .env("SECENV_CLI_SSH_KEY", &private_key)
        .env_remove("TOKEN")
        .current_dir(directory.path())
        .output()
        .unwrap();
    Cli::assert_success(&child);
    assert_eq!(String::from_utf8(child.stdout).unwrap(), "database-password");
}

#[test]
fn public_key_can_seal_but_cannot_unlock() {
    let directory = tempfile::tempdir().unwrap();
    let (public_key, _) = SshKeyManager::generate_ed25519();
    let public_key = public_key.trim();
    let config = Cli::write_config(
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
    let sealed = Cli::run(
        directory.path(),
        &[
            "seal",
            "--config",
            config.to_str().unwrap(),
            "--profile",
            "local",
            "--env-var",
            "TOKEN",
            "hidden",
        ],
    );
    Cli::assert_success(&sealed);
    let marker = String::from_utf8_lossy(&sealed.stdout).trim().to_string();
    let unlocking = Cli::write_config(
        directory.path(),
        &format!(
            r#"
            version = "0.0.0"
            profiles.local.env.vars.TOKEN.sealed {{
              secret.ssh.literal.literal = "{public_key}"
              value = "{marker}"
            }}
            "#
        ),
    );
    let unlocked = Cli::run(
        directory.path(),
        &["unlock", "--config", unlocking.to_str().unwrap(), "--profile", "local"],
    );
    assert!(!unlocked.status.success());
    assert!(String::from_utf8_lossy(&unlocked.stderr).contains("private key"));
}

#[test]
fn passphrase_protected_key_fails_closed_without_a_terminal() {
    let directory = tempfile::tempdir().unwrap();
    let (_, private_key) = SshKeyManager::generate_ed25519();
    let key = ssh_key::PrivateKey::from_openssh(private_key.as_bytes()).unwrap();
    let encrypted = key.encrypt(&mut rand::rngs::OsRng, "test-passphrase").unwrap();
    let encrypted = encrypted.to_openssh(ssh_key::LineEnding::LF).unwrap().to_string();
    let key_path = directory.path().join("encrypted_key");
    fs::write(&key_path, encrypted).unwrap();
    let (public_key, _) = {
        let parsed = ssh_key::PrivateKey::from_openssh(private_key.as_bytes()).unwrap();
        (parsed.public_key().to_openssh().unwrap().trim().to_string(), ())
    };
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
    let sealed = Cli::run(
        directory.path(),
        &[
            "seal",
            "--config",
            sealing.to_str().unwrap(),
            "--profile",
            "local",
            "--env-var",
            "TOKEN",
            "hidden",
        ],
    );
    Cli::assert_success(&sealed);
    let marker = String::from_utf8_lossy(&sealed.stdout).trim().replace('"', "\\\"");
    let unlocking = Cli::write_config(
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

    let mut child = Command::new(Cli::binary())
        .args(["unlock", "--config", unlocking.to_str().unwrap(), "--profile", "local"])
        .current_dir(directory.path())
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
    let (_, private_key) = SshKeyManager::generate_ed25519();
    let key_path = directory.path().join("key");
    fs::write(&key_path, &private_key).unwrap();
    let document = directory.path().join("application.json");
    fs::write(&document, "{\n  \"password\": \"plaintext\"\n}\n").unwrap();
    let config = Cli::write_config(
        directory.path(),
        &format!(
            r#"
            version = "0.0.0"
            profiles.local.sealed.files {{
              "./application.json" {{
                secret.ssh.file = "{}"
              }}
            }}
            "#,
            key_path.display()
        ),
    );
    let sealed = Cli::run(
        directory.path(),
        &[
            "seal",
            "--config",
            config.to_str().unwrap(),
            "--profile",
            "local",
            "--for",
            "./application.json",
            "--path",
            "/password",
        ],
    );
    Cli::assert_success(&sealed);
    let stored = fs::read_to_string(&document).unwrap();
    assert!(stored.contains("ENC[SSH,"), "{stored}");
    assert!(!stored.contains("plaintext"));

    let opened = Cli::run(
        directory.path(),
        &[
            "unlock",
            "--config",
            config.to_str().unwrap(),
            "--profile",
            "local",
            "--",
            "sh",
            "-c",
            "grep -q plaintext ./application.json",
        ],
    );
    Cli::assert_success(&opened);
    let restored = fs::read_to_string(&document).unwrap();
    assert!(restored.contains("ENC[SSH,"), "{restored}");
    assert!(!restored.contains("plaintext"));

    let failed = Cli::run(
        directory.path(),
        &[
            "unlock",
            "--config",
            config.to_str().unwrap(),
            "--profile",
            "local",
            "--",
            "false",
        ],
    );
    assert!(!failed.status.success());
    assert_eq!(fs::read_to_string(&document).unwrap(), restored);
}

#[test]
fn profile_password_gates_unlock_and_a_missing_profile_is_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let verifier = ProfilePasswordVerifier::generate("profile-secret").unwrap();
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
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let missing_password = Cli::run(
        directory.path(),
        &["unlock", "--config", config.to_str().unwrap(), "--profile", "local"],
    );
    assert!(!missing_password.status.success());

    let wrong = Cli::run(
        directory.path(),
        &[
            "unlock",
            "--config",
            config.to_str().unwrap(),
            "--profile",
            "local",
            "--password",
            "nope",
        ],
    );
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("rejected"));

    let accepted = Cli::run(
        directory.path(),
        &[
            "unlock",
            "--config",
            config.to_str().unwrap(),
            "--profile",
            "local",
            "--password",
            "profile-secret",
        ],
    );
    Cli::assert_success(&accepted);
    assert!(String::from_utf8(accepted.stdout)
        .unwrap()
        .contains("export 'APP'='demo'\n"));

    let unknown = Cli::run(
        directory.path(),
        &[
            "unlock",
            "--config",
            config.to_str().unwrap(),
            "--profile",
            "missing",
            "--password",
            "profile-secret",
        ],
    );
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("not found"));
}

#[test]
fn rejects_a_sealed_path_outside_the_project_and_a_symlink() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    let outside = directory.path().join("outside.json");
    fs::write(&outside, "{}\n").unwrap();
    let config = Cli::write_config(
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
    let escaped = Cli::run(
        &project,
        &["unlock", "--config", config.to_str().unwrap(), "--profile", "local"],
    );
    assert!(!escaped.status.success());
    assert!(String::from_utf8_lossy(&escaped.stderr).contains("escapes"));

    let real = project.join("real.json");
    fs::write(&real, "{}\n").unwrap();
    let link = project.join("link.json");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let linked = Cli::write_config(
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
    let rejected = Cli::run(
        &project,
        &["unlock", "--config", linked.to_str().unwrap(), "--profile", "local"],
    );
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("symbolic link"));
}

#[test]
fn temporary_file_is_private_and_removed_after_the_command() {
    let directory = tempfile::tempdir().unwrap();
    let config = Cli::write_config(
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
    let output = Cli::run(
        directory.path(),
        &[
            "unlock",
            "--config",
            config.to_str().unwrap(),
            "--profile",
            "local",
            "--",
            "sh",
            "-c",
            "[ \"$(stat -f %Lp ./secret.txt 2>/dev/null || stat -c %a ./secret.txt)\" = 600 ] && grep -q hidden \
         ./secret.txt",
        ],
    );
    Cli::assert_success(&output);
    assert!(!directory.path().join("secret.txt").exists());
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
    let timed_out = Cli::run(
        directory.path(),
        &[
            "unlock",
            "--config",
            config.to_str().unwrap(),
            "--profile",
            "local",
            "--timeout",
            "1",
            "--",
            "sleep",
            "30",
        ],
    );
    assert_eq!(
        timed_out.status.code(),
        Some(124),
        "stderr:\n{}",
        String::from_utf8_lossy(&timed_out.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o666)).unwrap();
        let refused = Cli::run(
            directory.path(),
            &["unlock", "--config", config.to_str().unwrap(), "--profile", "local"],
        );
        assert!(!refused.status.success());
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            stderr.contains("world-writable") || stderr.contains("group-writable"),
            "{stderr}"
        );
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
