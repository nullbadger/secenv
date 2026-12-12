//! The config boundary: what loads, what is refused, and what an error says.

use {
    super::{
        profile::Import,
        secret::{Argon2id, Key, Xchacha20},
        *,
    },
    crate::{
        auth::Session,
        environment::{Name, Policy, Sources},
        sealed::Algorithm,
    },
};

impl Manifest {
    /// The config `text`, as if it were a file in `directory`.
    pub(crate) fn of(text: &str, directory: &Path) -> Result<Self> {
        Self::parse(text, directory.to_path_buf())
    }

    /// The profile `default` of a config that holds `body` in it.
    fn default_profile(body: &str) -> Result<Profile> {
        let text = format!("version = \"0.0.0\"\nprofiles.default {{\n{body}\n}}\n");
        Ok(Self::of(&text, Path::new("/project"))?.select("default")?.profile)
    }

    /// Why the config `text` is refused, with every cause.
    fn refusal(text: &str) -> String {
        match Self::of(text, Path::new("/project")) {
            | Ok(_) => panic!("the config was accepted:\n{text}"),
            | Err(error) => format!("{error:#}"),
        }
    }

    /// Why a profile that holds `body` is refused.
    fn profile_refusal(body: &str) -> String {
        Self::refusal(&format!("version = \"0.0.0\"\nprofiles.default {{\n{body}\n}}\n"))
    }
}

impl Profile {
    fn variable(&self, name: &str) -> &Variable {
        &self.env.vars[&Name::try_from(name.to_string()).expect("variable name")]
    }

    fn sealed_file(&self, path: &str) -> &sealed::File {
        &self.sealed.files[&Location::try_from(path.to_string()).expect("path")]
    }

    fn template(&self, path: &str) -> &sealed::Template {
        &self.sealed.templates[&Location::try_from(path.to_string()).expect("path")]
    }

    fn resolve(&self, name: &str, base: &Path) -> Result<Zeroizing<String>> {
        self.variable(name)
            .resolve(&mut Session::default(), &Sources::default(), &Policy::default(), base)
    }
}

const ARGON2ID_MARKER: &str = "ENC[ARGON2ID.XCHACHA20.POLY1305,Y2lwaGVydGV4dA==]";
const SSH_MARKER: &str = "ENC[SSH,Y2lwaGVydGV4dA==]";

#[test]
fn a_profile_needs_neither_a_gate_nor_files() -> Result<()> {
    let profile = Manifest::default_profile("env.vars.APP_NAME.plain.literal = \"myapp\"")?;
    assert!(profile.sealed.is_empty());
    assert!(profile.files.is_empty());
    assert!(!profile.renders_files());
    assert!(!profile.auth.asks_for_system());
    assert!(profile.auth.password().is_none());
    assert!(matches!(profile.env.policy, Policy::Allowlist(ref patterns) if patterns.is_empty()));
    assert_eq!(profile.resolve("APP_NAME", Path::new("/"))?.as_str(), "myapp");

    let empty = Manifest::of("version = \"0.0.0\"", Path::new("/project"))?;
    let error = empty.select("default").unwrap_err();
    assert_eq!(error.to_string(), "Profile 'default' not found in config");
    Ok(())
}

#[test]
fn each_gate_is_configured_on_its_own() -> Result<()> {
    let verifier = crate::auth::PasswordVerifier::generate("profile-secret")?;
    let manifest = Manifest::of(
        &format!(
            r#"
            version = "0.0.0"
            profiles.system_only.auth.system = true
            profiles.password.auth.password = "{0}"
            profiles.both.auth {{
              system = yes
              password = "{0}"
            }}
            "#,
            verifier.as_str(),
        ),
        Path::new("/project"),
    )?;

    let system_only = &manifest.profiles["system_only"].auth;
    assert!(system_only.asks_for_system());
    assert!(system_only.password().is_none());

    let password = &manifest.profiles["password"].auth;
    assert!(!password.asks_for_system());
    password
        .password()
        .context("Missing password verifier")?
        .verify("profile-secret")?;

    let both = &manifest.profiles["both"].auth;
    assert!(both.asks_for_system());
    assert!(both.password().is_some());
    Ok(())
}

#[test]
fn a_gate_that_cannot_be_checked_is_refused_when_the_config_is_read() {
    let unknown = Manifest::profile_refusal("auth.touch_id = true");
    assert!(
        unknown.contains("profiles.default.auth.touch_id: unknown field"),
        "{unknown}"
    );

    let weak = Manifest::profile_refusal("auth.password = \"not-a-verifier\"");
    assert!(weak.contains("profiles.default.auth.password"), "{weak}");
    assert!(weak.contains("Argon2id PHC string"), "{weak}");
    assert!(!weak.contains("not-a-verifier"), "{weak}");

    // A gate that is written down and holds nothing is a mistake, not "no gate".
    let null = Manifest::profile_refusal("auth = null");
    assert!(
        null.contains("profiles.default.auth: expected an object, found null"),
        "{null}"
    );
    let word = Manifest::profile_refusal("auth.system = maybe");
    assert!(
        word.contains("profiles.default.auth.system: expected true or false"),
        "{word}"
    );
}

#[test]
fn a_sealed_variable_holds_a_marker_of_its_secret_or_nothing_yet() -> Result<()> {
    let profile = Manifest::default_profile(&format!(
        r#"
        env.vars {{
          API_TOKEN.sealed {{
            secret.ssh.gcp.secret = "projects/example/secrets/ssh-key"
            value = "{SSH_MARKER}"
          }}
          DATABASE_PASSWORD.sealed {{
            secret.argon2id.xchacha20.poly1305.env = "SECENV_DATABASE_PASSPHRASE"
            value = "{ARGON2ID_MARKER}"
          }}
          NOT_YET.sealed {{
            secret.argon2id.xchacha20.poly1305.env = "SECENV_DATABASE_PASSPHRASE"
            value = ""
          }}
        }}
        "#
    ))?;

    let Variable::Sealed(token) = profile.variable("API_TOKEN") else {
        anyhow::bail!("expected a sealed variable");
    };
    assert_eq!(token.algorithm(), Algorithm::Ssh);
    assert!(token.is_sealed());
    let Variable::Sealed(password) = profile.variable("DATABASE_PASSWORD") else {
        anyhow::bail!("expected a sealed variable");
    };
    assert_eq!(password.algorithm(), Algorithm::Argon2id);
    let Variable::Sealed(not_yet) = profile.variable("NOT_YET") else {
        anyhow::bail!("expected a sealed variable");
    };
    assert!(!not_yet.is_sealed());

    // Nothing is fetched for a value that is not sealed yet.
    let error = profile.resolve("NOT_YET", Path::new("/")).unwrap_err();
    assert!(error.to_string().contains("not sealed yet"), "{error}");
    Ok(())
}

#[test]
fn a_sealed_variable_is_sealed_and_opened_with_its_secret() -> Result<()> {
    let config = |value: &str| {
        format!(
            "env.vars.DATABASE_PASSWORD.sealed {{\n secret.argon2id.xchacha20.poly1305.literal.literal = \
             \"high-entropy-passphrase\"\n value = \"{value}\"\n}}"
        )
    };
    let placeholder = Manifest::default_profile(&config(""))?;
    let Variable::Sealed(value) = placeholder.variable("DATABASE_PASSWORD") else {
        anyhow::bail!("expected a sealed variable");
    };
    let marker = value.seal(
        "database-password",
        &Session::default(),
        &Sources::default(),
        &Policy::default(),
        Path::new("."),
    )?;
    assert_eq!(marker.visible_algorithm(), Some(Algorithm::Argon2id));

    let sealed = Manifest::default_profile(&config(&marker.to_string()))?;
    assert_eq!(
        sealed.resolve("DATABASE_PASSWORD", Path::new("."))?.as_str(),
        "database-password"
    );
    Ok(())
}

/// A value that is no marker of its secret was found only when the profile was
/// unlocked, and a plaintext secret in `value` was then repeated in the error.
#[test]
fn a_sealed_value_that_is_no_marker_of_its_secret_is_refused_without_repeating_it() {
    let config = |value: &str| {
        format!(
            "env.vars.DATABASE_PASSWORD.sealed {{\n secret.argon2id.xchacha20.poly1305.env = \"SECENV_PASSPHRASE\"\n value \
             = \"{value}\"\n}}"
        )
    };
    let path = "profiles.default.env.vars.DATABASE_PASSWORD.sealed";

    let plaintext = Manifest::profile_refusal(&config("hunter2-the-database-password"));
    assert!(plaintext.contains(path), "{plaintext}");
    assert!(plaintext.contains("one complete ENC["), "{plaintext}");
    assert!(!plaintext.contains("hunter2"), "{plaintext}");

    let mismatched = Manifest::profile_refusal(&config(SSH_MARKER));
    assert!(
        mismatched.contains("uses SSH, but its secret is configured for ARGON2ID.XCHACHA20.POLY1305"),
        "{mismatched}"
    );

    for near_miss in [
        format!(" {ARGON2ID_MARKER}"),
        format!("{ARGON2ID_MARKER} "),
        ARGON2ID_MARKER.to_lowercase(),
        "ENC[ARGON2ID.XCHACHA20.POLY1305,not-base64!]".to_string(),
        "ENC[ARGON2ID.XCHACHA20.POLY1305,]".to_string(),
    ] {
        let error = Manifest::profile_refusal(&config(&near_miss));
        assert!(error.contains("not a valid sealed marker"), "{near_miss:?}: {error}");
    }
}

#[test]
fn a_temporary_file_cannot_hold_a_sealed_value() -> Result<()> {
    let error = Manifest::profile_refusal(&format!(
        r#"
        files {{
          "./secret.txt" {{
            sealed {{
              secret.argon2id.xchacha20.poly1305.env = "SHOULD_NOT_BE_READ"
              value = "{ARGON2ID_MARKER}"
            }}
          }}
        }}
        "#
    ));
    assert!(error.contains("profiles.default.files.\"./secret.txt\""), "{error}");
    assert!(
        error.contains("supported only in profile environment variables"),
        "{error}"
    );

    // The same from a file, as `secenv unlock` reads it.
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("secenv.conf");
    std::fs::write(
        &path,
        concat!(
            "version = \"0.0.0\"\n",
            "profiles.local.files {\n",
            "  \"./secret.txt\" {\n",
            "    sealed {\n",
            "      secret.ssh.literal.literal = \"ssh-ed25519 AAAA comment\"\n",
            "      value = \"ENC[SSH,YQ==]\"\n",
            "    }\n",
            "  }\n",
            "}\n"
        ),
    )?;
    let error = Manifest::load(&path).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("supported only"), "{message}");
    assert!(message.contains("secenv.conf"), "{message}");
    Ok(())
}

#[test]
fn sealed_files_and_templates_name_their_secrets() -> Result<()> {
    let profile = Manifest::default_profile(
        r#"
        sealed {
          files {
            "./application.conf" {
              secret.ssh.gcp.secret = "projects/example/secrets/application-ssh-key"
            }
            "./literal.conf" {
              secret.ssh.literal.literal = "ssh-ed25519 AAAA comment"
            }
            "./file.conf" {
              secret.argon2id.xchacha20.poly1305.file = "password.txt"
            }
            "./aws-ssh.conf" {
              secret.ssh.aws.secret = "application/ssh-key"
            }
            "./aws.conf" {
              secret.argon2id.xchacha20.poly1305.aws { secret = "application/password", region = "eu-west-1" }
            }
            "./env.conf" {
              secret.ssh.env = "SECENV_SSH_KEY"
            }
          }
          templates {
            "./credentials.json" {
              source = "./credentials.json.sealed"
              secret.argon2id.xchacha20.poly1305.gcp.secret = "projects/example/secrets/credentials-passphrase"
            }
          }
        }
        "#,
    )?;
    assert!(profile.renders_files());

    let passphrase = |sealing: &Sealing| match sealing {
        | Sealing::Argon2id(Argon2id::Xchacha20(Xchacha20::Poly1305(source))) => Some(format!("{source:?}")),
        | Sealing::Ssh(_) => None,
    };
    let ssh = |sealing: &Sealing| match sealing {
        | Sealing::Ssh(Key::Material(source)) => Some(format!("{source:?}")),
        | Sealing::Ssh(Key::Token(_)) | Sealing::Argon2id(_) => None,
    };

    let gcp = ssh(&profile.sealed_file("./application.conf").secret).context("expected an SSH key")?;
    assert!(gcp.starts_with("Gcp(") && gcp.contains("application-ssh-key"), "{gcp}");
    let literal = ssh(&profile.sealed_file("./literal.conf").secret).context("expected an SSH key")?;
    assert_eq!(literal, "Literal(Literal(<redacted>))");
    let file = passphrase(&profile.sealed_file("./file.conf").secret).context("expected a passphrase")?;
    assert!(file.starts_with("File("), "{file}");
    let aws_key = ssh(&profile.sealed_file("./aws-ssh.conf").secret).context("expected an SSH key")?;
    assert!(aws_key.starts_with("Aws("), "{aws_key}");
    let aws = passphrase(&profile.sealed_file("./aws.conf").secret).context("expected a passphrase")?;
    assert!(aws.starts_with("Aws(") && aws.contains("eu-west-1"), "{aws}");
    let env = ssh(&profile.sealed_file("./env.conf").secret).context("expected an SSH key")?;
    assert!(env.contains("SECENV_SSH_KEY"), "{env}");

    let template = profile.template("./credentials.json");
    assert_eq!(template.source.to_string(), "./credentials.json.sealed");
    assert_eq!(template.secret.algorithm(), Algorithm::Argon2id);
    assert_eq!(
        profile.sealed_file("./application.conf").secret.algorithm(),
        Algorithm::Ssh
    );
    Ok(())
}

/// Every variable that key material is read from is kept from the command. A
/// profile that is not selected can name one too, and its value is as secret.
#[test]
fn secret_source_variables_are_collected_across_every_profile() -> Result<()> {
    let manifest = Manifest::of(
        &format!(
            r#"
            version = "0.0.0"
            profiles.default {{
              sealed.files {{
                "./application.conf" {{
                  secret.ssh.env = "SECENV_SEALED_KEY"
                }}
              }}
              sealed.templates {{
                "./credentials.json" {{
                  source = "./credentials.json.sealed"
                  secret.argon2id.xchacha20.poly1305.env = "SECENV_TEMPLATE_KEY"
                }}
              }}
              files {{
                "./temporary.txt" {{
                  secure {{
                    secret.ssh.env = "SECENV_FILE_KEY"
                    value.literal = "encrypted"
                  }}
                }}
              }}
              env.vars.TOKEN.secure {{
                secret.ssh.env = "SECENV_ENV_KEY"
                value.literal = "encrypted"
              }}
              env.vars.PASSWORD.sealed {{
                secret.argon2id.xchacha20.poly1305.env = "SECENV_PASSWORD_KEY"
                value = "{ARGON2ID_MARKER}"
              }}
              env.vars.PLAIN.plain.literal = "no source"
            }}
            profiles.other.env.vars.TOKEN.secure {{
              secret.ssh.env = "SECENV_OTHER_PROFILE_KEY"
              value.literal = "encrypted"
            }}
            "#
        ),
        Path::new("/project"),
    )?;

    let mut variables: Vec<_> = manifest.source_variables().map(SourceName::as_str).collect();
    variables.sort_unstable();
    assert_eq!(
        variables,
        [
            "SECENV_ENV_KEY",
            "SECENV_FILE_KEY",
            "SECENV_OTHER_PROFILE_KEY",
            "SECENV_PASSWORD_KEY",
            "SECENV_SEALED_KEY",
            "SECENV_TEMPLATE_KEY",
        ]
    );
    Ok(())
}

/// A source is removed from this process. secenv would lose its own state
/// directory or its program search path with it.
#[test]
fn a_variable_that_secenv_needs_is_no_secret_source() {
    for reserved in ["PATH", "HOME", "XDG_STATE_HOME"] {
        let error = Manifest::profile_refusal(&format!(
            "sealed.files {{ \"./application.conf\" {{ secret.ssh.env = \"{reserved}\" }} }}"
        ));
        assert!(error.contains("secenv needs it itself"), "{reserved}: {error}");
        assert!(error.contains("secret.ssh.env"), "{reserved}: {error}");
    }
    let invalid = Manifest::profile_refusal("sealed.files { \"./a.conf\" { secret.ssh.env = \"A=B\" } }");
    assert!(invalid.contains("Invalid environment variable name"), "{invalid}");
}

#[test]
fn a_token_key_is_an_ssh_key_and_never_a_passphrase() -> Result<()> {
    let profile = Manifest::default_profile(&format!(
        r#"
        env.vars.TOKEN.sealed {{
          secret.ssh.pkcs11 {{
            module = "/opt/homebrew/lib/libykcs11.dylib"
            id = "03"
            serial = "123456"
          }}
          value = "{SSH_MARKER}"
        }}
        "#
    ))?;
    let Variable::Sealed(value) = profile.variable("TOKEN") else {
        anyhow::bail!("expected a sealed variable");
    };
    assert_eq!(value.algorithm(), Algorithm::Ssh);
    assert!(format!("{value:?}").contains("Token("), "{value:?}");

    let passphrase = Manifest::profile_refusal(&format!(
        "env.vars.TOKEN.sealed {{\n secret.argon2id.xchacha20.poly1305.pkcs11.module = \"/usr/lib/libykcs11.so\"\n value \
         = \"{ARGON2ID_MARKER}\"\n}}"
    ));
    assert!(passphrase.contains("unknown variant `pkcs11`"), "{passphrase}");

    let relative = Manifest::profile_refusal(&format!(
        "env.vars.TOKEN.sealed {{\n secret.ssh.pkcs11.module = \"./libhelper.so\"\n value = \"{SSH_MARKER}\"\n}}"
    ));
    assert!(relative.contains("absolute path"), "{relative}");
    assert!(relative.contains("secret.ssh.pkcs11"), "{relative}");
    let bad_id = Manifest::profile_refusal(&format!(
        "env.vars.TOKEN.sealed {{\n secret.ssh.pkcs11 {{ module = \"/usr/lib/libykcs11.so\", id = \"zz\" }}\n value = \
         \"{SSH_MARKER}\"\n}}"
    ));
    assert!(bad_id.contains("PKCS#11 id must be hex"), "{bad_id}");
    Ok(())
}

#[test]
fn a_config_is_for_this_major_version_and_not_for_a_newer_cli() -> Result<()> {
    let cli = semver::Version::new(1, 2, 0);
    let config = |text: &str| Version::try_from(text.to_string());
    config("1.2.0")?.ensure_supported_by(&cli)?;
    config("1.1.9")?.ensure_supported_by(&cli)?;
    let newer = config("1.3.0")?.ensure_supported_by(&cli).unwrap_err();
    assert!(newer.to_string().contains("newer"), "{newer}");
    let major = config("2.0.0")?.ensure_supported_by(&cli).unwrap_err();
    assert!(major.to_string().contains("Major"), "{major}");
    assert!(config("not-a-version").is_err());

    let missing = Manifest::refusal("profiles.default.env.vars.A.plain.literal = \"x\"");
    assert!(missing.contains("missing field `version`"), "{missing}");
    let number = Manifest::refusal("version = 4");
    assert!(number.contains("version: expected a string"), "{number}");
    let malformed = Manifest::refusal("version = \"four\"");
    assert!(
        malformed.contains("version: `version` must be a release number"),
        "{malformed}"
    );
    Ok(())
}

#[test]
fn debug_output_holds_no_secret_and_a_file_source_keeps_its_exact_bytes() -> Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join("secret.txt"), "value\n")?;
    let absolute = directory.path().join("secret.txt");
    let verifier = crate::auth::PasswordVerifier::generate("profile-secret")?;
    let profile = Manifest::default_profile(&format!(
        r#"
        auth.password = "{}"
        sealed.files {{
          "./application.conf" {{ secret.argon2id.xchacha20.poly1305.literal.literal = "super-secret-passphrase" }}
        }}
        files {{
          "./token.txt" {{ plain.literal = "super-secret-file" }}
        }}
        env.vars {{
          LITERAL.plain.literal = "super-secret-literal"
          ENCODED.plain.base64 = "c3VwZXItc2VjcmV0LWVuY29kZWQ="
          BINARY.plain.base64 = "//4="
          RELATIVE.file = "secret.txt"
          ABSOLUTE.file = "{}"
        }}
        "#,
        verifier.as_str(),
        absolute.display(),
    ))?;

    let rendered = format!("{profile:?}");
    assert!(rendered.contains("redacted"), "{rendered}");
    for secret in ["super-secret", "c3VwZXIt", "$argon2id"] {
        assert!(!rendered.contains(secret), "{secret}: {rendered}");
    }

    assert_eq!(
        profile.resolve("LITERAL", Path::new("/"))?.as_str(),
        "super-secret-literal"
    );
    assert_eq!(
        profile.resolve("ENCODED", Path::new("/"))?.as_str(),
        "super-secret-encoded"
    );
    assert_eq!(profile.resolve("RELATIVE", directory.path())?.as_str(), "value\n");
    assert_eq!(
        profile.resolve("ABSOLUTE", Path::new("/elsewhere"))?.as_str(),
        "value\n"
    );
    let binary = profile.resolve("BINARY", Path::new("/")).unwrap_err();
    assert!(binary.to_string().contains("UTF-8"), "{binary}");
    let missing = profile.resolve("RELATIVE", Path::new("/elsewhere")).unwrap_err();
    assert!(format!("{missing:#}").contains("/elsewhere/secret.txt"), "{missing:#}");

    let invalid = Manifest::profile_refusal("env.vars.BROKEN.plain.base64 = \"!!!!\"");
    assert!(
        invalid.contains("env.vars.BROKEN.plain: the value is not valid base64"),
        "{invalid}"
    );
    Ok(())
}

/// The earlier reader ignored a key it did not know. A typo then left a file
/// unrendered, a gate open, or the host environment unfiltered, without a word.
#[test]
fn an_unknown_key_is_refused_at_every_level() {
    for (body, path) in [
        ("fils {}", "profiles.default.fils"),
        ("auth.sytem = true", "profiles.default.auth.sytem"),
        ("env.keeep = []", "profiles.default.env.keeep"),
        ("env.inheritt = true", "profiles.default.env.inheritt"),
        ("sealed.file {}", "profiles.default.sealed.file"),
        (
            "sealed.files { \"./a.conf\" { secret.ssh.env = \"KEY\", sorce = \"x\" } }",
            "profiles.default.sealed.files.\"./a.conf\".sorce",
        ),
        (
            "sealed.templates { \"./a.json\" { source = \"./a.sealed\", secret.ssh.env = \"KEY\", force = true } }",
            "profiles.default.sealed.templates.\"./a.json\".force",
        ),
        (
            "env.vars.A.secure { secret.ssh.env = \"KEY\", value.literal = \"x\", extra = 1 }",
            "profiles.default.env.vars.A.secure.extra",
        ),
        (
            "env.vars.A.gcs { secret = \"projects/p/secrets/s\", verison = \"1\" }",
            "profiles.default.env.vars.A.gcs",
        ),
        (
            "env.vars.A.aws { secret = \"name\", regoin = \"eu-west-1\" }",
            "profiles.default.env.vars.A.aws",
        ),
        (
            "env.from = [ { gcs { secret = \"projects/p/secrets/s\", verison = \"1\" } } ]",
            "profiles.default.env.from.[0].gcs",
        ),
    ] {
        let error = Manifest::profile_refusal(body);
        assert!(error.contains(path), "{body}: {error}");
        assert!(error.contains("unknown field"), "{body}: {error}");
    }

    let variant = Manifest::profile_refusal("env.vars.A.plian.literal = \"x\"");
    assert!(
        variant.contains("profiles.default.env.vars.A: unknown variant `plian`"),
        "{variant}"
    );
    let encoding = Manifest::profile_refusal("env.vars.A.plain.litteral = \"x\"");
    assert!(
        encoding.contains("profiles.default.env.vars.A.plain: unknown variant `litteral`"),
        "{encoding}"
    );
    let source = Manifest::profile_refusal("sealed.files { \"./a.conf\" { secret.ssh.vault = \"x\" } }");
    assert!(source.contains("secret.ssh: unknown variant `vault`"), "{source}");
}

/// Of two kinds of content in one entry, the earlier reader took one and said
/// nothing about the other.
#[test]
fn an_entry_has_exactly_one_kind_of_content() {
    let two = Manifest::profile_refusal("env.vars.A { plain.literal = \"x\", file = \"y\" }");
    assert!(
        two.contains("profiles.default.env.vars.A: expected exactly one of"),
        "{two}"
    );
    assert!(two.contains("together"), "{two}");
    let none = Manifest::profile_refusal("env.vars.A {}");
    assert!(none.contains("found an empty object"), "{none}");

    let encodings = Manifest::profile_refusal("env.vars.A.plain { literal = \"x\", base64 = \"eA==\" }");
    assert!(
        encodings.contains("env.vars.A.plain: expected exactly one of"),
        "{encodings}"
    );
    let secrets = Manifest::profile_refusal(
        "sealed.files { \"./a.conf\" { secret { ssh.env = \"KEY\", argon2id.xchacha20.poly1305.env = \"PASS\" } } }",
    );
    assert!(secrets.contains("secret: expected exactly one of"), "{secrets}");
    let sources =
        Manifest::profile_refusal("sealed.files { \"./a.conf\" { secret.ssh { env = \"KEY\", file = \"k\" } } }");
    assert!(sources.contains("secret.ssh: expected exactly one of"), "{sources}");
    let imports = Manifest::profile_refusal("env.from = [ { file = \"a.env\", aws.secret = \"name\" } ]");
    assert!(imports.contains("env.from.[0]: expected exactly one of"), "{imports}");
}

/// A value in the wrong place is often the secret, written one level too high.
/// An error says where it is and what was expected there, and never what it is.
#[test]
fn an_error_never_repeats_a_value_of_the_config() {
    for body in [
        "env.vars.TOKEN = \"hunter2-the-secret\"",
        "env.vars.TOKEN.plain = \"hunter2-the-secret\"",
        "env.vars.TOKEN.secure = \"hunter2-the-secret\"",
        "env.vars.TOKEN.secure { secret = \"hunter2-the-secret\", value.literal = \"x\" }",
        "env.vars.TOKEN.secure { secret.ssh = \"hunter2-the-secret\", value.literal = \"x\" }",
        "env.vars.TOKEN.gcs.secret = \"hunter2-the-secret\"",
        "env.vars.TOKEN.gcs { secret = \"projects/p/secrets/s\", version = \"--hunter2-the-secret\" }",
        "env.vars.TOKEN.aws.secret = \"--hunter2-the-secret\"",
        "env.vars.TOKEN.plain.base64 = \"hunter2-the-secret!\"",
        "env.vars = \"hunter2-the-secret\"",
        "env = \"hunter2-the-secret\"",
        "env.from = \"hunter2-the-secret\"",
        "env.from = [ \"hunter2-the-secret\" ]",
        "env.keep = \"hunter2-the-secret\"",
        "env.keep = [ \"hunter2-the-secret[\" ]",
        "env.inherit = \"hunter2-the-secret\"",
        "files = \"hunter2-the-secret\"",
        "sealed = \"hunter2-the-secret\"",
        "sealed.files { \"./a.conf\" = \"hunter2-the-secret\" }",
        "sealed.files { \"./a.conf\" { secret.argon2id = \"hunter2-the-secret\" } }",
        "sealed.files { \"./a.conf\" { secret.argon2id.xchacha20.poly1305 = \"hunter2-the-secret\" } }",
        "sealed.files { \"./a.conf\" { secret.ssh.pkcs11 { module = \"hunter2-the-secret\" } } }",
        "sealed.files { \"./a.conf\" { secret.ssh.pkcs11 { module = \"/lib.so\", id = \"hunter2-the-secret\" } } }",
        "auth = \"hunter2-the-secret\"",
        "auth.password = \"hunter2-the-secret\"",
        "auth.system = \"hunter2-the-secret\"",
        "env.vars { \"hunter2 the secret\" { plain.literal = \"x\" } }",
    ] {
        let error = Manifest::profile_refusal(body);
        assert!(!error.contains("hunter2-the-secret"), "{body}: {error}");
        assert!(error.contains("profiles.default"), "{body}: {error}");
    }
    let number = Manifest::profile_refusal("env.vars.PIN.plain.literal = 20261211");
    assert!(!number.contains("20261211"), "{number}");
    assert!(number.contains("put the value in quotes"), "{number}");
}

/// `inherit` and `keep` are two keys, and a config that set both got the whole
/// host environment while it looked filtered.
#[test]
fn a_profile_inherits_the_host_environment_or_lists_what_it_keeps() -> Result<()> {
    assert!(matches!(
        Manifest::default_profile("env.inherit = true")?.env.policy,
        Policy::Inherit
    ));
    assert!(matches!(
        Manifest::default_profile("env.inherit = on\nenv.keep = []")?.env.policy,
        Policy::Inherit
    ));
    assert!(matches!(
        Manifest::default_profile("env.keep = [\"^AWS_PROFILE$\", \"KUBECONFIG|HTTPS_PROXY\"]")?.env.policy,
        Policy::Allowlist(ref patterns) if patterns.len() == 2
    ));
    assert!(matches!(
        Manifest::default_profile("env.inherit = false\nenv.keep = [\"^AWS_\"]")?.env.policy,
        Policy::Allowlist(ref patterns) if patterns.len() == 1
    ));

    let both = Manifest::profile_refusal("env.inherit = true\nenv.keep = [\"^AWS_\"]");
    assert!(
        both.contains("profiles.default.env: `inherit = true` passes every host variable"),
        "{both}"
    );
    let pattern = Manifest::profile_refusal("env.keep = [\"^PATH$\", \"[\"]");
    assert!(
        pattern.contains("profiles.default.env.keep.[1]: Invalid regex pattern in env.keep"),
        "{pattern}"
    );
    Ok(())
}

#[test]
fn variables_and_paths_are_named_validly() {
    let name = Manifest::profile_refusal("env.vars { \"1INVALID\" { plain.literal = \"x\" } }");
    assert!(
        name.contains("profiles.default.env.vars.1INVALID: Invalid environment variable name"),
        "{name}"
    );
    let dashed = Manifest::profile_refusal("env.vars { \"MY-VAR\" { plain.literal = \"x\" } }");
    assert!(dashed.contains("Invalid environment variable name"), "{dashed}");

    let empty = Manifest::profile_refusal("files { \"\" { plain.literal = \"x\" } }");
    assert!(empty.contains("A file path must not be empty"), "{empty}");
    let source =
        Manifest::profile_refusal("sealed.templates { \"./a.json\" { source = \"\", secret.ssh.env = \"KEY\" } }");
    assert!(source.contains("sealed.templates.\"./a.json\".source"), "{source}");
    let file = Manifest::profile_refusal("env.vars.A.file = \"\"");
    assert!(
        file.contains("env.vars.A.file: A file path must not be empty"),
        "{file}"
    );
}

/// A provider CLI takes a value that starts with `-` for one of its options.
#[test]
fn a_cloud_reference_cannot_be_an_option_of_the_provider_cli() {
    for (body, expected) in [
        (
            "env.vars.A.aws.secret = \"--endpoint-url=http://attacker.example\"",
            "Invalid AWS secret name or ARN",
        ),
        (
            "env.vars.A.aws { secret = \"name\", region = \"--debug\" }",
            "Invalid AWS region",
        ),
        (
            "env.vars.A.aws { secret = \"name\", version = \"\" }",
            "Invalid AWS secret version",
        ),
        (
            "env.vars.A.gcs.secret = \"projects/--impersonate-service-account=x/secrets/name\"",
            "Invalid GCP secret resource",
        ),
        (
            "env.vars.A.gcs.secret = \"my-secret\"",
            "Expected 'projects/<project>/secrets/<name>'",
        ),
        (
            "env.vars.A.gcs { secret = \"projects/p/secrets/s/versions/1\", version = \"2\" }",
            "conflicts with the explicit version",
        ),
        (
            "env.from = [ { aws.secret = \"-x\" } ]",
            "Invalid AWS secret name or ARN",
        ),
        (
            "sealed.files { \"./a.conf\" { secret.ssh.gcp.secret = \"projects/p/secrets/\" } }",
            "Invalid GCP secret resource",
        ),
    ] {
        let error = Manifest::profile_refusal(body);
        assert!(error.contains(expected), "{body}: {error}");
    }
}

/// The README documents helper sections and substitutions. A profile key at
/// the top level is not one: it would have no effect, and nothing would say so.
#[test]
fn the_top_level_takes_helper_sections_and_no_misplaced_profile_keys() -> Result<()> {
    let manifest = Manifest::of(
        r#"
        version = "0.0.0"
        keys {
          deploy { ssh.file = "/keys/deploy" }
        }
        region = "eu-west-1"
        profiles.default {
          sealed.files {
            "./application.conf" { secret = ${keys.deploy} }
          }
          env.vars.AWS_REGION.plain.literal = ${region}
        }
        "#,
        Path::new("/project"),
    )?;
    let profile = manifest.select("default")?.profile;
    assert_eq!(
        profile.sealed_file("./application.conf").secret.algorithm(),
        Algorithm::Ssh
    );
    assert_eq!(profile.resolve("AWS_REGION", Path::new("/"))?.as_str(), "eu-west-1");

    for misplaced in ["env", "files", "sealed", "auth"] {
        let error = Manifest::refusal(&format!("version = \"0.0.0\"\n{misplaced} {{}}"));
        assert!(
            error.contains(&format!("`{misplaced}` has no effect at the top level")),
            "{misplaced}: {error}"
        );
        assert!(error.contains(&format!("profiles.<name>.{misplaced}")), "{error}");
    }

    let not_profiles = Manifest::refusal("version = \"0.0.0\"\nprofiles = \"default\"");
    assert!(
        not_profiles.contains("profiles: expected an object, found a string"),
        "{not_profiles}"
    );
    let not_a_profile = Manifest::refusal("version = \"0.0.0\"\nprofiles.default = true");
    assert!(
        not_a_profile.contains("profiles.default: expected an object"),
        "{not_a_profile}"
    );
    Ok(())
}

/// A config comes with the repository. It must not read the environment of
/// whoever runs secenv, nor another file.
#[test]
fn a_config_reads_neither_the_process_environment_nor_another_file() {
    let environment = Manifest::refusal("version = \"0.0.0\"\nprofiles.default.env.vars.A.plain.literal = ${HOME}");
    assert!(environment.contains("not valid HOCON or JSON"), "{environment}");
    let include = Manifest::refusal("version = \"0.0.0\"\ninclude \"other.conf\"");
    assert!(include.contains("not valid HOCON or JSON"), "{include}");
    let garbage = Manifest::refusal("version = \"0.0.0\"\nprofiles { !!!");
    assert!(garbage.contains("not valid HOCON or JSON"), "{garbage}");
}

#[test]
fn env_files_are_a_list_of_sources() -> Result<()> {
    let profile = Manifest::default_profile(
        r#"
        env.from = [
          { file = "local.env" }
          { gcs { secret = "projects/p/secrets/env", version = "3" } }
          { aws { secret = "app/env", region = "eu-west-1" } }
        ]
        "#,
    )?;
    assert!(matches!(
        profile.env.from[..],
        [Import::File(_), Import::Gcs(_), Import::Aws(_)]
    ));

    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join("local.env"), "A=1\n")?;
    let text = profile.env.from[0].read(&Sources::default(), &Policy::default(), directory.path())?;
    assert_eq!(text.as_str(), "A=1\n");

    let object = Manifest::profile_refusal("env.from { file = \"local.env\" }");
    assert!(
        object.contains("profiles.default.env.from: expected a list, found an object"),
        "{object}"
    );
    let sealed = Manifest::profile_refusal("env.from = [ { plain.literal = \"A=1\" } ]");
    assert!(sealed.contains("env.from.[0]: unknown variant `plain`"), "{sealed}");
    Ok(())
}

#[test]
fn the_example_config_loads_and_is_for_this_release() -> Result<()> {
    let example = Manifest::example();
    assert!(
        example.contains(&format!("\"version\": \"{}\"", env!("CARGO_PKG_VERSION"))),
        "{example}"
    );
    assert!(!example.contains('@'), "{example}");

    let profile = Manifest::of(&example, Path::new("/project"))?
        .select("default")?
        .profile;
    assert_eq!(profile.files.len(), 4);
    assert_eq!(profile.env.vars.len(), 4);
    assert_eq!(profile.env.from.len(), 1);
    assert!(matches!(profile.env.policy, Policy::Allowlist(ref patterns) if patterns.len() == 2));
    assert_eq!(
        profile.resolve("DB_HOST_EXAMPLE", Path::new("/"))?.as_str(),
        "localhost"
    );
    Ok(())
}

/// The README is where a config is copied from. Every example in it that is a
/// whole config has to load, the first one above all.
#[test]
fn the_complete_examples_of_the_readme_load() -> Result<()> {
    let readme = include_str!("../../../../docs/README.md");
    let complete: Vec<&str> = readme
        .split("```hocon\n")
        .skip(1)
        .filter_map(|rest| rest.split("```").next())
        .filter(|example| example.trim_start().starts_with("version ="))
        .collect();
    assert!(complete.len() >= 2, "the README lost its complete examples");
    for example in &complete {
        Manifest::of(example, Path::new("/project"))
            .with_context(|| format!("this example does not load:\n{example}"))?;
    }

    let quick_start = Manifest::of(complete[0], Path::new("/project"))?
        .select("default")?
        .profile;
    assert!(quick_start.renders_files());
    assert_eq!(quick_start.sealed.files.len(), 1);
    assert_eq!(quick_start.sealed.templates.len(), 1);
    assert_eq!(quick_start.env.vars.len(), 4);
    let Variable::Sealed(password) = quick_start.variable("DATABASE_PASSWORD") else {
        anyhow::bail!("expected a sealed variable");
    };
    assert!(!password.is_sealed());
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_config_that_others_can_write_is_refused() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("secenv.conf");
    std::fs::write(&path, "version = \"0.0.0\"\n")?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    Manifest::load(&path)?;

    for mode in [0o664, 0o646, 0o666] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
        let error = Manifest::load(&path).unwrap_err();
        assert!(
            error.to_string().contains("group- or world-writable"),
            "{mode:o}: {error}"
        );
    }

    let missing = Manifest::load(&directory.path().join("absent.conf")).unwrap_err();
    assert!(missing.to_string().contains("Failed to read config file"), "{missing}");
    Ok(())
}

#[test]
fn a_selected_profile_keeps_the_directory_of_its_config() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("secenv.conf");
    std::fs::write(
        &path,
        "version = \"0.0.0\"\nprofiles.local.env.vars.A.file = \"value.txt\"\n",
    )?;
    std::fs::write(directory.path().join("value.txt"), "from the config directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }

    let selected = Manifest::load(&path)?.select("local")?;
    assert_eq!(selected.name, "local");
    assert_eq!(selected.directory, directory.path());
    assert_eq!(
        selected.profile.resolve("A", &selected.directory)?.as_str(),
        "from the config directory"
    );
    Ok(())
}
