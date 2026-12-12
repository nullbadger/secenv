//! `secenv seal`: make the marker for a value of a profile.

use {
    super::Command,
    crate::{
        auth::Operation,
        environment::{Name, Sources},
        manifest::{Location, Selected, Variable, MAX_SECRET_BYTES},
        render::{Project, Setup},
        sealed::{Edit, Pointer},
    },
    anyhow::{Context, Result},
    std::io::{IsTerminal, Read, Write},
    zeroize::Zeroizing,
};

/// Where the value that is sealed comes from.
pub(super) enum Plaintext {
    /// It was an argument.
    Direct(Zeroizing<String>),
    /// It is piped in.
    Stdin,
}

impl From<Option<String>> for Plaintext {
    fn from(value: Option<String>) -> Self {
        match value {
            | Some(value) => Self::Direct(Zeroizing::new(value)),
            | None => Self::Stdin,
        }
    }
}

impl Plaintext {
    fn read(self) -> Result<Zeroizing<String>> {
        match self {
            | Self::Direct(plaintext) => Ok(plaintext),
            | Self::Stdin => {
                let stdin = std::io::stdin();
                if stdin.is_terminal() {
                    anyhow::bail!("No VALUE provided; pass it directly or pipe plaintext on stdin");
                }
                let mut plaintext = Zeroizing::new(String::new());
                // One byte more than the limit shows that there was more.
                stdin
                    .lock()
                    .take(MAX_SECRET_BYTES as u64 + 1)
                    .read_to_string(&mut plaintext)
                    .context("Failed to read plaintext from stdin")?;
                if plaintext.len() > MAX_SECRET_BYTES {
                    anyhow::bail!("Plaintext exceeds the {MAX_SECRET_BYTES} byte limit");
                }
                Ok(plaintext)
            },
        }
    }
}

pub(super) enum VariableInput {
    Seal(Plaintext),
    Wrap,
}

/// What is sealed. A JSON Pointer goes with a document only, and a document
/// that is rewritten takes no value from outside.
pub(super) enum Request {
    /// One selected string is replaced and the document is rewritten.
    Pointer { file: Location, edit: Edit },
    /// A marker for the sealed document `file` is printed.
    Document { file: Location, plaintext: Plaintext },
    /// A marker for the sealed variable `name` is printed.
    Variable { name: Name, input: VariableInput },
}

impl Request {
    pub(super) fn parse(matches: &mut clap::ArgMatches) -> Result<Self> {
        let file = matches.remove_one::<Location>("configured_file");
        let name = matches.remove_one::<Name>("environment_variable");
        let pointer = matches.remove_one::<Pointer>("path");
        let value = matches.remove_one::<String>("value");
        let wrap = matches.get_flag("wrap");
        match (file, name, pointer, value, wrap) {
            | (Some(file), None, Some(pointer), None, wrap) => Ok(Self::Pointer {
                file,
                edit: if wrap { Edit::Wrap(pointer) } else { Edit::Seal(pointer) },
            }),
            | (Some(_), None, None, _, true) => anyhow::bail!("--wrap with --for requires --path"),
            | (Some(file), None, None, value, false) => Ok(Self::Document {
                file,
                plaintext: value.into(),
            }),
            | (None, Some(name), None, None, true) => Ok(Self::Variable {
                name,
                input: VariableInput::Wrap,
            }),
            | (None, Some(name), None, value, false) => Ok(Self::Variable {
                name,
                input: VariableInput::Seal(value.into()),
            }),
            // The definition lets none of these through.
            | _ => anyhow::bail!("Use --for with a VALUE or with --path, or --env-var with a VALUE"),
        }
    }
}

/// One `secenv seal`.
pub(crate) struct Seal {
    selected: Selected,
    request: Request,
    password: Option<Zeroizing<String>>,
    sources: Sources,
}

impl Seal {
    pub(super) fn definition() -> clap::Command {
        clap::Command::new("seal")
            .about("Encrypts a value for a configured sealed document or profile environment variable.")
            .arg(Command::config_argument())
            .arg(Command::profile_argument())
            .arg(
                clap::Arg::new("configured_file")
                    .long("for")
                    .value_name("CONFIGURED_PATH")
                    .value_parser(|path: &str| Location::try_from(path.to_string()))
                    .help("Configured in-place path or template output path"),
            )
            .arg(
                clap::Arg::new("environment_variable")
                    .long("env-var")
                    .value_name("NAME")
                    .value_parser(|name: &str| Name::try_from(name.to_string()))
                    .help("Profile environment variable configured with sealed content"),
            )
            .arg(
                clap::Arg::new("path")
                    .long("path")
                    .value_name("JSON_POINTER")
                    .value_parser(clap::value_parser!(Pointer))
                    .requires("configured_file")
                    .conflicts_with("environment_variable")
                    .help("RFC 6901 JSON Pointer to replace in the configured source document"),
            )
            .arg(
                clap::Arg::new("wrap")
                    .long("wrap")
                    .action(clap::ArgAction::SetTrue)
                    .conflicts_with("value")
                    .help(
                        "Verify an existing marker and add auth.password protection (--env-var or --for with --path)",
                    ),
            )
            .arg(
                clap::Arg::new("value")
                    .value_name("VALUE")
                    .conflicts_with("path")
                    .help("Plaintext value to seal; reads piped stdin when omitted"),
            )
            .group(
                clap::ArgGroup::new("seal_target")
                    .args(["configured_file", "environment_variable"])
                    .required(true)
                    .multiple(false),
            )
            .arg(Command::password_argument())
    }

    pub(super) fn new(
        selected: Selected,
        request: Request,
        password: Option<Zeroizing<String>>,
        sources: Sources,
    ) -> Self {
        Self {
            selected,
            request,
            password,
            sources,
        }
    }

    /// Print the marker. secenv does not rewrite the config.
    pub(super) fn run(self) -> Result<()> {
        let Selected {
            name: profile_name,
            profile,
            directory,
        } = self.selected;
        let mut session = profile.auth.enforce(&profile_name, Operation::Seal, self.password)?;
        if matches!(
            self.request,
            Request::Pointer {
                edit: Edit::Wrap(_),
                ..
            } | Request::Variable {
                input: VariableInput::Wrap,
                ..
            }
        ) {
            session.wrapping_keys()?;
        }
        let (sources, policy) = (&self.sources, &profile.env.policy);
        // A document is checked against the project it is in. A variable is not in one.
        let project = || {
            if profile.sealed.is_empty() {
                anyhow::bail!("Profile '{profile_name}' has no sealed files");
            }
            Project::open(&directory, Setup::from_environment().ok())
        };

        let marker = match self.request {
            | Request::Pointer { file, edit } => {
                project()?.seal_path(&profile.sealed, &file, &edit, &mut session, sources, policy)?
            },
            | Request::Document { file, plaintext } => {
                let plaintext = plaintext.read()?;
                project()?.seal_value(&profile.sealed, &file, &plaintext, &session, sources, policy)?
            },
            | Request::Variable { name, input } => {
                let variable = profile.env.vars.get(&name).with_context(|| {
                    format!("Environment variable '{name}' is not configured in profile '{profile_name}'")
                })?;
                let Variable::Sealed(value) = variable else {
                    anyhow::bail!("Environment variable '{name}' is not configured as a sealed value");
                };
                match input {
                    | VariableInput::Seal(plaintext) => {
                        value.seal(&plaintext.read()?, &session, sources, policy, &directory)
                    },
                    | VariableInput::Wrap => value.wrap(&mut session, sources, policy, &directory),
                }
                .with_context(|| format!("Failed to seal environment variable '{name}'"))?
            },
        };
        writeln!(std::io::stdout().lock(), "{marker}").context("Failed to write sealed marker")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Request {
        fn of(arguments: &[&str]) -> Result<Self> {
            let words = ["seal"].into_iter().chain(arguments.iter().copied());
            Self::parse(&mut Seal::definition().try_get_matches_from(words)?)
        }
    }

    impl Plaintext {
        fn direct(&self) -> Option<&str> {
            match self {
                | Self::Direct(plaintext) => Some(plaintext.as_str()),
                | Self::Stdin => None,
            }
        }
    }

    #[test]
    fn a_value_is_sealed_for_a_document_or_for_a_variable() -> Result<()> {
        let Request::Document { file, plaintext } = Request::of(&["--for", "./application.conf", "password"])? else {
            anyhow::bail!("expected a document request");
        };
        assert_eq!(file.to_string(), "./application.conf");
        assert_eq!(plaintext.direct(), Some("password"));

        let Request::Variable {
            name,
            input: VariableInput::Seal(plaintext),
        } = Request::of(&["--env-var", "DATABASE_PASSWORD", "password"])?
        else {
            anyhow::bail!("expected a variable request");
        };
        assert_eq!(name.as_str(), "DATABASE_PASSWORD");
        assert_eq!(plaintext.direct(), Some("password"));
        Ok(())
    }

    #[test]
    fn without_a_value_the_plaintext_is_read_from_stdin() -> Result<()> {
        let Request::Document { plaintext, .. } = Request::of(&["--for", "./application.conf"])? else {
            anyhow::bail!("expected a document request");
        };
        assert!(matches!(plaintext, Plaintext::Stdin));
        let Request::Variable {
            input: VariableInput::Seal(plaintext),
            ..
        } = Request::of(&["--env-var", "TOKEN"])?
        else {
            anyhow::bail!("expected a variable request");
        };
        assert!(matches!(plaintext, Plaintext::Stdin));
        Ok(())
    }

    #[test]
    fn a_pointer_goes_with_a_document_and_takes_no_value() -> Result<()> {
        let Request::Pointer {
            file,
            edit: Edit::Seal(pointer),
        } = Request::of(&["--for", "./application.conf", "--path", "/database/password"])?
        else {
            anyhow::bail!("expected a pointer request");
        };
        assert_eq!(file.to_string(), "./application.conf");
        assert_eq!(pointer.to_string(), "/database/password");
        for invalid in ["password", "/bad~", "/a~2b", "/~0~~1"] {
            assert!(Request::of(&["--for", "./application.conf", "--path", invalid]).is_err());
        }

        for refused in [
            &[
                "--for",
                "./application.conf",
                "password",
                "--path",
                "/database/password",
            ][..],
            &["--env-var", "DATABASE_PASSWORD", "--path", "/password"],
            &["--wrap", "--for", "./application.conf"],
            &["--wrap", "--env-var", "TOKEN", "plaintext"],
            &["--path", "/password"],
            &["--for", "./application.conf", "--env-var", "DATABASE_PASSWORD"],
            &["--file", "./application.conf"],
            &["password"],
            &[],
        ] {
            assert!(Request::of(refused).is_err(), "{refused:?}");
        }
        Ok(())
    }

    /// A name or a path that no config can hold is refused with the arguments,
    /// before a config is read.
    #[test]
    fn a_target_that_no_config_can_name_is_refused() {
        assert!(Request::of(&["--env-var", "1INVALID", "value"]).is_err());
        assert!(Request::of(&["--env-var", "A=B", "value"]).is_err());
        assert!(Request::of(&["--for", "", "value"]).is_err());
    }

    #[test]
    fn a_profile_password_is_accepted_beside_a_value() -> Result<()> {
        let words = [
            "seal",
            "--env-var",
            "TOKEN",
            "--password",
            "profile-secret",
            "sealed-value",
        ];
        let mut matches = Seal::definition().try_get_matches_from(words)?;
        assert_eq!(
            Command::password(&mut matches).as_deref().map(String::as_str),
            Some("profile-secret")
        );
        let Request::Variable {
            input: VariableInput::Seal(plaintext),
            ..
        } = Request::parse(&mut matches)?
        else {
            anyhow::bail!("expected a variable request");
        };
        assert_eq!(plaintext.direct(), Some("sealed-value"));
        Ok(())
    }
}
