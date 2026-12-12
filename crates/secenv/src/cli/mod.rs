//! The command line: what the person asked for, as types, and the code that
//! does it.

mod init;
mod reference;
mod seal;
mod unlock;

#[cfg(test)]
mod end_to_end;

use {
    crate::{
        auth::PasswordVerifier,
        environment::Sources,
        manifest::{Manifest, Selected},
        process::{Host, Startup},
        render::{Guard, Project},
    },
    anyhow::{Context, Result},
    path_clean::PathClean,
    std::{
        io::Write,
        path::{Path, PathBuf},
        process::ExitCode,
    },
    zeroize::Zeroizing,
};

/// What one invocation of secenv does.
pub(crate) enum Command {
    Manual(reference::Manual),
    Completion(reference::Completion),
    Unlock(unlock::Unlock),
    Seal(seal::Seal),
    Init(init::Init),
    /// Print an Argon2id verifier for `profiles.<name>.auth.password`.
    AuthPassword,
    /// Internal. secenv starts this as a second process. It undoes `journal` if
    /// the first process is killed.
    CleanupGuard {
        journal: PathBuf,
    },
}

impl Command {
    /// Run secenv with the arguments of this process.
    pub(crate) fn main() -> ExitCode {
        let done = Startup::take()
            .context("secenv was started twice in one process")
            .and_then(|startup| Self::parse(Self::definition().get_matches(), &startup)?.run(startup));
        match done {
            | Ok(code) => code,
            | Err(error) => {
                Host::report(format_args!("Error: {error:?}"));
                ExitCode::FAILURE
            },
        }
    }

    fn parse(mut matches: clap::ArgMatches, startup: &Startup) -> Result<Self> {
        let (name, mut matches) = matches.remove_subcommand().context("Missing command")?;
        match name.as_str() {
            | "man" => Ok(Self::Manual(reference::Manual::parse(&mut matches)?)),
            | "autocomplete" => Ok(Self::Completion(reference::Completion::parse(&mut matches)?)),
            | "unlock" => {
                let action = unlock::Action::parse(&mut matches)?;
                let password = Self::password(&mut matches);
                let (selected, sources) = Self::profile(&mut matches, startup)?;
                Ok(Self::Unlock(unlock::Unlock::new(selected, action, password, sources)?))
            },
            | "seal" => {
                let request = seal::Request::parse(&mut matches)?;
                let password = Self::password(&mut matches);
                let (selected, sources) = Self::profile(&mut matches, startup)?;
                Ok(Self::Seal(seal::Seal::new(selected, request, password, sources)))
            },
            | "auth" => match matches.subcommand_name() {
                | Some("password") => Ok(Self::AuthPassword),
                | _ => anyhow::bail!("unknown auth command"),
            },
            | "init" => Ok(Self::Init(init::Init::parse(&mut matches)?)),
            | Guard::SUBCOMMAND => Ok(Self::CleanupGuard {
                journal: matches.remove_one("journal").context("Missing journal path")?,
            }),
            | _ => anyhow::bail!("unknown command"),
        }
    }

    fn run(self, startup: Startup) -> Result<ExitCode> {
        match self {
            | Self::Manual(manual) => manual.write()?,
            | Self::Completion(completion) => completion.write()?,
            | Self::Unlock(unlock) => return unlock.run(startup),
            | Self::Seal(seal) => seal.run()?,
            | Self::Init(init) => init.run()?,
            | Self::AuthPassword => Self::print_verifier()?,
            | Self::CleanupGuard { journal } => Self::guard(&journal)?,
        }
        Ok(ExitCode::SUCCESS)
    }

    /// The cleanup guard. It waits until the secenv that started it is gone, stops
    /// the command that secenv left behind, and undoes its journal.
    fn guard(journal: &Path) -> Result<()> {
        let abandoned = Guard::wait_for_parent();
        #[cfg(unix)]
        if let Some(command) = abandoned {
            command.stop(crate::child::Running::GRACE);
        }
        #[cfg(not(unix))]
        let _ = abandoned;
        Project::recover_journal(journal)
    }

    /// The verifier goes to stdout alone, so it can be piped. secenv does not
    /// rewrite the config.
    fn print_verifier() -> Result<()> {
        let verifier = PasswordVerifier::prompt_new()?;
        Host::report(format_args!(
            "Paste this verifier into profiles.<name>.auth.password. secenv does not rewrite the config."
        ));
        writeln!(std::io::stdout().lock(), "{}", verifier.as_str()).context("Failed to write profile password verifier")
    }

    /// The profile that `--config` and `--profile` name, and the secret-source
    /// variables of the config.
    ///
    /// The variables of every profile are taken out of this process here, before
    /// any other thread exists and whichever profile runs.
    fn profile(matches: &mut clap::ArgMatches, startup: &Startup) -> Result<(Selected, Sources)> {
        let config: PathBuf = matches.remove_one("config").context("Missing config path")?;
        let name: String = matches.remove_one("profile").context("Missing profile name")?;
        let manifest = Manifest::load(&Self::absolute(config)?)?;
        let sources = Sources::capture(manifest.source_variables().cloned(), startup);
        Ok((manifest.select(&name)?, sources))
    }

    fn password(matches: &mut clap::ArgMatches) -> Option<Zeroizing<String>> {
        matches.remove_one::<String>("password").map(Zeroizing::new)
    }

    /// The path as it was given, from the working directory. Links are not
    /// resolved.
    fn absolute(path: PathBuf) -> Result<PathBuf> {
        if path.is_absolute() {
            return Ok(path.clean());
        }
        let directory = std::env::current_dir().context("Failed to read the working directory")?;
        Ok(directory.join(path).clean())
    }

    /// Every command, with the one that secenv starts itself. Arguments are parsed
    /// with this.
    fn definition() -> clap::Command {
        Self::public().subcommand(
            clap::Command::new(Guard::SUBCOMMAND)
                .about("Internal. Finishes the cleanup of a secenv process that was killed.")
                .hide(true)
                .arg(
                    clap::Arg::new("journal")
                        .long("journal")
                        .required(true)
                        .value_parser(clap::value_parser!(PathBuf)),
                ),
        )
    }

    /// The commands a person runs. The manual and the shell completions describe
    /// these, so they never offer the internal one.
    fn public() -> clap::Command {
        clap::Command::new(env!("CARGO_PKG_NAME"))
            .version(env!("CARGO_PKG_VERSION"))
            .about(env!("CARGO_PKG_DESCRIPTION"))
            .author("cchexcode <alexanderh.weber@outlook.com>")
            .propagate_version(true)
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(reference::Manual::definition())
            .subcommand(reference::Completion::definition())
            .subcommand(unlock::Unlock::definition())
            .subcommand(seal::Seal::definition())
            .subcommand(
                clap::Command::new("auth")
                    .about("Profile authentication helpers.")
                    .subcommand_required(true)
                    .arg_required_else_help(true)
                    .subcommand(
                        clap::Command::new("password").about("Print an Argon2id verifier for a profile password."),
                    ),
            )
            .subcommand(init::Init::definition())
    }

    fn config_argument() -> clap::Arg {
        clap::Arg::new("config")
            .short('c')
            .long("config")
            .default_value("secenv.conf")
            .value_parser(clap::value_parser!(PathBuf))
    }

    fn profile_argument() -> clap::Arg {
        clap::Arg::new("profile")
            .short('p')
            .long("profile")
            .default_value("default")
    }

    fn password_argument() -> clap::Arg {
        clap::Arg::new("password")
            .long("password")
            .value_name("PASSWORD")
            .help("Profile password required by auth.password; not a sealed-value passphrase")
    }

    /// An output directory for generated reference files.
    fn output_argument() -> clap::Arg {
        clap::Arg::new("out")
            .short('o')
            .long("out")
            .required(true)
            .value_parser(clap::value_parser!(PathBuf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_definition_is_consistent() {
        Command::definition().debug_assert();
        Command::public().debug_assert();
    }

    #[test]
    fn a_command_is_required() {
        assert!(Command::definition().try_get_matches_from(["secenv"]).is_err());
        assert!(Command::definition().try_get_matches_from(["secenv", "auth"]).is_err());
        assert!(Command::definition()
            .try_get_matches_from(["secenv", "auth", "password"])
            .is_ok());
    }

    /// The guard is started by secenv with exactly these words.
    #[test]
    fn the_guard_command_is_parsed_and_hidden() {
        let matches = Command::definition()
            .try_get_matches_from(["secenv", Guard::SUBCOMMAND, "--journal", "/state/1-a.journal"])
            .unwrap();
        let (name, mut guard) = matches.subcommand().map(|(name, guard)| (name, guard.clone())).unwrap();
        assert_eq!(name, Guard::SUBCOMMAND);
        assert_eq!(
            guard.remove_one::<PathBuf>("journal"),
            Some(PathBuf::from("/state/1-a.journal"))
        );

        let help = Command::definition().render_long_help().to_string();
        assert!(!help.contains(Guard::SUBCOMMAND), "{help}");
        assert!(Command::public().find_subcommand(Guard::SUBCOMMAND).is_none());
    }

    #[test]
    fn a_relative_path_starts_at_the_working_directory_and_is_cleaned() -> Result<()> {
        assert_eq!(
            Command::absolute(PathBuf::from("/a/b/../c/./d"))?,
            PathBuf::from("/a/c/d")
        );
        let relative = Command::absolute(PathBuf::from("x/../secenv.conf"))?;
        assert_eq!(relative, std::env::current_dir()?.join("secenv.conf"));
        Ok(())
    }
}
