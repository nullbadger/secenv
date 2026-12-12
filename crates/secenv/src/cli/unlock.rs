//! `secenv unlock`: give a command the variables and the files of a profile.

use {
    super::Command,
    crate::{
        auth::Operation,
        child,
        environment::{Sources, Variables},
        manifest::Selected,
        process::{Host, Startup, StopSignal},
        render::{Project, Setup},
        ssh::Keyring,
    },
    anyhow::{Context, Result},
    std::{io::Write, num::NonZeroU64, process::ExitCode, time::Duration},
    zeroize::Zeroizing,
};

/// What is done with the unlocked profile.
pub(super) enum Action {
    /// Print the variables as `export` lines for `eval`.
    Print,
    Run {
        command: child::Command,
        /// How long the command may run.
        timeout: Option<NonZeroU64>,
        /// An existing file at an output path is replaced while the command runs,
        /// and put back afterwards.
        force: bool,
    },
}

impl Action {
    pub(super) fn parse(matches: &mut clap::ArgMatches) -> Result<Self> {
        let Some(words) = matches.remove_many::<String>("command") else {
            // The definition lets neither a timeout nor --force through without a command.
            return Ok(Self::Print);
        };
        Ok(Self::Run {
            command: child::Command::try_from(words.collect::<Vec<_>>())?,
            timeout: matches.remove_one("timeout"),
            force: matches.get_flag("force"),
        })
    }
}

/// How an unlock ended.
enum Outcome {
    Printed,
    /// secenv was asked to stop while no command ran.
    Interrupted(StopSignal),
    Command(child::Outcome),
}

impl Outcome {
    fn summary(&self) -> String {
        match self {
            | Self::Printed => "printed exports".to_string(),
            | Self::Interrupted(signal) => format!("interrupt {}", signal.exit_code()),
            | Self::Command(outcome) => outcome.summary(),
        }
    }

    fn exit_code(&self) -> ExitCode {
        match self {
            | Self::Printed => ExitCode::SUCCESS,
            | Self::Interrupted(signal) => ExitCode::from(signal.exit_code()),
            | Self::Command(outcome) => outcome.exit_code(),
        }
    }
}

/// One `secenv unlock`. A profile that renders files is never only printed.
pub(crate) struct Unlock {
    selected: Selected,
    action: Action,
    password: Option<Zeroizing<String>>,
    sources: Sources,
}

impl Unlock {
    pub(super) fn definition() -> clap::Command {
        clap::Command::new("unlock")
            .about("Unlocks encrypted values and optionally executes a command.")
            .arg(Command::config_argument())
            .arg(Command::profile_argument())
            .arg(
                clap::Arg::new("force")
                    .short('f')
                    .long("force")
                    .action(clap::ArgAction::SetTrue)
                    .requires("command")
                    .help("Overwrite existing files defined in the manifest"),
            )
            .arg(
                clap::Arg::new("timeout")
                    .long("timeout")
                    .value_name("SECONDS")
                    .value_parser(clap::value_parser!(NonZeroU64))
                    .requires("command")
                    .help("Maximum subcommand runtime in seconds"),
            )
            .arg(Command::password_argument())
            .arg(
                clap::Arg::new("command")
                    .help("Command to execute with environment variables set")
                    .num_args(1..)
                    .last(true)
                    .value_name("COMMAND"),
            )
    }

    /// Printed variables stay with the shell that evaluates them. A file would
    /// have to stay on disk as well, and nothing would take it away again, so a
    /// profile with files needs a command.
    pub(super) fn new(
        selected: Selected,
        action: Action,
        password: Option<Zeroizing<String>>,
        sources: Sources,
    ) -> Result<Self> {
        if matches!(action, Action::Print) && selected.profile.renders_files() {
            anyhow::bail!(
                "Profile '{}' renders temporary or sealed files. Pass a command so plaintext exists only while that \
                 command runs.",
                selected.name
            );
        }
        Ok(Self {
            selected,
            action,
            password,
            sources,
        })
    }

    pub(super) fn run(self, startup: Startup) -> Result<ExitCode> {
        let Self {
            selected,
            action,
            password,
            sources,
        } = self;
        // The gate comes before everything else, and before the runtime: the system
        // prompt needs the main thread of the process.
        selected
            .profile
            .auth
            .enforce(&selected.name, Operation::Unlock, password)?;
        startup
            .into_runtime()?
            .block_on(Self::unlock(selected, action, sources))
    }

    async fn unlock(selected: Selected, action: Action, sources: Sources) -> Result<ExitCode> {
        let Selected { profile, directory, .. } = selected;
        let policy = &profile.env.policy;
        let mut keyring = Keyring::default();

        // Only a profile that renders files needs the crash journal.
        let recovery = match Setup::from_environment() {
            | Ok(setup) => Some(setup),
            | Err(error) if profile.renders_files() => {
                return Err(
                    error.context("Cannot render secret files, because a run that is killed could not be cleaned up")
                );
            },
            | Err(_) => None,
        };
        let mut project = Project::open(&directory, recovery)?;
        let plan = project.plan(&profile, matches!(action, Action::Run { force: true, .. }))?;

        let mut variables = Variables::default();
        for import in &profile.env.from {
            variables.extend_from(&import.read(&sources, policy, &directory)?)?;
        }
        variables.remove_sources(sources.names());
        for (name, variable) in &profile.env.vars {
            let value = variable
                .resolve(&mut keyring, &sources, policy, &directory)
                .with_context(|| format!("Failed to resolve environment variable '{name}'"))?;
            variables.insert(name.clone(), value)?;
        }
        // Remote and interactive sources are resolved before any plaintext file
        // exists. Signals keep their default behaviour until here.
        let plan = plan.resolve(&mut keyring, &sources, policy, &directory)?;

        let (signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let listener = tokio::spawn(StopSignal::listen(ready_tx, signal_tx));
        ready_rx.await.context("Failed to initialize signal handling")??;

        let mut interrupted = None;
        let rendered = project.render(plan, &mut keyring, || {
            if interrupted.is_none() {
                interrupted = signals.try_recv().ok();
            }
            interrupted.is_some()
        });

        let execution: Result<Outcome> = async {
            if let Some(signal) = interrupted {
                return Ok(Outcome::Interrupted(signal));
            }
            rendered?;
            if let Ok(signal) = signals.try_recv() {
                return Ok(Outcome::Interrupted(signal));
            }
            match &action {
                | Action::Run { command, timeout, .. } => {
                    let running = command.spawn(&variables, policy, &sources)?;
                    // A guard that is gone costs the cleanup after a kill, not this run.
                    let mut watch = |target| {
                        if let Err(error) = project.watch_command(target) {
                            Host::report(format_args!("WARNING: {error:#}"));
                        }
                    };
                    watch(running.target());
                    let duration = timeout.map(|seconds| Duration::from_secs(seconds.get()));
                    let outcome = running.wait(duration, &mut signals).await;
                    watch(None);
                    outcome.map(Outcome::Command)
                },
                | Action::Print => Self::print(&variables, &mut signals),
            }
        }
        .await;

        let restored = project.finish();
        keyring.clear();

        listener.abort();
        let _ = listener.await;
        let late_interrupt = signals.try_recv().ok();

        let outcome = match (execution, restored) {
            | (Ok(outcome), Ok(())) => late_interrupt.map(Outcome::Interrupted).unwrap_or(outcome),
            | (Err(execution), Err(restore)) => {
                return Err(restore).context(format!("Command also failed: {execution:#}"));
            },
            | (Err(execution), Ok(())) => return Err(execution),
            | (Ok(outcome), Err(restore)) => {
                let outcome = late_interrupt.map(Outcome::Interrupted).unwrap_or(outcome);
                return Err(restore).context(format!("Command finished with {}", outcome.summary()));
            },
        };
        Ok(outcome.exit_code())
    }

    fn print(variables: &Variables, signals: &mut tokio::sync::mpsc::UnboundedReceiver<StopSignal>) -> Result<Outcome> {
        let stdout = std::io::stdout();
        let mut stdout = stdout.lock();
        for export in variables.exports() {
            if let Ok(signal) = signals.try_recv() {
                return Ok(Outcome::Interrupted(signal));
            }
            writeln!(stdout, "{export}").context("Failed to write environment exports")?;
        }
        Ok(Outcome::Printed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Action {
        fn of(arguments: &[&str]) -> Result<Self> {
            let words = ["unlock"].into_iter().chain(arguments.iter().copied());
            Self::parse(&mut Unlock::definition().try_get_matches_from(words)?)
        }
    }

    #[test]
    fn without_a_command_the_variables_are_printed() -> Result<()> {
        assert!(matches!(Action::of(&[])?, Action::Print));
        assert!(matches!(Action::of(&["--profile", "local"])?, Action::Print));
        Ok(())
    }

    #[test]
    fn a_command_takes_a_timeout_and_force() -> Result<()> {
        let Action::Run {
            timeout: None,
            force: false,
            ..
        } = Action::of(&["--", "true"])?
        else {
            anyhow::bail!("a plain command was not parsed as one");
        };
        let Action::Run { timeout, force, .. } = Action::of(&["--timeout", "3", "--force", "--", "sh", "-c", "true"])?
        else {
            anyhow::bail!("a command was not parsed as one");
        };
        assert_eq!(timeout, NonZeroU64::new(3));
        assert!(force);
        Ok(())
    }

    /// Neither flag means anything when no command runs.
    #[test]
    fn a_timeout_and_force_need_a_command_and_a_timeout_is_positive() {
        assert!(Action::of(&["--timeout", "1"]).is_err());
        assert!(Action::of(&["--force"]).is_err());
        assert!(Action::of(&["--timeout", "0", "--", "true"]).is_err());
        assert!(Action::of(&["--timeout", "soon", "--", "true"]).is_err());
        assert!(Action::of(&["--", ""]).is_err());
    }

    /// Printed variables are the shell's to keep. A printed profile that also
    /// renders files would leave the files with nobody.
    #[test]
    fn a_profile_that_renders_files_is_never_only_printed() -> Result<()> {
        let select =
            |text: &str| crate::manifest::Manifest::of(text, std::path::Path::new("/project"))?.select("default");
        let with_file = "version = \"0.0.0\"\nprofiles.default.files { \"secret.txt\" { plain.literal = \"text\" } }";
        let variables_only = "version = \"0.0.0\"\nprofiles.default.env.vars.NAME.plain.literal = \"text\"";

        let Err(error) = Unlock::new(select(with_file)?, Action::Print, None, Sources::default()) else {
            anyhow::bail!("a profile with a file was accepted for printing");
        };
        assert!(error.to_string().contains("Pass a command"), "{error}");
        assert!(Unlock::new(
            select(with_file)?,
            Action::of(&["--", "true"])?,
            None,
            Sources::default()
        )
        .is_ok());
        assert!(Unlock::new(select(variables_only)?, Action::Print, None, Sources::default()).is_ok());
        Ok(())
    }

    #[test]
    fn a_profile_password_is_accepted() -> Result<()> {
        let mut matches = Unlock::definition().try_get_matches_from(["unlock", "--password", "profile-secret"])?;
        assert_eq!(
            Command::password(&mut matches).as_deref().map(String::as_str),
            Some("profile-secret")
        );
        assert!(
            Command::password(&mut matches).is_none(),
            "the password stayed with the arguments"
        );
        Ok(())
    }

    #[test]
    fn an_unlock_reports_the_code_of_what_ended_it() {
        assert_eq!(Outcome::Printed.exit_code(), ExitCode::SUCCESS);
        assert_eq!(
            Outcome::Interrupted(StopSignal::Interrupt).exit_code(),
            ExitCode::from(130)
        );
        assert_eq!(Outcome::Interrupted(StopSignal::Terminate).summary(), "interrupt 143");
        let timed_out = Outcome::Command(child::Outcome::Stopped(child::Stop::Timeout));
        assert_eq!(timed_out.exit_code(), ExitCode::from(124));
        assert_eq!(timed_out.summary(), "timeout");
    }
}
