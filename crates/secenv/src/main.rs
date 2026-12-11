mod args;
mod auth;
mod aws;
mod gcp;
mod manifest;
mod password;
mod pkcs11;
mod process;
mod recovery;
mod reference;
mod sealed;
mod ssh;
mod system;

#[cfg(test)]
mod cli;

use {
    anyhow::{Context, Result},
    args::{ManualFormat, SealTarget, UnlockAction},
    manifest::Manifest,
    std::{collections::HashMap, io::Write, process::ExitCode},
    zeroize::{Zeroize, Zeroizing},
};

fn main() -> ExitCode {
    crate::process::HostProcess::disable_core_dumps();
    match Application::run() {
        | Ok(code) => code,
        | Err(error) => {
            crate::process::HostProcess::report(format_args!("Error: {error:?}"));
            ExitCode::FAILURE
        },
    }
}

struct Application;

impl Application {
    fn run() -> Result<ExitCode> {
        let command = crate::args::ClapArgumentLoader::load()?.capture_secret_sources()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("Failed to start runtime")?;
        runtime.block_on(Self::execute(command))
    }

    /// The cleanup guard. It waits until the secenv that started it is gone, stops
    /// the command that secenv left behind, and undoes its journal.
    fn guard(journal: &std::path::Path) -> Result<ExitCode> {
        let abandoned = crate::recovery::CleanupGuard::wait_for_parent();
        #[cfg(unix)]
        if let Some(command) = abandoned {
            crate::process::HostProcess::stop(command, RunningCommand::GRACE);
        }
        #[cfg(not(unix))]
        let _ = abandoned;
        crate::sealed::SealedFileRestorer::recover_journal(journal)?;
        Ok(ExitCode::SUCCESS)
    }

    async fn execute(command: crate::args::Command) -> Result<ExitCode> {
        match command {
            | crate::args::Command::CleanupGuard { journal } => Self::guard(&journal),
            | crate::args::Command::Manual { path, format } => {
                std::fs::create_dir_all(&path)
                    .with_context(|| format!("Failed to create directory: {}", path.display()))?;
                let builder = crate::reference::ReferenceBuilder;
                match format {
                    | ManualFormat::Manpages => builder.build_manpages(&path)?,
                    | ManualFormat::Markdown => builder.build_markdown(&path)?,
                }
                Ok(ExitCode::SUCCESS)
            },
            | crate::args::Command::Autocomplete { path, shell } => {
                std::fs::create_dir_all(&path)
                    .with_context(|| format!("Failed to create directory: {}", path.display()))?;
                let builder = crate::reference::ReferenceBuilder;
                builder.build_shell_completion(&path, &shell)?;
                Ok(ExitCode::SUCCESS)
            },
            | crate::args::Command::Unlock {
                manifest,
                profile_name,
                action,
                force,
                timeout,
                password,
                secret_sources,
            } => {
                let mut ssh_keys = crate::ssh::SshKeyManager::default();

                let profile = manifest
                    .profiles
                    .get(profile_name.as_str())
                    .with_context(|| format!("Profile '{}' not found in manifest", profile_name))?;
                // Before the first await, so the system prompt stays on the process main
                // thread.
                crate::auth::ProfileGate::new(profile_name.as_str(), profile.auth.as_ref())
                    .enforce(crate::auth::ProfileOperation::Unlock, password)?;

                let environment_policy =
                    crate::process::ChildEnvironment::new(profile.env.inherit, profile.env.keep.as_deref());
                let base_dir = manifest.source_directory()?;
                let generated_files: Vec<_> = profile.files.keys().cloned().collect();
                // Only a profile that renders files needs the crash journal.
                let recovery = match crate::recovery::RecoverySetup::from_environment() {
                    | Ok(setup) => Some(setup),
                    | Err(error) if profile.renders_files() => {
                        return Err(error.context(
                            "Cannot render secret files, because a run that is killed could not be cleaned up",
                        ));
                    },
                    | Err(_) => None,
                };
                let sealed_file_manager = crate::sealed::SealedFileManager::new(base_dir.clone(), recovery)?;
                sealed_file_manager.validate_profile(profile.sealed.as_ref(), &generated_files, force)?;
                if matches!(action, UnlockAction::Print) && profile.renders_files() {
                    anyhow::bail!(
                    "Profile '{profile_name}' renders temporary or sealed files. Pass a command so plaintext exists \
                     only while that command runs."
                );
                }

                let mut environment = Environment::load(profile, &secret_sources, &environment_policy, &base_dir)?;
                environment.remove_secret_sources(secret_sources.names());

                for (key, value) in profile.env.vars.iter() {
                    let value = value
                        .inner
                        .resolve(&mut ssh_keys, &secret_sources, &environment_policy, &base_dir)
                        .with_context(|| format!("Failed to resolve environment variable '{}'", key))?;
                    environment.insert(key.clone(), value)?;
                }

                // Resolve remote and interactive sources before materializing any
                // plaintext files. Signals retain their default behavior here.
                let mut generated_content = Vec::with_capacity(profile.files.len());
                for (file_path, content) in profile.files.iter() {
                    generated_content.push((
                        file_path.clone(),
                        Zeroizing::new(
                            content
                                .inner
                                .resolve_temporary_file(&mut ssh_keys, &secret_sources, &environment_policy, &base_dir)
                                .with_context(|| format!("Failed to resolve temporary file '{}'", file_path))?,
                        ),
                    ));
                }

                let (signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
                let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                let listener = tokio::spawn(StopSignal::listen(ready_tx, signal_tx));
                ready_rx.await.context("Failed to initialize signal handling")??;

                let mut interrupted = None;
                let setup_result: Result<()> = {
                    let mut poll_shutdown = || {
                        if interrupted.is_some() {
                            return true;
                        }
                        if let Ok(signal) = signals.try_recv() {
                            interrupted = Some(signal);
                            return true;
                        }
                        false
                    };

                    (|| {
                        if let Some(sealed) = &profile.sealed {
                            sealed_file_manager.unseal(
                                sealed,
                                &generated_files,
                                &secret_sources,
                                &environment_policy,
                                &mut ssh_keys,
                                force,
                                &mut poll_shutdown,
                            )?;
                        }

                        for (file_path, value) in generated_content.iter_mut() {
                            if poll_shutdown() {
                                anyhow::bail!("Interrupted before plaintext files were written");
                            }
                            sealed_file_manager.write_generated(file_path, value.as_str(), force)?;
                            value.zeroize();
                        }
                        Ok(())
                    })()
                };

                let execution_result: Result<ExecutionOutcome> = async {
                    if let Some(signal) = interrupted {
                        return Ok(ExecutionOutcome::Interrupted(signal));
                    }
                    setup_result?;
                    if let Ok(signal) = signals.try_recv() {
                        return Ok(ExecutionOutcome::Interrupted(signal));
                    }
                    match action {
                        | UnlockAction::Run(command) => {
                            let policy = environment_policy.clone();
                            let running =
                                CommandExecutor::new(&command, &environment, policy, &secret_sources).spawn()?;
                            // A guard that is gone costs the cleanup after a kill, not this run.
                            let watch = |target| {
                                if let Err(error) = sealed_file_manager.watch_command(target) {
                                    crate::process::HostProcess::report(format_args!("WARNING: {error:#}"));
                                }
                            };
                            watch(running.target());
                            let outcome = running.wait(timeout, &mut signals).await;
                            watch(None);
                            outcome
                        },
                        | UnlockAction::Print => {
                            let stdout = std::io::stdout();
                            let mut stdout = stdout.lock();
                            for (key, value) in environment.iter() {
                                if let Ok(signal) = signals.try_recv() {
                                    return Ok(ExecutionOutcome::Interrupted(signal));
                                }
                                writeln!(
                                    stdout,
                                    "export {}={}",
                                    Environment::shell_escape(key),
                                    Environment::shell_escape(value)
                                )
                                .context("Failed to write environment exports")?;
                            }
                            Ok(ExecutionOutcome::Printed)
                        },
                    }
                }
                .await;

                let restore_result = sealed_file_manager.restore_all();
                ssh_keys.clear_cache();

                listener.abort();
                let _ = listener.await;
                let late_interrupt = signals.try_recv().ok();

                let outcome = match (execution_result, restore_result) {
                    | (Ok(outcome), Ok(())) => late_interrupt.map(ExecutionOutcome::Interrupted).unwrap_or(outcome),
                    | (Err(execution), Err(restore)) => {
                        return Err(restore).context(format!("Command also failed: {execution:#}"));
                    },
                    | (Err(execution), Ok(())) => return Err(execution),
                    | (Ok(outcome), Err(restore)) => {
                        let outcome = late_interrupt.map(ExecutionOutcome::Interrupted).unwrap_or(outcome);
                        return Err(restore).context(format!("Command finished with {}", outcome.summary()));
                    },
                };
                Ok(outcome.exit_code())
            },
            | crate::args::Command::Seal {
                manifest,
                profile_name,
                target,
                input,
                password,
                secret_sources,
            } => {
                let profile = manifest
                    .profiles
                    .get(&profile_name)
                    .with_context(|| format!("Profile '{}' not found in manifest", profile_name))?;
                crate::auth::ProfileGate::new(profile_name.as_str(), profile.auth.as_ref())
                    .enforce(crate::auth::ProfileOperation::Seal, password)?;
                let ssh_keys = crate::ssh::SshKeyManager::default();
                let environment_policy =
                    crate::process::ChildEnvironment::new(profile.env.inherit, profile.env.keep.as_deref());
                let base_dir = manifest.source_directory()?;
                let recovery = crate::recovery::RecoverySetup::from_environment().ok();

                let seal_value = |plaintext: &str| -> Result<String> {
                    match &target {
                        | SealTarget::Document(configured_file) => {
                            let sealed = profile
                                .sealed
                                .as_ref()
                                .with_context(|| format!("Profile '{}' has no sealed files", profile_name))?;
                            crate::sealed::SealedFileManager::new(base_dir.clone(), recovery.clone())?.seal_value(
                                sealed,
                                configured_file,
                                plaintext,
                                &ssh_keys,
                                &secret_sources,
                                &environment_policy,
                            )
                        },
                        | SealTarget::EnvironmentVariable(name) => profile
                            .env
                            .vars
                            .get(name)
                            .with_context(|| {
                                format!(
                                    "Environment variable '{}' is not configured in profile '{}'",
                                    name, profile_name
                                )
                            })?
                            .inner
                            .seal(plaintext, &ssh_keys, &secret_sources, &environment_policy, &base_dir)
                            .with_context(|| format!("Failed to seal environment variable '{}'", name)),
                    }
                };

                let marker = match input {
                    | crate::args::SealInput::Pointer(pointer) => {
                        let SealTarget::Document(configured_file) = &target else {
                            anyhow::bail!("--path requires a document target selected with --for");
                        };
                        let sealed = profile
                            .sealed
                            .as_ref()
                            .with_context(|| format!("Profile '{}' has no sealed files", profile_name))?;
                        let manager = crate::sealed::SealedFileManager::new(base_dir.clone(), recovery.clone())?;
                        manager.seal_path(
                            sealed,
                            configured_file,
                            &pointer,
                            &ssh_keys,
                            &secret_sources,
                            &environment_policy,
                        )?
                    },
                    | crate::args::SealInput::Direct(plaintext) => seal_value(plaintext.as_str())?,
                    | crate::args::SealInput::Stdin => {
                        use std::io::{IsTerminal, Read};

                        if std::io::stdin().is_terminal() {
                            anyhow::bail!("No VALUE provided; pass it directly or pipe plaintext on stdin");
                        }
                        let mut plaintext = Zeroizing::new(String::new());
                        std::io::stdin()
                            .read_to_string(&mut plaintext)
                            .context("Failed to read plaintext from stdin")?;
                        if plaintext.len() > crate::process::MAX_SECRET_BYTES {
                            anyhow::bail!("Plaintext exceeds the {} byte limit", crate::process::MAX_SECRET_BYTES);
                        }
                        seal_value(plaintext.as_str())?
                    },
                };
                writeln!(std::io::stdout().lock(), "{}", marker).context("Failed to write sealed marker")?;
                Ok(ExitCode::SUCCESS)
            },
            | args::Command::Init { path, force } => {
                if path.exists() && !force {
                    return Err(anyhow::anyhow!(
                        "Config file '{}' already exists. Use --force to overwrite.",
                        path.display()
                    ));
                }

                let manifest = Manifest::example(path.clone());

                let json_config =
                    serde_json::to_string_pretty(&manifest).context("Failed to serialize example config to JSON")?;

                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&path)
                    .with_context(|| format!("Failed to create config file: {}", path.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))
                        .with_context(|| format!("Failed to set permissions on {}", path.display()))?;
                }
                file.write_all(json_config.as_bytes())
                    .with_context(|| format!("Failed to write config file: {}", path.display()))?;

                let stdout = std::io::stdout();
                let mut stdout = stdout.lock();
                writeln!(stdout, "Created example configuration file: {}", path.display())?;
                writeln!(stdout, "Edit the file to add your own variables and SSH keys.")?;
                writeln!(
                    stdout,
                    "Note: Remove '_EXAMPLE' suffix from variable names before using them."
                )?;
                Ok(ExitCode::SUCCESS)
            },
            | args::Command::AuthPassword => {
                let verifier = crate::auth::ProfilePasswordVerifier::prompt_new()?;
                let stdout = std::io::stdout();
                let mut stdout = stdout.lock();
                writeln!(
                    std::io::stderr(),
                    "Paste this verifier into profiles.<name>.auth.password. secenv does not rewrite the config."
                )?;
                writeln!(stdout, "{}", verifier.as_str()).context("Failed to write profile password verifier")?;
                Ok(ExitCode::SUCCESS)
            },
        }
    }
}

enum ExecutionOutcome {
    Exited(std::process::ExitStatus),
    Printed,
    Interrupted(StopSignal),
    TimedOut,
}

impl ExecutionOutcome {
    fn summary(&self) -> String {
        match self {
            | Self::Exited(status) => format!("status {status}"),
            | Self::Printed => "printed exports".to_string(),
            | Self::Interrupted(signal) => format!("interrupt {}", signal.exit_code()),
            | Self::TimedOut => "timeout".to_string(),
        }
    }

    fn exit_code(self) -> ExitCode {
        match self {
            | Self::Exited(status) if status.success() => ExitCode::SUCCESS,
            | Self::Exited(status) => ExitCode::from(Self::status_code(status)),
            | Self::Printed => ExitCode::SUCCESS,
            | Self::Interrupted(signal) => ExitCode::from(signal.exit_code()),
            | Self::TimedOut => ExitCode::from(124),
        }
    }

    /// The command's own code. A command that a signal ended reports 128 plus the
    /// signal number, as a shell does.
    fn status_code(status: std::process::ExitStatus) -> u8 {
        #[cfg(unix)]
        let code = {
            use std::os::unix::process::ExitStatusExt;
            status.code().or_else(|| status.signal().map(|signal| 128 + signal))
        };
        #[cfg(not(unix))]
        let code = status.code();
        code.and_then(|code| u8::try_from(code).ok()).unwrap_or(1)
    }
}

/// A signal that asks secenv to stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StopSignal {
    Hangup,
    Interrupt,
    Quit,
    Terminate,
}

impl StopSignal {
    /// 128 plus the signal number, as a shell reports it.
    fn exit_code(self) -> u8 {
        match self {
            | Self::Hangup => 129,
            | Self::Interrupt => 130,
            | Self::Quit => 131,
            | Self::Terminate => 143,
        }
    }

    #[cfg(unix)]
    fn number(self) -> i32 {
        match self {
            | Self::Hangup => libc::SIGHUP,
            | Self::Interrupt => libc::SIGINT,
            | Self::Quit => libc::SIGQUIT,
            | Self::Terminate => libc::SIGTERM,
        }
    }

    /// Ctrl-C and Ctrl-\ go to every process in the terminal's foreground group.
    #[cfg(unix)]
    fn is_typed(self) -> bool {
        matches!(self, Self::Interrupt | Self::Quit)
    }

    /// Report every stop signal until the receiver is dropped. `ready` resolves
    /// once the handlers are installed.
    #[cfg(unix)]
    async fn listen(
        ready: tokio::sync::oneshot::Sender<Result<()>>,
        signals: tokio::sync::mpsc::UnboundedSender<Self>,
    ) {
        use tokio::signal::unix::{signal, SignalKind};

        let streams = (|| {
            std::io::Result::Ok((
                signal(SignalKind::hangup())?,
                signal(SignalKind::interrupt())?,
                signal(SignalKind::quit())?,
                signal(SignalKind::terminate())?,
            ))
        })();
        let (mut hangup, mut interrupt, mut quit, mut terminate) = match streams {
            | Ok(streams) => streams,
            | Err(error) => {
                let _ = ready.send(Err(error).context("Failed to install signal handlers"));
                return;
            },
        };
        let _ = ready.send(Ok(()));

        loop {
            let received = tokio::select! {
                _ = hangup.recv() => Self::Hangup,
                _ = interrupt.recv() => Self::Interrupt,
                _ = quit.recv() => Self::Quit,
                _ = terminate.recv() => Self::Terminate,
            };
            if signals.send(received).is_err() {
                return;
            }
        }
    }

    #[cfg(windows)]
    async fn listen(
        ready: tokio::sync::oneshot::Sender<Result<()>>,
        signals: tokio::sync::mpsc::UnboundedSender<Self>,
    ) {
        let streams =
            (|| std::io::Result::Ok((tokio::signal::windows::ctrl_c()?, tokio::signal::windows::ctrl_close()?)))();
        let (mut ctrl_c, mut close) = match streams {
            | Ok(streams) => streams,
            | Err(error) => {
                let _ = ready.send(Err(error).context("Failed to install console handlers"));
                return;
            },
        };
        let _ = ready.send(Ok(()));

        loop {
            let received = tokio::select! {
                _ = ctrl_c.recv() => Self::Interrupt,
                _ = close.recv() => Self::Hangup,
            };
            if signals.send(received).is_err() {
                return;
            }
        }
    }
}

#[derive(Default)]
struct Environment {
    values: HashMap<String, Zeroizing<String>>,
}

impl Environment {
    fn load(
        profile: &manifest::ManifestProfile,
        sources: &crate::process::SecretSources,
        environment_policy: &crate::process::ChildEnvironment,
        base_dir: &std::path::Path,
    ) -> Result<Self> {
        let mut environment = Self::default();
        for source in &profile.env.from {
            let value = Zeroizing::new(source.inner.resolve(sources, environment_policy, base_dir)?);
            environment.extend_from(&value)?;
        }
        Ok(environment)
    }

    fn remove_secret_sources(&mut self, names: &[String]) {
        #[cfg(windows)]
        self.values
            .retain(|name, _| !names.iter().any(|source| source.eq_ignore_ascii_case(name)));
        #[cfg(not(windows))]
        for name in names {
            self.values.remove(name);
        }
    }

    fn insert(&mut self, name: String, value: String) -> Result<()> {
        let value = Zeroizing::new(value);
        if !Self::is_valid_name(&name) {
            anyhow::bail!("Invalid environment variable name '{}'", name);
        }
        self.values.insert(name, value);
        Ok(())
    }

    fn extend_from(&mut self, value: &str) -> Result<()> {
        if value.len() > crate::process::MAX_SECRET_BYTES {
            anyhow::bail!(
                "Environment source exceeds the {} byte limit",
                crate::process::MAX_SECRET_BYTES
            );
        }
        for (line_number, line) in value.lines().enumerate() {
            let Some((name, parsed)) = Self::parse_assignment(line)
                .with_context(|| format!("Malformed line {} in env source", line_number + 1))?
            else {
                continue;
            };
            self.insert(name, parsed)
                .with_context(|| format!("Invalid environment variable at line {}", line_number + 1))?;
        }
        Ok(())
    }

    fn iter(&self) -> impl Iterator<Item = (&String, &Zeroizing<String>)> {
        self.values.iter()
    }

    fn is_valid_name(name: &str) -> bool {
        let mut characters = name.chars();
        matches!(characters.next(), Some(first) if first.is_ascii_alphabetic() || first == '_')
            && characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
    }

    fn shell_escape(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }

    fn parse_assignment(line: &str) -> Result<Option<(String, String)>> {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            return Ok(None);
        }
        let line = Self::strip_export_prefix(line);
        let (name, raw_value) = line.split_once('=').context("missing '='")?;
        if !Environment::is_valid_name(name) {
            anyhow::bail!("Invalid environment variable name '{name}'");
        }
        let value = Self::unquote_value(raw_value)?;
        if value.contains('\0') {
            anyhow::bail!("Environment value for '{name}' contains a null byte");
        }
        Ok(Some((name.to_string(), value)))
    }

    fn strip_export_prefix(line: &str) -> &str {
        let Some(rest) = line.strip_prefix("export") else {
            return line;
        };
        if rest.starts_with(char::is_whitespace) {
            rest.trim_start()
        } else {
            line
        }
    }

    fn unquote_value(raw: &str) -> Result<String> {
        if let Some(rest) = raw.strip_prefix('\'') {
            let Some(value) = rest.strip_suffix('\'') else {
                anyhow::bail!("Unclosed single quote in environment value");
            };
            if value.contains('\'') {
                anyhow::bail!("Single-quoted environment value contains a quote");
            }
            return Ok(value.to_string());
        }
        if raw.starts_with('"') {
            return Self::unescape_double_quoted(raw);
        }
        Ok(raw.to_string())
    }

    fn unescape_double_quoted(raw: &str) -> Result<String> {
        let mut characters = raw.chars();
        if characters.next() != Some('"') {
            anyhow::bail!("Expected a double-quoted environment value");
        }
        let mut value = String::new();
        while let Some(character) = characters.next() {
            if character == '"' {
                if characters.next().is_some() {
                    anyhow::bail!("Trailing data after a double-quoted environment value");
                }
                return Ok(value);
            }
            if character != '\\' {
                value.push(character);
                continue;
            }
            match characters.next() {
                | Some('\\') => value.push('\\'),
                | Some('"') => value.push('"'),
                | Some('n') => value.push('\n'),
                | Some('t') => value.push('\t'),
                | Some(other) => anyhow::bail!("Unsupported escape '\\{other}' in environment value"),
                | None => anyhow::bail!("Unclosed escape in environment value"),
            }
        }
        anyhow::bail!("Unclosed double quote in environment value")
    }
}

/// Builds and executes a child process with configured environment variables.
struct CommandExecutor<'a> {
    command: &'a args::ChildCommand,
    environment: &'a Environment,
    policy: crate::process::ChildEnvironment,
    secret_sources: &'a crate::process::SecretSources,
}

impl<'a> CommandExecutor<'a> {
    fn new(
        command: &'a args::ChildCommand,
        environment: &'a Environment,
        policy: crate::process::ChildEnvironment,
        secret_sources: &'a crate::process::SecretSources,
    ) -> Self {
        Self {
            command,
            environment,
            policy,
            secret_sources,
        }
    }

    fn spawn(&self) -> Result<RunningCommand> {
        let mut command = tokio::process::Command::new(self.command.program());
        command.args(self.command.arguments());
        self.configure_env(&mut command)?;
        command.kill_on_drop(true);

        #[cfg(unix)]
        let scope = CommandScope::detect();
        #[cfg(unix)]
        if matches!(scope, CommandScope::OwnGroup) {
            command.process_group(0);
        }
        let child = command
            .spawn()
            .with_context(|| format!("Failed to execute command: {}", self.command.program()))?;
        Ok(RunningCommand {
            child,
            program: self.command.program().to_string(),
            #[cfg(unix)]
            scope,
        })
    }

    fn configure_env(&self, command: &mut tokio::process::Command) -> Result<()> {
        self.policy.apply(command, std::env::vars_os(), self.secret_sources)?;
        for (key, value) in self.environment.iter() {
            command.env(key, value.as_str());
        }
        Ok(())
    }
}

/// How the command relates to secenv's terminal.
#[cfg(unix)]
enum CommandScope {
    /// secenv has a controlling terminal. The command stays in secenv's process
    /// group, so the keyboard and the shell's job control reach both alike.
    SharedTerminal(std::fs::File),
    /// There is no controlling terminal. The command leads its own process group,
    /// so the whole group can be stopped.
    OwnGroup,
}

#[cfg(unix)]
impl CommandScope {
    fn detect() -> Self {
        match std::fs::File::open("/dev/tty") {
            | Ok(terminal) => Self::SharedTerminal(terminal),
            | Err(_) => Self::OwnGroup,
        }
    }

    /// True when the terminal sent `signal` to the command as well. Sending it
    /// again would turn one Ctrl-C into two.
    fn already_delivered(&self, signal: StopSignal) -> bool {
        match self {
            | Self::SharedTerminal(terminal) => {
                signal.is_typed() && crate::process::HostProcess::is_foreground(terminal)
            },
            | Self::OwnGroup => false,
        }
    }
}

/// The spawned command and the way to stop it.
struct RunningCommand {
    child: tokio::process::Child,
    program: String,
    #[cfg(unix)]
    scope: CommandScope,
}

impl RunningCommand {
    /// How long the command may take to exit after it was asked to stop.
    const GRACE: std::time::Duration = std::time::Duration::from_secs(5);

    /// What a signal for the command is addressed to. `None` once it was reaped.
    fn target(&self) -> Option<crate::process::CommandTarget> {
        #[cfg(unix)]
        {
            let id = self.child.id()?;
            match self.scope {
                | CommandScope::SharedTerminal(_) => crate::process::CommandTarget::process(id),
                | CommandScope::OwnGroup => crate::process::CommandTarget::group(id),
            }
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Wait for the command. A stop signal or the timeout asks it to exit, and it
    /// is killed if it has not done so after the grace period, or at once on a
    /// second stop signal.
    async fn wait(
        mut self,
        timeout: Option<std::time::Duration>,
        signals: &mut tokio::sync::mpsc::UnboundedReceiver<StopSignal>,
    ) -> Result<ExecutionOutcome> {
        let target = self.target();
        let timeout_elapsed = async move {
            match timeout {
                | Some(timeout) => tokio::time::sleep(timeout).await,
                | None => std::future::pending().await,
            }
        };
        tokio::pin!(timeout_elapsed);
        let grace_elapsed = tokio::time::sleep(Self::GRACE);
        tokio::pin!(grace_elapsed);
        let mut stopping = None;
        let mut killed = false;

        loop {
            tokio::select! {
                biased;
                status = self.child.wait() => {
                    let status = status.with_context(|| format!("Failed to wait for command: {}", self.program))?;
                    // A signal that arrived with the exit counts the same as one before it.
                    while let Ok(signal) = signals.try_recv() {
                        if stopping.is_none() && !self.already_delivered(signal) {
                            stopping = Some(ExecutionOutcome::Interrupted(signal));
                        }
                    }
                    let Some(outcome) = stopping else {
                        return Ok(ExecutionOutcome::Exited(status));
                    };
                    // The leader is gone. Whatever it left in its own group goes with it.
                    #[cfg(unix)]
                    if let Some(group @ crate::process::CommandTarget::Group(_)) = target {
                        crate::process::HostProcess::signal(group, libc::SIGKILL);
                    }
                    return Ok(outcome);
                },
                Some(signal) = signals.recv() => {
                    if stopping.is_some() {
                        killed = true;
                        self.kill(target);
                    } else if !self.already_delivered(signal) {
                        self.ask_to_stop(target, signal);
                        stopping = Some(ExecutionOutcome::Interrupted(signal));
                        grace_elapsed.as_mut().reset(tokio::time::Instant::now() + Self::GRACE);
                    }
                },
                () = &mut timeout_elapsed, if stopping.is_none() => {
                    self.ask_to_stop(target, StopSignal::Terminate);
                    stopping = Some(ExecutionOutcome::TimedOut);
                    grace_elapsed.as_mut().reset(tokio::time::Instant::now() + Self::GRACE);
                },
                () = &mut grace_elapsed, if stopping.is_some() && !killed => {
                    killed = true;
                    self.kill(target);
                },
            }
        }
    }

    #[cfg(unix)]
    fn already_delivered(&self, signal: StopSignal) -> bool {
        self.scope.already_delivered(signal)
    }

    #[cfg(not(unix))]
    fn already_delivered(&self, _signal: StopSignal) -> bool {
        false
    }

    /// Pass the stop request on, so the command can exit in its own way.
    fn ask_to_stop(&mut self, target: Option<crate::process::CommandTarget>, signal: StopSignal) {
        #[cfg(unix)]
        if let Some(target) = target {
            crate::process::HostProcess::signal(target, signal.number());
        }
        #[cfg(not(unix))]
        {
            let _ = (target, signal);
            self.kill(None);
        }
    }

    fn kill(&mut self, target: Option<crate::process::CommandTarget>) {
        #[cfg(unix)]
        if let Some(target) = target {
            crate::process::HostProcess::signal(target, libc::SIGKILL);
        }
        #[cfg(not(unix))]
        let _ = target;
        let _ = self.child.start_kill();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn environment_rejects_invalid_names() {
        let mut environment = Environment::default();
        assert!(environment
            .insert("VALID_NAME".to_string(), "value".to_string())
            .is_ok());
        assert!(environment.insert("1INVALID".to_string(), "value".to_string()).is_err());
    }

    #[tokio::test]
    async fn command_executor_spawns_and_waits_for_child() -> Result<()> {
        let command = args::ChildCommand::new("sh".to_string(), vec!["-c".to_string(), "exit 7".to_string()])?;
        let environment = Environment::default();
        let policy = crate::process::ChildEnvironment::new(false, None);
        let sources = crate::process::SecretSources::empty();
        let executor = CommandExecutor::new(&command, &environment, policy, &sources);
        let (_signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();

        let outcome = executor.spawn()?.wait(None, &mut signals).await?;
        assert_eq!(outcome.exit_code(), ExitCode::from(7));
        Ok(())
    }

    #[tokio::test]
    async fn command_executor_terminates_a_timed_out_child() -> Result<()> {
        let command = args::ChildCommand::new("sleep".to_string(), vec!["10".to_string()])?;
        let environment = Environment::default();
        let policy = crate::process::ChildEnvironment::new(false, None);
        let sources = crate::process::SecretSources::empty();
        let executor = CommandExecutor::new(&command, &environment, policy, &sources);
        let (_signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();

        let outcome = executor
            .spawn()?
            .wait(Some(std::time::Duration::from_millis(10)), &mut signals)
            .await?;

        assert!(matches!(outcome, ExecutionOutcome::TimedOut));
        Ok(())
    }

    /// The command decides how to exit when it is asked to stop. It is killed only
    /// when it is asked a second time.
    #[tokio::test]
    async fn a_stop_signal_is_passed_on_and_a_second_one_kills() -> Result<()> {
        let environment = Environment::default();
        let sources = crate::process::SecretSources::empty();
        let policy = crate::process::ChildEnvironment::new(false, None);

        let prompt = std::time::Duration::from_secs(2);

        // Without the signal this shell lives for four seconds.
        let graceful = args::ChildCommand::new(
            "sh".to_string(),
            vec!["-c".to_string(), "trap 'exit 42' TERM; sleep 4 & wait".to_string()],
        )?;
        let (signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
        let running = CommandExecutor::new(&graceful, &environment, policy.clone(), &sources).spawn()?;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        signal_tx.send(StopSignal::Terminate)?;
        let started = std::time::Instant::now();
        let outcome = running.wait(None, &mut signals).await?;
        assert!(matches!(outcome, ExecutionOutcome::Interrupted(StopSignal::Terminate)));
        assert!(started.elapsed() < prompt, "the command was not asked to stop");

        // This one ignores the request, and so does the `sleep` it starts.
        let stubborn = args::ChildCommand::new(
            "sh".to_string(),
            vec!["-c".to_string(), "trap '' TERM; sleep 4".to_string()],
        )?;
        let (signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
        let running = CommandExecutor::new(&stubborn, &environment, policy, &sources).spawn()?;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        signal_tx.send(StopSignal::Terminate)?;
        signal_tx.send(StopSignal::Terminate)?;
        let started = std::time::Instant::now();
        let outcome = running.wait(None, &mut signals).await?;
        assert!(matches!(outcome, ExecutionOutcome::Interrupted(StopSignal::Terminate)));
        assert!(started.elapsed() < prompt, "the second signal did not kill");
        Ok(())
    }

    #[tokio::test]
    async fn command_executor_removes_sealed_secret_environment_variables() -> Result<()> {
        let command = args::ChildCommand::new("sh".to_string(), vec![])?;
        let environment = Environment::default();
        let policy = crate::process::ChildEnvironment::new(false, None);
        let sources = crate::process::SecretSources::empty();
        let executor = CommandExecutor::new(&command, &environment, policy, &sources);
        let mut child = tokio::process::Command::new("sh");
        child
            .args(["-c", "[ -z \"${SECENV_TEST_SEALED_SECRET+x}\" ]"])
            .env("SECENV_TEST_SEALED_SECRET", "must-not-leak");

        executor.configure_env(&mut child)?;
        assert!(child.spawn()?.wait().await?.success());
        Ok(())
    }

    #[tokio::test]
    async fn only_explicit_profile_values_can_reintroduce_secret_sources() -> Result<()> {
        let command = args::ChildCommand::new("sh".to_string(), vec![])?;
        let policy = crate::process::ChildEnvironment::new(false, None);
        let sources = crate::process::SecretSources::from_pairs(vec![(
            "SECENV_TEST_SEALED_SECRET".to_string(),
            "captured".to_string(),
        )]);
        let mut environment = Environment::default();
        environment.insert("SECENV_TEST_SEALED_SECRET".to_string(), "from-env-source".to_string())?;
        environment.remove_secret_sources(sources.names());

        let executor = CommandExecutor::new(&command, &environment, policy.clone(), &sources);
        let mut child = tokio::process::Command::new("sh");
        child
            .args(["-c", "[ -z \"${SECENV_TEST_SEALED_SECRET+x}\" ]"])
            .env("SECENV_TEST_SEALED_SECRET", "inherited");
        executor.configure_env(&mut child)?;
        assert!(child.spawn()?.wait().await?.success());

        environment.insert("SECENV_TEST_SEALED_SECRET".to_string(), "explicit".to_string())?;
        let executor = CommandExecutor::new(&command, &environment, policy, &sources);
        let mut child = tokio::process::Command::new("sh");
        child.args(["-c", "[ \"$SECENV_TEST_SEALED_SECRET\" = explicit ]"]);
        executor.configure_env(&mut child)?;
        assert!(child.spawn()?.wait().await?.success());
        Ok(())
    }

    #[test]
    fn environment_parses_exports_and_shell_escapes_values() -> Result<()> {
        let mut environment = Environment::default();
        environment.extend_from("# comment\nexport QUOTED='already quoted'\nPLAIN=value\nSPACED= value\n")?;
        assert_eq!(environment.values.get("QUOTED").unwrap().as_str(), "already quoted");
        assert_eq!(environment.values.get("PLAIN").unwrap().as_str(), "value");
        assert_eq!(environment.values.get("SPACED").unwrap().as_str(), " value");
        assert!(Environment::default()
            .extend_from("TOKEN=\"line1\nLD_PRELOAD=/tmp/evil.so\"")
            .is_err());
        assert_eq!(Environment::shell_escape("it's"), "'it'\\''s'");
        assert_eq!(Environment::shell_escape("$(id)"), "'$(id)'");

        let error = Environment::default().extend_from("MISSING").unwrap_err();
        assert!(format!("{error:#}").contains("missing '='"), "{error:#}");
        Ok(())
    }

    #[test]
    fn keep_patterns_must_be_valid_and_outcome_codes_are_stable() {
        let command = args::ChildCommand::new("true".to_string(), Vec::new()).unwrap();
        let environment = Environment::default();
        let policy = crate::process::ChildEnvironment::new(false, Some(&["[".to_string()]));
        let sources = crate::process::SecretSources::empty();
        let executor = CommandExecutor::new(&command, &environment, policy, &sources);
        let mut child = tokio::process::Command::new("true");
        assert!(executor
            .configure_env(&mut child)
            .unwrap_err()
            .to_string()
            .contains("Invalid regex"));

        assert_eq!(ExecutionOutcome::Printed.exit_code(), ExitCode::SUCCESS);
        assert_eq!(ExecutionOutcome::TimedOut.exit_code(), ExitCode::from(124));
        assert_eq!(
            ExecutionOutcome::Interrupted(StopSignal::Interrupt).exit_code(),
            ExitCode::from(130)
        );
        assert_eq!(
            ExecutionOutcome::Interrupted(StopSignal::Quit).exit_code(),
            ExitCode::from(131)
        );
    }

    #[tokio::test]
    async fn a_command_ended_by_a_signal_reports_128_plus_the_signal() -> Result<()> {
        let command = args::ChildCommand::new("sh".to_string(), vec!["-c".to_string(), "kill -INT $$".to_string()])?;
        let environment = Environment::default();
        let policy = crate::process::ChildEnvironment::new(false, None);
        let sources = crate::process::SecretSources::empty();
        let (_signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();

        let outcome = CommandExecutor::new(&command, &environment, policy, &sources)
            .spawn()?
            .wait(None, &mut signals)
            .await?;
        assert_eq!(outcome.exit_code(), ExitCode::from(130));
        Ok(())
    }
}
