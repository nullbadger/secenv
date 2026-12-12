//! The command that secenv runs with the environment of a profile.

#[cfg(unix)]
use {
    crate::process::Terminal,
    std::path::{Path, PathBuf},
};
use {
    crate::{
        environment::{Policy, Sources, Variables},
        process::{StopSignal, Target},
    },
    anyhow::{Context, Result},
    std::{ffi::OsStr, process::ExitCode, time::Duration},
};

/// A program and its arguments. The program is not empty.
pub(crate) struct Command {
    program: String,
    arguments: Vec<String>,
}

impl TryFrom<Vec<String>> for Command {
    type Error = anyhow::Error;

    /// The first word is the program.
    fn try_from(words: Vec<String>) -> Result<Self> {
        let mut words = words.into_iter();
        match words.next() {
            | Some(program) if !program.is_empty() => Ok(Self {
                program,
                arguments: words.collect(),
            }),
            | _ => anyhow::bail!("Command program must not be empty"),
        }
    }
}

impl Command {
    /// What the C library searches for a program when a process has no `PATH`.
    #[cfg(unix)]
    const DEFAULT_SEARCH_PATH: &'static str = "/usr/bin:/bin";
    /// What runs a script that names no interpreter.
    #[cfg(unix)]
    const SHELL: &'static str = "/bin/sh";

    /// Start the command. It gets what `policy` lets through of the host
    /// environment, and the variables of the profile.
    pub(crate) fn spawn(&self, variables: &Variables, policy: &Policy, sources: &Sources) -> Result<Running> {
        #[cfg(unix)]
        let scope = Scope::detect();
        let start = |executable: &OsStr, name: &OsStr, script: Option<&OsStr>| {
            let mut command = tokio::process::Command::new(executable);
            #[cfg(unix)]
            command.arg0(name);
            #[cfg(not(unix))]
            let _ = name;
            command.args(script).args(&self.arguments);
            variables.apply(&mut command, policy, sources);
            command.kill_on_drop(true);
            #[cfg(unix)]
            if matches!(scope, Scope::OwnGroup) {
                command.process_group(0);
            }
            command.spawn()
        };
        let child = self
            .start(variables.search_path(policy).as_deref(), start)
            .with_context(|| format!("Failed to execute command: {}", self.program))?;
        Ok(Running {
            child,
            program: self.program.clone(),
            #[cfg(unix)]
            scope,
        })
    }

    /// Start the program the way `execvp` finds and runs it, without a `fork`.
    ///
    /// The standard library looks a program up in the `PATH` of the command by
    /// calling `execvp` in a forked child. A process with more than one thread
    /// cannot `fork` safely on macOS: the child can die before it runs anything.
    /// So the lookup is done here, and each candidate is started by its path.
    /// `start` gets the file to run, the name the program sees for itself, and a
    /// script for it when the file is a shell.
    #[cfg(unix)]
    fn start<C>(
        &self,
        search_path: Option<&OsStr>,
        start: impl Fn(&OsStr, &OsStr, Option<&OsStr>) -> std::io::Result<C>,
    ) -> std::io::Result<C> {
        let name = OsStr::new(&self.program);
        let mut denied = None;
        for candidate in self.candidates(search_path) {
            let error = match start(candidate.as_os_str(), name, None) {
                | Ok(child) => return Ok(child),
                | Err(error) => error,
            };
            match error.raw_os_error() {
                // A script without a `#!` line goes to the shell.
                | Some(libc::ENOEXEC) => {
                    return start(OsStr::new(Self::SHELL), OsStr::new("sh"), Some(candidate.as_os_str()));
                },
                // A file that cannot be run does not hide one further along the path.
                | Some(libc::EACCES) => {
                    denied.get_or_insert(error);
                },
                | Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::ENAMETOOLONG) => {},
                | _ => return Err(error),
            }
        }
        Err(denied.unwrap_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT)))
    }

    #[cfg(not(unix))]
    fn start<C>(
        &self,
        _search_path: Option<&OsStr>,
        start: impl Fn(&OsStr, &OsStr, Option<&OsStr>) -> std::io::Result<C>,
    ) -> std::io::Result<C> {
        start(self.program.as_ref(), self.program.as_ref(), None)
    }

    /// The files that are tried for the program, in order. A program with a slash
    /// in it is a path, and is the only one. An empty entry of the search path is
    /// the working directory.
    #[cfg(unix)]
    fn candidates(&self, search_path: Option<&OsStr>) -> Vec<PathBuf> {
        if self.program.contains('/') {
            return vec![PathBuf::from(&self.program)];
        }
        std::env::split_paths(search_path.unwrap_or(OsStr::new(Self::DEFAULT_SEARCH_PATH)))
            .map(|directory| match directory.as_os_str().is_empty() {
                | true => Path::new(".").join(&self.program),
                | false => directory.join(&self.program),
            })
            .collect()
    }
}

/// How the command relates to secenv's terminal.
#[cfg(unix)]
enum Scope {
    /// secenv has a controlling terminal. The command stays in secenv's process
    /// group, so the keyboard and the shell's job control reach both alike.
    SharedTerminal(Terminal),
    /// There is no controlling terminal. The command leads its own process group,
    /// so the whole group can be stopped.
    OwnGroup,
}

#[cfg(unix)]
impl Scope {
    fn detect() -> Self {
        match Terminal::open() {
            | Some(terminal) => Self::SharedTerminal(terminal),
            | None => Self::OwnGroup,
        }
    }

    /// True when the terminal sent `signal` to the command as well. Sending it
    /// again would turn one Ctrl-C into two.
    fn already_delivered(&self, signal: StopSignal) -> bool {
        match self {
            | Self::SharedTerminal(terminal) => signal.is_typed() && terminal.is_foreground(),
            | Self::OwnGroup => false,
        }
    }
}

/// Why secenv stopped the command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stop {
    Signal(StopSignal),
    Timeout,
}

/// How the command ended.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Outcome {
    Exited(std::process::ExitStatus),
    Stopped(Stop),
}

impl Outcome {
    /// The exit code of `timeout(1)` for a command that ran out of time.
    const TIMED_OUT: u8 = 124;

    pub(crate) fn summary(&self) -> String {
        match self {
            | Self::Exited(status) => format!("status {status}"),
            | Self::Stopped(Stop::Signal(signal)) => format!("interrupt {}", signal.exit_code()),
            | Self::Stopped(Stop::Timeout) => "timeout".to_string(),
        }
    }

    pub(crate) fn exit_code(&self) -> ExitCode {
        match self {
            | Self::Exited(status) if status.success() => ExitCode::SUCCESS,
            | Self::Exited(status) => ExitCode::from(Self::status_code(*status)),
            | Self::Stopped(Stop::Signal(signal)) => ExitCode::from(signal.exit_code()),
            | Self::Stopped(Stop::Timeout) => ExitCode::from(Self::TIMED_OUT),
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

/// What secenv has done about the command so far.
#[derive(Clone, Copy)]
enum Stage {
    Running,
    /// The command was asked to exit and has the grace period to do so.
    Stopping(Stop),
    Killed(Stop),
}

/// The started command and the way to stop it.
pub(crate) struct Running {
    child: tokio::process::Child,
    program: String,
    #[cfg(unix)]
    scope: Scope,
}

impl Running {
    /// How long the command may take to exit after it was asked to stop.
    pub(crate) const GRACE: Duration = Duration::from_secs(5);

    /// What a signal for the command is addressed to. `None` once it was reaped.
    pub(crate) fn target(&self) -> Option<Target> {
        #[cfg(unix)]
        {
            let id = self.child.id()?;
            match self.scope {
                | Scope::SharedTerminal(_) => Target::process(id),
                | Scope::OwnGroup => Target::group(id),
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
    pub(crate) async fn wait(
        mut self,
        timeout: Option<Duration>,
        signals: &mut tokio::sync::mpsc::UnboundedReceiver<StopSignal>,
    ) -> Result<Outcome> {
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
        let mut stage = Stage::Running;

        loop {
            tokio::select! {
                biased;
                status = self.child.wait() => {
                    let status = status.with_context(|| format!("Failed to wait for command: {}", self.program))?;
                    // A signal that arrived with the exit counts the same as one before it.
                    while let Ok(signal) = signals.try_recv() {
                        if matches!(stage, Stage::Running) && !self.already_delivered(signal) {
                            stage = Stage::Stopping(Stop::Signal(signal));
                        }
                    }
                    let (Stage::Stopping(stop) | Stage::Killed(stop)) = stage else {
                        return Ok(Outcome::Exited(status));
                    };
                    // The leader is gone. Whatever it left in its own group goes with it.
                    #[cfg(unix)]
                    if let Some(group @ Target::Group(_)) = target {
                        group.signal(libc::SIGKILL);
                    }
                    return Ok(Outcome::Stopped(stop));
                },
                Some(signal) = signals.recv() => match stage {
                    | Stage::Running if self.already_delivered(signal) => {},
                    | Stage::Running => {
                        self.ask_to_stop(target, signal);
                        stage = Stage::Stopping(Stop::Signal(signal));
                        grace_elapsed.as_mut().reset(tokio::time::Instant::now() + Self::GRACE);
                    },
                    | Stage::Stopping(stop) | Stage::Killed(stop) => {
                        self.kill(target);
                        stage = Stage::Killed(stop);
                    },
                },
                () = &mut timeout_elapsed, if matches!(stage, Stage::Running) => {
                    self.ask_to_stop(target, StopSignal::Terminate);
                    stage = Stage::Stopping(Stop::Timeout);
                    grace_elapsed.as_mut().reset(tokio::time::Instant::now() + Self::GRACE);
                },
                () = &mut grace_elapsed, if matches!(stage, Stage::Stopping(_)) => {
                    if let Stage::Stopping(stop) = stage {
                        self.kill(target);
                        stage = Stage::Killed(stop);
                    }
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
    fn ask_to_stop(&mut self, target: Option<Target>, signal: StopSignal) {
        #[cfg(unix)]
        if let Some(target) = target {
            target.signal(signal.number());
        }
        #[cfg(not(unix))]
        {
            let _ = (target, signal);
            self.kill(None);
        }
    }

    fn kill(&mut self, target: Option<Target>) {
        #[cfg(unix)]
        if let Some(target) = target {
            target.signal(libc::SIGKILL);
        }
        #[cfg(not(unix))]
        let _ = target;
        let _ = self.child.start_kill();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    impl Command {
        fn shell(script: &str) -> Self {
            Self::of(&["sh", "-c", script])
        }

        fn of(words: &[&str]) -> Self {
            Self::try_from(words.iter().map(|word| word.to_string()).collect::<Vec<_>>()).expect("command")
        }

        /// Start the command with no variable of a profile.
        fn start_plain(&self) -> Result<Running> {
            self.spawn(&Variables::default(), &Policy::default(), &Sources::default())
        }

        /// Run the command with `search_path` as its `PATH`. The result is its exit
        /// code, or why it could not be started.
        async fn run_in(&self, search_path: &str) -> Result<ExitCode> {
            let mut variables = Variables::default();
            variables.set("PATH", search_path);
            let (_signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
            // A file that another thread has just written can still be open in a child
            // that the thread started in that moment. The kernel does not run it then.
            for _ in 0..50 {
                match self.spawn(&variables, &Policy::default(), &Sources::default()) {
                    | Ok(running) => return Ok(running.wait(None, &mut signals).await?.exit_code()),
                    | Err(error) if Programs::is_busy(&error) => tokio::time::sleep(Duration::from_millis(20)).await,
                    | Err(error) => return Err(error),
                }
            }
            anyhow::bail!("the program stayed busy")
        }
    }

    /// Directories with programs in them, as the entries of a search path.
    struct Programs {
        root: tempfile::TempDir,
    }

    impl Programs {
        fn new() -> Result<Self> {
            Ok(Self {
                root: tempfile::tempdir()?,
            })
        }

        /// Put a file `name` with `text` and `mode` into the directory `entry`.
        fn add(&self, entry: &str, name: &str, text: &str, mode: u32) -> Result<()> {
            use std::os::unix::fs::PermissionsExt;

            let directory = self.root.path().join(entry);
            std::fs::create_dir_all(&directory)?;
            let path = directory.join(name);
            std::fs::write(&path, text)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            Ok(())
        }

        /// A search path of the directories `entries`, in that order.
        fn search_path(&self, entries: &[&str]) -> String {
            let directories: Vec<_> = entries.iter().map(|entry| self.root.path().join(entry)).collect();
            std::env::join_paths(directories)
                .expect("search path")
                .into_string()
                .expect("search path")
        }

        fn is_busy(error: &anyhow::Error) -> bool {
            error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.raw_os_error() == Some(libc::ETXTBSY))
        }

        fn cause(error: &anyhow::Error) -> Option<std::io::ErrorKind> {
            error.downcast_ref::<std::io::Error>().map(std::io::Error::kind)
        }
    }

    #[test]
    fn a_command_has_a_program() {
        assert!(Command::try_from(Vec::new()).is_err());
        assert!(Command::try_from(vec![String::new(), "argument".to_string()]).is_err());
        let command = Command::try_from(vec!["sh".to_string(), "-c".to_string()]).unwrap();
        assert_eq!(command.program, "sh");
        assert_eq!(command.arguments, ["-c"]);
    }

    #[tokio::test]
    async fn the_exit_code_of_the_command_is_passed_on() -> Result<()> {
        let (_signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
        let outcome = Command::shell("exit 7").start_plain()?.wait(None, &mut signals).await?;
        assert_eq!(outcome.exit_code(), ExitCode::from(7));
        assert!(outcome.summary().starts_with("status "), "{}", outcome.summary());
        Ok(())
    }

    #[tokio::test]
    async fn a_command_gets_the_variables_of_the_profile() -> Result<()> {
        let mut variables = Variables::default();
        variables.set("SECENV_TEST_TOKEN", "it's $(id)");
        let (_signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
        let outcome = Command::shell("[ \"$SECENV_TEST_TOKEN\" = \"it's \\$(id)\" ]")
            .spawn(&variables, &Policy::default(), &Sources::default())?
            .wait(None, &mut signals)
            .await?;
        assert_eq!(outcome.exit_code(), ExitCode::SUCCESS);
        Ok(())
    }

    #[tokio::test]
    async fn a_command_that_runs_out_of_time_is_stopped() -> Result<()> {
        let (_signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
        let started = std::time::Instant::now();
        let outcome = Command::shell("sleep 10")
            .start_plain()?
            .wait(Some(Duration::from_millis(10)), &mut signals)
            .await?;

        assert!(matches!(outcome, Outcome::Stopped(Stop::Timeout)));
        assert_eq!(outcome.exit_code(), ExitCode::from(124));
        assert!(started.elapsed() < Running::GRACE, "the command was not asked to stop");
        Ok(())
    }

    /// The command decides how to exit when it is asked to stop. It is killed only
    /// when it is asked a second time.
    #[tokio::test]
    async fn a_stop_signal_is_passed_on_and_a_second_one_kills() -> Result<()> {
        let prompt = Duration::from_secs(2);

        // Without the signal this shell lives for four seconds.
        let (signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
        let running = Command::shell("trap 'exit 42' TERM; sleep 4 & wait").start_plain()?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        signal_tx.send(StopSignal::Terminate)?;
        let started = std::time::Instant::now();
        let outcome = running.wait(None, &mut signals).await?;
        assert!(matches!(outcome, Outcome::Stopped(Stop::Signal(StopSignal::Terminate))));
        assert_eq!(outcome.exit_code(), ExitCode::from(143));
        assert!(started.elapsed() < prompt, "the command was not asked to stop");

        // This one ignores the request, and so does the `sleep` it starts.
        let (signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
        let running = Command::shell("trap '' TERM; sleep 4").start_plain()?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        signal_tx.send(StopSignal::Terminate)?;
        signal_tx.send(StopSignal::Terminate)?;
        let started = std::time::Instant::now();
        let outcome = running.wait(None, &mut signals).await?;
        assert!(matches!(outcome, Outcome::Stopped(Stop::Signal(StopSignal::Terminate))));
        assert!(started.elapsed() < prompt, "the second signal did not kill");
        Ok(())
    }

    #[tokio::test]
    async fn a_command_ended_by_a_signal_reports_128_plus_the_signal() -> Result<()> {
        let (_signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
        let outcome = Command::shell("kill -INT $$")
            .start_plain()?
            .wait(None, &mut signals)
            .await?;
        assert!(matches!(outcome, Outcome::Exited(_)));
        assert_eq!(outcome.exit_code(), ExitCode::from(130));
        Ok(())
    }

    /// A program is found where `execvp` finds it: in the `PATH` that the command
    /// itself gets, first entry first.
    #[tokio::test]
    async fn a_program_is_looked_up_in_the_search_path_of_the_command() -> Result<()> {
        let programs = Programs::new()?;
        programs.add("first", "secenv-test-tool", "#!/bin/sh\nexit 3\n", 0o755)?;
        programs.add("second", "secenv-test-tool", "#!/bin/sh\nexit 4\n", 0o755)?;
        programs.add("second", "secenv-test-other", "#!/bin/sh\nexit \"$1\"\n", 0o755)?;
        let tool = Command::of(&["secenv-test-tool"]);

        let first = programs.search_path(&["first", "second"]);
        assert_eq!(tool.run_in(&first).await?, ExitCode::from(3));
        let second = programs.search_path(&["missing", "second", "first"]);
        assert_eq!(tool.run_in(&second).await?, ExitCode::from(4));
        assert_eq!(
            Command::of(&["secenv-test-other", "6"]).run_in(&first).await?,
            ExitCode::from(6)
        );

        // The host has no such program, and its search path is not the command's.
        let error = tool.start_plain().err().context("the program was found on the host")?;
        assert_eq!(Programs::cause(&error), Some(std::io::ErrorKind::NotFound), "{error:#}");
        let error = tool.run_in(&programs.search_path(&["missing"])).await.unwrap_err();
        assert_eq!(Programs::cause(&error), Some(std::io::ErrorKind::NotFound), "{error:#}");
        Ok(())
    }

    #[tokio::test]
    async fn a_file_that_cannot_be_run_does_not_hide_one_further_along_the_path() -> Result<()> {
        let programs = Programs::new()?;
        programs.add("first", "secenv-test-tool", "#!/bin/sh\nexit 3\n", 0o644)?;
        programs.add("second", "secenv-test-tool", "#!/bin/sh\nexit 4\n", 0o755)?;
        std::fs::create_dir(programs.root.path().join("first/secenv-test-folder"))?;
        programs.add("second", "secenv-test-folder", "#!/bin/sh\nexit 5\n", 0o755)?;
        let tool = Command::of(&["secenv-test-tool"]);

        let both = programs.search_path(&["first", "second"]);
        assert_eq!(tool.run_in(&both).await?, ExitCode::from(4));
        assert_eq!(
            Command::of(&["secenv-test-folder"]).run_in(&both).await?,
            ExitCode::from(5)
        );

        let error = tool.run_in(&programs.search_path(&["first"])).await.unwrap_err();
        assert_eq!(
            Programs::cause(&error),
            Some(std::io::ErrorKind::PermissionDenied),
            "{error:#}"
        );
        assert!(error.to_string().contains("secenv-test-tool"), "{error}");
        Ok(())
    }

    #[tokio::test]
    async fn a_script_without_an_interpreter_line_runs_in_the_shell() -> Result<()> {
        let programs = Programs::new()?;
        programs.add("bin", "secenv-test-script", "exit \"$1\"\n", 0o755)?;
        let code = Command::of(&["secenv-test-script", "9"])
            .run_in(&programs.search_path(&["bin"]))
            .await?;
        assert_eq!(code, ExitCode::from(9));
        Ok(())
    }

    /// A program can go by the name it was started under. That name is the one
    /// that was typed, not the path where the program was found.
    #[tokio::test]
    async fn a_program_sees_its_name_as_it_was_typed() -> Result<()> {
        let (_signal_tx, mut signals) = tokio::sync::mpsc::unbounded_channel();
        let outcome = Command::shell("case \"$0\" in sh) exit 0 ;; *) exit 1 ;; esac")
            .start_plain()?
            .wait(None, &mut signals)
            .await?;
        assert_eq!(outcome.exit_code(), ExitCode::SUCCESS);
        Ok(())
    }

    #[test]
    fn a_program_with_a_slash_is_a_path_and_an_empty_entry_is_the_working_directory() {
        let path = |text: &'static str| Some(OsStr::new(text));
        let tool = Command::of(&["tool"]);
        assert_eq!(
            tool.candidates(path("/a:/b")),
            [Path::new("/a/tool"), Path::new("/b/tool")]
        );
        assert_eq!(
            tool.candidates(path(":/a:")),
            [Path::new("./tool"), Path::new("/a/tool"), Path::new("./tool")]
        );
        assert_eq!(tool.candidates(path("bin")), [Path::new("bin/tool")]);
        assert_eq!(
            tool.candidates(None),
            [Path::new("/usr/bin/tool"), Path::new("/bin/tool")]
        );

        for program in ["./tool", "bin/tool", "/opt/tool"] {
            assert_eq!(Command::of(&[program]).candidates(path("/a:/b")), [Path::new(program)]);
        }
    }

    #[test]
    fn a_program_that_does_not_exist_is_an_error_that_names_it() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _context = runtime.enter();
        let missing = Command::try_from(vec!["secenv-test-no-such-program".to_string()]).unwrap();
        let Err(error) = missing.start_plain() else {
            panic!("a missing program was started");
        };
        assert!(error.to_string().contains("secenv-test-no-such-program"), "{error}");
    }

    #[test]
    fn stop_outcomes_have_stable_codes() {
        for (stop, code) in [
            (Stop::Timeout, 124),
            (Stop::Signal(StopSignal::Hangup), 129),
            (Stop::Signal(StopSignal::Interrupt), 130),
            (Stop::Signal(StopSignal::Quit), 131),
            (Stop::Signal(StopSignal::Terminate), 143),
        ] {
            assert_eq!(Outcome::Stopped(stop).exit_code(), ExitCode::from(code), "{stop:?}");
        }
        assert_eq!(Outcome::Stopped(Stop::Timeout).summary(), "timeout");
        assert_eq!(
            Outcome::Stopped(Stop::Signal(StopSignal::Interrupt)).summary(),
            "interrupt 130"
        );
    }
}
