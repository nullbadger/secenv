//! This process and the command it started: startup, signals, the terminal.

use anyhow::{Context, Result};

/// Proof that the async runtime has not started, so this is the only thread.
///
/// Changing the process environment is sound only then. The value cannot leave
/// the main thread, exists once, and is consumed when the runtime is built.
pub(crate) struct Startup {
    main_thread_only: std::marker::PhantomData<*const ()>,
}

impl Startup {
    /// The first call gets the value. Core dumps are disabled before any secret
    /// is read. Failure is ignored: some sandboxes reject `setrlimit`, and a dump
    /// is still worse than continuing.
    pub(crate) fn take() -> Option<Self> {
        static TAKEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if TAKEN.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        #[cfg(unix)]
        {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `setrlimit` only reads the struct it is given, and `limit` outlives the call.
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
        }
        Some(Self {
            main_thread_only: std::marker::PhantomData,
        })
    }

    pub(crate) fn into_runtime(self) -> Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("Failed to start runtime")
    }
}

/// What this process says to, and asks of, the person who started it.
pub(crate) struct Host;

impl Host {
    /// Write one line to stderr.
    ///
    /// `eprintln!` panics when stderr cannot be written. That is the case after
    /// the terminal was closed, and cleanup has to go on then. A line that cannot
    /// be written is dropped.
    pub(crate) fn report(line: std::fmt::Arguments<'_>) {
        // The test harness captures the print macros only.
        #[cfg(test)]
        eprintln!("{line}");
        #[cfg(not(test))]
        {
            use std::io::Write;
            let _ = writeln!(std::io::stderr().lock(), "{line}");
        }
    }

    /// Read a secret from the controlling terminal, without echo.
    ///
    /// A unit test never reaches the terminal: it would wait for a person.
    pub(crate) fn ask_secret(prompt: &str) -> std::io::Result<zeroize::Zeroizing<String>> {
        #[cfg(test)]
        {
            let _ = prompt;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unit tests have no terminal",
            ))
        }
        #[cfg(all(not(test), unix))]
        {
            Prompt::open()?.read(prompt)
        }
        #[cfg(all(not(test), not(unix)))]
        {
            rpassword::prompt_password(prompt).map(zeroize::Zeroizing::new)
        }
    }
}

/// Disable echo *before* showing the prompt. A fast terminal client can
/// otherwise echo its response between printing the prompt and starting a read.
#[cfg(all(not(test), unix))]
struct Prompt {
    terminal: std::fs::File,
    original: rustix::termios::Termios,
}

#[cfg(all(not(test), unix))]
impl Prompt {
    fn open() -> std::io::Result<Self> {
        use rustix::termios::{self, LocalModes, OptionalActions};
        let terminal = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?;
        let original = termios::tcgetattr(&terminal)?;
        let mut hidden = original.clone();
        hidden.local_modes.remove(LocalModes::ECHO);
        hidden.local_modes.insert(LocalModes::ECHONL);
        termios::tcsetattr(&terminal, OptionalActions::Now, &hidden)?;
        Ok(Self { terminal, original })
    }

    fn read(&self, prompt: &str) -> std::io::Result<zeroize::Zeroizing<String>> {
        let mut reader = std::io::BufReader::new(&self.terminal);
        rpassword::prompt_password_from_bufread(&mut reader, &mut &self.terminal, prompt).map(zeroize::Zeroizing::new)
    }
}

#[cfg(all(not(test), unix))]
impl Drop for Prompt {
    fn drop(&mut self) {
        use rustix::termios::{self, OptionalActions};
        let _ = termios::tcsetattr(&self.terminal, OptionalActions::Now, &self.original);
    }
}

/// A process id that is safe to signal. It is above 1, so a signal can never go to
/// secenv's own group, to every process, or to init.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Id(i32);

impl Id {
    fn new(id: u32) -> Option<Self> {
        i32::try_from(id).ok().filter(|id| *id > 1).map(Self)
    }

    /// True when the process has exited and its parent has not collected it.
    /// `kill` still finds such a process. A command is left in this state when
    /// secenv is killed in a container whose first process does not reap.
    ///
    /// Only Linux reports the state. Elsewhere this is always false.
    #[cfg(unix)]
    fn is_unreaped(self) -> bool {
        #[cfg(target_os = "linux")]
        {
            // The file reads `<id> (<name>) <state> ...`. The name can hold ") "
            // itself, so the state is what follows the last one.
            std::fs::read_to_string(format!("/proc/{}/stat", self.0)).is_ok_and(|stat| {
                stat.rsplit_once(") ")
                    .is_some_and(|(_, state)| state.starts_with(['Z', 'X']))
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

/// The command secenv started: one process, or the process group it leads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Target {
    Process(Id),
    Group(Id),
}

impl Target {
    pub(crate) fn process(id: u32) -> Option<Self> {
        Id::new(id).map(Self::Process)
    }

    pub(crate) fn group(id: u32) -> Option<Self> {
        Id::new(id).map(Self::Group)
    }

    /// The process secenv started. A group is led by it.
    #[cfg(unix)]
    fn first_process(self) -> Id {
        match self {
            | Self::Process(id) | Self::Group(id) => id,
        }
    }

    /// Send `signal`. False when the target no longer exists.
    #[cfg(unix)]
    pub(crate) fn signal(self, signal: i32) -> bool {
        let id = match self {
            | Self::Process(Id(id)) => id,
            | Self::Group(Id(id)) => -id,
        };
        // SAFETY: `kill` takes two integers and touches no memory of this process.
        unsafe { libc::kill(id, signal) == 0 }
    }

    /// Ask the target to exit. Kill what is left of it after `grace`, or as soon
    /// as the process secenv started has exited.
    #[cfg(unix)]
    pub(crate) fn stop(self, grace: std::time::Duration) {
        if !self.signal(libc::SIGTERM) {
            return;
        }
        let deadline = std::time::Instant::now() + grace;
        while std::time::Instant::now() < deadline {
            // Signal 0 delivers nothing. It only reports whether the target exists.
            if !self.signal(0) {
                return;
            }
            if self.first_process().is_unreaped() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        self.signal(libc::SIGKILL);
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            | Self::Process(Id(id)) => write!(formatter, "process {id}"),
            | Self::Group(Id(id)) => write!(formatter, "group {id}"),
        }
    }
}

impl std::str::FromStr for Target {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (kind, id) = text.split_once(' ').context("Expected '<kind> <id>'")?;
        let id = id.parse::<u32>().context("Process id is not a number")?;
        let target = match kind {
            | "process" => Self::process(id),
            | "group" => Self::group(id),
            | _ => anyhow::bail!("Unknown command target kind '{kind}'"),
        };
        target.context("Process id is out of range")
    }
}

/// The controlling terminal of this process.
#[cfg(unix)]
pub(crate) struct Terminal(std::fs::File);

#[cfg(unix)]
impl Terminal {
    /// `None` when this process has no controlling terminal.
    pub(crate) fn open() -> Option<Self> {
        std::fs::File::open("/dev/tty").ok().map(Self)
    }

    /// True when this process is in the foreground group. Only that group
    /// receives the signals the keyboard generates.
    pub(crate) fn is_foreground(&self) -> bool {
        use std::os::fd::AsRawFd;
        // SAFETY: `tcgetpgrp` reads the foreground group of a descriptor that `self` keeps
        // open. `getpgrp` takes no arguments and cannot fail.
        unsafe { libc::tcgetpgrp(self.0.as_raw_fd()) == libc::getpgrp() }
    }
}

/// A signal that asks secenv to stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StopSignal {
    Hangup,
    Interrupt,
    Quit,
    Terminate,
}

impl StopSignal {
    /// 128 plus the signal number, as a shell reports it.
    pub(crate) fn exit_code(self) -> u8 {
        match self {
            | Self::Hangup => 129,
            | Self::Interrupt => 130,
            | Self::Quit => 131,
            | Self::Terminate => 143,
        }
    }

    #[cfg(unix)]
    pub(crate) fn number(self) -> i32 {
        match self {
            | Self::Hangup => libc::SIGHUP,
            | Self::Interrupt => libc::SIGINT,
            | Self::Quit => libc::SIGQUIT,
            | Self::Terminate => libc::SIGTERM,
        }
    }

    /// Ctrl-C and Ctrl-\ go to every process in the terminal's foreground group.
    #[cfg(unix)]
    pub(crate) fn is_typed(self) -> bool {
        matches!(self, Self::Interrupt | Self::Quit)
    }

    /// Report every stop signal until the receiver is dropped. `ready` resolves
    /// once the handlers are installed.
    #[cfg(unix)]
    pub(crate) async fn listen(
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
    pub(crate) async fn listen(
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The test never collects its child before the end, as a first process that
    /// does not reap never collects an orphan.
    #[cfg(target_os = "linux")]
    #[test]
    fn stop_does_not_wait_for_a_process_that_exited_unreaped() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let target = Target::process(child.id()).unwrap();
        assert!(!target.first_process().is_unreaped());

        let grace = std::time::Duration::from_secs(5);
        let started = std::time::Instant::now();
        target.stop(grace);
        assert!(started.elapsed() < grace, "waited for a process that had exited");
        assert!(target.signal(0), "`kill` no longer finds the process");
        assert!(target.first_process().is_unreaped());

        child.wait().unwrap();
        assert!(!target.first_process().is_unreaped());
    }

    #[test]
    fn command_targets_round_trip_and_reject_unsafe_ids() {
        let group = Target::group(4242).unwrap();
        assert_eq!(group.to_string(), "group 4242");
        assert_eq!("group 4242".parse::<Target>().unwrap(), group);
        assert_eq!("process 77".parse::<Target>().unwrap(), Target::process(77).unwrap());

        // 0 would address secenv's own group, 1 is init, and a negative id is a group.
        assert!(Target::process(0).is_none());
        assert!(Target::group(1).is_none());
        assert!(Target::process(u32::MAX).is_none());
        for invalid in ["none", "group 0", "process -5", "thread 9", "group"] {
            assert!(invalid.parse::<Target>().is_err(), "{invalid}");
        }
    }

    #[test]
    fn stop_signals_report_the_code_a_shell_would() {
        assert_eq!(StopSignal::Hangup.exit_code(), 129);
        assert_eq!(StopSignal::Interrupt.exit_code(), 130);
        assert_eq!(StopSignal::Quit.exit_code(), 131);
        assert_eq!(StopSignal::Terminate.exit_code(), 143);
    }

    #[test]
    fn startup_is_handed_out_once() {
        // Another test, or nobody, may hold the first one. A second is never handed out.
        {
            let _first = Startup::take();
            assert!(Startup::take().is_none());
        }
        assert!(Startup::take().is_none());
    }
}
