//! A helper process that finishes the cleanup if secenv is killed.

use {
    crate::process::Target,
    anyhow::{Context, Result},
    std::{
        io::{BufRead, Write},
        path::Path,
        process::{Child, ChildStdin, Stdio},
    },
};

/// The guard of one run, as its parent sees it.
///
/// The guard reads from a pipe that secenv keeps open. The pipe closes when
/// secenv exits for any reason. The guard then stops the command and undoes the
/// journal, if one is still there.
pub(crate) struct Guard {
    pipe: ChildStdin,
    process: Child,
}

impl Guard {
    /// The hidden subcommand that runs the guard.
    pub(crate) const SUBCOMMAND: &'static str = "cleanup-guard";

    pub(super) fn spawn(program: &Path, journal: &Path) -> Result<Self> {
        let mut command = std::process::Command::new(program);
        command
            .arg(Self::SUBCOMMAND)
            .arg("--journal")
            .arg(journal)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Its own group: a signal for secenv's group, from the keyboard or from
            // `kill`, must not stop the guard as well.
            command.process_group(0);
        }
        let mut process = command.spawn().context("Failed to start the cleanup guard")?;
        let pipe = process.stdin.take().context("Cleanup guard has no pipe")?;
        Ok(Self { pipe, process })
    }

    /// Tell the guard which command to stop if secenv dies. `None` clears it.
    pub(super) fn watch(&mut self, target: Option<Target>) -> Result<()> {
        let line = match target {
            | Some(target) => format!("{target}\n"),
            | None => "none\n".to_string(),
        };
        self.pipe
            .write_all(line.as_bytes())
            .and_then(|()| self.pipe.flush())
            .context("The cleanup guard is gone. A killed secenv is cleaned up by the next run instead.")
    }

    /// Close the pipe and reap the guard. The journal has to be gone first, or the
    /// guard waits for this process to exit.
    pub(super) fn release(mut self) {
        drop(self.pipe);
        let _ = self.process.wait();
    }

    /// Runs in the guard process. It returns once secenv is gone, with the command
    /// that secenv left behind.
    pub(crate) fn wait_for_parent() -> Option<Target> {
        let mut target = None;
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else {
                break;
            };
            // Anything that is not a target, such as `none`, clears it.
            target = line.parse().ok();
        }
        target
    }
}
