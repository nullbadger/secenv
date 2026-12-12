//! Crash recovery for rendered secret files.
//!
//! Before a secret is written to a path, the path and what belongs there
//! afterwards are recorded in a journal under the user's state directory. A run
//! holds a lock on its journal for as long as it lives. A journal that nobody
//! holds belongs to a run that died. The next run undoes what it recorded, and
//! a guard process does so at once when its parent is killed.
//!
//! A journal holds paths, and what each replaced file held before: the sealed
//! form of a file that is unsealed in place, or the user's own file that
//! `--force` put aside. secenv does not write a secret that it decrypted into
//! a journal.

mod guard;
pub(crate) mod journal;

pub(crate) use self::guard::Guard;
use {
    crate::process::Target,
    anyhow::{Context, Result},
    std::path::{Path, PathBuf},
};

/// Where journals live and which executable runs the guard.
#[derive(Clone, Debug)]
pub(crate) struct Setup {
    directory: PathBuf,
    guard_program: Option<PathBuf>,
}

impl Setup {
    /// `$XDG_STATE_HOME/secenv` or `~/.local/state/secenv`, with this executable as
    /// the guard.
    pub(crate) fn from_environment() -> Result<Self> {
        if !cfg!(unix) {
            anyhow::bail!("Crash recovery for rendered files is only available on Unix");
        }
        // The XDG specification says to ignore a value that is not an absolute path.
        let absolute = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        let base = match absolute("XDG_STATE_HOME") {
            | Some(state) => state,
            | None => absolute("HOME")
                .context("Neither XDG_STATE_HOME nor HOME names an absolute path")?
                .join(".local")
                .join("state"),
        };
        let guard_program = std::env::current_exe().context("Failed to locate the secenv executable")?;
        Ok(Self {
            directory: base.join("secenv"),
            guard_program: Some(guard_program),
        })
    }

    /// Journals without a guard process. A unit test has no secenv executable to
    /// run as the guard.
    #[cfg(test)]
    pub(crate) fn without_guard(directory: PathBuf) -> Self {
        Self {
            directory,
            guard_program: None,
        }
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }
}

/// Journal and guard of one run. Both start with the first rendered file, so a
/// profile without files needs neither.
pub(crate) enum Run {
    /// There is no state directory. Nothing can be rendered.
    Unavailable,
    /// Nothing was rendered yet.
    Idle(Setup),
    Active {
        setup: Setup,
        journal: journal::Live,
        guard: Option<Guard>,
    },
}

impl Run {
    pub(crate) fn new(setup: Option<Setup>) -> Self {
        match setup {
            | Some(setup) => Self::Idle(setup),
            | None => Self::Unavailable,
        }
    }

    fn start(setup: Setup) -> Result<Self> {
        let journal = journal::Live::create(&setup.directory)?;
        let guard = match &setup.guard_program {
            | Some(program) => match Guard::spawn(program, journal.path()) {
                | Ok(guard) => Some(guard),
                | Err(error) => {
                    let _ = journal.finish();
                    return Err(error);
                },
            },
            | None => None,
        };
        Ok(Self::Active { setup, journal, guard })
    }

    /// Record `entry`. This has to return before the secret is written.
    pub(crate) fn record(&mut self, entry: &journal::Entry) -> Result<()> {
        match self {
            | Self::Unavailable => anyhow::bail!(
                "Cannot render secret files without a state directory. Set HOME or XDG_STATE_HOME so that an \
                 interrupted run can be cleaned up."
            ),
            | Self::Idle(setup) => {
                *self = Self::start(setup.clone())?;
                self.record(entry)
            },
            | Self::Active { setup, journal, .. } => {
                if journal.is_claimed_elsewhere(&setup.directory, entry.path())? {
                    anyhow::bail!(
                        "'{}' is in use by another secenv run, or is waiting for that run's cleanup",
                        entry.path().display()
                    );
                }
                journal.record(entry)
            },
        }
    }

    /// Tell the guard which command to stop if secenv dies. `None` clears it.
    pub(crate) fn watch(&mut self, target: Option<Target>) -> Result<()> {
        match self {
            | Self::Active { guard: Some(guard), .. } => guard.watch(target),
            | Self::Active { guard: None, .. } | Self::Idle(_) | Self::Unavailable => Ok(()),
        }
    }

    /// Every recorded path was undone by this run. The next file starts a new
    /// journal.
    pub(crate) fn finish(&mut self) -> Result<()> {
        match std::mem::replace(self, Self::Unavailable) {
            | Self::Active { setup, journal, guard } => {
                *self = Self::Idle(setup);
                journal.finish()?;
                if let Some(guard) = guard {
                    guard.release();
                }
            },
            | unchanged => *self = unchanged,
        }
        Ok(())
    }

    /// Let go of the journal the way a killed process would: it stays on disk and
    /// nobody holds its lock.
    #[cfg(test)]
    pub(crate) fn abandon(&mut self) {
        if let Self::Active { setup, .. } = self {
            *self = Self::Idle(setup.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::{journal::Entry, *},
        journal::Live,
    };

    #[test]
    fn a_path_in_another_journal_is_claimed() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let setup = Setup::without_guard(directory.path().to_path_buf());
        let mut first = Run::new(Some(setup.clone()));
        first.record(&Entry::remove("/project/secret.txt"))?;

        let mut second = Run::new(Some(setup));
        second.record(&Entry::remove("/project/other.txt"))?;
        let error = second.record(&Entry::remove("/project/secret.txt")).unwrap_err();
        assert!(error.to_string().contains("another secenv run"), "{error}");

        // The same run may name its own path again, and a finished run claims nothing.
        first.record(&Entry::remove("/project/secret.txt"))?;
        first.finish()?;
        second.record(&Entry::remove("/project/secret.txt"))?;
        second.finish()?;
        assert_eq!(Live::count(directory.path()), 0);
        Ok(())
    }

    #[test]
    fn rendering_without_a_state_directory_is_refused() {
        let error = Run::new(None)
            .record(&Entry::remove("/project/secret.txt"))
            .unwrap_err();
        assert!(error.to_string().contains("XDG_STATE_HOME"), "{error}");
    }

    #[test]
    fn a_run_starts_its_journal_with_the_first_entry_and_removes_it_at_the_end() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut run = Run::new(Some(Setup::without_guard(directory.path().to_path_buf())));
        assert_eq!(Live::count(directory.path()), 0);
        run.watch(None)?;
        run.finish()?;

        run.record(&Entry::remove("/project/secret.txt"))?;
        assert_eq!(Live::count(directory.path()), 1);
        run.finish()?;
        assert_eq!(Live::count(directory.path()), 0);
        assert!(matches!(run, Run::Idle(_)));
        Ok(())
    }
}
