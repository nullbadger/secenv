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
//! `--force` put aside. It never holds a secret that secenv decrypted.

use {
    crate::process::CommandTarget,
    anyhow::{Context, Result},
    base64::Engine,
    serde::{Deserialize, Serialize},
    std::{
        fs::{File, OpenOptions, TryLockError},
        io::{BufRead, Read, Seek, SeekFrom, Write},
        path::{Path, PathBuf},
        process::{Child, ChildStdin, Stdio},
    },
    zeroize::Zeroize,
};

/// Where journals live and which executable runs the guard.
#[derive(Clone, Debug)]
pub(crate) struct RecoverySetup {
    directory: PathBuf,
    guard_program: Option<PathBuf>,
}

impl RecoverySetup {
    /// `$XDG_STATE_HOME/secenv` or `~/.local/state/secenv`, with this executable as
    /// the guard. The directory is outside every project, so a repository cannot
    /// ship a journal.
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

/// Bytes a file held before secenv replaced it. JSON carries them as base64.
#[derive(Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct OriginalContents(Vec<u8>);

impl OriginalContents {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub(crate) fn into_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for OriginalContents {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for OriginalContents {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "OriginalContents({} bytes)", self.0.len())
    }
}

impl TryFrom<String> for OriginalContents {
    type Error = base64::DecodeError;

    fn try_from(mut encoded: String) -> Result<Self, Self::Error> {
        let decoded = base64::engine::general_purpose::STANDARD.decode(&encoded);
        encoded.zeroize();
        decoded.map(Self)
    }
}

impl Serialize for OriginalContents {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut encoded = base64::engine::general_purpose::STANDARD.encode(&self.0);
        let serialized = serializer.serialize_str(&encoded);
        encoded.zeroize();
        serialized
    }
}

/// One rendered path and what undoing it means.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum JournalEntry {
    /// The path did not exist before the run.
    Remove { path: PathBuf },
    /// The path held these contents with this mode before the run.
    Restore {
        path: PathBuf,
        mode: u32,
        contents: OriginalContents,
    },
}

impl JournalEntry {
    pub(crate) fn path(&self) -> &Path {
        match self {
            | Self::Remove { path } | Self::Restore { path, .. } => path,
        }
    }

    /// Every complete entry of a journal. An entry is durable before its secret is
    /// written, so a torn last line was never rendered and is ignored.
    fn read_all(file: &mut File, name: &Path) -> Result<Vec<Self>> {
        let mut text = String::new();
        file.seek(SeekFrom::Start(0))
            .and_then(|_| file.read_to_string(&mut text))
            .with_context(|| format!("Failed to read crash journal '{}'", name.display()))?;
        let complete = text.rsplit_once('\n').map_or("", |(complete, _torn)| complete);
        let entries = complete
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<Self>, _>>();
        text.zeroize();
        entries.with_context(|| {
            format!(
                "Crash journal '{}' is unreadable. Check the paths it names, then delete it.",
                name.display()
            )
        })
    }
}

/// The journal of one live run. The lock is held until this value is dropped.
pub(crate) struct CleanupJournal {
    file: File,
    path: PathBuf,
}

impl CleanupJournal {
    const EXTENSION: &'static str = "journal";

    fn create(directory: &Path) -> Result<Self> {
        Self::prepare(directory)?;
        let mut suffix = [0_u8; 8];
        rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut suffix)
            .map_err(|error| anyhow::anyhow!("Failed to name the crash journal: {error}"))?;
        let suffix: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = directory.join(format!("{}-{suffix}.{}", std::process::id(), Self::EXTENSION));
        // Another run takes a journal that nobody holds for a dead run's and removes
        // it. The file gets its journal name only once it is locked, so no other run
        // ever finds it unlocked.
        let unlocked = path.with_extension("new");

        let mut options = OpenOptions::new();
        options.read(true).append(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&unlocked)
            .with_context(|| format!("Failed to create crash journal '{}'", unlocked.display()))?;
        // The name has to survive a power loss, or the entries are lost with it.
        let published = file
            .try_lock()
            .map_err(std::io::Error::from)
            .and_then(|()| std::fs::rename(&unlocked, &path))
            .and_then(|()| File::open(directory)?.sync_all());
        if let Err(error) = published {
            let _ = std::fs::remove_file(&unlocked);
            let _ = std::fs::remove_file(&path);
            return Err(error).with_context(|| format!("Failed to create crash journal '{}'", path.display()));
        }
        Ok(Self { file, path })
    }

    fn prepare(directory: &Path) -> Result<()> {
        std::fs::create_dir_all(directory)
            .with_context(|| format!("Failed to create state directory '{}'", directory.display()))?;
        Self::make_private(directory)
    }

    /// Give the directory to its owner alone. Only the owner can change the mode,
    /// so success also shows that the directory belongs to the current user.
    fn make_private(directory: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).with_context(|| {
                format!(
                    "State directory '{}' must belong to the current user",
                    directory.display()
                )
            })?;
        }
        #[cfg(not(unix))]
        let _ = directory;
        Ok(())
    }

    /// Journal files in the directory. A missing directory has none.
    ///
    /// A journal names files to overwrite and to delete. It is therefore read only
    /// from a directory that belongs to the current user.
    fn list(directory: &Path) -> Result<Vec<PathBuf>> {
        let entries = match std::fs::read_dir(directory) {
            | Ok(entries) => entries,
            | Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            | Err(error) => {
                return Err(error).with_context(|| format!("Failed to read state directory '{}'", directory.display()));
            },
        };
        Self::make_private(directory)?;
        let mut journals = Vec::new();
        for entry in entries {
            let path = entry
                .with_context(|| format!("Failed to read state directory '{}'", directory.display()))?
                .path();
            if path.extension().is_some_and(|extension| extension == Self::EXTENSION) {
                journals.push(path);
            }
        }
        Ok(journals)
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Make the entry durable. This has to return before the secret is written.
    fn record(&mut self, entry: &JournalEntry) -> Result<()> {
        let mut line = serde_json::to_vec(entry).context("Failed to encode a crash journal entry")?;
        line.push(b'\n');
        let written = self.file.write_all(&line).and_then(|()| self.file.sync_data());
        line.zeroize();
        written.with_context(|| format!("Failed to write crash journal '{}'", self.path.display()))
    }

    /// True when the journal of another run names this path. That run is alive, or
    /// it died and its cleanup has not happened yet.
    fn is_claimed_elsewhere(&self, directory: &Path, path: &Path) -> Result<bool> {
        for other in Self::list(directory)? {
            if other == self.path {
                continue;
            }
            let Some(mut file) = StaleJournal::open(&other)? else {
                continue;
            };
            if JournalEntry::read_all(&mut file, &other)?
                .iter()
                .any(|entry| entry.path() == path)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The run undid everything it recorded.
    fn finish(self) -> Result<()> {
        std::fs::remove_file(&self.path)
            .with_context(|| format!("Failed to remove crash journal '{}'", self.path.display()))
    }
}

/// A journal whose run is gone. The lock is held while it is undone, so two
/// processes never undo the same journal.
pub(crate) struct StaleJournal {
    file: File,
    path: PathBuf,
    entries: Vec<JournalEntry>,
}

impl StaleJournal {
    /// Every journal in the directory that no live run holds.
    pub(crate) fn collect(directory: &Path) -> Result<Vec<Self>> {
        let mut stale = Vec::new();
        for path in CleanupJournal::list(directory)? {
            let Some(file) = Self::open(&path)? else {
                continue;
            };
            match file.try_lock() {
                | Ok(()) => {},
                | Err(TryLockError::WouldBlock) => continue,
                | Err(TryLockError::Error(error)) => {
                    return Err(error).with_context(|| format!("Failed to lock crash journal '{}'", path.display()));
                },
            }
            if let Some(journal) = Self::claim(file, path)? {
                stale.push(journal);
            }
        }
        Ok(stale)
    }

    /// The journal at `path` once its run is gone. This blocks while that run
    /// lives. `None` means the run finished its own cleanup.
    pub(crate) fn wait_for(path: &Path) -> Result<Option<Self>> {
        let Some(file) = Self::open(path)? else {
            return Ok(None);
        };
        file.lock()
            .with_context(|| format!("Failed to lock crash journal '{}'", path.display()))?;
        Self::claim(file, path.to_path_buf())
    }

    /// Opened for writing as well: where `flock` is emulated with `fcntl` locks, as
    /// on NFS, an exclusive lock needs a descriptor that can write.
    fn open(path: &Path) -> Result<Option<File>> {
        match OpenOptions::new().read(true).write(true).open(path) {
            | Ok(file) => Ok(Some(file)),
            | Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            | Err(error) => Err(error).with_context(|| format!("Failed to open crash journal '{}'", path.display())),
        }
    }

    /// `file` is locked by this process. A journal that was deleted while this
    /// process waited for the lock is finished.
    fn claim(mut file: File, path: PathBuf) -> Result<Option<Self>> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let links = file
                .metadata()
                .with_context(|| format!("Failed to inspect crash journal '{}'", path.display()))?
                .nlink();
            if links == 0 {
                return Ok(None);
            }
        }
        let entries = JournalEntry::read_all(&mut file, &path)?;
        Ok(Some(Self { file, path, entries }))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn take_entries(&mut self) -> Vec<JournalEntry> {
        std::mem::take(&mut self.entries)
    }

    /// Everything the journal named was undone.
    pub(crate) fn discard(self) -> Result<()> {
        let removed = std::fs::remove_file(&self.path)
            .with_context(|| format!("Failed to remove crash journal '{}'", self.path.display()));
        drop(self.file);
        removed
    }
}

/// A helper process that finishes the cleanup if secenv is killed.
///
/// It reads from a pipe that secenv keeps open. The pipe closes when secenv exits
/// for any reason. The guard then stops the command and undoes the journal, if
/// one is still there.
pub(crate) struct CleanupGuard {
    pipe: ChildStdin,
    process: Child,
}

impl CleanupGuard {
    pub(crate) const SUBCOMMAND: &'static str = "cleanup-guard";

    fn spawn(program: &Path, journal: &Path) -> Result<Self> {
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
    fn watch(&mut self, target: Option<CommandTarget>) -> Result<()> {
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
    fn release(mut self) {
        drop(self.pipe);
        let _ = self.process.wait();
    }

    /// Runs in the guard process. It returns once secenv is gone, with the command
    /// that secenv left behind.
    pub(crate) fn wait_for_parent() -> Option<CommandTarget> {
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

struct ActiveRecovery {
    journal: CleanupJournal,
    guard: Option<CleanupGuard>,
}

impl ActiveRecovery {
    fn start(setup: &RecoverySetup) -> Result<Self> {
        let journal = CleanupJournal::create(&setup.directory)?;
        let guard = match &setup.guard_program {
            | Some(program) => match CleanupGuard::spawn(program, journal.path()) {
                | Ok(guard) => Some(guard),
                | Err(error) => {
                    let _ = journal.finish();
                    return Err(error);
                },
            },
            | None => None,
        };
        Ok(Self { journal, guard })
    }
}

/// Journal and guard of one run. Both start with the first rendered file, so a
/// profile without files needs neither.
pub(crate) struct CrashRecovery {
    setup: Option<RecoverySetup>,
    active: Option<ActiveRecovery>,
}

impl CrashRecovery {
    pub(crate) fn new(setup: Option<RecoverySetup>) -> Self {
        Self { setup, active: None }
    }

    /// Record `entry`. This has to return before the secret is written.
    pub(crate) fn record(&mut self, entry: &JournalEntry) -> Result<()> {
        let setup = self.setup.as_ref().context(
            "Cannot render secret files without a state directory. Set HOME or XDG_STATE_HOME so that an interrupted \
             run can be cleaned up.",
        )?;
        let active = match &mut self.active {
            | Some(active) => active,
            | inactive => inactive.insert(ActiveRecovery::start(setup)?),
        };
        if active.journal.is_claimed_elsewhere(&setup.directory, entry.path())? {
            anyhow::bail!(
                "'{}' is in use by another secenv run, or is waiting for that run's cleanup",
                entry.path().display()
            );
        }
        active.journal.record(entry)
    }

    /// Tell the guard which command to stop if secenv dies. `None` clears it.
    pub(crate) fn watch(&mut self, target: Option<CommandTarget>) -> Result<()> {
        match self.active.as_mut().and_then(|active| active.guard.as_mut()) {
            | Some(guard) => guard.watch(target),
            | None => Ok(()),
        }
    }

    /// Every recorded path was undone by this run.
    pub(crate) fn finish(&mut self) -> Result<()> {
        let Some(active) = self.active.take() else {
            return Ok(());
        };
        active.journal.finish()?;
        if let Some(guard) = active.guard {
            guard.release();
        }
        Ok(())
    }

    /// Let go of the journal the way a killed process would: it stays on disk and
    /// nobody holds its lock.
    #[cfg(test)]
    pub(crate) fn abandon(&mut self) {
        self.active = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn remove(path: &str) -> JournalEntry {
        JournalEntry::Remove {
            path: PathBuf::from(path),
        }
    }

    #[test]
    fn a_journal_is_stale_only_after_its_run_is_gone() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut journal = CleanupJournal::create(directory.path())?;
        journal.record(&remove("/project/secret.txt"))?;
        journal.record(&JournalEntry::Restore {
            path: PathBuf::from("/project/app.json"),
            mode: 0o644,
            contents: OriginalContents::new(b"sealed".to_vec()),
        })?;

        assert!(StaleJournal::collect(directory.path())?.is_empty());

        let path = journal.path().to_path_buf();
        drop(journal);
        let mut stale = StaleJournal::collect(directory.path())?;
        assert_eq!(stale.len(), 1);
        let entries = stale[0].take_entries();
        assert!(matches!(&entries[0], JournalEntry::Remove { path } if path == Path::new("/project/secret.txt")));
        let JournalEntry::Restore { mode, contents, .. } = entries.into_iter().nth(1).unwrap() else {
            panic!("expected a restore entry");
        };
        assert_eq!(mode, 0o644);
        assert_eq!(contents.into_bytes(), b"sealed");

        stale.remove(0).discard()?;
        assert!(!path.exists());
        assert!(StaleJournal::wait_for(&path)?.is_none());
        Ok(())
    }

    /// Runs that start at the same moment: one creates its journal while the other
    /// looks for journals of dead runs.
    #[test]
    fn a_journal_is_never_found_before_its_run_holds_it() -> Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};

        let directory = tempfile::tempdir()?;
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let collector = scope.spawn(|| -> Result<usize> {
                let mut claimed = 0;
                while !done.load(Ordering::Relaxed) {
                    claimed += StaleJournal::collect(directory.path())?.len();
                }
                Ok(claimed)
            });
            let created = (0..200).try_for_each(|_| {
                let journal = CleanupJournal::create(directory.path())?;
                anyhow::ensure!(journal.path().exists(), "a live journal was removed");
                journal.finish()
            });
            done.store(true, Ordering::Relaxed);
            let claimed = collector.join().expect("the collector panicked")?;
            created?;
            assert_eq!(claimed, 0, "a live journal was taken for a stale one");
            Ok(())
        })
    }

    #[test]
    fn a_torn_last_line_is_ignored_and_a_corrupt_line_is_reported() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("1-torn.journal");
        std::fs::write(
            &path,
            "{\"remove\":{\"path\":\"/project/a\"}}\n{\"remove\":{\"path\":\"/proj",
        )?;
        let mut stale = StaleJournal::collect(directory.path())?;
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].take_entries().len(), 1);
        stale.remove(0).discard()?;

        std::fs::write(&path, "not json\n{\"remove\":{\"path\":\"/project/a\"}}\n")?;
        let Err(error) = StaleJournal::collect(directory.path()) else {
            panic!("a corrupt journal was accepted");
        };
        assert!(format!("{error:#}").contains("unreadable"), "{error:#}");
        Ok(())
    }

    #[test]
    fn a_path_in_another_journal_is_claimed() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let setup = RecoverySetup::without_guard(directory.path().to_path_buf());
        let mut first = CrashRecovery::new(Some(setup.clone()));
        first.record(&remove("/project/secret.txt"))?;

        let mut second = CrashRecovery::new(Some(setup));
        second.record(&remove("/project/other.txt"))?;
        let error = second.record(&remove("/project/secret.txt")).unwrap_err();
        assert!(error.to_string().contains("another secenv run"), "{error}");

        // The same run may name its own path again, and a finished run claims nothing.
        first.record(&remove("/project/secret.txt"))?;
        first.finish()?;
        second.record(&remove("/project/secret.txt"))?;
        second.finish()?;
        assert!(CleanupJournal::list(directory.path())?.is_empty());
        Ok(())
    }

    #[test]
    fn rendering_without_a_state_directory_is_refused() {
        let error = CrashRecovery::new(None)
            .record(&remove("/project/secret.txt"))
            .unwrap_err();
        assert!(error.to_string().contains("XDG_STATE_HOME"), "{error}");
    }
}
