//! The journal of one run: what it rendered, and what undoing it means.

use {
    anyhow::{Context, Result},
    base64::Engine,
    serde::{Deserialize, Serialize},
    std::{
        fs::{File, OpenOptions, Permissions, TryLockError},
        io::{Read, Seek, SeekFrom, Write},
        path::{Path, PathBuf},
    },
    zeroize::Zeroize,
};

/// A path that a journal names. It is absolute: an undo must not depend on the
/// working directory of the process that performs it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "PathBuf", into = "PathBuf")]
pub(crate) struct Absolute(PathBuf);

impl TryFrom<PathBuf> for Absolute {
    type Error = anyhow::Error;

    fn try_from(path: PathBuf) -> Result<Self> {
        if !path.is_absolute() {
            anyhow::bail!("A journal entry must name an absolute path");
        }
        Ok(Self(path))
    }
}

impl From<Absolute> for PathBuf {
    fn from(path: Absolute) -> Self {
        path.0
    }
}

impl std::ops::Deref for Absolute {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

/// The permission bits of a file, and nothing above them. A journal can
/// therefore not give a file a setuid, setgid, or sticky bit.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(from = "u32", into = "u32")]
pub(crate) struct Mode(u32);

impl From<u32> for Mode {
    fn from(bits: u32) -> Self {
        Self(bits & 0o777)
    }
}

impl From<Mode> for u32 {
    fn from(mode: Mode) -> Self {
        mode.0
    }
}

impl Mode {
    pub(crate) fn of(permissions: &Permissions) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            Self::from(permissions.mode())
        }
        #[cfg(not(unix))]
        {
            Self::from(u32::from(permissions.readonly()))
        }
    }

    /// The permissions to give back to the file at `path`.
    pub(crate) fn permissions(self, path: &Path) -> Result<Permissions> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = path;
            Ok(Permissions::from_mode(self.0))
        }
        #[cfg(not(unix))]
        {
            let mut permissions = std::fs::metadata(path)
                .with_context(|| format!("Failed to inspect '{}'", path.display()))?
                .permissions();
            permissions.set_readonly(self.0 != 0);
            Ok(permissions)
        }
    }
}

/// Bytes a file held before secenv replaced it. JSON carries them as base64.
#[derive(Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct Original(Vec<u8>);

impl Original {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Original {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Original {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Original({} bytes)", self.0.len())
    }
}

impl TryFrom<String> for Original {
    type Error = base64::DecodeError;

    fn try_from(mut encoded: String) -> Result<Self, Self::Error> {
        let decoded = base64::engine::general_purpose::STANDARD.decode(&encoded);
        encoded.zeroize();
        decoded.map(Self)
    }
}

impl Serialize for Original {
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
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Entry {
    /// The path did not exist before the run.
    Remove { path: Absolute },
    /// The path held these contents with this mode before the run.
    Restore {
        path: Absolute,
        mode: Mode,
        contents: Original,
    },
}

impl Entry {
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
pub(crate) struct Live {
    file: File,
    path: PathBuf,
}

impl Drop for Live {
    /// Closing the file does not give up the lock while a child that was started
    /// in that moment still holds a copy of the descriptor. Unlocking does.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl Live {
    const EXTENSION: &'static str = "journal";

    pub(super) fn create(directory: &Path) -> Result<Self> {
        std::fs::create_dir_all(directory)
            .with_context(|| format!("Failed to create state directory '{}'", directory.display()))?;
        Self::make_private(directory)?;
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

    /// A journal names files to overwrite and to delete. It is therefore read only
    /// from a directory that is a real directory of the current user, and the
    /// directory is closed to everybody else.
    fn make_private(directory: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let metadata = std::fs::symlink_metadata(directory)
                .with_context(|| format!("Failed to inspect state directory '{}'", directory.display()))?;
            if !metadata.is_dir() {
                anyhow::bail!(
                    "State directory '{}' must be a directory, not a link or a file",
                    directory.display()
                );
            }
            // SAFETY: `geteuid` takes no arguments and cannot fail.
            if metadata.uid() != unsafe { libc::geteuid() } {
                anyhow::bail!(
                    "State directory '{}' must belong to the current user",
                    directory.display()
                );
            }
            std::fs::set_permissions(directory, Permissions::from_mode(0o700)).with_context(|| {
                format!(
                    "Failed to close state directory '{}' to other users",
                    directory.display()
                )
            })?;
        }
        #[cfg(not(unix))]
        let _ = directory;
        Ok(())
    }

    /// Journal files in the directory. A missing directory has none.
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

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Make the entry durable. This has to return before the secret is written.
    pub(super) fn record(&mut self, entry: &Entry) -> Result<()> {
        let mut line = serde_json::to_vec(entry).context("Failed to encode a crash journal entry")?;
        line.push(b'\n');
        let written = self.file.write_all(&line).and_then(|()| self.file.sync_data());
        line.zeroize();
        written.with_context(|| format!("Failed to write crash journal '{}'", self.path.display()))
    }

    /// True when the journal of another run names this path. That run is alive, or
    /// it died and its cleanup has not happened yet.
    pub(super) fn is_claimed_elsewhere(&self, directory: &Path, path: &Path) -> Result<bool> {
        for other in Self::list(directory)? {
            if other == self.path {
                continue;
            }
            let Some(mut file) = Stale::open(&other)? else {
                continue;
            };
            if Entry::read_all(&mut file, &other)?
                .iter()
                .any(|entry| entry.path() == path)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The run undid everything it recorded.
    pub(super) fn finish(self) -> Result<()> {
        std::fs::remove_file(&self.path)
            .with_context(|| format!("Failed to remove crash journal '{}'", self.path.display()))
    }
}

/// A journal whose run is gone. The lock is held while it is undone, so two
/// processes never undo the same journal.
pub(crate) struct Stale {
    file: File,
    path: PathBuf,
    entries: Vec<Entry>,
}

impl Stale {
    /// Every journal in the directory that no live run holds. A journal that
    /// cannot be opened or read is given to `unreadable` and does not hold up the
    /// others.
    pub(crate) fn collect(directory: &Path, mut unreadable: impl FnMut(anyhow::Error)) -> Result<Vec<Self>> {
        let mut stale = Vec::new();
        for path in Live::list(directory)? {
            match Self::try_claim(path) {
                | Ok(Some(journal)) => stale.push(journal),
                | Ok(None) => {},
                | Err(error) => unreadable(error),
            }
        }
        Ok(stale)
    }

    /// `None` when a live run holds the journal, or when it is finished.
    fn try_claim(path: PathBuf) -> Result<Option<Self>> {
        let Some(file) = Self::open(&path)? else {
            return Ok(None);
        };
        match file.try_lock() {
            | Ok(()) => Self::claim(file, path),
            | Err(TryLockError::WouldBlock) => Ok(None),
            | Err(TryLockError::Error(error)) => {
                Err(error).with_context(|| format!("Failed to lock crash journal '{}'", path.display()))
            },
        }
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
        let entries = Entry::read_all(&mut file, &path)?;
        Ok(Some(Self { file, path, entries }))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn take_entries(&mut self) -> Vec<Entry> {
        std::mem::take(&mut self.entries)
    }

    /// Everything the journal named was undone.
    pub(crate) fn discard(self) -> Result<()> {
        std::fs::remove_file(&self.path)
            .with_context(|| format!("Failed to remove crash journal '{}'", self.path.display()))
    }
}

impl Drop for Stale {
    /// As for a live journal: the lock goes with the value, whatever still holds
    /// a copy of the descriptor.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Entry {
        pub(crate) fn remove(path: &str) -> Self {
            Self::Remove {
                path: Absolute::try_from(PathBuf::from(path)).expect("absolute path"),
            }
        }
    }

    impl Live {
        pub(crate) fn count(directory: &Path) -> usize {
            Self::list(directory).map(|journals| journals.len()).unwrap_or(0)
        }
    }

    impl Stale {
        /// Every stale journal. An unreadable one fails the test that did not expect it.
        fn all(directory: &Path) -> Result<Vec<Self>> {
            let mut first_unreadable = None;
            let stale = Self::collect(directory, |error| {
                first_unreadable.get_or_insert(error);
            })?;
            match first_unreadable {
                | Some(error) => Err(error),
                | None => Ok(stale),
            }
        }
    }

    #[test]
    fn a_journal_is_stale_only_after_its_run_is_gone() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut journal = Live::create(directory.path())?;
        journal.record(&Entry::remove("/project/secret.txt"))?;
        journal.record(&Entry::Restore {
            path: Absolute::try_from(PathBuf::from("/project/app.json"))?,
            mode: Mode::from(0o644),
            contents: Original::new(b"sealed".to_vec()),
        })?;

        assert!(Stale::all(directory.path())?.is_empty());

        let path = journal.path().to_path_buf();
        drop(journal);
        let mut stale = Stale::all(directory.path())?;
        assert_eq!(stale.len(), 1);
        let entries = stale[0].take_entries();
        assert!(matches!(&entries[0], Entry::Remove { path } if &**path == Path::new("/project/secret.txt")));
        let Entry::Restore { mode, contents, .. } = entries.into_iter().nth(1).unwrap() else {
            panic!("expected a restore entry");
        };
        assert_eq!(mode, Mode::from(0o644));
        assert_eq!(contents.as_bytes(), b"sealed");

        stale.remove(0).discard()?;
        assert!(!path.exists());
        assert!(Stale::wait_for(&path)?.is_none());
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
                    claimed += Stale::all(directory.path())?.len();
                }
                Ok(claimed)
            });
            let created = (0..200).try_for_each(|_| {
                let journal = Live::create(directory.path())?;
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
        let mut stale = Stale::all(directory.path())?;
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].take_entries().len(), 1);
        stale.remove(0).discard()?;

        std::fs::write(&path, "not json\n{\"remove\":{\"path\":\"/project/a\"}}\n")?;
        let Err(error) = Stale::all(directory.path()) else {
            panic!("a corrupt journal was accepted");
        };
        assert!(format!("{error:#}").contains("unreadable"), "{error:#}");
        Ok(())
    }

    /// A journal that this version cannot read must not keep the journal of
    /// another run from being undone.
    #[test]
    fn an_unreadable_journal_does_not_hold_up_the_others() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut journal = Live::create(directory.path())?;
        journal.record(&Entry::remove("/project/secret.txt"))?;
        drop(journal);
        std::fs::write(
            directory.path().join("1-unknown.journal"),
            "{\"remove\":{\"path\":\"/project/a\",\"identity\":1}}\n",
        )?;

        let mut unreadable = Vec::new();
        let stale = Stale::collect(directory.path(), |error| unreadable.push(format!("{error:#}")))?;
        assert_eq!(stale.len(), 1, "the readable journal was not found");
        assert_eq!(unreadable.len(), 1);
        assert!(unreadable[0].contains("1-unknown.journal"), "{unreadable:?}");
        Ok(())
    }

    /// A hand-written journal must not be able to make a file setuid, or to act
    /// on a path that depends on where the next secenv happens to run.
    #[test]
    fn an_entry_holds_permission_bits_only_and_an_absolute_path() {
        let entry: Entry = serde_json::from_str(
            "{\"restore\":{\"path\":\"/project/authorized_keys\",\"mode\":36333,\"contents\":\"\"}}",
        )
        .unwrap();
        let Entry::Restore { mode, .. } = entry else {
            panic!("expected a restore entry");
        };
        assert_eq!(
            u32::from(mode),
            0o755,
            "the mode 0o106755 kept bits above the permissions"
        );
        assert_eq!(Mode::from(0o100644), Mode::from(0o644));

        assert!(serde_json::from_str::<Entry>("{\"remove\":{\"path\":\"relative/secret.txt\"}}").is_err());
        assert!(serde_json::from_str::<Entry>("{\"remove\":{\"path\":\"/a\",\"extra\":1}}").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_state_directory_that_is_a_link_is_refused() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let elsewhere = directory.path().join("elsewhere");
        std::fs::create_dir(&elsewhere)?;
        std::fs::set_permissions(&elsewhere, Permissions::from_mode(0o755))?;
        let link = directory.path().join("state");
        std::os::unix::fs::symlink(&elsewhere, &link)?;

        let Err(error) = Live::create(&link) else {
            panic!("a linked state directory was accepted");
        };
        assert!(error.to_string().contains("not a link"), "{error}");
        assert!(Stale::all(&link).is_err());

        let mode = std::fs::metadata(&elsewhere)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "the directory behind the link was changed");
        Ok(())
    }
}
