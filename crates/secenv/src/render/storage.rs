//! File operations that keep a secret from staying on disk: a write that is
//! complete or absent, and a removal that overwrites first.

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use {
    anyhow::{Context, Result},
    std::{
        fs::{File, OpenOptions, Permissions, TryLockError},
        io::{Seek, SeekFrom, Write},
        path::{Path, PathBuf},
    },
};

/// The name of a file that is being written. A run that dies in that moment
/// leaves one behind, and the next write in the directory removes it.
const PARTIAL_PREFIX: &str = ".secenv-partial-";

/// Whether a write may replace what is at the path.
#[derive(Clone, Copy)]
pub(super) enum ReplaceMode {
    Create,
    Overwrite,
}

/// Who may read the file that a write leaves at its path.
pub(super) enum Protection {
    /// A decrypted secret: its owner alone, whatever the umask and the ACLs say.
    Secret,
    /// A file that goes back as it was before the run.
    Original(Permissions),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}

impl Identity {
    fn of(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            Self {
                device: metadata.dev(),
                inode: metadata.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            Self {}
        }
    }
}

/// A file that secenv wrote, by descriptor. The inode is reached through it
/// wherever the command has moved or linked the file since.
pub(super) struct Rendered(File);

impl Rendered {
    /// Open what is at `path` for scrubbing. A symbolic link is not followed.
    pub(super) fn open(path: &Path) -> std::io::Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        options.open(path).map(Self)
    }

    /// True when `path` names the inode behind this descriptor.
    pub(super) fn is_at(&self, path: &Path) -> bool {
        match (std::fs::symlink_metadata(path), self.0.metadata()) {
            | (Ok(at_path), Ok(rendered)) => Identity::of(&at_path) == Identity::of(&rendered),
            | _ => false,
        }
    }

    /// Overwrite the whole inode with zeros and flush it.
    pub(super) fn scrub(&mut self) -> Result<()> {
        let length = self
            .0
            .metadata()
            .context("Failed to inspect a secret file before scrubbing")?
            .len();
        self.0
            .seek(SeekFrom::Start(0))
            .context("Failed to rewind a secret file before scrubbing")?;
        self.zeros(length)?;
        self.0.sync_all().context("Failed to sync a scrubbed secret file")
    }

    /// Put `contents` and `permissions` into the inode, with nothing of the old
    /// contents left behind them, and flush.
    pub(super) fn overwrite(&mut self, contents: &[u8], permissions: &Permissions) -> Result<()> {
        let existing = self
            .0
            .metadata()
            .context("Failed to inspect file before scrubbing")?
            .len();
        self.0
            .seek(SeekFrom::Start(0))
            .context("Failed to rewind file before scrubbing")?;
        self.0.write_all(contents).context("Failed to overwrite secret file")?;
        if existing > contents.len() as u64 {
            self.zeros(existing - contents.len() as u64)?;
        }
        self.0
            .set_len(contents.len() as u64)
            .context("Failed to truncate secret file")?;
        self.0
            .set_permissions(permissions.clone())
            .context("Failed to restore permissions")?;
        self.0.sync_all().context("Failed to sync restored file")
    }

    fn zeros(&mut self, length: u64) -> Result<()> {
        let zeros = [0_u8; 8192];
        let mut remaining = length;
        while remaining > 0 {
            let count = remaining.min(zeros.len() as u64) as usize;
            self.0
                .write_all(&zeros[..count])
                .context("Failed to scrub secret file")?;
            remaining -= count as u64;
        }
        Ok(())
    }
}

/// Operations on the paths where files are rendered.
pub(super) struct Storage;

impl Storage {
    /// The contents and permissions of the regular file at `path`, which was
    /// validated before and must not have changed since.
    pub(super) fn read_original(path: &Path) -> Result<(Vec<u8>, Permissions)> {
        let metadata = std::fs::symlink_metadata(path)
            .with_context(|| format!("Failed to inspect sealed target '{}'", path.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            anyhow::bail!("Sealed target '{}' is no longer a regular file", path.display());
        }
        Self::ensure_single_link(&metadata, path)?;
        let canonical = path
            .canonicalize()
            .with_context(|| format!("Failed to canonicalize sealed target '{}'", path.display()))?;
        if canonical != path {
            anyhow::bail!("Sealed target '{}' changed after validation", path.display());
        }
        if metadata.len() > crate::sealed::Document::MAX_BYTES as u64 {
            anyhow::bail!(
                "Sealed target '{}' exceeds the {} byte limit",
                path.display(),
                crate::sealed::Document::MAX_BYTES
            );
        }
        let contents =
            std::fs::read(path).with_context(|| format!("Failed to read sealed target '{}'", path.display()))?;
        Ok((contents, metadata.permissions()))
    }

    pub(super) fn ensure_single_link(metadata: &std::fs::Metadata, path: &Path) -> Result<()> {
        #[cfg(unix)]
        if metadata.nlink() > 1 {
            anyhow::bail!("Sealed path '{}' must not have hard-link aliases", path.display());
        }
        #[cfg(not(unix))]
        let _ = (metadata, path);
        Ok(())
    }

    /// Write `contents` to `path` in one step: the path holds all of them or what
    /// it held before. The result is the descriptor of the file at the path.
    pub(super) fn write_atomic(
        path: &Path,
        contents: &[u8],
        protection: Protection,
        replace_mode: ReplaceMode,
    ) -> Result<Rendered> {
        let parent = path
            .parent()
            .with_context(|| format!("Path '{}' has no parent directory", path.display()))?;
        let canonical_parent = parent
            .canonicalize()
            .with_context(|| format!("Failed to canonicalize parent of '{}'", path.display()))?;
        if canonical_parent != parent {
            anyhow::bail!("Parent directory of '{}' changed after validation", path.display());
        }
        Self::sweep_partials(parent)?;

        let mut temporary = TempFile::create(parent)
            .with_context(|| format!("Failed to create temporary file beside '{}'", path.display()))?;
        temporary
            .write_all(contents)
            .with_context(|| format!("Failed to write temporary file for '{}'", path.display()))?;
        temporary
            .protect(&protection)
            .with_context(|| format!("Failed to set permissions for temporary file '{}'", path.display()))?;
        temporary
            .sync_all()
            .with_context(|| format!("Failed to sync temporary file for '{}'", path.display()))?;
        let file = temporary
            .persist(path, replace_mode)
            .with_context(|| format!("Failed to atomically replace '{}'", path.display()))?;
        // The file has its final name, which no sweep looks at. The lock that kept
        // a sweep away from the temporary name is no longer needed.
        let _ = file.unlock();
        let mut rendered = Rendered(file);
        // The name exists now. A failure from here on must not leave a secret behind it.
        let secured = match protection {
            | Protection::Secret => Self::lock_down_path(path),
            | Protection::Original(_) => Ok(()),
        }
        .and_then(|()| Self::sync_directory(parent));
        if let Err(error) = secured {
            if matches!(protection, Protection::Secret) {
                // Through the descriptor, so the secret goes whatever the path names by now.
                let _ = rendered.scrub();
                if rendered.is_at(path) {
                    let _ = Self::unlink(path);
                }
            }
            return Err(error);
        }
        Ok(rendered)
    }

    /// Scrub and unlink whatever is at `path`. A symbolic link is unlinked, not
    /// followed. A directory is refused.
    pub(super) fn scrub_and_remove(path: &Path) -> Result<()> {
        let metadata = match std::fs::symlink_metadata(path) {
            | Ok(metadata) => metadata,
            | Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            | Err(error) => return Err(error).with_context(|| format!("Failed to inspect '{}'", path.display())),
        };
        if metadata.is_dir() {
            anyhow::bail!("'{}' is a directory and was left in place", path.display());
        }
        let scrubbed = if metadata.is_file() {
            Rendered::open(path)
                .map_err(anyhow::Error::from)
                .and_then(|mut file| file.scrub())
        } else {
            Ok(())
        };
        Self::unlink(path)?;
        scrubbed.with_context(|| format!("Removed '{}', but could not scrub it first", path.display()))
    }

    pub(super) fn unlink(path: &Path) -> Result<()> {
        match std::fs::remove_file(path) {
            | Ok(()) => {},
            | Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            | Err(error) => return Err(error).with_context(|| format!("Failed to remove '{}'", path.display())),
        }
        match path.parent() {
            | Some(parent) => Self::sync_directory(parent),
            | None => Ok(()),
        }
    }

    pub(super) fn sync_directory(parent: &Path) -> Result<()> {
        let directory =
            File::open(parent).with_context(|| format!("Failed to open directory '{}'", parent.display()))?;
        directory
            .sync_all()
            .with_context(|| format!("Failed to sync directory '{}'", parent.display()))?;
        Ok(())
    }

    /// Remove the temporary files that dead writes left in `directory`. The file
    /// of a write that is in progress, in this process or another, is left alone.
    pub(super) fn sweep_partials(directory: &Path) -> Result<()> {
        let entries = match std::fs::read_dir(directory) {
            | Ok(entries) => entries,
            | Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            | Err(error) => {
                return Err(error).with_context(|| format!("Failed to inspect directory '{}'", directory.display()));
            },
        };
        for entry in entries {
            let entry = entry.with_context(|| format!("Failed to read directory '{}'", directory.display()))?;
            if !entry.file_name().to_string_lossy().starts_with(PARTIAL_PREFIX) {
                continue;
            }
            Self::remove_stale_partial(&entry.path())?;
        }
        Ok(())
    }

    /// A writer holds a lock on its temporary file until the file has its final
    /// name. A file that is locked is therefore live. A file that was renamed
    /// since it was opened here is no longer a temporary file. Either one is left
    /// as it is: scrubbing it would put zeros into another run's document.
    fn remove_stale_partial(path: &Path) -> Result<()> {
        match std::fs::symlink_metadata(path) {
            | Ok(metadata) if metadata.is_file() => {},
            // Gone since it was listed, or nothing that a write leaves behind.
            | Ok(_) => return Ok(()),
            | Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            | Err(error) => return Err(error).with_context(|| format!("Failed to inspect '{}'", path.display())),
        }
        // One descriptor is locked, compared with the path, and scrubbed, so all
        // three are about the same file. A file that cannot be written holds an
        // original, which needs no scrub. A file that cannot be read is not a
        // secret that this user's run wrote, and is left alone.
        let (file, secret) = match Rendered::open(path) {
            | Ok(file) => (file, true),
            | Err(_) => match Self::open_read_only(path) {
                | Ok(file) => (Rendered(file), false),
                | Err(_) => return Ok(()),
            },
        };
        Self::remove_if_stale(path, file, secret)
    }

    /// `file` was opened at `path`. Since then the write that made it can have
    /// given it its final name.
    fn remove_if_stale(path: &Path, mut file: Rendered, secret: bool) -> Result<()> {
        if TempFile::is_in_progress(&file.0) || !file.is_at(path) {
            return Ok(());
        }
        let scrubbed = if secret { file.scrub() } else { Ok(()) };
        Self::unlink(path)?;
        scrubbed.with_context(|| format!("Removed '{}', but could not scrub it first", path.display()))
    }

    fn open_read_only(path: &Path) -> std::io::Result<File> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        options.open(path)
    }

    /// Secrets are not rendered where every user can rename or replace them.
    pub(super) fn refuse_exposed_base(base_dir: &Path) -> Result<()> {
        if base_dir.parent().is_none() || base_dir == Path::new("/") {
            anyhow::bail!("Refusing to render secrets when the config directory is the filesystem root");
        }
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(base_dir)
                .with_context(|| format!("Failed to inspect base directory '{}'", base_dir.display()))?
                .mode();
            if mode & 0o002 != 0 {
                anyhow::bail!(
                    "Refusing to render secrets in world-writable directory '{}'",
                    base_dir.display()
                );
            }
        }
        Ok(())
    }

    /// Create `directory` and its missing ancestors for the owner alone, and add
    /// each one to `created`.
    pub(super) fn create_private_directories(directory: &Path, created: &mut Vec<PathBuf>) -> Result<()> {
        if directory.as_os_str().is_empty() || directory.exists() {
            return Ok(());
        }
        if let Some(parent) = directory.parent() {
            Self::create_private_directories(parent, created)?;
        }
        std::fs::create_dir(directory)
            .with_context(|| format!("Failed to create directory '{}'", directory.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory, Permissions::from_mode(0o700))
                .with_context(|| format!("Failed to set permissions on '{}'", directory.display()))?;
        }
        created.push(directory.to_path_buf());
        Ok(())
    }

    fn lock_down_path(path: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, Permissions::from_mode(0o600))
                .with_context(|| format!("Failed to set permissions on '{}'", path.display()))?;
            #[cfg(target_os = "macos")]
            Self::clear_macos_acls(path)?;
            let mode = std::fs::symlink_metadata(path)
                .with_context(|| format!("Failed to inspect '{}'", path.display()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                anyhow::bail!(
                    "Refusing to leave secret file '{}' with mode {:04o}",
                    path.display(),
                    mode & 0o777
                );
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn clear_macos_acls(path: &Path) -> Result<()> {
        let status = std::process::Command::new("/bin/chmod")
            .arg("-N")
            .arg(path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .with_context(|| format!("Failed to clear ACLs on '{}'", path.display()))?;
        if !status.success() {
            anyhow::bail!("Failed to clear ACLs on '{}'", path.display());
        }
        Ok(())
    }
}

/// The file of a write that is in progress. It is locked from before it holds
/// anything until it has its final name, so no sweep takes it for a leftover.
enum TempFile {
    #[cfg(target_os = "linux")]
    Unlinked(File),
    Named(tempfile::NamedTempFile),
}

impl TempFile {
    /// How often a named file is made again.
    const ATTEMPTS: usize = 8;
    /// How long a temporary file counts as a write in progress where the file
    /// system has no locks. A write takes milliseconds.
    const UNLOCKED_GRACE: std::time::Duration = std::time::Duration::from_secs(300);

    fn create(parent: &Path) -> Result<Self> {
        #[cfg(target_os = "linux")]
        if let Some(file) = Self::open_tmpfile(parent) {
            // It has no name yet, so it is locked before any sweep can open it.
            Self::hold(&file);
            return Ok(Self::Unlinked(file));
        }
        Self::named(parent).map(Self::Named)
    }

    /// A named file that this process holds. A sweep can remove the file between
    /// its creation and its lock, and it is then made again.
    fn named(parent: &Path) -> Result<tempfile::NamedTempFile> {
        for _ in 0..Self::ATTEMPTS {
            let named = tempfile::Builder::new()
                .prefix(PARTIAL_PREFIX)
                .rand_bytes(8)
                .tempfile_in(parent)
                .context("Failed to create named temporary file")?;
            Self::hold(named.as_file());
            if Self::has_name(named.as_file()) {
                return Ok(named);
            }
        }
        anyhow::bail!(
            "A temporary file in '{}' was removed each time it was created",
            parent.display()
        )
    }

    /// Wait for the lock. A file system without locks has none to give. The write
    /// goes on, and a sweep then goes by the age of the file.
    fn hold(file: &File) {
        let _ = file.lock();
    }

    /// True when a write holds the file, as a sweep sees it through its own
    /// descriptor. The lock that this takes is shared: it needs no write access,
    /// and it keeps a writer that has not locked yet from going on.
    fn is_in_progress(file: &File) -> bool {
        let age = file
            .metadata()
            .ok()
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| modified.elapsed().ok());
        Self::is_held(file.try_lock_shared(), age)
    }

    fn is_held(lock: Result<(), TryLockError>, age: Option<std::time::Duration>) -> bool {
        match lock {
            | Ok(()) => false,
            | Err(TryLockError::WouldBlock) => true,
            // The file system has no locks, so only the age of the file is left to
            // go by. A file of unknown age is taken for a write in progress.
            | Err(TryLockError::Error(_)) => age.is_none_or(|age| age < Self::UNLOCKED_GRACE),
        }
    }

    /// False when a sweep unlinked the file before it was locked.
    fn has_name(file: &File) -> bool {
        #[cfg(unix)]
        {
            file.metadata().map_or(true, |metadata| metadata.nlink() > 0)
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            true
        }
    }

    fn write_all(&mut self, contents: &[u8]) -> std::io::Result<()> {
        self.file_mut().write_all(contents)
    }

    /// Give the file its permissions while it has no name, or a name that nobody
    /// looks for.
    fn protect(&mut self, protection: &Protection) -> std::io::Result<()> {
        match protection {
            | Protection::Original(permissions) => self.file_mut().set_permissions(permissions.clone()),
            | Protection::Secret => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    self.file_mut().set_permissions(Permissions::from_mode(0o600))?;
                }
                Ok(())
            },
        }
    }

    fn sync_all(&mut self) -> std::io::Result<()> {
        self.file_mut().sync_all()
    }

    fn file_mut(&mut self) -> &mut File {
        match self {
            #[cfg(target_os = "linux")]
            | Self::Unlinked(file) => file,
            | Self::Named(file) => file.as_file_mut(),
        }
    }

    /// Give the file its name. The returned descriptor is the file at `path`, and
    /// it still holds the lock.
    fn persist(self, path: &Path, replace_mode: ReplaceMode) -> Result<File> {
        match self {
            #[cfg(target_os = "linux")]
            | Self::Unlinked(file) => {
                Self::persist_unlinked(&file, path, replace_mode)?;
                Ok(file)
            },
            | Self::Named(file) => {
                let persisted = match replace_mode {
                    | ReplaceMode::Create => file.persist_noclobber(path),
                    | ReplaceMode::Overwrite => file.persist(path),
                };
                persisted
                    .map_err(|error| error.error)
                    .with_context(|| format!("Failed to replace '{}'", path.display()))
            },
        }
    }

    /// An unnamed file in `parent`. `None` when the filesystem has no `O_TMPFILE`,
    /// and a named temporary file is used instead.
    #[cfg(target_os = "linux")]
    fn open_tmpfile(parent: &Path) -> Option<File> {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_TMPFILE)
            .mode(0o600)
            .open(parent)
            .ok()
    }

    #[cfg(target_os = "linux")]
    fn persist_unlinked(file: &File, path: &Path, replace_mode: ReplaceMode) -> Result<()> {
        match replace_mode {
            | ReplaceMode::Create => {
                Self::link_fd(file, path).with_context(|| format!("Failed to link secret file '{}'", path.display()))
            },
            | ReplaceMode::Overwrite => {
                let partial = Self::partial_path(path)?;
                Self::link_fd(file, &partial)
                    .with_context(|| format!("Failed to link temporary secret file '{}'", partial.display()))?;
                if let Err(error) = std::fs::rename(&partial, path) {
                    let _ = Storage::scrub_and_remove(&partial);
                    return Err(error).with_context(|| format!("Failed to replace '{}'", path.display()));
                }
                Ok(())
            },
        }
    }

    #[cfg(target_os = "linux")]
    fn link_fd(file: &File, destination: &Path) -> std::io::Result<()> {
        use std::os::unix::{ffi::OsStrExt, io::AsRawFd};
        let fd_path = std::ffi::CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        let destination = std::ffi::CString::new(destination.as_os_str().as_bytes())
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        // SAFETY: both paths are NUL-terminated strings that outlive the call, and
        // `linkat` does not keep them.
        let result = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                fd_path.as_ptr(),
                libc::AT_FDCWD,
                destination.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    #[cfg(target_os = "linux")]
    fn partial_path(path: &Path) -> Result<PathBuf> {
        let parent = path
            .parent()
            .with_context(|| format!("Path '{}' has no parent directory", path.display()))?;
        let mut bytes = [0_u8; 8];
        rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut bytes)
            .map_err(|error| anyhow::anyhow!("Failed to generate temporary file name: {error}"))?;
        let suffix: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(parent.join(format!("{PARTIAL_PREFIX}{suffix}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Storage {
        /// A file as a write leaves it while it is in progress: named, locked, and
        /// with `contents` in it.
        fn partial_in_progress(directory: &Path, contents: &[u8]) -> Result<(PathBuf, tempfile::NamedTempFile)> {
            let mut named = TempFile::named(directory)?;
            named.as_file_mut().write_all(contents)?;
            Ok((named.path().to_path_buf(), named))
        }
    }

    #[test]
    fn a_sweep_removes_a_leftover_and_scrubs_it_first() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let leftover = directory.path().join(".secenv-partial-deadbeef");
        std::fs::write(&leftover, "plaintext-secret")?;
        let held = File::open(&leftover)?;

        Storage::sweep_partials(directory.path())?;
        assert!(!leftover.exists());
        let mut remaining = Vec::new();
        std::io::Read::read_to_end(&mut &held, &mut remaining)?;
        assert_eq!(remaining, vec![0_u8; "plaintext-secret".len()]);
        Ok(())
    }

    /// The defect this guards against: another process swept the directory while a
    /// write was between its flush and its rename, and the destination came out
    /// as zeros.
    #[test]
    fn a_sweep_leaves_the_file_of_a_write_in_progress() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (path, named) = Storage::partial_in_progress(directory.path(), b"another run's document")?;

        Storage::sweep_partials(directory.path())?;
        assert_eq!(std::fs::read(&path)?, b"another run's document");

        // The write ends: the file gets its name, and only then the lock goes.
        let destination = directory.path().join("application.json");
        let file = named.persist(&destination)?;
        Storage::sweep_partials(directory.path())?;
        file.unlock()?;
        assert_eq!(std::fs::read(&destination)?, b"another run's document");
        Ok(())
    }

    /// The sweep opened the file while it still had its temporary name, and gets
    /// to it only after the rename and the unlock. Its descriptor then is the
    /// destination.
    #[test]
    fn a_sweep_does_not_scrub_a_file_that_was_renamed_after_it_was_opened() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (path, named) = Storage::partial_in_progress(directory.path(), b"another run's document")?;
        let opened = Rendered::open(&path)?;
        let destination = directory.path().join("application.json");
        named.persist(&destination)?.unlock()?;

        Storage::remove_if_stale(&path, opened, true)?;
        assert_eq!(std::fs::read(&destination)?, b"another run's document");

        // The same name again, for an unrelated leftover. That one goes.
        std::fs::write(&path, "leftover")?;
        Storage::remove_stale_partial(&path)?;
        assert!(!path.exists());
        assert_eq!(std::fs::read(&destination)?, b"another run's document");
        Ok(())
    }

    /// A writer that has not locked its file yet finds it gone afterwards, and
    /// makes another one. It never writes into a file that a sweep removed.
    #[test]
    fn a_file_that_a_sweep_removed_before_it_was_locked_is_made_again() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let unlocked = tempfile::Builder::new()
            .prefix(PARTIAL_PREFIX)
            .tempfile_in(directory.path())?;
        Storage::sweep_partials(directory.path())?;
        assert!(
            !TempFile::has_name(unlocked.as_file()),
            "the sweep left an unlocked file"
        );

        let named = TempFile::named(directory.path())?;
        assert!(TempFile::has_name(named.as_file()));
        Storage::sweep_partials(directory.path())?;
        assert!(TempFile::has_name(named.as_file()), "the sweep removed a locked file");
        Ok(())
    }

    /// Without locks nothing says whether a write is in progress. Before, a sweep
    /// then scrubbed the file, and a concurrent run lost its document.
    #[test]
    fn without_locks_a_new_file_is_taken_for_a_write_in_progress() {
        let unsupported = || {
            Err(TryLockError::Error(std::io::Error::from(
                std::io::ErrorKind::Unsupported,
            )))
        };
        let seconds = std::time::Duration::from_secs;
        assert!(TempFile::is_held(unsupported(), Some(seconds(1))));
        assert!(TempFile::is_held(unsupported(), None));
        assert!(!TempFile::is_held(unsupported(), Some(TempFile::UNLOCKED_GRACE)));
        assert!(!TempFile::is_held(Ok(()), Some(seconds(0))));
        assert!(TempFile::is_held(Err(TryLockError::WouldBlock), Some(seconds(3600))));
    }

    #[test]
    fn a_sweep_removes_a_read_only_leftover_and_ignores_other_names() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let read_only = directory.path().join(".secenv-partial-0000aaaa");
        std::fs::write(&read_only, "an original")?;
        let mut permissions = std::fs::metadata(&read_only)?.permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&read_only, permissions)?;
        let other = directory.path().join("secenv-partial-notes.txt");
        std::fs::write(&other, "mine")?;
        let folder = directory.path().join(".secenv-partial-folder");
        std::fs::create_dir(&folder)?;

        Storage::sweep_partials(directory.path())?;
        assert!(!read_only.exists());
        assert_eq!(std::fs::read(&other)?, b"mine");
        assert!(folder.is_dir());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_is_written_for_its_owner_alone_and_an_original_keeps_its_mode() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let base = directory.path().canonicalize()?;
        let secret = base.join("secret.txt");
        let rendered = Storage::write_atomic(&secret, b"hidden", Protection::Secret, ReplaceMode::Create)?;
        assert!(rendered.is_at(&secret));
        assert_eq!(std::fs::metadata(&secret)?.permissions().mode() & 0o777, 0o600);
        assert!(Storage::write_atomic(&secret, b"again", Protection::Secret, ReplaceMode::Create).is_err());
        assert_eq!(std::fs::read(&secret)?, b"hidden");

        let original = Protection::Original(Permissions::from_mode(0o640));
        Storage::write_atomic(&secret, b"sealed", original, ReplaceMode::Overwrite)?;
        assert_eq!(std::fs::read(&secret)?, b"sealed");
        assert_eq!(std::fs::metadata(&secret)?.permissions().mode() & 0o777, 0o640);
        assert!(!rendered.is_at(&secret), "the old descriptor still names the path");

        let leftovers = std::fs::read_dir(&base)?
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(PARTIAL_PREFIX))
            .count();
        assert_eq!(leftovers, 0);
        Ok(())
    }

    /// A directory can give every file in it to other users through an inherited
    /// access control list, whatever the mode of the file says.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_secret_does_not_inherit_the_access_control_list_of_its_directory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let base = directory.path().canonicalize()?;
        let granted = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read,file_inherit"])
            .arg(&base)
            .status()?;
        anyhow::ensure!(granted.success(), "the file system took no access control list");
        let listing = |path: &Path| -> Result<String> {
            let output = std::process::Command::new("/bin/ls").arg("-le").arg(path).output()?;
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        };

        let ordinary = base.join("ordinary.txt");
        std::fs::write(&ordinary, "not a secret")?;
        assert!(
            listing(&ordinary)?.contains("everyone"),
            "the directory passes no list on"
        );

        let secret = base.join("secret.txt");
        Storage::write_atomic(&secret, b"hidden", Protection::Secret, ReplaceMode::Create)?;
        let listed = listing(&secret)?;
        assert!(!listed.contains("everyone"), "{listed}");
        assert!(listed.starts_with("-rw-------"), "{listed}");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn an_overwrite_leaves_nothing_of_longer_contents() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("file");
        std::fs::write(&path, "a long decrypted secret")?;
        let mut rendered = Rendered::open(&path)?;
        rendered.overwrite(b"short", &Permissions::from_mode(0o644))?;
        assert_eq!(std::fs::read(&path)?, b"short");
        assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o644);

        rendered.scrub()?;
        assert_eq!(std::fs::read(&path)?, vec![0_u8; "short".len()]);
        Ok(())
    }
}
