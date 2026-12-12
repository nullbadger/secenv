//! How a rendered file is undone: by the run that rendered it, or from its
//! journal when that run is gone.

use {
    super::{
        recovery::{
            journal::{Absolute, Entry, Mode, Original, Stale},
            Run, Setup,
        },
        storage::{Protection, Rendered, ReplaceMode, Storage},
    },
    crate::process::{Host, Target},
    anyhow::{Context, Result},
    std::{
        fs::Permissions,
        path::{Path, PathBuf},
    },
};

/// One rendered path and the way back.
///
/// `rendered` is the descriptor of the file this run wrote. The inode is scrubbed
/// through it, so a rename or a hard link made by the command does not keep the
/// secret. It is `None` when the write failed, and for a run that is gone.
struct Action {
    undo: Entry,
    rendered: Option<Rendered>,
}

impl Action {
    fn path(&self) -> &Path {
        self.undo.path()
    }

    fn run(&mut self) -> Result<()> {
        match &self.undo {
            | Entry::Restore { path, mode, contents } => {
                let permissions = mode.permissions(path)?;
                Self::restore(path, contents.as_bytes(), &permissions, self.rendered.as_mut())
            },
            | Entry::Remove { path } => Self::remove(path, self.rendered.as_mut()),
        }
    }

    /// Put the original contents back at `path`.
    ///
    /// If the path still names the file this run rendered, that inode is overwritten
    /// in place. Otherwise the rendered inode is scrubbed where it is, the original
    /// is written to the path, and what the path held in between is scrubbed too.
    fn restore(path: &Path, contents: &[u8], permissions: &Permissions, rendered: Option<&mut Rendered>) -> Result<()> {
        // A failed scrub of the rendered inode is reported last. The path is put
        // right first.
        let (replaced, scrubbed) = match rendered {
            | Some(file) if file.is_at(path) => {
                file.overwrite(contents, permissions)
                    .with_context(|| format!("Failed to restore '{}'", path.display()))?;
                return match path.parent() {
                    | Some(parent) => Storage::sync_directory(parent),
                    | None => Ok(()),
                };
            },
            | Some(file) => (true, Self::scrub(file, path)),
            | None => (false, Ok(())),
        };
        // Keep a descriptor of what the path holds now. It is scrubbed once the
        // original is back, so the path never lacks its contents.
        let displaced = Rendered::open(path).ok();
        Storage::write_atomic(
            path,
            contents,
            Protection::Original(permissions.clone()),
            ReplaceMode::Overwrite,
        )?;
        if let Some(mut displaced) = displaced {
            displaced
                .scrub()
                .with_context(|| format!("Failed to scrub the file that replaced '{}'", path.display()))?;
        }
        if replaced {
            Host::report(format_args!(
                "WARNING: '{}' was replaced while the command ran. The original was restored.",
                path.display()
            ));
        }
        scrubbed
    }

    /// Remove a file this run rendered, and whatever replaced it at the path.
    fn remove(path: &Path, rendered: Option<&mut Rendered>) -> Result<()> {
        // As above: the path is cleared even when the rendered inode resists.
        let (replaced, scrubbed) = match rendered {
            | Some(file) => {
                let at_path = file.is_at(path);
                let scrubbed = Self::scrub(file, path);
                if at_path {
                    Storage::unlink(path)?;
                    return scrubbed;
                }
                (std::fs::symlink_metadata(path).is_ok(), scrubbed)
            },
            | None => (false, Ok(())),
        };
        Storage::scrub_and_remove(path)?;
        if replaced {
            Host::report(format_args!(
                "WARNING: '{}' was replaced while the command ran. The replacement was removed.",
                path.display()
            ));
        }
        scrubbed
    }

    fn scrub(file: &mut Rendered, path: &Path) -> Result<()> {
        file.scrub()
            .with_context(|| format!("Failed to scrub the secret rendered at '{}'", path.display()))
    }
}

/// Everything one run rendered, and the journal that outlives the run.
pub(super) struct Restorer {
    /// What is still to undo, in the order it was rendered.
    actions: Vec<Action>,
    created_directories: Vec<PathBuf>,
    recovery: Run,
}

impl Restorer {
    /// `setup` is `None` when no state directory could be found. Such a restorer
    /// refuses to render a file, because a killed run could not be cleaned up.
    pub(super) fn new(setup: Option<Setup>) -> Self {
        Self {
            actions: Vec::new(),
            created_directories: Vec::new(),
            recovery: Run::new(setup),
        }
    }

    /// Publish a persistent ciphertext edit. Keep the same crash protection
    /// as a render until the entire password change has succeeded.
    pub(super) fn replace(
        &mut self,
        path: Absolute,
        contents: Original,
        replacement: &[u8],
        permissions: Permissions,
    ) -> Result<()> {
        let mode = Mode::of(&permissions);
        let permissions = mode.permissions(&path)?;
        let undo = Entry::Restore { path, contents, mode };
        self.recovery.record(&undo)?;
        let written = Storage::write_atomic(
            undo.path(),
            replacement,
            Protection::Original(permissions),
            ReplaceMode::Overwrite,
        );
        self.actions.push(Action { undo, rendered: None });
        written.map(drop)
    }

    pub(super) fn commit(&mut self) -> Result<()> {
        self.recovery.finish()?;
        self.actions.clear();
        Ok(())
    }

    /// Write `secret` to the path of `undo`.
    ///
    /// The undo is in the crash journal before the path changes, so a path is
    /// never rendered without it. A path that did not exist is created and never
    /// replaced, and a path that is restored afterwards is replaced: the undo says
    /// which, so the two cannot be mixed up.
    pub(super) fn render(&mut self, undo: Entry, secret: &[u8]) -> Result<()> {
        self.recovery.record(&undo)?;
        let replace_mode = match undo {
            | Entry::Restore { .. } => ReplaceMode::Overwrite,
            | Entry::Remove { .. } => ReplaceMode::Create,
        };
        let written = self
            .create_private_parent(undo.path())
            .and_then(|()| Storage::write_atomic(undo.path(), secret, Protection::Secret, replace_mode));
        match written {
            | Ok(rendered) => {
                self.actions.push(Action {
                    undo,
                    rendered: Some(rendered),
                });
                Ok(())
            },
            | Err(error) => {
                // An original goes back whatever the failed write did to its path. A
                // path that this run did not create belongs to whoever did.
                if matches!(undo, Entry::Restore { .. }) {
                    self.actions.push(Action { undo, rendered: None });
                }
                Err(error)
            },
        }
    }

    /// Tell the cleanup guard which command to stop if secenv dies. `None` clears it.
    pub(super) fn watch_command(&mut self, target: Option<Target>) -> Result<()> {
        self.recovery.watch(target)
    }

    /// Undo everything, last rendered first.
    pub(super) fn restore_all(&mut self) -> Result<()> {
        let mut failures = Vec::new();
        // An action leaves the list only once it has succeeded. The list is
        // therefore what is still to undo at every point, also when an action
        // panics, and the crash journal is given up only when the list is empty.
        for index in (0..self.actions.len()).rev() {
            let action = &mut self.actions[index];
            match action.run() {
                | Ok(()) => drop(self.actions.remove(index)),
                | Err(error) => failures.push(format!("{}: {error:#}", action.path().display())),
            }
        }
        self.remove_empty_created_directories();
        if !self.actions.is_empty() {
            // The journal stays. The guard or the next run tries again.
            anyhow::bail!("Failed to restore sealed file(s): {}", failures.join("; "));
        }
        self.recovery.finish()
    }

    /// Undo every journal whose run is gone, and say what was done. A journal that
    /// cannot be read or undone stays for the next run. It does not hold up the
    /// others.
    pub(super) fn recover_stale(directory: &Path) {
        let warn = |error: anyhow::Error| Host::report(format_args!("WARNING: {error:#}"));
        let journals = match Stale::collect(directory, warn) {
            | Ok(journals) => journals,
            | Err(error) => return warn(error),
        };
        for journal in journals {
            match Self::undo(journal) {
                | Ok(undone) => {
                    for path in undone {
                        Host::report(format_args!(
                            "secenv: cleaned up '{}' after an interrupted run",
                            path.display()
                        ));
                    }
                },
                | Err(error) => warn(error),
            }
        }
    }

    /// Undo the journal at `path` once its run is gone. This is the cleanup guard's
    /// work. It blocks while that run lives.
    pub(super) fn recover_journal(path: &Path) -> Result<()> {
        if let Some(journal) = Stale::wait_for(path)? {
            Self::undo(journal)?;
        }
        Ok(())
    }

    fn undo(mut journal: Stale) -> Result<Vec<PathBuf>> {
        let mut undone = Vec::new();
        let mut failures = Vec::new();
        for entry in journal.take_entries().into_iter().rev() {
            let path = entry.path().to_path_buf();
            let Some(parent) = path.parent().filter(|parent| parent.is_dir()) else {
                // Nothing can be undone where no directory is. A directory that was
                // deleted took the file with it, but one that was moved still has it.
                Host::report(format_args!(
                    "WARNING: '{}' was rendered by a run that did not clean up, and its directory no longer exists. \
                     If the directory was moved, the file in it still holds the secret.",
                    path.display()
                ));
                continue;
            };
            // A run that died in the middle of a write leaves a partial file beside the path.
            let swept = Storage::sweep_partials(parent);
            // The descriptors of that run went with it.
            let mut action = Action {
                undo: entry,
                rendered: None,
            };
            match swept.and_then(|()| action.run()) {
                | Ok(()) => undone.push(path),
                | Err(error) => failures.push(format!("{}: {error:#}", path.display())),
            }
        }
        if !failures.is_empty() {
            anyhow::bail!(
                "Failed to clean up after an interrupted run. Crash journal '{}' is kept for the next run: {}",
                journal.path().display(),
                failures.join("; ")
            );
        }
        journal.discard()?;
        Ok(undone)
    }

    /// The directories above a rendered file are made for the owner alone, and are
    /// removed again when they are empty at the end.
    fn create_private_parent(&mut self, path: &Path) -> Result<()> {
        match path.parent() {
            | Some(parent) => Storage::create_private_directories(parent, &mut self.created_directories),
            | None => Ok(()),
        }
    }

    fn remove_empty_created_directories(&mut self) {
        let mut directories = std::mem::take(&mut self.created_directories);
        directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
        directories.dedup();
        for directory in directories {
            if std::fs::remove_dir(&directory).is_err() {
                self.created_directories.push(directory);
            }
        }
    }

    /// Let go of everything the way a killed process would: nothing is undone and
    /// the crash journal stays behind without a holder.
    #[cfg(test)]
    pub(super) fn abandon(&mut self) {
        self.actions.clear();
        self.recovery.abandon();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use {
        super::*,
        crate::render::recovery::journal::{Absolute, Live, Mode, Original},
    };

    /// A directory that files are rendered in, with its journals beside them.
    struct Rendering {
        directory: tempfile::TempDir,
    }

    impl Rendering {
        fn new() -> Result<Self> {
            Ok(Self {
                directory: tempfile::tempdir()?,
            })
        }

        /// The canonical form, as every planned path has it.
        fn base(&self) -> Result<PathBuf> {
            Ok(self.directory.path().canonicalize()?)
        }

        fn restorer(&self) -> Result<Restorer> {
            Ok(Restorer::new(Some(Setup::without_guard(self.state()?))))
        }

        fn state(&self) -> Result<PathBuf> {
            Ok(self.base()?.join(".state"))
        }
    }

    /// The plan found nothing at the path, and by the time of the write somebody
    /// has put a file there. That file is neither replaced nor removed afterwards.
    #[test]
    fn a_file_that_appeared_at_a_new_path_is_neither_replaced_nor_removed() -> Result<()> {
        let rendering = Rendering::new()?;
        let path = rendering.base()?.join("secret.txt");
        let mut restorer = rendering.restorer()?;
        std::fs::write(&path, "created concurrently")?;

        let undo = Entry::Remove {
            path: Absolute::try_from(path.clone())?,
        };
        let error = restorer
            .render(undo, b"secret")
            .err()
            .context("the file was replaced")?;
        assert!(format!("{error:#}").contains("secret.txt"), "{error:#}");
        assert_eq!(std::fs::read_to_string(&path)?, "created concurrently");

        restorer.restore_all()?;
        assert_eq!(std::fs::read_to_string(&path)?, "created concurrently");
        assert_eq!(Live::count(&rendering.state()?), 0);
        Ok(())
    }

    /// A write that fails can have changed the path already. The original goes
    /// back all the same.
    #[test]
    fn an_original_is_put_back_after_a_write_that_failed() -> Result<()> {
        let rendering = Rendering::new()?;
        let base = rendering.base()?;
        let real = base.join("real");
        std::fs::create_dir(&real)?;
        std::fs::write(real.join("application.conf"), "original")?;
        // The write refuses a directory that is not what was validated: here, a link.
        std::os::unix::fs::symlink(&real, base.join("link"))?;
        let path = base.join("link/application.conf");

        let mut restorer = rendering.restorer()?;
        let undo = Entry::Restore {
            path: Absolute::try_from(path.clone())?,
            mode: Mode::from(0o640),
            contents: Original::new(b"original".to_vec()),
        };
        let error = restorer
            .render(undo, b"secret")
            .err()
            .context("the write went through a link")?;
        assert!(format!("{error:#}").contains("changed after validation"), "{error:#}");
        assert_eq!(Live::count(&rendering.state()?), 1);

        std::fs::write(real.join("application.conf"), "what a failed write left")?;
        std::fs::remove_file(base.join("link"))?;
        std::fs::rename(&real, base.join("link"))?;
        restorer.restore_all()?;
        assert_eq!(std::fs::read_to_string(&path)?, "original");
        assert_eq!(Live::count(&rendering.state()?), 0);

        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o640);
        Ok(())
    }

    /// Directories that were made for a file go when they are empty, deepest
    /// first, and stay when the command put something into them.
    #[test]
    fn directories_made_for_a_file_are_removed_when_they_are_empty() -> Result<()> {
        let rendering = Rendering::new()?;
        let base = rendering.base()?;
        let mut restorer = rendering.restorer()?;
        for name in ["made/by/secenv/secret.txt", "kept/for/secret.txt"] {
            let undo = Entry::Remove {
                path: Absolute::try_from(base.join(name))?,
            };
            restorer.render(undo, b"secret")?;
        }
        std::fs::write(base.join("kept/note.txt"), "from the command")?;

        restorer.restore_all()?;
        assert!(!base.join("made").exists());
        assert!(!base.join("kept/for").exists());
        assert_eq!(std::fs::read_to_string(base.join("kept/note.txt"))?, "from the command");
        Ok(())
    }
}
